//! Read one explicitly named MMS variable without modifying peer state.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
mod common;

use common::{Result, TIMEOUT_MS};
use openiec61850_mms::{
    client::{MmsClientEvent, StdMmsClient},
    connection::ClientConnectOptions,
    data_reference::DataReference,
    runner::ReadResult,
    variable_access::{
        ObjectName, ReadRequest, VariableAccess, VariableAccessLimits,
        encode_read_request_with_limits,
    },
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock};
use std::net::SocketAddr;

#[derive(Debug)]
struct Target {
    address: SocketAddr,
    domain: String,
    item: String,
    conclude: bool,
}

impl Target {
    fn request(&self) -> ReadRequest<'_> {
        ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: self.domain.as_bytes(),
                item_id: self.item.as_bytes(),
            }]),
        }
    }
}

fn limits() -> VariableAccessLimits {
    VariableAccessLimits {
        max_items: 1,
        ..VariableAccessLimits::default()
    }
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Target>> {
    let mut args = args.into_iter();
    let address = args
        .next()
        .ok_or("expected ADDRESS DOMAIN ITEM; use --help")?;
    if address == "--help" {
        if args.next().is_some() {
            return Err("--help must be used alone".into());
        }
        return Ok(None);
    }
    let address: SocketAddr = address.parse()?;
    if !address.ip().is_loopback() {
        return Err("this unsecured example only accepts loopback addresses".into());
    }
    if address.port() == 0 {
        return Err("client requires a nonzero server port".into());
    }
    let first = args.next().ok_or("missing MMS domain or --reference")?;
    let (domain, item) = if first == "--reference" {
        let reference = args.next().ok_or("missing IEC data reference")?;
        let fc = args.next().ok_or("missing functional constraint")?;
        let mapped = DataReference::parse(&reference, fc.parse()?, 256)?;
        (mapped.domain().to_owned(), mapped.item().to_owned())
    } else {
        (first, args.next().ok_or("missing MMS item")?)
    };
    let conclude = match args.next().as_deref() {
        None => false,
        Some("--conclude") if args.next().is_none() => true,
        _ => return Err("expected ADDRESS DOMAIN ITEM [--conclude] or ADDRESS --reference LD/LN.DO FC [--conclude]".into()),
    };
    if domain.is_empty() || item.is_empty() {
        return Err("MMS domain and item must be nonempty".into());
    }
    let target = Target {
        address,
        domain,
        item,
        conclude,
    };
    // Validate the exact wire names and configured limits before any socket is opened.
    encode_read_request_with_limits(1, &target.request(), limits(), &mut Vec::new())?;
    Ok(Some(target))
}

fn main() -> Result<()> {
    let Some(target) = parse(std::env::args().skip(1))? else {
        println!("Usage: mms_read ADDRESS DOMAIN ITEM (loopback, nonzero port; no writes)");
        println!("   or: mms_read ADDRESS --reference LD/LN.DO[.component...] FC");
        println!("Append --conclude to require MMS Conclude before ACSE release.");
        println!("Reference LD is the exact MMS domain; FC is explicit and case-sensitive.");
        println!("Example: mms_read 127.0.0.1:8102 DemoIEDLD0 'LLN0$CF$Cfg$setVal'");
        return Ok(());
    };
    let clock = SystemMonotonicClock::new();
    let mut client = StdMmsClient::connect(
        target.address,
        common::context(&clock),
        common::initiator()?,
        ClientConnectOptions::default(),
    )?;
    loop {
        match client.poll(common::context(&clock), clock.now_ms())? {
            MmsClientEvent::Associated => break,
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => common::idle(),
            event => return Err(format!("unexpected association event: {event:?}").into()),
        }
    }
    client.read(&target.request(), limits(), TIMEOUT_MS)?;
    let result = loop {
        match client.poll(common::context(&clock), clock.now_ms())? {
            MmsClientEvent::Read { mut results, .. } => break results.remove(0),
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => common::idle(),
            event => return Err(format!("unexpected Read event: {event:?}").into()),
        }
    };
    // Per-item access errors remain ordinary results: close before reporting one.
    if target.conclude {
        client.conclude_and_close(TIMEOUT_MS)?;
    } else {
        client.close(TIMEOUT_MS)?;
    }
    loop {
        match client.poll(common::context(&clock), clock.now_ms())? {
            MmsClientEvent::Closed => break,
            MmsClientEvent::CloseRefused => return Err("peer refused ACSE release".into()),
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => common::idle(),
            event => return Err(format!("unexpected close event: {event:?}").into()),
        }
    }
    match result {
        ReadResult::Success(value) => {
            println!("READ {}/{} = {value:?}", target.domain, target.item);
        }
        ReadResult::Failure(code) => {
            return Err(format!(
                "MMS Read access error {code} for {}/{} (association released)",
                target.domain, target.item
            )
            .into());
        }
    }
    if target.conclude {
        println!("MMS CONCLUDE COMPLETE: positive response before ACSE release");
    }
    println!("READ COMPLETE: no writes, ACSE release, TCP EOF");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn arguments(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }
    #[test]
    fn accepts_explicit_non_demo_targets() {
        let target = parse(arguments(&[
            "127.0.0.1:8102",
            "ReaderIEDLD1",
            "LLN0$CF$Cfg$setVal",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(target.domain, "ReaderIEDLD1");
        let mut wire = Vec::new();
        encode_read_request_with_limits(1, &target.request(), limits(), &mut wire).unwrap();
        let (invoke, decoded) =
            openiec61850_mms::variable_access::decode_read_request(&wire).unwrap();
        assert_eq!(invoke, 1);
        assert_eq!(decoded, target.request());
    }
    #[test]
    fn rejects_bad_addresses_names_and_argument_counts() {
        for values in [
            &[][..],
            &["--help", "extra"],
            &["0.0.0.0:8102", "LD0", "item"],
            &["127.0.0.1:0", "LD0", "item"],
            &["127.0.0.1:8102", "LD0"],
            &["127.0.0.1:8102", "", "item"],
            &["127.0.0.1:8102", "LD0", ""],
            &["127.0.0.1:8102", "LD0", "bad\nitem"],
            &["127.0.0.1:8102", "LD0", "item", "extra"],
        ] {
            assert!(parse(arguments(values)).is_err(), "{values:?}");
        }
        assert!(parse(vec!["127.0.0.1:8102".into(), "LD0".into(), "a".repeat(257)]).is_err());
        assert!(parse(arguments(&["--help"])).unwrap().is_none());
    }
    #[test]
    fn explicit_conclude_flag_is_validated_before_connecting() {
        assert!(
            parse(arguments(&["127.0.0.1:8102", "LD0", "item", "--conclude"]))
                .unwrap()
                .unwrap()
                .conclude
        );
        assert!(
            !parse(arguments(&["127.0.0.1:8102", "LD0", "item"]))
                .unwrap()
                .unwrap()
                .conclude
        );
        assert!(
            parse(arguments(&[
                "127.0.0.1:8102",
                "--reference",
                "LD/LN.DO",
                "CF",
                "--conclude"
            ]))
            .unwrap()
            .unwrap()
            .conclude
        );
        assert!(
            parse(arguments(&[
                "127.0.0.1:8102",
                "LD0",
                "item",
                "--conclude",
                "--conclude"
            ]))
            .is_err()
        );
    }

    #[test]
    fn iec_reference_and_raw_names_produce_identical_requests() {
        for (reference, fc, domain, item) in [
            (
                "ReaderIEDLD1/LLN0.Cfg.setVal",
                "CF",
                "ReaderIEDLD1",
                "LLN0$CF$Cfg$setVal",
            ),
            (
                "ReaderIEDLD1/LLN0.Cfg.pair",
                "CF",
                "ReaderIEDLD1",
                "LLN0$CF$Cfg$pair",
            ),
            ("LD0/MMXU1.TotW.mag.f", "MX", "LD0", "MMXU1$MX$TotW$mag$f"),
        ] {
            let target = parse(arguments(&["127.0.0.1:8102", "--reference", reference, fc]))
                .unwrap()
                .unwrap();
            let raw = parse(arguments(&["127.0.0.1:8102", domain, item]))
                .unwrap()
                .unwrap();
            let mut wire = Vec::new();
            let mut raw_wire = Vec::new();
            encode_read_request_with_limits(1, &target.request(), limits(), &mut wire).unwrap();
            encode_read_request_with_limits(1, &raw.request(), limits(), &mut raw_wire).unwrap();
            assert_eq!(wire, raw_wire);
        }
    }

    #[test]
    fn rejects_invalid_reference_or_fc_before_connecting() {
        for tail in [
            vec!["--reference"],
            vec!["--reference", "LD/LN.DO"],
            vec!["--reference", "LD/LN.DO", "CF", "extra"],
            vec!["--reference", "LD/LN.DO", "cf"],
            vec!["--reference", "LD/LN.DO", "RP"],
            vec!["--reference", "LD/LN.DO", "ALL"],
            vec!["--reference", "LD/LN.DO", ""],
            vec!["--reference", "LD/LN.DO[1]", "CF"],
            vec!["--reference", "LD/LN.DO..DA", "CF"],
            vec!["--reference", "LD/LN$CF$DO", "CF"],
            vec!["--reference", "LD/LN", "CF"],
            vec!["--reference", "", "CF"],
        ] {
            let mut input = arguments(&["127.0.0.1:8102"]);
            input.extend(arguments(&tail));
            assert!(parse(input).is_err(), "accepted {tail:?}");
        }
        // The inserted $FC bytes count toward the encoded identifier limit.
        let reference = format!("LD/LN.{}", "x".repeat(251));
        assert!(
            parse(arguments(&[
                "127.0.0.1:8102",
                "--reference",
                &reference,
                "CF"
            ]))
            .is_err()
        );
        let reference = format!("LD/LN.{}", "x".repeat(250));
        assert!(
            parse(arguments(&[
                "127.0.0.1:8102",
                "--reference",
                &reference,
                "CF"
            ]))
            .is_ok()
        );
    }
}
