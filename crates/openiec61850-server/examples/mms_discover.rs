//! Online model discovery example; ISO 9506-2:2003 Ed.2, PROVISIONAL.
mod common;
use common::{Result, TIMEOUT_MS};
use openiec61850_mms::{
    client::{
        MmsClientEvent, MmsClientState, StdMmsClient,
        discovery::{DiscoveryEvent, DiscoveryLimits, ModelDiscovery},
    },
    connection::ClientConnectOptions,
    data_reference::DataReference,
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock};
fn next(client: &mut StdMmsClient, clock: &SystemMonotonicClock) -> Result<MmsClientEvent> {
    loop {
        match client.poll(common::context(clock), clock.now_ms())? {
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => common::idle(),
            event => return Ok(event),
        }
    }
}
fn initiator() -> Result<openiec61850_mms::runner::MmsRunner> {
    // Reserve lower-layer envelope headroom within the bounded 64 KiB TSDU.
    let stack = openiec61850_mms::stack::MmsStackConfig {
        mms: openiec61850_mms::DecodeLimits {
            max_pdu_size: 65_000,
            ..openiec61850_mms::DecodeLimits::default()
        },
        ..openiec61850_mms::stack::MmsStackConfig::default()
    };
    Ok(
        stack.unsecured_initiator::<openiec61850_platform::TcpError>(
            0x1111,
            openiec61850_mms::InitiateRequest {
                local_detail_calling: Some(65_000),
                proposed_max_outstanding_calling: 1,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(32),
                proposed_version: 1,
                proposed_parameter_cbb: openiec61850_mms::BitString {
                    unused_bits: 4,
                    bytes: &[0xf0],
                },
                services_supported_calling: openiec61850_mms::BitString {
                    unused_bits: 3,
                    bytes: &[0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                },
            },
            TIMEOUT_MS,
        )?,
    )
}
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("Usage: mms_discover ADDRESS [REFERENCE FC] (loopback; no writes)");
        return Ok(());
    }
    if args.len() != 1 && args.len() != 3 {
        return Err("expected ADDRESS [REFERENCE FC]".into());
    }
    let address: std::net::SocketAddr = args[0].parse()?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("expected loopback nonzero port".into());
    }
    let reference = if args.len() == 3 {
        Some(DataReference::parse(&args[1], args[2].parse()?, 256)?)
    } else {
        None
    };
    let clock = SystemMonotonicClock::new();
    let mut client = StdMmsClient::connect(
        address,
        common::context(&clock),
        initiator()?,
        ClientConnectOptions::default(),
    )?;
    if !matches!(next(&mut client, &clock)?, MmsClientEvent::Associated) {
        return Err("expected association".into());
    }
    let outcome = {
        let mut scan = ModelDiscovery::new(
            &mut client,
            DiscoveryLimits {
                page: openiec61850_mms::services::NameListLimits::default(),
                ..DiscoveryLimits::default()
            },
            TIMEOUT_MS,
        )?;
        loop {
            match scan.poll(common::context(&clock), clock.now_ms()) {
                Ok(DiscoveryEvent::Progress) => {}
                Ok(DiscoveryEvent::WouldBlock) => common::idle(),
                Ok(DiscoveryEvent::Complete(model)) => break Ok(model),
                Ok(DiscoveryEvent::InformationReport(_)) => return Err("unexpected report".into()),
                Err(error) => break Err(error),
            }
        }
    };
    if client.state() == MmsClientState::Ready {
        client.close(TIMEOUT_MS)?;
        if !matches!(next(&mut client, &clock)?, MmsClientEvent::Closed) {
            return Err("expected release and EOF".into());
        }
        println!("ASSOCIATION RELEASED: TCP EOF");
    }
    let model = outcome?;
    let mut count = 0;
    for domain in model.domains() {
        println!("DOMAIN {}", String::from_utf8_lossy(domain.name()));
        for variable in domain.variables() {
            count += 1;
            println!(
                "VARIABLE {} / {}: {:?}",
                String::from_utf8_lossy(domain.name()),
                String::from_utf8_lossy(variable.name()),
                variable.attributes().description
            );
        }
    }
    if let Some(reference) = reference {
        let description = model
            .resolve_reference(&reference)
            .ok_or("reference/FC absent from discovered model")?;
        println!(
            "RESOLVED {} / {}: {description:?}",
            reference.domain(),
            reference.item()
        );
    }
    println!(
        "DISCOVERY COMPLETE: {} domains, {count} variables, no writes",
        model.domains().len()
    );
    Ok(())
}
