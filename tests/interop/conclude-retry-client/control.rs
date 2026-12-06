// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::{
    ClientError,
    mms::{
        client::BlockingMmsClient,
        pdu::{
            MmsData as V, ObjectName,
            information_report::{VariableAccessSpec, decode_information_report},
        },
    },
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
const D: &str = "LD0";
const OPER: &str = "CSWI1$CO$Pos$Oper";
const SELECT: &str = "CSWI1$CO$Pos$SBOw";
const CANCEL: &str = "CSWI1$CO$Pos$Cancel";
fn utc(ms: u64) -> V {
    let mut t = [0; 8];
    t[..4].copy_from_slice(&((ms / 1000) as u32).to_be_bytes());
    t[4..7].copy_from_slice(&((((ms % 1000) << 24) / 1000) as u32).to_be_bytes()[1..]);
    V::UtcTime(t)
}
mod control_lists;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let p = args[2].as_str();
    let mut c = BlockingMmsClient::new()?;
    let port = args[1].parse()?;
    if !p.starts_with("named") {
        c.connect("127.0.0.1", port)?;
    }
    let origin = V::Structure(vec![V::Integer(3), V::OctetString(b"peer".to_vec())]);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let mut fields = vec![
        V::Boolean(true),
        utc(0),
        origin,
        V::Unsigned(40),
        utc(now),
        V::Boolean(false),
        V::BitString {
            padding: 6,
            data: vec![0],
        },
    ];
    if p.starts_with("named") {
        let (_, runtime) = c.into_parts();
        return runtime.block_on(control_lists::run(port, p, V::Structure(fields)));
    }
    if matches!(p, "sbo" | "scheduled-sbo") {
        assert!(matches!(c.read(D,"CSWI1$CO$Pos$SBO")?,V::VisibleString(s) if !s.is_empty()));
    }
    if matches!(
        p,
        "sbo-enhanced" | "scheduled-sbo-enhanced" | "mismatch" | "cancel"
    ) {
        c.write(D, SELECT, V::Structure(fields.clone()))?;
        if p == "cancel" {
            c.write(D, CANCEL, V::Structure(fields[..6].to_vec()))?;
            c.write(D, SELECT, V::Structure(fields.clone()))?;
        }
    }
    if p == "mismatch" {
        fields[0] = V::Boolean(false);
    }
    if p.starts_with("scheduled-") || p.starts_with("multiple") || p.starts_with("disconnect-") {
        fields[1] = utc(if p == "scheduled-invalid-activation" {
            now - 1000
        } else {
            now + 400
        });
    }
    let oper = V::Structure(fields.clone());
    let result = c.write(D, OPER, oper);
    let cause = match p {
        "mismatch" => Some(26),
        "operate-without-selection" => Some(18),
        "scheduled-invalid-activation" => Some(0),
        "reject" | "negative" | "multiple-negative" | "scheduled-fail" => Some(8),
        _ => None,
    };
    let refused = matches!(
        p,
        "reject"
            | "denied"
            | "mismatch"
            | "operate-without-selection"
            | "scheduled-invalid-activation"
    );
    if refused {
        let Err(ClientError::DataAccessError(e)) = result else {
            panic!("{p}: {result:?}")
        };
        assert_eq!(e, iec61850_mms::DataAccessError::ObjectAccessDenied, "{p}");
    } else {
        result?;
    }
    if p == "scheduled-cancel" {
        c.write(D, CANCEL, V::Structure(fields[..6].to_vec()))?;
    }
    let termination = !refused
        && !matches!(
            p,
            "direct" | "sbo" | "scheduled-direct" | "scheduled-sbo" | "scheduled-cancel"
        );
    if p.starts_with("disconnect-") {
        c.close_raw();
        println!("INDEPENDENT CONTROL {p} PASS");
        return Ok(());
    }
    if p.starts_with("multiple") {
        // Deliberately reuse origin and ctlNum. Only the object distinguishes the commands.
        let other = "CSWI2$CO$Pos$Oper";
        let mut immediate = fields.clone();
        immediate[0] = V::Boolean(false);
        immediate[1] = utc(0);
        c.write(D, other, V::Structure(immediate.clone()))?;
        notification(&mut c, other, immediate, None, true)?;
    }
    notification(&mut c, OPER, fields, cause, termination)?;
    let quiet = if p.starts_with("scheduled-") && !termination {
        550
    } else {
        100
    };
    if let Some(extra) = c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(quiet))? {
        panic!("{p} unexpected {:?}", decode_information_report(&extra));
    }
    c.close_raw();
    println!("INDEPENDENT CONTROL {p} PASS");
    Ok(())
}

fn notification(
    c: &mut BlockingMmsClient,
    target: &str,
    mut fields: Vec<V>,
    cause: Option<i64>,
    termination: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut names = vec![];
    let mut values = vec![];
    if let Some(code) = cause {
        names.push(ObjectName::VmdSpecific("LastApplError".into()));
        values.push(V::Structure(vec![
            V::VisibleString(format!("{D}/{target}")),
            V::Integer(1),
            fields[2].clone(),
            fields[3].clone(),
            V::Integer(code),
        ]));
    }
    if termination {
        names.push(ObjectName::DomainSpecific {
            domain_id: D.into(),
            item_id: target.into(),
        });
        if cause.is_none() {
            fields[1] = utc(0);
        }
        values.push(V::Structure(fields));
    }
    if !names.is_empty() {
        let raw = c
            .recv_unconfirmed_pdu_with_timeout(Duration::from_secs(2))?
            .expect("missing control notification");
        let report = decode_information_report(&raw)?;
        let VariableAccessSpec::ListOfVariable(actual) = report.variable_access_spec else {
            panic!("unexpected report")
        };
        assert_eq!(actual, names, "{target}");
        assert_eq!(report.list_of_access_result, values, "{target}");
    }
    Ok(())
}
