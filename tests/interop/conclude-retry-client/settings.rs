// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::{
    ClientError,
    mms::{client::BlockingMmsClient, pdu::MmsData as V},
};
const D: &str = "LD";
const EDIT: &str = "LLN0$SP$SGCB$EditSG";
const ACTIVE: &str = "LLN0$SP$SGCB$ActSG";
const SE: &str = "LLN0$SE$S$v";
const SG: &str = "LLN0$SG$S$v";

const CONFIRM: &str = "LLN0$SP$SGCB$CnfEdit";
fn draft(n: i64) -> V {
    V::Structure(vec![
        V::Integer(n),
        V::Array((7..=9).map(V::Unsigned).collect()),
    ])
}
fn denied<T: std::fmt::Debug>(result: Result<T, ClientError>) {
    use iec61850_mms::{DataAccessError, ErrorClass};
    assert!(
        matches!(
            result,
            Err(ClientError::ServiceError {
                error_class: ErrorClass::Access(3),
                ..
            }) | Err(ClientError::DataAccessError(
                DataAccessError::ObjectAccessDenied
            ))
        ),
        "{result:?}"
    );
}
fn outsider(c: &mut BlockingMmsClient) {
    denied(c.read_named_variable_list_values(D, "editing"));
    denied(c.write(D, SE, draft(99)));
    denied(c.write(D, CONFIRM, V::Boolean(true)));
    denied(c.write(D, EDIT, V::Unsigned(0)));
}
fn lifecycle(
    mut first: BlockingMmsClient,
    port: u16,
    profile: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let active = first.read(D, SG)?;
    first.write(D, EDIT, V::Unsigned(2))?;
    let initial = first.read(D, SE)?;
    assert!(matches!(&initial,V::Structure(a) if a.first()==Some(&V::Integer(20))));
    first.write(D, SE, draft(44))?;
    assert_eq!(first.read(D, SE)?, draft(44));
    if profile == "reconnect" {
        first.close_raw();
    }
    let mut second = BlockingMmsClient::new()?;
    second.connect("127.0.0.1", port)?;
    denied(second.read(D, SE));
    if profile != "reconnect" {
        denied(second.write(D, EDIT, V::Unsigned(2)));
    }
    match profile {
        "owners" => {
            outsider(&mut second);
            assert_eq!(first.read(D, SE)?, draft(44));
            first.close_raw();
        }
        "expiry" => std::thread::sleep(std::time::Duration::from_millis(1200)),
        "reconnect" => denied(second.read_named_variable_list_values(D, "editing")),
        _ => unreachable!(),
    }
    second.write(D, EDIT, V::Unsigned(2))?;
    assert_eq!(second.read(D, SE)?, initial);
    second.write(D, SE, draft(33))?;
    if profile == "expiry" {
        denied(first.read(D, SE));
        outsider(&mut first);
        first.close_raw();
    }
    assert_eq!(second.read(D, SE)?, draft(33));
    second.write(D, CONFIRM, V::Boolean(true))?;
    assert_eq!(second.read(D, EDIT)?, V::Unsigned(0));
    assert_eq!(second.read(D, SG)?, active);
    second.write(D, ACTIVE, V::Unsigned(2))?;
    assert_eq!(second.read(D, ACTIVE)?, V::Unsigned(2));
    assert_eq!(second.read(D, SG)?, draft(33));
    second.close_raw();
    println!("INDEPENDENT-SGCB {profile} PASS");
    Ok(())
}

mod groups;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let profile = args[2].as_str();
    if profile.starts_with("group-") {
        let (_, runtime) = BlockingMmsClient::new()?.into_parts();
        return runtime.block_on(groups::run(args[1].parse()?, profile));
    }
    let mut c = BlockingMmsClient::new()?;
    c.connect("127.0.0.1", args[1].parse()?)?;
    let id = c.association_id();
    assert_ne!(id, 0);
    assert_eq!(c.read(D, "LLN0$SP$SGCB$NumOfSG")?, V::Unsigned(2));
    assert_eq!(c.read(D, ACTIVE)?, V::Unsigned(1));
    if matches!(profile, "owners" | "expiry" | "reconnect") {
        return lifecycle(c, args[1].parse()?, profile);
    }
    let original = c.read(D, SG)?;
    assert!(matches!(&original,V::Structure(a) if a.first()==Some(&V::Integer(10))));
    c.write(D, EDIT, V::Unsigned(2))?;
    assert_eq!(c.read(D, EDIT)?, V::Unsigned(2));
    let initial = c.read(D, SE)?;
    assert!(matches!(&initial,V::Structure(a) if a.first()==Some(&V::Integer(20))));
    let invalid = c.write(D, SE, V::Boolean(true));
    assert!(
        matches!(invalid, Err(ClientError::DataAccessError(_))),
        "{invalid:?}"
    );
    assert_eq!(c.read(D, SE)?, initial);
    let edited = draft(33);
    c.write(D, SE, edited.clone())?;
    assert_eq!(c.read(D, SE)?, edited);
    assert_eq!(c.read(D, SG)?, original);
    c.write(D, "LLN0$SP$SGCB$CnfEdit", V::Boolean(true))?;
    assert_eq!(c.read(D, EDIT)?, V::Unsigned(0));
    assert_eq!(c.read(D, SG)?, original);
    let result = c.write(D, ACTIVE, V::Unsigned(2));
    if matches!(profile, "application-refusal" | "history-pressure") {
        assert!(
            matches!(result, Err(ClientError::DataAccessError(_))),
            "{result:?}"
        );
        assert_eq!(c.read(D, ACTIVE)?, V::Unsigned(1));
        assert_eq!(c.read(D, SG)?, original);
    } else {
        result?;
        assert_eq!(c.read(D, ACTIVE)?, V::Unsigned(2));
        assert_eq!(c.read(D, SG)?, edited);
    }
    assert_eq!(c.read(D, EDIT)?, V::Unsigned(0));
    assert_eq!(c.association_id(), id);
    println!("INDEPENDENT-SGCB {profile} PASS");
    Ok(())
}
