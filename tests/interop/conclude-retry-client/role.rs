// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::{
    ClientError,
    mms::{
        client::BlockingMmsClient,
        pdu::{
            AccessResult, AlternateAccess, DataAccessError::ObjectAccessDenied, ErrorClass,
            ListOfVariableEntry, MmsData::Boolean, ObjectName, TypeSpecification, WriteOutcome,
        },
    },
};

const LD: &str = "LD";
const PARENT: &str = "LLN0$SP$Cfg";
const LEAF: &str = "LLN0$SP$Cfg$setVal";
const SET: &str = "LLN0$set";

fn denied<T: std::fmt::Debug>(result: Result<T, ClientError>) {
    assert!(
        matches!(
            result,
            Err(ClientError::ServiceError {
                error_class: ErrorClass::Access(3),
                ..
            })
        ),
        "{result:?}"
    );
}

fn name(item: &str) -> ObjectName {
    ObjectName::DomainSpecific {
        domain_id: LD.into(),
        item_id: item.into(),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut c = BlockingMmsClient::new()?;
    c.connect("127.0.0.1", std::env::args().nth(1).unwrap().parse()?)?;
    let id = c.association_id();
    assert_ne!(id, 0);
    for phase in 0..4 {
        let allowed = phase == 0 || phase == 3;
        let parent = c.get_variable_access_attributes(LD, PARENT);
        let leaf = c.get_variable_access_attributes(LD, LEAF);
        let members = c.get_named_variable_list_attributes(LD, SET);
        if allowed {
            let TypeSpecification::Structure { components } = parent? else {
                panic!("expected structure")
            };
            assert_eq!(components.len(), 1);
            assert_eq!(components[0].name, "setVal");
            assert_eq!(components[0].type_spec, TypeSpecification::Boolean);
            assert_eq!(leaf?, TypeSpecification::Boolean);
            let list = members?;
            assert!(!list.mms_deletable);
            assert_eq!(
                list.list_of_variable,
                [ListOfVariableEntry {
                    name: name(LEAF),
                    alt_access: None
                }]
            );
        } else {
            denied(parent);
            denied(leaf);
            denied(members);
        }
        let expected = if allowed {
            AccessResult::Success(Boolean(phase != 0))
        } else {
            AccessResult::Failure(ObjectAccessDenied)
        };
        let selected = c.read_list(vec![ListOfVariableEntry {
            name: name(PARENT),
            alt_access: Some(AlternateAccess::component("setVal")?),
        }])?;
        assert_eq!(selected.as_slice(), std::slice::from_ref(&expected));
        let read = c.read_named_variable_list_values(LD, SET);
        if phase == 2 {
            denied(read)
        } else {
            assert_eq!(read?, [expected]);
        }
        let write = c.write(LD, LEAF, Boolean(phase == 0));
        if allowed {
            write?;
            assert_eq!(c.read(LD, LEAF)?, Boolean(phase == 0));
        } else {
            assert!(
                matches!(write, Err(ClientError::DataAccessError(ObjectAccessDenied))),
                "{write:?}"
            );
        }
        let write = c.write_named_variable_list_values(LD, SET, vec![Boolean(allowed)]);
        match phase {
            2 => denied(write),
            1 => assert_eq!(write?, [WriteOutcome::Failure(ObjectAccessDenied)]),
            _ => {
                assert_eq!(write?, [WriteOutcome::Success]);
                assert_eq!(c.read(LD, LEAF)?, Boolean(true));
            }
        }
        if phase < 3 {
            c.identify()?;
        }
        assert_eq!(c.association_id(), id);
    }
    println!("SCL role refresh and revocation PASS");
    Ok(())
}
