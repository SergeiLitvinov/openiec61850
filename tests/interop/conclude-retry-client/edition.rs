// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::{
    ClientError,
    mms::{
        client::BlockingMmsClient,
        pdu::{
            AccessResult, AlternateAccess, DataAccessError as E, ListOfVariableEntry, MmsData as V,
            ObjectClass, ObjectName, TypeSpecification as T,
        },
    },
};
const D: &str = "ILD0";

fn schema(br: bool, owner: bool, resv: bool) -> Vec<(&'static str, T)> {
    let text = || T::VisibleString { max_chars: -129 };
    let uint = |width_bits| T::Unsigned { width_bits };
    let mut fields = vec![("RptID", text()), ("RptEna", T::Boolean)];
    if !br {
        fields.push(("Resv", T::Boolean));
    }
    fields.extend([
        ("DatSet", text()),
        ("ConfRev", uint(32)),
        ("OptFlds", T::BitString { bits: -10 }),
        ("BufTm", uint(32)),
        ("SqNum", uint(if br { 16 } else { 8 })),
        ("TrgOps", T::BitString { bits: -6 }),
        ("IntgPd", uint(32)),
        ("GI", T::Boolean),
    ]);
    if br {
        fields.extend([
            ("PurgeBuf", T::Boolean),
            ("EntryID", T::OctetString { max_octets: 8 }),
            (
                "TimeofEntry",
                T::BinaryTime {
                    use_long_form: true,
                },
            ),
        ]);
        if resv {
            fields.push(("ResvTms", T::Integer { width_bits: 16 }));
        }
    }
    if owner {
        fields.push(("Owner", T::OctetString { max_octets: -64 }));
    }
    fields
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let mut c = BlockingMmsClient::new()?;
    c.connect("127.0.0.1", args[1].parse()?)?;
    let id = c.association_id();
    assert_ne!(id, 0);
    let mode = args[2].as_str();
    let indexed = mode.starts_with("--indexed");
    let (names, more) = c.get_name_list(ObjectClass::NamedVariable, Some(D), None)?;
    assert!(!more);
    for (root, br) in [("LLN0$RP$r", false), ("LLN0$BR$b", true)] {
        let (owner, resv) = match mode {
            "--default-schema" => (br, br),
            "--indexed-1" => (false, false),
            "--indexed-2" => (true, true),
            _ => {
                let flags = mode.strip_prefix("--edition-").unwrap();
                (flags.starts_with('1'), flags.ends_with('1'))
            }
        };
        if indexed {
            assert!(
                !names
                    .iter()
                    .any(|n| n == root || n.starts_with(&format!("{root}$")))
            );
        }
        for suffix in if indexed {
            &["01", "02"][..]
        } else {
            &[""][..]
        } {
            let base = format!("{root}{suffix}");
            let fields = schema(br, owner, resv);
            let T::Structure { components } = c.get_variable_access_attributes(D, &base)? else {
                panic!("schema")
            };
            let V::Structure(values) = c.read(D, &base)? else {
                panic!("aggregate")
            };
            assert_eq!(components.len(), fields.len());
            assert_eq!(values.len(), fields.len());
            assert_eq!(names.iter().filter(|n| *n == &base).count(), 1);
            let extras: &[&str] = match (mode, br) {
                ("--default-schema", true) => &["Resv", "BufOvfl"],
                ("--default-schema", false) => &["PurgeBuf", "BufOvfl"],
                _ => &[],
            };
            for key in extras {
                let leaf = format!("{base}${key}");
                assert_eq!(names.iter().filter(|n| *n == &leaf).count(), 1);
            }
            assert_eq!(
                names
                    .iter()
                    .filter(|n| n.starts_with(&format!("{base}$")))
                    .count(),
                fields.len() + extras.len()
            );
            for (i, (key, ty)) in fields.iter().enumerate() {
                let leaf = format!("{base}${key}");
                assert_eq!(names.iter().filter(|n| *n == &leaf).count(), 1);
                assert_eq!(components[i].name, *key);
                assert_eq!(&components[i].type_spec, ty);
                assert_eq!(&c.get_variable_access_attributes(D, &leaf)?, ty);
                assert_eq!(c.read(D, &leaf)?, values[i]);
                let chosen = c.read_list(vec![ListOfVariableEntry {
                    name: ObjectName::DomainSpecific {
                        domain_id: D.into(),
                        item_id: base.clone(),
                    },
                    alt_access: Some(AlternateAccess::component(*key)?),
                }])?;
                assert_eq!(chosen, [AccessResult::Success(values[i].clone())]);
                if indexed {
                    match *key {
                        "ConfRev" => assert_eq!(values[i], V::Unsigned(if br { 9 } else { 5 })),
                        "DatSet" => assert_eq!(values[i], V::VisibleString("ILD0/LLN0$set".into())),
                        "TrgOps" => assert_eq!(
                            values[i],
                            V::BitString {
                                padding: 2,
                                data: vec![if owner { 0x44 } else { 0x40 }]
                            }
                        ),
                        "OptFlds" => assert_eq!(
                            values[i],
                            V::BitString {
                                padding: 6,
                                data: vec![if br && owner { 2 } else { 0 }, 0]
                            }
                        ),
                        _ => (),
                    }
                }
            }
            if mode.starts_with("--edition-") {
                if !br {
                    c.write(D, &format!("{base}$Resv"), V::Boolean(true))?;
                }
                let timer = format!("{base}$BufTm");
                c.write(D, &timer, V::Unsigned(37))?;
                let before = c.read(D, &base)?;
                for (key, value, error) in [
                    ("BufTm", V::Boolean(true), E::TypeInconsistent),
                    ("ConfRev", V::Unsigned(1), E::ObjectAccessDenied),
                    ("BufOvfl", V::Boolean(true), E::ObjectNonExistent),
                ] {
                    let result = c.write(D, &format!("{base}${key}"), value);
                    assert!(
                        matches!(result,Err(ClientError::DataAccessError(e)) if e==error),
                        "{key}: {result:?}"
                    );
                }
                assert_eq!(c.read(D, &timer)?, V::Unsigned(37));
                assert_eq!(c.read(D, &base)?, before);
            }
            assert_eq!(c.association_id(), id);
        }
    }
    println!("INDEPENDENT REPORT EDITION PASS");
    Ok(())
}
