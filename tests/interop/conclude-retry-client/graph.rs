// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::mms::{
    client::BlockingMmsClient,
    pdu::{AccessResult, ObjectClass, ObjectName},
};
use std::io::BufRead;
fn main() {
    let mut c = BlockingMmsClient::new().unwrap();
    let count: usize = std::env::args().nth(2).unwrap().parse().unwrap();
    c.connect(
        "127.0.0.1",
        std::env::args().nth(1).unwrap().parse().unwrap(),
    )
    .unwrap();
    let id = c.association_id();
    let mut previous = None;
    let mut commands = std::io::stdin().lock().lines();
    for phase in [0, 1, 2, 3, 6, 7, 8, 9, 4, 5] {
        assert_eq!(commands.next().unwrap().unwrap(), phase.to_string());
        if phase >= 6 {
            active(&mut c, phase);
            println!("OBSERVED {phase}");
            continue;
        }
        let changed = phase >= 2;
        let (mut domains, more) = c.get_name_list(ObjectClass::Domain, None, None).unwrap();
        assert!(!more);
        domains.sort();
        let mut settings = vec![];
        for suffix in ["A", "B"] {
            let renamed = format!("renamed_{suffix}");
            assert_eq!(domains.contains(&renamed), changed);
            assert_eq!(domains.iter().any(|d| d == suffix), !changed);
            let d = if changed { &renamed } else { suffix };
            settings.push(c.read(d, "LLN0$SG$Setting$setVal").unwrap());
        }
        let ctl = if changed {
            "PCSWI2$CF$Pos$ctlModel"
        } else {
            "PCSWI1$CF$Pos$ctlModel"
        };
        let control = c.read("GRID", ctl).unwrap();
        let set = if changed { "LLN0$next" } else { "LLN0$values" };
        let members = c
            .get_named_variable_list_attributes("GRID", set)
            .unwrap()
            .list_of_variable;
        assert_eq!(members.len(), if changed { count } else { 1 });
        let values = c.read_named_variable_list_values("GRID", set).unwrap();
        assert_eq!(values.len(), members.len());
        for ((m, v), suffix) in members
            .iter()
            .zip(&values)
            .zip(["stVal", "q", "fresh", "t"])
        {
            let item = format!("LLN0$ST$Mod${suffix}");
            assert_eq!(
                m.name,
                ObjectName::DomainSpecific {
                    domain_id: "GRID".into(),
                    item_id: item.clone()
                }
            );
            assert_eq!(*v, AccessResult::Success(c.read("GRID", &item).unwrap()));
        }
        let snapshot = (domains, settings, control, members, values);
        if phase == 1 || phase == 4 {
            assert_eq!(previous.as_ref(), Some(&snapshot));
        }
        previous = Some(snapshot);
        assert_eq!(c.association_id(), id);
        println!("OBSERVED {phase}");
    }
    assert!(commands.next().is_none());
}

use iec61850_mms::mms::pdu::{
    MmsData as V,
    information_report::{VariableAccessSpec, decode_information_report},
};
use std::time::Duration;
fn command() -> V {
    V::Structure(vec![
        V::Boolean(true),
        V::UtcTime([0; 8]),
        V::Structure(vec![V::Integer(3), V::OctetString(b"peer".to_vec())]),
        V::Unsigned(39),
        V::UtcTime([0, 0, 0, 0, 128, 0, 0, 0]),
        V::Boolean(false),
        V::BitString {
            padding: 6,
            data: vec![0],
        },
    ])
}
fn active(c: &mut BlockingMmsClient, phase: u8) {
    let d = "renamed_A";
    let edit = "LLN0$SP$SGCB$EditSG";
    let se = "LLN0$SE$Setting$setVal";
    let sg = "LLN0$SG$Setting$setVal";
    let oper = "PCSWI2$CO$Pos$Oper";
    let enable = "LLN0$BR$b$RptEna";
    match phase {
        6 => {
            c.write(d, edit, V::Unsigned(2)).unwrap();
            c.write(d, se, V::Integer(777)).unwrap();
            assert_eq!(c.read(d, se).unwrap(), V::Integer(777));
            c.write("GRID", "PCSWI2$CO$Pos$SBOw", command()).unwrap();
            c.write("GRID", oper, command()).unwrap();
        }
        7 => {
            c.write("GRID", "LLN0$BR$b$ResvTms", V::Integer(60))
                .unwrap();
            c.write(
                "GRID",
                "LLN0$BR$b$EntryID",
                V::OctetString(11u64.to_be_bytes().to_vec()),
            )
            .unwrap();
            c.write("GRID", enable, V::Boolean(true)).unwrap();
            assert!(
                c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(20))
                    .unwrap()
                    .is_none()
            );
        }
        8 => {
            for control in [true, false] {
                let p = c
                    .recv_unconfirmed_pdu_with_timeout(Duration::from_secs(3))
                    .unwrap()
                    .unwrap();
                let r = decode_information_report(&p).unwrap();
                let values = r.list_of_access_result;
                if control {
                    let VariableAccessSpec::ListOfVariable(names) = r.variable_access_spec else {
                        panic!("missing termination")
                    };
                    assert_eq!(
                        names,
                        [ObjectName::DomainSpecific {
                            domain_id: "GRID".into(),
                            item_id: oper.into()
                        }]
                    );
                    assert_eq!(values, [command()]);
                } else {
                    assert!(
                        matches!(r.variable_access_spec,VariableAccessSpec::VariableListName(ObjectName::VmdSpecific(n)) if n=="RPT")
                    );
                    assert!(
                        values.contains(&V::OctetString(12u64.to_be_bytes().to_vec()))
                            && values.contains(&V::Integer(3)),
                        "{values:?}"
                    );
                }
            }
            assert!(
                c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(100))
                    .unwrap()
                    .is_none()
            );
            c.write("GRID", enable, V::Boolean(false)).unwrap();
            // Retain the engineering owner and rewind for the subsequent replay test.
            c.write("GRID", "LLN0$BR$b$EntryID", V::OctetString(vec![0; 8]))
                .unwrap();
        }
        9 => {
            assert_eq!(c.read(d, edit).unwrap(), V::Unsigned(2));
            assert_eq!(c.read(d, se).unwrap(), V::Integer(777));
            assert_eq!(c.read(d, sg).unwrap(), V::Integer(11));
            c.write(d, edit, V::Unsigned(0)).unwrap();
            assert_eq!(c.read(d, edit).unwrap(), V::Unsigned(0));
        }
        _ => unreachable!(),
    }
}
