// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::mms::{
    client::BlockingMmsClient,
    pdu::{
        MmsData as V, ObjectName,
        information_report::{VariableAccessSpec, decode_information_report},
    },
};
use std::time::Duration;
const D: &str = "GRID";

fn receive(c: &mut BlockingMmsClient) -> Vec<V> {
    let pdu = c
        .recv_unconfirmed_pdu_with_timeout(Duration::from_secs(3))
        .unwrap()
        .expect("missing report");
    let r = decode_information_report(&pdu).unwrap();
    assert!(
        matches!(r.variable_access_spec,VariableAccessSpec::VariableListName(ObjectName::VmdSpecific(n)) if n=="RPT")
    );
    r.list_of_access_result
}
fn bits(padding: u8, data: &[u8]) -> V {
    V::BitString {
        padding,
        data: data.to_vec(),
    }
}

use V::{Boolean as B, Integer as I, Unsigned as U};
use iec61850_mms::{
    ClientError,
    mms::pdu::{AccessResult, ErrorClass, read_journal::ReadJournalRequest as Q},
};
type C = BlockingMmsClient;
const ACT: &str = "LLN0$SP$SGCB$ActSG";
const BASE: u64 = 441763200000;
fn journal(c: &mut C, second: bool, history: bool) {
    let log = if second { "secondlog" } else { "firstlog" };
    let mut page = c
        .read_journal(&Q::time_range("LD", log, BASE, BASE + 1000))
        .unwrap();
    let paged = second && history;
    assert_eq!(page.more_follows.unwrap_or(false), paged);
    if paged {
        assert_eq!(page.entries.len(), 2);
        let last = page.entries.last().unwrap();
        let next = c
            .read_journal(&Q::start_after(
                "LD",
                log,
                last.occurence_time_ms,
                last.entry_id,
            ))
            .unwrap();
        assert!(!next.more_follows.unwrap_or(false));
        page.entries.extend(next.entries);
    }
    assert_eq!(page.entries.len(), if second && !history { 2 } else { 4 });
    for (n, row) in page.entries.iter().enumerate() {
        let b = n >= 2;
        assert_eq!(
            row.entry_id.as_slice(),
            format!("000000{}{}", if b { 'B' } else { 'A' }, n % 2).as_bytes()
        );
        assert_eq!(row.occurence_time_ms, BASE + u64::from(b));
        let mut expected = if b {
            vec![
                ("value", I(if second { 110 } else { 130 })),
                ("other", I(if second { 210 } else { 230 })),
            ]
        } else {
            vec![("value", I(if second { 11 } else { 22 }))]
        };
        expected.extend([
            (
                "active",
                U(if second {
                    1
                } else if b {
                    3
                } else {
                    2
                }),
            ),
            ("utc", V::UtcTime([1, 2, 3, 4, 5, 6, 7, 96])),
        ]);
        assert_eq!(row.variables.len(), expected.len());
        for (field, (tag, v)) in row.variables.iter().zip(expected) {
            assert_eq!(field.data_ref, tag);
            assert_eq!(field.value, v);
        }
    }
}
fn reports(c: &mut C, counts: &mut [usize; 2], goal: [usize; 2], history: bool, changed: bool) {
    while *counts != goal {
        let r = receive(c);
        let b = r[0] == V::VisibleString("buffered".into());
        let i = usize::from(b);
        let n = counts[i];
        assert!(n < goal[i]);
        let mut expected = vec![
            V::VisibleString(if b { "buffered" } else { "unbuffered" }.into()),
            bits(6, &[if b { 0x53 } else { 0x50 }, 0]),
            U((n - usize::from(history && b && n > 0)) as u64),
        ];
        if b {
            expected.extend([
                B(false),
                V::OctetString((1 + n as u64).to_be_bytes().to_vec()),
            ]);
        }
        let slot = (n % 2) ^ usize::from(changed && b && n >= 2);
        expected.extend([
            bits(6, &[128 >> slot]),
            I([22, 230, 11, 210][n]),
            bits(2, &[if b { 16 } else { 64 }]),
        ]);
        assert_eq!(r, expected);
        counts[i] += 1;
    }
}
fn rcb(c: &mut C, b: bool, k: &str, v: V) {
    c.write(
        D,
        &format!("LLN0${}${k}", if b { "BR$b" } else { "RP$r" }),
        v,
    )
    .unwrap();
}
fn settings(c: &mut C, a: i64, b: i64) {
    assert_eq!(c.read("A", "LLN0$SG$Setting$setVal").unwrap(), I(a));
    assert_eq!(c.read("B", "LLN0$SG$Other$setVal").unwrap(), I(b));
}
fn main() {
    let profile = std::env::var("OPENIEC_EVENT_OBSERVER").unwrap();
    let history = profile != "setting_events";
    let changed = profile == "reengineered_setting_history";
    let port = std::env::args().nth(1).unwrap().parse().unwrap();
    let mut counts = [0; 2];
    for cycle in 0..2 {
        let mut c = C::new().unwrap();
        c.connect("127.0.0.1", port).unwrap();
        if cycle == 0 {
            for b in [false, true] {
                if !b {
                    rcb(&mut c, b, "Resv", B(true));
                } else if history {
                    rcb(&mut c, b, "ResvTms", I(60));
                } else {
                    for on in [true, false] {
                        rcb(&mut c, b, "RptEna", B(on));
                    }
                }
                for key in ["IntgPd", "BufTm"] {
                    rcb(&mut c, b, key, U(0));
                }
                rcb(&mut c, b, "RptEna", B(true));
            }
        } else {
            if changed {
                assert_eq!(c.read(D, "LLN0$BR$b$ConfRev").unwrap(), U(22));
                assert_eq!(
                    c.read_named_variable_list_values(D, "LLN0$values").unwrap(),
                    [AccessResult::Success(I(230)), AccessResult::Success(I(22))]
                );
            }
            settings(&mut c, 22, 230);
            let err = c.write("A", ACT, U(1)).unwrap_err();
            assert!(
                matches!(
                    err,
                    ClientError::DataAccessError(_)
                        | ClientError::ServiceError {
                            error_class: ErrorClass::Access(3),
                            ..
                        }
                ),
                "{err:?}"
            );
            settings(&mut c, 22, 230);
            journal(&mut c, false, history);
        }
        for block in ["first", "second"] {
            let key = format!("LLN0$LG${block}$LogEna");
            if cycle == 1 {
                c.write("LD", &key, B(false)).unwrap();
                c.write(
                    "LD",
                    &format!("LLN0$LG${block}$LogRef"),
                    V::VisibleString("LD/secondlog".into()),
                )
                .unwrap();
            }
            c.write("LD", &key, B(true)).unwrap();
        }
        if cycle == 0 {
            c.write("A", ACT, U(2)).unwrap();
            reports(&mut c, &mut counts, [1, 1], history, changed);
            c.write("B", ACT, U(3)).unwrap();
            reports(
                &mut c,
                &mut counts,
                [2, if history { 1 } else { 2 }],
                history,
                changed,
            );
            settings(&mut c, 22, 230);
            journal(&mut c, false, history);
            rcb(&mut c, false, "RptEna", B(false));
            if !history {
                rcb(&mut c, true, "RptEna", B(false));
            }
        } else {
            c.write("A", ACT, U(1)).unwrap();
            if history {
                c.write("B", ACT, U(1)).unwrap();
            }
            settings(&mut c, 11, if history { 210 } else { 230 });
            journal(&mut c, false, history);
            journal(&mut c, true, history);
            if history {
                rcb(&mut c, true, "ResvTms", I(60));
                rcb(
                    &mut c,
                    true,
                    "EntryID",
                    V::OctetString(1u64.to_be_bytes().to_vec()),
                );
                rcb(&mut c, true, "RptEna", B(true));
                reports(&mut c, &mut counts, [2, 4], history, changed);
            }
        }
        assert!(
            c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(50))
                .unwrap()
                .is_none()
        );
        c.close_raw();
    }
    println!(
        "INDEPENDENT EVENTS PASS {} {}",
        profile,
        std::env::args().nth(2).unwrap()
    );
}
