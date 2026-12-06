// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::{
    ClientError, ErrorClass,
    mms::{
        client::BlockingMmsClient,
        pdu::{MmsData, read_journal::ReadJournalRequest as Q},
    },
};
const BASE: u64 = 1_700_000_000_000;
const D: &str = "ILD0";
const OTHER: &str = "LLN0$other";
const LOG: &str = "LLN0$log";
fn page(c: &mut BlockingMmsClient, q: Q, ids: &[u64], more: bool) -> Option<(u64, [u8; 8])> {
    let other = q.item_id == OTHER;
    let r = c.read_journal(&q).unwrap();
    assert_eq!(r.more_follows.unwrap_or(false), more);
    assert_eq!(r.entries.len(), ids.len());
    for (row, &id) in r.entries.iter().zip(ids) {
        assert_eq!(row.entry_id, id.to_be_bytes());
        assert_eq!(
            row.occurence_time_ms,
            BASE + match id {
                1 => 0,
                5 => 2,
                _ => 1,
            }
        );
        assert_eq!(row.variables.len(), 1);
        assert_eq!(
            row.variables[0].data_ref,
            if other { "otherSample" } else { "sample" }
        );
        assert_eq!(
            row.variables[0].value,
            MmsData::Unsigned(id + if other { 100 } else { 0 })
        );
    }
    r.entries.last().map(|r| (r.occurence_time_ms, r.entry_id))
}
fn failure(c: &mut BlockingMmsClient, q: Q, expected: u8) {
    let result = c.read_journal(&q);
    assert!(
        matches!(result,Err(ClientError::ServiceError{error_class:ErrorClass::Access(code),..}) if code==expected),
        "{result:?}"
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut c = BlockingMmsClient::new()?;
    c.connect("127.0.0.1", std::env::args().nth(1).unwrap().parse()?)?;
    let id = c.association_id();
    let range = |lo: u64, hi: u64| Q::time_range(D, LOG, BASE + lo, BASE + hi);
    let after = |(t, i)| Q::start_after(D, LOG, t, i);
    let last = page(&mut c, range(0, 2), &[1, 2], true).unwrap();
    let shared = page(
        &mut c,
        Q::time_range(D, OTHER, BASE, BASE + 2),
        &[1, 2],
        true,
    )
    .unwrap();
    assert_eq!(shared, last);
    for (log, code) in [
        ("LLN0$private", 3),
        ("LLN0$restricted", 3),
        ("LLN0$missing", 2),
    ] {
        failure(&mut c, Q::time_range(D, log, BASE, BASE + 2), code);
        failure(&mut c, Q::start_after(D, log, last.0, last.1), code);
    }
    let other_after = |(t, i)| Q::start_after(D, OTHER, t, i);
    let end = page(&mut c, other_after(last), &[3, 4], false).unwrap();
    page(&mut c, other_after(end), &[], false);
    for bad in [(last.0 + 1, last.1), (last.0, 99u64.to_be_bytes())] {
        failure(&mut c, after(bad), 2);
    }
    let last = page(&mut c, after(shared), &[3, 4], true).unwrap();
    let last = page(&mut c, after(last), &[5], false).unwrap();
    failure(&mut c, other_after(last), 2);
    page(&mut c, after(last), &[], false);
    page(&mut c, range(0, 0), &[1], false);
    page(&mut c, range(1, 1), &[2, 3], true);
    page(&mut c, range(2, 2), &[5], false);
    page(&mut c, range(3, 4), &[], false);
    assert_eq!(id, c.association_id());
    println!("JOURNAL PAGES PASS");
    Ok(())
}
