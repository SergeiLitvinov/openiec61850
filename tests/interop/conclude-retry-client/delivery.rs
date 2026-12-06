// SPDX-License-Identifier: MIT OR Apache-2.0
use iec61850_mms::mms::{
    client::BlockingMmsClient,
    pdu::{
        MmsData as V, ObjectName,
        information_report::{VariableAccessSpec, decode_information_report},
    },
};
use std::time::Duration;
const D: &str = "ILD0";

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
fn buffered(c: &mut BlockingMmsClient, n: u64) -> Vec<V> {
    let r = receive(c);
    assert!(
        matches!(r.get(3),Some(V::BinaryTime(t)) if t.len()==6),
        "{r:?}"
    );
    assert_eq!(
        r,
        [
            V::VisibleString("profile".into()),
            bits(6, &[0x7b, 0x80]),
            V::Unsigned(n - 1),
            r[3].clone(),
            V::VisibleString("ILD0/LLN0$set".into()),
            V::Boolean(false),
            V::OctetString(n.to_be_bytes().to_vec()),
            V::Unsigned(1),
            bits(7, &[128]),
            V::Boolean(n != 17 && n % 2 == 1),
            bits(2, &[if n == 17 { 4 } else { 64 }])
        ]
    );
    r
}
// Each retained entry has four 200-byte members. The negotiated limit
// splits them into two disjoint pairs with identical entry metadata.
fn segment(c: &mut BlockingMmsClient, n: u64, part: u8) -> u64 {
    let r = receive(c);
    let expected = [
        V::VisibleString("resegment".into()),
        bits(6, &[0x7b, 0xc0]),
        V::Unsigned(n - 1),
        V::BinaryTime(vec![0, 0, 0, n as u8, 0, 1]),
        V::VisibleString("ILD0/LLN0$set".into()),
        V::Boolean(false),
        V::OctetString(n.to_be_bytes().to_vec()),
        V::Unsigned(1),
        V::Unsigned(part.into()),
        V::Boolean(part == 0),
        bits(4, &[0xc0 >> (part * 2)]),
        V::OctetString(vec![part * 2; 200]),
        V::OctetString(vec![part * 2 + 1; 200]),
        bits(2, &[64]),
        bits(2, &[64]),
    ];
    assert_eq!(r.len(), expected.len());
    for (i, (actual, want)) in r.iter().zip(&expected).enumerate() {
        assert_eq!(actual, want, "entry {n} segment {part} field {i}");
    }
    let V::OctetString(id) = &r[6] else {
        unreachable!()
    };
    u64::from_be_bytes(id.as_slice().try_into().unwrap())
}

fn interrupted(port: u16, mode: &str) -> Result<(), Box<dyn std::error::Error>> {
    let builder = iec61850_mms::MmsClientBuilder::new().local_max_pdu_size(512);
    let mut c = BlockingMmsClient::from_builder(builder)?;
    c.connect("127.0.0.1", port)?;
    let enable = "LLN0$BR$b$RptEna";
    assert_eq!(c.read(D, enable)?, V::Boolean(false));
    if mode == "--cut-segment" {
        c.write(D, enable, V::Boolean(true))?;
        segment(&mut c, 1, 0);
        let complete = segment(&mut c, 1, 1);
        segment(&mut c, 2, 0);
        c.close_raw();
        println!("CHECKPOINT {complete}");
    } else {
        let cursor: u64 = mode.strip_prefix("--resume-segment=").unwrap().parse()?;
        assert_eq!(cursor, 1);
        c.write(
            D,
            "LLN0$BR$b$EntryID",
            V::OctetString(cursor.to_be_bytes().to_vec()),
        )?;
        c.write(D, enable, V::Boolean(true))?;
        segment(&mut c, 2, 0);
        segment(&mut c, 2, 1);
        assert!(
            c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(100))?
                .is_none()
        );
        c.close_raw();
        println!("INDEPENDENT INTERRUPTED REPLAY PASS");
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = std::env::args().nth(1).unwrap().parse()?;
    let mode = std::env::args().nth(2).unwrap();
    if mode != "--delivery" {
        return interrupted(port, &mode);
    }
    let mut history = Vec::new();
    let mut c = BlockingMmsClient::new()?;
    for phase in 0..2 {
        c.connect("127.0.0.1", port)?;
        for key in ["LLN0$RP$r$RptEna", "LLN0$BR$b$RptEna"] {
            assert_eq!(c.read(D, key)?, V::Boolean(false));
        }
        for key in ["LLN0$RP$r$Resv", "LLN0$RP$r$RptEna", "LLN0$RP$r$GI"] {
            c.write(D, key, V::Boolean(true))?;
        }
        assert_eq!(
            receive(&mut c),
            [
                V::VisibleString("live".into()),
                bits(6, &[0x10, 0]),
                bits(7, &[128]),
                V::Boolean(false),
                bits(2, &[4])
            ]
        );
        if phase == 0 {
            c.write(D, "LLN0$BR$b$RptEna", V::Boolean(true))?;
            for n in 1..=16 {
                history.push(buffered(&mut c, n));
            }
        } else {
            c.write(D, "LLN0$BR$b$EntryID", history[11][6].clone())?;
            c.write(D, "LLN0$BR$b$RptEna", V::Boolean(true))?;
            for n in 13..=16 {
                assert_eq!(buffered(&mut c, n), history[n as usize - 1]);
            }
            c.write(D, "LLN0$BR$b$GI", V::Boolean(true))?;
            buffered(&mut c, 17);
        }
        assert!(
            c.recv_unconfirmed_pdu_with_timeout(Duration::from_millis(100))?
                .is_none()
        );
        c.close_raw();
    }
    println!("REPORT DELIVERY PASS");
    Ok(())
}
