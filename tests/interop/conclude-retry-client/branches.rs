// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{D, LIST, LIVE, OVERLAP, V, sync};
use iec61850_mms::mms::{
    client::MmsConnection,
    pdu::{
        AccessResult, ErrorClass, MmsPdu, ObjectName, ReadRequest, WriteOutcome, WriteRequest,
        decode_confirmed_error_pdu, decode_confirmed_read_response,
        decode_confirmed_write_response, encode_confirmed_read_request,
        encode_confirmed_write_request,
    },
};

// The peer's typed AlternateAccess accepts one selector. Author only the
// DefineNamedVariableList fixture here, before handing it to the peer.
fn tlv(tag: u8, data: &[u8]) -> Vec<u8> {
    assert!(data.len() < 128);
    [&[tag, data.len() as u8][..], data].concat()
}
fn name(item: &str) -> Vec<u8> {
    tlv(
        0xa1,
        &[tlv(0x1a, D.as_bytes()), tlv(0x1a, item.as_bytes())].concat(),
    )
}
fn definition(id: u8, list: &str, item: &str, last: Option<u8>) -> Vec<u8> {
    let mut member = tlv(0xa0, &name(item));
    if let Some(index) = last {
        let branch = |label: &str, n: u8| {
            tlv(
                0xa5,
                &[tlv(0x80, label.as_bytes()), tlv(0x82, &[n])].concat(),
            )
        };
        member.extend(tlv(
            0xa5,
            &[branch("last", 2), branch("first", index)].concat(),
        ));
    }
    let service = tlv(0xab, &[name(list), tlv(0xa0, &tlv(0x30, &member))].concat());
    tlv(0xa0, &[tlv(2, &[id]), service].concat())
}
async fn exchange(c: &mut MmsConnection, id: u8, bytes: &[u8]) -> Vec<u8> {
    c.send_mms_pdu(&MmsPdu::decode(bytes).unwrap())
        .await
        .unwrap();
    let mut buf = Default::default();
    c.recv_confirmed_response(id.into())
        .await
        .unwrap()
        .encode(&mut buf);
    buf.to_vec()
}
fn denied(bytes: &[u8], id: u8) {
    let (got, err) = decode_confirmed_error_pdu(bytes).unwrap();
    assert_eq!(got, u32::from(id));
    assert_eq!(err.error_class, ErrorClass::Access(3));
}
fn list(item: &str) -> ObjectName {
    ObjectName::DomainSpecific {
        domain_id: D.into(),
        item_id: item.into(),
    }
}
async fn read(c: &mut MmsConnection, id: u8, req: ReadRequest, expected: V) {
    let mut buf = Default::default();
    encode_confirmed_read_request(id.into(), &req, &mut buf);
    let (got, r) = decode_confirmed_read_response(&exchange(c, id, &buf).await).unwrap();
    assert_eq!(got, u32::from(id));
    assert_eq!(r.list_of_access_result, [AccessResult::Success(expected)]);
}
async fn write(c: &mut MmsConnection, id: u8, set: &str, value: V, allowed: bool) {
    let mut buf = Default::default();
    encode_confirmed_write_request(
        id.into(),
        &WriteRequest::named_list(list(set), vec![value]),
        &mut buf,
    );
    let response = exchange(c, id, &buf).await;
    if allowed {
        let (got, r) = decode_confirmed_write_response(&response).unwrap();
        assert_eq!(got, u32::from(id));
        assert_eq!(r.outcomes, [WriteOutcome::Success]);
    } else {
        denied(&response, id)
    }
}
pub async fn run(port: u16) {
    let enabled = !std::env::args().any(|arg| arg == "--default-selection");
    let mut c = MmsConnection::new();
    c.connect("127.0.0.1", port).await.unwrap();
    let association = c.association_id();
    for (id, set, item, index) in [
        (1, "LLN0$set", "GGIO1$ST$value", None),
        (2, LIST, LIVE, Some(0)),
        (3, OVERLAP, LIVE, Some(2)),
    ] {
        let response = exchange(&mut c, id, &definition(id, set, item, index)).await;
        if enabled || index.is_none() {
            assert_eq!(response, [0xa1, 5, 2, 1, id, 0x8b, 0]);
        } else {
            denied(&response, id);
        }
    }
    let array = |a, b| V::Array(vec![V::Integer(a), V::Integer(2), V::Integer(b)]);
    let pair = |a, b| V::Structure(vec![V::Integer(b), V::Integer(a)]);
    let whole = || ReadRequest::single_domain(D, LIVE);
    for phase in 1..=4u8 {
        let id = 10 * phase;
        read(&mut c, id, whole(), array(1, 3)).await;
        if enabled {
            let a = 10 + i64::from(phase);
            let b = 30 + i64::from(phase);
            write(&mut c, id + 1, LIST, pair(a, b), phase != 2).await;
            let (a, b) = if phase == 2 { (1, 3) } else { (a, b) };
            read(&mut c, id + 2, whole(), array(a, b)).await;
            write(&mut c, id + 3, OVERLAP, pair(91, 90), false).await;
            read(&mut c, id + 4, whole(), array(a, b)).await;
            read(
                &mut c,
                id + 5,
                ReadRequest::named_list(list(LIST), false),
                pair(a, b),
            )
            .await;
        }
        assert_eq!(c.association_id(), association);
        sync(format!("CLIENT BRANCH {phase} PASS"));
    }
    println!("INDEPENDENT BRANCH PUBLICATION PASS connections=1 phases=4");
}
