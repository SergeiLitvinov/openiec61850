//! Original local buffered field/polling regressions; not normative acceptance.
use super::*;
use crate::ied::{
    IedClient,
    blocking::IedError,
    brcb::{BrcbAttribute as A, BrcbReference, BrcbValue as V},
};
use crate::runner::{OwnedData, ReadResult};

#[test]
fn buffered_value_widths_and_write_permissions() {
    for (attribute, value) in [
        (A::SequenceNumber, OwnedData::Unsigned(65536)),
        (A::SequenceNumber, OwnedData::Integer(1)),
        (A::EntryId, OwnedData::OctetString(vec![0; 7])),
        (A::TimeOfEntry, OwnedData::BinaryTime(vec![0; 4])),
        (A::ReservationTime, OwnedData::Integer(-2)),
        (A::ReservationTime, OwnedData::Integer(32768)),
        (A::Owner, OwnedData::OctetString(vec![0; 65])),
        (
            A::Common(crate::client::rcb::UrcbAttribute::Reserved),
            OwnedData::Boolean(false),
        ),
    ] {
        assert!(V::from_data(attribute, value).is_err());
    }
    for value in [
        V::SequenceNumber(65535),
        V::TimeOfEntry([0; 6]),
        V::Owner(vec![]),
        V::ReservationTime(-2),
    ] {
        assert!(value.as_write().is_err());
    }
    for value in [
        V::SequenceNumber(65535),
        V::EntryId([9; 8]),
        V::TimeOfEntry([8; 6]),
        V::PurgeBuffer(false),
        V::ReservationTime(-1),
        V::ReservationTime(32767),
        V::Owner(vec![7; 64]),
    ] {
        assert_eq!(
            V::from_data(value.attribute(), value.to_data()).unwrap(),
            value
        );
    }
}

#[test]
fn buffered_queue_maps_br_and_preserves_pending_request_and_ids() {
    let (client, mut server, stats) = pair();
    let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
    let reference = BrcbReference::new("LD0", "LLN0", "Events01").unwrap();
    let writes = stats.writes.get();
    assert!(matches!(
        client.begin_brcb_write(&reference, &V::SequenceNumber(1), 70),
        Err(IedError::Invalid(_))
    ));
    assert!(
        client
            .begin_brcb_read(
                &reference,
                A::Common(crate::client::rcb::UrcbAttribute::SequenceNumber),
                70
            )
            .is_err()
    );
    let id = client.begin_brcb_read(&reference, A::EntryId, 70).unwrap();
    assert_eq!(id, 1);
    assert_eq!(stats.writes.get(), writes); // begin does not call the stream
    assert!(matches!(
        client.begin_brcb_write(&reference, &V::PurgeBuffer(true), 70),
        Err(IedError::Client(MmsClientError::Busy))
    ));
    let wire = request(client.mms_mut(), &mut server);
    let (wire_id, read) = decode_read_request(&wire).unwrap();
    assert_eq!(wire_id, id);
    assert_eq!(
        read.variables,
        VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$BR$Events01$EntryID",
        }])
    );
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&read_response(
            id,
            vec![AccessResult::Success(Data::OctetString(&[3; 8]))],
        ))
        .unwrap();
    let MmsClientEvent::Read { invoke_id, results } = next(client.mms_mut(), &mut server).unwrap()
    else {
        panic!("read completion")
    };
    assert_eq!(invoke_id, id);
    let ReadResult::Success(value) = results.into_iter().next().unwrap() else {
        panic!("value")
    };
    assert_eq!(V::from_data(A::EntryId, value).unwrap(), V::EntryId([3; 8]));
    let id = client
        .begin_brcb_write(&reference, &V::ReservationTime(-1), 70)
        .unwrap();
    let wire = request(client.mms_mut(), &mut server);
    let (wire_id, write) = decode_write_request(&wire).unwrap();
    assert_eq!(wire_id, id);
    assert_eq!(write.values, vec![Data::Integer(-1)]);
    assert_eq!(
        write.variables,
        VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$BR$Events01$ResvTms",
        }])
    );
}

#[test]
fn buffered_requests_honor_application_identifier_budget_before_io() {
    let (client, _, stats) = pair();
    let mut client = IedClient::from_mms(
        client,
        VariableAccessLimits {
            max_identifier_length: 8,
            ..VariableAccessLimits::default()
        },
    );
    let reference = BrcbReference::new("LD0", "LLN0", "Events01").unwrap();
    let writes = stats.writes.get();
    assert!(client.begin_brcb_read(&reference, A::EntryId, 70).is_err());
    assert!(
        client
            .begin_brcb_write(&reference, &V::PurgeBuffer(true), 70)
            .is_err()
    );
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(client.identify(70).unwrap(), 1);
}
