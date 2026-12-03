//! URCB mapping and asynchronous lifecycle regressions; IEC 61850-8-1 Ed.2.1, PROVISIONAL.
use super::*;
use crate::BitString;
use crate::client::rcb::{
    RcbError, ReportOptions, TriggerOptions, UrcbAttribute as A, UrcbReference, UrcbValue as V,
};
use openiec61850_platform::OperationStop;

fn reference() -> UrcbReference {
    UrcbReference::new("LD0", "LLN0", "Events01").unwrap()
}
fn queue(server: &mut MmsConnection<Pipe>, bytes: &[u8]) {
    server
        .runner_mut()
        .queue_data::<std::io::Error>(bytes)
        .unwrap();
}

#[test]
fn urcb_reference_and_options_are_bounded_before_queueing() {
    for (domain, ln, name) in [
        ("", "LLN0", "r"),
        ("LD0", "LLN0$BR", "r"),
        ("LD0", "LLN0", "r.x"),
        ("LD0", "LLN0", "9r"),
        ("LD0", "LLN0", "é"),
    ] {
        assert_eq!(
            UrcbReference::new(domain, ln, name),
            Err(RcbError::InvalidReference)
        );
    }
    assert!(UrcbReference::new(&"D".repeat(64), "LLN0", &"r".repeat(48)).is_ok());
    assert!(UrcbReference::new(&"D".repeat(65), "LLN0", "r").is_err());
    assert!(UrcbReference::new("LD0", "LLN0", &"r".repeat(49)).is_err());
    assert!(ReportOptions::from_wire([0x80, 0]).is_err());
    assert!(ReportOptions::from_wire([0, 1]).is_err());
    assert!(TriggerOptions::from_wire(0x80).is_err());
    assert!(TriggerOptions::from_wire(1).is_err());
    assert_eq!(
        ReportOptions::from_wire([0x7f, 0xc0]).unwrap().wire_bytes(),
        [0x7f, 0xc0]
    );
    assert_eq!(TriggerOptions::from_wire(0x7c).unwrap().wire_byte(), 0x7c);
}

#[test]
fn urcb_reads_decode_all_attributes_and_own_results_after_close() {
    let (mut client, mut server, _) = pair();
    let cases = [
        (
            A::ReportId,
            Data::VisibleString(b"event"),
            V::ReportId("event".into()),
        ),
        (
            A::ReportEnabled,
            Data::Boolean(true),
            V::ReportEnabled(true),
        ),
        (A::Reserved, Data::Boolean(false), V::Reserved(false)),
        (
            A::DataSet,
            Data::VisibleString(b"LD0/LLN0$events"),
            V::DataSet("LD0/LLN0$events".into()),
        ),
        (
            A::ConfigurationRevision,
            Data::Unsigned(u64::from(u32::MAX)),
            V::ConfigurationRevision(u32::MAX),
        ),
        (
            A::OptionalFields,
            Data::BitString(BitString {
                unused_bits: 6,
                bytes: &[0x7f, 0xc0],
            }),
            V::OptionalFields(ReportOptions::from_wire([0x7f, 0xc0]).unwrap()),
        ),
        (A::BufferTime, Data::Unsigned(0), V::BufferTime(0)),
        (
            A::SequenceNumber,
            Data::Unsigned(255),
            V::SequenceNumber(255),
        ),
        (
            A::TriggerOptions,
            Data::BitString(BitString {
                unused_bits: 2,
                bytes: &[0x7c],
            }),
            V::TriggerOptions(TriggerOptions::from_wire(0x7c).unwrap()),
        ),
        (
            A::IntegrityPeriod,
            Data::Unsigned(u64::from(u32::MAX)),
            V::IntegrityPeriod(u32::MAX),
        ),
        (
            A::GeneralInterrogation,
            Data::Boolean(false),
            V::GeneralInterrogation(false),
        ),
    ];
    let mut held = Vec::new();
    for (attribute, data, expected) in &cases {
        let id = client.read_urcb(&reference(), *attribute, 70).unwrap();
        let wire = request(&mut client, &mut server);
        let (wire_id, req) = decode_read_request(&wire).unwrap();
        assert_eq!(wire_id, id);
        assert_eq!(
            req.variables,
            VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: format!("LLN0$RP$Events01${}", attribute.name()).as_bytes(),
            }])
        );
        queue(
            &mut server,
            &read_response(id, vec![AccessResult::Success(data.clone())]),
        );
        let MmsClientEvent::UrcbRead {
            invoke_id,
            attribute: actual,
            result,
        } = next(&mut client, &mut server).unwrap()
        else {
            panic!("typed read")
        };
        assert_eq!((invoke_id, actual), (id, *attribute));
        assert_eq!(result.as_ref().unwrap(), expected);
        held.push(result.unwrap());
    }
    close(&mut client, &mut server, false);
    assert_eq!(
        held,
        cases.into_iter().map(|(_, _, v)| v).collect::<Vec<_>>()
    );
}

#[test]
fn urcb_write_validation_preserves_id_and_peer_failures_preserve_connection() {
    let (mut client, mut server, stats) = pair();
    let invalid = [
        V::ConfigurationRevision(1),
        V::SequenceNumber(1),
        V::ReportId("x".repeat(130)),
        V::DataSet("bad\n".into()),
    ];
    let writes = stats.writes.get();
    for value in invalid {
        assert!(matches!(
            client.write_urcb(&reference(), &value, 70),
            Err(MmsClientError::ReportControl(_))
        ));
        assert_eq!(client.state(), MmsClientState::Ready);
    }
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(
        client
            .write_urcb(&reference(), &V::ReportEnabled(true), 70)
            .unwrap(),
        1
    );
    assert!(matches!(
        client.read_urcb(&reference(), A::ReportEnabled, 70),
        Err(MmsClientError::Busy)
    ));
    assert!(matches!(
        client.write_urcb(&reference(), &V::Reserved(true), 70),
        Err(MmsClientError::Busy)
    ));
    let wire = request(&mut client, &mut server);
    let (_, req) = decode_write_request(&wire).unwrap();
    assert_eq!(req.values, vec![Data::Boolean(true)]);
    assert_eq!(
        req.variables,
        VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$RP$Events01$RptEna"
        }])
    );
    let mut response = Vec::new();
    encode_write_response(1, &[WriteResult::Failure(3)], &mut response);
    queue(&mut server, &response);
    assert!(
        matches!(next(&mut client, &mut server).unwrap(), MmsClientEvent::Write { invoke_id: 1, results } if results == [WriteResult::Failure(3)])
    );
    assert_eq!(client.read_urcb(&reference(), A::Reserved, 70).unwrap(), 2);
    request(&mut client, &mut server);
    queue(
        &mut server,
        &read_response(2, vec![AccessResult::Failure(3)]),
    );
    assert!(matches!(
        next(&mut client, &mut server).unwrap(),
        MmsClientEvent::UrcbRead {
            invoke_id: 2,
            attribute: A::Reserved,
            result: Err(3)
        }
    ));
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.drops.get(), 0);
    // A maximum-length legal value remains writable after the rejected operations.
    assert_eq!(
        client
            .write_urcb(&reference(), &V::ReportId("x".repeat(129)), 70)
            .unwrap(),
        3
    );
    let wire = request(&mut client, &mut server);
    assert_eq!(
        decode_write_request(&wire).unwrap().1.values,
        [Data::VisibleString(&[b'x'; 129])]
    );
}

#[test]
fn urcb_malformed_types_widths_counts_and_ids_fail_closed() {
    let overlong = [b'x'; 130];
    let cases = [
        (A::ReportEnabled, Data::Unsigned(1)),
        (A::SequenceNumber, Data::Unsigned(256)),
        (
            A::ConfigurationRevision,
            Data::Unsigned(u64::from(u32::MAX) + 1),
        ),
        (A::BufferTime, Data::Integer(-1)),
        (A::IntegrityPeriod, Data::Unsigned(u64::MAX)),
        (A::ReportId, Data::VisibleString(&overlong)),
        (A::ReportId, Data::VisibleString(b"bad\n")),
        (
            A::OptionalFields,
            Data::BitString(BitString {
                unused_bits: 5,
                bytes: &[0, 0],
            }),
        ),
        (
            A::OptionalFields,
            Data::BitString(BitString {
                unused_bits: 6,
                bytes: &[0],
            }),
        ),
        (
            A::OptionalFields,
            Data::BitString(BitString {
                unused_bits: 6,
                bytes: &[0x80, 0],
            }),
        ),
        (
            A::TriggerOptions,
            Data::BitString(BitString {
                unused_bits: 2,
                bytes: &[0x80],
            }),
        ),
        (
            A::TriggerOptions,
            Data::BitString(BitString {
                unused_bits: 2,
                bytes: &[0, 0],
            }),
        ),
    ];
    for (attribute, data) in cases {
        let (mut client, mut server, stats) = pair();
        client.read_urcb(&reference(), attribute, 70).unwrap();
        request(&mut client, &mut server);
        // The encoder correctly rejects non-VisibleString characters. Mutate only
        // the value octet after encoding a legal control vector to exercise reception.
        let response = if data == Data::VisibleString(b"bad\n") {
            let mut bytes =
                read_response(1, vec![AccessResult::Success(Data::VisibleString(b"badx"))]);
            *bytes.last_mut().unwrap() = b'\n';
            bytes
        } else {
            read_response(1, vec![AccessResult::Success(data)])
        };
        queue(&mut server, &response);
        assert!(next(&mut client, &mut server).is_err());
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
    }
    for (id, count) in [(99, 1), (1, 0), (1, 2)] {
        let (mut client, mut server, stats) = pair();
        client
            .read_urcb(&reference(), A::ReportEnabled, 70)
            .unwrap();
        request(&mut client, &mut server);
        queue(
            &mut server,
            &read_response(id, vec![AccessResult::Success(Data::Boolean(true)); count]),
        );
        assert!(next(&mut client, &mut server).is_err());
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
    }
}

#[test]
fn urcb_reports_do_not_complete_pending_read_or_extend_deadline() {
    use crate::variable_access::information_report::InformationReportLimits;
    const REPORT: &[u8] = b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01";
    for timeout in [false, true] {
        let (mut client, mut server, _) = pair();
        client
            .enable_information_reports(InformationReportLimits::default())
            .unwrap();
        client
            .read_urcb(&reference(), A::ReportEnabled, 20)
            .unwrap();
        request(&mut client, &mut server);
        queue(&mut server, REPORT);
        assert!(matches!(
            next(&mut client, &mut server).unwrap(),
            MmsClientEvent::InformationReport(_)
        ));
        assert_eq!(client.state(), MmsClientState::Busy);
        if timeout {
            assert!(matches!(
                client.poll(context(), 20),
                Err(MmsClientError::RequestTimeout(1))
            ));
            assert_eq!(client.state(), MmsClientState::Failed);
        } else {
            queue(
                &mut server,
                &read_response(1, vec![AccessResult::Success(Data::Boolean(true))]),
            );
            assert!(matches!(
                next(&mut client, &mut server).unwrap(),
                MmsClientEvent::UrcbRead {
                    result: Ok(V::ReportEnabled(true)),
                    ..
                }
            ));
            assert_eq!(client.state(), MmsClientState::Ready);
        }
    }
}

#[test]
fn urcb_delivered_writes_are_never_replayed_on_timeout_or_cancel() {
    for cancel in [false, true] {
        let (mut client, mut server, stats) = pair();
        client
            .write_urcb(&reference(), &V::GeneralInterrogation(true), 20)
            .unwrap();
        let wire = request(&mut client, &mut server);
        assert_eq!(decode_write_request(&wire).unwrap().0, 1);
        let cancellation = CancellationToken::default();
        if cancel {
            cancellation.cancel();
        }
        let error = client
            .poll(OperationContext::new(1000, &Clock, &cancellation), 20)
            .unwrap_err();
        assert!(matches!(
            (cancel, error),
            (false, MmsClientError::RequestTimeout(1))
                | (true, MmsClientError::Stopped(OperationStop::Cancelled))
        ));
        assert_eq!(client.state(), MmsClientState::Failed);
        let writes = stats.writes.get();
        assert!(matches!(
            client.poll(context(), 21),
            Err(MmsClientError::AlreadyFailed)
        ));
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.drops.get(), 1);
    }
}

#[test]
fn urcb_all_writable_attributes_use_scalar_mapping() {
    let (mut client, mut server, _) = pair();
    let cases = [
        (
            V::ReportId("id".into()),
            "RptID",
            Data::VisibleString(b"id"),
        ),
        (V::ReportEnabled(false), "RptEna", Data::Boolean(false)),
        (V::Reserved(true), "Resv", Data::Boolean(true)),
        (
            V::DataSet("LD0/LLN0$events".into()),
            "DatSet",
            Data::VisibleString(b"LD0/LLN0$events"),
        ),
        (
            V::OptionalFields(ReportOptions::from_wire([0x7f, 0xc0]).unwrap()),
            "OptFlds",
            Data::BitString(BitString {
                unused_bits: 6,
                bytes: &[0x7f, 0xc0],
            }),
        ),
        (
            V::BufferTime(u32::MAX),
            "BufTm",
            Data::Unsigned(u64::from(u32::MAX)),
        ),
        (
            V::TriggerOptions(TriggerOptions::from_wire(0x7c).unwrap()),
            "TrgOps",
            Data::BitString(BitString {
                unused_bits: 2,
                bytes: &[0x7c],
            }),
        ),
        (V::IntegrityPeriod(0), "IntgPd", Data::Unsigned(0)),
        (V::GeneralInterrogation(true), "GI", Data::Boolean(true)),
    ];
    for (value, suffix, data) in cases {
        let id = client.write_urcb(&reference(), &value, 70).unwrap();
        let wire = request(&mut client, &mut server);
        let (wire_id, req) = decode_write_request(&wire).unwrap();
        assert_eq!(id, wire_id);
        assert_eq!(req.values, [data]);
        assert_eq!(
            req.variables,
            VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: format!("LLN0$RP$Events01${suffix}").as_bytes(),
            }])
        );
        let mut response = Vec::new();
        encode_write_response(id, &[WriteResult::Success], &mut response);
        queue(&mut server, &response);
        assert!(
            matches!(next(&mut client, &mut server).unwrap(), MmsClientEvent::Write { invoke_id, results } if invoke_id == id && results == [WriteResult::Success])
        );
    }
}
