use super::*;
use crate::variable_access::information_report::*;
// Fixed ASN.1 envelope: A3 Unconfirmed / A0 InformationReport / A1 VMD list / A0 results.
const VECTOR: &[u8] = &[
    0xa3, 0x12, 0xa0, 0x10, 0xa1, 0x08, 0x80, 0x06, b'e', b'v', b'e', b'n', b't', b's', 0xa0, 0x04,
    0x83, 0x01, 0x01, 0x00,
];

#[test]
fn event_debug_omits_mms_payloads() {
    use crate::client::ServiceResult;
    use crate::runner::{BorrowedMmsEvent, MmsEvent, OwnedData, ReadResult};

    let wire = report_wire();
    let report = OwnedInformationReport::decode(&wire, InformationReportLimits::default()).unwrap();
    assert_eq!(report.encoded(), wire);
    let event = MmsClientEvent::InformationReport(report);
    let debug = format!("{event:?}");
    assert!(debug.contains(&format!("encoded_len: {}", wire.len())));
    assert!(!debug.contains(&format!("{wire:?}")));

    let value = 9_876_543;
    let event = MmsClientEvent::Read {
        invoke_id: 12,
        results: vec![ReadResult::Success(OwnedData::Integer(value))],
    };
    let debug = format!("{event:#?}");
    assert!(debug.contains("invoke_id: 12"));
    assert!(debug.contains("result_count: 1"));
    assert!(!debug.contains(&value.to_string()));

    let bytes = [240, 241, 242];
    let event = MmsClientEvent::Service {
        invoke_id: 13,
        result: ServiceResult::FileRead {
            data: bytes.to_vec(),
            more_follows: false,
        },
    };
    let debug = format!("{event:?}");
    assert!(debug.contains("invoke_id: 13"));
    assert!(debug.contains("data_len: 3"));
    assert!(!debug.contains(&format!("{bytes:?}")));
    let MmsClientEvent::Service {
        result: ServiceResult::FileRead { data, .. },
        ..
    } = event
    else {
        panic!("file read")
    };
    assert_eq!(data, bytes);

    let owned = MmsEvent::Data(bytes.to_vec());
    let borrowed = BorrowedMmsEvent::Data(&bytes);
    assert_eq!(format!("{owned:?}"), "Data { encoded_len: 3 }");
    assert_eq!(format!("{borrowed:?}"), "Data { encoded_len: 3 }");
}

fn report_wire() -> Vec<u8> {
    let mut wire = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::VariableListName(ObjectName::VmdSpecific(b"events")),
            results: vec![
                AccessResult::Success(Data::Boolean(true)),
                AccessResult::Failure(10),
            ],
        },
        InformationReportLimits::default(),
        &mut wire,
    )
    .unwrap();
    wire
}
#[test]
fn unsolicited_reports_do_not_steal_pending_invocations_or_deadlines() {
    let (mut client, mut server, _) = pair();
    client
        .enable_information_reports(InformationReportLimits::default())
        .unwrap();
    client.identify(70).unwrap();
    request(&mut client, &mut server);
    let wire = report_wire();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&wire)
        .unwrap();
    let MmsClientEvent::InformationReport(held) = next(&mut client, &mut server).unwrap() else {
        panic!("report")
    };
    assert_eq!(client.state(), MmsClientState::Busy);
    assert!(matches!(client.identify(70), Err(MmsClientError::Busy)));
    let mut encoded = Vec::new();
    encode_identify_response(
        1,
        IdentifyResponse {
            vendor_name: b"v",
            model_name: b"m",
            revision: b"r",
        },
        &mut encoded,
    )
    .unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&encoded)
        .unwrap();
    assert!(matches!(
        next(&mut client, &mut server).unwrap(),
        MmsClientEvent::Identified { invoke_id: 1, .. }
    ));
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&wire)
        .unwrap();
    assert!(matches!(
        next(&mut client, &mut server).unwrap(),
        MmsClientEvent::InformationReport(_)
    ));
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(
        held.as_borrowed().results,
        [
            AccessResult::Success(Data::Boolean(true)),
            AccessResult::Failure(10)
        ]
    );
    client.identify(20).unwrap();
    request(&mut client, &mut server);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&wire)
        .unwrap();
    assert!(matches!(
        client.poll(context(), 20),
        Err(MmsClientError::RequestTimeout(2))
    ));
}
#[test]
fn report_limits_opt_in_and_malformed_data_fail_closed() {
    for mode in 0..4 {
        let (mut client, mut server, stats) = pair();
        if mode != 0 {
            let mut limits = InformationReportLimits::default();
            if mode == 1 {
                limits.max_pdu_size = 2;
            }
            if mode == 2 {
                limits.variables.max_items = 1;
            }
            client.enable_information_reports(limits).unwrap();
        }
        let mut wire = report_wire();
        if mode == 3 {
            wire.push(0);
        }
        server
            .runner_mut()
            .queue_data::<std::io::Error>(&wire)
            .unwrap();
        assert!(next(&mut client, &mut server).is_err());
        assert_eq!(client.state(), MmsClientState::Failed);
        assert_eq!(stats.drops.get(), 1);
    }
}
#[test]
fn fixed_vector_and_atomic_count_validation() {
    // Remove the deliberate trailing byte and correct lengths in the malformed vector.
    let mut wire = VECTOR[..VECTOR.len() - 1].to_vec();
    wire[1] = 0x11;
    wire[3] = 0x0f;
    wire[15] = 3;
    let decoded = decode_information_report(&wire, InformationReportLimits::default()).unwrap();
    assert_eq!(
        decoded.results,
        [AccessResult::Success(Data::Boolean(true))]
    );
    assert!(decode_information_report(VECTOR, InformationReportLimits::default()).is_err());
    let mut output = vec![99];
    assert!(
        encode_information_report(
            &InformationReport {
                variables: variables(),
                results: vec![],
            },
            InformationReportLimits::default(),
            &mut output
        )
        .is_err()
    );
    assert_eq!(output, [99]);
}
