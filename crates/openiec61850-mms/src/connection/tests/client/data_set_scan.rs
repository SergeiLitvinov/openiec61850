//! Original fragmented wire acceptance for scoped whole-name scans.
use super::*;
use crate::ied::{
    IedClient, IedError,
    data_set_directory::{DataSetNameScan, DataSetNameScanEvent, DataSetNameScanLimits},
};
use crate::services::{self, ObjectClass, ObjectScope};
type Scan = DataSetNameScan<std::io::Error>;
fn request(
    scan: &mut Scan,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Vec<u8> {
    for _ in 0..10000 {
        assert!(matches!(
            scan.poll(client, context(), 1).unwrap(),
            DataSetNameScanEvent::Progress | DataSetNameScanEvent::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(bytes)) = server.pump(context(), 1).unwrap() {
            return bytes;
        }
    }
    panic!("scan request");
}
fn response(server: &mut MmsConnection<Pipe>, id: u32, names: &[&[u8]], more: bool) {
    let mut bytes = Vec::new();
    services::encode_get_name_list_response(id, names, more, &mut bytes).unwrap();
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&bytes)
        .unwrap();
}
fn finish(
    scan: &mut Scan,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Result<Vec<Vec<u8>>, IedError<std::io::Error>> {
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match scan.poll(client, context(), 1)? {
            DataSetNameScanEvent::Complete(names) => return Ok(names),
            DataSetNameScanEvent::WouldBlock | DataSetNameScanEvent::Progress => {}
            DataSetNameScanEvent::InformationReport(_) => panic!("unexpected report"),
        }
    }
    panic!("scan completion");
}
#[test]
fn exact_scope_marker_identity_deadline_and_once_only_completion() {
    for scope in [
        ObjectScope::VmdSpecific,
        ObjectScope::DomainSpecific(b"LD0"),
        ObjectScope::AssociationSpecific,
    ] {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let writes = stats.writes.get();
        let mut scan = client
            .begin_data_set_name_scan(scope, DataSetNameScanLimits::default(), 70)
            .unwrap();
        assert_eq!(stats.writes.get(), writes);
        let (other, _, other_stats) = pair();
        let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
        assert!(scan.poll(&mut other, context(), 1).is_err());
        assert!(scan.abandon(&mut other).is_err());
        assert_eq!(other_stats.drops.get(), 0);
        let bytes = request(&mut scan, &mut client, &mut server);
        let (id, decoded) = services::decode_get_name_list_request(&bytes).unwrap();
        assert_eq!(id, 1);
        assert_eq!(decoded.object_class, ObjectClass::NamedVariableList);
        assert_eq!(decoded.object_scope, scope);
        assert_eq!(decoded.continue_after, None);
        response(&mut server, 1, &[b"z-last"], true);
        let bytes = request(&mut scan, &mut client, &mut server);
        let (id, decoded) = services::decode_get_name_list_request(&bytes).unwrap();
        assert_eq!(id, 2);
        assert_eq!(decoded.object_scope, scope);
        assert_eq!(decoded.continue_after, Some(b"z-last".as_slice()));
        assert_eq!(scan.initial_invoke_id(), 1);
        assert_eq!(scan.progress(), (2, 1, 6));
        // Markers/names are opaque: no invented lexical-order restriction.
        response(&mut server, 2, &[b"a-final"], false);
        assert_eq!(
            finish(&mut scan, &mut client, &mut server).unwrap(),
            [b"z-last".to_vec(), b"a-final".to_vec()]
        );
        let writes = stats.writes.get();
        assert!(scan.poll(&mut client, context(), 1).is_err());
        scan.abandon(&mut client).unwrap();
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(client.state(), MmsClientState::Ready);
    }
}
#[test]
fn full_scan_rejects_duplicate_and_aggregate_limits_without_partial_result_or_next_request() {
    for case in 0..5 {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut limits = DataSetNameScanLimits::default();
        match case {
            1 => limits.max_entries = 1,
            2 => limits.max_name_bytes = 1,
            3 => limits.max_pages = 1,
            _ => {}
        }
        let mut scan = client
            .begin_data_set_name_scan(ObjectScope::AssociationSpecific, limits, 70)
            .unwrap();
        request(&mut scan, &mut client, &mut server);
        match case {
            0 => response(&mut server, 1, &[b"a", b"a"], false),
            1 => response(&mut server, 1, &[b"a", b"b"], false),
            2 => response(&mut server, 1, &[b"ab"], false),
            3 => response(&mut server, 1, &[b"a"], true),
            _ => {
                response(&mut server, 1, &[b"a"], true);
                request(&mut scan, &mut client, &mut server);
                response(&mut server, 2, &[b"a"], true);
            }
        }
        assert!(matches!(
            finish(&mut scan, &mut client, &mut server),
            Err(IedError::Invalid(_))
        ));
        assert_eq!(scan.progress().1, 0);
        assert_eq!(client.state(), MmsClientState::Ready);
        let writes = stats.writes.get();
        assert!(scan.poll(&mut client, context(), 1).is_err());
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(
            client.mms_mut().identify(70).unwrap(),
            if case == 4 { 3 } else { 2 }
        );
    }
}
#[test]
fn validate_before_admission_and_empty_final_directory() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let writes = stats.writes.get();
    for case in 0..5 {
        let mut limits = DataSetNameScanLimits::default();
        match case {
            0 => limits.max_pages = 0,
            1 => limits.max_entries = 0,
            2 => limits.max_name_bytes = 0,
            3 => limits.wire.max_identifiers = 0,
            _ => limits.wire.max_identifier_length = 0,
        }
        assert!(
            client
                .begin_data_set_name_scan(ObjectScope::VmdSpecific, limits, 70)
                .is_err()
        );
        assert_eq!(stats.writes.get(), writes);
    }
    let mut scan = client
        .begin_data_set_name_scan(
            ObjectScope::VmdSpecific,
            DataSetNameScanLimits::default(),
            70,
        )
        .unwrap();
    assert_eq!(scan.initial_invoke_id(), 1);
    request(&mut scan, &mut client, &mut server);
    response(&mut server, 1, &[], false);
    assert_eq!(
        finish(&mut scan, &mut client, &mut server).unwrap(),
        [] as [std::vec::Vec<u8>; 0]
    );
}
#[test]
fn interleaved_report_does_not_renew_scan_deadline_and_stop_discards_partial_names() {
    let (mut mms, mut server, stats) = pair();
    mms.enable_information_reports(
        crate::variable_access::information_report::InformationReportLimits::default(),
    )
    .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut scan = client
        .begin_data_set_name_scan(
            ObjectScope::AssociationSpecific,
            DataSetNameScanLimits::default(),
            70,
        )
        .unwrap();
    request(&mut scan, &mut client, &mut server);
    response(&mut server, 1, &[b"a"], true);
    request(&mut scan, &mut client, &mut server);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&[
            0xa3, 0x11, 0xa0, 0x0f, 0xa1, 0x08, 0x80, 0x06, b'e', b'v', b'e', b'n', b't', b's',
            0xa0, 0x03, 0x83, 0x01, 0x01,
        ])
        .unwrap();
    let mut reported = false;
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        if matches!(
            scan.poll(&mut client, context(), 1).unwrap(),
            DataSetNameScanEvent::InformationReport(_)
        ) {
            reported = true;
            break;
        }
    }
    assert!(reported);
    assert!(scan.poll(&mut client, context(), 71).is_err());
    assert_eq!(scan.progress().1, 0);
    assert_eq!(stats.drops.get(), 1);
}

#[test]
fn negative_preserves_association_but_malformed_response_and_abandon_release_pending_transport() {
    for case in 0..3 {
        let (mms, mut server, stats) = pair();
        let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
        let mut scan = client
            .begin_data_set_name_scan(
                ObjectScope::AssociationSpecific,
                DataSetNameScanLimits::default(),
                70,
            )
            .unwrap();
        request(&mut scan, &mut client, &mut server);
        if case == 2 {
            scan.abandon(&mut client).unwrap();
            scan.abandon(&mut client).unwrap();
            assert_eq!(stats.drops.get(), 1);
        } else {
            let mut bytes = Vec::new();
            if case == 0 {
                use crate::error_pdu::{
                    ConfirmedErrorPdu, ErrorClass, ServiceError, encode_confirmed_error,
                };
                encode_confirmed_error(
                    ConfirmedErrorPdu {
                        invoke_id: 1,
                        modifier_position: None,
                        service_error: ServiceError {
                            error_class: ErrorClass { class: 7, value: 3 },
                            additional_code: None,
                            additional_description: None,
                            service_specific_information: None,
                        },
                    },
                    &mut bytes,
                )
                .unwrap();
            } else {
                // A valid outer confirmed response with malformed service contents.
                bytes.extend_from_slice(&[0xa1, 5, 2, 1, 1, 0xa1, 0]);
            }
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&bytes)
                .unwrap();
            let result = finish(&mut scan, &mut client, &mut server);
            if case == 0 {
                assert!(matches!(result, Err(IedError::Negative(_))));
                assert_eq!(client.state(), MmsClientState::Ready);
                assert_eq!(stats.drops.get(), 0);
                assert_eq!(client.mms_mut().identify(70).unwrap(), 2);
            } else {
                assert!(result.is_err());
                assert_eq!(stats.drops.get(), 1);
            }
        }
        assert_eq!(scan.progress().1, 0);
        assert!(scan.poll(&mut client, context(), 1).is_err());
    }
}
