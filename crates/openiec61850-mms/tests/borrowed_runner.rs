//! Project-authored complete caller-storage ACSE polling regressions.
include!("support/borrowed_mms.rs");
#[path = "borrowed_runner/engineering.rs"]
mod engineering;

#[test]
fn framed_queue_refusal_leaves_caller_invoke_available() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client_with_framing(
        &mut ls,
        &mut lu,
        true,
        100,
        1024,
        Some(1024),
        TpktStreamLimits {
            maximum_pending_transmit: 512,
            ..framing()
        },
    );
    let mut right = server_with_policy(&mut rs, &mut ru, true, 1024, policy());
    connect(&mut left, &mut right, true);
    assert_eq!(left.transmit_pdu_limit(), 1024);
    let budget = left.framed_transmit_pdu_limit();
    assert!((128..512).contains(&budget));
    let service = ConfirmedService {
        tag_number: 4,
        constructed: true,
        contents: &[0; 600],
    };
    assert!(matches!(
        left.queue_confirmed_request::<Infallible>(7, 50, service),
        Err(BorrowedMmsRunnerError::PduLimit(limit)) if limit == budget
    ));
    assert_eq!(drain(&mut left, 1).bytes, [] as [u8; 0]);
    left.queue_identify::<Infallible>(7, 50).unwrap();
    let mut wire = drain(&mut left, 1);
    let BorrowedMmsEvent::Data(request) = event(&mut right, &mut wire) else {
        panic!("expected Identify on the original association");
    };
    assert_eq!(
        openiec61850_mms::confirmed::decode_identify_request(request).unwrap(),
        7
    );

    let raw = [0xa3; 512];
    assert_eq!(
        left.queue_data::<Infallible>(&raw[..=budget]),
        Err(BorrowedMmsRunnerError::PduLimit(budget))
    );
    assert_eq!(drain(&mut left, 1).bytes, [] as [u8; 0]);
    left.queue_data::<Infallible>(&raw[..budget]).unwrap();
    let mut wire = drain(&mut left, 1);
    let BorrowedMmsEvent::Data(packet) = event(&mut right, &mut wire) else {
        panic!("expected the exact-fit raw payload");
    };
    assert_eq!(packet, &raw[..budget]);
}

#[test]
fn directional_outgoing_limits_reject_before_queue_or_invoke_admission() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client_with_receive_detail(&mut ls, &mut lu, true, 100, 512, Some(64));
    let mut server_policy = policy();
    server_policy.local_detail_called = Some(32);
    let mut right = server_with_policy(&mut rs, &mut ru, true, 512, server_policy);
    connect(&mut left, &mut right, true);
    assert_eq!(
        (left.transmit_pdu_limit(), right.transmit_pdu_limit()),
        (32, 64)
    );
    let service = ConfirmedService {
        tag_number: 4,
        constructed: true,
        contents: &[0; 60],
    };
    assert!(matches!(
        left.queue_confirmed_request::<Infallible>(7, 50, service),
        Err(BorrowedMmsRunnerError::PduLimit(32))
    ));
    assert_eq!(drain(&mut left, 1).bytes, [] as [u8; 0]);
    assert!(matches!(
        right.queue_data::<Infallible>(&[0; 65]),
        Err(BorrowedMmsRunnerError::PduLimit(64))
    ));
    assert_eq!(drain(&mut right, 1).bytes, [] as [u8; 0]);
    left.queue_identify::<Infallible>(7, 50).unwrap();
    let mut wire = drain(&mut left, 1);
    assert!(matches!(
        event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    let mut capacity = 0;
    let mut handler = |request: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
        capacity = output.len();
        let id = decode_confirmed_request(request).unwrap().invoke_id;
        Ok(encode_identify_response_into(
            id,
            IdentifyResponse {
                vendor_name: b"v",
                model_name: b"m",
                revision: b"r",
            },
            output,
        )
        .unwrap())
    };
    right
        .dispatch_received_pdu::<Infallible, _>(&mut [0; 256], &mut handler)
        .unwrap();
    assert_eq!(capacity, 64);
    let mut wire = drain(&mut right, 1);
    assert!(matches!(
        event(&mut left, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        left.accept_received_identify_response::<Infallible>(1)
            .unwrap()
            .0,
        7
    );
}

#[test]
fn typed_requests_and_unsolicited_reports_preflight_directional_limits() {
    use openiec61850_mms::services::{GetNameListRequest, ObjectClass, ObjectScope};
    use openiec61850_mms::variable_access::{information_report::*, *};

    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client_with_receive_detail(&mut ls, &mut lu, true, 100, 512, Some(64));
    let mut right = server_with_policy(
        &mut rs,
        &mut ru,
        true,
        512,
        ServerPolicy {
            local_detail_called: Some(32),
            ..policy()
        },
    );
    connect(&mut left, &mut right, true);
    left.queue_identify::<Infallible>(7, 50).unwrap();
    assert!(matches!(
        event(&mut right, &mut drain(&mut left, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    left.cancel_operation::<Infallible>(7).unwrap();

    let name = ObjectName::VmdSpecific(&[b'x'; 80]);
    let variables = BorrowedVariableAccess::VariableListName(name);
    let limits = VariableAccessLimits::default();
    for result in [
        left.queue_get_name_list::<Infallible>(
            7,
            50,
            GetNameListRequest {
                object_class: ObjectClass::NamedVariable,
                object_scope: ObjectScope::VmdSpecific,
                continue_after: Some(&[b'x'; 80]),
            },
        ),
        left.queue_get_variable_access_attributes::<Infallible>(
            7,
            50,
            name,
            openiec61850_mms::variable_access::type_description::TypeLimits::default(),
        ),
        left.queue_get_named_variable_list_attributes::<Infallible>(7, 50, name, limits),
        left.queue_read::<Infallible>(
            7,
            50,
            BorrowedReadRequest {
                specification_with_result: false,
                variables,
            },
            limits,
        ),
    ] {
        assert_eq!(result, Err(BorrowedMmsRunnerError::PduLimit(32)));
    }
    assert_eq!(drain(&mut left, 1).bytes, [] as [u8; 0]);
    assert_eq!(
        &left.into_buffers().0.transmit_mms[..7],
        &[0xa0, 5, 2, 1, 7, 0x82, 0]
    );

    let report_limits = InformationReportLimits::default();
    let report = BorrowedInformationReport {
        variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"events")),
        results: BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Failure(0)]),
    };
    let mut expected = [0; 64];
    let len = encode_information_report_into(report, report_limits, &mut expected).unwrap();
    right
        .queue_information_report::<Infallible>(report, report_limits)
        .unwrap();
    assert_ne!(drain(&mut right, 1).bytes, [] as [u8; 0]);
    assert_eq!(
        right.queue_information_report::<Infallible>(
            BorrowedInformationReport {
                variables,
                ..report
            },
            report_limits,
        ),
        Err(BorrowedMmsRunnerError::PduLimit(64))
    );
    assert_eq!(drain(&mut right, 1).bytes, [] as [u8; 0]);
    assert_eq!(
        &right.into_buffers().0.transmit_mms[..len],
        &expected[..len]
    );
}

#[test]
fn conclude_refusal_over_peer_budget_can_be_retried() {
    use openiec61850_mms::error_pdu::{ConcludeErrorEncoding, ErrorClass, ServiceError};

    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client_with_receive_detail(&mut ls, &mut lu, true, 100, 512, Some(64));
    let mut right = server(&mut rs, &mut ru, true);
    connect(&mut left, &mut right, true);
    left.queue_conclude::<Infallible>().unwrap();
    assert_eq!(
        event(&mut right, &mut drain(&mut left, 1)),
        BorrowedMmsEvent::ConcludeRequested
    );
    let error = ServiceError {
        error_class: ErrorClass { class: 9, value: 1 },
        additional_code: None,
        additional_description: None,
        service_specific_information: None,
    };
    assert_eq!(
        right.reject_conclude::<Infallible>(
            ServiceError {
                additional_description: Some(&[b'x'; 80]),
                ..error
            },
            ConcludeErrorEncoding::Standard,
        ),
        Err(BorrowedMmsRunnerError::PduLimit(64))
    );
    assert_eq!(right.phase(), MmsPhase::ConcludeRequested);
    assert_eq!(drain(&mut right, 1).bytes, [] as [u8; 0]);
    right
        .reject_conclude::<Infallible>(error, ConcludeErrorEncoding::Standard)
        .unwrap();
    assert_eq!(
        event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::ConcludeRefused(error)
    );
    left.queue_identify::<Infallible>(1, 50).unwrap();
}

#[test]
fn file_pdu_preflight_preserves_transmit_scratch_on_both_capacity_errors() {
    use openiec61850_mms::file_service::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client(&mut ls, &mut lu, true);
    let mut right = server_with_policy(
        &mut rs,
        &mut ru,
        true,
        512,
        ServerPolicy {
            local_detail_called: Some(128),
            ..policy()
        },
    );
    connect(&mut left, &mut right, true);
    let limits = FileLimits::default();
    let response = |size| {
        BorrowedFileResponse::Read(FileReadResponse {
            data: &[0x5a; 1200][..size],
            more_follows: true,
        })
    };
    let mut expected = [0; 128];
    let fitting = (1..128)
        .rev()
        .find(|&size| encode_file_response_into(7, response(size), limits, &mut expected).is_ok())
        .unwrap();
    assert_eq!(
        encode_file_response_into(7, response(fitting), limits, &mut expected),
        Ok(128)
    );
    left.queue_file_response::<Infallible>(7, response(fitting), limits)
        .unwrap();
    assert_ne!(drain(&mut left, 1).bytes, [] as [u8; 0]);
    assert_eq!(
        left.queue_file_response::<Infallible>(7, response(fitting + 1), limits),
        Err(BorrowedMmsRunnerError::PduLimit(128))
    );
    assert!(matches!(
        left.queue_file_response::<Infallible>(7, response(1200), limits),
        Err(BorrowedMmsRunnerError::File(FileError::BerSlice(
            openiec61850_ber::SliceEncodeError::BufferTooSmall { .. }
        )))
    ));
    let parts = [&[b'x'; 160][..]];
    let request = BorrowedFileRequest::Open {
        name: BorrowedFileName::from_slice(&parts),
        position: 0,
    };
    assert_eq!(
        left.queue_file_request::<Infallible>(7, 50, request, limits),
        Err(BorrowedMmsRunnerError::PduLimit(128))
    );
    assert_eq!(drain(&mut left, 1).bytes, [] as [u8; 0]);
    let (buffers, _) = left.into_buffers();
    assert_eq!(&buffers.transmit_mms[..128], &expected);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One association checks both directional limits and original invoke state"
)]
fn journal_admission_preserves_scratch_and_invoke_at_directional_limits() {
    use openiec61850_mms::journal::*;
    use openiec61850_mms::variable_access::{ObjectName, VariableAccessError};

    fn query<'a>(filters: &'a [&'a [u8]]) -> BorrowedJournalQuery<'a> {
        BorrowedJournalQuery {
            name: ObjectName::VmdSpecific(b"log"),
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(filters),
            after: None,
        }
    }

    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client_with_receive_detail(&mut ls, &mut lu, true, 100, 512, Some(64));
    let mut right = server_with_policy(
        &mut rs,
        &mut ru,
        true,
        512,
        ServerPolicy {
            local_detail_called: Some(128),
            ..policy()
        },
    );
    connect(&mut left, &mut right, true);
    let limits = JournalLimits::default();
    let tags = [b'x'; 230];
    let mut expected_request = [0; 128];
    let request_size = (1..128)
        .find(|&size| {
            let filters = [&tags[..size]];
            encode_read_journal_into(7, query(&filters), limits, &mut expected_request) == Ok(128)
        })
        .unwrap();
    let oversized = [&tags[..=request_size]];
    assert_eq!(
        left.queue_read_journal::<Infallible>(7, 50, query(&oversized), limits,),
        Err(BorrowedMmsRunnerError::PduLimit(128))
    );
    let filters = [&tags[..request_size]];
    left.queue_read_journal::<Infallible>(7, 50, query(&filters), limits)
        .unwrap();
    assert!(matches!(
        event(&mut right, &mut drain(&mut left, 1)),
        BorrowedMmsEvent::Data(_)
    ));

    let entry_ids = [1; 64];
    let entry = |size| BorrowedJournalDataEntry {
        entry_id: &entry_ids[..size],
        time: &[0; 4],
        variables: BorrowedJournalEncodedVariables::from_slice(&[]),
    };
    let mut expected_response = [0; 64];
    let response_size = (1..64)
        .find(|&size| {
            encode_read_journal_response_into(
                7,
                &[entry(size)],
                false,
                limits,
                &mut expected_response,
            ) == Ok(64)
        })
        .unwrap();
    right
        .queue_read_journal_response::<Infallible>(7, &[entry(response_size)], false, limits)
        .unwrap();
    assert!(matches!(
        event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        left.accept_received_read_journal_response::<Infallible>(1, limits)
            .unwrap()
            .0,
        7
    );
    assert_eq!(
        right.queue_read_journal_response::<Infallible>(
            7,
            &[entry(response_size + 1)],
            false,
            limits
        ),
        Err(BorrowedMmsRunnerError::PduLimit(64))
    );
    let beyond_scratch = [&tags[..]; 5];
    assert!(matches!(
        left.queue_read_journal::<Infallible>(7, 50, query(&beyond_scratch), limits,),
        Err(BorrowedMmsRunnerError::VariableAccess(
            VariableAccessError::BerSlice(
                openiec61850_ber::SliceEncodeError::BufferTooSmall { .. }
            )
        ))
    ));
    assert_eq!(drain(&mut left, 1).bytes, [] as [u8; 0]);
    assert_eq!(drain(&mut right, 1).bytes, [] as [u8; 0]);
    assert_eq!(
        &left.into_buffers().0.transmit_mms[..128],
        &expected_request
    );
    assert_eq!(
        &right.into_buffers().0.transmit_mms[..64],
        &expected_response
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep reverse Open preflight and both association states in one test"
)]
fn reverse_open_preflight_checks_original_runner_and_peer_budget() {
    use openiec61850_mms::error_pdu::{
        ConfirmedErrorPdu, ErrorClass, ErrorPduLimits, ServiceError, encode_confirmed_error_into,
    };
    use openiec61850_mms::file_service::*;
    use openiec61850_mms::server::obtain_file::{CallerObtainFile, CallerObtainFileError};

    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client_with_receive_detail(&mut ls, &mut lu, true, 100, 512, Some(64));
    let mut right = server(&mut rs, &mut ru, true);
    connect(&mut left, &mut right, true);
    let (
        mut alternate_client_storage,
        mut alternate_server_storage,
        mut alternate_client_upper,
        mut alternate_server_upper,
    ) = (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut other_left = client(
        &mut alternate_client_storage,
        &mut alternate_client_upper,
        true,
    );
    let mut other_right = server(
        &mut alternate_server_storage,
        &mut alternate_server_upper,
        true,
    );
    connect(&mut other_left, &mut other_right, true);

    let long_name = [b'x'; 80];
    let destination = BorrowedFileName::from_component(b"target");
    let limits = FileLimits::default();
    let length = (1..long_name.len())
        .find(|&length| {
            measure_file_request(
                0,
                BorrowedFileRequest::Open {
                    name: BorrowedFileName::from_component(&long_name[..length]),
                    position: 0,
                },
                limits,
            ) == Ok(64)
        })
        .unwrap();
    let source = BorrowedFileName::from_component(&long_name[..length]);
    for (client, server) in [(&mut left, &mut right), (&mut other_left, &mut other_right)] {
        client
            .queue_file_request::<Infallible>(
                7,
                50,
                BorrowedFileRequest::Obtain {
                    source,
                    destination,
                },
                limits,
            )
            .unwrap();
        assert!(matches!(
            event(server, &mut drain(client, 1)),
            BorrowedMmsEvent::Data(_)
        ));
    }
    assert_eq!(
        other_right.preflight_deferred_request::<Infallible>(),
        Ok(7)
    );
    assert_eq!(
        other_right.preflight_deferred_request::<Infallible>(),
        Ok(7)
    );
    assert_eq!(other_right.begin_deferred_request::<Infallible>(), Ok(7));
    assert_eq!(
        other_right.preflight_deferred_request::<Infallible>(),
        Err(BorrowedMmsRunnerError::UnexpectedState)
    );
    let mut destination_bytes = [0; 16];
    let mut transfer = CallerObtainFile::begin(
        &mut right,
        source,
        destination,
        &mut destination_bytes,
        limits,
        2,
    )
    .unwrap();

    let mut scratch = [0xa5; 128];
    assert_eq!(
        transfer.queue_next(&mut other_right, 7, &mut scratch),
        Err(CallerObtainFileError::State)
    );
    assert_eq!(
        transfer.queue_next(&mut right, u32::MAX, &mut scratch),
        Err(CallerObtainFileError::Runner(
            BorrowedMmsRunnerError::PduLimit(64)
        ))
    );
    assert!(matches!(
        transfer.queue_next(&mut right, 7, &mut scratch[..32]),
        Err(CallerObtainFileError::File(FileError::BerSlice(_)))
    ));
    assert_eq!(scratch, [0xa5; 128]);
    assert_eq!(drain(&mut right, 1).bytes, [] as [u8; 0]);
    assert_eq!(drain(&mut other_right, 1).bytes, [] as [u8; 0]);

    transfer.queue_next(&mut right, 7, &mut scratch).unwrap();
    assert!(matches!(
        event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(bytes) if bytes.len() == 64
    ));
    assert!(transfer.cancel());
    let length = encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 7,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass {
                    class: 11,
                    value: 0,
                },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        ErrorPduLimits::default(),
        &mut scratch,
    )
    .unwrap();
    left.queue_data::<Infallible>(&scratch[..length]).unwrap();
    assert!(matches!(
        event(&mut right, &mut drain(&mut left, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    transfer.accept_reply(&mut right).unwrap();
    assert!(
        !transfer
            .finish(&mut right, &mut scratch, |_, _| panic!("cancelled"))
            .unwrap()
    );
    assert!(matches!(
        event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    assert!(
        left.accept_received_negative_response::<Infallible>(1)
            .is_ok()
    );
}

#[test]
fn deferred_server_file_invocations_keep_same_number_directions_separate() {
    use openiec61850_mms::file_service::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let names = [b"source".as_slice()];
    let name = BorrowedFileName::from_slice(&names);
    let limits = FileLimits::default();
    left.queue_file_request::<Infallible>(
        7,
        50,
        BorrowedFileRequest::Obtain {
            source: name,
            destination: name,
        },
        limits,
    )
    .unwrap();
    assert!(matches!(
        event(&mut right, &mut drain(&mut left, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(right.begin_deferred_request::<Infallible>(), Ok(7));
    assert!(right.begin_deferred_request::<Infallible>().is_err());

    let mut bytes = [0; 64];
    let length = encode_file_request_into(
        7,
        BorrowedFileRequest::Open { name, position: 0 },
        limits,
        &mut bytes,
    )
    .unwrap();
    while right.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
    assert!(matches!(
        right.queue_server_request::<Infallible>(&bytes[..length]),
        Err(BorrowedMmsRunnerError::Acse(_))
    ));
    drop(drain(&mut right, 1));
    assert_eq!(
        right.queue_server_request::<Infallible>(&bytes[..length]),
        Ok(7)
    );
    assert!(matches!(
        event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    let opened = BorrowedFileResponse::Open(FileOpenResponse {
        frsm_id: -7,
        attributes: FileAttributes {
            size: 0,
            last_modified: None,
        },
    });
    for id in [8, 7] {
        left.queue_file_response::<Infallible>(id, opened, limits)
            .unwrap();
        assert!(matches!(
            event(&mut right, &mut drain(&mut left, 1)),
            BorrowedMmsEvent::Data(_)
        ));
        if id == 8 {
            assert!(right.complete_server_request::<Infallible>().is_err());
        } else {
            let (original, reply) = right.validate_server_response::<Infallible>().unwrap();
            assert_eq!(original, 7);
            assert_eq!(
                decode_file_response_borrowed(reply, limits),
                Ok((7, opened))
            );
            assert_eq!(right.complete_server_request::<Infallible>(), Ok(7));
            assert!(right.complete_server_request::<Infallible>().is_err());
        }
    }
    let length =
        encode_file_response_into(7, BorrowedFileResponse::Obtained, limits, &mut bytes).unwrap();
    while right.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
    assert!(matches!(
        right.complete_deferred_response::<Infallible>(&bytes[..length]),
        Err(BorrowedMmsRunnerError::Acse(_))
    ));
    drop(drain(&mut right, 1));
    right
        .complete_deferred_response::<Infallible>(&bytes[..length])
        .unwrap();
    assert!(
        right
            .complete_deferred_response::<Infallible>(&bytes[..length])
            .is_err()
    );
    assert!(matches!(
        event(&mut left, &mut drain(&mut right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        left.accept_received_file_response::<Infallible>(1, limits),
        Ok((7, BorrowedFileResponse::Obtained))
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Original wire lifecycle and both stop paths share the same fixture"
)]
fn caller_obtain_file_publishes_once_after_reverse_close() {
    use openiec61850_ber::SliceEncodeError;
    use openiec61850_mms::error_pdu::ErrorPduSliceError;
    use openiec61850_mms::file_service::*;
    use openiec61850_mms::server::obtain_file::{CallerObtainFile, CallerObtainFileError};
    for mode in 0..12 {
        let accept = mode == 1;
        let stopped = mode >= 2;
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let source_parts = [b"source".as_slice()];
        let destination_parts = [b"destination".as_slice()];
        let source = BorrowedFileName::from_slice(&source_parts);
        let destination = BorrowedFileName::from_slice(&destination_parts);
        let limits = FileLimits::default();
        left.queue_file_request::<Infallible>(
            7,
            50,
            BorrowedFileRequest::Obtain {
                source,
                destination,
            },
            limits,
        )
        .unwrap();
        assert!(matches!(
            event(&mut right, &mut drain(&mut left, 1)),
            BorrowedMmsEvent::Data(_)
        ));
        let mut storage = [0xa5; 8];
        let maximum_chunks = if mode == 7 { 1 } else { 2 };
        let mut upload = CallerObtainFile::begin(
            &mut right,
            source,
            destination,
            &mut storage,
            limits,
            maximum_chunks,
        )
        .unwrap();
        let mut scratch = [0; 64];
        let sink = |name, data: &[u8]| {
            assert!(!stopped, "publication after stop");
            assert_eq!(name, destination);
            assert_eq!(data, b"abc");
            accept
        };
        assert!(
            upload
                .finish(&mut right, &mut scratch, |_, _| panic!("before close"))
                .is_err()
        );
        for (id, request, response) in [
            (
                7,
                BorrowedFileRequest::Open {
                    name: source,
                    position: 0,
                },
                BorrowedFileResponse::Open(FileOpenResponse {
                    frsm_id: -7,
                    attributes: FileAttributes {
                        size: 3,
                        last_modified: None,
                    },
                }),
            ),
            (
                8,
                BorrowedFileRequest::Read(-7),
                BorrowedFileResponse::Read(FileReadResponse {
                    data: b"ab",
                    more_follows: true,
                }),
            ),
            (
                9,
                BorrowedFileRequest::Read(-7),
                BorrowedFileResponse::Read(FileReadResponse {
                    data: b"c",
                    more_follows: false,
                }),
            ),
            (
                10,
                BorrowedFileRequest::Close(-7),
                BorrowedFileResponse::Closed,
            ),
        ] {
            if matches!(mode, 2 | 3 | 6 | 7) && id == 9 {
                continue;
            }
            upload.queue_next(&mut right, id, &mut scratch).unwrap();
            let BorrowedMmsEvent::Data(packet) = event(&mut left, &mut drain(&mut right, 1)) else {
                panic!("reverse request")
            };
            assert_eq!(
                decode_file_request_borrowed(packet, limits),
                Ok((id, request))
            );
            if accept && id == 8 {
                use openiec61850_mms::services::*;
                let directory = GetNameListRequest {
                    object_class: ObjectClass::NamedVariable,
                    object_scope: ObjectScope::DomainSpecific(b"LD0"),
                    continue_after: Some(b"previous"),
                };
                // Reuse the pending reverse FileRead ID in the opposite direction.
                left.queue_get_name_list::<Infallible>(id, 50, directory)
                    .unwrap();
                assert!(matches!(
                    event(&mut right, &mut drain(&mut left, 1)),
                    BorrowedMmsEvent::Data(_)
                ));
                let mut respond = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
                    assert_eq!(decode_get_name_list_request(input), Ok((id, directory)));
                    Ok(encode_get_name_list_response_into(id, &[b"next"], false, out).unwrap())
                };
                right
                    .dispatch_received_pdu::<Infallible, _>(&mut scratch, &mut respond)
                    .unwrap();
                assert!(matches!(
                    event(&mut left, &mut drain(&mut right, 1)),
                    BorrowedMmsEvent::Data(_)
                ));
                let (reply_id, page) = left
                    .accept_received_get_name_list_response::<Infallible>(
                        1,
                        NameListLimits::default(),
                    )
                    .unwrap();
                assert_eq!(reply_id, id);
                assert!(!page.more_follows);
                assert!(page.identifiers.iter().eq([b"next".as_slice()]));
            }
            if id == 8 && mode == 2 {
                assert!(!upload.expire(49, 50));
                assert!(upload.expire(50, 50));
            }
            if id == 8 && mode == 3 {
                use openiec61850_mms::error_pdu::{
                    decode_cancel_response, encode_cancel_request_into,
                };
                let size = encode_cancel_request_into(7, &mut scratch).unwrap();
                left.queue_data::<Infallible>(&scratch[..size]).unwrap();
                assert!(matches!(
                    event(&mut right, &mut drain(&mut left, 1)),
                    BorrowedMmsEvent::Data(_)
                ));
                let mut short = [0xa5; 2];
                assert_eq!(
                    upload.accept_cancel(&mut right, &mut short),
                    Err(CallerObtainFileError::Negative(ErrorPduSliceError::Output(
                        SliceEncodeError::BufferTooSmall { required: 3 }
                    )))
                );
                assert_eq!(short, [0xa5; 2]);
                assert_eq!(drain(&mut right, 1).bytes, [] as [u8; 0]);
                assert_eq!(
                    upload.finish(&mut right, &mut scratch, |_, _| panic!("Cancel pending")),
                    Err(CallerObtainFileError::State)
                );
                while right.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
                assert!(upload.accept_cancel(&mut right, &mut scratch).is_err());
                drop(drain(&mut right, 1));
                upload.accept_cancel(&mut right, &mut scratch).unwrap();
                let BorrowedMmsEvent::Data(packet) = event(&mut left, &mut drain(&mut right, 1))
                else {
                    panic!("Cancel response");
                };
                assert_eq!(decode_cancel_response(packet), Ok(7));
            }
            let response = match (mode, id) {
                (4, 9) => BorrowedFileResponse::Read(FileReadResponse {
                    data: b"cd",
                    more_follows: false,
                }),
                (5, 9) => BorrowedFileResponse::Read(FileReadResponse {
                    data: b"",
                    more_follows: false,
                }),
                (6, 8) => BorrowedFileResponse::Read(FileReadResponse {
                    data: b"",
                    more_follows: true,
                }),
                (11, 9) => BorrowedFileResponse::Read(FileReadResponse {
                    data: b"c",
                    more_follows: true,
                }),
                _ => response,
            };
            if mode == 8 && id == 9 {
                left.queue_file_response::<Infallible>(8, response, limits)
                    .unwrap();
                assert!(matches!(
                    event(&mut right, &mut drain(&mut left, 1)),
                    BorrowedMmsEvent::Data(_)
                ));
                assert!(upload.accept_reply(&mut right).is_err());
                left.queue_file_response::<Infallible>(id, BorrowedFileResponse::Closed, limits)
                    .unwrap();
            } else if mode == 9 && id == 9 {
                use openiec61850_mms::confirmed::{ConfirmedPdu, encode_confirmed_response_into};
                let length = encode_confirmed_response_into(
                    ConfirmedPdu {
                        invoke_id: id,
                        service: ConfirmedService {
                            tag_number: 73, // FileRead response with its required data field missing.
                            constructed: true,
                            contents: &[],
                        },
                    },
                    &mut scratch,
                )
                .unwrap();
                left.queue_data::<Infallible>(&scratch[..length]).unwrap();
            } else if mode == 10 && id == 9 {
                use openiec61850_mms::error_pdu::{RejectPdu, RejectReason, encode_reject_into};
                for (invoke, pdu_type) in [(None, 1), (Some(8), 1), (Some(id), 2), (Some(id), 1)] {
                    let length = encode_reject_into(
                        RejectPdu {
                            original_invoke_id: invoke,
                            reason: RejectReason { pdu_type, value: 1 },
                        },
                        &mut scratch,
                    )
                    .unwrap();
                    left.queue_data::<Infallible>(&scratch[..length]).unwrap();
                    if invoke == Some(id) && pdu_type == 1 {
                        break;
                    }
                    assert!(matches!(
                        event(&mut right, &mut drain(&mut left, 1)),
                        BorrowedMmsEvent::Data(_)
                    ));
                    assert!(upload.accept_reply(&mut right).is_err());
                }
            } else {
                left.queue_file_response::<Infallible>(id, response, limits)
                    .unwrap();
            }
            assert!(matches!(
                event(&mut right, &mut drain(&mut left, 1)),
                BorrowedMmsEvent::Data(_)
            ));
            upload.accept_reply(&mut right).unwrap();
        }
        if mode == 3 {
            assert_eq!(upload.finish(&mut right, &mut scratch, sink), Ok(false));
            assert_eq!(drain(&mut right, 1).bytes, [] as [u8; 0]);
            assert_eq!(storage, [0xa5; 8]);
            continue;
        }
        let mut short = [0xa5; 11];
        assert_eq!(
            upload.finish(&mut right, &mut short, |_, _| panic!("short reply")),
            Err(CallerObtainFileError::Negative(ErrorPduSliceError::Output(
                SliceEncodeError::BufferTooSmall { required: 12 }
            )))
        );
        assert_eq!(short, [0xa5; 11]);
        assert_eq!(drain(&mut right, 1).bytes, [] as [u8; 0]);
        while right.queue_data::<Infallible>(&[0xa1, 0]).is_ok() {}
        assert!(upload.finish(&mut right, &mut scratch, sink).is_err());
        drop(drain(&mut right, 1));
        assert_eq!(
            upload.finish(&mut right, &mut scratch, |_, _| panic!(
                "publication replay"
            )),
            Ok(accept)
        );
        let BorrowedMmsEvent::Data(packet) = event(&mut left, &mut drain(&mut right, 1)) else {
            panic!("final reply")
        };
        if accept {
            assert_eq!(
                decode_file_response_borrowed(packet, limits),
                Ok((7, BorrowedFileResponse::Obtained))
            );
        } else {
            assert_eq!(
                openiec61850_mms::error_pdu::decode_confirmed_error(packet)
                    .unwrap()
                    .invoke_id,
                7
            );
        }
    }
}

#[test]
fn fragmented_identify_conclude_and_release_both_session_profiles() {
    for mms in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (client(&mut ls, &mut lu, mms), server(&mut rs, &mut ru, mms));
        connect(&mut left, &mut right, true);
        left.queue_identify::<Infallible>(7, 50).unwrap();
        assert!(matches!(
            left.queue_conclude::<Infallible>(),
            Err(BorrowedMmsRunnerError::Client(_))
        ));
        let mut wire = drain(&mut left, 1);
        assert!(matches!(
            event(&mut right, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let mut calls = 0;
        let mut handler = |input: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
            calls += 1;
            let pdu = decode_confirmed_request(input).unwrap();
            Ok(encode_identify_response_into(
                pdu.invoke_id,
                IdentifyResponse {
                    vendor_name: b"v",
                    model_name: b"m",
                    revision: b"r",
                },
                output,
            )
            .unwrap())
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        assert!(
            right
                .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
                .is_err()
        );
        assert_eq!(calls, 1);
        let mut wire = drain(&mut right, 1);
        assert!(matches!(
            event(&mut left, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let (id, identity) = left
            .accept_received_identify_response::<Infallible>(1)
            .unwrap();
        assert_eq!(id, 7);
        assert_eq!(identity.model_name, b"m");
        left.queue_conclude::<Infallible>().unwrap();
        let mut wire = drain(&mut left, 1);
        assert_eq!(
            event(&mut right, &mut wire),
            BorrowedMmsEvent::ConcludeRequested
        );
        right.respond_conclude::<Infallible>().unwrap();
        let mut wire = drain(&mut right, 1);
        assert_eq!(event(&mut left, &mut wire), BorrowedMmsEvent::Concluded);
        left.begin_release::<Infallible>(release_request()).unwrap();
        let mut wire = drain(&mut left, 1);
        assert!(matches!(
            event(&mut right, &mut wire),
            BorrowedMmsEvent::ReleaseRequested(_)
        ));
        right
            .respond_release::<Infallible>(release_response(ReleaseResponseReason::NotFinished))
            .unwrap();
        let mut wire = drain(&mut right, 1);
        assert!(matches!(
            event(&mut left, &mut wire),
            BorrowedMmsEvent::ReleaseRefused(_)
        ));
        assert_eq!(left.phase(), MmsPhase::Concluded);
        assert_eq!(right.phase(), MmsPhase::Concluded);
        left.begin_release::<Infallible>(release_request()).unwrap();
        let mut wire = drain(&mut left, 1);
        event(&mut right, &mut wire);
        right
            .respond_release::<Infallible>(release_response(ReleaseResponseReason::Normal))
            .unwrap();
        let mut wire = drain(&mut right, 1);
        assert!(matches!(
            event(&mut left, &mut wire),
            BorrowedMmsEvent::Released(_)
        ));
        assert_eq!(left.phase(), MmsPhase::Closed);
    }
}
#[test]
fn rejected_association_and_abort() {
    for accepted in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, accepted);
        if accepted {
            left.abort::<Infallible>(abort()).unwrap();
            let mut wire = drain(&mut left, 1);
            assert!(matches!(
                event(&mut right, &mut wire),
                BorrowedMmsEvent::Aborted(_)
            ));
            assert_eq!(right.phase(), MmsPhase::Aborted);
        } else {
            assert_eq!(left.phase(), MmsPhase::Rejected);
            assert!(left.queue_identify::<Infallible>(1, 50).is_err());
        }
    }
}
#[test]
fn constructor_lower_failure_preserves_all_upper_and_lower_bytes() {
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let syntax = [oid(&[2, 1, 1])];
    let definitions = contexts(&syntax);
    let mut buffers = storage.buffers();
    buffers.transmit_acse = &mut [];
    let result = BorrowedMmsRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(true),
        options(),
        DecodeLimits::default(),
        None,
        None,
        BorrowedContexts::from_slice(&definitions),
        1,
        3,
        AcseLimits::default(),
        MmsLimits::default(),
        &request(),
        initiate(),
        100,
        MmsBuffers {
            acse: buffers,
            receive_mms: &mut upper.rx,
            transmit_mms: &mut upper.tx,
        },
        &mut upper.incoming,
    );
    assert!(result.is_err());
    drop(result);
    assert!(storage.unchanged());
    assert!(
        upper
            .tx
            .iter()
            .chain(upper.rx.iter())
            .all(|byte| *byte == 0xa5)
    );
    assert!(
        upper
            .incoming
            .iter()
            .all(|slot| *slot == ConfirmedSlot::EMPTY)
    );
}

#[test]
fn prepared_reply_queue_retry_never_replays_handler() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_identify::<Infallible>(12, 50).unwrap();
    let mut wire = drain(&mut left, 1);
    event(&mut right, &mut wire);
    while right.queue_data::<Infallible>(&[0xa3, 0]).is_ok() {}
    let mut calls = 0;
    let mut handler = |input: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
        calls += 1;
        let pdu = decode_confirmed_request(input).unwrap();
        Ok(encode_identify_response_into(
            pdu.invoke_id,
            IdentifyResponse {
                vendor_name: b"v",
                model_name: b"m",
                revision: b"r",
            },
            output,
        )
        .unwrap())
    };
    assert!(matches!(
        right.dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler),
        Err(BorrowedMmsDispatchError::Runner(
            BorrowedMmsRunnerError::Acse(_)
        ))
    ));
    let saved = right.prepared_response().unwrap().to_vec();
    assert!(right.engineering_lease().err().unwrap().prepared_reply);
    assert_eq!(
        right.process_next::<Infallible>(1),
        Err(BorrowedMmsRunnerError::PendingReply)
    );
    assert!(right.queue_data::<Infallible>(&[0xa3, 0]).is_err());
    assert!(
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .is_err()
    );
    assert!(right.retry_prepared_response::<Infallible>().is_err());
    assert_eq!(right.prepared_response(), Some(saved.as_slice()));
    drop(drain(&mut right, 1));
    assert!(right.engineering_lease().err().unwrap().prepared_reply);
    right.retry_prepared_response::<Infallible>().unwrap();
    assert!(right.prepared_response().is_none());
    assert!(
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .is_err()
    );
    assert_eq!(calls, 1);
    let mut wire = drain(&mut right, 1);
    event(&mut left, &mut wire);
    assert_eq!(left.received_payload(), Some(saved.as_slice()));
    assert_eq!(
        left.accept_received_identify_response::<Infallible>(1)
            .unwrap()
            .0,
        12
    );
}
#[test]
fn failed_request_admission_rolls_back_registration_and_expiration_is_atomic() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    while left.queue_data::<Infallible>(&[0xa3, 0]).is_ok() {}
    assert!(matches!(
        left.queue_identify::<Infallible>(8, 50),
        Err(BorrowedMmsRunnerError::Acse(_))
    ));
    drop(drain(&mut left, 1));
    left.queue_identify::<Infallible>(8, 50).unwrap();
    assert!(
        left.expire_confirmed_into::<Infallible>(50, &mut [])
            .is_err()
    );
    let mut ids = [99; 2];
    assert_eq!(
        left.expire_confirmed_into::<Infallible>(50, &mut ids)
            .unwrap(),
        1
    );
    assert_eq!(ids, [8, 99]);
    left.queue_identify::<Infallible>(8, 100).unwrap();
    left.cancel_operation::<Infallible>(8).unwrap();
    let (buffers, endpoint) = left.into_buffers();
    assert_eq!(buffers.transmit_mms.len(), 1024);
    assert!(matches!(endpoint, MmsEndpointBuffers::Client(_)));
}

#[test]
fn malformed_conclude_retained_then_refusal_resumes_and_negative_correlates() {
    use openiec61850_mms::error_pdu::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_conclude::<Infallible>().unwrap();
    let mut wire = drain(&mut left, 1);
    event(&mut right, &mut wire);
    for malformed in [
        &[0x8c, 1, 0][..],
        &[0x8d, 5, 0xa0, 3, 0x89, 1, 1],
        &[0xad, 5, 0xa0, 3, 0x89, 1, 2],
    ] {
        right
            .acse_mut()
            .queue_data::<Infallible>(malformed)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        pump(&mut left, &mut wire);
        assert!(left.process_next::<Infallible>(1).is_err());
        assert_eq!(left.pending_pdu(), Some(malformed));
        assert_eq!(left.phase(), MmsPhase::Concluding);
        assert!(left.discard_pending_pdu());
    }
    let error = ServiceError {
        error_class: ErrorClass { class: 7, value: 3 },
        additional_code: None,
        additional_description: None,
        service_specific_information: None,
    };
    right
        .reject_conclude::<Infallible>(error, ConcludeErrorEncoding::default())
        .unwrap();
    let mut wire = drain(&mut right, 1);
    assert_eq!(
        event(&mut left, &mut wire),
        BorrowedMmsEvent::ConcludeRefused(error)
    );
    assert_eq!(left.phase(), MmsPhase::Associated);
    left.queue_identify::<Infallible>(21, 50).unwrap();
    drop(drain(&mut left, 1));
    let mut bytes = [0; 128];
    let mut pdu = ConfirmedErrorPdu {
        invoke_id: 22,
        modifier_position: None,
        service_error: error,
    };
    let n = encode_confirmed_error_into(pdu, ErrorPduLimits::default(), &mut bytes).unwrap();
    right.queue_data::<Infallible>(&bytes[..n]).unwrap();
    let mut wire = drain(&mut right, 1);
    event(&mut left, &mut wire);
    assert!(
        left.accept_received_negative_response::<Infallible>(1)
            .is_err()
    );
    pdu.invoke_id = 21;
    let n = encode_confirmed_error_into(pdu, ErrorPduLimits::default(), &mut bytes).unwrap();
    right.queue_data::<Infallible>(&bytes[..n]).unwrap();
    let mut wire = drain(&mut right, 1);
    event(&mut left, &mut wire);
    assert_eq!(
        left.accept_received_negative_response::<Infallible>(1)
            .unwrap(),
        BorrowedMmsNegative::Service(pdu)
    );
    left.queue_conclude::<Infallible>().unwrap();
}
#[cfg(feature = "alloc")]
#[test]
fn core_client_exchanges_with_existing_owned_server() {
    use openiec61850_acse::AssociateResponse;
    use openiec61850_ber::ObjectIdentifier;
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut left = client(&mut storage, &mut upper, true);
    let mut right = MmsRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(true),
        DecodeLimits::default(),
        1,
        3,
        AcseLimits::default(),
        MmsLimits::default(),
        policy(),
    )
    .unwrap();

    left.begin::<Infallible>(None, None, Some(7)).unwrap();
    let mut wire = drain(&mut left, 1);
    assert!(owned_receive(&mut right, &mut wire).is_none());
    let mut wire = owned_drain(&mut right);
    pump(&mut left, &mut wire);
    assert!(left.process_next::<Infallible>(1).unwrap().is_none());
    let mut wire = drain(&mut left, 1);
    assert!(matches!(
        owned_receive(&mut right, &mut wire),
        Some(MmsEvent::AssociationRequested { .. })
    ));
    let application_context = ObjectIdentifier::new(vec![1, 0, 9506, 2, 3]).unwrap();
    let transfer = ObjectIdentifier::new(vec![2, 1, 1]).unwrap();
    let results = core::array::from_fn::<_, 2, _>(|_| ContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(transfer.clone()),
        provider_reason: None,
    });
    right
        .respond::<Infallible>(
            None,
            None,
            &results,
            AssociateResponse {
                application_context: &application_context,
                result: AssociateResult::Accepted,
                diagnostic: AssociateDiagnostic::User(0),
                responding: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
        )
        .unwrap();
    let mut wire = owned_drain(&mut right);
    assert!(matches!(
        event(&mut left, &mut wire),
        BorrowedMmsEvent::Associated { .. }
    ));
    left.queue_identify::<Infallible>(31, 50).unwrap();
    let mut wire = drain(&mut left, 1);
    let Some(MmsEvent::Data(request)) = owned_receive(&mut right, &mut wire) else {
        panic!("missing request")
    };
    assert_eq!(decode_confirmed_request(&request).unwrap().invoke_id, 31);
    let mut output = [0; 128];
    let n = encode_identify_response_into(
        31,
        IdentifyResponse {
            vendor_name: b"v",
            model_name: b"m",
            revision: b"r",
        },
        &mut output,
    )
    .unwrap();
    right.queue_data::<Infallible>(&output[..n]).unwrap();
    let mut wire = owned_drain(&mut right);
    event(&mut left, &mut wire);
    assert_eq!(
        left.accept_received_identify_response::<Infallible>(1)
            .unwrap()
            .0,
        31
    );
}

#[cfg(feature = "alloc")]
fn owned_drain(sender: &mut MmsRunner) -> Wire {
    let mut wire = Wire {
        chunk: 1,
        ..Default::default()
    };
    let framing = sender
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    while framing.pending_transmit_len() > 0 {
        framing.pump_transmit(&mut wire, context()).unwrap();
    }
    wire
}

#[cfg(feature = "alloc")]
fn owned_receive(receiver: &mut MmsRunner, wire: &mut Wire) -> Option<MmsEvent> {
    loop {
        if let Some(event) = receiver.process_next::<Infallible>(1).unwrap() {
            return Some(event);
        }
        if receiver
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap()
            == TpktReceiveStatus::WouldBlock
        {
            return None;
        }
    }
}

#[test]
fn typed_status_and_name_page_validate_before_retiring_requests() {
    use openiec61850_mms::services::*;
    for mms in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (client(&mut ls, &mut lu, mms), server(&mut rs, &mut ru, mms));
        connect(&mut left, &mut right, true);
        left.queue_status::<Infallible>(41, 50, true).unwrap();
        let mut wire = drain(&mut left, 1);
        event(&mut right, &mut wire);
        right
            .queue_data::<Infallible>(&[0xa1, 11, 2, 1, 41, 0xa0, 6, 0x80, 1, 4, 0x81, 1, 0])
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        assert!(matches!(
            left.accept_received_status_response::<Infallible>(1),
            Err(BorrowedMmsRunnerError::Service(ServiceError::InvalidEnum(
                4
            )))
        ));
        let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
            let (id, extended) = decode_status_request(input).unwrap();
            assert!(extended);
            Ok(encode_status_response_into(
                id,
                StatusResponse {
                    logical: LogicalStatus::LimitedServicesPermitted,
                    physical: PhysicalStatus::Operational,
                    local_detail: Some(BitString {
                        unused_bits: 4,
                        bytes: &[0xf0],
                    }),
                },
                out,
            )
            .unwrap())
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        let (id, response) = left
            .accept_received_status_response::<Infallible>(1)
            .unwrap();
        assert_eq!(id, 41);
        assert_eq!(response.logical, LogicalStatus::LimitedServicesPermitted);
        assert_eq!(response.local_detail.unwrap().bytes, [0xf0]);
        let request = GetNameListRequest {
            object_class: ObjectClass::NamedVariable,
            object_scope: ObjectScope::DomainSpecific(b"LD0"),
            continue_after: Some(b"last"),
        };
        left.queue_get_name_list::<Infallible>(42, 50, request)
            .unwrap();
        let mut wire = drain(&mut left, 1);
        event(&mut right, &mut wire);
        let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
            let (id, decoded) = decode_get_name_list_request(input).unwrap();
            assert_eq!(decoded, request);
            Ok(encode_get_name_list_response_into(id, &[b"next", b"end"], false, out).unwrap())
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        let limits = NameListLimits {
            max_identifiers: 1,
            max_identifier_length: 4,
        };
        assert!(matches!(
            left.accept_received_get_name_list_response::<Infallible>(1, limits),
            Err(BorrowedMmsRunnerError::Service(
                ServiceError::ResourceLimitExceeded { .. }
            ))
        ));
        let (id, page) = left
            .accept_received_get_name_list_response::<Infallible>(
                1,
                NameListLimits {
                    max_identifiers: 2,
                    ..limits
                },
            )
            .unwrap();
        assert_eq!(id, 42);
        assert!(!page.more_follows);
        assert_eq!(
            page.identifiers.iter().collect::<Vec<_>>(),
            [&b"next"[..], &b"end"[..]]
        );
        left.queue_conclude::<Infallible>().unwrap();
    }
}
#[test]
fn typed_request_invalid_input_and_admission_failure_preserve_registration() {
    use openiec61850_mms::services::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let invalid = GetNameListRequest {
        object_class: ObjectClass::Domain,
        object_scope: ObjectScope::DomainSpecific(&[0xff]),
        continue_after: None,
    };
    assert!(matches!(
        left.queue_get_name_list::<Infallible>(51, 50, invalid),
        Err(BorrowedMmsRunnerError::Service(
            ServiceError::InvalidIdentifier
        ))
    ));
    while left.queue_data::<Infallible>(&[0xa3, 0]).is_ok() {}
    assert!(matches!(
        left.queue_status::<Infallible>(51, 50, false),
        Err(BorrowedMmsRunnerError::Acse(_))
    ));
    drop(drain(&mut left, 1));
    left.queue_get_name_list::<Infallible>(
        51,
        50,
        GetNameListRequest {
            object_scope: ObjectScope::VmdSpecific,
            ..invalid
        },
    )
    .unwrap();
    let mut expired = [0; 1];
    assert_eq!(
        left.expire_confirmed_into::<Infallible>(50, &mut expired)
            .unwrap(),
        1
    );
    assert_eq!(expired, [51]);
    left.queue_conclude::<Infallible>().unwrap();
}

#[test]
fn typed_read_write_validation_and_admission_failures_leave_ids_reusable() {
    use openiec61850_mms::{data::*, variable_access::*};
    for write in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let invalid_names = [ObjectName::VmdSpecific(&[0xff])];
        let names = [ObjectName::VmdSpecific(b"v")];
        let values = [BorrowedData::Integer(7)];
        let mut queue = |names: &[ObjectName<'_>]| {
            let variables =
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(names));
            if write {
                left.queue_write::<Infallible>(
                    71,
                    50,
                    BorrowedWriteRequest {
                        variables,
                        values: BorrowedDataValues::from_slice(&values),
                    },
                    VariableAccessLimits::default(),
                )
            } else {
                left.queue_read::<Infallible>(
                    71,
                    50,
                    BorrowedReadRequest {
                        specification_with_result: false,
                        variables,
                    },
                    VariableAccessLimits::default(),
                )
            }
        };
        assert!(matches!(
            queue(&invalid_names),
            Err(BorrowedMmsRunnerError::VariableAccess(
                VariableAccessError::InvalidIdentifier
            ))
        ));
        while left.queue_data::<Infallible>(&[0xa3, 0]).is_ok() {}
        let variables =
            BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
        let failed = if write {
            left.queue_write::<Infallible>(
                71,
                50,
                BorrowedWriteRequest {
                    variables,
                    values: BorrowedDataValues::from_slice(&values),
                },
                VariableAccessLimits::default(),
            )
        } else {
            left.queue_read::<Infallible>(
                71,
                50,
                BorrowedReadRequest {
                    specification_with_result: false,
                    variables,
                },
                VariableAccessLimits::default(),
            )
        };
        assert!(matches!(failed, Err(BorrowedMmsRunnerError::Acse(_))));
        drop(drain(&mut left, 1));
        if write {
            left.queue_write::<Infallible>(
                71,
                50,
                BorrowedWriteRequest {
                    variables,
                    values: BorrowedDataValues::from_slice(&values),
                },
                VariableAccessLimits::default(),
            )
            .unwrap();
        } else {
            left.queue_read::<Infallible>(
                71,
                50,
                BorrowedReadRequest {
                    specification_with_result: false,
                    variables,
                },
                VariableAccessLimits::default(),
            )
            .unwrap();
        }
        let mut expired = [0; 1];
        assert_eq!(
            left.expire_confirmed_into::<Infallible>(50, &mut expired)
                .unwrap(),
            1
        );
        assert_eq!(expired, [71]);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered Read/Write association lifecycle proves failed validation preserves live correlation across retries"
)]
fn complete_read_write_results_validate_count_and_data_before_completion() {
    use openiec61850_mms::{data::*, variable_access::*};
    for mms in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (client(&mut ls, &mut lu, mms), server(&mut rs, &mut ru, mms));
        connect(&mut left, &mut right, true);
        let read_contents = [
            0xa1, 16, 0xa0, 14, 0x30, 5, 0xa0, 3, 0x80, 1, b'v', 0x30, 5, 0xa0, 3, 0x80, 1, b'w',
        ];
        let names = [ObjectName::VmdSpecific(b"v"), ObjectName::VmdSpecific(b"w")];
        let variables =
            BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
        left.queue_read::<Infallible>(
            61,
            50,
            BorrowedReadRequest {
                specification_with_result: false,
                variables,
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
        let mut wire = drain(&mut left, 1);
        event(&mut right, &mut wire);
        right
            .queue_data::<Infallible>(&[
                0xa1, 13, 2, 1, 61, 0xa4, 8, 0xa1, 6, 0x83, 1, 0xff, 0x91, 1, 0,
            ])
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        assert!(matches!(
            left.accept_received_read_response::<Infallible>(
                1,
                Some(2),
                VariableAccessLimits::default()
            ),
            Err(BorrowedMmsRunnerError::VariableAccess(
                VariableAccessError::Data(DataError::InvalidUtcTime)
            ))
        ));
        let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
            let pdu = decode_confirmed_request(input).unwrap();
            assert_eq!(pdu.service.contents, read_contents);
            assert_eq!(
                decode_read_request_borrowed(input)
                    .unwrap()
                    .1
                    .variables
                    .variable_count(),
                Some(2)
            );
            #[cfg(feature = "alloc")]
            assert!(
                matches!(decode_read_request(input).unwrap().1.variables,VariableAccess::ListOfVariables(values) if values.len()==2)
            );
            let children = [BorrowedData::Integer(42)];
            let values = [
                BorrowedAccessResult::Success(BorrowedData::Structure(
                    BorrowedDataValues::from_slice(&children),
                )),
                BorrowedAccessResult::Failure(3),
            ];
            Ok(encode_read_response_into(
                pdu.invoke_id,
                BorrowedAccessResults::from_slice(&values),
                out,
            )
            .unwrap())
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        assert!(matches!(
            left.accept_received_read_response::<Infallible>(
                1,
                Some(1),
                VariableAccessLimits::default()
            ),
            Err(BorrowedMmsRunnerError::VariableAccess(
                VariableAccessError::ResultCountMismatch {
                    expected: 1,
                    actual: 2
                }
            ))
        ));
        let strict = VariableAccessLimits {
            data: DataLimits {
                max_depth: 0,
                ..DataLimits::default()
            },
            ..VariableAccessLimits::default()
        };
        assert!(
            left.accept_received_read_response::<Infallible>(1, Some(2), strict)
                .is_err()
        );
        let (id, page) = left
            .accept_received_read_response::<Infallible>(
                1,
                Some(2),
                VariableAccessLimits::default(),
            )
            .unwrap();
        assert_eq!(id, 61);
        assert_eq!(page.iter().nth(1), Some(BorrowedAccessResult::Failure(3)));
        let write_contents = [
            0xa0, 14, 0x30, 5, 0xa0, 3, 0x80, 1, b'v', 0x30, 5, 0xa0, 3, 0x80, 1, b'w', 0xa0, 6,
            0x85, 1, 7, 0x85, 1, 8,
        ];
        let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
        left.queue_write::<Infallible>(
            62,
            50,
            BorrowedWriteRequest {
                variables,
                values: BorrowedDataValues::from_slice(&values),
            },
            VariableAccessLimits::default(),
        )
        .unwrap();
        let mut wire = drain(&mut left, 1);
        event(&mut right, &mut wire);
        let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
            let pdu = decode_confirmed_request(input).unwrap();
            assert_eq!(pdu.service.contents, write_contents);
            assert_eq!(
                decode_write_request_borrowed(input).unwrap().1.values.len(),
                2
            );
            #[cfg(feature = "alloc")]
            assert_eq!(decode_write_request(input).unwrap().1.values.len(), 2);
            Ok(encode_write_response_into(
                pdu.invoke_id,
                &[WriteResult::Success, WriteResult::Failure(3)],
                out,
            )
            .unwrap())
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        assert!(matches!(
            left.accept_received_write_response::<Infallible>(
                1,
                Some(1),
                VariableAccessLimits::default()
            ),
            Err(BorrowedMmsRunnerError::VariableAccess(
                VariableAccessError::ResultCountMismatch {
                    expected: 1,
                    actual: 2
                }
            ))
        ));
        let (id, page) = left
            .accept_received_write_response::<Infallible>(
                1,
                Some(2),
                VariableAccessLimits::default(),
            )
            .unwrap();
        assert_eq!(id, 62);
        assert_eq!(
            page.iter().collect::<Vec<_>>(),
            [WriteResult::Success, WriteResult::Failure(3)]
        );
        left.queue_conclude::<Infallible>().unwrap();
    }
}
#[test]
fn read_write_response_unknown_id_and_expired_deadline() {
    use openiec61850_mms::variable_access::*;
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_confirmed_request::<Infallible>(
        71,
        50,
        ConfirmedService {
            tag_number: 5,
            constructed: true,
            contents: &[],
        },
    )
    .unwrap();
    drop(drain(&mut left, 1));
    let mut out = [0; 64];
    let n = encode_write_response_into(72, &[WriteResult::Success], &mut out).unwrap();
    right.queue_data::<Infallible>(&out[..n]).unwrap();
    let mut wire = drain(&mut right, 1);
    event(&mut left, &mut wire);
    assert!(matches!(
        left.accept_received_write_response::<Infallible>(1, None, VariableAccessLimits::default()),
        Err(BorrowedMmsRunnerError::Client(_))
    ));
    let n = encode_write_response_into(71, &[WriteResult::Success], &mut out).unwrap();
    right.queue_data::<Infallible>(&out[..n]).unwrap();
    let mut wire = drain(&mut right, 1);
    event(&mut left, &mut wire);
    assert!(matches!(
        left.accept_received_write_response::<Infallible>(
            50,
            Some(1),
            VariableAccessLimits::default()
        ),
        Err(BorrowedMmsRunnerError::Client(_))
    ));
    left.queue_conclude::<Infallible>().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "ordered Define/discover/Delete lifecycle with malformed replies proves whole-response validation preserves live IDs across retries"
)]
fn named_list_lifecycle_and_failed_validation_preserve_correlation() {
    use openiec61850_mms::variable_access::*;
    for mms in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (client(&mut ls, &mut lu, mms), server(&mut rs, &mut ru, mms));
        connect(&mut left, &mut right, true);
        let specs = [BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"v"),
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(2),
            )),
        }];
        let definition = BorrowedNamedVariableList {
            name: ObjectName::AssociationSpecific(b"ds"),
            variables: BorrowedVariables::from_slice(&specs),
        };
        let limits = VariableAccessLimits::default();
        left.queue_define_named_variable_list::<Infallible>(81, 50, definition, limits)
            .unwrap();
        let mut wire = drain(&mut left, 1);
        event(&mut right, &mut wire);
        // Constructed success is invalid; it must not retire the valid request ID.
        right
            .queue_data::<Infallible>(&[0xa1, 5, 2, 1, 81, 0xab, 0])
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        assert!(matches!(
            left.accept_received_define_named_variable_list_response::<Infallible>(1),
            Err(BorrowedMmsRunnerError::VariableAccess(_))
        ));
        let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
            let (id, decoded) =
                decode_define_named_variable_list_request_borrowed(input, limits).unwrap();
            assert_eq!(decoded, definition);
            Ok(encode_define_named_variable_list_response_into(id, out).unwrap())
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        assert_eq!(
            left.accept_received_define_named_variable_list_response::<Infallible>(1)
                .unwrap(),
            81
        );
        left.queue_get_named_variable_list_attributes::<Infallible>(
            82,
            50,
            definition.name,
            limits,
        )
        .unwrap();
        let mut wire = drain(&mut left, 1);
        event(&mut right, &mut wire);
        let attributes = BorrowedNamedVariableListAttributes {
            deletable: true,
            variables: definition.variables,
        };
        let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
            let (id, name) =
                decode_get_named_variable_list_attributes_request_borrowed(input, limits).unwrap();
            assert_eq!(name, definition.name);
            Ok(
                encode_get_named_variable_list_attributes_response_into(
                    id, attributes, limits, out,
                )
                .unwrap(),
            )
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        let strict = VariableAccessLimits {
            max_items: 0,
            ..limits
        };
        assert!(matches!(
            left.accept_received_get_named_variable_list_attributes_response::<Infallible>(
                1, strict
            ),
            Err(BorrowedMmsRunnerError::VariableAccess(
                VariableAccessError::ResourceLimitExceeded { .. }
            ))
        ));
        assert_eq!(
            left.accept_received_get_named_variable_list_attributes_response::<Infallible>(
                1, limits
            )
            .unwrap(),
            (82, attributes)
        );
        let names = [definition.name];
        let request = BorrowedDeleteNamedVariableListRequest {
            names: BorrowedObjectNames::from_slice(&names),
            ..BorrowedDeleteNamedVariableListRequest::default()
        };
        left.queue_delete_named_variable_list::<Infallible>(83, 50, request, limits)
            .unwrap();
        let mut wire = drain(&mut left, 1);
        event(&mut right, &mut wire);
        right
            .queue_data::<Infallible>(&[0xa1, 11, 2, 1, 83, 0xad, 6, 0x80, 1, 0xff, 0x81, 1, 0])
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        assert!(matches!(
            left.accept_received_delete_named_variable_list_response::<Infallible>(1),
            Err(BorrowedMmsRunnerError::VariableAccess(
                VariableAccessError::InvalidCounter(-1)
            ))
        ));
        let response = DeleteNamedVariableListResponse {
            number_matched: 1,
            number_deleted: 1,
        };
        let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
            let (id, decoded) =
                decode_delete_named_variable_list_request_borrowed(input, limits).unwrap();
            assert_eq!(decoded, request);
            Ok(encode_delete_named_variable_list_response_into(id, response, out).unwrap())
        };
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .unwrap();
        let mut wire = drain(&mut right, 1);
        event(&mut left, &mut wire);
        assert_eq!(
            left.accept_received_delete_named_variable_list_response::<Infallible>(1)
                .unwrap(),
            (83, response)
        );
        left.queue_conclude::<Infallible>().unwrap();
    }
}

fn queue_named_service(
    runner: &mut BorrowedMmsRunner<'_, '_>,
    operation: u8,
    id: u32,
    name: openiec61850_mms::variable_access::ObjectName<'_>,
) -> Result<(), BorrowedMmsRunnerError<Infallible>> {
    use openiec61850_mms::variable_access::*;
    let names = [name];
    match operation {
        0 => runner.queue_define_named_variable_list(
            id,
            50,
            BorrowedNamedVariableList {
                name,
                variables: BorrowedVariables::from_names(&[]),
            },
            VariableAccessLimits::default(),
        ),
        1 => runner.queue_get_named_variable_list_attributes(
            id,
            50,
            name,
            VariableAccessLimits::default(),
        ),
        _ => runner.queue_delete_named_variable_list(
            id,
            50,
            BorrowedDeleteNamedVariableListRequest {
                names: BorrowedObjectNames::from_slice(&names),
                ..BorrowedDeleteNamedVariableListRequest::default()
            },
            VariableAccessLimits::default(),
        ),
    }
}

#[test]
fn named_list_invalid_input_admission_rollback_and_expiry_are_atomic() {
    use openiec61850_mms::variable_access::*;
    for operation in 0..3 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        assert!(matches!(
            queue_named_service(&mut left, operation, 91, ObjectName::VmdSpecific(&[0xff])),
            Err(BorrowedMmsRunnerError::VariableAccess(
                VariableAccessError::InvalidIdentifier
            ))
        ));
        while left.queue_data::<Infallible>(&[0xa3, 0]).is_ok() {}
        assert!(matches!(
            queue_named_service(&mut left, operation, 91, ObjectName::VmdSpecific(b"ds")),
            Err(BorrowedMmsRunnerError::Acse(_))
        ));
        drop(drain(&mut left, 1));
        queue_named_service(&mut left, operation, 91, ObjectName::VmdSpecific(b"ds")).unwrap();
        let mut expired = [0; 1];
        assert_eq!(
            left.expire_confirmed_into::<Infallible>(50, &mut expired)
                .unwrap(),
            1
        );
        assert_eq!(expired, [91]);
    }
}

#[test]
fn named_list_unknown_id_and_deadline_cannot_complete_another_request() {
    use openiec61850_mms::variable_access::*;
    for operation in 0..3 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        queue_named_service(&mut left, operation, 101, ObjectName::VmdSpecific(b"ds")).unwrap();
        drop(drain(&mut left, 1));
        for (id, now) in [(102, 1), (101, 50)] {
            let mut out = [0; 128];
            let length = match operation {
                0 => encode_define_named_variable_list_response_into(id, &mut out).unwrap(),
                1 => encode_get_named_variable_list_attributes_response_into(
                    id,
                    BorrowedNamedVariableListAttributes {
                        deletable: false,
                        variables: BorrowedVariables::from_names(&[]),
                    },
                    VariableAccessLimits::default(),
                    &mut out,
                )
                .unwrap(),
                _ => encode_delete_named_variable_list_response_into(
                    id,
                    DeleteNamedVariableListResponse {
                        number_matched: 0,
                        number_deleted: 0,
                    },
                    &mut out,
                )
                .unwrap(),
            };
            right.queue_data::<Infallible>(&out[..length]).unwrap();
            let mut wire = drain(&mut right, 1);
            event(&mut left, &mut wire);
            let error = match operation {
                0 => left
                    .accept_received_define_named_variable_list_response::<Infallible>(now)
                    .unwrap_err(),
                1 => left
                    .accept_received_get_named_variable_list_attributes_response::<Infallible>(
                        now,
                        VariableAccessLimits::default(),
                    )
                    .unwrap_err(),
                _ => left
                    .accept_received_delete_named_variable_list_response::<Infallible>(now)
                    .unwrap_err(),
            };
            let expected = if id == 102 {
                openiec61850_mms::confirmed::ConfirmedError::UnknownInvokeId(id)
            } else {
                openiec61850_mms::confirmed::ConfirmedError::DeadlineElapsed(id)
            };
            assert_eq!(
                error,
                BorrowedMmsRunnerError::Client(
                    openiec61850_mms::association::AssociationError::Confirmed(expected)
                )
            );
        }
        let mut expired = [0; 1];
        assert_eq!(
            left.expire_confirmed_into::<Infallible>(50, &mut expired)
                .unwrap(),
            0
        );
    }
}

#[path = "borrowed_runner/caller_ied.rs"]
mod caller_ied;
#[path = "borrowed_runner/typed.rs"]
mod typed;

#[cfg(feature = "std")]
#[path = "borrowed_runner/obtain_peer.rs"]
mod obtain_peer;
#[path = "borrowed_runner/polling.rs"]
mod polling;
#[path = "borrowed_runner/rcb_service.rs"]
mod rcb_service;
