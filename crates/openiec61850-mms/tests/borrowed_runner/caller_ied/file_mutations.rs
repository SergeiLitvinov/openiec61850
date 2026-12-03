use super::*;
use openiec61850_mms::{caller_ied::files::*, file_service::*};

#[test]
fn file_mutation_queue_pressure_preserves_original_id_and_uncertainty_until_admission() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut filled = 0;
    while left.queue_data::<Infallible>(&[0; 64]).is_ok() {
        filled += 1;
        assert!(filled < 128);
    }
    while left.queue_data::<Infallible>(&[0]).is_ok() {
        filled += 1;
        assert!(filled < 128);
    }
    assert!(filled > 0);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let name = [&b"file.bin"[..]];
    let mut mutation = CallerFileMutation::new(
        client,
        CallerFileMutationRequest::Delete(BorrowedFileName::from_slice(&name)),
        FileLimits::default(),
        50,
    )
    .unwrap();
    let original = mutation.recovery();
    for _ in 0..3 {
        assert!(matches!(
            mutation.begin::<Infallible>(1),
            Err(CallerFileMutationError::Client(_))
        ));
        assert_eq!(mutation.recovery(), original);
        assert_eq!(mutation.client().mms().pending_count(), 0);
        assert_eq!(
            mutation.client().mms().invoke_sequence().unwrap().next_id(),
            Some(7)
        );
    }
    let mut capture = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Default::default()
    });
    loop {
        if mutation
            .poll_next(&mut capture, context())
            .unwrap()
            .io
            .transmit
            == TpktTransmitStatus::Idle
        {
            break;
        }
    }
    assert_eq!(mutation.begin::<Infallible>(1).unwrap(), 7);
    assert!(mutation.recovery().remote_uncertain);
    let pending = mutation.recovery();
    capture.0.bytes.clear();
    for context in [context().with_deadline(0), context()] {
        assert!(matches!(
            mutation.poll_next(&mut capture, context),
            Err(openiec61850_mms::runner::CallerMmsPollError::Stream(
                openiec61850_osi::TpktStreamError::Stopped(
                    openiec61850_platform::OperationStop::DeadlineElapsed
                )
            ))
        ));
        assert_eq!(capture.0.bytes, [] as [u8; 0]);
        assert_eq!(mutation.recovery(), pending);
    }
    mutation.cancel::<Infallible>().unwrap();
    assert_eq!(mutation.recovery().invoke_id, Some(7));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep fragmented service and recovery matrices together"
)]
fn file_mutation_original_identity_survives_success_negative_wrong_reply_cancel_and_deadline() {
    for rename in [false, true] {
        for outcome in 0..5 {
            let (mut ls, mut rs, mut lu, mut ru) =
                (Storage::new(), Storage::new(), Upper::new(), Upper::new());
            let (mut left, mut right) = (
                client(&mut ls, &mut lu, true),
                server(&mut rs, &mut ru, true),
            );
            connect(&mut left, &mut right, true);
            let mut operations = [MmsOperationSlot::EMPTY; 1];
            let typed = BorrowedMmsClient::new_with_invoke_sequence(
                left,
                &mut operations,
                CallerMmsInvokeSequence::new(7),
            )
            .unwrap();
            let mut item = [];
            let client =
                CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
            let a = [&b"sub"[..], &b"old.bin"[..]];
            let b = [&b"sub"[..], &b"new.bin"[..]];
            let current = BorrowedFileName::from_slice(&a);
            let new = BorrowedFileName::from_slice(&b);
            let request = if rename {
                CallerFileMutationRequest::Rename { current, new }
            } else {
                CallerFileMutationRequest::Delete(current)
            };
            let mut mutation =
                CallerFileMutation::new(client, request, FileLimits::default(), 50).unwrap();
            assert!(!mutation.recovery().remote_uncertain);
            assert_eq!(mutation.begin::<Infallible>(1).unwrap(), 7);
            assert_eq!(
                mutation.begin::<Infallible>(1),
                Err(CallerFileMutationError::State)
            );
            assert_eq!(mutation.request(), request);
            let mut capture = SubscriptionTransmit(Wire {
                chunk: 1,
                ..Default::default()
            });
            loop {
                let turn = mutation.poll_next(&mut capture, context()).unwrap();
                assert!(turn.event.is_none());
                if turn.io.transmit == TpktTransmitStatus::Idle {
                    break;
                }
            }
            let BorrowedMmsEvent::Data(data) = event(&mut right, &mut capture.0) else {
                panic!()
            };
            let expected = if rename {
                BorrowedFileRequest::Rename { current, new }
            } else {
                BorrowedFileRequest::Delete(current)
            };
            assert_eq!(
                decode_file_request_borrowed(data, FileLimits::default()).unwrap(),
                (7, expected)
            );
            assert!(mutation.recovery().remote_uncertain);
            let mut output = [0; 128];
            let length = if outcome == 1 {
                use openiec61850_mms::error_pdu::*;
                encode_confirmed_error_into(
                    ConfirmedErrorPdu {
                        invoke_id: 7,
                        modifier_position: None,
                        service_error: ServiceError {
                            error_class: ErrorClass { class: 7, value: 3 },
                            additional_code: None,
                            additional_description: None,
                            service_specific_information: None,
                        },
                    },
                    ErrorPduLimits::default(),
                    &mut output,
                )
                .unwrap()
            } else {
                let response = if rename {
                    BorrowedFileResponse::Renamed
                } else {
                    BorrowedFileResponse::Deleted
                };
                encode_file_response_into(
                    if outcome == 2 { 8 } else { 7 },
                    response,
                    FileLimits::default(),
                    &mut output,
                )
                .unwrap()
            };
            right.queue_data::<Infallible>(&output[..length]).unwrap();
            let mut wire = drain(&mut right, 1);
            loop {
                if mutation
                    .poll_next(&mut wire, context())
                    .unwrap()
                    .event
                    .is_some()
                {
                    break;
                }
            }
            match outcome {
                0 => assert_eq!(
                    mutation
                        .accept_response::<Infallible>(1, MmsResponseLimits::default())
                        .unwrap(),
                    CallerFileMutationPhase::Confirmed
                ),
                1 => assert_eq!(
                    mutation.accept_response::<Infallible>(1, MmsResponseLimits::default()),
                    Err(CallerFileMutationError::Negative)
                ),
                2 => assert!(
                    mutation
                        .accept_response::<Infallible>(1, MmsResponseLimits::default())
                        .is_err()
                ),
                3 => mutation.cancel::<Infallible>().unwrap(),
                _ => assert_eq!(
                    mutation.accept_response::<Infallible>(50, MmsResponseLimits::default()),
                    Err(CallerFileMutationError::Deadline)
                ),
            }
            let saved = mutation.recovery();
            assert_eq!(saved.invoke_id, Some(7));
            assert_eq!(saved.deadline_ms, 50);
            assert_eq!(saved.remote_uncertain, outcome != 0);
            assert_eq!(
                mutation.begin::<Infallible>(1),
                Err(CallerFileMutationError::State)
            );
            assert_eq!(mutation.recovery(), saved);
            mutation.cancel::<Infallible>().unwrap();
            let (client, recovery) = mutation.into_client();
            assert_eq!(recovery.invoke_id, Some(7));
            assert_eq!(recovery.pending, None);
            assert_eq!(client.mms().pending_count(), 0);
            assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(8));
        }
    }
}

#[test]
fn file_mutation_preflight_returns_original_owner_and_expiry_admits_no_request() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut operations = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut operations,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let invalid = [&b""[..]];
    let error = CallerFileMutation::new(
        client,
        CallerFileMutationRequest::Delete(BorrowedFileName::from_slice(&invalid)),
        FileLimits::default(),
        50,
    )
    .err()
    .unwrap();
    assert!(matches!(error.reason(), CallerFileMutationError::Name(_)));
    let client = error.into_client();
    assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(7));
    let valid = [&b"file.bin"[..]];
    let mut mutation = CallerFileMutation::new(
        client,
        CallerFileMutationRequest::Delete(BorrowedFileName::from_slice(&valid)),
        FileLimits::default(),
        50,
    )
    .unwrap();
    assert_eq!(
        mutation.begin::<Infallible>(50),
        Err(CallerFileMutationError::Deadline)
    );
    assert_eq!(mutation.recovery().invoke_id, None);
    assert!(!mutation.recovery().remote_uncertain);
    assert_eq!(mutation.client().mms().pending_count(), 0);
    assert_eq!(
        mutation.client().mms().invoke_sequence().unwrap().next_id(),
        Some(7)
    );
}
