//! Bound exact Read admission, routing and lifetime over real caller polling.
use super::*;
fn contract(bytes: &mut [u8]) -> CallerMmsReadContract<'_> {
    let names = [ObjectName::VmdSpecific(b"x")];
    CallerMmsReadContract::new(
        9,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
        },
        None,
        VariableAccessLimits::default(),
        bytes,
    )
    .unwrap()
}
fn event<'a>(
    session: &'a mut CallerMmsReadSession<'_, '_, '_, '_, '_, '_>,
    wire: &mut Wire,
) -> BorrowedMmsEvent<'a> {
    loop {
        session
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap();
        if wire.offset == wire.bytes.len() {
            break;
        }
        assert!(session.process_next::<Infallible>(1).unwrap().is_none());
    }
    session.process_next::<Infallible>(1).unwrap().unwrap()
}
fn deliver(
    session: &mut CallerMmsReadSession<'_, '_, '_, '_, '_, '_>,
    right: &mut BorrowedMmsRunner<'_, '_>,
    bytes: &[u8],
) {
    right.queue_data::<Infallible>(bytes).unwrap();
    assert!(matches!(
        event(session, &mut drain(right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
}
fn read_reply(output: &mut [u8], correct: bool) -> usize {
    let names = [if correct {
        ObjectName::VmdSpecific(b"x")
    } else {
        ObjectName::AssociationSpecific(b"x")
    }];
    let values = [BorrowedAccessResult::Failure(3)];
    encode_read_response_with_specification_into(
        9,
        BorrowedReadResponse {
            variables: Some(BorrowedVariableAccess::ListOfVariables(
                BorrowedVariables::from_names(&names),
            )),
            results: BorrowedAccessResults::from_slice(&values),
        },
        VariableAccessLimits::default(),
        output,
    )
    .unwrap()
}
#[test]
fn bound_read_cannot_be_accepted_on_other_path_and_checks_contract_before_retirement() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let mut bytes = [0xa5; 128];
    let mut contract = contract(&mut bytes);
    let mut session = client
        .bind_read_contract::<Infallible>(50, &mut contract)
        .unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    assert_eq!(session.pending_id(), Some(9));
    assert!(
        session
            .queue_other::<Infallible>(
                9,
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert!(session.cancel_other::<Infallible>(9).is_err());
    session
        .queue_other::<Infallible>(
            3,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    let mut output = [0; 128];
    let n = read_reply(&mut output, false);
    deliver(&mut session, &mut right, &output[..n]);
    assert!(
        session
            .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert!(
        session
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert_eq!(session.pending_count(), 2);
    let n = service_response(3, MmsOperation::Identify, &mut output);
    deliver(&mut session, &mut right, &output[..n]);
    assert!(
        session
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert_eq!(session.pending_count(), 2);
    assert_eq!(
        session
            .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .invoke_id,
        3
    );
    let n = read_reply(&mut output, true);
    deliver(&mut session, &mut right, &output[..n]);
    assert_eq!(
        session
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .invoke_id,
        9
    );
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.pending_count(), 0);
    drop(session);
    assert_eq!(client.pending_count(), 0);
    client.queue_conclude::<Infallible>().unwrap();
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One shared transport fixture verifies all owned-operation terminal paths and atomic expiry"
)]
fn drop_cancel_expiry_peer_abort_negative_and_valid_late_reply_release_owned_read() {
    for mode in 0..6 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
        let mut bytes = [0xa5; 128];
        let mut contract = contract(&mut bytes);
        let mut session = client
            .bind_read_contract::<Infallible>(5, &mut contract)
            .unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        session
            .queue_other::<Infallible>(
                3,
                10,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        match mode {
            0 => {} // Drop cancels exactly the owned ID.
            1 => {
                session.cancel::<Infallible>().unwrap();
                session.cancel::<Infallible>().unwrap();
            }
            2 => {
                let mut expired = [0xa5; 2];
                assert!(
                    session
                        .expire_into::<Infallible>(10, &mut expired[..1])
                        .is_err()
                );
                assert_eq!(expired, [0xa5; 2]);
                assert_eq!(session.pending_id(), Some(9));
                assert_eq!(session.pending_count(), 2);
                assert_eq!(
                    session.expire_into::<Infallible>(10, &mut expired).unwrap(),
                    2
                );
                assert_eq!(expired, [3, 9]);
            }
            3 => {
                right.abort::<Infallible>(abort()).unwrap();
                assert!(matches!(
                    event(&mut session, &mut drain(&mut right, 1)),
                    BorrowedMmsEvent::Aborted(_)
                ));
            }
            4 => {
                let mut output = [0; 128];
                let n = read_reply(&mut output, true);
                deliver(&mut session, &mut right, &output[..n]);
                assert!(matches!(
                    session.accept_response::<Infallible>(5, MmsResponseLimits::default()),
                    Err(TypedMmsClientError::Runner(BorrowedMmsRunnerError::Client(
                        AssociationError::Confirmed(ConfirmedError::DeadlineElapsed(9))
                    )))
                ));
            }
            _ => {
                let mut output = [0; 128];
                let n = encode_reject_into(
                    RejectPdu {
                        original_invoke_id: Some(9),
                        reason: RejectReason {
                            pdu_type: 1,
                            value: 0,
                        },
                    },
                    &mut output,
                )
                .unwrap();
                deliver(&mut session, &mut right, &output[..n]);
                assert!(matches!(
                    session
                        .accept_response::<Infallible>(1, MmsResponseLimits::default())
                        .unwrap()
                        .value,
                    BorrowedMmsResponseValue::Negative(_)
                ));
            }
        }
        if mode != 0 {
            assert_eq!(session.pending_id(), None);
        }
        drop(session);
        assert_eq!(client.pending_operation(9), None);
        assert_eq!(client.pending_count(), usize::from(!matches!(mode, 2 | 3)));
        if !matches!(mode, 2 | 3) {
            client.cancel::<Infallible>(3).unwrap();
        }
    }
}
#[test]
fn failed_binding_preserves_client_operations_and_contract() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    client
        .queue::<Infallible>(
            3,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    let mut bytes = [0xa5; 128];
    let mut contract = contract(&mut bytes);
    let length = contract.encoded_len();
    assert!(
        client
            .bind_read_contract::<Infallible>(50, &mut contract)
            .is_err()
    );
    assert_eq!(client.pending_count(), 1);
    assert_eq!(client.pending_operation(9), None);
    assert_eq!(contract.encoded_len(), length);
    client.cancel::<Infallible>(3).unwrap();
}

#[test]
fn dropping_bound_read_keeps_id_fenced_on_the_live_association() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut ids = [0xa5; 2];
    let mut client = BorrowedMmsClient::new_with_invoke_history(
        left,
        &mut slots,
        CallerMmsInvokeHistory::new(&mut ids),
    )
    .unwrap();
    let mut bytes = [0xa5; 128];
    let mut contract = contract(&mut bytes);
    let mut session = client
        .bind_read_contract::<Infallible>(50, &mut contract)
        .unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    drop(session);
    assert_eq!(client.pending_count(), 0);
    assert_eq!(client.invoke_history().unwrap().ids(), &[9]);
    assert!(matches!(
        client.bind_read_contract::<Infallible>(50, &mut contract),
        Err(TypedMmsClientError::ReusedInvokeId(9))
    ));
}

#[test]
fn incoming_reports_and_same_id_files_preserve_single_read_and_independent_operation() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let mut bytes = [0xa5; 128];
    let mut contract = contract(&mut bytes);
    let mut session = client
        .bind_read_contract::<Infallible>(50, &mut contract)
        .unwrap();
    session
        .queue_other::<Infallible>(
            3,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    exercise_read_incoming!(session, right, deliver, event, 9);
    assert_eq!(session.pending_id(), Some(9));
    let mut output = [0; 128];
    let n = read_reply(&mut output, true);
    deliver(&mut session, &mut right, &output[..n]);
    session
        .accept_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
    assert_eq!(session.pending_id(), None);
    assert_eq!(session.pending_count(), 1);
    drop(session);
    assert_eq!(client.pending_operation(3), Some(MmsOperation::Identify));
    client.cancel::<Infallible>(3).unwrap();
}

#[test]
fn fresh_independent_service_retains_its_own_deadline_and_single_read_fence() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 2];
    let mut client = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut slots,
        CallerMmsInvokeSequence::new(9),
    )
    .unwrap();
    let mut bytes = [0xa5; 128];
    let mut contract = contract(&mut bytes);
    let mut session = client
        .bind_read_contract::<Infallible>(50, &mut contract)
        .unwrap();
    assert_eq!(
        session
            .queue_other_fresh::<Infallible>(
                5,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .unwrap(),
        10
    );
    drop(drain_acse(session.acse_mut(), 1));
    let mut expired = [0; 1];
    assert_eq!(
        session.expire_into::<Infallible>(5, &mut expired).unwrap(),
        1
    );
    assert_eq!(expired, [10]);
    assert_eq!(session.pending_id(), Some(9));
    session.cancel::<Infallible>().unwrap();
    drop(session);
    assert_eq!(client.invoke_sequence().unwrap().next_id(), Some(11));
    assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 2);
}

#[test]
fn graceful_single_read_shutdown_checks_owned_and_independent_requests() {
    for conclude in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 2];
        let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
        let mut bytes = [0xa5; 128];
        let mut contract = contract(&mut bytes);
        let mut session = client
            .bind_read_contract::<Infallible>(50, &mut contract)
            .unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        assert!(session.queue_conclude::<Infallible>().is_err());
        assert!(
            session
                .begin_release::<Infallible>(super::super::release_request())
                .is_err()
        );
        assert_eq!(session.pending_id(), Some(9));
        session.cancel::<Infallible>().unwrap();
        exercise_bound_shutdown!(
            session,
            right,
            event,
            conclude,
            {
                assert_eq!(session.pending_id(), None);
            },
            {
                assert_eq!(session.pending_id(), None);
            }
        );
        drop(session);
        assert_eq!(client.pending_count(), 0);
    }
}
