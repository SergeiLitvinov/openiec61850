//! Concurrent exact-contract routing and owner recovery over real caller transport.
use super::*;
fn contract<'a>(bytes: &'a mut [u8], id: u32, name: &[u8]) -> CallerMmsReadContract<'a> {
    let names = [ObjectName::VmdSpecific(name)];
    CallerMmsReadContract::new(
        id,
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
    scheduler: &'a mut CallerMmsReadScheduler<'_, '_, '_, '_, '_, '_, '_>,
    wire: &mut Wire,
) -> BorrowedMmsEvent<'a> {
    loop {
        scheduler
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
        assert!(scheduler.process_next::<Infallible>(1).unwrap().is_none());
    }
    scheduler.process_next::<Infallible>(1).unwrap().unwrap()
}
fn deliver(
    scheduler: &mut CallerMmsReadScheduler<'_, '_, '_, '_, '_, '_, '_>,
    right: &mut BorrowedMmsRunner<'_, '_>,
    bytes: &[u8],
) {
    right.queue_data::<Infallible>(bytes).unwrap();
    assert!(matches!(
        event(scheduler, &mut drain(right, 1)),
        BorrowedMmsEvent::Data(_)
    ));
}
fn read_reply(output: &mut [u8], id: u32, name: &[u8]) -> usize {
    let names = [ObjectName::VmdSpecific(name)];
    let values = [BorrowedAccessResult::Failure(3)];
    encode_read_response_with_specification_into(
        id,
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
#[allow(
    clippy::too_many_lines,
    reason = "One live transport fixture verifies ordered contract isolation across mismatch, positive, independent and negative replies"
)]
fn out_of_order_reads_keep_distinct_contracts_and_independent_response_ownership() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 3];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let (mut x, mut y) = ([0xa5; 128], [0xa5; 128]);
    let mut contracts = [contract(&mut x, 9, b"x"), contract(&mut y, 3, b"y")];
    let mut states = [CallerMmsReadState::Finished; 3];
    let mut scheduler = client
        .bind_read_scheduler::<Infallible>(&mut contracts, &mut states)
        .unwrap();
    assert_eq!(scheduler.len(), 2);
    assert!(!scheduler.is_empty());
    assert_eq!(scheduler.state(2), None);
    assert_eq!(scheduler.invoke_id(2), None);
    assert_eq!(scheduler.contract_index(9), Some(0));
    assert_eq!(scheduler.queue::<Infallible>(0, 50).unwrap(), 9);
    assert_eq!(scheduler.queue::<Infallible>(1, 50).unwrap(), 3);
    drop(drain_acse(scheduler.acse_mut(), 1));
    assert_eq!(scheduler.pending_reads(), 2);
    assert!(scheduler.queue::<Infallible>(0, 50).is_err());
    assert!(
        scheduler
            .queue_other::<Infallible>(
                9,
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert!(scheduler.cancel_other::<Infallible>(3).is_err());
    scheduler
        .queue_other::<Infallible>(
            5,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(scheduler.acse_mut(), 1));
    let mut output = [0; 128];
    let n = read_reply(&mut output, 3, b"x");
    deliver(&mut scheduler, &mut right, &output[..n]);
    assert!(
        scheduler
            .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert!(
        scheduler
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert_eq!(scheduler.pending_count(), 3);
    assert_eq!(
        scheduler.pending_operation(3),
        Some(MmsOperation::Read {
            expected_count: Some(1)
        })
    );
    let n = read_reply(&mut output, 3, b"y");
    deliver(&mut scheduler, &mut right, &output[..n]);
    assert_eq!(
        scheduler
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .invoke_id,
        3
    );
    assert_eq!(scheduler.state(0), Some(CallerMmsReadState::Pending));
    assert_eq!(scheduler.state(1), Some(CallerMmsReadState::Finished));
    assert!(scheduler.queue::<Infallible>(1, 50).is_err());
    let n = service_response(5, MmsOperation::Identify, &mut output);
    deliver(&mut scheduler, &mut right, &output[..n]);
    assert!(
        scheduler
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    assert_eq!(scheduler.pending_count(), 2);
    scheduler
        .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
        .unwrap();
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
    deliver(&mut scheduler, &mut right, &output[..n]);
    assert!(matches!(
        scheduler
            .accept_response::<Infallible>(1, MmsResponseLimits::default())
            .unwrap()
            .value,
        BorrowedMmsResponseValue::Negative(_)
    ));
    assert_eq!(scheduler.pending_reads(), 0);
    assert!(
        scheduler
            .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
            .is_err()
    );
    scheduler.cancel::<Infallible>(0).unwrap();
    drop(scheduler);
    assert_eq!(states, [CallerMmsReadState::Finished; 3]);
    assert_eq!(client.pending_count(), 0);
}
#[test]
fn drop_atomic_expiry_and_peer_abort_preserve_independent_ids_and_sequence_fences() {
    for mode in 0..4 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 3];
        let mut client = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut slots,
            CallerMmsInvokeSequence::new(1),
        )
        .unwrap();
        let (mut x, mut y) = ([0xa5; 128], [0xa5; 128]);
        let mut contracts = [contract(&mut x, 1, b"x"), contract(&mut y, 2, b"y")];
        let mut states = [CallerMmsReadState::Ready; 2];
        let mut scheduler = client
            .bind_read_scheduler::<Infallible>(&mut contracts, &mut states)
            .unwrap();
        scheduler.queue::<Infallible>(0, 5).unwrap();
        scheduler.queue::<Infallible>(1, 50).unwrap();
        scheduler
            .queue_other::<Infallible>(
                3,
                50,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default(),
            )
            .unwrap();
        drop(drain_acse(scheduler.acse_mut(), 1));
        match mode {
            0 => {}
            1 => {
                let mut expired = [0xa5; 1];
                assert!(
                    scheduler
                        .expire_into::<Infallible>(50, &mut expired)
                        .is_err()
                );
                assert_eq!(expired, [0xa5]);
                assert_eq!(scheduler.pending_reads(), 2);
                let mut expired = [0; 3];
                assert_eq!(
                    scheduler
                        .expire_into::<Infallible>(5, &mut expired)
                        .unwrap(),
                    1
                );
                assert_eq!(expired[0], 1);
                assert_eq!(scheduler.state(0), Some(CallerMmsReadState::Finished));
                assert_eq!(scheduler.state(1), Some(CallerMmsReadState::Pending));
            }
            2 => {
                right.abort::<Infallible>(abort()).unwrap();
                assert!(matches!(
                    event(&mut scheduler, &mut drain(&mut right, 1)),
                    BorrowedMmsEvent::Aborted(_)
                ));
                assert_eq!(scheduler.pending_reads(), 0);
            }
            _ => {
                let mut output = [0; 128];
                let n = read_reply(&mut output, 1, b"x");
                deliver(&mut scheduler, &mut right, &output[..n]);
                assert!(matches!(
                    scheduler.accept_response::<Infallible>(5, MmsResponseLimits::default()),
                    Err(TypedMmsClientError::Runner(BorrowedMmsRunnerError::Client(
                        AssociationError::Confirmed(ConfirmedError::DeadlineElapsed(1))
                    )))
                ));
                assert_eq!(scheduler.state(0), Some(CallerMmsReadState::Finished));
            }
        }
        drop(scheduler);
        assert_eq!(states, [CallerMmsReadState::Finished; 2]);
        assert_eq!(client.invoke_sequence().unwrap().next_id(), Some(4));
        assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 3);
        assert_eq!(client.pending_count(), usize::from(mode != 2));
        assert_eq!(client.pending_operation(3).is_some(), mode != 2);
    }
}
#[test]
fn binding_and_admission_failures_preserve_owners_and_unused_state_tail() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    let (mut x, mut y, mut z) = ([0xa5; 128], [0xa5; 128], [0xa5; 128]);
    let mut contracts = [contract(&mut x, 9, b"x"), contract(&mut y, 9, b"y")];
    let lengths = [contracts[0].encoded_len(), contracts[1].encoded_len()];
    let mut states = [CallerMmsReadState::Finished; 3];
    assert!(
        client
            .bind_read_scheduler::<Infallible>(&mut contracts, &mut states[..1])
            .is_err()
    );
    assert!(matches!(
        client.bind_read_scheduler::<Infallible>(&mut contracts, &mut states),
        Err(TypedMmsClientError::DuplicateInvokeId(9))
    ));
    assert_eq!(states, [CallerMmsReadState::Finished; 3]);
    assert_eq!(
        lengths,
        [contracts[0].encoded_len(), contracts[1].encoded_len()]
    );
    contracts[1] = contract(&mut z, 10, b"z");
    client
        .queue::<Infallible>(
            9,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    drop(drain_acse(client.acse_mut(), 1));
    assert!(matches!(
        client.bind_read_scheduler::<Infallible>(&mut contracts, &mut states),
        Err(TypedMmsClientError::DuplicateInvokeId(9))
    ));
    assert_eq!(states, [CallerMmsReadState::Finished; 3]);
    client.cancel::<Infallible>(9).unwrap();
    let mut scheduler = client
        .bind_read_scheduler::<Infallible>(&mut contracts, &mut states)
        .unwrap();
    while scheduler
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    assert!(scheduler.queue::<Infallible>(0, 50).is_err());
    assert_eq!(scheduler.state(0), Some(CallerMmsReadState::Ready));
    assert_eq!(scheduler.pending_count(), 0);
    drop(drain_acse(scheduler.acse_mut(), 1));
    scheduler.queue::<Infallible>(0, 50).unwrap();
    assert_eq!(
        scheduler.queue::<Infallible>(1, 50),
        Err(TypedMmsClientError::OperationLimit(1))
    );
    assert_eq!(scheduler.state(1), Some(CallerMmsReadState::Ready));
    scheduler.cancel::<Infallible>(0).unwrap();
    scheduler.cancel::<Infallible>(1).unwrap();
    assert!(scheduler.queue::<Infallible>(2, 50).is_err());
    drop(scheduler);
    assert_eq!(states, [CallerMmsReadState::Finished; 3]);
    assert_eq!(client.pending_count(), 0);
}

#[test]
fn incoming_reports_and_same_id_files_preserve_multiple_read_contracts() {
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
        CallerMmsInvokeSequence::new(1),
    )
    .unwrap();
    let (mut x, mut y) = ([0xa5; 128], [0xa5; 128]);
    let mut contracts = [contract(&mut x, 1, b"x"), contract(&mut y, 2, b"y")];
    let mut states = [CallerMmsReadState::Ready; 2];
    let mut session = client
        .bind_read_scheduler::<Infallible>(&mut contracts, &mut states)
        .unwrap();
    session.queue::<Infallible>(0, 50).unwrap();
    session.queue::<Infallible>(1, 50).unwrap();
    drop(drain_acse(session.acse_mut(), 1));
    exercise_read_incoming!(session, right, deliver, event, 1);
    assert_eq!(session.pending_reads(), 2);
    assert_eq!(session.state(0), Some(CallerMmsReadState::Pending));
    assert_eq!(session.state(1), Some(CallerMmsReadState::Pending));
    let mut output = [0; 128];
    for (id, name) in [(2, b"y"), (1, b"x")] {
        let n = read_reply(&mut output, id, name);
        deliver(&mut session, &mut right, &output[..n]);
        assert_eq!(
            session
                .accept_response::<Infallible>(1, MmsResponseLimits::default())
                .unwrap()
                .invoke_id,
            id
        );
    }
    drop(session);
    assert_eq!(states, [CallerMmsReadState::Finished; 2]);
    assert_eq!(client.pending_count(), 0);
    assert_eq!(client.invoke_sequence().unwrap().next_id(), Some(3));
    assert_eq!(client.invoke_sequence().unwrap().admitted_count(), 2);
}

#[test]
fn fresh_independent_ids_do_not_skip_reserved_ready_contracts() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 3];
    let mut client = BorrowedMmsClient::new_with_invoke_sequence(
        left,
        &mut slots,
        CallerMmsInvokeSequence::new(1),
    )
    .unwrap();
    let (mut x, mut y) = ([0xa5; 128], [0xa5; 128]);
    let mut contracts = [contract(&mut x, 1, b"x"), contract(&mut y, 2, b"y")];
    let mut states = [CallerMmsReadState::Ready; 2];
    let mut session = client
        .bind_read_scheduler::<Infallible>(&mut contracts, &mut states)
        .unwrap();
    assert!(
        session
            .queue_other_fresh::<Infallible>(
                99,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert_eq!(session.pending_count(), 0);
    assert_eq!(session.queue::<Infallible>(0, 50).unwrap(), 1);
    assert!(
        session
            .queue_other_fresh::<Infallible>(
                99,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .is_err()
    );
    assert_eq!(session.state(1), Some(CallerMmsReadState::Ready));
    assert_eq!(session.queue::<Infallible>(1, 50).unwrap(), 2);
    assert_eq!(
        session
            .queue_other_fresh::<Infallible>(
                99,
                BorrowedMmsRequest::Identify,
                VariableAccessLimits::default()
            )
            .unwrap(),
        3
    );
    assert_eq!(
        session.queue_other_fresh::<Infallible>(
            99,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default()
        ),
        Err(TypedMmsClientError::OperationLimit(3))
    );
    drop(drain_acse(session.acse_mut(), 1));
    let mut expired = [0; 2];
    assert_eq!(
        session.expire_into::<Infallible>(50, &mut expired).unwrap(),
        2
    );
    assert_eq!(expired, [1, 2]);
    assert_eq!(session.pending_count(), 1);
    drop(session);
    assert_eq!(client.invoke_sequence().unwrap().next_id(), Some(4));
    client.cancel::<Infallible>(3).unwrap();
}

#[test]
fn graceful_scheduler_shutdown_preserves_ready_plans_on_refusal_and_finishes_on_acceptance() {
    for conclude in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut slots = [MmsOperationSlot::EMPTY; 2];
        let mut ids = [0; 4];
        let mut client = BorrowedMmsClient::new_with_invoke_history(
            left,
            &mut slots,
            CallerMmsInvokeHistory::new(&mut ids),
        )
        .unwrap();
        let (mut x, mut y) = ([0xa5; 128], [0xa5; 128]);
        let mut contracts = [contract(&mut x, 1, b"x"), contract(&mut y, 2, b"y")];
        let mut states = [CallerMmsReadState::Ready; 2];
        let mut session = client
            .bind_read_scheduler::<Infallible>(&mut contracts, &mut states)
            .unwrap();
        session.queue::<Infallible>(0, 50).unwrap();
        drop(drain_acse(session.acse_mut(), 1));
        assert!(session.queue_conclude::<Infallible>().is_err());
        assert!(
            session
                .begin_release::<Infallible>(super::super::release_request())
                .is_err()
        );
        assert_eq!(session.state(0), Some(CallerMmsReadState::Pending));
        session.cancel::<Infallible>(0).unwrap();
        exercise_bound_shutdown!(
            session,
            right,
            event,
            conclude,
            {
                assert_eq!(session.state(1), Some(CallerMmsReadState::Ready));
            },
            {
                assert_eq!(session.state(1), Some(CallerMmsReadState::Finished));
            }
        );
        assert_eq!(session.state(1), Some(CallerMmsReadState::Finished));
        drop(session);
        assert!(client.invoke_history().unwrap().contains(1));
        assert!(client.invoke_history().unwrap().contains(99));
        assert_eq!(client.invoke_history().unwrap().contains(100), conclude);
        assert_eq!(states, [CallerMmsReadState::Finished; 2]);
    }
}
