//! Async original-owner four-model controls and preserved error diagnostics.
use super::*;
use super::{
    async_compound::{drive, send},
    control_polling::{ack, command, metadata, opened, report},
};
use crate::ied::{
    IedClient,
    asynchronous::AsyncControlOutcome,
    blocking::IedError,
    control::{CommandTermination, ControlAction as Action},
};
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep four-model ownership transfer and explicit termination ordering in one scenario"
)]
fn async_control_all_models_keep_select_operate_and_termination_explicit() {
    for model in 1..=4 {
        let (mut client, mut server, stats, mut session) = opened(model);
        let mut wake = TestIedWake::default();
        let input = command();
        let mut receipt = None;
        if model == 2 || model == 4 {
            let (renewed, term) = {
                let mut adapter = client.asynchronous(&mut wake);
                drive(
                    adapter.control_step(
                        &mut session,
                        Action::Select,
                        Some(&input),
                        &mut receipt,
                        context(),
                    ),
                    &mut server,
                    |server, request| {
                        if let Ok((id, _)) = decode_read_request(&request) {
                            send(
                                server,
                                &read_response(
                                    id,
                                    vec![AccessResult::Success(Data::VisibleString(b"selected"))],
                                ),
                            );
                        } else if crate::variable_access::type_description::decode_request(
                            &request,
                            crate::variable_access::type_description::TypeLimits::default(),
                        )
                        .is_ok()
                        {
                            metadata(server, &request);
                        } else {
                            let (id, _) = decode_write_request(&request).unwrap();
                            ack(server, id, WriteResult::Success);
                        }
                    },
                )
                .unwrap()
            };
            assert!(term.is_none());
            session = renewed;
            assert!(session.pending());
        }
        let (renewed, term) = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.control_step(
                    &mut session,
                    Action::Operate,
                    Some(&input),
                    &mut receipt,
                    context(),
                ),
                &mut server,
                |server, request| {
                    if crate::variable_access::type_description::decode_request(
                        &request,
                        crate::variable_access::type_description::TypeLimits::default(),
                    )
                    .is_ok()
                    {
                        metadata(server, &request);
                    } else {
                        let (id, request) = decode_write_request(&request).unwrap();
                        let [Data::Structure(values)] = request.values.as_slice() else {
                            panic!();
                        };
                        assert_eq!(values[0], Data::Boolean(true));
                        assert_eq!(values[3], Data::Unsigned(0));
                        if model >= 3 {
                            report(server, false);
                        }
                        ack(server, id, WriteResult::Success);
                    }
                },
            )
            .unwrap()
        };
        session = renewed;
        assert!(term.is_none());
        assert_eq!(session.pending(), model >= 3);
        assert_eq!(receipt.unwrap().outcome, AsyncControlOutcome::Complete);
        if model >= 3 {
            assert_eq!(
                receipt.unwrap().termination,
                Some(CommandTermination::Success)
            );
            let writes = stats.writes.get();
            let (renewed, term) = {
                let mut adapter = client.asynchronous(&mut wake);
                drive(
                    adapter.control_step(
                        &mut session,
                        Action::WaitTermination,
                        None,
                        &mut receipt,
                        context(),
                    ),
                    &mut server,
                    |_, _| panic!("stored termination needs no command"),
                )
            }
            .unwrap();
            session = renewed;
            assert_eq!(term, Some(CommandTermination::Success));
            assert_eq!(
                receipt.unwrap().termination,
                Some(CommandTermination::Success)
            );
            assert_eq!(receipt.unwrap().initial_invoke_id, 0);
            assert_eq!(stats.writes.get(), writes);
        }
        assert!(!session.pending());
        assert!(session.active());
        session.finish(&mut client).unwrap();
        assert!(!client.has_suspended_control());
        assert_eq!(stats.drops.get(), 0);
    }
}
#[test]
fn async_control_readonly_open_and_early_negative_keep_original_diagnostic() {
    let (mms, mut server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let mut session = {
        let mut adapter = client.asynchronous(&mut wake);
        drive(
            adapter.control_open("LD/XCBR1.Pos", context()),
            &mut server,
            |server, request| {
                if let Ok((id, _)) = decode_read_request(&request) {
                    send(
                        server,
                        &read_response(id, vec![AccessResult::Success(Data::Integer(3))]),
                    );
                } else {
                    metadata(server, &request);
                }
            },
        )
        .unwrap()
    };
    assert!(client.has_suspended_control());
    let input = command();
    let mut receipt = None;
    let result = {
        let mut adapter = client.asynchronous(&mut wake);
        drive(
            adapter.control_step(
                &mut session,
                Action::Operate,
                Some(&input),
                &mut receipt,
                context(),
            ),
            &mut server,
            |server, request| {
                if crate::variable_access::type_description::decode_request(
                    &request,
                    crate::variable_access::type_description::TypeLimits::default(),
                )
                .is_ok()
                {
                    metadata(server, &request);
                } else {
                    let (id, _) = decode_write_request(&request).unwrap();
                    report(server, true);
                    ack(server, id, WriteResult::Failure(3));
                }
            },
        )
    };
    assert!(matches!(result, Err(IedError::Access(3))));
    let receipt = receipt.unwrap();
    assert_eq!(receipt.outcome, AsyncControlOutcome::Failed);
    assert_eq!(
        receipt.termination,
        Some(CommandTermination::Failure {
            error: 1,
            additional_cause: 23
        })
    );
    assert_eq!(stats.drops.get(), 1);
}
#[test]
fn async_control_wrong_source_refusal_and_pending_drop_preserve_token_contract() {
    let (mut client, _server, stats, mut session) = opened(1);
    let (mms, _, _) = pair();
    let mut other = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut wake = TestIedWake::default();
    let mut receipt = None;
    let input = command();
    {
        let mut adapter = other.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.control_step(
            &mut session,
            Action::Operate,
            Some(&input),
            &mut receipt,
            context(),
        ));
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
    }
    assert!(receipt.is_none());
    assert!(session.active());
    assert_eq!(wake.arms, 0);
    {
        let mut adapter = client.asynchronous(&mut wake);
        drop(adapter.control_step(
            &mut session,
            Action::Operate,
            Some(&input),
            &mut receipt,
            context(),
        ));
    }
    assert!(session.active());
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.control_step(
            &mut session,
            Action::Operate,
            Some(&input),
            &mut receipt,
            context(),
        ));
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert!(!session.active());
    assert_eq!(receipt.unwrap().outcome, AsyncControlOutcome::Abandoned);
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
}

#[test]
fn async_normal_scheduled_cancel_stays_explicit_and_checks_same_parameters() {
    let (mut client, mut server, stats, mut session) = opened(1);
    let mut wake = TestIedWake::default();
    let mut receipt = None;
    let mut input = command();
    input.operate_at = Some([1; 8]);
    for action in [Action::Operate, Action::Cancel] {
        if action == Action::Cancel {
            assert!(session.pending());
            assert!(session.finish(&mut client).is_err());
            let mut wrong = input.clone();
            wrong.value = Data::Boolean(false);
            {
                let mut adapter = client.asynchronous(&mut wake);
                let mut future = Box::pin(adapter.control_step(
                    &mut session,
                    action,
                    Some(&wrong),
                    &mut receipt,
                    context(),
                ));
                assert!(matches!(
                    future
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(_))
                ));
            }
            assert!(session.active());
            assert!(receipt.is_none());
        }
        let (renewed, _) = {
            let mut adapter = client.asynchronous(&mut wake);
            drive(
                adapter.control_step(&mut session, action, Some(&input), &mut receipt, context()),
                &mut server,
                |server, request| {
                    if crate::variable_access::type_description::decode_request(
                        &request,
                        crate::variable_access::type_description::TypeLimits::default(),
                    )
                    .is_ok()
                    {
                        metadata(server, &request);
                    } else {
                        let (id, request) = decode_write_request(&request).unwrap();
                        let [Data::Structure(fields)] = request.values.as_slice() else {
                            panic!();
                        };
                        assert_eq!(fields[0], Data::Boolean(true));
                        assert_eq!(fields[3], Data::Unsigned(0));
                        ack(server, id, WriteResult::Success);
                    }
                },
            )
            .unwrap()
        };
        session = renewed;
    }
    assert!(!session.pending());
    session.finish(&mut client).unwrap();
    assert_eq!(stats.drops.get(), 0);
    assert_eq!(wake.disarms, 2);
}

#[test]
fn async_control_drop_after_early_diagnostic_keeps_first_evidence() {
    let (mut client, mut server, stats, mut session) = opened(3);
    let mut wake = TestIedWake::default();
    let mut receipt = None;
    let input = command();
    let mut writes = 0;
    {
        let mut adapter = client.asynchronous(&mut wake);
        let mut future = Box::pin(adapter.control_step(
            &mut session,
            Action::Operate,
            Some(&input),
            &mut receipt,
            context(),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..300 {
            assert!(future.as_mut().poll(&mut cx).is_pending());
            if let MmsPumpStatus::Event(MmsEvent::Data(request)) =
                server.pump(context(), 1).unwrap()
            {
                if crate::variable_access::type_description::decode_request(
                    &request,
                    crate::variable_access::type_description::TypeLimits::default(),
                )
                .is_ok()
                {
                    metadata(&mut server, &request);
                } else {
                    decode_write_request(&request).unwrap();
                    writes += 1;
                    report(&mut server, true); // Deliberately retain the original Write acknowledgement.
                }
            }
        }
    }
    assert_eq!(writes, 1);
    let receipt = receipt.unwrap();
    assert_eq!(receipt.outcome, AsyncControlOutcome::Abandoned);
    assert_eq!(
        receipt.termination,
        Some(CommandTermination::Failure {
            error: 1,
            additional_cause: 23
        })
    );
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(wake.disarms, 1);
}
