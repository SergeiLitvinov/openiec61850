//! Shared CO lifecycle with caller buffers, borrowed Data and deterministic polling.
use core::cell::Cell;
use openiec61850_mms::{data::*, server::control::*};
fn request(value: &[u8], owner: u64, number: u8) -> ControlRequest<'_> {
    ControlRequest {
        association: AssociationId(owner),
        encoded_value: value,
        origin: ControlOrigin {
            category: 1,
            identifier: b"station",
        },
        control_number: number,
        test: false,
        checks: CheckOptions::new(true, false),
        operate_at: None,
    }
}
#[test]
fn all_four_models_share_select_operate_termination_and_replay_contracts() {
    for model in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let mut value = [];
        let mut origin = [];
        let mut control = CallerControlObject::new(
            ControlPolicy {
                model,
                ..Default::default()
            },
            &mut value,
            &mut origin,
        );
        let selected = matches!(
            model,
            ControlModel::SelectBeforeOperate | ControlModel::SelectBeforeOperateEnhanced
        );
        let enhanced = matches!(
            model,
            ControlModel::DirectEnhanced | ControlModel::SelectBeforeOperateEnhanced
        );
        let mut calls = 0;
        let mut handler = |op: CallerControlOperation<'_>| {
            assert_eq!(op.value, BorrowedData::Integer(7));
            assert_eq!(op.origin.identifier, b"station");
            assert!(op.checks.interlock());
            calls += 1;
            Ok::<_, ()>(())
        };
        if selected {
            assert_eq!(
                control.operate(request(&[0x85, 1, 7], 1, 3), 0, &mut handler),
                Err(ControlError::NotSelected)
            );
            control.select(AssociationId(1), 0).unwrap();
        } else {
            assert_eq!(
                control.select(AssociationId(1), 0),
                Err(ControlError::SelectionNotSupported)
            );
        }
        let outcome = control
            .operate(request(&[0x85, 1, 7], 1, 3), 1, &mut handler)
            .unwrap();
        assert_eq!(
            outcome,
            if enhanced {
                ControlOutcome::AwaitingTermination
            } else {
                ControlOutcome::Completed
            }
        );
        if enhanced {
            assert_eq!(
                control.terminate(AssociationId(2), 3, CommandTermination::Success),
                Err(ControlError::TerminationMismatch)
            );
            control
                .terminate(
                    AssociationId(1),
                    3,
                    CommandTermination::Failure {
                        additional_cause: 9,
                    },
                )
                .unwrap();
        }
        assert_eq!(
            control.operate(request(&[0x85, 1, 7], 1, 3), 2, &mut handler),
            Err(ControlError::DuplicateControlNumber(3))
        );
        assert_eq!(calls, 1);
    }
}
#[test]
fn scheduled_commands_copy_input_and_origin_then_execute_once() {
    let mut bytes = [0x55; 16];
    let mut origin = [0x66; 16];
    let mut control = CallerControlObject::new(
        ControlPolicy {
            model: ControlModel::DirectEnhanced,
            ..Default::default()
        },
        &mut bytes,
        &mut origin,
    );
    let calls = Cell::new(0);
    let mut handler = |op: CallerControlOperation<'_>| {
        assert_eq!(op.value, BorrowedData::Integer(7));
        assert_eq!(op.origin.identifier, b"station");
        assert_eq!(op.control_number, 255);
        assert!(op.test);
        calls.set(calls.get() + 1);
        Ok::<_, ()>(())
    };
    {
        let mut input = [0x85, 1, 7];
        let mut who = *b"station";
        let mut r = request(&input, 1, 255);
        r.origin.identifier = &who;
        r.operate_at = Some(10);
        r.test = true;
        assert_eq!(
            control.operate(r, 0, &mut handler),
            Ok(ControlOutcome::Scheduled)
        );
        input.fill(0);
        who.fill(0);
    }
    assert_eq!(control.wake_at(), Some(10));
    assert_eq!(control.poll(9, &mut handler), Ok(None));
    assert_eq!(
        control.poll(10, &mut handler),
        Ok(Some(ControlOutcome::AwaitingTermination))
    );
    assert_eq!(control.poll(11, &mut handler), Ok(None));
    assert_eq!(calls.get(), 1);
    control
        .terminate(AssociationId(1), 255, CommandTermination::Success)
        .unwrap();
    let storage = control.into_storage();
    assert_eq!(storage.value(), []);
    assert_eq!(storage.origin(), []);
    let (value, origin) = storage.into_buffers();
    assert!(value[3..].iter().all(|v| *v == 0x55));
    assert!(origin[7..].iter().all(|v| *v == 0x66));
}
#[test]
fn insufficient_retained_storage_preserves_selection_and_buffers_before_retry() {
    for origin_short in [false, true] {
        let mut bytes = [0x55; 3];
        let mut origin = [0x66; 7];
        let mut control = CallerControlObject::new(
            ControlPolicy::default(),
            if origin_short {
                &mut bytes
            } else {
                &mut bytes[..2]
            },
            if origin_short {
                &mut origin[..6]
            } else {
                &mut origin
            },
        );
        control.select(AssociationId(1), 0).unwrap();
        let state = control.state();
        let mut r = request(&[0x85, 1, 7], 1, 1);
        r.operate_at = Some(10);
        let mut handler = |_: CallerControlOperation<'_>| -> Result<(), ()> {
            panic!("capacity refusal must not execute")
        };
        let result = control.operate(r, 1, &mut handler);
        if origin_short {
            assert!(matches!(result, Err(ControlError::OriginLimit(6))));
        } else {
            assert!(matches!(
                result,
                Err(ControlError::Data(DataError::ResourceLimitExceeded {
                    resource: "scheduled control value storage",
                    limit: 2
                }))
            ));
        }
        assert_eq!(control.state(), state);
        assert_eq!(control.wake_at(), Some(10_000));
        let storage = control.into_storage();
        assert_eq!(storage.value(), []);
        let _ = storage.into_buffers();
        assert_eq!(bytes, [0x55; 3]);
        assert_eq!(origin, [0x66; 7]);
    }
}
#[test]
fn ownership_expiry_cancel_and_disconnect_keep_original_association_policy() {
    for retain in [false, true] {
        let mut bytes = [0; 8];
        let mut origin = [0; 8];
        let mut control = CallerControlObject::new(
            ControlPolicy {
                selection_timeout: 5,
                cancel_scheduled_on_disconnect: !retain,
                ..Default::default()
            },
            &mut bytes,
            &mut origin,
        );
        control.select(AssociationId(1), 0).unwrap();
        assert_eq!(
            control.select(AssociationId(2), 4),
            Err(ControlError::SelectedByAnotherAssociation)
        );
        control.select(AssociationId(2), 5).unwrap();
        assert_eq!(
            control.cancel(AssociationId(1), 5),
            Err(ControlError::NotSelected)
        );
        let mut r = request(&[0x85, 1, 7], 2, 1);
        r.operate_at = Some(20);
        let calls = Cell::new(0);
        let mut handler = |_: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<_, ()>(())
        };
        control.operate(r, 6, &mut handler).unwrap();
        control.disconnect(AssociationId(99));
        assert_eq!(control.wake_at(), Some(20));
        control.disconnect(AssociationId(2));
        assert_eq!(
            control.poll(20, &mut handler).unwrap(),
            if retain {
                Some(ControlOutcome::Completed)
            } else {
                None
            }
        );
        assert_eq!(calls.get(), i32::from(retain));
        control.select(AssociationId(2), 21).unwrap();
        r.control_number = 2;
        r.operate_at = Some(30);
        control.operate(r, 22, &mut handler).unwrap();
        control.cancel(AssociationId(2), 23).unwrap();
        assert_eq!(control.poll(30, &mut handler), Ok(None));
    }
}
#[test]
fn malformed_input_and_failed_application_do_not_become_successful_replays() {
    let mut bytes = [0; 32];
    let mut origin = [0; 8];
    let mut control = CallerControlObject::new(ControlPolicy::default(), &mut bytes, &mut origin);
    let calls = Cell::new(0);
    let mut handler = |_: CallerControlOperation<'_>| {
        calls.set(calls.get() + 1);
        Err::<(), _>("actuator")
    };
    control.select(AssociationId(1), 0).unwrap();
    assert!(matches!(
        control.operate(request(&[0xa2, 3, 0x83, 2, 0], 1, 1), 1, &mut handler),
        Err(ControlError::Data(_))
    ));
    assert!(matches!(control.state(), ControlState::Selected { .. }));
    assert_eq!(calls.get(), 0);
    assert_eq!(
        control.operate(request(&[0x85, 1, 7], 1, 1), 1, &mut handler),
        Err(ControlError::Application("actuator"))
    );
    assert_eq!(control.state(), ControlState::Idle);
    control.select(AssociationId(1), 2).unwrap();
    let mut r = request(&[0x85, 1, 7], 1, 1);
    r.operate_at = Some(10);
    control.operate(r, 3, &mut handler).unwrap();
    assert_eq!(
        control.poll(10, &mut handler),
        Err(ControlError::Application("actuator"))
    );
    assert_eq!(control.poll(11, &mut handler), Ok(None));
    assert_eq!(calls.get(), 2);
    let storage = control.into_storage();
    assert_eq!(storage.value(), []);
    assert_eq!(storage.origin(), []);
}
#[test]
fn borrowed_nested_values_and_ctl_num_wrap_need_no_expanded_containers() {
    let mut bytes = [];
    let mut origin = [];
    let mut control = CallerControlObject::new(
        ControlPolicy {
            model: ControlModel::Direct,
            ..Default::default()
        },
        &mut bytes,
        &mut origin,
    );
    let mut handler = |op: CallerControlOperation<'_>| {
        let BorrowedData::Structure(values) = op.value else {
            panic!()
        };
        assert_eq!(values.iter().next(), Some(BorrowedData::Integer(7)));
        Ok::<_, ()>(())
    };
    for n in [255, 0] {
        control
            .operate(request(&[0xa2, 3, 0x85, 1, 7], 1, n), 0, &mut handler)
            .unwrap();
    }
    assert_eq!(
        control.select(AssociationId(1), u64::MAX),
        Err(ControlError::SelectionNotSupported)
    );
}

#[test]
fn deadline_and_request_limits_refuse_before_any_actuation() {
    let mut value = [0; 8];
    let mut origin = [0; 8];
    let mut control = CallerControlObject::new(
        ControlPolicy {
            selection_timeout: 5,
            max_origin_size: 7,
            ..Default::default()
        },
        &mut value,
        &mut origin,
    );
    assert_eq!(
        control.select(AssociationId(1), u64::MAX),
        Err(ControlError::TimeOverflow)
    );
    assert_eq!(control.state(), ControlState::Idle);
    control.select(AssociationId(1), 0).unwrap();
    let mut r = request(&[0x85, 1, 7], 1, 1);
    r.operate_at = Some(1);
    let mut handler = |_: CallerControlOperation<'_>| -> Result<(), ()> {
        panic!("invalid operation must not reach actuator")
    };
    assert_eq!(
        control.operate(r, 2, &mut handler),
        Err(ControlError::ActivationInPast)
    );
    assert!(matches!(control.state(), ControlState::Selected { .. }));
    r.operate_at = None;
    r.origin.identifier = b"too long origin";
    assert_eq!(
        control.operate(r, 2, &mut handler),
        Err(ControlError::OriginLimit(7))
    );
}

#[test]
fn polling_selection_deadline_releases_wakeup_without_an_actuator_call() {
    let mut value = [];
    let mut origin = [];
    let mut control = CallerControlObject::new(
        ControlPolicy {
            selection_timeout: 5,
            ..Default::default()
        },
        &mut value,
        &mut origin,
    );
    let mut handler =
        |_: CallerControlOperation<'_>| -> Result<(), ()> { panic!("expiry must not actuate") };
    control.select(AssociationId(1), 0).unwrap();
    assert_eq!(control.wake_at(), Some(5));
    assert_eq!(control.poll(4, &mut handler), Ok(None));
    assert!(matches!(control.state(), ControlState::Selected { .. }));
    assert_eq!(control.poll(5, &mut handler), Ok(None));
    assert_eq!(control.state(), ControlState::Idle);
    assert_eq!(control.wake_at(), None);
}
