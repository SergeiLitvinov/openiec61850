//! Retained physical work belongs to its disconnected generation, never a replacement peer.
use super::*;

fn retained<'a>(
    mode: ControlModel,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    value: &'a mut [u8],
    origin: &'a mut [u8],
    buffers: ControlServiceBuffers<'a>,
) -> CallerMmsControlService<'static, 'a> {
    CallerMmsControlService::new(
        binding(mode),
        model,
        CallerControlObject::new(
            ControlPolicy {
                model: mode,
                selection_timeout: 10,
                cancel_scheduled_on_disconnect: false,
                ..ControlPolicy::default()
            },
            value,
            origin,
        ),
        buffers,
        ControlServiceLimits::default(),
        ControlFailureProfile { error: -3 },
    )
    .unwrap()
}

#[test]
fn disconnected_schedule_executes_once_without_orphan_output_and_allows_reused_id() {
    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        for fail in [false, true] {
            fixture(mode, |model| {
                let (mut value, mut origin, mut selection, mut accepted, mut info) = buffers!();
                let mut service = retained(
                    mode,
                    model,
                    &mut value,
                    &mut origin,
                    ControlServiceBuffers {
                        selection: &mut selection,
                        accepted: &mut accepted,
                        information: &mut info,
                    },
                );
                let mut policy = Policy {
                    allow: true,
                    calls: 0,
                };
                let calls = Cell::new(0);
                let mut actuator = |op: CallerControlOperation<'_>| {
                    assert_eq!(op.association, AssociationId(OWNER.id));
                    calls.set(calls.get() + 1);
                    if fail { Err(8) } else { Ok(()) }
                };
                let mut encoded = [0; 256];
                let length = command(&mut encoded, true, 9, 0, 1);
                let mut output = [0; 512];
                if mode == ControlModel::SelectBeforeOperate {
                    dispatch(
                        &mut service,
                        model,
                        SBO,
                        None,
                        OWNER,
                        0,
                        &mut policy,
                        &mut actuator,
                        &mut output,
                    )
                    .unwrap();
                }
                if mode == ControlModel::SelectBeforeOperateEnhanced {
                    dispatch(
                        &mut service,
                        model,
                        SBOW,
                        Some(&encoded[..length]),
                        OWNER,
                        0,
                        &mut policy,
                        &mut actuator,
                        &mut output,
                    )
                    .unwrap();
                }
                dispatch(
                    &mut service,
                    model,
                    OPER,
                    Some(&encoded[..length]),
                    OWNER,
                    0,
                    &mut policy,
                    &mut actuator,
                    &mut output,
                )
                .unwrap();
                assert_eq!(calls.get(), 0);
                service.disconnect(RECONNECTED);
                service.disconnect(OWNER);
                service.disconnect(OWNER);
                for owner in [OWNER, RECONNECTED, OTHER] {
                    assert_eq!(
                        dispatch(
                            &mut service,
                            model,
                            CANCEL,
                            Some(&encoded[..length]),
                            owner,
                            1,
                            &mut policy,
                            &mut actuator,
                            &mut output
                        ),
                        Err(ControlServiceError::Association)
                    );
                }
                assert_eq!(service.poll(model, OWNER, 19, &mut actuator), Ok(None));
                let result = service.poll(model, OWNER, 20, &mut actuator);
                assert_eq!(result.is_err(), fail);
                assert_eq!(calls.get(), 1);
                if !fail
                    && matches!(
                        mode,
                        ControlModel::DirectEnhanced | ControlModel::SelectBeforeOperateEnhanced
                    )
                {
                    service.disconnect(OWNER);
                    let completion = ControlCompletion {
                        association: OWNER,
                        number: 9,
                        termination: CommandTermination::Success,
                        variables: BorrowedVariables::from_names(&[STATUS]),
                        values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(true)]),
                    };
                    let mut scratch = [0; 32];
                    let mut candidates = [CallerMmsWriteBuffer::new(&mut scratch)];
                    assert!(
                        service
                            .complete_events(
                                model,
                                ControlCompletion {
                                    association: RECONNECTED,
                                    ..completion
                                },
                                &mut candidates,
                                20,
                                &mut [],
                                None
                            )
                            .is_err()
                    );
                    let mut empty = [];
                    assert!(
                        service
                            .complete_events(model, completion, &mut empty, 20, &mut [], None)
                            .is_err()
                    );
                    assert!(matches!(
                        service.state(),
                        ControlState::AwaitingTermination { .. }
                    ));
                    service
                        .complete_events(model, completion, &mut candidates, 20, &mut [], None)
                        .unwrap();
                    assert_eq!(
                        model.get(STATUS).unwrap().value().unwrap(),
                        BorrowedData::Boolean(true)
                    );
                }
                assert_eq!(service.state(), ControlState::Idle);
                assert!(service.information(OWNER).is_none());
                assert!(service.information(RECONNECTED).is_none());
                assert_eq!(service.poll(model, OWNER, 21, &mut actuator), Ok(None));
                assert_eq!(calls.get(), 1);
                // Same numeric ID and ctlNum are fresh after the original disconnected work ends.
                let length = command(&mut encoded, true, 9, 1, 0);
                let mut fresh = |_: CallerControlOperation<'_>| {
                    calls.set(calls.get() + 1);
                    Ok::<(), u16>(())
                };
                if mode == ControlModel::SelectBeforeOperate {
                    dispatch(
                        &mut service,
                        model,
                        SBO,
                        None,
                        RECONNECTED,
                        22,
                        &mut policy,
                        &mut fresh,
                        &mut output,
                    )
                    .unwrap();
                }
                if mode == ControlModel::SelectBeforeOperateEnhanced {
                    dispatch(
                        &mut service,
                        model,
                        SBOW,
                        Some(&encoded[..length]),
                        RECONNECTED,
                        22,
                        &mut policy,
                        &mut fresh,
                        &mut output,
                    )
                    .unwrap();
                }
                dispatch(
                    &mut service,
                    model,
                    OPER,
                    Some(&encoded[..length]),
                    RECONNECTED,
                    22,
                    &mut policy,
                    &mut fresh,
                    &mut output,
                )
                .unwrap();
                assert_eq!(calls.get(), 2);
            });
        }
    }
}

#[test]
fn device_poll_and_completion_keep_original_owner_while_another_connection_is_served() {
    for publication in 0..3 {
        fixture(ControlModel::DirectEnhanced, |model| {
            let (mut value, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut service = retained(
                ControlModel::DirectEnhanced,
                model,
                &mut value,
                &mut origin,
                ControlServiceBuffers {
                    selection: &mut selection,
                    accepted: &mut accepted,
                    information: &mut info,
                },
            );
            let mut policy = Policy {
                allow: true,
                calls: 0,
            };
            let mut output = [0; 512];
            let mut encoded = [0; 256];
            let length = command(&mut encoded, true, 9, 0, 1);
            dispatch(
                &mut service,
                model,
                OPER,
                Some(&encoded[..length]),
                OWNER,
                0,
                &mut policy,
                &mut |_: CallerControlOperation<'_>| panic!("not due"),
                &mut output,
            )
            .unwrap();
            let mut controls = [service];
            let mut group =
                CallerMmsControlGroup::new(model, &mut controls, ControlGroupLimits::default())
                    .unwrap();
            group.disconnect(OWNER);
            let mut slots = [];
            let mut lists =
                CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                    .unwrap();
            let mut policy = LocalPolicy;
            let mut candidate = [0; 256];
            let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate)];
            let mut outcomes = [WriteResult::Success];
            let mut services = CallerMmsLocalDataServices::new(
                model,
                &mut lists,
                OTHER.id,
                &mut policy,
                CallerMmsDataServiceBuffers {
                    write_scratch: &mut candidates,
                    write_results: &mut outcomes,
                },
                CallerMmsDataServiceLimits::default(),
            )
            .unwrap();
            let calls = Cell::new(0);
            let mut handler = |target: ObjectName<'_>, operation: CallerControlOperation<'_>| {
                assert_eq!(target, OPER);
                assert_eq!(operation.association, AssociationId(OWNER.id));
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let turn = services
                .poll_control_group(&mut group, 20, 1, &mut handler)
                .unwrap();
            assert_eq!(turn.association, OWNER);
            turn.result.unwrap();
            assert_eq!(calls.get(), 1);
            group.disconnect(OWNER);
            let names = [STATUS];
            let values = [BorrowedData::Boolean(true)];
            let completion = ControlCompletion {
                association: OWNER,
                number: 9,
                termination: CommandTermination::Success,
                variables: BorrowedVariables::from_names(&names),
                values: BorrowedDataValues::from_slice(&values),
            };
            assert_eq!(
                services.complete_control_group(&mut group, OPER, completion),
                Err(ControlServiceError::Association)
            );
            assert!(
                services
                    .complete_device_control_group(
                        &mut group,
                        OPER,
                        ControlCompletion {
                            association: RECONNECTED,
                            ..completion
                        }
                    )
                    .is_err()
            );
            match publication {
                0 => services
                    .complete_device_control_group(&mut group, OPER, completion)
                    .unwrap(),
                1 => services
                    .complete_device_control_group_events(
                        &mut group,
                        OPER,
                        completion,
                        20,
                        &mut [],
                        None,
                    )
                    .unwrap(),
                _ => services
                    .complete_device_control_group_routed_logs(
                        &mut group,
                        OPER,
                        completion,
                        20,
                        &mut [],
                        CallerMmsRoutedLogGroup {
                            destinations: &mut [],
                            logs: &mut [],
                            pending: CallerMmsRoutedLogPending {
                                controls: &mut [],
                                journals: &mut [],
                            },
                        },
                    )
                    .unwrap(),
            }
            assert_eq!(group.control(0).unwrap().state(), ControlState::Idle);
            assert!(group.information_next(OWNER, 1).is_none());
            assert!(group.information_next(OTHER, 1).is_none());
            assert_eq!(
                model.get(STATUS).unwrap().value().unwrap(),
                BorrowedData::Boolean(true)
            );
        });
    }
}
