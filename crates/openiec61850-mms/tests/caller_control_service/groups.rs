//! Shared-model command batches, independent owners and bounded fair polling/output.
use super::*;
pub(super) const OPERS: [ObjectName<'static>; 2] = [OPER, name(b"CSWI2$CO$Pos$Oper")];
const DATA_ARRAY: BorrowedTypeDescription<'static> = BorrowedTypeDescription::Array {
    count: 2,
    element: BorrowedType::from_node(&INTEGER),
};
const MODELS: [ObjectName<'static>; 2] = [MODEL, name(b"CSWI2$CF$Pos$ctlModel")];
const SBOS: [ObjectName<'static>; 2] = [SBO, name(b"CSWI2$CO$Pos$SBO")];
const SBOWS: [ObjectName<'static>; 2] = [SBOW, name(b"CSWI2$CO$Pos$SBOw")];
const CANCELS: [ObjectName<'static>; 2] = [CANCEL, name(b"CSWI2$CO$Pos$Cancel")];
pub(super) fn configuration(index: usize, mode: ControlModel) -> ControlBinding<'static> {
    ControlBinding {
        oper: OPERS[index],
        model: MODELS[index],
        sbo: (mode == ControlModel::SelectBeforeOperate).then_some(SBOS[index]),
        sbow: (mode == ControlModel::SelectBeforeOperateEnhanced).then_some(SBOWS[index]),
        cancel: Some(CANCELS[index]),
        selection_token: if index == 0 {
            b"LD0/CSWI1$CO$Pos"
        } else {
            b"LD0/CSWI2$CO$Pos"
        },
        oper_reference: if index == 0 {
            "LD0/CSWI1$CO$Pos$Oper"
        } else {
            "LD0/CSWI2$CO$Pos$Oper"
        },
    }
}
fn model_fixture(
    profiles: [ControlModel; 2],
    test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>),
) {
    let mut bytes = [[0; 256]; 11];
    let mut index = 0;
    let mut rows = bytes.each_mut().map(|storage| {
        let position = index;
        index += 1;
        if position >= 8 {
            let row = position - 8;
            let numbers = [BorrowedData::Integer(2), BorrowedData::Integer(3)];
            let value = match row {
                0 => BorrowedData::Integer(1),
                1 => BorrowedData::Array(BorrowedDataValues::from_slice(&numbers)),
                _ => BorrowedData::Boolean(false),
            };
            // Use the original static schema while retained Data stays in caller bytes.
            let schema = match row {
                0 => BorrowedType::from_node(&INTEGER),
                1 => BorrowedType::from_node(&DATA_ARRAY),
                _ => BorrowedType::from_node(&BOOLEAN),
            };
            let length =
                encode_data_into_with_limits(value, DataLimits::default(), storage).unwrap();
            return CallerMmsVariable::new(
                [
                    ObjectName::VmdSpecific(b"a"),
                    ObjectName::VmdSpecific(b"b"),
                    ObjectName::VmdSpecific(b"c"),
                ][row],
                CallerMmsValue::attach(
                    storage,
                    length,
                    Some(schema),
                    DataLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap(),
                row != 2,
            );
        }
        let control = position / 4;
        let column = position % 4;
        let normal = profiles[control] == ControlModel::SelectBeforeOperate;
        let mode = match profiles[control] {
            ControlModel::Direct => 1,
            ControlModel::SelectBeforeOperate => 2,
            ControlModel::DirectEnhanced => 3,
            ControlModel::SelectBeforeOperateEnhanced => 4,
        };
        let name = match column {
            0 => OPERS[control],
            1 => MODELS[control],
            2 if normal => SBOS[control],
            2 => SBOWS[control],
            _ => CANCELS[control],
        };
        let (length, schema) = match column {
            1 => (
                encode_data_into_with_limits(
                    BorrowedData::Integer(mode),
                    DataLimits::default(),
                    storage,
                )
                .unwrap(),
                None,
            ),
            2 if normal => (
                encode_data_into_with_limits(
                    BorrowedData::VisibleString(b""),
                    DataLimits::default(),
                    storage,
                )
                .unwrap(),
                None,
            ),
            _ => (
                command(storage, false, 0, 0, 0),
                Some(BorrowedType::from_node(&SCHEMA)),
            ),
        };
        CallerMmsVariable::new(
            name,
            CallerMmsValue::attach(
                storage,
                length,
                schema,
                DataLimits::default(),
                TypeLimits::default(),
            )
            .unwrap(),
            false,
        )
    });
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&mut model);
}
fn endpoint_at<'a>(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    index: usize,
    mode: ControlModel,
    value: &'a mut [u8],
    origin: &'a mut [u8],
    buffers: ControlServiceBuffers<'a>,
) -> CallerMmsControlService<'static, 'a> {
    CallerMmsControlService::new(
        configuration(index, mode),
        model,
        CallerControlObject::new(
            ControlPolicy {
                model: mode,
                selection_timeout: 10,
                ..Default::default()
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
pub(super) fn with_group(
    profiles: [ControlModel; 2],
    test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>, &mut CallerMmsControlGroup<'_, 'static, '_>),
) {
    with_endpoints(profiles, |model, endpoints| {
        let mut group =
            CallerMmsControlGroup::new(model, endpoints, ControlGroupLimits::default()).unwrap();
        test(model, &mut group);
    });
}
fn with_endpoints(
    profiles: [ControlModel; 2],
    test: impl FnOnce(
        &mut CallerMmsModel<'_, '_, '_, '_>,
        &mut [CallerMmsControlService<'static, '_>; 2],
    ),
) {
    model_fixture(profiles, |model| {
        let mut command_buffers = [[0; 256]; 2];
        let mut origin_buffers = [[0; 64]; 2];
        let mut selections = [[0; 256]; 2];
        let mut accepted = [[0; 256]; 2];
        let mut info = [[0; 512]; 2];
        let [value0, value1] = &mut command_buffers;
        let [origin0, origin1] = &mut origin_buffers;
        let [select0, select1] = &mut selections;
        let [accepted0, accepted1] = &mut accepted;
        let [info0, info1] = &mut info;
        let mut endpoints = [
            endpoint_at(
                model,
                0,
                profiles[0],
                value0,
                origin0,
                ControlServiceBuffers {
                    selection: select0,
                    accepted: accepted0,
                    information: info0,
                },
            ),
            endpoint_at(
                model,
                1,
                profiles[1],
                value1,
                origin1,
                ControlServiceBuffers {
                    selection: select1,
                    accepted: accepted1,
                    information: info1,
                },
            ),
        ];
        test(model, &mut endpoints);
    });
}
pub(super) struct GroupPolicy {
    pub denied: Option<ObjectName<'static>>,
    pub calls: usize,
}
impl ControlServicePolicy for GroupPolicy {
    fn authorize(&mut self, r: ControlAccessRequest<'_>) -> bool {
        self.calls += 1;
        Some(r.attribute) != self.denied
    }
    fn activation_time(&mut self, _: [u8; 8], _: u64) -> Option<u64> {
        Some(20)
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Keep original connection, callbacks and observed output boundaries explicit"
)]
pub(super) fn dispatch_group<H: CallerControlGroupHandler<Error = u16>>(
    group: &mut CallerMmsControlGroup<'_, 'static, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    request: BorrowedMmsRequest<'_>,
    association: CallerMmsReportAssociation,
    now: u64,
    policy: &mut GroupPolicy,
    handler: &mut H,
    refusals: &mut Vec<(usize, ControlServiceError)>,
    output: &mut [u8],
) -> Result<Option<usize>, ControlServiceError> {
    let mut value = [0; 256];
    let mut bytes = [0; 256];
    let mut candidates = [CallerMmsWriteBuffer::new(&mut bytes)];
    let mut writes = [WriteResult::Failure(0); 4];
    let mut reads = [BorrowedAccessResult::Failure(0); 4];
    let mut reply = [0; 512];
    let mut d = ControlDispatch {
        association,
        now,
        max_response_bytes: 512,
        policy,
        handler,
        value: &mut value,
        candidates: &mut candidates,
    };
    let mut workspace = ControlGroupWorkspace {
        writes: &mut writes,
        reads: &mut reads,
        reply: &mut reply,
    };
    group.handle(
        model,
        19,
        request,
        &mut d,
        &mut workspace,
        &mut |failure: ControlGroupFailure<'_>| {
            refusals.push((failure.index, failure.error.clone()));
            i64::MIN
        },
        output,
    )
}
pub(super) fn write<'a>(
    names: &'a [ObjectName<'a>],
    values: &'a [BorrowedData<'a>],
) -> BorrowedMmsRequest<'a> {
    BorrowedMmsRequest::Write(BorrowedWriteRequest {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(names)),
        values: BorrowedDataValues::from_slice(values),
    })
}
fn read<'a>(names: &'a [ObjectName<'a>]) -> BorrowedMmsRequest<'a> {
    BorrowedMmsRequest::Read(BorrowedReadRequest {
        specification_with_result: true,
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(names)),
    })
}
pub(super) fn payloads(storage: &mut [[u8; 256]; 2], at: u8) -> [usize; 2] {
    storage
        .each_mut()
        .map(|bytes| command(bytes, true, 8, 1, at))
}
pub(super) fn complete(
    group: &mut CallerMmsControlGroup<'_, '_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    index: usize,
) {
    group
        .complete(
            model,
            OPERS[index],
            ControlCompletion {
                association: OWNER,
                number: 8,
                termination: CommandTermination::Success,
                variables: BorrowedVariables::from_names(&[]),
                values: BorrowedDataValues::from_slice(&[]),
            },
            &mut [],
        )
        .unwrap();
}

#[test]
fn write_batch_preflights_the_entire_worst_case_reply_before_any_actuator_or_policy() {
    with_group([ControlModel::Direct; 2], |model, group| {
        let mut storage = [[0; 256]; 2];
        let lengths = payloads(&mut storage, 0);
        let values = [
            decode_data_borrowed_with_limits(&storage[0][..lengths[0]], DataLimits::default())
                .unwrap(),
            decode_data_borrowed_with_limits(&storage[1][..lengths[1]], DataLimits::default())
                .unwrap(),
        ];
        let worst = [WriteResult::Failure(i64::MIN); 2];
        let mut expected = [0; 512];
        let required = encode_write_response_into(19, &worst, &mut expected).unwrap();
        let mut policy = GroupPolicy {
            denied: None,
            calls: 0,
        };
        let calls = Cell::new(0);
        let mut handler = |target: ObjectName<'_>, _: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            assert_eq!(target, OPERS[calls.get() - 1]);
            Ok::<(), u16>(())
        };
        let mut refusals = Vec::new();
        for capacity in 0..required {
            let mut out = [0xa5; 512];
            assert!(matches!(
                dispatch_group(
                    group,
                    model,
                    write(&OPERS, &values),
                    OWNER,
                    0,
                    &mut policy,
                    &mut handler,
                    &mut refusals,
                    &mut out[..capacity]
                ),
                Err(ControlServiceError::Capacity { .. })
            ));
            assert_eq!(out, [0xa5; 512]);
            assert_eq!(policy.calls, 0);
            assert_eq!(calls.get(), 0);
            assert_eq!(
                refusals,
                [] as [(
                    usize,
                    openiec61850_mms::server::control_service::ControlServiceError
                ); 0]
            );
        }
        let mut out = [0; 512];
        let length = dispatch_group(
            group,
            model,
            write(&OPERS, &values),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut refusals,
            &mut out,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            decode_write_response_borrowed(&out[..length])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            [WriteResult::Success; 2]
        );
        assert_eq!(calls.get(), 2);
    });
}

#[test]
fn independent_write_outcomes_preserve_success_and_original_failed_command_cache() {
    with_group(
        [ControlModel::Direct, ControlModel::DirectEnhanced],
        |model, group| {
            let mut storage = [[0; 256]; 2];
            let lengths = payloads(&mut storage, 0);
            let values = [
                decode_data_borrowed_with_limits(&storage[0][..lengths[0]], DataLimits::default())
                    .unwrap(),
                decode_data_borrowed_with_limits(&storage[1][..lengths[1]], DataLimits::default())
                    .unwrap(),
            ];
            let original = model.get(OPERS[1]).unwrap().encoded().to_vec();
            let mut policy = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let calls = Cell::new(0);
            let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
                calls.set(calls.get() + 1);
                if calls.get() == 2 { Err(42) } else { Ok(()) }
            };
            let mut refused = Vec::new();
            let mut out = [0; 512];
            let n = dispatch_group(
                group,
                model,
                write(&OPERS, &values),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut refused,
                &mut out,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&out[..n])
                    .unwrap()
                    .1
                    .iter()
                    .collect::<Vec<_>>(),
                [WriteResult::Success, WriteResult::Failure(i64::MIN)]
            );
            assert_eq!(
                model.get(OPERS[0]).unwrap().encoded(),
                &storage[0][..lengths[0]]
            );
            assert_eq!(model.get(OPERS[1]).unwrap().encoded(), original);
            assert_eq!(
                refused,
                [(
                    1,
                    ControlServiceError::Control(ControlError::Application(42))
                )]
            );
            assert_eq!(group.information_next(OWNER, 2).unwrap().index, 1);
        },
    );
}

#[test]
fn batch_read_sbo_keeps_original_specification_and_independent_owners() {
    with_group([ControlModel::SelectBeforeOperate; 2], |model, group| {
        let mut policy = GroupPolicy {
            denied: None,
            calls: 0,
        };
        let mut handler =
            |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!("SBO Read cannot actuate");
        let mut refused = Vec::new();
        let mut out = [0; 512];
        dispatch_group(
            group,
            model,
            read(&SBOS[1..]),
            OTHER,
            0,
            &mut policy,
            &mut handler,
            &mut refused,
            &mut out,
        )
        .unwrap();
        let n = dispatch_group(
            group,
            model,
            read(&SBOS),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut refused,
            &mut out,
        )
        .unwrap()
        .unwrap();
        let (id, response) = decode_read_response_with_specification_borrowed(
            &out[..n],
            VariableAccessLimits::default(),
        )
        .unwrap();
        assert_eq!(id, 19);
        assert_eq!(
            response.variables,
            Some(BorrowedVariableAccess::ListOfVariables(
                BorrowedVariables::from_names(&SBOS)
            ))
        );
        assert_eq!(
            response.results.iter().collect::<Vec<_>>(),
            [
                BorrowedAccessResult::Success(BorrowedData::VisibleString(
                    configuration(0, ControlModel::SelectBeforeOperate).selection_token
                )),
                BorrowedAccessResult::Failure(i64::MIN)
            ]
        );
        assert_eq!(refused, [(1, ControlServiceError::Association)]);
        group.disconnect(OWNER);
        assert_eq!(group.control(0).unwrap().state(), ControlState::Idle);
        assert!(matches!(
            group.control(1).unwrap().state(),
            ControlState::Selected {
                owner: AssociationId(8),
                ..
            }
        ));
    });
}

#[test]
fn enhanced_batches_complete_independently_and_output_tokens_cannot_cross_controls_or_tables() {
    with_group(
        [ControlModel::SelectBeforeOperateEnhanced; 2],
        |model, group| {
            let mut storage = [[0; 256]; 2];
            let lengths = payloads(&mut storage, 0);
            let values = [
                decode_data_borrowed_with_limits(&storage[0][..lengths[0]], DataLimits::default())
                    .unwrap(),
                decode_data_borrowed_with_limits(&storage[1][..lengths[1]], DataLimits::default())
                    .unwrap(),
            ];
            let mut policy = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let calls = Cell::new(0);
            let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut refused = Vec::new();
            let mut out = [0; 512];
            dispatch_group(
                group,
                model,
                write(&SBOWS, &values),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut refused,
                &mut out,
            )
            .unwrap();
            assert_eq!(calls.get(), 0);
            dispatch_group(
                group,
                model,
                write(&OPERS, &values),
                OWNER,
                1,
                &mut policy,
                &mut handler,
                &mut refused,
                &mut out,
            )
            .unwrap();
            assert_eq!(calls.get(), 2);
            complete(group, model, 0);
            complete(group, model, 1);
            assert!(group.information_next(RECONNECTED, 2).is_none());
            assert!(group.information_next(OWNER, 0).is_none());
            let first = group.information_next(OWNER, 1).unwrap();
            assert_eq!(first.index, 0);
            let token0 = first.token;
            let second = group.information_next(OWNER, 1).unwrap();
            assert_eq!(second.index, 1);
            let token1 = second.token;
            assert_ne!(token0, token1);
            with_group([ControlModel::Direct; 2], |_, other| {
                assert_eq!(
                    other.acknowledge_information(token0),
                    Err(ControlServiceError::GroupConfiguration)
                );
            });
            group.acknowledge_information(token0).unwrap();
            assert_eq!(
                group.acknowledge_information(token0),
                Err(ControlServiceError::Association)
            );
            assert_eq!(group.information_next(OWNER, 2).unwrap().index, 1);
            group.acknowledge_information(token1).unwrap();
            assert!(group.information_next(OWNER, 2).is_none());
        },
    );
}

#[test]
fn bounded_poll_advances_past_failed_scheduled_control_and_never_repeats_actuation() {
    with_group([ControlModel::DirectEnhanced; 2], |model, group| {
        let mut storage = [[0; 256]; 2];
        let lengths = payloads(&mut storage, 1);
        let values = [
            decode_data_borrowed_with_limits(&storage[0][..lengths[0]], DataLimits::default())
                .unwrap(),
            decode_data_borrowed_with_limits(&storage[1][..lengths[1]], DataLimits::default())
                .unwrap(),
        ];
        let mut policy = GroupPolicy {
            denied: None,
            calls: 0,
        };
        let calls = Cell::new(0);
        let mut handler = |target: ObjectName<'_>, _: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            assert_eq!(target, OPERS[2 - calls.get()]);
            if calls.get() == 1 { Err(12) } else { Ok(()) }
        };
        let mut refused = Vec::new();
        let mut out = [0; 512];
        dispatch_group(
            group,
            model,
            write(&OPERS, &values),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut refused,
            &mut out,
        )
        .unwrap();
        assert_eq!(calls.get(), 0);
        assert_eq!(group.wake_at(), Some(20));
        dispatch_group(
            group,
            model,
            write(&OPERS[1..], &values[1..]),
            OWNER,
            1,
            &mut policy,
            &mut handler,
            &mut refused,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            refused,
            [(0, ControlServiceError::Control(ControlError::Busy))]
        );
        let busy = group.information_next(OWNER, 2).unwrap();
        let busy_token = busy.token;
        let busy_frame = busy.encoded.to_vec();
        assert!(group.poll_next(model, 20, 0, &mut handler).is_none());
        assert!(group.poll_next(model, 19, 1, &mut handler).is_none());
        // The preceding bounded scan inspected slot 0, so the first due attempt starts at slot 1.
        let first = group.poll_next(model, 20, 1, &mut handler).unwrap();
        assert_eq!(first.index, 1);
        assert_eq!(
            first.result,
            Err(ControlServiceError::Control(ControlError::Application(12)))
        );
        let second = group.poll_next(model, 20, 1, &mut handler).unwrap();
        assert_eq!(second.index, 0);
        assert_eq!(second.result, Ok(Some(ControlOutcome::AwaitingTermination)));
        assert!(group.poll_next(model, 21, 2, &mut handler).is_none());
        assert_eq!(calls.get(), 2);
        assert_eq!(group.wake_at(), None);
        let retained = group.information_next(OWNER, 2).unwrap();
        assert_eq!(retained.index, 1);
        assert_eq!(retained.token, busy_token);
        assert_eq!(retained.encoded, busy_frame);
        group.acknowledge_information(busy_token).unwrap();
        assert_eq!(group.wake_at(), Some(0));
        let deferred = group.poll_next(model, 21, 2, &mut handler).unwrap();
        assert_eq!(deferred.index, 1);
        assert_eq!(deferred.result, Ok(None));
        let failure = group.information_next(OWNER, 2).unwrap();
        assert_eq!(failure.index, 1);
        assert_ne!(failure.token, busy_token);
        assert_ne!(failure.encoded, busy_frame);
        let decoded =
            decode_information_report_borrowed(failure.encoded, InformationReportLimits::default())
                .unwrap();
        assert_eq!(decoded.results.iter().count(), 2);
        assert_eq!(calls.get(), 2);
        assert_eq!(group.wake_at(), None);
    });
}

#[test]
fn mixed_batches_and_cardinality_errors_refuse_before_any_command() {
    with_group([ControlModel::Direct; 2], |model, group| {
        let mut storage = [[0; 256]; 2];
        let lengths = payloads(&mut storage, 0);
        let values = [
            decode_data_borrowed_with_limits(&storage[0][..lengths[0]], DataLimits::default())
                .unwrap(),
            decode_data_borrowed_with_limits(&storage[1][..lengths[1]], DataLimits::default())
                .unwrap(),
        ];
        let mut policy = GroupPolicy {
            denied: None,
            calls: 0,
        };
        let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
            panic!("invalid batch cannot actuate")
        };
        let mut refused = Vec::new();
        for request in [
            write(&[OPERS[0], ObjectName::VmdSpecific(b"ordinary")], &values),
            write(&OPERS, &values[..1]),
        ] {
            let mut out = [0xa5; 512];
            assert_eq!(
                dispatch_group(
                    group,
                    model,
                    request,
                    OWNER,
                    0,
                    &mut policy,
                    &mut handler,
                    &mut refused,
                    &mut out
                ),
                Err(ControlServiceError::RequestProfile)
            );
            assert_eq!(out, [0xa5; 512]);
        }
        assert_eq!(policy.calls, 0);
        assert_eq!(
            refused,
            [] as [(
                usize,
                openiec61850_mms::server::control_service::ControlServiceError
            ); 0]
        );
        assert_eq!(group.control(0).unwrap().state(), ControlState::Idle);
    });
}

#[test]
fn duplicate_over_limit_and_empty_control_tables_are_explicit() {
    model_fixture([ControlModel::Direct; 2], |model| {
        let mut values = [[0; 256]; 2];
        let [first, second] = &mut values;
        let mut origins = [[0; 64]; 2];
        let [oa, ob] = &mut origins;
        let mut selected = [[0; 256]; 2];
        let [sa, sb] = &mut selected;
        let mut accepted = [[0; 256]; 2];
        let [aa, ab] = &mut accepted;
        let mut info = [[0; 512]; 2];
        let [ia, ib] = &mut info;
        let mut controls = [
            endpoint_at(
                model,
                0,
                ControlModel::Direct,
                first,
                oa,
                ControlServiceBuffers {
                    selection: sa,
                    accepted: aa,
                    information: ia,
                },
            ),
            endpoint_at(
                model,
                0,
                ControlModel::Direct,
                second,
                ob,
                ControlServiceBuffers {
                    selection: sb,
                    accepted: ab,
                    information: ib,
                },
            ),
        ];
        assert!(matches!(
            CallerMmsControlGroup::new(model, &mut controls, ControlGroupLimits::default()),
            Err(ControlServiceError::GroupConfiguration)
        ));
        assert!(matches!(
            CallerMmsControlGroup::new(
                model,
                &mut controls,
                ControlGroupLimits {
                    max_controls: 1,
                    ..Default::default()
                }
            ),
            Err(ControlServiceError::GroupConfiguration)
        ));
        let mut empty = [];
        let mut group =
            CallerMmsControlGroup::new(model, &mut empty, ControlGroupLimits::default()).unwrap();
        assert!(group.is_empty());
        assert_eq!(group.len(), 0);
        assert!(
            group
                .poll_next(model, 0, usize::MAX, &mut |_: ObjectName<'_>,
                                                       _: CallerControlOperation<
                    '_,
                >| Ok::<(), u16>(
                    ()
                ))
                .is_none()
        );
        assert!(group.information_next(OWNER, usize::MAX).is_none());
    });
}

#[test]
fn sbo_batch_preflights_all_specification_and_result_bytes_before_any_selection() {
    with_group([ControlModel::SelectBeforeOperate; 2], |model, group| {
        let results = [
            BorrowedAccessResult::Success(BorrowedData::VisibleString(
                configuration(0, ControlModel::SelectBeforeOperate).selection_token,
            )),
            BorrowedAccessResult::Success(BorrowedData::VisibleString(
                configuration(1, ControlModel::SelectBeforeOperate).selection_token,
            )),
        ];
        let response = BorrowedReadResponse {
            variables: Some(BorrowedVariableAccess::ListOfVariables(
                BorrowedVariables::from_names(&SBOS),
            )),
            results: BorrowedAccessResults::from_slice(&results),
        };
        let mut expected = [0; 512];
        let required = encode_read_response_with_specification_into(
            19,
            response,
            VariableAccessLimits::default(),
            &mut expected,
        )
        .unwrap();
        let mut policy = GroupPolicy {
            denied: None,
            calls: 0,
        };
        let mut handler =
            |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!("SBO cannot actuate");
        let mut refused = Vec::new();
        for capacity in 0..required {
            let mut out = [0xa5; 512];
            assert!(matches!(
                dispatch_group(
                    group,
                    model,
                    read(&SBOS),
                    OWNER,
                    0,
                    &mut policy,
                    &mut handler,
                    &mut refused,
                    &mut out[..capacity]
                ),
                Err(ControlServiceError::Capacity { .. })
            ));
            assert_eq!(out, [0xa5; 512]);
            assert_eq!(policy.calls, 0);
            for index in 0..2 {
                assert_eq!(group.control(index).unwrap().state(), ControlState::Idle);
            }
        }
        let mut out = [0; 512];
        let n = dispatch_group(
            group,
            model,
            read(&SBOS),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut refused,
            &mut out,
        )
        .unwrap()
        .unwrap();
        assert_eq!(&out[..n], &expected[..required]);
    });
}

#[test]
fn first_member_denial_does_not_prevent_later_independent_operate() {
    with_group([ControlModel::Direct; 2], |model, group| {
        let mut storage = [[0; 256]; 2];
        let lengths = payloads(&mut storage, 0);
        let values = [
            decode_data_borrowed_with_limits(&storage[0][..lengths[0]], DataLimits::default())
                .unwrap(),
            decode_data_borrowed_with_limits(&storage[1][..lengths[1]], DataLimits::default())
                .unwrap(),
        ];
        let original = model.get(OPERS[0]).unwrap().encoded().to_vec();
        let mut policy = GroupPolicy {
            denied: Some(OPERS[0]),
            calls: 0,
        };
        let calls = Cell::new(0);
        let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        let mut refused = Vec::new();
        let mut out = [0; 512];
        let n = dispatch_group(
            group,
            model,
            write(&OPERS, &values),
            OWNER,
            0,
            &mut policy,
            &mut handler,
            &mut refused,
            &mut out,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            decode_write_response_borrowed(&out[..n])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            [WriteResult::Failure(i64::MIN), WriteResult::Success]
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(policy.calls, 2);
        assert_eq!(model.get(OPERS[0]).unwrap().encoded(), original);
        assert_eq!(
            model.get(OPERS[1]).unwrap().encoded(),
            &storage[1][..lengths[1]]
        );
        assert_eq!(refused, [(0, ControlServiceError::AccessDenied)]);
    });
}

#[test]
fn original_service_owner_uses_retained_candidates_for_group_and_exact_oper_completion() {
    with_group([ControlModel::DirectEnhanced; 2], |model, group| {
        let mut storage = [[0; 256]; 2];
        let lengths = payloads(&mut storage, 0);
        let values = [
            decode_data_borrowed_with_limits(&storage[0][..lengths[0]], DataLimits::default())
                .unwrap(),
            decode_data_borrowed_with_limits(&storage[1][..lengths[1]], DataLimits::default())
                .unwrap(),
        ];
        let mut slots = [];
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let mut policy = LocalPolicy;
        let mut bytes = [0; 256];
        let mut candidates = [CallerMmsWriteBuffer::new(&mut bytes)];
        let mut result = [WriteResult::Failure(0)];
        let mut services = CallerMmsLocalDataServices::new(
            model,
            &mut lists,
            OWNER.id,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut candidates,
                write_results: &mut result,
            },
            CallerMmsDataServiceLimits::default(),
        )
        .unwrap();
        let mut cp = GroupPolicy {
            denied: None,
            calls: 0,
        };
        let calls = Cell::new(0);
        let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
            calls.set(calls.get() + 1);
            Ok::<(), u16>(())
        };
        let mut ctl = [0; 256];
        let mut external = [];
        let mut d = ControlDispatch {
            association: OWNER,
            now: 0,
            max_response_bytes: 512,
            policy: &mut cp,
            handler: &mut handler,
            value: &mut ctl,
            candidates: &mut external,
        };
        let request = BorrowedServerRequest {
            invoke_id: 19,
            value: write(&OPERS, &values),
        };
        let mut short = [WriteResult::Failure(0)];
        let mut reply = [0; 512];
        let mut out = [0xa5; 512];
        assert_eq!(
            services.handle_control_group(
                group,
                request,
                &mut d,
                &mut ControlGroupWorkspace {
                    writes: &mut short,
                    reads: &mut [],
                    reply: &mut reply
                },
                &mut |_: ControlGroupFailure<'_>| 0,
                &mut out
            ),
            Err(ControlServiceError::BatchStorage { required: 2 })
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(out, [0xa5; 512]);
        let mut results = [WriteResult::Failure(0); 2];
        services
            .handle_control_group(
                group,
                request,
                &mut d,
                &mut ControlGroupWorkspace {
                    writes: &mut results,
                    reads: &mut [],
                    reply: &mut reply,
                },
                &mut |_: ControlGroupFailure<'_>| 0,
                &mut out,
            )
            .unwrap()
            .unwrap();
        assert_eq!(calls.get(), 2);
        let completion = ControlCompletion {
            association: OWNER,
            number: 8,
            termination: CommandTermination::Success,
            variables: BorrowedVariables::from_names(&[]),
            values: BorrowedDataValues::from_slice(&[]),
        };
        services
            .complete_control_group(group, OPERS[0], completion)
            .unwrap();
        services
            .complete_control_group_events(group, OPERS[1], completion, 1, &mut [], None)
            .unwrap();
        assert_eq!(group.information_next(OWNER, 2).unwrap().index, 0);
        assert_eq!(group.information_next(OWNER, 2).unwrap().index, 1);
    });
}

#[test]
fn standalone_tokens_cannot_ack_another_original_control_with_same_owner_and_sequence() {
    with_endpoints([ControlModel::DirectEnhanced; 2], |model, endpoints| {
        let (first, second) = {
            let mut group =
                CallerMmsControlGroup::new(model, endpoints, ControlGroupLimits::default())
                    .unwrap();
            let mut storage = [[0; 256]; 2];
            let lengths = payloads(&mut storage, 0);
            let values = [
                decode_data_borrowed_with_limits(&storage[0][..lengths[0]], DataLimits::default())
                    .unwrap(),
                decode_data_borrowed_with_limits(&storage[1][..lengths[1]], DataLimits::default())
                    .unwrap(),
            ];
            let mut policy = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| Ok::<(), u16>(());
            dispatch_group(
                &mut group,
                model,
                write(&OPERS, &values),
                OWNER,
                0,
                &mut policy,
                &mut handler,
                &mut Vec::new(),
                &mut [0; 512],
            )
            .unwrap();
            complete(&mut group, model, 0);
            complete(&mut group, model, 1);
            (
                group.control(0).unwrap().information(OWNER).unwrap().token,
                group.control(1).unwrap().information(OWNER).unwrap().token,
            )
        };
        assert_ne!(first, second);
        assert_eq!(
            endpoints[1].acknowledge_information(first),
            Err(ControlServiceError::Association)
        );
        assert!(endpoints[0].information(OWNER).is_some());
        assert!(endpoints[1].information(OWNER).is_some());
        endpoints[0].acknowledge_information(first).unwrap();
        endpoints[1].acknowledge_information(second).unwrap();
    });
}
