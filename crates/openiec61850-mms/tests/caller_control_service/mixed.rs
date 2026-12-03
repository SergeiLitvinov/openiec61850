//! Original list visibility, protected ordinary members and CO actions in one no-alloc profile.
use super::groups::{GroupPolicy, OPERS};
use super::*;
const A: ObjectName<'static> = ObjectName::VmdSpecific(b"a");
const B: ObjectName<'static> = ObjectName::VmdSpecific(b"b");
const READ_ONLY: ObjectName<'static> = ObjectName::VmdSpecific(b"c");
const LIST: ObjectName<'static> = ObjectName::AssociationSpecific(b"mixed");
#[path = "mixed/discovery.rs"]
mod discovery;
#[path = "mixed/joint_read.rs"]
mod joint_read;
#[path = "mixed/policy.rs"]
mod policy;
struct DataPolicy<'a> {
    allow_list: bool,
    deny: Option<ObjectName<'static>>,
    named_calls: &'a Cell<usize>,
    members: &'a Cell<usize>,
    largest_batch: &'a Cell<usize>,
}
impl CallerMmsAccessPolicy for DataPolicy<'_> {
    fn authorize_named_list(&mut self, r: CallerMmsNamedListAccess<'_>) -> bool {
        self.named_calls.set(self.named_calls.get() + 1);
        assert_eq!(r.name, LIST);
        assert_eq!(r.association, OWNER.id);
        assert_eq!(r.owner, Some(OWNER.id));
        assert!(r.variables.len() >= 2);
        self.allow_list
    }
    fn authorize_batch(&mut self, r: CallerMmsAccessBatch<'_>) -> bool {
        self.largest_batch
            .set(self.largest_batch.get().max(r.variables.len()));
        true
    }
    fn authorize_member(&mut self, r: CallerMmsAccessRequest<'_>) -> bool {
        self.members.set(self.members.get() + 1);
        Some(r.variable.name) != self.deny
    }
}
impl CallerNamedListManagementPolicy for DataPolicy<'_> {}
fn with_services<P: CallerMmsAccessPolicy>(
    profiles: [ControlModel; 2],
    definitions: &[(BorrowedNamedVariableList<'_>, Option<u64>)],
    policy: &mut P,
    test: impl FnOnce(
        &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>,
        &mut CallerMmsControlGroup<'_, 'static, '_>,
    ),
) {
    groups::with_group(profiles, |model, group| {
        let mut retained = [[0; 1024]; 2];
        let mut slots = retained.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        for (definition, owner) in definitions {
            lists
                .define_bound(model, *definition, *owner, true)
                .unwrap();
        }
        let mut bytes = [[0; 512]; 3];
        let mut candidates = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut results = [WriteResult::Failure(0); 4];
        let mut services = CallerMmsLocalDataServices::new(
            model,
            &mut lists,
            OWNER.id,
            policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut candidates,
                write_results: &mut results,
            },
            CallerMmsDataServiceLimits::default(),
        )
        .unwrap();
        test(&mut services, group);
    });
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original source context and observable authorization/actuation boundaries"
)]
fn dispatch<P: CallerMmsAccessPolicy, H: CallerControlGroupHandler<Error = u16>>(
    services: &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>,
    group: &mut CallerMmsControlGroup<'_, '_, '_>,
    request: BorrowedMmsRequest<'_>,
    policy: &mut GroupPolicy,
    handler: &mut H,
    refused: &mut Vec<(usize, ControlServiceError)>,
    out: &mut [u8],
) -> Result<Option<usize>, ControlServiceError> {
    let mut ctl = [0; 256];
    let mut external = [];
    let mut d = ControlDispatch {
        association: OWNER,
        now: 0,
        max_response_bytes: 1024,
        policy,
        handler,
        value: &mut ctl,
        candidates: &mut external,
    };
    let mut outcomes = [WriteResult::Failure(0); 4];
    let mut data = [[0; 256]; 4];
    let mut values = data.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut errors = core::array::from_fn::<_, 4, _>(|_| None);
    let mut reply = [0; 1024];
    services.handle_control_data(
        group,
        BorrowedServerRequest {
            invoke_id: 19,
            value: request,
        },
        &mut d,
        &mut CallerMmsControlDataWorkspace {
            outcomes: &mut outcomes,
            values: &mut values,
            errors: &mut errors,
            reply: &mut reply,
        },
        &mut |r: ControlGroupFailure<'_>| {
            refused.push((r.index, r.error.clone()));
            5
        },
        out,
    )
}
fn write<'a>(
    variables: BorrowedVariableAccess<'a>,
    values: &'a [BorrowedData<'a>],
) -> BorrowedMmsRequest<'a> {
    BorrowedMmsRequest::Write(BorrowedWriteRequest {
        variables,
        values: BorrowedDataValues::from_slice(values),
    })
}
fn read(variables: BorrowedVariableAccess<'_>) -> BorrowedMmsRequest<'_> {
    BorrowedMmsRequest::Read(BorrowedReadRequest {
        variables,
        specification_with_result: true,
    })
}

#[test]
fn named_mixed_write_uses_original_scope_policies_selected_data_and_exact_oper() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: None,
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    let variables = [
        BorrowedVariableSpecification {
            name: A,
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: OPERS[0],
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: B,
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(1),
            )),
        },
    ];
    let definition = BorrowedNamedVariableList {
        name: LIST,
        variables: BorrowedVariables::from_slice(&variables),
    };
    with_services(
        [ControlModel::DirectEnhanced; 2],
        &[(definition, Some(OWNER.id))],
        &mut policy,
        |services, group| {
            let mut bytes = [0; 256];
            let len = command(&mut bytes, true, 8, 0, 0);
            let value =
                decode_data_borrowed_with_limits(&bytes[..len], DataLimits::default()).unwrap();
            let values = [BorrowedData::Integer(9), value, BorrowedData::Integer(4)];
            let mut cp = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let calls = Cell::new(0);
            let mut handler = |target: ObjectName<'_>, op: CallerControlOperation<'_>| {
                assert_eq!(target, OPERS[0]);
                assert_eq!(op.value, BorrowedData::Boolean(true));
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut refused = Vec::new();
            let mut out = [0; 1024];
            let n = dispatch(
                services,
                group,
                write(BorrowedVariableAccess::VariableListName(LIST), &values),
                &mut cp,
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
                [WriteResult::Success; 3]
            );
            assert_eq!(list_checks.get(), 1);
            assert_eq!(members.get(), 2);
            assert_eq!(largest.get(), 3);
            assert_eq!(calls.get(), 1);
            assert_eq!(
                refused,
                [] as [(
                    usize,
                    openiec61850_mms::server::control_service::ControlServiceError
                ); 0]
            );
            assert_eq!(
                services.model().get(A).unwrap().value().unwrap(),
                BorrowedData::Integer(9)
            );
            let BorrowedData::Array(values) = services.model().get(B).unwrap().value().unwrap()
            else {
                panic!()
            };
            assert_eq!(
                values.iter().collect::<Vec<_>>(),
                [BorrowedData::Integer(2), BorrowedData::Integer(4)]
            );
            services
                .complete_control_group(
                    group,
                    OPERS[0],
                    ControlCompletion {
                        association: OWNER,
                        number: 8,
                        termination: CommandTermination::Success,
                        variables: BorrowedVariables::from_names(&[]),
                        values: BorrowedDataValues::from_slice(&[]),
                    },
                )
                .unwrap();
            assert_eq!(group.information_next(OWNER, 2).unwrap().index, 0);
        },
    );
}

#[test]
fn named_permission_denial_and_invisible_owner_never_reach_data_or_control_policies() {
    for visible in [false, true] {
        let list_checks = Cell::new(0);
        let members = Cell::new(0);
        let largest = Cell::new(0);
        let mut policy = DataPolicy {
            allow_list: false,
            deny: None,
            named_calls: &list_checks,
            members: &members,
            largest_batch: &largest,
        };
        let names = [A, OPERS[0]];
        let definition = BorrowedNamedVariableList {
            name: LIST,
            variables: BorrowedVariables::from_names(&names),
        };
        with_services(
            [ControlModel::Direct; 2],
            &[(definition, Some(if visible { OWNER.id } else { OTHER.id }))],
            &mut policy,
            |services, group| {
                let mut bytes = [0; 256];
                let n = command(&mut bytes, true, 8, 0, 0);
                let values = [
                    BorrowedData::Integer(9),
                    decode_data_borrowed_with_limits(&bytes[..n], DataLimits::default()).unwrap(),
                ];
                let mut cp = GroupPolicy {
                    denied: None,
                    calls: 0,
                };
                let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
                    panic!("denied list cannot actuate")
                };
                let mut refused = Vec::new();
                let mut out = [0xa5; 1024];
                let result = dispatch(
                    services,
                    group,
                    write(BorrowedVariableAccess::VariableListName(LIST), &values),
                    &mut cp,
                    &mut handler,
                    &mut refused,
                    &mut out,
                );
                if visible {
                    assert_eq!(result, Err(ControlServiceError::AccessDenied));
                } else {
                    assert_eq!(
                        result,
                        Err(ControlServiceError::NamedList(
                            CallerNamedListError::NotFound
                        ))
                    );
                }
                assert_eq!(out, [0xa5; 1024]);
                assert_eq!(cp.calls, 0);
                assert_eq!(members.get(), 0);
                assert_eq!(list_checks.get(), usize::from(visible));
                assert_eq!(
                    services.model().get(A).unwrap().value().unwrap(),
                    BorrowedData::Integer(1)
                );
                assert_eq!(group.control(0).unwrap().state(), ControlState::Idle);
            },
        );
    }
}

#[test]
fn mixed_write_retains_earlier_data_success_and_read_only_guard_after_actuator_failure() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: None,
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    with_services(
        [ControlModel::Direct; 2],
        &[],
        &mut policy,
        |services, group| {
            let mut bytes = [0; 256];
            let n = command(&mut bytes, true, 8, 0, 0);
            let names = [A, OPERS[0], READ_ONLY];
            let values = [
                BorrowedData::Integer(9),
                decode_data_borrowed_with_limits(&bytes[..n], DataLimits::default()).unwrap(),
                BorrowedData::Boolean(true),
            ];
            let mut cp = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| Err::<(), u16>(42);
            let mut refused = Vec::new();
            let mut out = [0; 1024];
            let n = dispatch(
                services,
                group,
                write(
                    BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names)),
                    &values,
                ),
                &mut cp,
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
                [
                    WriteResult::Success,
                    WriteResult::Failure(5),
                    WriteResult::Failure(5)
                ]
            );
            assert_eq!(
                services.model().get(A).unwrap().value().unwrap(),
                BorrowedData::Integer(9)
            );
            assert_eq!(
                services.model().get(READ_ONLY).unwrap().value().unwrap(),
                BorrowedData::Boolean(false)
            );
            assert_eq!(refused.iter().map(|r| r.0).collect::<Vec<_>>(), [1, 2]);
            assert_eq!(members.get(), 1);
            assert_eq!(group.information_next(OWNER, 2).unwrap().index, 0);
        },
    );
}

#[test]
fn named_read_sbo_and_projected_data_preserves_named_specification_and_data_denial() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: Some(A),
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    let sbo = name(b"CSWI1$CO$Pos$SBO");
    let variables = [
        BorrowedVariableSpecification {
            name: A,
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: sbo,
            alternate_access: None,
        },
        BorrowedVariableSpecification {
            name: B,
            alternate_access: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Index(1),
            )),
        },
    ];
    let definition = BorrowedNamedVariableList {
        name: LIST,
        variables: BorrowedVariables::from_slice(&variables),
    };
    with_services(
        [ControlModel::SelectBeforeOperate; 2],
        &[(definition, Some(OWNER.id))],
        &mut policy,
        |services, group| {
            let mut cp = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let mut handler =
                |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!("Read cannot actuate");
            let mut refused = Vec::new();
            let mut out = [0; 1024];
            let n = dispatch(
                services,
                group,
                read(BorrowedVariableAccess::VariableListName(LIST)),
                &mut cp,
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
                Some(BorrowedVariableAccess::VariableListName(LIST))
            );
            assert_eq!(
                response.results.iter().collect::<Vec<_>>(),
                [
                    BorrowedAccessResult::Failure(5),
                    BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos")),
                    BorrowedAccessResult::Success(BorrowedData::Integer(3))
                ]
            );
            assert_eq!(refused.len(), 1);
            assert_eq!(refused[0].0, 0);
            assert_eq!(list_checks.get(), 1);
            assert_eq!(members.get(), 2);
            assert_eq!(largest.get(), 3);
            assert!(matches!(
                group.control(0).unwrap().state(),
                ControlState::Selected {
                    owner: AssociationId(7),
                    ..
                }
            ));
        },
    );
}

#[test]
fn mixed_read_unknown_member_becomes_indexed_failure_without_suppressing_sbo_or_valid_data() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: None,
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    with_services(
        [ControlModel::SelectBeforeOperate; 2],
        &[],
        &mut policy,
        |services, group| {
            let names = [
                A,
                name(b"CSWI1$CO$Pos$SBO"),
                ObjectName::VmdSpecific(b"unknown"),
            ];
            let mut cp = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let mut handler =
                |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!("Read cannot actuate");
            let mut refused = Vec::new();
            let mut out = [0; 1024];
            let n = dispatch(
                services,
                group,
                read(BorrowedVariableAccess::ListOfVariables(
                    BorrowedVariables::from_names(&names),
                )),
                &mut cp,
                &mut handler,
                &mut refused,
                &mut out,
            )
            .unwrap()
            .unwrap();
            let results = decode_read_response_borrowed(&out[..n]).unwrap().1;
            assert_eq!(
                results.iter().nth(2),
                Some(BorrowedAccessResult::Failure(5))
            );
            assert_eq!(refused.len(), 1);
            assert_eq!(refused[0].0, 2);
            assert_eq!(members.get(), 1);
            assert_eq!(cp.calls, 1);
            assert!(matches!(
                group.control(0).unwrap().state(),
                ControlState::Selected { .. }
            ));
        },
    );
}

#[test]
fn ordinary_only_request_delegates_to_unchanged_atomic_model_handler() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: None,
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    with_services(
        [ControlModel::Direct; 2],
        &[],
        &mut policy,
        |services, group| {
            let names = [A, READ_ONLY];
            let values = [BorrowedData::Integer(9), BorrowedData::Boolean(true)];
            let request = write(
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names)),
                &values,
            );
            let mut cp = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!();
            let mut refused = Vec::new();
            let mut out = [0xa5; 1024];
            assert_eq!(
                dispatch(
                    services,
                    group,
                    request,
                    &mut cp,
                    &mut handler,
                    &mut refused,
                    &mut out
                )
                .unwrap(),
                None
            );
            assert!(
                services
                    .handle_service(
                        BorrowedServerRequest {
                            invoke_id: 19,
                            value: request
                        },
                        &mut out
                    )
                    .is_err()
            );
            assert_eq!(out, [0xa5; 1024]);
            assert_eq!(
                services.model().get(A).unwrap().value().unwrap(),
                BorrowedData::Integer(1)
            );
            assert_eq!(cp.calls, 0);
        },
    );
}

#[test]
fn mixed_write_reserves_worst_case_results_before_named_authorization_and_actuation() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: None,
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    let names = [A, OPERS[0]];
    let definition = BorrowedNamedVariableList {
        name: LIST,
        variables: BorrowedVariables::from_names(&names),
    };
    with_services(
        [ControlModel::Direct; 2],
        &[(definition, Some(OWNER.id))],
        &mut policy,
        |services, group| {
            let mut bytes = [0; 256];
            let n = command(&mut bytes, true, 8, 0, 0);
            let values = [
                BorrowedData::Integer(9),
                decode_data_borrowed_with_limits(&bytes[..n], DataLimits::default()).unwrap(),
            ];
            let mut scratch = [0; 1024];
            let required =
                encode_write_response_into(19, &[WriteResult::Failure(i64::MIN); 2], &mut scratch)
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
            let mut refused = Vec::new();
            for capacity in 0..required {
                let mut out = [0xa5; 1024];
                assert!(matches!(
                    dispatch(
                        services,
                        group,
                        write(BorrowedVariableAccess::VariableListName(LIST), &values),
                        &mut cp,
                        &mut handler,
                        &mut refused,
                        &mut out[..capacity]
                    ),
                    Err(ControlServiceError::Capacity { .. })
                ));
                assert_eq!(out, [0xa5; 1024]);
                assert_eq!(list_checks.get(), 0);
                assert_eq!(members.get(), 0);
                assert_eq!(cp.calls, 0);
                assert_eq!(calls.get(), 0);
                assert_eq!(
                    services.model().get(A).unwrap().value().unwrap(),
                    BorrowedData::Integer(1)
                );
            }
            let mut out = [0; 1024];
            dispatch(
                services,
                group,
                write(BorrowedVariableAccess::VariableListName(LIST), &values),
                &mut cp,
                &mut handler,
                &mut refused,
                &mut out,
            )
            .unwrap()
            .unwrap();
            assert_eq!(calls.get(), 1);
        },
    );
}

#[test]
fn mixed_read_reserves_whole_named_specification_and_error_budgets_before_sbo() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: None,
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    let names = [A, name(b"CSWI1$CO$Pos$SBO")];
    let definition = BorrowedNamedVariableList {
        name: LIST,
        variables: BorrowedVariables::from_names(&names),
    };
    with_services(
        [ControlModel::SelectBeforeOperate; 2],
        &[(definition, Some(OWNER.id))],
        &mut policy,
        |services, group| {
            let results = [
                BorrowedAccessResult::Failure(i64::MIN),
                BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD0/CSWI1$CO$Pos")),
            ];
            let mut scratch = [0; 1024];
            let required = encode_read_response_with_specification_into(
                19,
                BorrowedReadResponse {
                    variables: Some(BorrowedVariableAccess::VariableListName(LIST)),
                    results: BorrowedAccessResults::from_slice(&results),
                },
                VariableAccessLimits::default(),
                &mut scratch,
            )
            .unwrap();
            let mut cp = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let mut handler =
                |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!("SBO cannot actuate");
            let mut refused = Vec::new();
            for capacity in 0..required {
                let mut out = [0xa5; 1024];
                assert!(matches!(
                    dispatch(
                        services,
                        group,
                        read(BorrowedVariableAccess::VariableListName(LIST)),
                        &mut cp,
                        &mut handler,
                        &mut refused,
                        &mut out[..capacity]
                    ),
                    Err(ControlServiceError::Capacity { .. })
                ));
                assert_eq!(out, [0xa5; 1024]);
                assert_eq!(list_checks.get(), 0);
                assert_eq!(members.get(), 0);
                assert_eq!(cp.calls, 0);
                assert_eq!(group.control(0).unwrap().state(), ControlState::Idle);
            }
            let mut out = [0; 1024];
            dispatch(
                services,
                group,
                read(BorrowedVariableAccess::VariableListName(LIST)),
                &mut cp,
                &mut handler,
                &mut refused,
                &mut out,
            )
            .unwrap()
            .unwrap();
            assert_eq!(list_checks.get(), 1);
            assert_eq!(cp.calls, 1);
        },
    );
}

#[test]
fn named_control_only_write_requires_list_permission_and_never_uses_data_write_permission() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: Some(A),
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    let definition = BorrowedNamedVariableList {
        name: LIST,
        variables: BorrowedVariables::from_names(&OPERS),
    };
    with_services(
        [ControlModel::DirectEnhanced; 2],
        &[(definition, Some(OWNER.id))],
        &mut policy,
        |services, group| {
            let mut bytes = [[0; 256]; 2];
            let lengths = groups::payloads(&mut bytes, 0);
            let values = [
                decode_data_borrowed_with_limits(&bytes[0][..lengths[0]], DataLimits::default())
                    .unwrap(),
                decode_data_borrowed_with_limits(&bytes[1][..lengths[1]], DataLimits::default())
                    .unwrap(),
            ];
            let mut cp = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let calls = Cell::new(0);
            let mut handler = |target: ObjectName<'_>, _: CallerControlOperation<'_>| {
                assert_eq!(target, OPERS[calls.get()]);
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut refused = Vec::new();
            let mut out = [0; 1024];
            let n = dispatch(
                services,
                group,
                write(BorrowedVariableAccess::VariableListName(LIST), &values),
                &mut cp,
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
                [WriteResult::Success; 2]
            );
            assert_eq!(list_checks.get(), 1);
            assert_eq!(members.get(), 0);
            assert_eq!(calls.get(), 2);
            assert_eq!(cp.calls, 2);
        },
    );
}

#[test]
fn named_wrong_value_count_and_read_workspace_refuse_before_any_original_policy() {
    let list_checks = Cell::new(0);
    let members = Cell::new(0);
    let largest = Cell::new(0);
    let mut policy = DataPolicy {
        allow_list: true,
        deny: None,
        named_calls: &list_checks,
        members: &members,
        largest_batch: &largest,
    };
    let names = [A, name(b"CSWI1$CO$Pos$SBO")];
    let definition = BorrowedNamedVariableList {
        name: LIST,
        variables: BorrowedVariables::from_names(&names),
    };
    with_services(
        [ControlModel::SelectBeforeOperate; 2],
        &[(definition, Some(OWNER.id))],
        &mut policy,
        |services, group| {
            let mut cp = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| panic!();
            let mut refused = Vec::new();
            let mut out = [0xa5; 1024];
            assert_eq!(
                dispatch(
                    services,
                    group,
                    write(
                        BorrowedVariableAccess::VariableListName(LIST),
                        &[BorrowedData::Integer(9)]
                    ),
                    &mut cp,
                    &mut handler,
                    &mut refused,
                    &mut out
                ),
                Err(ControlServiceError::RequestProfile)
            );
            let mut ctl = [0; 256];
            let mut candidates = [];
            let mut d = ControlDispatch {
                association: OWNER,
                now: 0,
                max_response_bytes: 1024,
                policy: &mut cp,
                handler: &mut handler,
                value: &mut ctl,
                candidates: &mut candidates,
            };
            let mut outcomes = [WriteResult::Success; 2];
            let mut errors = [None, None];
            let mut reply = [0; 1024];
            assert_eq!(
                services.handle_control_data(
                    group,
                    BorrowedServerRequest {
                        invoke_id: 19,
                        value: read(BorrowedVariableAccess::VariableListName(LIST))
                    },
                    &mut d,
                    &mut CallerMmsControlDataWorkspace {
                        outcomes: &mut outcomes,
                        values: &mut [],
                        errors: &mut errors,
                        reply: &mut reply
                    },
                    &mut |_: ControlGroupFailure<'_>| 5,
                    &mut out
                ),
                Err(ControlServiceError::BatchStorage { required: 2 })
            );
            assert_eq!(out, [0xa5; 1024]);
            assert_eq!(list_checks.get(), 0);
            assert_eq!(members.get(), 0);
            assert_eq!(cp.calls, 0);
        },
    );
}
