//! Full original batch admission and original member positions across CO composition.
use super::*;

struct Aggregate<'a> {
    list: ObjectName<'static>,
    names: [ObjectName<'static>; 3],
    write: bool,
    allow_batch: &'a Cell<bool>,
    deny_last: bool,
    batches: &'a Cell<usize>,
    members: &'a Cell<usize>,
    lists: &'a Cell<usize>,
}
impl CallerMmsAccessPolicy for Aggregate<'_> {
    fn authorize_named_list(&mut self, request: CallerMmsNamedListAccess<'_>) -> bool {
        assert_eq!(request.name, self.list);
        assert_eq!(request.association, OWNER.id);
        assert_eq!(request.variables.len(), 3);
        self.lists.set(self.lists.get() + 1);
        true
    }
    fn authorize_batch(&mut self, request: CallerMmsAccessBatch<'_>) -> bool {
        assert_eq!(request.variables.len(), 3);
        assert_eq!(
            request.variables.iter().map(|v| v.name).collect::<Vec<_>>(),
            self.names
        );
        assert_eq!(request.values.is_some(), self.write);
        if let Some(values) = request.values {
            assert_eq!(values.len(), 3);
            assert_eq!(values.iter().nth(2), Some(BorrowedData::Integer(14)));
        }
        assert!(
            request
                .variables
                .iter()
                .nth(2)
                .unwrap()
                .alternate_access
                .is_some()
        );
        self.batches.set(self.batches.get() + 1);
        self.allow_batch.get()
    }
    fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
        assert!(matches!(request.index, 0 | 2));
        assert_eq!(request.variable.name, self.names[request.index]);
        assert_eq!(request.candidate.is_some(), self.write);
        if request.index == 2 && self.write {
            assert_eq!(request.proposed, Some(BorrowedData::Integer(14)));
            let Some(BorrowedData::Array(values)) = request.candidate else {
                panic!("complete parent required");
            };
            assert_eq!(values.iter().nth(1), Some(BorrowedData::Integer(14)));
        }
        self.members.set(self.members.get() | (1 << request.index));
        !(self.deny_last && request.index == 2)
    }
}

#[test]
fn pure_co_dispatch_does_not_infer_an_ordinary_policy_requirement() {
    let mut policy = CallerMmsDenyAll;
    with_services(
        [ControlModel::DirectEnhanced; 2],
        &[],
        &mut policy,
        |services, group| {
            let mut bytes = [0; 256];
            let length = command(&mut bytes, true, 8, 0, 0);
            let value =
                decode_data_borrowed_with_limits(&bytes[..length], DataLimits::default()).unwrap();
            let variables =
                BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&OPERS));
            let values = [value; 2];
            let mut control_policy = GroupPolicy {
                denied: None,
                calls: 0,
            };
            let calls = Cell::new(0);
            let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
                calls.set(calls.get() + 1);
                Ok::<(), u16>(())
            };
            let mut refused = Vec::new();
            let mut output = [0; 1024];
            let length = dispatch(
                services,
                group,
                write(variables, &values),
                &mut control_policy,
                &mut handler,
                &mut refused,
                &mut output,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                decode_write_response_borrowed(&output[..length])
                    .unwrap()
                    .1
                    .iter()
                    .collect::<Vec<_>>(),
                [WriteResult::Success; 2]
            );
            assert_eq!(control_policy.calls, 2);
            assert_eq!(calls.get(), 2);
            assert_eq!(
                refused,
                [] as [(
                    usize,
                    openiec61850_mms::server::control_service::ControlServiceError
                ); 0]
            );
        },
    );
}

#[test]
fn whole_mixed_gate_precedes_sbo_and_actuation_and_members_keep_original_indices() {
    let scopes = [LIST, name(b"LLN0$mixed"), ObjectName::VmdSpecific(b"mixed")];
    for is_write in [false, true] {
        for scope in 0_usize..4 {
            for mode in 0..3 {
                let target = if is_write {
                    OPERS[0]
                } else {
                    name(b"CSWI1$CO$Pos$SBO")
                };
                let variables = [
                    BorrowedVariableSpecification {
                        name: A,
                        alternate_access: None,
                    },
                    BorrowedVariableSpecification {
                        name: target,
                        alternate_access: None,
                    },
                    BorrowedVariableSpecification {
                        name: B,
                        alternate_access: Some(BorrowedAlternateAccess::Selection(
                            AlternateAccessStep::Index(1),
                        )),
                    },
                ];
                let list = scopes[scope.saturating_sub(1)];
                let definition = BorrowedNamedVariableList {
                    name: list,
                    variables: BorrowedVariables::from_slice(&variables),
                };
                let definitions = [(definition, (scope == 1).then_some(OWNER.id))];
                let allow_batch = Cell::new(mode != 0);
                let batches = Cell::new(0);
                let members = Cell::new(0);
                let lists = Cell::new(0);
                let mut policy = Aggregate {
                    list,
                    names: [A, target, B],
                    write: is_write,
                    allow_batch: &allow_batch,
                    deny_last: mode == 1,
                    batches: &batches,
                    members: &members,
                    lists: &lists,
                };
                let profile = if is_write {
                    ControlModel::DirectEnhanced
                } else {
                    ControlModel::SelectBeforeOperate
                };
                with_services(
                    [profile; 2],
                    if scope == 0 { &[] } else { &definitions },
                    &mut policy,
                    |services, group| {
                        let mut command_bytes = [0; 256];
                        let length = command(&mut command_bytes, true, 8, 0, 0);
                        let operation = decode_data_borrowed_with_limits(
                            &command_bytes[..length],
                            DataLimits::default(),
                        )
                        .unwrap();
                        let values = [
                            BorrowedData::Integer(9),
                            operation,
                            BorrowedData::Integer(14),
                        ];
                        let access = if scope == 0 {
                            BorrowedVariableAccess::ListOfVariables(definition.variables)
                        } else {
                            BorrowedVariableAccess::VariableListName(list)
                        };
                        let request = if is_write {
                            write(access, &values)
                        } else {
                            read(access)
                        };
                        let mut control_policy = GroupPolicy {
                            denied: None,
                            calls: 0,
                        };
                        let actuations = Cell::new(0);
                        let mut handler = |_: ObjectName<'_>, _: CallerControlOperation<'_>| {
                            actuations.set(actuations.get() + 1);
                            Ok::<(), u16>(())
                        };
                        let mut refused = Vec::new();
                        let mut output = [0x77; 1024];
                        // No aggregate/member/CO policy may run before complete reply admission.
                        assert!(
                            dispatch(
                                services,
                                group,
                                request,
                                &mut control_policy,
                                &mut handler,
                                &mut refused,
                                &mut output[..0]
                            )
                            .is_err()
                        );
                        assert_eq!(batches.get(), 0);
                        assert_eq!(lists.get(), 0);
                        assert_eq!(members.get(), 0);
                        assert_eq!(control_policy.calls, 0);
                        let result = dispatch(
                            services,
                            group,
                            request,
                            &mut control_policy,
                            &mut handler,
                            &mut refused,
                            &mut output,
                        );
                        assert_eq!(batches.get(), 1);
                        assert_eq!(lists.get(), usize::from(scope != 0));
                        if mode == 0 {
                            assert_eq!(result.unwrap_err(), ControlServiceError::AccessDenied);
                            assert_eq!(members.get(), 0);
                            assert_eq!(control_policy.calls, 0);
                            assert_eq!(actuations.get(), 0);
                            assert_eq!(group.control(0).unwrap().state(), ControlState::Idle);
                            assert_eq!(output, [0x77; 1024]);
                            assert_eq!(
                                services.model().get(A).unwrap().value().unwrap(),
                                BorrowedData::Integer(1)
                            );
                            allow_batch.set(true);
                            assert!(
                                dispatch(
                                    services,
                                    group,
                                    request,
                                    &mut control_policy,
                                    &mut handler,
                                    &mut refused,
                                    &mut output
                                )
                                .unwrap()
                                .is_some()
                            );
                            assert_eq!(batches.get(), 2);
                            assert_eq!(members.get(), 0b101);
                            assert_eq!(control_policy.calls, 1);
                            assert_eq!(actuations.get(), usize::from(is_write));
                            assert_eq!(
                                refused,
                                [] as [(
                                    usize,
                                    openiec61850_mms::server::control_service::ControlServiceError
                                ); 0]
                            );
                            return;
                        }
                        let length = result.unwrap().unwrap();
                        assert_eq!(members.get(), 0b101);
                        assert_eq!(control_policy.calls, 1);
                        assert_eq!(actuations.get(), usize::from(is_write));
                        let expected = if mode == 1 {
                            WriteResult::Failure(5)
                        } else {
                            WriteResult::Success
                        };
                        if is_write {
                            assert_eq!(
                                decode_write_response_borrowed(&output[..length])
                                    .unwrap()
                                    .1
                                    .iter()
                                    .collect::<Vec<_>>(),
                                [WriteResult::Success, WriteResult::Success, expected]
                            );
                        } else {
                            let results = decode_read_response_with_specification_borrowed(
                                &output[..length],
                                VariableAccessLimits::default(),
                            )
                            .unwrap()
                            .1;
                            assert_eq!(
                                results.results.iter().nth(2),
                                Some(if mode == 1 {
                                    BorrowedAccessResult::Failure(5)
                                } else {
                                    BorrowedAccessResult::Success(BorrowedData::Integer(3))
                                })
                            );
                            assert!(matches!(
                                group.control(0).unwrap().state(),
                                ControlState::Selected { .. }
                            ));
                        }
                        assert_eq!(refused.len(), usize::from(mode == 1));
                        if mode == 1 {
                            assert_eq!(refused[0].0, 2);
                        }
                    },
                );
            }
        }
    }
}
