//! Joint live RCB/LCB/model dispatch preserves original journal/control and policy ownership.
use super::*;
use openiec61850_mms::journal::*;
const LOG_ENABLE: ObjectName<'static> = name(b"LLN0$LG$log1$LogEna");
const LOG_PERIOD: ObjectName<'static> = name(b"LLN0$LG$log1$IntgPd");
const LOG_GROUP: ObjectName<'static> = name(b"LLN0$LG");
#[derive(Default)]
struct LogState {
    batches: Cell<usize>,
    count: Cell<usize>,
    members: Cell<u32>,
    structures: Cell<u32>,
    selections: Cell<u32>,
    deny_batch: Cell<bool>,
    deny_member: Cell<Option<usize>>,
    deny_selection: Cell<bool>,
    lease: Cell<bool>,
    lists: Cell<usize>,
}
struct LogPolicy<'a>(&'a LogState);
impl CallerMmsLcbAccessPolicy for LogPolicy<'_> {
    fn authorize_named_list(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        self.0.lists.set(self.0.lists.get() + 1);
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, _: bool, count: usize) -> bool {
        self.0.batches.set(self.0.batches.get() + 1);
        self.0.count.set(count);
        !self.0.deny_batch.get()
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsLcbServiceContext,
        index: usize,
        _: CallerMmsLcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        self.0.members.set(self.0.members.get() | (1 << index));
        self.0.deny_member.get() != Some(index)
    }
    fn authorize_configuration(&mut self, _: CallerMmsLcbServiceContext) -> bool {
        self.0.lease.get()
    }
    fn authorize_read_structure(
        &mut self,
        _: CallerMmsLcbServiceContext,
        index: usize,
        _: CallerMmsLcbReadTarget,
    ) -> bool {
        self.0
            .structures
            .set(self.0.structures.get() | (1 << index));
        true
    }
    fn authorize_selection(&mut self, r: CallerMmsLcbSelectionAccess<'_>) -> bool {
        self.0
            .selections
            .set(self.0.selections.get() | (1 << r.index));
        !self.0.deny_selection.get()
    }
}
type LogEndpoint<'a, 'n, 's, 'm, 'b, 'w, 'p> =
    CallerMmsLcbService<'a, 'n, 's, 'm, 'b, 'w, LogPolicy<'p>>;
fn with_logs(
    test: impl FnOnce(
        &mut CallerMmsLcbGroupService<'_, '_, '_, LogEndpoint<'_, '_, '_, '_, '_, '_, '_>>,
        &[LogState; 2],
    ),
) {
    let state: [LogState; 2] = core::array::from_fn(|_| LogState::default());
    for s in &state {
        s.lease.set(true);
    }
    let mut memory = [0; 512];
    let mut records = [CallerJournalRecordSlot::new(&mut memory)];
    let journal = CallerJournalStore::attach(
        name(b"LLN0$events"),
        &mut records,
        CallerJournalStoreLimits::default(),
    )
    .unwrap();
    let triggers = TriggerOptions::from_wire(0x48).unwrap();
    let mut first = CallerMmsLogControl::new(1, triggers);
    let mut second = CallerMmsLogControl::new(1, triggers);
    let mut a = LogPolicy(&state[0]);
    let mut b = LogPolicy(&state[1]);
    let mut ra = [CallerMmsLcbReadTarget::Control];
    let mut rb = [CallerMmsLcbReadTarget::Control];
    let binding = |name: &'static str| CallerMmsLcbBinding {
        domain: "LD",
        logical_node: "LLN0",
        name,
        data_set: "LD/LLN0$values",
        log_reference: "LD/LLN0$events",
    };
    let context = CallerMmsLcbServiceContext {
        association: OWNER,
        now: CONTEXT.now,
    };
    let mut endpoints = [
        CallerMmsLcbService::new(
            &mut first,
            &journal,
            binding("log1"),
            context,
            CallerMmsLcbServiceWorkspace {
                attributes: &mut [],
                commands: &mut [],
                results: &mut [],
            },
            &mut a,
            ServerServiceLimits::default(),
        )
        .unwrap()
        .with_read_targets(&mut ra)
        .with_component_access(),
        CallerMmsLcbService::new(
            &mut second,
            &journal,
            binding("log2"),
            context,
            CallerMmsLcbServiceWorkspace {
                attributes: &mut [],
                commands: &mut [],
                results: &mut [],
            },
            &mut b,
            ServerServiceLimits::default(),
        )
        .unwrap()
        .with_read_targets(&mut rb)
        .with_component_access(),
    ];
    let mut targets = [CallerMmsLcbGroupTarget {
        endpoint: 0,
        target: CallerMmsLcbReadTarget::Control,
    }; 16];
    let mut values_memory = [[0; 512]; 16];
    let mut values = values_memory
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::new(b));
    let mut candidates = core::array::from_fn::<_, 2, _>(|_| CallerMmsLogControl::new(1, triggers));
    let mut results = [WriteResult::Success; 16];
    let mut group = CallerMmsLcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut targets,
            values: &mut values,
            candidates: &mut candidates,
            results: &mut results,
        },
    };
    test(&mut group, &state);
    assert!(journal.is_empty()); // Configuration never creates/evicts journal entries.
}
fn dispatch_joint(
    services: &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, DataPolicy<'_>>,
    group: &mut CallerMmsRcbGroupService<'_, '_, Endpoint<'_, '_, '_, '_, '_, '_, '_>>,
    logs: &mut CallerMmsLcbGroupService<'_, '_, '_, LogEndpoint<'_, '_, '_, '_, '_, '_, '_>>,
    request: BorrowedServerRequest<'_>,
    errors: &mut Vec<(usize, CallerMmsRcbDataError)>,
    output: &mut [u8],
) -> Result<Option<usize>, CallerMmsRcbDataError> {
    let mut targets = [None; 16];
    let mut log_targets = [None; 16];
    let mut memory = [[0; 512]; 16];
    let mut reads = memory.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 16];
    services.handle_producer_data(
        group,
        logs,
        request,
        &mut CallerMmsProducerDataWorkspace {
            data: CallerMmsRcbDataWorkspace {
                targets: &mut targets,
                reads: &mut reads,
                results: &mut results,
            },
            logs: &mut log_targets,
        },
        &mut |r: CallerMmsRcbDataFailure<'_>| {
            errors.push((r.index, r.error.clone()));
            5
        },
        output,
    )
}
#[test]
fn joint_explicit_and_scoped_lists_keep_original_indices_and_full_lg_structures() {
    for scope in 0_usize..4 {
        fixture(|rcb, metrics| {
            with_logs(|logs, log_state| {
                let state = State::default();
                let names = [
                    INPUT, RESV, BUFFER, LOG_PERIOD, LOG_ENABLE, ENABLE, B_ENABLE,
                ];
                let status = [
                    INPUT, BUFFER, LOG_PERIOD, LOG_ENABLE, ENABLE, B_ENABLE, LOG_GROUP,
                ];
                let scope_name = |item: &'static [u8]| match scope {
                    1 => ObjectName::AssociationSpecific(item),
                    2 => name(item),
                    _ => ObjectName::VmdSpecific(item),
                };
                let lists = [
                    (
                        BorrowedNamedVariableList {
                            name: scope_name(b"commands"),
                            variables: BorrowedVariables::from_names(&names),
                        },
                        (scope == 1).then_some(OWNER.id),
                    ),
                    (
                        BorrowedNamedVariableList {
                            name: scope_name(b"status"),
                            variables: BorrowedVariables::from_names(&status),
                        },
                        (scope == 1).then_some(OWNER.id),
                    ),
                ];
                data(
                    &state,
                    if scope == 0 { &[] } else { &lists },
                    CallerMmsDataServiceLimits::default(),
                    |services| {
                        let access = if scope == 0 {
                            BorrowedVariableAccess::ListOfVariables(lists[0].0.variables)
                        } else {
                            BorrowedVariableAccess::VariableListName(lists[0].0.name)
                        };
                        let values = [
                            BorrowedData::Integer(9),
                            BorrowedData::Boolean(true),
                            BorrowedData::Unsigned(17),
                            BorrowedData::Unsigned(250),
                            BorrowedData::Boolean(true),
                            BorrowedData::Boolean(true),
                            BorrowedData::Boolean(true),
                        ];
                        let request = BorrowedServerRequest {
                            invoke_id: 1,
                            value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                                variables: access,
                                values: BorrowedDataValues::from_slice(&values),
                            }),
                        };
                        let mut errors = Vec::new();
                        let mut output = [0; 2048];
                        let length =
                            dispatch_joint(services, rcb, logs, request, &mut errors, &mut output)
                                .unwrap()
                                .unwrap();
                        assert!(
                            decode_write_response_borrowed(&output[..length])
                                .unwrap()
                                .1
                                .iter()
                                .all(|r| r == WriteResult::Success)
                        );
                        assert_eq!(log_state[0].count.get(), 7);
                        assert_eq!(log_state[0].members.get(), 0b11000);
                        assert_eq!(log_state[1].batches.get(), 0);
                        assert_eq!(metrics[0].members.get(), 0b10_0110);
                        assert_eq!(metrics[1].members.get(), 0b100_0000);
                        assert_eq!(state.members.get(), 1);
                        let access = if scope == 0 {
                            BorrowedVariableAccess::ListOfVariables(lists[1].0.variables)
                        } else {
                            BorrowedVariableAccess::VariableListName(lists[1].0.name)
                        };
                        let request = BorrowedServerRequest {
                            invoke_id: 2,
                            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                                variables: access,
                                specification_with_result: true,
                            }),
                        };
                        let length =
                            dispatch_joint(services, rcb, logs, request, &mut errors, &mut output)
                                .unwrap()
                                .unwrap();
                        let reply = decode_read_response_with_specification_borrowed(
                            &output[..length],
                            VariableAccessLimits::default(),
                        )
                        .unwrap()
                        .1;
                        assert_eq!(reply.variables, Some(access));
                        assert_eq!(
                            reply.results.iter().nth(2),
                            Some(BorrowedAccessResult::Success(BorrowedData::Unsigned(250)))
                        );
                        let Some(BorrowedAccessResult::Success(BorrowedData::Structure(children))) =
                            reply.results.iter().nth(6)
                        else {
                            panic!("original LG structure")
                        };
                        assert_eq!(children.len(), 2);
                        assert_eq!(log_state[0].structures.get(), 1 << 6);
                        assert_eq!(log_state[1].structures.get(), 1 << 6);
                        assert_eq!(log_state[1].count.get(), 7);
                        assert_eq!(
                            errors,
                            [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                        );
                        assert_eq!(state.lists.get(), if scope == 0 { 0 } else { 2 });
                    },
                );
            });
        });
    }
}
#[test]
fn late_lcb_failure_retains_prior_mixed_successes_but_pure_lcb_is_atomic() {
    fixture(|rcb, _| {
        with_logs(|logs, log_state| {
            let state = State::default();
            data(
                &state,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let mut errors = Vec::new();
                    let mut output = [0; 2048];
                    dispatch_joint(
                        services,
                        rcb,
                        logs,
                        write(
                            1,
                            &[INPUT, RESV, ENABLE, LOG_ENABLE, LOG_PERIOD],
                            &[
                                BorrowedData::Integer(9),
                                BorrowedData::Boolean(true),
                                BorrowedData::Boolean(true),
                                BorrowedData::Boolean(true),
                                BorrowedData::Unsigned(250),
                            ],
                        ),
                        &mut errors,
                        &mut output,
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(errors.len(), 1);
                    assert_eq!(errors[0].0, 4);
                    assert!(rcb.endpoints[0].runtime().clock().is_enabled());
                    assert!(logs.endpoints[0].control().enabled());
                    assert_eq!(
                        services.model().get(INPUT).unwrap().value().unwrap(),
                        BorrowedData::Integer(9)
                    );
                    assert!(
                        dispatch_joint(
                            services,
                            rcb,
                            logs,
                            write(
                                2,
                                &[LOG_ENABLE, LOG_PERIOD],
                                &[BorrowedData::Boolean(false), BorrowedData::Boolean(true)]
                            ),
                            &mut errors,
                            &mut output
                        )
                        .is_err()
                    );
                    assert!(logs.endpoints[0].control().enabled());
                    dispatch_joint(
                        services,
                        rcb,
                        logs,
                        write(
                            3,
                            &[INPUT, LOG_ENABLE],
                            &[BorrowedData::Integer(10), BorrowedData::Boolean(false)],
                        ),
                        &mut errors,
                        &mut output,
                    )
                    .unwrap()
                    .unwrap();
                    log_state[0].lease.set(false);
                    errors.clear();
                    dispatch_joint(
                        services,
                        rcb,
                        logs,
                        write(
                            4,
                            &[INPUT, LOG_PERIOD],
                            &[BorrowedData::Integer(11), BorrowedData::Unsigned(250)],
                        ),
                        &mut errors,
                        &mut output,
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(
                        errors,
                        [(
                            1,
                            CallerMmsRcbDataError::Lcb(CallerMmsLcbServiceError::Quiescence)
                        )]
                    );
                    assert_eq!(
                        services.model().get(INPUT).unwrap().value().unwrap(),
                        BorrowedData::Integer(11)
                    );
                    log_state[0].lease.set(true);
                    errors.clear();
                    dispatch_joint(
                        services,
                        rcb,
                        logs,
                        write(
                            5,
                            &[INPUT, LOG_PERIOD],
                            &[BorrowedData::Integer(12), BorrowedData::Unsigned(250)],
                        ),
                        &mut errors,
                        &mut output,
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(
                        errors,
                        [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                    );
                },
            );
        });
    });
}
#[test]
fn producer_only_batches_need_no_ordinary_authority_and_component_read_keeps_its_index() {
    fixture(|rcb, _| {
        with_logs(|logs, log_state| {
            let state = State::default();
            state.deny_batch.set(true);
            data(
                &state,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let mut errors = Vec::new();
                    let mut output = [0; 2048];
                    dispatch_joint(
                        services,
                        rcb,
                        logs,
                        write(
                            1,
                            &[RESV, LOG_ENABLE, ENABLE],
                            &[BorrowedData::Boolean(true); 3],
                        ),
                        &mut errors,
                        &mut output,
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(state.batches.get(), 0);
                    assert_eq!(state.members.get(), 0);
                    let variables = [
                        BorrowedVariableSpecification {
                            name: ENABLE,
                            alternate_access: None,
                        },
                        BorrowedVariableSpecification {
                            name: name(b"LLN0$LG$log1"),
                            alternate_access: Some(BorrowedAlternateAccess::Selection(
                                AlternateAccessStep::Component(b"IntgPd"),
                            )),
                        },
                    ];
                    let request = BorrowedServerRequest {
                        invoke_id: 2,
                        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_slice(&variables),
                            ),
                            specification_with_result: true,
                        }),
                    };
                    let length =
                        dispatch_joint(services, rcb, logs, request, &mut errors, &mut output)
                            .unwrap()
                            .unwrap();
                    assert_eq!(
                        decode_read_response_with_specification_borrowed(
                            &output[..length],
                            VariableAccessLimits::default()
                        )
                        .unwrap()
                        .1
                        .results
                        .iter()
                        .nth(1),
                        Some(BorrowedAccessResult::Success(BorrowedData::Unsigned(0)))
                    );
                    assert_eq!(log_state[0].selections.get(), 1 << 1);
                    log_state[0].deny_selection.set(true);
                    output.fill(0x77);
                    assert!(
                        dispatch_joint(services, rcb, logs, request, &mut errors, &mut output)
                            .is_err()
                    );
                    assert_eq!(output, [0x77; 2048]);
                },
            );
        });
    });
}
#[test]
fn shared_generation_clock_and_late_policy_gates_precede_all_mutations() {
    fixture(|rcb, metrics| {
        with_logs(|logs, log_state| {
            let state = State::default();
            data(
                &state,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let names = [INPUT, RESV, LOG_ENABLE];
                    let values = [
                        BorrowedData::Integer(9),
                        BorrowedData::Boolean(true),
                        BorrowedData::Boolean(true),
                    ];
                    let request = write(1, &names, &values);
                    let mut errors = Vec::new();
                    let mut output = [0x77; 2048];
                    assert!(
                        dispatch_joint(services, rcb, logs, request, &mut errors, &mut output[..0])
                            .is_err()
                    );
                    assert_eq!(state.batches.get(), 0);
                    log_state[0].deny_batch.set(true);
                    assert!(
                        dispatch_joint(services, rcb, logs, request, &mut errors, &mut output)
                            .is_err()
                    );
                    assert_eq!(state.members.get(), 0);
                    assert_eq!(metrics[0].members.get(), 0);
                    assert_eq!(rcb.endpoints[0].runtime().owner(), None);
                    assert!(!logs.endpoints[0].control().enabled());
                    assert_eq!(output, [0x77; 2048]);
                    log_state[0].deny_batch.set(false);
                    for endpoint in logs.endpoints.iter_mut() {
                        endpoint.set_context(CallerMmsLcbServiceContext {
                            association: CallerMmsReportAssociation {
                                generation: 2,
                                ..OWNER
                            },
                            now: CONTEXT.now,
                        });
                    }
                    assert!(
                        dispatch_joint(services, rcb, logs, request, &mut errors, &mut output)
                            .is_err()
                    );
                    assert_eq!(state.members.get(), 0);
                    for endpoint in logs.endpoints.iter_mut() {
                        endpoint.set_context(CallerMmsLcbServiceContext {
                            association: OWNER,
                            now: CONTEXT.now,
                        });
                    }
                    dispatch_joint(services, rcb, logs, request, &mut errors, &mut output)
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        errors,
                        [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                    );
                },
            );
        });
    });
}
#[test]
fn pure_lcb_read_obeys_composed_quotas_and_lcb_data_works_without_rcbs() {
    fixture(|rcb, metrics| {
        with_logs(|logs, log_state| {
            let state = State::default();
            let mut limits = CallerMmsDataServiceLimits::default();
            limits.read.data.max_value_octets = 1;
            data(&state, &[], limits, |services| {
                let mut output = [0x77; 2048];
                let mut errors = Vec::new();
                assert!(
                    dispatch_joint(
                        services,
                        rcb,
                        logs,
                        read(1, &[name(b"LLN0$LG$log1$DatSet")]),
                        &mut errors,
                        &mut output
                    )
                    .is_err()
                );
                assert_eq!(log_state[0].batches.get(), 0);
                assert_eq!(state.batches.get(), 0);
                assert_eq!(output, [0x77; 2048]);
            });
            data(
                &state,
                &[],
                CallerMmsDataServiceLimits::default(),
                |services| {
                    let mut empty = CallerMmsRcbGroupService {
                        endpoints: &mut rcb.endpoints[..0],
                        workspace: CallerMmsRcbGroupWorkspace {
                            targets: &mut [],
                            commands: &mut [],
                            candidates: &mut [],
                            results: &mut [],
                        },
                    };
                    let mut output = [0; 2048];
                    let mut errors = Vec::new();
                    let length = dispatch_joint(
                        services,
                        &mut empty,
                        logs,
                        write(
                            2,
                            &[INPUT, LOG_PERIOD],
                            &[BorrowedData::Integer(2), BorrowedData::Unsigned(250)],
                        ),
                        &mut errors,
                        &mut output,
                    )
                    .unwrap()
                    .unwrap();
                    assert!(
                        decode_write_response_borrowed(&output[..length])
                            .unwrap()
                            .1
                            .iter()
                            .all(|r| r == WriteResult::Success)
                    );
                    assert_eq!(
                        errors,
                        [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                    );
                    assert_eq!(metrics[0].batches.get(), 0);
                    assert_eq!(log_state[0].count.get(), 2);
                },
            );
        });
    });
}
