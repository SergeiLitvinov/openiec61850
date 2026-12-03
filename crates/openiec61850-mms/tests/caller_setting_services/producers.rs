//! Original heterogeneous setting activation composed with live report/log controls and data.
use super::*;
use openiec61850_mms::{
    caller_ied::{rcb::*, report::ReportClass},
    journal::*,
};
const RESERVE: ObjectName<'static> = name(b"A", b"LLN0$RP$r1$Resv");
const REPORT: ObjectName<'static> = name(b"A", b"LLN0$RP$r1$RptEna");
const LOG: ObjectName<'static> = name(b"A", b"LLN0$LG$log1$LogEna");

#[test]
fn unrelated_explicit_and_named_reads_skip_sg_contracts_but_owned_reads_and_all_writes_validate() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(runtime_profile, model, a, b, |settings, model, _, _| {
                dispatch(|d| {
                    // A legal but deliberately too-small SG type budget refuses the
                    // installed three-byte integer schema. Ordinary Boolean Read uses
                    // its own unchanged model/schema/permission budget.
                    d.limits.types.max_pdu_size = 2;
                    with_producers(|reports, logs, _| {
                        let names = [INPUT];
                        let list = BorrowedNamedVariableList {
                            name: ObjectName::AssociationSpecific(b"ordinary"),
                            variables: BorrowedVariables::from_names(&names),
                        };
                        let mut ordinary = Policy::default();
                        services(model, &[list], &mut ordinary, |local| {
                            let mut failures = std::vec::Vec::new();
                            let mut out = [0xa5; 512];
                            for access in [
                                BorrowedVariableAccess::ListOfVariables(list.variables),
                                BorrowedVariableAccess::VariableListName(list.name),
                            ] {
                                let request = BorrowedServerRequest {
                                    invoke_id: 1,
                                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                                        variables: access,
                                        specification_with_result: false,
                                    }),
                                };
                                assert_eq!(
                                    call(
                                        local,
                                        reports,
                                        logs,
                                        settings,
                                        d,
                                        request,
                                        &mut failures,
                                        &mut out
                                    )
                                    .unwrap(),
                                    None
                                );
                                let n = local.handle_service(request, &mut out).unwrap();
                                assert_eq!(
                                    decode_read_response_borrowed(&out[..n])
                                        .unwrap()
                                        .1
                                        .iter()
                                        .next(),
                                    Some(BorrowedAccessResult::Success(BorrowedData::Boolean(
                                        false
                                    )))
                                );
                            }
                            out.fill(0xa5);
                            let names = [INPUT, SG_A];
                            let request = BorrowedServerRequest {
                                invoke_id: 2,
                                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                                    variables: BorrowedVariableAccess::ListOfVariables(
                                        BorrowedVariables::from_names(&names),
                                    ),
                                    specification_with_result: false,
                                }),
                            };
                            assert!(matches!(
                                call(
                                    local,
                                    reports,
                                    logs,
                                    settings,
                                    d,
                                    request,
                                    &mut failures,
                                    &mut out
                                ),
                                Err(CallerMmsRcbDataError::Setting(_))
                            ));
                            assert_eq!(out, [0xa5; 512]);
                            let request = BorrowedServerRequest {
                                invoke_id: 3,
                                value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                                    variables: BorrowedVariableAccess::ListOfVariables(
                                        list.variables,
                                    ),
                                    values: BorrowedDataValues::from_slice(&[
                                        BorrowedData::Boolean(true),
                                    ]),
                                }),
                            };
                            assert!(matches!(
                                call(
                                    local,
                                    reports,
                                    logs,
                                    settings,
                                    d,
                                    request,
                                    &mut failures,
                                    &mut out
                                ),
                                Err(CallerMmsRcbDataError::Setting(_))
                            ));
                            assert_eq!(out, [0xa5; 512]);
                            assert_eq!(
                                failures,
                                [] as [(usize, openiec61850_mms::server::CallerMmsRcbDataError); 0]
                            );
                        });
                    });
                });
            });
        });
    }
}
#[derive(Default)]
struct ProducerState {
    report_batch: Cell<usize>,
    log_batch: Cell<usize>,
    report_members: Cell<u32>,
    log_members: Cell<u32>,
    deny_log: Cell<bool>,
}
struct ReportPolicy<'a>(&'a ProducerState);
impl CallerMmsRcbAccessPolicy for ReportPolicy<'_> {
    fn authorize_named_list(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, count: usize) -> bool {
        self.0.report_batch.set(count);
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        index: usize,
        _: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        self.0
            .report_members
            .set(self.0.report_members.get() | (1 << index));
        true
    }
}
struct LogPolicy<'a>(&'a ProducerState);
impl CallerMmsLcbAccessPolicy for LogPolicy<'_> {
    fn authorize_named_list(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, _: bool, count: usize) -> bool {
        self.0.log_batch.set(count);
        !self.0.deny_log.get()
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsLcbServiceContext,
        index: usize,
        _: CallerMmsLcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        self.0
            .log_members
            .set(self.0.log_members.get() | (1 << index));
        true
    }
}
type R<'a, 's, 'n, 'm, 'b, 'w, 'p> = CallerMmsRcbService<'a, 's, 'n, 'm, 'b, 'w, ReportPolicy<'p>>;
type L<'a, 'n, 's, 'm, 'b, 'w, 'p> = CallerMmsLcbService<'a, 'n, 's, 'm, 'b, 'w, LogPolicy<'p>>;
fn with_producers(
    test: impl FnOnce(
        &mut CallerMmsRcbGroupService<'_, '_, R<'_, '_, '_, '_, '_, '_, '_>>,
        &mut CallerMmsLcbGroupService<'_, '_, '_, L<'_, '_, '_, '_, '_, '_, '_>>,
        &ProducerState,
    ),
) {
    let state = ProducerState::default();
    let mut rp = ReportPolicy(&state);
    let mut lp = LogPolicy(&state);
    let owner = CallerMmsReportAssociation {
        id: 7,
        generation: 1,
    };
    let trigger = TriggerOptions::from_wire(0x48).unwrap();
    let mut bytes = [0; 128];
    let mut change_slots = [CallerMmsReportChangeSlot::new(
        Some("A/LLN0$SG$S$v"),
        &mut bytes,
    )];
    let changes =
        CallerMmsReportChangeBuffer::attach(&mut change_slots, 3, DataLimits::default(), 1)
            .unwrap();
    let mut runtime = CallerMmsReportRuntime::new(
        CallerMmsReportSampleConfig {
            class: ReportClass::Unbuffered,
            triggers: trigger,
            integrity_period: None,
        },
        0,
        changes,
    )
    .unwrap();
    let mut endpoints = [CallerMmsRcbService::new(
        &mut runtime,
        CallerMmsRcbBinding {
            reference: CallerRcbReference::new("A", "LLN0", "r1", ReportClass::Unbuffered).unwrap(),
            report_id: "r1",
            data_set: "A/LLN0$values",
            options: ReportOptions::from_wire([0x50, 0]).unwrap(),
            configuration_revision: 1,
        },
        CallerMmsRcbServiceContext {
            association: owner,
            now: 0,
        },
        CallerMmsRcbServiceWorkspace {
            attributes: &mut [],
            commands: &mut [],
            results: &mut [],
        },
        &mut rp,
        ServerServiceLimits::default(),
    )
    .unwrap()];
    let mut rcb = CallerMmsRcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsRcbGroupWorkspace {
            targets: &mut [],
            commands: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let mut history = [0; 512];
    let mut slots = [CallerJournalRecordSlot::new(&mut history)];
    let journal = CallerJournalStore::attach(
        name(b"A", b"LLN0$events"),
        &mut slots,
        CallerJournalStoreLimits::default(),
    )
    .unwrap();
    let mut control = CallerMmsLogControl::new(1, trigger);
    let mut logs = [CallerMmsLcbService::new(
        &mut control,
        &journal,
        CallerMmsLcbBinding {
            domain: "A",
            logical_node: "LLN0",
            name: "log1",
            data_set: "A/LLN0$values",
            log_reference: "A/LLN0$events",
        },
        CallerMmsLcbServiceContext {
            association: owner,
            now: 0,
        },
        CallerMmsLcbServiceWorkspace {
            attributes: &mut [],
            commands: &mut [],
            results: &mut [],
        },
        &mut lp,
        ServerServiceLimits::default(),
    )
    .unwrap()];
    let mut lcb = CallerMmsLcbGroupService {
        endpoints: &mut logs,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut [],
            values: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    test(&mut rcb, &mut lcb, &state);
    assert!(journal.is_empty());
}
fn services(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    definitions: &[BorrowedNamedVariableList<'_>],
    policy: &mut Policy,
    test: impl FnOnce(&mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy>),
) {
    let mut bytes = [[0; 2048]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut lists =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    for definition in definitions {
        lists
            .define(
                *definition,
                matches!(definition.name, ObjectName::AssociationSpecific(_)).then_some(7),
                false,
            )
            .unwrap();
    }
    let mut memory = [[0; 256]; 16];
    let mut candidates = memory.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 16];
    let mut local = CallerMmsLocalDataServices::new(
        model,
        &mut lists,
        7,
        policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut candidates,
            write_results: &mut results,
        },
        CallerMmsDataServiceLimits::default(),
    )
    .unwrap();
    test(&mut local);
}
#[allow(
    clippy::too_many_arguments,
    reason = "Disjoint original model/controller/policy workspaces"
)]
fn call(
    local: &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy>,
    reports: &mut CallerMmsRcbGroupService<'_, '_, R<'_, '_, '_, '_, '_, '_, '_>>,
    logs: &mut CallerMmsLcbGroupService<'_, '_, '_, L<'_, '_, '_, '_, '_, '_, '_>>,
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    d: &mut CallerSettingGroupDispatch<'_, '_, Policy>,
    request: BorrowedServerRequest<'_>,
    failures: &mut std::vec::Vec<(usize, CallerMmsRcbDataError)>,
    output: &mut [u8],
) -> Result<Option<usize>, CallerMmsRcbDataError> {
    let mut targets = [None; 16];
    let mut log_targets = [None; 16];
    let mut bytes = [[0; 512]; 16];
    let mut reads = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 16];
    local.handle_setting_producer_data(
        reports,
        logs,
        settings,
        d,
        request,
        &mut CallerMmsProducerDataWorkspace {
            data: CallerMmsRcbDataWorkspace {
                targets: &mut targets,
                reads: &mut reads,
                results: &mut results,
            },
            logs: &mut log_targets,
        },
        &mut |f: CallerMmsRcbDataFailure<'_>| {
            failures.push((f.index, f.error.clone()));
            5
        },
        output,
    )
}
fn cycle() -> ([ObjectName<'static>; 13], [BorrowedData<'static>; 13]) {
    (
        [
            INPUT,
            RESERVE,
            LOG,
            attribute(b"A", CallerSettingAttribute::Edit),
            attribute(b"B", CallerSettingAttribute::Edit),
            SE_A,
            SE_B,
            SE_BOOL,
            attribute(b"A", CallerSettingAttribute::Confirm),
            attribute(b"B", CallerSettingAttribute::Confirm),
            attribute(b"A", CallerSettingAttribute::Active),
            attribute(b"B", CallerSettingAttribute::Active),
            REPORT,
        ],
        [
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(2),
            BorrowedData::Unsigned(3),
            BorrowedData::Integer(55),
            BorrowedData::Integer(66),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(2),
            BorrowedData::Unsigned(3),
            BorrowedData::Boolean(true),
        ],
    )
}
#[test]
fn all_scopes_compose_heterogeneous_activation_with_original_producers_and_indices() {
    for runtime_profile in [false, true] {
        for scope in 0..4 {
            fixture(|model, a, b| {
                grouped_profile(
                    runtime_profile,
                    model,
                    a,
                    b,
                    |settings, model, devices, index| {
                        dispatch(|d| {
                            with_producers(|reports, logs, state| {
                                let (names, values) = cycle();
                                let status = [INPUT, SG_A, SG_B, SG_BOOL, REPORT, LOG];
                                let scoped = |item: &'static [u8]| match scope {
                                    1 => ObjectName::AssociationSpecific(item),
                                    2 => name(b"A", item),
                                    _ => ObjectName::VmdSpecific(item),
                                };
                                let definitions = [
                                    BorrowedNamedVariableList {
                                        name: scoped(b"commands"),
                                        variables: BorrowedVariables::from_names(&names),
                                    },
                                    BorrowedNamedVariableList {
                                        name: scoped(b"status"),
                                        variables: BorrowedVariables::from_names(&status),
                                    },
                                ];
                                let mut ordinary = Policy::default();
                                services(
                                    model,
                                    if scope == 0 { &[] } else { &definitions },
                                    &mut ordinary,
                                    |local| {
                                        let access = if scope == 0 {
                                            BorrowedVariableAccess::ListOfVariables(
                                                definitions[0].variables,
                                            )
                                        } else {
                                            BorrowedVariableAccess::VariableListName(
                                                definitions[0].name,
                                            )
                                        };
                                        let request = BorrowedServerRequest {
                                            invoke_id: 1,
                                            value: BorrowedMmsRequest::Write(
                                                BorrowedWriteRequest {
                                                    variables: access,
                                                    values: BorrowedDataValues::from_slice(&values),
                                                },
                                            ),
                                        };
                                        let mut failures = std::vec::Vec::new();
                                        let mut output = [0; 2048];
                                        let n = call(
                                            local,
                                            reports,
                                            logs,
                                            settings,
                                            d,
                                            request,
                                            &mut failures,
                                            &mut output,
                                        )
                                        .unwrap()
                                        .unwrap();
                                        assert!(
                                            outcomes(&output[..n])
                                                .iter()
                                                .all(|r| *r == WriteResult::Success)
                                        );
                                        assert_eq!(
                                            failures,
                                            [] as [(
                                                usize,
                                                openiec61850_mms::server::CallerMmsRcbDataError
                                            ); 0]
                                        );
                                        assert_eq!(devices[0].calls.get(), 1);
                                        assert_eq!(devices[1].calls.get(), 1);
                                        assert_eq!(index.get(), Some(11));
                                        assert_eq!(
                                            &d.policy.indices[..d.policy.members],
                                            &[3, 4, 5, 6, 7, 8, 9, 10, 11]
                                        );
                                        assert_eq!(
                                            state.report_members.get(),
                                            (1 << 1) | (1 << 12)
                                        );
                                        assert_eq!(state.log_members.get(), 1 << 2);
                                        assert_eq!(state.log_batch.get(), 13);
                                        let access = if scope == 0 {
                                            BorrowedVariableAccess::ListOfVariables(
                                                definitions[1].variables,
                                            )
                                        } else {
                                            BorrowedVariableAccess::VariableListName(
                                                definitions[1].name,
                                            )
                                        };
                                        let request = BorrowedServerRequest {
                                            invoke_id: 2,
                                            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                                                variables: access,
                                                specification_with_result: true,
                                            }),
                                        };
                                        let n = call(
                                            local,
                                            reports,
                                            logs,
                                            settings,
                                            d,
                                            request,
                                            &mut failures,
                                            &mut output,
                                        )
                                        .unwrap()
                                        .unwrap();
                                        let reply =
                                            decode_read_response_with_specification_borrowed(
                                                &output[..n],
                                                VariableAccessLimits::default(),
                                            )
                                            .unwrap()
                                            .1;
                                        assert_eq!(reply.variables, Some(access));
                                        assert_eq!(
                                            reply.results.iter().collect::<std::vec::Vec<_>>(),
                                            [
                                                BorrowedData::Boolean(true),
                                                BorrowedData::Integer(55),
                                                BorrowedData::Integer(66),
                                                BorrowedData::Boolean(true),
                                                BorrowedData::Boolean(true),
                                                BorrowedData::Boolean(true)
                                            ]
                                            .map(BorrowedAccessResult::Success)
                                        );
                                        assert_eq!(d.policy.lists, if scope == 0 { 0 } else { 2 });
                                    },
                                );
                                assert_eq!(ordinary.indices[0], 0);
                            });
                        });
                    },
                );
            });
        }
    }
}
#[test]
fn whole_admission_and_late_application_failure_preserve_exact_sequential_boundaries() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(
                runtime_profile,
                model,
                a,
                b,
                |settings, model, devices, _| {
                    dispatch(|d| {
                        with_producers(|reports, logs, state| {
                            let (names, values) = cycle();
                            let mut ordinary = Policy::default();
                            services(model, &[], &mut ordinary, |local| {
                                let request = write(1, &names, &values);
                                let mut failures = std::vec::Vec::new();
                                let mut output = [0x77; 2048];
                                assert!(
                                    call(
                                        local,
                                        reports,
                                        logs,
                                        settings,
                                        d,
                                        request,
                                        &mut failures,
                                        &mut output[..0]
                                    )
                                    .is_err()
                                );
                                assert_eq!(d.policy.batch, 0);
                                assert_eq!(state.report_members.get(), 0);
                                d.policy.allow = false;
                                assert!(
                                    call(
                                        local,
                                        reports,
                                        logs,
                                        settings,
                                        d,
                                        request,
                                        &mut failures,
                                        &mut output
                                    )
                                    .is_err()
                                );
                                assert_eq!(devices[0].calls.get(), 0);
                                assert_eq!(state.report_members.get(), 0);
                                assert_eq!(output, [0x77; 2048]);
                                d.policy.allow = true;
                                devices[1].reject.set(true);
                                let n = call(
                                    local,
                                    reports,
                                    logs,
                                    settings,
                                    d,
                                    request,
                                    &mut failures,
                                    &mut output,
                                )
                                .unwrap()
                                .unwrap();
                                assert_eq!(outcomes(&output[..n])[11], WriteResult::Failure(5));
                                assert_eq!(failures.len(), 1);
                                assert_eq!(failures[0].0, 11);
                                assert_eq!(devices[0].calls.get(), 1);
                                assert_eq!(devices[1].calls.get(), 1);
                                assert!(reports.endpoints[0].runtime().clock().is_enabled());
                                assert!(logs.endpoints[0].control().enabled());
                                assert_eq!(
                                    local.model().get(SG_A).unwrap().value().unwrap(),
                                    BorrowedData::Integer(55)
                                );
                                assert_eq!(
                                    local.model().get(SG_B).unwrap().value().unwrap(),
                                    BorrowedData::Integer(100)
                                );
                                devices[1].reject.set(false);
                                failures.clear();
                                call(
                                    local,
                                    reports,
                                    logs,
                                    settings,
                                    d,
                                    write(
                                        2,
                                        &[INPUT, attribute(b"B", CallerSettingAttribute::Active)],
                                        &[BorrowedData::Boolean(false), BorrowedData::Unsigned(3)],
                                    ),
                                    &mut failures,
                                    &mut output,
                                )
                                .unwrap()
                                .unwrap();
                                assert_eq!(
                                    failures,
                                    []
                                        as [(
                                            usize,
                                            openiec61850_mms::server::CallerMmsRcbDataError
                                        ); 0]
                                );
                                assert_eq!(
                                    local.model().get(SG_B).unwrap().value().unwrap(),
                                    BorrowedData::Integer(66)
                                );
                            });
                        });
                    });
                },
            );
        });
    }
}
#[test]
fn exact_generation_and_original_model_mismatch_never_adopt_private_edit_authority() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(runtime_profile, model, a, b, |settings, model, _, _| {
                dispatch(|d| {
                    with_producers(|reports, logs, _| {
                        let mut ordinary = Policy::default();
                        services(model, &[], &mut ordinary, |local| {
                            let mut failures = std::vec::Vec::new();
                            let mut output = [0; 2048];
                            call(
                                local,
                                reports,
                                logs,
                                settings,
                                d,
                                write(
                                    1,
                                    &[INPUT, attribute(b"B", CallerSettingAttribute::Edit)],
                                    &[BorrowedData::Boolean(true), BorrowedData::Unsigned(3)],
                                ),
                                &mut failures,
                                &mut output,
                            )
                            .unwrap()
                            .unwrap();
                            d.context.association.generation = 2;
                            output.fill(0x77);
                            assert!(
                                call(
                                    local,
                                    reports,
                                    logs,
                                    settings,
                                    d,
                                    read(2, &[INPUT, SE_B]),
                                    &mut failures,
                                    &mut output
                                )
                                .is_err()
                            );
                            assert_eq!(output, [0x77; 2048]);
                            for ep in reports.endpoints.iter_mut() {
                                ep.set_context(CallerMmsRcbServiceContext {
                                    association: d.context.association,
                                    now: d.context.now,
                                });
                            }
                            for ep in logs.endpoints.iter_mut() {
                                ep.set_context(CallerMmsLcbServiceContext {
                                    association: d.context.association,
                                    now: d.context.now,
                                });
                            }
                            let n = call(
                                local,
                                reports,
                                logs,
                                settings,
                                d,
                                write(
                                    3,
                                    &[INPUT, SE_B],
                                    &[BorrowedData::Boolean(false), BorrowedData::Integer(77)],
                                ),
                                &mut failures,
                                &mut output,
                            )
                            .unwrap()
                            .unwrap();
                            assert_eq!(
                                outcomes(&output[..n]),
                                [WriteResult::Success, WriteResult::Failure(5)]
                            );
                            assert_eq!(
                                local.model().get(INPUT).unwrap().value().unwrap(),
                                BorrowedData::Boolean(false)
                            );
                            assert!(matches!(
                                failures[0].1,
                                CallerMmsRcbDataError::Setting(CallerSettingServiceError::Core(_))
                            ));
                            d.context.association.generation = 1;
                            for ep in reports.endpoints.iter_mut() {
                                ep.set_context(CallerMmsRcbServiceContext {
                                    association: d.context.association,
                                    now: d.context.now,
                                });
                            }
                            for ep in logs.endpoints.iter_mut() {
                                ep.set_context(CallerMmsLcbServiceContext {
                                    association: d.context.association,
                                    now: d.context.now,
                                });
                            }
                            let n = call(
                                local,
                                reports,
                                logs,
                                settings,
                                d,
                                read(4, &[INPUT, SE_B]),
                                &mut failures,
                                &mut output,
                            )
                            .unwrap()
                            .unwrap();
                            assert_eq!(
                                decode_read_response_borrowed(&output[..n])
                                    .unwrap()
                                    .1
                                    .iter()
                                    .nth(1),
                                Some(BorrowedAccessResult::Success(BorrowedData::Integer(102)))
                            );
                        });
                        let mut rows = [];
                        let mut foreign =
                            CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default())
                                .unwrap();
                        services(&mut foreign, &[], &mut ordinary, |local| {
                            let mut failures = std::vec::Vec::new();
                            let mut output = [0x77; 2048];
                            assert!(
                                call(
                                    local,
                                    reports,
                                    logs,
                                    settings,
                                    d,
                                    read(4, &[INPUT, SG_A]),
                                    &mut failures,
                                    &mut output
                                )
                                .is_err()
                            );
                            assert_eq!(output, [0x77; 2048]);
                        });
                    });
                });
            });
        });
    }
}

#[test]
fn settings_only_dispatch_skips_ordinary_authority_and_unused_standalone_workspaces() {
    for runtime_profile in [false, true] {
        fixture(|model, a, b| {
            grouped_profile(
                runtime_profile,
                model,
                a,
                b,
                |settings, model, devices, _| {
                    dispatch(|d| {
                        with_producers(|reports, logs, state| {
                            let mut empty_reports = CallerMmsRcbGroupService {
                                endpoints: &mut reports.endpoints[..0],
                                workspace: CallerMmsRcbGroupWorkspace {
                                    targets: &mut [],
                                    commands: &mut [],
                                    candidates: &mut [],
                                    results: &mut [],
                                },
                            };
                            let mut empty_logs = CallerMmsLcbGroupService {
                                endpoints: &mut logs.endpoints[..0],
                                workspace: CallerMmsLcbGroupWorkspace {
                                    targets: &mut [],
                                    values: &mut [],
                                    candidates: &mut [],
                                    results: &mut [],
                                },
                            };
                            d.workspace.service.targets = &mut [];
                            d.workspace.service.reads = &mut [];
                            d.workspace.service.results = &mut [];
                            let mut ordinary = Policy {
                                allow: false,
                                ..Policy::default()
                            };
                            services(model, &[], &mut ordinary, |local| {
                                let mut failures = std::vec::Vec::new();
                                let mut output = [0; 2048];
                                call(
                                    local,
                                    &mut empty_reports,
                                    &mut empty_logs,
                                    settings,
                                    d,
                                    write(
                                        1,
                                        &[
                                            attribute(b"A", CallerSettingAttribute::Edit),
                                            SE_A,
                                            attribute(b"A", CallerSettingAttribute::Confirm),
                                            attribute(b"A", CallerSettingAttribute::Active),
                                        ],
                                        &[
                                            BorrowedData::Unsigned(2),
                                            BorrowedData::Integer(88),
                                            BorrowedData::Boolean(true),
                                            BorrowedData::Unsigned(2),
                                        ],
                                    ),
                                    &mut failures,
                                    &mut output,
                                )
                                .unwrap()
                                .unwrap();
                                assert_eq!(
                                    failures,
                                    []
                                        as [(
                                            usize,
                                            openiec61850_mms::server::CallerMmsRcbDataError
                                        ); 0]
                                );
                                assert_eq!(devices[0].calls.get(), 1);
                                assert_eq!(
                                    local.model().get(SG_A).unwrap().value().unwrap(),
                                    BorrowedData::Integer(88)
                                );
                                call(
                                    local,
                                    &mut empty_reports,
                                    &mut empty_logs,
                                    settings,
                                    d,
                                    read(
                                        2,
                                        &[SG_A, attribute(b"A", CallerSettingAttribute::Active)],
                                    ),
                                    &mut failures,
                                    &mut output,
                                )
                                .unwrap()
                                .unwrap();
                                let before = d.policy.batch;
                                let owners = core::mem::take(&mut d.workspace.owners);
                                output.fill(0x77);
                                assert_eq!(
                                    call(
                                        local,
                                        &mut empty_reports,
                                        &mut empty_logs,
                                        settings,
                                        d,
                                        read(3, &[INPUT, SG_A]),
                                        &mut failures,
                                        &mut output
                                    )
                                    .unwrap_err(),
                                    CallerMmsRcbDataError::Setting(
                                        CallerSettingServiceError::Workspace
                                    )
                                );
                                assert_eq!(d.policy.batch, before);
                                assert_eq!(output, [0x77; 2048]);
                                d.workspace.owners = owners;
                            });
                            assert_eq!(ordinary.batch, 0);
                            assert_eq!(state.report_batch.get(), 0);
                            assert_eq!(state.log_batch.get(), 0);
                        });
                    });
                },
            );
        });
    }
}
