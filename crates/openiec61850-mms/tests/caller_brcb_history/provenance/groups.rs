//! Two original datasets share one model commit, with late failure and protected named dispatch.
use super::*;
use openiec61850_mms::{journal::*, runner::BorrowedMmsRequest};
#[path = "groups/named_logs.rs"]
mod named_logs;
const SETS: [ObjectName<'static>; 2] = [
    ObjectName::VmdSpecific(b"set"),
    ObjectName::VmdSpecific(b"other"),
];
fn bindings() -> [CallerMmsRcbBinding<'static>; 2] {
    [
        binding(),
        CallerMmsRcbBinding {
            data_set: "other",
            report_id: "second",
            configuration_revision: 9,
            ..binding()
        },
    ]
}
fn with_registry(
    test: impl FnOnce(&mut CallerNamedListRegistry<'_, '_>, [CallerNamedListIdentity; 2]),
) {
    let mut bytes = [[0; 128]; 2];
    let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut registry = CallerNamedListRegistry::attach(&mut slots, Default::default()).unwrap();
    registry.enable_bindings(801).unwrap();
    for (name, member) in SETS.into_iter().zip([A, B]) {
        registry
            .define(
                BorrowedNamedVariableList {
                    name,
                    variables: BorrowedVariables::from_names(&[member]),
                },
                None,
                true,
            )
            .unwrap();
    }
    let identities = SETS.map(|name| registry.identity(name, OWNER.id).unwrap());
    test(&mut registry, identities);
}
fn enable(runtime: &mut CallerMmsReportRuntime<'_, '_, '_>) {
    runtime.reserve(OWNER).unwrap();
    runtime
        .prepare_control(
            OWNER,
            &[
                CallerMmsReportCommand::BufferTime(5),
                CallerMmsReportCommand::Enable(true),
            ],
            0,
            2,
        )
        .unwrap()
        .commit();
}
fn with_runtimes(
    test: impl for<'s, 'n, 'm> FnOnce(
        &mut CallerMmsReportRuntime<'s, 'n, 'm>,
        &mut CallerMmsReportRuntime<'s, 'n, 'm>,
    ),
) {
    let mut bytes = [[0; 256]; 2];
    let mut slots = bytes
        .each_mut()
        .map(|b| [CallerMmsReportChangeSlot::new(None, b)]);
    let mut runtimes = slots.each_mut().map(|slots| {
        CallerMmsReportRuntime::new(
            CallerMmsReportSampleConfig {
                class: ReportClass::Buffered,
                triggers: openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x7c)
                    .unwrap(),
                integrity_period: None,
            },
            0,
            CallerMmsReportChangeBuffer::attach(slots, 5, Default::default(), 1).unwrap(),
        )
        .unwrap()
    });
    let [first, second] = &mut runtimes;
    test(first, second);
}
fn with_targets<'s, 'n, 'm, R>(
    first: &mut CallerMmsReportRuntime<'s, 'n, 'm>,
    second: &mut CallerMmsReportRuntime<'s, 'n, 'm>,
    apply: impl FnOnce(&mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>]) -> R,
) -> R {
    let maps = [0, 1].map(|source| CallerMmsReportMemberMapping {
        index: 0,
        source,
        selection: None,
        reference: None,
        reason: None,
    });
    let bindings = maps.map(|member| {
        [CallerMmsEventBinding {
            member,
            declaration: openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x50)
                .unwrap(),
            updated: true,
        }]
    });
    let mut members = maps.map(|m| [m]);
    let mut previous = [[0; 16]; 2];
    let mut candidate = [[0; 16]; 2];
    let mut bytes = [[0; 16]; 2];
    let mut values = bytes.each_mut().map(|b| [CallerMmsWriteBuffer::new(b)]);
    let mut staging = members
        .iter_mut()
        .zip(previous.iter_mut())
        .zip(candidate.iter_mut())
        .zip(values.iter_mut())
        .zip(bindings.iter())
        .map(|((((members, previous), candidate), values), bindings)| {
            CallerMmsReportEventStaging {
                bindings,
                members,
                previous,
                candidate,
                values,
                projection: Default::default(),
            }
        });
    let mut targets = [
        CallerMmsReportEventTarget::new(first, staging.next().unwrap()),
        CallerMmsReportEventTarget::new(second, staging.next().unwrap()),
    ];
    apply(&mut targets)
}
fn with_write<R>(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    values: [bool; 2],
    apply: impl FnOnce(CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>) -> R,
) -> R {
    let data = values.map(BorrowedData::Boolean);
    let mut bytes = [[0; 16]; 2];
    let mut scratch = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let prepared = model
        .prepare_process_update(
            BorrowedVariables::from_names(&[A, B]),
            BorrowedDataValues::from_slice(&data),
            Default::default(),
            &mut scratch,
        )
        .unwrap();
    apply(prepared)
}
#[test]
fn qualified_group_admits_every_source_window_and_journal_before_one_commit() {
    with_model(|model| {
        model.enable_versioning(701).unwrap();
        with_runtimes(|first, second| {
            enable(first);
            enable(second);
            with_registry(|registry, identities| {
                let sources = identities
                    .map(|id| registry.bind(id, OWNER.id).unwrap())
                    .into_iter()
                    .zip(bindings())
                    .collect::<Vec<_>>();
                let mut bytes = [0; 256];
                let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
                let mut journal = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"journal"),
                    &mut slots,
                    Default::default(),
                )
                .unwrap();
                let record = CallerMmsJournalRecord {
                    entry_id: b"one",
                    time: &[0, 0, 0, 1],
                    time_key: 1,
                    tags: &[b"a", b"b"],
                };
                // Keep the same target objects through late refusal and retry: temporary proof
                // must not leak into a subsequent legacy call or prevent a qualified retry.
                with_targets(first, second, |targets| {
                    assert!(matches!(
                        with_write(model, [true, true], |p| p.stage_named_report_events_group(
                            100,
                            targets,
                            &sources[..1],
                            None
                        )),
                        Err(CallerMmsReportRuntimeError::Provenance(
                            CallerMmsReportProvenanceError::Targets {
                                targets: 2,
                                sources: 1
                            }
                        ))
                    ));
                    let wrong = [sources[0], (sources[1].0, binding())];
                    assert!(matches!(
                        with_write(model, [true, true], |p| p
                            .stage_named_report_events_group(100, targets, &wrong, None)),
                        Err(CallerMmsReportRuntimeError::Provenance(
                            CallerMmsReportProvenanceError::Dataset(_)
                        ))
                    ));
                    // Model and both windows are only candidates when journal metadata refuses.
                    let invalid = CallerMmsJournalRecord {
                        tags: &[],
                        ..record
                    };
                    assert!(
                        with_write(model, [true, true], |p| p.stage_named_report_events_group(
                            100,
                            targets,
                            &sources,
                            Some((&mut journal, invalid))
                        ))
                        .is_err()
                    );
                    assert_eq!(journal.len(), 0);
                    assert_eq!(
                        model.get(A).unwrap().value().unwrap(),
                        BorrowedData::Boolean(false)
                    );
                    assert_eq!(
                        with_write(model, [true, true], |p| p.stage_named_report_events_group(
                            1,
                            targets,
                            &sources,
                            Some((&mut journal, record))
                        ))
                        .unwrap(),
                        2
                    );
                    assert!(
                        with_write(model, [false, false], |p| p
                            .stage_report_events(100, targets, None))
                        .is_err()
                    );
                    let changed = [
                        sources[0],
                        (
                            sources[1].0,
                            CallerMmsRcbBinding {
                                configuration_revision: 10,
                                ..sources[1].1
                            },
                        ),
                    ];
                    assert!(
                        with_write(model, [false, false], |p| p
                            .stage_named_report_events_group(100, targets, &changed, None))
                        .is_err()
                    );
                    assert_eq!(
                        with_write(model, [false, false], |p| p
                            .stage_named_report_events_group(2, targets, &sources, None))
                        .unwrap(),
                        2
                    );
                });
                assert_eq!(journal.len(), 1);
                assert_eq!(first.changes().pending_count(), 1);
                assert_eq!(second.changes().pending_count(), 1);
                assert_eq!(
                    first.changes().provenance().unwrap().dataset(),
                    identities[0]
                );
                assert_eq!(
                    second.changes().provenance().unwrap().dataset(),
                    identities[1]
                );
                assert_eq!(
                    second
                        .changes()
                        .provenance()
                        .unwrap()
                        .configuration_revision(),
                    9
                );
                assert_eq!(first.clock().sequence(), 0);
                assert_eq!(second.clock().sequence(), 0);
                assert_eq!(first.changes().ready_at(), Some(6));
                assert_eq!(second.changes().ready_at(), Some(6));
            });
        });
    });
}
struct Policy<'a> {
    calls: &'a core::cell::Cell<usize>,
}
impl CallerMmsAccessPolicy for Policy<'_> {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        true
    }
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        true
    }
}
impl CallerNamedListManagementPolicy for Policy<'_> {}
#[test]
fn protected_group_pins_each_actual_generation_and_preflights_the_complete_reply() {
    with_model(|model| {
        model.enable_versioning(701).unwrap();
        with_runtimes(|first, second| {
            enable(first);
            enable(second);
            with_registry(|registry, identities| {
                registry.remove(SETS[1], OWNER.id).unwrap();
                registry
                    .define(
                        BorrowedNamedVariableList {
                            name: SETS[1],
                            variables: BorrowedVariables::from_names(&[B]),
                        },
                        None,
                        true,
                    )
                    .unwrap();
                let replacement = registry.identity(SETS[1], OWNER.id).unwrap();
                let calls = core::cell::Cell::new(0);
                let mut policy = Policy { calls: &calls };
                let mut bytes = [[0; 16]; 2];
                let mut scratch = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                let mut results = [WriteResult::Success; 2];
                let mut services = CallerMmsLocalDataServices::new(
                    model,
                    registry,
                    OWNER.id,
                    &mut policy,
                    CallerMmsDataServiceBuffers {
                        write_scratch: &mut scratch,
                        write_results: &mut results,
                    },
                    Default::default(),
                )
                .unwrap();
                let data = [BorrowedData::Boolean(true); 2];
                let request = BorrowedServerRequest {
                    invoke_id: 17,
                    value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&[A, B]),
                        ),
                        values: BorrowedDataValues::from_slice(&data),
                    }),
                };
                let sources = [(identities[0], bindings()[0]), (replacement, bindings()[1])];
                with_targets(first, second, |targets| {
                    let mut tiny = [0xa5];
                    assert!(
                        services
                            .handle_service_buffered_named_group(
                                request, &mut tiny, targets, 100, &sources, None
                            )
                            .is_err()
                    );
                    assert_eq!(tiny, [0xa5]);
                });
                assert_eq!(calls.get(), 0);
                with_targets(first, second, |targets| {
                    let mut output = [0xa5; 256];
                    let stale = [
                        (identities[0], bindings()[0]),
                        (identities[1], bindings()[1]),
                    ];
                    assert!(matches!(
                        services.handle_service_buffered_named_group(
                            request,
                            &mut output,
                            targets,
                            100,
                            &stale,
                            None
                        ),
                        Err(CallerMmsDataServiceError::ReportRuntime(
                            CallerMmsReportRuntimeError::Provenance(
                                CallerMmsReportProvenanceError::Dataset(
                                    CallerNamedListBindingError::Stale
                                )
                            )
                        ))
                    ));
                    assert_eq!(output, [0xa5; 256]);
                    assert_eq!(
                        services.model().get(A).unwrap().value().unwrap(),
                        BorrowedData::Boolean(false)
                    );
                    let (length, events) = services
                        .handle_service_buffered_named_group(
                            request,
                            &mut output,
                            targets,
                            1,
                            &sources,
                            None,
                        )
                        .unwrap();
                    assert!(length > 0);
                    assert_eq!(events, 2);
                });
                assert_eq!(first.changes().ready_at(), Some(6));
                assert_eq!(second.changes().ready_at(), Some(6));
                assert_eq!(
                    first.changes().provenance().unwrap().dataset(),
                    identities[0]
                );
                assert_eq!(
                    second.changes().provenance().unwrap().dataset(),
                    replacement
                );
            });
        });
    });
}

#[test]
fn rejected_group_clears_admitted_prefix_proofs_and_disabled_sources_stay_empty() {
    for disabled in [false, true] {
        with_model(|model| {
            model.enable_versioning(701).unwrap();
            with_runtimes(|first, second| {
                enable(first);
                enable(second);
                if disabled {
                    second
                        .prepare_control(OWNER, &[CallerMmsReportCommand::Enable(false)], 0, 1)
                        .unwrap()
                        .commit();
                }
                with_registry(|registry, identities| {
                    let sources = [
                        (
                            registry.bind(identities[0], OWNER.id).unwrap(),
                            bindings()[0],
                        ),
                        (
                            registry.bind(identities[1], OWNER.id).unwrap(),
                            bindings()[1],
                        ),
                    ];
                    with_targets(first, second, |targets| {
                        let wrong = [sources[0], (sources[1].0, binding())];
                        assert!(
                            with_write(model, [true, true], |p| p
                                .stage_named_report_events_group(100, targets, &wrong, None))
                            .is_err()
                        );
                        let count = with_write(model, [true, true], |p| {
                            if disabled {
                                p.stage_named_report_events_group(1, targets, &sources, None)
                            } else {
                                p.stage_report_events(1, targets, None)
                            }
                        })
                        .unwrap();
                        assert_eq!(count, if disabled { 1 } else { 2 });
                    });
                    assert_eq!(first.changes().provenance().is_some(), disabled);
                    assert_eq!(second.changes().provenance(), None);
                    assert_eq!(second.changes().pending_count(), usize::from(!disabled));
                    assert_eq!(
                        model.get(A).unwrap().value().unwrap(),
                        BorrowedData::Boolean(true)
                    );
                    assert_eq!(
                        model.get(B).unwrap().value().unwrap(),
                        BorrowedData::Boolean(true)
                    );
                });
            });
        });
    }
}
