//! Actual prepared sources, bounded membership, legacy isolation and version-qualified history.
use super::*;
use openiec61850_mms::data::BorrowedDataValues;
use openiec61850_mms::{
    caller_ied::rcb::{CallerRcbReference, ReportOptions},
    variable_access::{
        type_description::{BorrowedType, BorrowedTypeDescription},
        *,
    },
};
const A: ObjectName<'static> = ObjectName::VmdSpecific(b"a");
const B: ObjectName<'static> = ObjectName::VmdSpecific(b"b");
fn binding() -> CallerMmsRcbBinding<'static> {
    CallerMmsRcbBinding {
        reference: CallerRcbReference::new("LD", "LLN0", "events", ReportClass::Buffered).unwrap(),
        report_id: "buffered",
        data_set: "set",
        options: ReportOptions::from_wire(header(1).options).unwrap(),
        configuration_revision: 1,
    }
}
fn with_model(test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>)) {
    let schema = BorrowedTypeDescription::Boolean;
    let mut bytes = [[0; 16]; 2];
    for b in &mut bytes {
        b[..3].copy_from_slice(&[0x83, 1, 0]);
    }
    let mut rows = bytes
        .each_mut()
        .into_iter()
        .zip([A, B])
        .map(|(b, name)| {
            CallerMmsVariable::new(
                name,
                CallerMmsValue::attach(
                    b,
                    3,
                    Some(BorrowedType::from_node(&schema)),
                    Default::default(),
                    Default::default(),
                )
                .unwrap(),
                true,
            )
        })
        .collect::<Vec<_>>();
    let mut model = CallerMmsModel::attach(&mut rows, Default::default()).unwrap();
    test(&mut model);
}
#[derive(Clone, Copy)]
struct Stage {
    name: ObjectName<'static>,
    value: bool,
    named: bool,
    work: usize,
    now: u64,
    selection: Option<BorrowedAlternateAccess<'static>>,
}
impl Stage {
    fn named(value: bool, now: u64) -> Self {
        Self {
            name: A,
            value,
            named: true,
            work: 1000,
            now,
            selection: None,
        }
    }
}
fn stage(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    dataset: CallerMmsBoundDataSet<'_>,
    binding: CallerMmsRcbBinding<'_>,
    s: Stage,
) -> Result<usize, CallerMmsReportRuntimeError> {
    stage_with_log(model, runtime, dataset, binding, s, None)
}
fn stage_with_log(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    dataset: CallerMmsBoundDataSet<'_>,
    binding: CallerMmsRcbBinding<'_>,
    s: Stage,
    log: Option<CallerMmsLogEventTarget<'_, '_, '_, '_, '_, '_, '_>>,
) -> Result<usize, CallerMmsReportRuntimeError> {
    let mut candidate = [0; 16];
    let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate)];
    let names = [s.name];
    let values = [BorrowedData::Boolean(s.value)];
    let prepared = model
        .prepare_process_update(
            BorrowedVariables::from_names(&names),
            BorrowedDataValues::from_slice(&values),
            Default::default(),
            &mut candidates,
        )
        .unwrap();
    let map = CallerMmsReportMemberMapping {
        index: 0,
        source: 0,
        selection: s.selection,
        reference: None,
        reason: None,
    };
    let bindings = [CallerMmsEventBinding {
        member: map,
        declaration: openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x50).unwrap(),
        updated: true,
    }];
    let (mut previous, mut final_value, mut value) = ([0; 16], [0; 16], [0; 16]);
    let mut maps = [map];
    let mut encoded = [CallerMmsWriteBuffer::new(&mut value)];
    let staging = CallerMmsReportEventStaging {
        bindings: &bindings,
        members: &mut maps,
        previous: &mut previous,
        candidate: &mut final_value,
        values: &mut encoded,
        projection: CallerMmsReadLimits {
            max_projection_work: s.work,
            ..Default::default()
        },
    };
    let mut target = CallerMmsReportEventTarget::new(runtime, staging);
    if let Some(log) = log {
        prepared.stage_named_report_events_lcb(s.now, &mut [target], &[(dataset, binding)], log)
    } else if s.named {
        prepared.stage_named_report_events(s.now, &mut target, dataset, binding, None)
    } else {
        prepared.stage_report_events(s.now, core::slice::from_mut(&mut target), None)
    }
}
fn capture(
    dataset: CallerMmsBoundDataSet<'_>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    history: &mut CallerBrcbReportRuntime<'_, '_>,
    binding: CallerMmsRcbBinding<'_>,
    now: u64,
) -> Result<CallerMmsHistoryCapture, CallerMmsNamedHistoryError> {
    let mut members = [CallerMmsSnapshotMember {
        index: 0,
        variable: BorrowedVariableSpecification {
            name: A,
            alternate_access: None,
        },
        reference: None,
    }];
    dataset.snapshot_members_into(&mut members).unwrap();
    let mut bytes = [0; 16];
    let mut values = [CallerMmsWriteBuffer::new(&mut bytes)];
    dataset.capture_report_history(
        model,
        runtime,
        history,
        OWNER,
        now,
        binding,
        CallerMmsNamedHistoryWorkspace {
            members: &members,
            projection: Default::default(),
            values: &mut values,
            inclusion: &mut [0],
            time: [0; 6],
        },
    )
}
fn with_fixture(
    test: impl FnOnce(
        &mut CallerMmsModel<'_, '_, '_, '_>,
        &mut CallerMmsReportRuntime<'_, '_, '_>,
        &mut CallerBrcbReportRuntime<'_, '_>,
        CallerMmsBoundDataSet<'_>,
    ),
) {
    with_model(|model| {
        super::service::with_runtime(|runtime, history| {
            let mut bytes = [0; 128];
            let mut slots = [CallerNamedListSlot::new(&mut bytes)];
            let mut registry =
                CallerNamedListRegistry::attach(&mut slots, Default::default()).unwrap();
            registry.enable_bindings(801).unwrap();
            let id = registry
                .define_projected_bound_identity(
                    model,
                    BorrowedNamedVariableList {
                        name: ObjectName::VmdSpecific(b"set"),
                        variables: BorrowedVariables::from_names(&[A]),
                    },
                    None,
                    true,
                    Default::default(),
                )
                .unwrap();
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
            test(
                model,
                runtime,
                history,
                registry.bind(id, OWNER.id).unwrap(),
            );
        });
    });
}
#[test]
fn named_source_checks_mapping_model_revision_and_work_then_preserves_exact_proof_and_frozen_values()
 {
    fn send<T: Send>() {}
    send::<CallerMmsReportProvenance>();
    send::<CallerMmsReportRuntime<'static, 'static, 'static>>();
    send::<CallerBrcbReportRuntime<'static, 'static>>();
    with_fixture(|model, runtime, history, dataset| {
        assert!(matches!(
            stage(model, runtime, dataset, binding(), Stage::named(true, 1)),
            Err(CallerMmsReportRuntimeError::Provenance(
                CallerMmsReportProvenanceError::ModelVersion
            ))
        ));
        model.enable_versioning(701).unwrap();
        for s in [
            Stage {
                name: B,
                ..Stage::named(true, 1)
            },
            Stage {
                selection: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Index(0),
                )),
                ..Stage::named(true, 1)
            },
        ] {
            assert!(matches!(
                stage(model, runtime, dataset, binding(), s),
                Err(CallerMmsReportRuntimeError::Provenance(
                    CallerMmsReportProvenanceError::Member { member: 0 }
                ))
            ));
        }
        assert!(matches!(
            stage(
                model,
                runtime,
                dataset,
                binding(),
                Stage {
                    work: 0,
                    ..Stage::named(true, 1)
                }
            ),
            Err(CallerMmsReportRuntimeError::Provenance(
                CallerMmsReportProvenanceError::Work
            ))
        ));
        let wrong = CallerMmsRcbBinding {
            data_set: "wrong",
            ..binding()
        };
        assert!(matches!(
            stage(model, runtime, dataset, wrong, Stage::named(true, 1)),
            Err(CallerMmsReportRuntimeError::Provenance(
                CallerMmsReportProvenanceError::Dataset(CallerNamedListBindingError::Reference)
            ))
        ));
        assert_eq!(runtime.changes().pending_count(), 0);
        assert_eq!(runtime.changes().provenance(), None);
        assert_eq!(
            model.get(A).unwrap().value().unwrap(),
            BorrowedData::Boolean(false)
        );
        assert_eq!(
            stage(model, runtime, dataset, binding(), Stage::named(true, 1)).unwrap(),
            1
        );
        let proof = runtime.changes().provenance().unwrap();
        assert_eq!(
            proof.model(),
            CallerMmsModelVersion {
                namespace: 701,
                generation: 1
            }
        );
        assert_eq!(proof.dataset(), dataset.identity());
        assert_eq!(proof.configuration_revision(), 1);
        assert!(
            stage(
                model,
                runtime,
                dataset,
                binding(),
                Stage {
                    named: false,
                    ..Stage::named(false, 2)
                }
            )
            .is_err()
        );
        assert_eq!(
            model.get(A).unwrap().value().unwrap(),
            BorrowedData::Boolean(true)
        );
        assert_eq!(
            stage(model, runtime, dataset, binding(), Stage::named(false, 2)).unwrap(),
            1
        );
        assert_eq!(runtime.changes().provenance(), Some(proof));
        assert!(
            stage(
                model,
                runtime,
                dataset,
                CallerMmsRcbBinding {
                    configuration_revision: 2,
                    ..binding()
                },
                Stage::named(true, 3)
            )
            .is_err()
        );
        // An ordinary value-only update keeps model lineage; capture still retains the old window.
        let mut bytes = [0; 16];
        let mut scratch = [CallerMmsWriteBuffer::new(&mut bytes)];
        model
            .prepare_process_update(
                BorrowedVariables::from_names(&[A]),
                BorrowedDataValues::from_slice(&[BorrowedData::Boolean(true)]),
                Default::default(),
                &mut scratch,
            )
            .unwrap()
            .commit();
        let receipt = capture(dataset, model, runtime, history, binding(), 6).unwrap();
        assert_eq!(receipt.kind, CallerMmsHistoryCaptureKind::Buffered);
        assert_eq!(runtime.changes().provenance(), None);
        assert_eq!(history.provenance(), Some(proof));
        let record = history.history().retained_record_info(0).unwrap();
        assert_eq!(record.provenance, Some(proof));
        assert_eq!(record.entry_id, receipt.entry_id);
        assert_eq!(runtime.clock().sequence(), 1);
        let cursor = history.history().cursor(OWNER, None).unwrap();
        let mut output = [0; 1024];
        let mut members = [EMPTY];
        let wire = history
            .history()
            .prepare_delivery(
                &cursor,
                header(1).options,
                &mut members,
                &mut [0],
                Default::default(),
                &mut output,
            )
            .unwrap()
            .unwrap();
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(&output[..wire.length], Default::default()).unwrap(),
            ReportClass::Buffered,
            1,
        )
        .unwrap();
        assert_eq!(
            report.members().next().unwrap().value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(false))
        );
        assert_eq!(
            model.get(A).unwrap().value().unwrap(),
            BorrowedData::Boolean(true)
        );
        assert_eq!(
            history.append(
                header(1),
                &[0; 6],
                &[member(0, BorrowedData::Boolean(false))],
                &mut [0]
            ),
            Err(CallerBrcbHistoryError::Provenance)
        );
        runtime.request_general_interrogation(OWNER, 10).unwrap();
        with_model(|other| {
            other.enable_versioning(702).unwrap();
            assert!(matches!(
                capture(dataset, other, runtime, history, binding(), 100),
                Err(CallerMmsNamedHistoryError::History(
                    CallerBrcbHistoryError::Provenance
                ))
            ));
        });
        assert_eq!(runtime.clock().sequence(), 1);
        assert_eq!(history.history().len(), 1);
        assert_eq!(
            capture(dataset, model, runtime, history, binding(), 10)
                .unwrap()
                .kind,
            CallerMmsHistoryCaptureKind::Snapshot
        );
        assert_eq!(runtime.clock().sequence(), 2);
        assert_eq!(history.history().len(), 2);
    });
}
#[test]
fn legacy_window_cannot_gain_a_named_proof_until_explicit_original_discard() {
    with_fixture(|model, runtime, history, dataset| {
        model.enable_versioning(701).unwrap();
        stage(
            model,
            runtime,
            dataset,
            binding(),
            Stage {
                named: false,
                ..Stage::named(true, 1)
            },
        )
        .unwrap();
        assert_eq!(runtime.changes().provenance(), None);
        assert!(matches!(
            capture(dataset, model, runtime, history, binding(), 100),
            Err(CallerMmsNamedHistoryError::Provenance(
                CallerMmsReportProvenanceError::Window
            ))
        ));
        assert!(stage(model, runtime, dataset, binding(), Stage::named(false, 2)).is_err());
        assert_eq!(
            model.get(A).unwrap().value().unwrap(),
            BorrowedData::Boolean(true)
        );
        assert_eq!(runtime.clock().sequence(), 0);
        assert_eq!(runtime.changes().pending_count(), 1);
        runtime
            .prepare_control(
                OWNER,
                &[
                    CallerMmsReportCommand::Enable(false),
                    CallerMmsReportCommand::DiscardChanges,
                    CallerMmsReportCommand::Enable(true),
                ],
                1,
                3,
            )
            .unwrap()
            .commit();
        stage(model, runtime, dataset, binding(), Stage::named(false, 2)).unwrap();
        assert!(runtime.changes().provenance().is_some());
        capture(dataset, model, runtime, history, binding(), 7).unwrap();
        assert_eq!(runtime.changes().pending_count(), 0);
        assert_eq!(history.history().len(), 1);
    });
}
#[test]
fn even_unmodified_definition_members_must_resolve_before_a_window_can_gain_provenance() {
    with_model(|model| {
        model.enable_versioning(701).unwrap();
        let mut values = [[0; 16]; 2];
        let mut slots = values
            .each_mut()
            .map(|b| CallerMmsReportChangeSlot::new(None, b));
        let buffer =
            CallerMmsReportChangeBuffer::attach(&mut slots, 5, Default::default(), 2).unwrap();
        let mut runtime = CallerMmsReportRuntime::new(
            CallerMmsReportSampleConfig {
                class: ReportClass::Buffered,
                triggers: openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x7c)
                    .unwrap(),
                integrity_period: None,
            },
            0,
            buffer,
        )
        .unwrap();
        runtime.reserve(OWNER).unwrap();
        runtime.enable(OWNER, 0).unwrap();
        let mut bytes = [0; 256];
        let mut list_slots = [CallerNamedListSlot::new(&mut bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut list_slots, Default::default()).unwrap();
        registry.enable_bindings(801).unwrap();
        let definition = BorrowedNamedVariableList {
            name: ObjectName::VmdSpecific(b"set"),
            variables: BorrowedVariables::from_names(&[A, ObjectName::VmdSpecific(b"missing")]),
        };
        registry.define(definition, None, true).unwrap();
        let id = registry.identity(definition.name, OWNER.id).unwrap();
        let dataset = registry.bind(id, OWNER.id).unwrap();
        assert!(matches!(
            stage(
                model,
                &mut runtime,
                dataset,
                binding(),
                Stage::named(true, 1)
            ),
            Err(CallerMmsReportRuntimeError::Provenance(
                CallerMmsReportProvenanceError::Projection { member: 1, .. }
            ))
        ));
        assert_eq!(runtime.changes().pending_count(), 0);
        assert_eq!(runtime.changes().provenance(), None);
        assert_eq!(
            model.get(A).unwrap().value().unwrap(),
            BorrowedData::Boolean(false)
        );
    });
}

#[path = "provenance/groups.rs"]
mod groups;

fn capture_local(
    dataset: CallerMmsBoundDataSet<'_>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    history: &mut CallerBrcbReportRuntime<'_, '_>,
    binding: CallerMmsRcbBinding<'_>,
    now: u64,
) -> Result<CallerMmsHistoryCapture, CallerMmsNamedHistoryError> {
    let mut members = [CallerMmsSnapshotMember {
        index: 0,
        variable: BorrowedVariableSpecification {
            name: A,
            alternate_access: None,
        },
        reference: None,
    }];
    dataset.snapshot_members_into(&mut members).unwrap();
    let mut bytes = [0; 16];
    let mut values = [CallerMmsWriteBuffer::new(&mut bytes)];
    dataset.capture_buffered_report_history(
        model,
        runtime,
        history,
        now,
        binding,
        CallerMmsNamedHistoryWorkspace {
            members: &members,
            projection: Default::default(),
            values: &mut values,
            inclusion: &mut [0],
            time: [0; 6],
        },
    )
}
#[test]
fn persistent_capture_retains_qualified_offline_changes_and_integrity_without_a_peer() {
    with_fixture(|model, runtime, history, dataset| {
        model.enable_versioning(701).unwrap();
        runtime.disable(OWNER, 0).unwrap();
        runtime
            .prepare_control(OWNER, &[CallerMmsReportCommand::IntegrityPeriod(10)], 0, 1)
            .unwrap()
            .commit();
        runtime.release(OWNER).unwrap();
        assert!(capture_local(dataset, model, runtime, history, binding(), 0).is_err());
        runtime.set_buffering(true, 0).unwrap();
        assert_eq!(runtime.owner(), None);
        assert!(!runtime.clock().is_enabled());
        assert_eq!(runtime.wake_at(), Some(10));
        assert_eq!(
            stage(model, runtime, dataset, binding(), Stage::named(true, 1)).unwrap(),
            1
        );
        let proof = runtime.changes().provenance().unwrap();
        assert_eq!(runtime.wake_at(), Some(6));
        runtime.set_buffering(true, 5).unwrap(); // no postponement
        assert_eq!(
            capture_local(dataset, model, runtime, history, binding(), 5)
                .unwrap()
                .kind,
            CallerMmsHistoryCaptureKind::Idle
        );
        let first = capture_local(dataset, model, runtime, history, binding(), 6).unwrap();
        assert_eq!(
            (first.kind, first.reason, first.entry_id),
            (
                CallerMmsHistoryCaptureKind::Buffered,
                0x50,
                1u64.to_be_bytes()
            )
        );
        assert_eq!(history.provenance(), Some(proof));
        assert_eq!(
            history
                .history()
                .retained_record_info(0)
                .unwrap()
                .provenance,
            Some(proof)
        );
        assert_eq!(runtime.wake_at(), Some(10));
        assert_eq!(runtime.clock().sequence(), 1);
        // A rejected, deliberately undersized snapshot leaves the integrity cause and counter.
        let members = [CallerMmsSnapshotMember {
            index: 0,
            variable: BorrowedVariableSpecification {
                name: A,
                alternate_access: None,
            },
            reference: None,
        }];
        let mut tiny = [];
        let mut values = [CallerMmsWriteBuffer::new(&mut tiny)];
        assert!(
            dataset
                .capture_buffered_report_history(
                    model,
                    runtime,
                    history,
                    10,
                    binding(),
                    CallerMmsNamedHistoryWorkspace {
                        members: &members,
                        projection: Default::default(),
                        values: &mut values,
                        inclusion: &mut [0],
                        time: [0; 6]
                    }
                )
                .is_err()
        );
        assert_eq!(
            (
                runtime.clock().sequence(),
                runtime.wake_at(),
                history.history().len()
            ),
            (1, Some(10), 1)
        );
        let second = capture_local(dataset, model, runtime, history, binding(), 10).unwrap();
        assert_eq!(
            (second.kind, second.reason, second.entry_id),
            (CallerMmsHistoryCaptureKind::Snapshot, 8, 2u64.to_be_bytes())
        );
        let next = CallerMmsReportAssociation {
            generation: 2,
            ..OWNER
        };
        runtime.reserve(next).unwrap();
        assert!(runtime.request_general_interrogation(next, 11).is_err());
        assert!(
            runtime
                .prepare_control(next, &[CallerMmsReportCommand::IntegrityPeriod(50)], 11, 1)
                .is_err()
        );
        runtime.enable(next, 11).unwrap();
        runtime.request_general_interrogation(next, 11).unwrap();
        assert_eq!(runtime.wake_at(), Some(11));
        runtime.disconnect(next, 12).unwrap(); // pending GI removed; source deadline retained
        assert_eq!(runtime.owner(), None);
        assert_eq!(runtime.wake_at(), Some(20));
        assert!(!runtime.disconnect(OWNER, 0).unwrap()); // stale lifecycle observes no time
        assert!(capture(dataset, model, runtime, history, binding(), 20).is_err());
        assert_eq!(
            stage(model, runtime, dataset, binding(), Stage::named(false, 13)).unwrap(),
            1
        );
        let third = capture_local(dataset, model, runtime, history, binding(), 18).unwrap();
        assert_eq!(third.entry_id, 3u64.to_be_bytes());
        // Immutable replay reads original offline values, not the now-false process value.
        let cursor = history.history().cursor(next, None).unwrap();
        let mut output = [0; 1024];
        let wire = history
            .history()
            .prepare_delivery(
                &cursor,
                header(1).options,
                &mut [EMPTY],
                &mut [0],
                Default::default(),
                &mut output,
            )
            .unwrap()
            .unwrap();
        let report = CallerIedReport::decode(
            decode_information_report_borrowed(&output[..wire.length], Default::default()).unwrap(),
            ReportClass::Buffered,
            1,
        )
        .unwrap();
        assert_eq!(
            report.members().next().unwrap().value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(true))
        );
        runtime.set_buffering(false, 19).unwrap();
        assert_eq!(runtime.wake_at(), None);
        assert!(capture_local(dataset, model, runtime, history, binding(), 20).is_err());
        assert_eq!(
            (runtime.clock().sequence(), history.history().len()),
            (3, 3)
        );
    });
}

fn prepare_capture<'turn, 'slots, 'name, 'memory, 'hs, 'hm, 'packet>(
    dataset: CallerMmsBoundDataSet<'_>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    runtime: &'turn mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
    history: &'turn mut CallerBrcbReportRuntime<'hs, 'hm>,
    now: u64,
    packet: &'packet mut [u8],
) -> Result<
    CallerMmsPreparedBufferedHistory<'turn, 'slots, 'name, 'memory, 'hs, 'hm, 'packet>,
    CallerMmsNamedHistoryError,
> {
    let mut members = [CallerMmsSnapshotMember {
        index: 0,
        variable: BorrowedVariableSpecification {
            name: A,
            alternate_access: None,
        },
        reference: None,
    }];
    dataset.snapshot_members_into(&mut members).unwrap();
    let mut bytes = [0; 16];
    let mut values = [CallerMmsWriteBuffer::new(&mut bytes)];
    dataset.prepare_buffered_report_history(
        model,
        runtime,
        history,
        now,
        binding(),
        CallerMmsNamedHistoryWorkspace {
            members: &members,
            projection: Default::default(),
            values: &mut values,
            inclusion: &mut [0],
            time: [0; 6],
        },
        packet,
    )
}
#[test]
#[allow(
    clippy::drop_non_drop,
    reason = "Abort exclusive prepared permits without publishing their original effects"
)]
fn atomic_history_permits_preserve_full_old_record_and_clocks_on_late_refusal_then_commit_copies() {
    with_model(|model| {
        model.enable_versioning(701).unwrap();
        let mut definition_bytes = [0; 128];
        let mut definition_slots = [CallerNamedListSlot::new(&mut definition_bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut definition_slots, Default::default()).unwrap();
        registry.enable_bindings(801).unwrap();
        let identity = registry
            .define_projected_bound_identity(
                model,
                BorrowedNamedVariableList {
                    name: ObjectName::VmdSpecific(b"set"),
                    variables: BorrowedVariables::from_names(&[A]),
                },
                None,
                true,
                Default::default(),
            )
            .unwrap();
        let dataset = registry.bind(identity, 0).unwrap();
        let mut first_value = [0; 256];
        let mut second_value = [0; 256];
        let mut first_slots = [CallerMmsReportChangeSlot::new(None, &mut first_value)];
        let mut second_slots = [CallerMmsReportChangeSlot::new(None, &mut second_value)];
        let config = CallerMmsReportSampleConfig {
            class: ReportClass::Buffered,
            triggers: openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x7c).unwrap(),
            integrity_period: None,
        };
        let mut first_runtime = CallerMmsReportRuntime::new(
            config,
            0,
            CallerMmsReportChangeBuffer::attach(&mut first_slots, 5, Default::default(), 1)
                .unwrap(),
        )
        .unwrap();
        let mut second_runtime = CallerMmsReportRuntime::new(
            config,
            0,
            CallerMmsReportChangeBuffer::attach(&mut second_slots, 0, Default::default(), 1)
                .unwrap(),
        )
        .unwrap();
        let (first, second) = (&mut first_runtime, &mut second_runtime);
        let mut second_history_bytes = [[0; 1024]; 2];
        let mut second_history_slots = second_history_bytes
            .each_mut()
            .map(|b| CallerBrcbHistorySlot::new(b));
        let mut second_history_runtime = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut second_history_slots, 1, Default::default()).unwrap(),
        );
        let second_history = &mut second_history_runtime;
        first.set_buffering(true, 0).unwrap();
        let mut old = [0; 1024];
        let mut slots = [CallerBrcbHistorySlot::new(&mut old)];
        let mut history = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut slots, 1, Default::default()).unwrap(),
        );
        stage(model, first, dataset, binding(), Stage::named(true, 1)).unwrap();
        capture_local(dataset, model, first, &mut history, binding(), 6).unwrap();
        let proof = history.provenance();
        stage(model, first, dataset, binding(), Stage::named(false, 7)).unwrap();
        {
            second.set_buffering(true, 0).unwrap();
            stage(model, second, dataset, binding(), Stage::named(false, 7)).unwrap();
            let mut first_packet = [0; 1024];
            let mut short = [];
            let prepared =
                prepare_capture(dataset, model, first, &mut history, 12, &mut first_packet)
                    .unwrap();
            assert_eq!(prepared.receipt().entry_id, 2u64.to_be_bytes());
            assert!(
                prepare_capture(dataset, model, second, second_history, 12, &mut short).is_err()
            );
            let mut permits = [Some(prepared), None];
            let sentinel = CallerMmsHistoryCapture {
                kind: CallerMmsHistoryCaptureKind::Idle,
                reason: 99,
                entry_id: [77; 8],
            };
            let mut output = [sentinel; 2];
            assert_eq!(
                commit_caller_buffered_history_group(&mut permits, &mut output),
                Err(CallerMmsHistoryGroupError::Incomplete { index: 1 })
            );
            assert_eq!(output, [sentinel; 2]);
            drop(permits);
            assert_eq!(
                (
                    first.clock().sequence(),
                    first.wake_at(),
                    history.history().len(),
                    history.history().lost()
                ),
                (1, Some(12), 1, 0)
            );
            assert_eq!(
                (
                    second.clock().sequence(),
                    second.wake_at(),
                    second_history.history().len()
                ),
                (0, Some(7), 0)
            );
            assert_eq!(history.provenance(), proof);
            // A later failed observation did not advance either original monotonic clock.
            first.validate_buffered_poll(7).unwrap();
            second.validate_buffered_poll(7).unwrap();
            let cursor = history.history().cursor(OWNER, None).unwrap();
            let mut wire = [0; 1024];
            let result = history
                .history()
                .prepare_delivery(
                    &cursor,
                    header(1).options,
                    &mut [EMPTY],
                    &mut [0],
                    Default::default(),
                    &mut wire,
                )
                .unwrap()
                .unwrap();
            let report = CallerIedReport::decode(
                decode_information_report_borrowed(&wire[..result.length], Default::default())
                    .unwrap(),
                ReportClass::Buffered,
                1,
            )
            .unwrap();
            assert_eq!(report.entry_id, Some(1u64.to_be_bytes()));
            assert_eq!(
                report.members().next().unwrap().value,
                BorrowedAccessResult::Success(BorrowedData::Boolean(true))
            );
            let mut second_packet = [0; 1024];
            let mut permits = [
                Some(
                    prepare_capture(dataset, model, first, &mut history, 12, &mut first_packet)
                        .unwrap(),
                ),
                Some(
                    prepare_capture(
                        dataset,
                        model,
                        second,
                        second_history,
                        12,
                        &mut second_packet,
                    )
                    .unwrap(),
                ),
            ];
            assert_eq!(
                commit_caller_buffered_history_group(&mut permits, &mut output[..1]),
                Err(CallerMmsHistoryGroupError::Bounds)
            );
            assert_eq!(output, [sentinel; 2]);
            // Packet staging, not mutable projection scratch or the current process value, is committed.
            let mut update_bytes = [0; 16];
            let mut update = [CallerMmsWriteBuffer::new(&mut update_bytes)];
            model
                .prepare_process_update(
                    BorrowedVariables::from_names(&[A]),
                    BorrowedDataValues::from_slice(&[BorrowedData::Boolean(true)]),
                    Default::default(),
                    &mut update,
                )
                .unwrap()
                .commit();
            assert_eq!(
                commit_caller_buffered_history_group(&mut permits, &mut output).unwrap(),
                2
            );
            assert!(permits.iter().all(Option::is_none));
            drop(permits);
            assert_eq!(
                (output[0].entry_id, output[1].entry_id),
                (2u64.to_be_bytes(), 1u64.to_be_bytes())
            );
            assert_eq!(
                (
                    first.clock().sequence(),
                    first.changes().pending_count(),
                    history.history().lost()
                ),
                (2, 0, 1)
            );
            assert_eq!(
                (
                    second.clock().sequence(),
                    second.changes().pending_count(),
                    second_history.history().len()
                ),
                (1, 0, 1)
            );
            let cursor = history.history().cursor(OWNER, None).unwrap();
            let result = history
                .history()
                .prepare_delivery(
                    &cursor,
                    header(1).options,
                    &mut [EMPTY],
                    &mut [0],
                    Default::default(),
                    &mut wire,
                )
                .unwrap()
                .unwrap();
            let report = CallerIedReport::decode(
                decode_information_report_borrowed(&wire[..result.length], Default::default())
                    .unwrap(),
                ReportClass::Buffered,
                1,
            )
            .unwrap();
            assert_eq!(
                report.members().next().unwrap().value,
                BorrowedAccessResult::Success(BorrowedData::Boolean(false))
            );
        }
    });
}

#[test]
fn qualified_report_and_log_staging_keeps_proof_and_model_on_journal_refusal() {
    use openiec61850_mms::journal::*;
    with_fixture(|model, runtime, _history, dataset| {
        model.enable_versioning(701).unwrap();
        let triggers = openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x40).unwrap();
        let mut control = CallerMmsLogControl::new(1, triggers);
        control.configure(0, true, triggers).unwrap();
        let mut bytes = [0; 256];
        let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
        let mut journal = CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"log"),
            &mut slots,
            Default::default(),
        )
        .unwrap();
        for (value, now, enabled, succeeds) in [
            (true, 1, true, true),
            (false, 2, true, false),
            (false, 2, false, true),
        ] {
            if !enabled {
                control.configure(now, false, triggers).unwrap();
            }
            let mapping = CallerMmsReportMemberMapping {
                index: 0,
                source: 0,
                selection: None,
                reference: None,
                reason: None,
            };
            let bindings = [CallerMmsEventBinding {
                member: mapping,
                declaration: triggers,
                updated: true,
            }];
            let mut members = [mapping];
            let (mut old, mut new, mut value_bytes) = ([0; 16], [0; 16], [0; 16]);
            let mut values = [CallerMmsWriteBuffer::new(&mut value_bytes)];
            let record = CallerMmsJournalRecord {
                entry_id: &[u8::try_from(now).unwrap()],
                time: &[0; 6],
                time_key: now,
                tags: &[b"a"],
            };
            let target = CallerMmsLogEventTarget {
                control: &mut control,
                journal: &mut journal,
                record: Some(record),
                staging: CallerMmsReportEventStaging {
                    bindings: &bindings,
                    members: &mut members,
                    previous: &mut old,
                    candidate: &mut new,
                    values: &mut values,
                    projection: Default::default(),
                },
            };
            assert_eq!(
                stage_with_log(
                    model,
                    runtime,
                    dataset,
                    binding(),
                    Stage::named(value, now),
                    Some(target)
                )
                .is_ok(),
                succeeds
            );
            assert_eq!(journal.len(), 1);
            assert!(runtime.changes().provenance().is_some());
            assert_eq!(
                model.get(A).unwrap().value().unwrap(),
                BorrowedData::Boolean(if succeeds { value } else { true })
            );
        }
        assert!(
            stage(
                model,
                runtime,
                dataset,
                binding(),
                Stage {
                    named: false,
                    ..Stage::named(true, 3)
                }
            )
            .is_err()
        );
        assert_eq!(
            model.get(A).unwrap().value().unwrap(),
            BorrowedData::Boolean(false)
        );
    });
}
