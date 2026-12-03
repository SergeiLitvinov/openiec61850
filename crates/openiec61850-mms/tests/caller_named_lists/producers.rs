//! Original fixed buffers, queue contents and disabled producer ownership survive joint refusal.
#![allow(
    clippy::too_many_lines,
    reason = "Retain original registry, report buffers, outbox and journal through late failure, retry and commit"
)]
use super::*;
use openiec61850_mms::{
    caller_ied::{rcb::*, report::*},
    data::DataLimits,
    journal::*,
};
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 2,
};
fn name(item: &[u8]) -> ObjectName<'_> {
    ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: item,
    }
}
fn binding(
    class: ReportClass,
    report: &'static str,
    set: &'static str,
    revision: u32,
) -> CallerMmsRcbBinding<'static> {
    CallerMmsRcbBinding {
        reference: CallerRcbReference::new("LD", "LLN0", "r", class).unwrap(),
        report_id: report,
        data_set: set,
        options: ReportOptions::from_wire([4, 0]).unwrap(),
        configuration_revision: revision,
    }
}
#[test]
fn joint_reports_and_log_refuse_late_then_rebind_original_versions_references_and_deadlines() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        super::batch::model(|model| {
            let mut definitions = [[0; 512]; 2];
            let mut slots = definitions.each_mut().map(|b| CallerNamedListSlot::new(b));
            let mut registry =
                CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                    .unwrap();
            registry.enable_bindings(151).unwrap();
            let old_members = [ObjectName::VmdSpecific(b"x"), ObjectName::VmdSpecific(b"y")];
            let new_members = [old_members[1], old_members[0]];
            registry
                .define(definition(name(b"before"), &old_members), None, false)
                .unwrap();
            let original = registry.identity(name(b"before"), 0).unwrap();
            let mut report_id = original;
            let mut log_id = original;
            let mut values = [[0; 64]; 2];
            let mut change_slots = values
                .each_mut()
                .map(|v| CallerMmsReportChangeSlot::new(Some("old"), v));
            let changes =
                CallerMmsReportChangeBuffer::attach(&mut change_slots, 3, DataLimits::default(), 2)
                    .unwrap();
            let mut runtime = CallerMmsReportRuntime::new(
                CallerMmsReportSampleConfig {
                    class,
                    triggers: TriggerOptions::from_wire(8).unwrap(),
                    integrity_period: Some(5),
                },
                9,
                changes,
            )
            .unwrap();
            runtime.reserve(OWNER).unwrap();
            let mut metadata = binding(class, "before", "LD/before", 11);
            let proposed = binding(class, "after", "LD/after", 12);
            let references = [Some("LD/y"), Some("LD/x")];
            let mut queue_bytes = [0; 256];
            let mut queue_slots = [CallerReportOutboxSlot::new(&mut queue_bytes)];
            let mut queue = CallerReportOutbox::new(
                &mut queue_slots,
                CallerReportOutboxLimits {
                    maximum_reports: 1,
                    maximum_report_bytes: 256,
                    maximum_total_bytes: 256,
                    encoding: CallerIedReportEncodeLimits::default(),
                },
                1,
                1,
            )
            .unwrap();
            let mut journal_bytes = [0; 512];
            let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
            let journal = CallerJournalStore::attach(
                name(b"history"),
                &mut journal_slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(8).unwrap());
            let mut destination =
                CallerMmsLcbDestinationConfig::new("LD/before", "LD/history", 2, None).unwrap();
            let final_destination =
                CallerMmsLcbDestinationConfig::new("LD/after", "LD/history", 2, None).unwrap();
            let updates = [CallerNamedListUpdate::Replace {
                expected: original,
                association: 7,
                definition: definition(name(b"after"), &new_members),
                owner: None,
                deletable: false,
            }];
            let mut staging = [0; 512];
            let mut staging_slots = [CallerNamedListUpdateSlot::new(&mut staging)];
            let mut lc = [CallerMmsLcbReconfigurationSlot::default()];
            let mut rc = [CallerMmsRcbReconfigurationSlot::default()];
            let commands = [CallerMmsReportCommand::Enable(true)];
            let bad_commands = [
                CallerMmsLogCommand::Period(20),
                CallerMmsLogCommand::Enable(true),
            ];
            let good_commands = [
                CallerMmsLogCommand::Period(5),
                CallerMmsLogCommand::Enable(true),
            ];
            let mut output = [Some(original)];
            let token = queue
                .enqueue(
                    CallerIedReportHeader {
                        report_id: "queued",
                        class,
                        options: [0, 0],
                        sequence: None,
                        timestamp: None,
                        data_set: None,
                        buffer_overflow: None,
                        entry_id: None,
                        configuration_revision: None,
                        subsequence: None,
                        more_segments: false,
                        member_count: 1,
                    },
                    &[CallerReportMember {
                        index: 0,
                        reference: None,
                        value: BorrowedAccessResult::Success(
                            openiec61850_mms::data::BorrowedData::Boolean(true),
                        ),
                        reason: None,
                    }],
                    &mut [0; 1],
                    0,
                    0,
                    100,
                )
                .unwrap();
            let packet = queue.front().unwrap().encoded.to_vec();
            for refusal in 0..5 {
                let prepared = registry
                    .prepare_update_batch(
                        model,
                        &updates,
                        CallerMmsReadLimits::default(),
                        4,
                        &mut staging_slots,
                    )
                    .unwrap();
                let mut invalid_id = if refusal == 3 {
                    CallerNamedListIdentity {
                        generation: original.generation + 1,
                        ..original
                    }
                } else {
                    original
                };
                let missing = [None, None];
                let association = if refusal == 1 {
                    CallerMmsReportAssociation {
                        generation: 99,
                        ..OWNER
                    }
                } else {
                    OWNER
                };
                let final_binding = if refusal == 4 {
                    CallerMmsRcbBinding {
                        report_id: "bad\n",
                        ..proposed
                    }
                } else {
                    proposed
                };
                let mut reports = [CallerMmsRcbReconfiguration {
                    runtime: &mut runtime,
                    binding: &mut metadata,
                    identity: &mut invalid_id,
                    proposed: final_binding,
                    references: if refusal == 2 { &missing } else { &references },
                    replacement: None,
                    outbox: &queue,
                    association,
                    definition_update: Some(0),
                    commands: &commands,
                }];
                let result = prepared.commit_with_producers(
                    0,
                    &mut [],
                    &mut reports,
                    4,
                    CallerMmsProducerReconfigurationWorkspace {
                        logs: &mut [],
                        reports: &mut rc,
                        identities: &mut output,
                    },
                );
                assert!(result.is_err());
                if refusal == 0 {
                    assert!(matches!(
                        result,
                        Err(CallerMmsProducerReconfigurationError::Queued { index: 0 })
                    ));
                    assert_eq!(queue.front().unwrap().encoded, packet);
                    assert_eq!(queue.front().unwrap().token, token);
                    queue.retire(token).unwrap();
                }
                assert_eq!(metadata.report_id, "before");
                assert_eq!(output, [Some(original)]);
                assert_eq!(runtime.clock().sequence(), 9);
                assert_eq!(registry.identity(name(b"before"), 7).unwrap(), original);
            }
            for (now, log_commands, success) in [
                (u64::MAX - 10, bad_commands.as_slice(), false),
                (10, good_commands.as_slice(), true),
            ] {
                let prepared = registry
                    .prepare_update_batch(
                        model,
                        &updates,
                        CallerMmsReadLimits::default(),
                        4,
                        &mut staging_slots,
                    )
                    .unwrap();
                let mut logs = [CallerMmsLcbReconfiguration {
                    control: &mut control,
                    destination: &mut destination,
                    identity: &mut log_id,
                    original_journal: &journal,
                    proposed: &final_destination,
                    journal: &journal,
                    association: 7,
                    definition_update: Some(0),
                    commands: log_commands,
                }];
                let mut reports = [CallerMmsRcbReconfiguration {
                    runtime: &mut runtime,
                    binding: &mut metadata,
                    identity: &mut report_id,
                    proposed,
                    references: &references,
                    replacement: None,
                    outbox: &queue,
                    association: OWNER,
                    definition_update: Some(0),
                    commands: &commands,
                }];
                let result = prepared.commit_with_producers(
                    now,
                    &mut logs,
                    &mut reports,
                    4,
                    CallerMmsProducerReconfigurationWorkspace {
                        logs: &mut lc,
                        reports: &mut rc,
                        identities: &mut output,
                    },
                );
                assert_eq!(result.is_ok(), success);
                if !success {
                    assert!(matches!(
                        result,
                        Err(CallerMmsProducerReconfigurationError::Logs(_))
                    ));
                    assert_eq!(output, [Some(original)]);
                    assert_eq!(report_id, original);
                    assert_eq!(metadata.report_id, "before");
                    assert_eq!(runtime.clock().sequence(), 9);
                    assert!(!runtime.clock().is_enabled());
                    assert_eq!(runtime.changes().member_reference(0), Some("old"));
                    assert_eq!(registry.identity(name(b"before"), 7).unwrap(), original);
                }
            }
            assert_eq!(report_id, log_id);
            assert_eq!(output, [Some(report_id)]);
            assert_ne!(report_id, original);
            assert_eq!(
                (
                    metadata.report_id,
                    metadata.data_set,
                    metadata.configuration_revision
                ),
                ("after", "LD/after", 12)
            );
            assert_eq!(
                (runtime.clock().sequence(), runtime.wake_at()),
                (9, Some(15))
            );
            assert_eq!(runtime.changes().member_reference(0), Some("LD/y"));
            assert!(control.enabled());
            assert!(queue.is_empty());
        });
    }
}
