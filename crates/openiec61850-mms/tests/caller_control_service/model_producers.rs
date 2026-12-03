//! Original model/service/registry/report/log owners survive every graph-admission boundary.
use super::*;
use openiec61850_mms::{
    caller_ied::{rcb::*, report::*},
    journal::*,
    server::setting_group::*,
};
const REPORT_OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 2,
};
const BEFORE: ObjectName<'static> = name(b"LLN0$before");
const AFTER: ObjectName<'static> = name(b"LLN0$after");
const HISTORY: ObjectName<'static> = name(b"LLN0$history");
const SG: ObjectName<'static> = name(b"LLN0$SG$S$v");
const ACTIVE: ObjectName<'static> = name(b"LLN0$SP$SGCB$ActSG");
fn definition<'a>(
    name: ObjectName<'a>,
    members: &'a [ObjectName<'a>],
) -> BorrowedNamedVariableList<'a> {
    BorrowedNamedVariableList {
        name,
        variables: BorrowedVariables::from_names(members),
    }
}
fn binding(class: ReportClass, changed: bool) -> CallerMmsRcbBinding<'static> {
    CallerMmsRcbBinding {
        reference: CallerRcbReference::new("LD0", "LLN0", "r", class).unwrap(),
        report_id: if changed { "after" } else { "before" },
        data_set: if changed {
            "LD0/LLN0$after"
        } else {
            "LD0/LLN0$before"
        },
        options: ReportOptions::from_wire([4, 0]).unwrap(),
        configuration_revision: if changed { 12 } else { 11 },
    }
}
fn engineering() -> CallerMmsModelProducerEngineering {
    CallerMmsModelProducerEngineering {
        now: 2,
        maximum_owners: 4,
        projection: CallerMmsReadLimits::default(),
        types: TypeLimits::default(),
    }
}

#[test]
fn graph_refusals_preserve_all_live_owners_then_one_retry_commits_every_family() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        // Queue, reservation, journal, CO, SGCB, namespace, output, source, identity, other owner.
        for case in 0..11 {
            reengineering::transport::connected(|runner| {
                joint_reengineering::fixture(|models, endpoints, setting| {
                    let [live, candidate, good] = models;
                    let version = live.version();
                    if case == 3 {
                        candidate
                            .update_process_atomic(&[CallerMmsWrite {
                                name: MODEL,
                                value: BorrowedData::Integer(3),
                            }])
                            .unwrap();
                    }
                    if case == 4 {
                        candidate
                            .update_process_atomic(&[CallerMmsWrite {
                                name: SG,
                                value: BorrowedData::Integer(99),
                            }])
                            .unwrap();
                    }
                    if case == 5 {
                        candidate.enable_versioning(999).unwrap();
                    }
                    let candidate_version = candidate.version();
                    let mut definition_bytes = [[0; 512]; 2];
                    let mut definition_slots = definition_bytes
                        .each_mut()
                        .map(|b| CallerNamedListSlot::new(b));
                    let mut registry = CallerNamedListRegistry::attach(
                        &mut definition_slots,
                        CallerNamedListLimits::default(),
                    )
                    .unwrap();
                    registry.enable_bindings(801).unwrap();
                    registry
                        .define_bound(live, definition(BEFORE, &[SG]), None, false)
                        .unwrap();
                    let original = registry.identity(BEFORE, 7).unwrap();
                    let mut report_identity = if case == 8 {
                        CallerNamedListIdentity {
                            generation: original.generation + 1,
                            ..original
                        }
                    } else {
                        original
                    };
                    let initial_report_identity = report_identity;
                    let mut log_identity = original;
                    let mut change_bytes = [0; 128];
                    let mut change_slots = [CallerMmsReportChangeSlot::new(
                        Some("old"),
                        &mut change_bytes,
                    )];
                    let changes = CallerMmsReportChangeBuffer::attach(
                        &mut change_slots,
                        3,
                        DataLimits::default(),
                        1,
                    )
                    .unwrap();
                    let mut report = CallerMmsReportRuntime::new(
                        CallerMmsReportSampleConfig {
                            class,
                            triggers: TriggerOptions::from_wire(8).unwrap(),
                            integrity_period: Some(5),
                        },
                        9,
                        changes,
                    )
                    .unwrap();
                    report.reserve(REPORT_OWNER).unwrap();
                    let mut metadata = binding(class, false);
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
                    let queued = if case == 0 {
                        Some(
                            queue
                                .enqueue(
                                    CallerIedReportHeader {
                                        report_id: "old",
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
                                            BorrowedData::Integer(10),
                                        ),
                                        reason: None,
                                    }],
                                    &mut [0; 1],
                                    0,
                                    0,
                                    100,
                                )
                                .unwrap(),
                        )
                    } else {
                        None
                    };
                    let mut journal_bytes = [[0; 512]; 2];
                    let mut journal_slots = journal_bytes
                        .each_mut()
                        .map(|bytes| CallerJournalRecordSlot::new(bytes));
                    let mut journal = CallerJournalStore::attach(
                        HISTORY,
                        &mut journal_slots,
                        CallerJournalStoreLimits::default(),
                    )
                    .unwrap();
                    journal
                        .append(
                            BorrowedJournalDataEntry {
                                entry_id: b"retained",
                                time: &[0, 0, 0, 1],
                                variables: BorrowedJournalEncodedVariables::from_slice(&[(
                                    b"value",
                                    &[0x85, 1, 10],
                                )]),
                            },
                            1,
                        )
                        .unwrap();
                    let mut alias_bytes = [0; 512];
                    let mut alias_slots = [CallerJournalRecordSlot::new(&mut alias_bytes)];
                    let alias =
                        CallerJournalStore::attach(HISTORY, &mut alias_slots, Default::default())
                            .unwrap();
                    let mut log =
                        CallerMmsLogControl::new(1, TriggerOptions::from_wire(8).unwrap());
                    let mut destination = CallerMmsLcbDestinationConfig::new(
                        "LD0/LLN0$before",
                        "LD0/LLN0$history",
                        1,
                        None,
                    )
                    .unwrap();
                    let proposed = CallerMmsLcbDestinationConfig::new(
                        "LD0/LLN0$after",
                        "LD0/LLN0$history",
                        1,
                        None,
                    )
                    .unwrap();
                    let wrong = CallerMmsLcbDestinationConfig::new(
                        "LD0/LLN0$after",
                        "LD0/foreign",
                        1,
                        None,
                    )
                    .unwrap();
                    let mut other =
                        CallerMmsLogControl::new(1, TriggerOptions::from_wire(0).unwrap());
                    if case == 9 {
                        other
                            .configure_batch(0, &[CallerMmsLogCommand::Enable(true)], 1)
                            .unwrap();
                    }
                    let members = [ACTIVE];
                    let updates = [CallerNamedListUpdate::Replace {
                        expected: original,
                        association: 7,
                        definition: definition(AFTER, &members),
                        owner: None,
                        deletable: false,
                    }];
                    let mut staging = [0; 512];
                    let mut staging_slots = [CallerNamedListUpdateSlot::new(&mut staging)];
                    let mut logs = [CallerMmsLcbReconfigurationSlot::default()];
                    let mut reports = [CallerMmsRcbReconfigurationSlot::default()];
                    let mut identities = [Some(original); 2];
                    let mut handler = |_: u16, _: CallerSettingValues<'_, '_, '_>| {
                        panic!("engineering must not actuate")
                    };
                    let mut activation = CallerSettingModelActivation;
                    let mut controls =
                        CallerMmsControlGroup::new(live, endpoints, ControlGroupLimits::default())
                            .unwrap();
                    let mut endpoint = CallerSettingEndpoint::<3, _, _>::new(
                        setting,
                        &mut handler,
                        &mut activation,
                    );
                    let mut table: [&mut dyn CallerMmsSettingEndpoint; 1] = [&mut endpoint];
                    let mut settings = CallerMmsSettingServiceGroup::new(
                        live,
                        &mut table,
                        CallerSettingServiceGroupLimits::default(),
                        TypeLimits::default(),
                    )
                    .unwrap();
                    let references = [Some("LD0/LLN0$SP$SGCB$ActSG")];
                    let report_commands = [CallerMmsReportCommand::Enable(true)];
                    let log_commands = [
                        CallerMmsLogCommand::Period(5),
                        CallerMmsLogCommand::Enable(true),
                    ];
                    let result = {
                        let mut l = [CallerMmsLcbReconfiguration {
                            control: &mut log,
                            destination: &mut destination,
                            identity: &mut log_identity,
                            original_journal: &journal,
                            proposed: if case == 2 { &wrong } else { &proposed },
                            journal: if case == 10 { &alias } else { &journal },
                            association: 7,
                            definition_update: Some(0),
                            commands: &log_commands,
                        }];
                        let mut r = [CallerMmsRcbReconfiguration {
                            runtime: &mut report,
                            binding: &mut metadata,
                            identity: &mut report_identity,
                            proposed: binding(class, true),
                            references: &references,
                            replacement: None,
                            outbox: &queue,
                            association: if case == 1 {
                                CallerMmsReportAssociation {
                                    generation: 99,
                                    ..REPORT_OWNER
                                }
                            } else {
                                REPORT_OWNER
                            },
                            definition_update: Some(0),
                            commands: &report_commands,
                        }];
                        let lease = runner.engineering_lease().unwrap();
                        let leases = [lease];
                        publish_caller_model_producers_drained(
                            live,
                            candidate,
                            &mut controls,
                            &mut settings,
                            &mut registry,
                            &updates,
                            &mut staging_slots,
                            &mut l,
                            &mut r,
                            CallerMmsProducerReconfigurationWorkspace {
                                logs: &mut logs,
                                reports: &mut reports,
                                identities: if case == 6 {
                                    &mut identities[..0]
                                } else {
                                    &mut identities
                                },
                            },
                            if case == 7 { &[] } else { &leases },
                            &[CallerMmsModelConsumer::Log(&other)],
                            engineering(),
                        )
                    };
                    assert!(result.is_err(), "refusal case {case}");
                    assert!(
                        matches!(
                            (case, &result),
                            (
                                0,
                                Err(CallerMmsModelProducerError::Producers(
                                    CallerMmsProducerReconfigurationError::Queued { .. }
                                ))
                            ) | (
                                1,
                                Err(CallerMmsModelProducerError::Producers(
                                    CallerMmsProducerReconfigurationError::Runtime { .. }
                                ))
                            ) | (
                                2,
                                Err(CallerMmsModelProducerError::Producers(
                                    CallerMmsProducerReconfigurationError::Logs(_)
                                ))
                            ) | (
                                10,
                                Err(CallerMmsModelProducerError::Producers(
                                    CallerMmsProducerReconfigurationError::Logs(
                                        CallerMmsLcbReconfigurationError::JournalAlias
                                    )
                                ))
                            ) | (
                                3,
                                Err(CallerMmsModelProducerError::Services(
                                    CallerMmsModelServicesError::Control(_)
                                ))
                            ) | (
                                4,
                                Err(CallerMmsModelProducerError::Services(
                                    CallerMmsModelServicesError::Settings(_)
                                ))
                            ) | (
                                5,
                                Err(CallerMmsModelProducerError::Services(
                                    CallerMmsModelServicesError::Publication(
                                        CallerMmsModelPublicationError::Namespace
                                    )
                                ))
                            ) | (
                                6,
                                Err(CallerMmsModelProducerError::Definitions(
                                    CallerNamedListBatchError::Workspace { .. }
                                ))
                            ) | (
                                7,
                                Err(CallerMmsModelProducerError::Services(
                                    CallerMmsModelServicesError::Sources
                                ))
                            ) | (
                                8,
                                Err(CallerMmsModelProducerError::Producers(
                                    CallerMmsProducerReconfigurationError::Binding { .. }
                                ))
                            ) | (
                                9,
                                Err(CallerMmsModelProducerError::Services(
                                    CallerMmsModelServicesError::Publication(
                                        CallerMmsModelPublicationError::Consumer { .. }
                                    )
                                ))
                            )
                        ),
                        "wrong refusal class for {case}: {result:?}"
                    );
                    assert_eq!(live.version(), version);
                    assert_eq!(candidate.version(), candidate_version);
                    assert_eq!(settings.model_version(), version);
                    assert!(
                        (0..2).all(|i| controls.control(i).unwrap().model_version() == version)
                    );
                    assert_eq!(registry.identity(BEFORE, 7).unwrap(), original);
                    assert_eq!(identities, [Some(original); 2]);
                    assert_eq!(report_identity, initial_report_identity);
                    assert_eq!(log_identity, original);
                    assert_eq!(
                        destination.references().unwrap(),
                        ("LD0/LLN0$before", "LD0/LLN0$history")
                    );
                    assert!(alias.is_empty());
                    assert_eq!(metadata.report_id, "before");
                    assert_eq!(report.clock().sequence(), 9);
                    assert!(!report.clock().is_enabled() && !log.enabled());
                    assert_eq!(report.changes().member_reference(0), Some("old"));
                    assert_eq!(journal.len(), 1);
                    assert_eq!(journal.entry_at(0).unwrap().cursor.entry_id, b"retained");
                    if let Some(token) = queued {
                        assert_eq!(queue.front().unwrap().token, token);
                        queue.retire(token).unwrap();
                    }
                    report_identity = original;
                    other
                        .configure_batch(0, &[CallerMmsLogCommand::Enable(false)], 1)
                        .unwrap();
                    let result = {
                        let mut l = [CallerMmsLcbReconfiguration {
                            control: &mut log,
                            destination: &mut destination,
                            identity: &mut log_identity,
                            original_journal: &journal,
                            proposed: &proposed,
                            journal: &journal,
                            association: 7,
                            definition_update: Some(0),
                            commands: &log_commands,
                        }];
                        let mut r = [CallerMmsRcbReconfiguration {
                            runtime: &mut report,
                            binding: &mut metadata,
                            identity: &mut report_identity,
                            proposed: binding(class, true),
                            references: &references,
                            replacement: None,
                            outbox: &queue,
                            association: REPORT_OWNER,
                            definition_update: Some(0),
                            commands: &report_commands,
                        }];
                        let lease = runner.engineering_lease().unwrap();
                        publish_caller_model_producers_drained(
                            live,
                            good,
                            &mut controls,
                            &mut settings,
                            &mut registry,
                            &updates,
                            &mut staging_slots,
                            &mut l,
                            &mut r,
                            CallerMmsProducerReconfigurationWorkspace {
                                logs: &mut logs,
                                reports: &mut reports,
                                identities: &mut identities,
                            },
                            &[lease],
                            &[CallerMmsModelConsumer::Log(&other)],
                            engineering(),
                        )
                        .unwrap()
                    };
                    assert_eq!(result.version.generation, 2);
                    assert_eq!(result.definitions, 1);
                    assert_eq!(settings.model_version(), Some(result.version));
                    assert!(
                        (0..2).all(|i| controls.control(i).unwrap().model_version()
                            == Some(result.version))
                    );
                    assert_eq!(report_identity, log_identity);
                    assert_eq!(identities, [Some(report_identity), Some(original)]);
                    assert_ne!(report_identity, original);
                    assert!(registry.bind(original, 7).is_err());
                    assert_eq!(registry.identity(AFTER, 7).unwrap(), report_identity);
                    assert_eq!(
                        (
                            metadata.report_id,
                            metadata.data_set,
                            metadata.configuration_revision
                        ),
                        ("after", "LD0/LLN0$after", 12)
                    );
                    assert!(report.clock().is_enabled() && log.enabled());
                    assert_eq!(report.clock().sequence(), 9);
                    assert_eq!(report.changes().member_reference(0), references[0]);
                    assert_eq!(journal.len(), 1);
                    assert_eq!(journal.entry_at(0).unwrap().cursor.entry_id, b"retained");
                    assert_eq!(log.entries(), 0);
                    let mut members = [CallerMmsSnapshotMember {
                        index: 0,
                        variable: BorrowedVariableSpecification {
                            name: SG,
                            alternate_access: None,
                        },
                        reference: None,
                    }];
                    let mut bytes = [0; 64];
                    let mut values = [CallerMmsWriteBuffer::new(&mut bytes)];
                    assert!(
                        registry
                            .bind(log_identity, 7)
                            .unwrap()
                            .poll_log_snapshot(
                                engineering().now + 5,
                                &mut log,
                                live,
                                &mut journal,
                                CallerMmsNamedLogSnapshot {
                                    members: &mut members,
                                    projection: Default::default(),
                                    values: &mut values,
                                    record: CallerMmsJournalRecord {
                                        entry_id: b"next",
                                        time: &[0, 0, 0, 2],
                                        time_key: 2,
                                        tags: &[b"active"]
                                    },
                                }
                            )
                            .unwrap()
                    );
                    assert_eq!(
                        destination.references().unwrap(),
                        ("LD0/LLN0$after", "LD0/LLN0$history")
                    );
                    assert_eq!(journal.len(), 2);
                    let old = journal.entry_at(0).unwrap();
                    let new = journal.entry_at(1).unwrap();
                    assert_eq!(
                        (old.cursor.entry_id, old.cursor.time),
                        (b"retained".as_slice(), [0, 0, 0, 1].as_slice())
                    );
                    assert_eq!(
                        old.variables.iter().next().unwrap().value,
                        BorrowedData::Integer(10)
                    );
                    assert_eq!(
                        (new.cursor.entry_id, new.cursor.time),
                        (b"next".as_slice(), [0, 0, 0, 2].as_slice())
                    );
                    let variable = new.variables.iter().next().unwrap();
                    assert_eq!(variable.tag, b"active");
                    assert_eq!(variable.value, BorrowedData::Unsigned(1));
                    assert_eq!(log.entries(), 1);
                    assert!(queue.is_empty());
                });
            });
        }
    }
}

#[test]
fn candidate_variable_removal_requires_all_final_lists_to_project_even_without_producers() {
    reengineering::transport::connected(|runner| {
        let old_name = ObjectName::VmdSpecific(b"old");
        let new_name = ObjectName::VmdSpecific(b"new");
        let seeds = [
            CallerMmsVariableSeed {
                name: old_name,
                encoded_value: &[0x83, 1, 0xff],
                encoded_type: &[0x83, 0],
                writable: false,
            },
            CallerMmsVariableSeed {
                name: new_name,
                encoded_value: &[0x85, 1, 7],
                encoded_type: &[0x85, 1, 16],
                writable: false,
            },
        ];
        let (mut old_bytes, mut new_bytes) = ([[0; 16]; 2], [[0; 16]; 1]);
        let mut old_rows = initialize_caller_model(
            &seeds,
            old_bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap();
        let mut new_rows = initialize_caller_model(
            &seeds[1..],
            new_bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap();
        let mut model =
            CallerMmsModel::attach(&mut old_rows, CallerMmsModelLimits::default()).unwrap();
        let mut candidate =
            CallerMmsModel::attach(&mut new_rows, CallerMmsModelLimits::default()).unwrap();
        let original_version = model.enable_versioning(702).unwrap();
        let mut controls =
            CallerMmsControlGroup::new(&model, &mut [], ControlGroupLimits::default()).unwrap();
        let mut empty_endpoints = [];
        let mut settings = CallerMmsSettingServiceGroup::new(
            &model,
            &mut empty_endpoints,
            CallerSettingServiceGroupLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let mut bytes = [[0; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(802).unwrap();
        let keep = name(b"LLN0$keep");
        registry
            .define_bound(&model, definition(BEFORE, &[old_name]), None, false)
            .unwrap();
        registry
            .define_bound(&model, definition(keep, &[old_name]), None, false)
            .unwrap();
        let original = registry.identity(BEFORE, 7).unwrap();
        let unchanged = registry.identity(keep, 7).unwrap();
        let replacement = [new_name];
        let updates = [
            CallerNamedListUpdate::Replace {
                expected: original,
                association: 7,
                definition: definition(AFTER, &replacement),
                owner: None,
                deletable: false,
            },
            CallerNamedListUpdate::Remove {
                expected: unchanged,
                association: 7,
            },
        ];
        let mut staging_bytes = [[0; 256]; 2];
        let mut staging = staging_bytes
            .each_mut()
            .map(|b| CallerNamedListUpdateSlot::new(b));
        let mut identities = [Some(original); 3];
        let lease = runner.engineering_lease().unwrap();
        assert!(matches!(
            publish_caller_model_producers_drained(
                &mut model,
                &mut candidate,
                &mut controls,
                &mut settings,
                &mut registry,
                &updates[..1],
                &mut staging,
                &mut [],
                &mut [],
                CallerMmsProducerReconfigurationWorkspace {
                    logs: &mut [],
                    reports: &mut [],
                    identities: &mut identities
                },
                &[lease],
                &[],
                engineering()
            ),
            Err(CallerMmsModelProducerError::Definitions(_))
        ));
        assert_eq!(model.version(), Some(original_version));
        assert_eq!(candidate.version(), None);
        assert_eq!(settings.model_version(), Some(original_version));
        assert_eq!(registry.identity(BEFORE, 7).unwrap(), original);
        assert_eq!(registry.identity(keep, 7).unwrap(), unchanged);
        assert_eq!(identities, [Some(original); 3]);
        let lease = runner.engineering_lease().unwrap();
        let published = publish_caller_model_producers_drained(
            &mut model,
            &mut candidate,
            &mut controls,
            &mut settings,
            &mut registry,
            &updates,
            &mut staging,
            &mut [],
            &mut [],
            CallerMmsProducerReconfigurationWorkspace {
                logs: &mut [],
                reports: &mut [],
                identities: &mut identities,
            },
            &[lease],
            &[],
            engineering(),
        )
        .unwrap();
        assert_eq!(published.version.generation, 2);
        assert_eq!(published.definitions, 2);
        assert!(model.get(old_name).is_none());
        assert!(candidate.get(old_name).is_some());
        assert_eq!(
            model.get(new_name).unwrap().value().unwrap(),
            BorrowedData::Integer(7)
        );
        assert_eq!(identities[0], Some(registry.identity(AFTER, 7).unwrap()));
        assert_eq!(identities[1], None);
        assert_eq!(identities[2], Some(original));
        assert!(registry.bind(original, 7).is_err() && registry.bind(unchanged, 7).is_err());
    });
}
