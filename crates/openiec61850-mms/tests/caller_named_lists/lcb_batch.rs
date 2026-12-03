//! Final dataset versions, original disabled controls and original history owners commit together.
#![allow(
    clippy::too_many_lines,
    reason = "Retain all original dataset/control/history owners through late admission failures and lower-time recovery"
)]
use super::*;
use openiec61850_mms::{caller_ied::rcb::TriggerOptions, data::BorrowedData, journal::*};
fn name(item: &[u8]) -> ObjectName<'_> {
    ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: item,
    }
}
fn config(set: &str, journal: &str, members: usize) -> CallerMmsLcbDestinationConfig {
    CallerMmsLcbDestinationConfig::new(set, journal, members, None).unwrap()
}
fn snapshot(
    registry: &CallerNamedListRegistry<'_, '_>,
    identity: CallerNamedListIdentity,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    control: &mut CallerMmsLogControl,
    journal: &mut CallerJournalStore<'_, '_, '_>,
    now: u64,
    id: &[u8],
) {
    let placeholder = CallerMmsSnapshotMember {
        index: 0,
        variable: BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"unused"),
            alternate_access: None,
        },
        reference: None,
    };
    let mut members = [placeholder; 2];
    let mut bytes = [[0; 64]; 2];
    let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let tags: &[&[u8]] = if control.members() == 1 {
        &[b"value"]
    } else {
        &[b"first", b"second"]
    };
    assert!(
        registry
            .bind(identity, 0)
            .unwrap()
            .poll_log_snapshot(
                now,
                control,
                model,
                journal,
                CallerMmsNamedLogSnapshot {
                    members: &mut members,
                    projection: CallerMmsReadLimits::default(),
                    values: &mut values,
                    record: CallerMmsJournalRecord {
                        entry_id: id,
                        time: &[0, 0, 0, 1],
                        time_key: 1,
                        tags
                    },
                }
            )
            .unwrap()
    );
}

#[test]
fn late_second_control_failure_preserves_all_versions_clocks_and_histories_then_lower_time_commits()
{
    super::batch::model(|model| {
        let mut storage = [[0; 512]; 2];
        let mut slots = storage.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry = CallerNamedListRegistry::attach(
            &mut slots,
            CallerNamedListLimits {
                max_lists: 2,
                max_total_members: 3,
                ..Default::default()
            },
        )
        .unwrap();
        registry.enable_bindings(91).unwrap();
        let x = [ObjectName::VmdSpecific(b"x")];
        let y = [ObjectName::VmdSpecific(b"y")];
        registry
            .define(definition(name(b"a"), &x), None, false)
            .unwrap();
        registry
            .define(definition(name(b"b"), &y), None, false)
            .unwrap();
        let old = [
            registry.identity(name(b"a"), 0).unwrap(),
            registry.identity(name(b"b"), 0).unwrap(),
        ];
        let mut identities = old;
        let mut a_bytes = [[0; 512]; 2];
        let mut b_bytes = [[0; 512]; 2];
        let mut a_slots = a_bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
        let mut b_slots = b_bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
        let mut first = CallerJournalStore::attach(
            name(b"first"),
            &mut a_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut second = CallerJournalStore::attach(
            name(b"second"),
            &mut b_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut controls = core::array::from_fn::<_, 2, _>(|_| {
            let mut c = CallerMmsLogControl::new(1, TriggerOptions::from_wire(8).unwrap());
            c.configure_period(0, Some(5)).unwrap();
            c.configure(0, true, c.triggers()).unwrap();
            c
        });
        snapshot(
            &registry,
            old[0],
            model,
            &mut controls[0],
            &mut first,
            5,
            b"old-a",
        );
        snapshot(
            &registry,
            old[1],
            model,
            &mut controls[1],
            &mut second,
            5,
            b"old-b",
        );
        for c in &mut controls {
            c.configure(5, false, c.triggers()).unwrap();
        }
        let mut destinations = [
            config("LD/a", "LD/first", 1),
            config("LD/b", "LD/second", 1),
        ];
        let proposed = [
            config("LD/a", "LD/second", 2),
            config("LD/b", "LD/first", 1),
        ];
        let incompatible = CallerMmsLcbDestinationConfig::new(
            "LD/b",
            "LD/first",
            1,
            Some(CallerMmsLcbMetadata {
                maximum_entry_id: 16,
                includes_date: true,
            }),
        )
        .unwrap();
        let two = [y[0], x[0]];
        let updates = [
            CallerNamedListUpdate::Replace {
                expected: old[0],
                association: 0,
                definition: definition(name(b"a"), &two),
                owner: None,
                deletable: false,
            },
            CallerNamedListUpdate::Replace {
                expected: old[1],
                association: 0,
                definition: definition(name(b"b"), &x),
                owner: None,
                deletable: false,
            },
        ];
        let a_commands = [
            CallerMmsLogCommand::Period(7),
            CallerMmsLogCommand::Enable(true),
        ];
        let b_commands = [
            CallerMmsLogCommand::Period(11),
            CallerMmsLogCommand::Enable(true),
        ];
        let invalid = [
            CallerMmsLogCommand::Enable(true),
            CallerMmsLogCommand::Period(11),
        ];
        let mut candidate =
            core::array::from_fn::<_, 2, _>(|_| CallerMmsLcbReconfigurationSlot::default());
        let mut bytes = [[0x55; 512]; 2];
        let mut work = bytes.each_mut().map(|b| CallerNamedListUpdateSlot::new(b));
        let sentinel = Some(CallerNamedListIdentity {
            namespace: 999,
            slot: 999,
            generation: 999,
        });
        let mut output = [sentinel; 3];
        for now in [4, 100, 101, 102, 103, 104, 6] {
            let batch = registry
                .prepare_update_batch(
                    model,
                    &updates,
                    CallerMmsReadLimits::default(),
                    4,
                    &mut work,
                )
                .unwrap();
            let [a, b] = &mut controls;
            let [a_config, b_config] = &mut destinations;
            let [a_version, b_version] = &mut identities;
            let mut targets = [
                CallerMmsLcbReconfiguration {
                    control: a,
                    destination: a_config,
                    identity: a_version,
                    original_journal: &first,
                    proposed: &proposed[0],
                    journal: &second,
                    association: 0,
                    definition_update: if now == 103 { None } else { Some(0) },
                    commands: &a_commands,
                },
                CallerMmsLcbReconfiguration {
                    control: b,
                    destination: b_config,
                    identity: b_version,
                    original_journal: &second,
                    proposed: if now == 104 {
                        &incompatible
                    } else {
                        &proposed[1]
                    },
                    journal: &first,
                    association: 0,
                    definition_update: Some(1),
                    commands: if now == 101 { &invalid } else { &b_commands },
                },
            ];
            let result = batch.commit_with_lcbs(
                now,
                &mut targets,
                4,
                if now == 100 {
                    &mut candidate[..1]
                } else {
                    &mut candidate
                },
                if now == 102 {
                    &mut output[..1]
                } else {
                    &mut output
                },
            );
            if now == 6 {
                assert_eq!(result.unwrap(), 2);
            } else {
                assert!(result.is_err());
                if now == 101 {
                    assert!(matches!(
                        result,
                        Err(CallerMmsLcbReconfigurationError::Control { index: 1, .. })
                    ));
                }
                if now == 104 {
                    assert!(matches!(
                        result,
                        Err(CallerMmsLcbReconfigurationError::Destination { index: 1, .. })
                    ));
                }
                assert_eq!(output, [sentinel; 3]);
                assert_eq!(identities, old);
                assert_eq!(registry.identity(name(b"a"), 0).unwrap(), old[0]);
                assert_eq!(registry.identity(name(b"b"), 0).unwrap(), old[1]);
                for c in &controls {
                    assert_eq!(
                        (
                            c.enabled(),
                            c.members(),
                            c.entries(),
                            c.last_now(),
                            c.integrity_period()
                        ),
                        (false, 1, 1, Some(5), Some(5))
                    );
                }
                assert_eq!(destinations[0].references().unwrap(), ("LD/a", "LD/first"));
                assert_eq!(destinations[1].references().unwrap(), ("LD/b", "LD/second"));
                assert_eq!((first.len(), second.len()), (1, 1));
            }
        }
        assert_eq!(output[2], sentinel);
        assert_eq!(identities, [output[0].unwrap(), output[1].unwrap()]);
        assert_eq!((identities[0].generation, identities[1].generation), (2, 2));
        assert!(registry.bind(old[0], 0).is_err());
        assert_eq!(
            (
                controls[0].members(),
                controls[0].integrity_at(),
                controls[1].integrity_at()
            ),
            (2, Some(13), Some(17))
        );
        assert_eq!(
            (
                controls[0].entries(),
                controls[1].entries(),
                first.len(),
                second.len()
            ),
            (1, 1, 1, 1)
        );
        snapshot(
            &registry,
            identities[0],
            model,
            &mut controls[0],
            &mut second,
            13,
            b"new-a",
        );
        snapshot(
            &registry,
            identities[1],
            model,
            &mut controls[1],
            &mut first,
            17,
            b"new-b",
        );
        let values = second
            .entry_at(1)
            .unwrap()
            .variables
            .iter()
            .map(|v| v.value)
            .collect::<Vec<_>>();
        assert_eq!(
            values,
            [BorrowedData::Boolean(true), BorrowedData::Boolean(false)]
        );
        assert_eq!((controls[0].entries(), controls[1].entries()), (2, 2));
        assert_eq!(first.entry_at(0).unwrap().cursor.entry_id, b"old-a");
        assert_eq!(second.entry_at(0).unwrap().cursor.entry_id, b"old-b");
    });
}

#[test]
fn active_controls_and_replacement_stores_with_same_logical_name_refuse_control_only_transactions()
{
    super::batch::model(|model| {
        let mut bytes = [0; 256];
        let mut slots = [CallerNamedListSlot::new(&mut bytes)];
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(92).unwrap();
        let members = [ObjectName::VmdSpecific(b"x")];
        registry
            .define(definition(name(b"a"), &members), None, false)
            .unwrap();
        let mut identity = registry.identity(name(b"a"), 0).unwrap();
        let original_identity = identity;
        let mut a_bytes = [0; 512];
        let mut b_bytes = [0; 512];
        let mut a_slots = [CallerJournalRecordSlot::new(&mut a_bytes)];
        let mut b_slots = [CallerJournalRecordSlot::new(&mut b_bytes)];
        let a = CallerJournalStore::attach(
            name(b"log"),
            &mut a_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let b = CallerJournalStore::attach(
            name(b"log"),
            &mut b_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut destination = config("LD/a", "LD/log", 1);
        let proposed = destination.clone();
        let mut control = CallerMmsLogControl::new(1, TriggerOptions::from_wire(8).unwrap());
        control.configure_period(0, Some(5)).unwrap();
        let mut candidates = [CallerMmsLcbReconfigurationSlot::default()];
        for active in [true, false] {
            control.configure(0, active, control.triggers()).unwrap();
            let mut workspace = [];
            let batch = registry
                .prepare_update_batch(
                    model,
                    &[],
                    CallerMmsReadLimits::default(),
                    1,
                    &mut workspace,
                )
                .unwrap();
            let mut targets = [CallerMmsLcbReconfiguration {
                control: &mut control,
                destination: &mut destination,
                identity: &mut identity,
                original_journal: &a,
                proposed: &proposed,
                journal: &b,
                association: 0,
                definition_update: None,
                commands: &[CallerMmsLogCommand::Enable(false)],
            }];
            let result = batch.commit_with_lcbs(100, &mut targets, 2, &mut candidates, &mut []);
            if active {
                assert!(matches!(
                    result,
                    Err(CallerMmsLcbReconfigurationError::Control { .. })
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(CallerMmsLcbReconfigurationError::JournalAlias)
                ));
            }
            assert_eq!(
                (control.enabled(), control.last_now(), identity),
                (active, Some(0), original_identity)
            );
            assert_eq!(registry.identity(name(b"a"), 0).unwrap(), original_identity);
            assert_eq!((a.len(), b.len()), (0, 0));
        }
    });
}

#[test]
fn all_shared_history_profiles_migrate_together_or_every_control_is_preserved() {
    super::batch::model(|model| {
        let mut bytes = [[0; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(93).unwrap();
        let members = [ObjectName::VmdSpecific(b"x")];
        for item in [b"a", b"b"] {
            registry
                .define(definition(name(item), &members), None, false)
                .unwrap();
        }
        let original = [
            registry.identity(name(b"a"), 0).unwrap(),
            registry.identity(name(b"b"), 0).unwrap(),
        ];
        let mut identities = original;
        let mut bytes = [0; 256];
        let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
        let journal = CallerJournalStore::attach(
            name(b"log"),
            &mut slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let profile = Some(CallerMmsLcbMetadata {
            maximum_entry_id: 16,
            includes_date: false,
        });
        let proposed = [
            CallerMmsLcbDestinationConfig::new("LD/a", "LD/log", 1, profile).unwrap(),
            CallerMmsLcbDestinationConfig::new("LD/b", "LD/log", 1, profile).unwrap(),
        ];
        let mismatched = config("LD/b", "LD/log", 1);
        let mut destinations = [config("LD/a", "LD/log", 1), config("LD/b", "LD/log", 1)];
        let mut controls = core::array::from_fn::<_, 2, _>(|_| {
            let mut control = CallerMmsLogControl::new(1, TriggerOptions::from_wire(8).unwrap());
            control.configure_period(0, Some(5)).unwrap();
            control
        });
        let mut candidates =
            core::array::from_fn::<_, 2, _>(|_| CallerMmsLcbReconfigurationSlot::default());
        for now in [100, 1] {
            let mut workspace = [];
            let batch = registry
                .prepare_update_batch(
                    model,
                    &[],
                    CallerMmsReadLimits::default(),
                    2,
                    &mut workspace,
                )
                .unwrap();
            let [a, b] = &mut controls;
            let [a_config, b_config] = &mut destinations;
            let [a_identity, b_identity] = &mut identities;
            let mut targets = [
                CallerMmsLcbReconfiguration {
                    control: a,
                    destination: a_config,
                    identity: a_identity,
                    original_journal: &journal,
                    proposed: &proposed[0],
                    journal: &journal,
                    association: 0,
                    definition_update: None,
                    commands: &[CallerMmsLogCommand::Enable(true)],
                },
                CallerMmsLcbReconfiguration {
                    control: b,
                    destination: b_config,
                    identity: b_identity,
                    original_journal: &journal,
                    proposed: if now == 100 {
                        &mismatched
                    } else {
                        &proposed[1]
                    },
                    journal: &journal,
                    association: 0,
                    definition_update: None,
                    commands: &[CallerMmsLogCommand::Enable(true)],
                },
            ];
            let result = batch.commit_with_lcbs(now, &mut targets, 2, &mut candidates, &mut []);
            if now == 100 {
                assert!(matches!(
                    result,
                    Err(CallerMmsLcbReconfigurationError::JournalAlias)
                ));
                for c in &controls {
                    assert_eq!((c.enabled(), c.last_now()), (false, Some(0)));
                }
                assert!(destinations.iter().all(|c| c.profile().is_none()));
            } else {
                assert_eq!(result.unwrap(), 0);
            }
        }
        assert_eq!(identities, original);
        assert!(destinations.iter().all(|c| c.profile() == profile));
        assert!(
            controls
                .iter()
                .all(|c| c.enabled() && c.integrity_at() == Some(6))
        );
        assert_eq!(journal.len(), 0);
    });
}
