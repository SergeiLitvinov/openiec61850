//! Whole-model event admission across original URCB/BRCB streams and one history transaction.
#![allow(
    clippy::too_many_lines,
    reason = "Keep original streams/model/history through late refusal and lower-time retry"
)]
use super::changes::{mappings, record, with_write};
use super::*;
#[path = "groups/named_snapshot.rs"]
mod named_snapshot;
#[path = "groups/routed.rs"]
mod routed;
#[path = "groups/scheduler.rs"]
mod scheduler;
#[path = "groups/shared.rs"]
mod shared;
use openiec61850_mms::journal::*;
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 1,
    generation: 1,
};
fn streams(
    second_enabled: bool,
    second_window: u64,
    test: impl FnOnce(&mut [CallerMmsReportRuntime<'_, '_, '_>; 2]),
) {
    let mut bytes = [[[0; 64]; 2]; 2];
    let mut slots = bytes.each_mut().map(|row| {
        let [a, b] = row;
        [
            CallerMmsReportChangeSlot::new(Some("LD/a"), a),
            CallerMmsReportChangeSlot::new(Some("LD/b"), b),
        ]
    });
    let mut index = 0;
    let mut streams = slots.each_mut().map(|slots| {
        let class = if index == 0 {
            ReportClass::Unbuffered
        } else {
            ReportClass::Buffered
        };
        let buffer = CallerMmsReportChangeBuffer::attach(
            slots,
            if index == 0 { 5 } else { second_window },
            DataLimits::default(),
            2,
        )
        .unwrap();
        let mut runtime = CallerMmsReportRuntime::new(
            config(class, 0x7c, None),
            if index == 0 { 255 } else { 65535 },
            buffer,
        )
        .unwrap();
        runtime.reserve(OWNER).unwrap();
        if index == 0 || second_enabled {
            runtime.enable(OWNER, 0).unwrap();
        }
        index += 1;
        runtime
    });
    test(&mut streams);
}
fn bindings() -> [CallerMmsEventBinding<'static>; 2] {
    mappings().map(|member| CallerMmsEventBinding {
        member,
        declaration: TriggerOptions::from_wire(0x50).unwrap(),
        updated: true,
    })
}
#[test]
fn multiple_lcbs_admit_every_journal_before_model_controls_and_report_windows() {
    fixture(true, |model| {
        streams(true, 5, |streams| {
            let mut bytes = [[[0; 256]; 2]; 2];
            let mut slots = bytes
                .each_mut()
                .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
            let names = [
                ObjectName::VmdSpecific(b"first"),
                ObjectName::VmdSpecific(b"second"),
            ];
            let mut journals = slots
                .iter_mut()
                .zip(names)
                .enumerate()
                .map(|(i, (slots, name))| {
                    CallerJournalStore::attach(
                        name,
                        if i == 0 { slots } else { &mut slots[..1] },
                        CallerJournalStoreLimits::default(),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            let mut controls = core::array::from_fn::<_, 2, _>(|_| {
                let mut control =
                    CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x40).unwrap());
                control.configure(0, true, control.triggers()).unwrap();
                control
            });
            for (now, proposed, second_record, succeeds) in [
                (9, [10, 20], None, false),
                (1, [10, 20], Some(record()), true),
                (
                    9,
                    [30, 40],
                    Some(CallerMmsJournalRecord {
                        entry_id: b"two",
                        time_key: 2,
                        ..record()
                    }),
                    false,
                ),
                (2, [10, 20], None, true),
            ] {
                let before = NAMES.map(|n| model.get(n).unwrap().encoded().to_vec());
                let previous_clock = controls[0].last_now();
                let mut mappings = [mappings(); 4];
                let mut previous = [[0; 64]; 4];
                let mut candidate = [[0; 64]; 4];
                let mut data = [[[0; 64]; 2]; 4];
                let mut values = data
                    .each_mut()
                    .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
                let bindings = bindings();
                let mut staging = mappings
                    .iter_mut()
                    .zip(previous.iter_mut())
                    .zip(candidate.iter_mut())
                    .zip(values.iter_mut())
                    .map(|(((members, previous), candidate), values)| {
                        CallerMmsReportEventStaging {
                            bindings: &bindings,
                            members,
                            previous,
                            candidate,
                            values,
                            projection: CallerMmsReadLimits::default(),
                        }
                    });
                let mut reports = streams
                    .iter_mut()
                    .map(|s| CallerMmsReportEventTarget::new(s, staging.next().unwrap()))
                    .collect::<Vec<_>>();
                let metadata = [
                    Some(CallerMmsJournalRecord {
                        entry_id: if now == 9 { b"two" } else { b"one" },
                        time_key: if now == 9 { 2 } else { 1 },
                        ..record()
                    }),
                    second_record,
                ];
                let mut logs = controls
                    .iter_mut()
                    .zip(journals.iter_mut())
                    .zip(metadata)
                    .map(|((control, journal), record)| CallerMmsLogEventTarget {
                        control,
                        journal,
                        record,
                        staging: staging.next().unwrap(),
                    })
                    .collect::<Vec<_>>();
                let mut scratch = [None, None];
                let result = with_write(model, proposed, |prepared| {
                    prepared.stage_report_events_lcbs(now, &mut reports, &mut logs, &mut scratch)
                });
                assert_eq!(result.is_ok(), succeeds);
                assert!(scratch.iter().all(Option::is_none));
                drop(logs);
                drop(reports);
                if !succeeds {
                    assert_eq!(
                        NAMES.map(|n| model.get(n).unwrap().encoded().to_vec()),
                        before
                    );
                    assert_eq!(controls[0].last_now(), previous_clock);
                    assert_eq!(controls[1].last_now(), previous_clock);
                }
                assert_eq!(
                    journals[0].len(),
                    usize::from(previous_clock != Some(0) || succeeds)
                );
                assert_eq!(journals[1].len(), journals[0].len());
            }
            assert_eq!(controls[0].entries(), 1);
            assert_eq!(controls[1].entries(), 1);
            assert_eq!(controls[0].last_now(), Some(2));
            assert_eq!(controls[1].last_now(), Some(2));
        });
    });
}
#[test]
fn periodic_log_snapshots_preserve_due_work_on_projection_history_and_overflow_refusal() {
    fixture(true, |model| {
        let mut storage = [[0; 256]; 1];
        let mut slots = storage.each_mut().map(|b| CallerJournalRecordSlot::new(b));
        let mut journal = CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"log"),
            &mut slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x48).unwrap());
        assert!(control.configure_period(0, Some(0)).is_err());
        control.configure_period(0, Some(5)).unwrap();
        control.configure(0, true, control.triggers()).unwrap();
        assert_eq!(control.integrity_at(), Some(5));
        control.configure(1, true, control.triggers()).unwrap();
        assert_eq!(control.integrity_at(), Some(5));
        assert!(control.configure_period(2, Some(10)).is_err());
        let bindings = members();
        let mut bad = bindings;
        bad[1].variable.name = ObjectName::VmdSpecific(b"missing");
        for (now, binding, metadata, expected) in [
            (4, &bindings, record(), Some(false)),
            (9, &bad, record(), None),
            (5, &bindings, record(), Some(true)),
            (u64::MAX, &bindings, record(), None),
            (
                10,
                &bindings,
                CallerMmsJournalRecord {
                    entry_id: b"two",
                    time_key: 2,
                    ..record()
                },
                None,
            ),
            (6, &bindings, record(), Some(false)),
        ] {
            let before = (
                control.entries(),
                control.last_now(),
                control.integrity_at(),
                journal.len(),
            );
            let mut bytes = [[0; 64]; 2];
            let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            let result = control.poll_snapshot(
                now,
                model,
                &mut journal,
                CallerMmsLogSnapshot {
                    members: binding,
                    projection: CallerMmsReadLimits::default(),
                    values: &mut values,
                    record: metadata,
                },
            );
            assert_eq!(result.ok(), expected);
            if expected.is_none() {
                assert_eq!(
                    (
                        control.entries(),
                        control.last_now(),
                        control.integrity_at(),
                        journal.len()
                    ),
                    before
                );
            }
        }
        assert_eq!(control.entries(), 1);
        control.configure(6, false, control.triggers()).unwrap();
        assert_eq!(control.integrity_at(), None);
        assert_eq!(journal.len(), 1);
        control.configure_period(6, Some(2)).unwrap();
        assert!(
            control
                .configure(u64::MAX, true, control.triggers())
                .is_err()
        );
        assert!(!control.enabled());
        control.configure(7, true, control.triggers()).unwrap();
        assert_eq!(control.integrity_at(), Some(9));
    });
}
#[test]
fn log_only_conditional_history_and_failed_time_are_atomic() {
    fixture(true, |model| {
        let mut storage = [[0; 256]; 1];
        let mut slots = storage.each_mut().map(|b| CallerJournalRecordSlot::new(b));
        let mut journal = CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"log"),
            &mut slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        let mut control = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x40).unwrap());
        control.configure(0, true, control.triggers()).unwrap();
        let declarations = bindings();
        for (now, proposed, metadata, success) in [
            (5, [10, 20], None, false),
            (1, [10, 20], Some(record()), true),
            (
                9,
                [30, 40],
                Some(CallerMmsJournalRecord {
                    entry_id: b"two",
                    time_key: 2,
                    ..record()
                }),
                false,
            ),
            (2, [10, 20], None, true),
        ] {
            let before = NAMES.map(|n| model.get(n).unwrap().encoded().to_vec());
            let last = control.last_now();
            let mut members = mappings();
            let mut previous = [0; 64];
            let mut candidate = [0; 64];
            let mut values = [];
            let result = with_write(model, proposed, |prepared| {
                prepared.stage_report_events_lcb(
                    now,
                    &mut [],
                    CallerMmsLogEventTarget {
                        control: &mut control,
                        staging: CallerMmsReportEventStaging {
                            bindings: &declarations,
                            members: &mut members,
                            previous: &mut previous,
                            candidate: &mut candidate,
                            values: &mut values,
                            projection: CallerMmsReadLimits::default(),
                        },
                        journal: &mut journal,
                        record: metadata,
                    },
                )
            });
            assert_eq!(result.is_ok(), success);
            if !success {
                assert_eq!(control.last_now(), last);
                assert_eq!(
                    NAMES.map(|n| model.get(n).unwrap().encoded().to_vec()),
                    before
                );
            }
        }
        assert_eq!(journal.len(), 1);
        assert_eq!(control.entries(), 1);
        assert_eq!(control.last_now(), Some(2));
    });
}
fn stage(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    streams: &mut [CallerMmsReportRuntime<'_, '_, '_>; 2],
    now: u64,
    proposed: [i64; 2],
    bindings: [&[CallerMmsEventBinding<'_>]; 2],
    journal: Option<(
        &mut CallerJournalStore<'_, '_, '_>,
        CallerMmsJournalRecord<'_>,
    )>,
) -> Result<usize, CallerMmsReportRuntimeError> {
    let mut members = [mappings(), mappings()];
    let [ma, mb] = &mut members;
    let mut previous = [[0; 64]; 2];
    let [pa, pb] = &mut previous;
    let mut candidate = [[0; 64]; 2];
    let [ca, cb] = &mut candidate;
    let mut data = [[[0; 64]; 2]; 2];
    let mut values = data
        .each_mut()
        .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
    let [va, vb] = &mut values;
    let [a, b] = streams;
    let mut targets = [
        CallerMmsReportEventTarget::new(
            a,
            CallerMmsReportEventStaging {
                bindings: bindings[0],
                members: ma,
                previous: pa,
                candidate: ca,
                values: va,
                projection: CallerMmsReadLimits::default(),
            },
        ),
        CallerMmsReportEventTarget::new(
            b,
            CallerMmsReportEventStaging {
                bindings: bindings[1],
                members: mb,
                previous: pb,
                candidate: cb,
                values: vb,
                projection: CallerMmsReadLimits::default(),
            },
        ),
    ];
    with_write(model, proposed, |prepared| {
        prepared.stage_report_events(now, &mut targets, journal)
    })
}
#[test]
fn mixed_stream_group_late_projection_and_history_refuse_without_observing_any_clock() {
    for second_enabled in [false, true] {
        fixture(true, |model| {
            streams(second_enabled, 7, |streams| {
                let good = bindings();
                let mut bad = good;
                bad[1].member.source = 99;
                let original = NAMES.map(|n| model.get(n).unwrap().encoded().to_vec());
                let mut bytes = [[0; 256]; 2];
                let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
                let mut journal = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"log"),
                    &mut slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap();
                assert!(
                    stage(
                        model,
                        streams,
                        5,
                        [10, 20],
                        [&good, &bad],
                        Some((&mut journal, record()))
                    )
                    .is_err()
                );
                assert_eq!(journal.len(), 0);
                assert!(streams.iter().all(|s| s.changes().pending_count() == 0));
                assert_eq!(
                    NAMES.map(|n| model.get(n).unwrap().encoded().to_vec()),
                    original
                );
                assert_eq!(
                    stage(
                        model,
                        streams,
                        1,
                        [10, 20],
                        [&good, &good],
                        Some((&mut journal, record()))
                    )
                    .unwrap(),
                    if second_enabled { 4 } else { 2 }
                );
                assert_eq!(journal.len(), 1);
                assert_eq!(streams[0].changes().ready_at(), Some(6));
                assert_eq!(
                    streams[1].changes().ready_at(),
                    if second_enabled { Some(8) } else { None }
                );
                let before = NAMES.map(|n| model.get(n).unwrap().encoded().to_vec());
                let retained = streams
                    .each_ref()
                    .map(|s| s.changes().pending_member(0).map(|(r, b)| (r, b.to_vec())));
                assert!(
                    stage(
                        model,
                        streams,
                        5,
                        [30, 40],
                        [&good, &good],
                        Some((&mut journal, record()))
                    )
                    .is_err()
                );
                assert_eq!(journal.len(), 1);
                assert_eq!(
                    NAMES.map(|n| model.get(n).unwrap().encoded().to_vec()),
                    before
                );
                assert_eq!(
                    streams
                        .each_ref()
                        .map(|s| s.changes().pending_member(0).map(|(r, b)| (r, b.to_vec()))),
                    retained
                );
                let next = CallerMmsJournalRecord {
                    entry_id: b"two",
                    time: &[0, 0, 0, 2],
                    time_key: 2,
                    ..record()
                };
                assert_eq!(
                    stage(
                        model,
                        streams,
                        2,
                        [30, 40],
                        [&good, &good],
                        Some((&mut journal, next))
                    )
                    .unwrap(),
                    if second_enabled { 4 } else { 2 }
                );
                assert_eq!(journal.len(), 2);
                assert_eq!(streams[0].changes().ready_at(), Some(6));
                assert_eq!(streams[0].clock().sequence(), 255);
                assert_eq!(streams[1].clock().sequence(), 65535);
                streams[0].disable(OWNER, 2).unwrap();
                streams[1].disable(OWNER, 2).unwrap();
                assert_eq!(streams[0].changes().pending_count(), 0);
                assert_eq!(
                    streams[1].changes().pending_count(),
                    if second_enabled { 2 } else { 0 }
                );
                assert_eq!(journal.len(), 2);
            });
        });
    }
}
#[test]
fn late_due_window_preserves_earlier_stream_model_and_lower_time_retry() {
    fixture(true, |model| {
        streams(true, 1, |streams| {
            let bindings = bindings();
            assert_eq!(
                stage(model, streams, 1, [10, 20], [&bindings, &bindings], None).unwrap(),
                4
            );
            let before = NAMES.map(|n| model.get(n).unwrap().encoded().to_vec());
            let mut bytes = [0; 256];
            let mut slots = [CallerJournalRecordSlot::new(&mut bytes)];
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"log"),
                &mut slots,
                Default::default(),
            )
            .unwrap();
            // Distinguish the refused quality change from the previously pending reasons.
            let mut quality = bindings;
            for binding in &mut quality {
                binding.declaration = TriggerOptions::from_wire(0x20).unwrap();
            }
            let pending = streams
                .each_ref()
                .map(|s| s.changes().pending_member(0).map(|(r, b)| (r, b.to_vec())));
            assert!(
                stage(
                    model,
                    streams,
                    3,
                    [30, 40],
                    [&quality, &quality],
                    Some((&mut journal, record()))
                )
                .is_err()
            );
            assert!(journal.is_empty());
            assert_eq!(
                streams
                    .each_ref()
                    .map(|s| s.changes().pending_member(0).map(|(r, b)| (r, b.to_vec()))),
                pending
            );
            assert_eq!(
                NAMES.map(|n| model.get(n).unwrap().encoded().to_vec()),
                before
            );
            assert_eq!(streams[0].changes().ready_at(), Some(6));
            assert_eq!(streams[1].changes().ready_at(), Some(2));
            // Earlier stream did not adopt the refused time 3, although its own window was admissible.
            streams[0].request_general_interrogation(OWNER, 1).unwrap();
            assert_eq!(
                stage(
                    model,
                    streams,
                    1,
                    [30, 40],
                    [&quality, &quality],
                    Some((&mut journal, record()))
                )
                .unwrap(),
                4
            );
            assert_eq!(streams[0].clock().sequence(), 255);
            assert_eq!(streams[1].clock().sequence(), 65535);
            assert_eq!(journal.len(), 1);
            for stream in streams {
                for (member, value) in [30, 40].into_iter().enumerate() {
                    assert_eq!(
                        stream.changes().pending_member(member),
                        Some((0x70, [0x85, 1, value].as_slice()))
                    );
                }
            }
        });
    });
}
