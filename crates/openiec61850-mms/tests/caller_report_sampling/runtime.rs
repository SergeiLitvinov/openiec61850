//! Original-owner lifecycle, fair due selection and bound immutable publication.
use super::changes::{accumulate, mappings, record, with_write};
use super::*;
#[path = "runtime/publication_schedule.rs"]
mod publication_schedule;
use openiec61850_mms::journal::*;
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 1,
    generation: 10,
};
const REPLACEMENT: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 1,
    generation: 11,
};
pub(super) fn with_runtime(
    class: ReportClass,
    buffer_time: u64,
    test: impl FnOnce(&mut CallerMmsReportRuntime<'_, '_, '_>),
) {
    let mut a = [0; 64];
    let mut b = [0; 64];
    let mut slots = [
        CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a),
        CallerMmsReportChangeSlot::new(Some("LD/b"), &mut b),
    ];
    let buffer =
        CallerMmsReportChangeBuffer::attach(&mut slots, buffer_time, DataLimits::default(), 2)
            .unwrap();
    let mut runtime =
        CallerMmsReportRuntime::new(config(class, 0x7c, Some(10)), 9, buffer).unwrap();
    test(&mut runtime);
}
pub(super) fn stage(
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    now: u64,
    values: [i64; 2],
    journal: Option<(
        &mut CallerJournalStore<'_, '_, '_>,
        CallerMmsJournalRecord<'_>,
    )>,
) -> Result<usize, CallerMmsReportRuntimeError> {
    with_write(model, values, |prepared| {
        let mut bytes = [[0; 64]; 2];
        let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        runtime.stage_changes(
            now,
            prepared,
            CallerMmsReportChangeStaging {
                members: &mappings(),
                projection: CallerMmsReadLimits::default(),
                values: &mut values,
            },
            journal,
        )
    })
}
fn publish_bound(
    turn: CallerMmsPreparedBufferedReport<'_, '_, '_, '_>,
    queue: &mut CallerReportOutbox<'_, '_>,
    report_id: &str,
) -> Result<Option<CallerReportOutboxBatch>, CallerMmsReportSampleError> {
    let now = turn.now();
    let header = turn.header(CallerIedReportHeader {
        report_id,
        ..header()
    });
    assert_eq!(turn.changes().member_count(), 2);
    let plans = [CallerMmsBufferedReportPlan {
        header,
        first_member: 0,
        end_member: 2,
        not_before: now,
        deadline: now + 100,
    }];
    let mut bytes = [[0; 256]; 1];
    let mut packets = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    turn.publish(CallerMmsBufferedPublication {
        outbox: queue,
        plans: &plans,
        encoding: CallerIedReportEncodeLimits::default(),
        packets: &mut packets,
        inclusion: &mut [0],
        lengths: &mut [0],
        now,
    })
}
#[test]
fn dropped_due_turns_rotate_without_consuming_causes_or_counter() {
    fixture(true, |model| {
        let mut a = [0; 64];
        let mut b = [0; 64];
        let mut slots = [
            CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a),
            CallerMmsReportChangeSlot::new(Some("LD/b"), &mut b),
        ];
        let mut buffer =
            CallerMmsReportChangeBuffer::attach(&mut slots, 0, DataLimits::default(), 2).unwrap();
        let mut clock =
            CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x7c, Some(1)), 255)
                .unwrap();
        assert_eq!(clock.wake_at_with_changes(&buffer), None);
        clock.enable(0).unwrap();
        with_write(model, [10, 20], |prepared| {
            accumulate(
                clock.prepare_changes(0).unwrap().unwrap(),
                prepared,
                &mut buffer,
                &mappings(),
                None,
            )
            .unwrap()
        });
        clock.request_general_interrogation(0).unwrap();
        assert_eq!(clock.wake_at_with_changes(&buffer), Some(0));
        let mut selected = Vec::new();
        for _ in 0..6 {
            selected.push(match clock.prepare_next(&buffer, 1).unwrap() {
                CallerMmsReportWork::Buffered(turn) => {
                    assert_eq!(turn.header(header()).sequence, Some(255));
                    0
                }
                CallerMmsReportWork::Snapshot(turn) => {
                    if turn.reason() == 8 {
                        1
                    } else {
                        2
                    }
                }
                CallerMmsReportWork::Idle { .. } => panic!(),
            });
        }
        assert_eq!(selected, [0, 1, 2, 0, 1, 2]);
        assert_eq!(clock.sequence(), 255);
        assert_eq!((buffer.pending_count(), buffer.ready_at()), (2, Some(0)));
        assert!(matches!(
            clock.prepare_next(&buffer, 0),
            Err(CallerMmsReportSampleError::ClockRegression)
        ));
    });
}
#[test]
fn original_owner_generation_disable_release_disconnect_and_class_retention() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        fixture(true, |model| {
            with_runtime(class, 1, |runtime| {
                assert_eq!(runtime.owner(), None);
                assert_eq!(runtime.wake_at(), None);
                assert_eq!(
                    runtime.enable(OWNER, 0),
                    Err(CallerMmsReportRuntimeError::Owner)
                );
                runtime.reserve(OWNER).unwrap();
                runtime.reserve(OWNER).unwrap();
                assert_eq!(
                    runtime.reserve(REPLACEMENT),
                    Err(CallerMmsReportRuntimeError::Owner)
                );
                assert_eq!(
                    runtime.request_general_interrogation(REPLACEMENT, u64::MAX),
                    Err(CallerMmsReportRuntimeError::Owner)
                );
                runtime.enable(OWNER, 0).unwrap();
                assert_eq!(
                    runtime.release(OWNER),
                    Err(CallerMmsReportRuntimeError::Enabled)
                );
                assert_eq!(stage(runtime, model, 1, [10, 20], None).unwrap(), 2);
                assert_eq!(runtime.changes().pending_count(), 2);
                assert!(!runtime.disconnect(REPLACEMENT, u64::MAX).unwrap());
                assert!(runtime.disable(OWNER, 0).is_err());
                assert!(runtime.clock().is_enabled());
                assert_eq!(runtime.changes().pending_count(), 2);
                runtime.disable(OWNER, 1).unwrap();
                assert_eq!(runtime.owner(), Some(OWNER));
                assert_eq!(runtime.wake_at(), None);
                assert_eq!(
                    runtime.changes().pending_count(),
                    if class == ReportClass::Buffered { 2 } else { 0 }
                );
                assert_eq!(
                    runtime.release(REPLACEMENT),
                    Err(CallerMmsReportRuntimeError::Owner)
                );
                runtime.release(OWNER).unwrap();
                runtime.reserve(REPLACEMENT).unwrap();
                runtime.enable(REPLACEMENT, 2).unwrap();
                runtime
                    .request_general_interrogation(REPLACEMENT, 2)
                    .unwrap();
                assert!(!runtime.disconnect(OWNER, u64::MAX).unwrap());
                assert_eq!(runtime.owner(), Some(REPLACEMENT));
                match runtime.prepare_next(REPLACEMENT, 2).unwrap() {
                    CallerMmsReportRuntimeWork::Buffered(_) => {
                        assert_eq!(class, ReportClass::Buffered);
                    }
                    CallerMmsReportRuntimeWork::Snapshot(turn) => {
                        assert_eq!(class, ReportClass::Unbuffered);
                        assert_eq!(turn.reason(), 4);
                    }
                    CallerMmsReportRuntimeWork::Idle { .. } => panic!(),
                }
                assert!(runtime.disconnect(REPLACEMENT, 2).unwrap());
                assert_eq!(runtime.owner(), None);
                assert_eq!(runtime.clock().sequence(), 9);
                assert!(matches!(
                    runtime.prepare_next(OWNER, 2),
                    Err(CallerMmsReportRuntimeError::Owner)
                ));
            });
        });
    }
}
#[test]
fn queue_refusal_yields_to_snapshots_and_eventually_publishes_original_buffer() {
    fixture(true, |model| {
        with_runtime(ReportClass::Unbuffered, 0, |runtime| {
            runtime.reserve(OWNER).unwrap();
            runtime.enable(OWNER, 0).unwrap();
            stage(runtime, model, 0, [10, 20], None).unwrap();
            runtime.request_general_interrogation(OWNER, 0).unwrap();
            let mut bytes = [[0; 256]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
            let mut limits = queue_limits(2);
            limits.maximum_report_bytes = 100;
            let mut queue = CallerReportOutbox::new(&mut slots, limits, 7, 1).unwrap();
            let CallerMmsReportRuntimeWork::Buffered(turn) =
                runtime.prepare_next(OWNER, 10).unwrap()
            else {
                panic!()
            };
            assert!(publish_bound(turn, &mut queue, &"r".repeat(129)).is_err());
            assert_eq!(runtime.clock().sequence(), 9);
            assert_eq!(runtime.changes().pending_count(), 2);
            for reason in [8, 4] {
                let CallerMmsReportRuntimeWork::Snapshot(turn) =
                    runtime.prepare_next(OWNER, 10).unwrap()
                else {
                    panic!()
                };
                assert_eq!(turn.reason(), reason);
                let members = members();
                let plans = [plan(&turn, &members)];
                publish(turn, model, &mut queue, &plans, 10).unwrap();
            }
            assert_eq!(runtime.clock().sequence(), 11);
            for sequence in [9, 10] {
                let head = queue.front().unwrap();
                assert_eq!(decoded(head).sequence, Some(sequence));
                queue.retire(head.token).unwrap();
            }
            let CallerMmsReportRuntimeWork::Buffered(turn) =
                runtime.prepare_next(OWNER, 10).unwrap()
            else {
                panic!()
            };
            assert_eq!(
                publish_bound(turn, &mut queue, "sample")
                    .unwrap()
                    .unwrap()
                    .first
                    .serial,
                3
            );
            assert_eq!(runtime.clock().sequence(), 12);
            assert_eq!(runtime.changes().pending_count(), 0);
            let report = decoded(queue.front().unwrap());
            assert_eq!(report.sequence, Some(11));
            assert_eq!(
                report.members().map(|m| m.value).collect::<Vec<_>>(),
                [
                    BorrowedAccessResult::Success(BorrowedData::Integer(10)),
                    BorrowedAccessResult::Success(BorrowedData::Integer(20))
                ]
            );
            assert!(matches!(
                runtime.prepare_next(OWNER, 10).unwrap(),
                CallerMmsReportRuntimeWork::Idle { wake_at: Some(20) }
            ));
        });
    });
}
#[test]
fn disabled_process_writes_and_refused_journals_preserve_original_runtime_state() {
    fixture(true, |model| {
        with_runtime(ReportClass::Unbuffered, 1, |runtime| {
            let mut bytes = [[0; 256]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"log"),
                &mut slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            assert_eq!(
                stage(runtime, model, 0, [10, 20], Some((&mut journal, record()))).unwrap(),
                0
            );
            assert_eq!(journal.len(), 1);
            assert_eq!(runtime.changes().pending_count(), 0);
            let before = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
            assert!(stage(runtime, model, 0, [30, 40], Some((&mut journal, record()))).is_err());
            assert_eq!(
                NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                before
            );
            runtime.reserve(OWNER).unwrap();
            runtime.enable(OWNER, 0).unwrap();
            assert!(stage(runtime, model, 1, [30, 40], Some((&mut journal, record()))).is_err());
            assert_eq!(runtime.changes().pending_count(), 0);
            assert_eq!(
                NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                before
            );
            let next = CallerMmsJournalRecord {
                entry_id: b"two",
                time: &[0, 0, 0, 2],
                time_key: 2,
                ..record()
            };
            assert_eq!(
                stage(runtime, model, 1, [30, 40], Some((&mut journal, next))).unwrap(),
                2
            );
            assert_eq!(journal.len(), 2);
            runtime.disable(OWNER, 1).unwrap();
            assert_eq!(runtime.changes().pending_count(), 0);
            assert_eq!(journal.len(), 2);
            assert_eq!(runtime.clock().sequence(), 9);
        });
    });
}
#[test]
fn buffer_clock_preflight_does_not_advance_clock_and_overflow_yields_to_valid_gi() {
    fixture(false, |model| {
        let mut a = [0; 64];
        let mut b = [0; 64];
        let mut slots = [
            CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a),
            CallerMmsReportChangeSlot::new(Some("LD/b"), &mut b),
        ];
        let mut buffer =
            CallerMmsReportChangeBuffer::attach(&mut slots, 1, DataLimits::default(), 2).unwrap();
        buffer.clear(10).unwrap();
        let mut clock =
            CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x7c, Some(10)), 0)
                .unwrap();
        clock.enable(0).unwrap();
        assert!(matches!(
            clock.prepare_next(&buffer, 5),
            Err(CallerMmsReportSampleError::Buffer(
                CallerMmsReportChangeError::ClockRegression
            ))
        ));
        assert!(clock.prepare_changes(1).unwrap().is_some());
        let mut clock =
            CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x0c, Some(10)), 0)
                .unwrap();
        clock.enable(u64::MAX - 20).unwrap();
        clock.request_general_interrogation(u64::MAX - 10).unwrap();
        let CallerMmsReportWork::Snapshot(turn) =
            clock.prepare_next(&buffer, u64::MAX - 1).unwrap()
        else {
            panic!()
        };
        assert_eq!(turn.reason(), 4);
        let bindings = members();
        let plans = [CallerMmsSnapshotReportPlan {
            header: turn.header(header()),
            members: &bindings,
            reason: turn.reason(),
            not_before: u64::MAX - 1,
            deadline: u64::MAX,
        }];
        let mut queue_bytes = [0; 256];
        let mut queue_slots = [CallerReportOutboxSlot::new(&mut queue_bytes)];
        let mut queue = CallerReportOutbox::new(&mut queue_slots, queue_limits(1), 7, 1).unwrap();
        publish(turn, model, &mut queue, &plans, u64::MAX - 1).unwrap();
        assert_eq!(clock.sequence(), 1);
        assert!(matches!(
            clock.prepare_next(&buffer, u64::MAX - 1),
            Err(CallerMmsReportSampleError::TimeOverflow)
        ));
        assert_eq!(clock.wake_at(), Some(u64::MAX - 10));
    });
}
#[test]
fn failed_runtime_attachment_returns_original_pending_buffer_without_mutation() {
    fixture(true, |model| {
        let mut a = [0; 64];
        let mut b = [0; 64];
        let mut slots = [
            CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a),
            CallerMmsReportChangeSlot::new(Some("LD/b"), &mut b),
        ];
        let mut buffer =
            CallerMmsReportChangeBuffer::attach(&mut slots, 1, DataLimits::default(), 2).unwrap();
        let mut clock =
            CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x70, None), 1)
                .unwrap();
        clock.enable(0).unwrap();
        with_write(model, [10, 20], |prepared| {
            accumulate(
                clock.prepare_changes(0).unwrap().unwrap(),
                prepared,
                &mut buffer,
                &mappings(),
                None,
            )
            .unwrap()
        });
        let error =
            CallerMmsReportRuntime::new(config(ReportClass::Unbuffered, 0x70, None), 256, buffer)
                .unwrap_err();
        assert_eq!(error.error, CallerMmsReportSampleError::Configuration);
        assert_eq!(
            (error.buffer.pending_count(), error.buffer.ready_at()),
            (2, Some(1))
        );
        assert_eq!(
            decode_data_borrowed(error.buffer.pending_member(0).unwrap().1).unwrap(),
            BorrowedData::Integer(10)
        );
        let mut runtime = CallerMmsReportRuntime::new(
            config(ReportClass::Unbuffered, 0x70, None),
            1,
            error.buffer,
        )
        .unwrap();
        runtime.reserve(OWNER).unwrap();
        runtime.enable(OWNER, 0).unwrap();
        assert!(matches!(
            runtime.prepare_next(OWNER, 1).unwrap(),
            CallerMmsReportRuntimeWork::Buffered(_)
        ));
    });
}

#[test]
fn persistent_capture_start_stop_checks_class_time_and_overflow_atomically() {
    with_runtime(ReportClass::Unbuffered, 5, |runtime| {
        assert_eq!(
            runtime.set_buffering(true, 0),
            Err(CallerMmsReportRuntimeError::Commands)
        );
        assert!(!runtime.clock().is_buffering());
    });
    with_runtime(ReportClass::Buffered, 5, |runtime| {
        assert_eq!(
            runtime.set_buffering(true, u64::MAX - 5),
            Err(CallerMmsReportRuntimeError::Report(
                CallerMmsReportSampleError::TimeOverflow
            ))
        );
        assert!(!runtime.clock().is_buffering());
        runtime.set_buffering(true, 1).unwrap();
        assert_eq!(runtime.wake_at(), Some(11));
        assert!(runtime.set_buffering(false, 0).is_err());
        assert!(runtime.clock().is_buffering());
        runtime.reserve(OWNER).unwrap();
        runtime.enable(OWNER, 2).unwrap();
        runtime.set_buffering(false, 3).unwrap();
        assert!(runtime.clock().is_enabled());
        assert_eq!(runtime.wake_at(), Some(11));
        runtime.disable(OWNER, 4).unwrap();
        assert_eq!(runtime.wake_at(), None);
        runtime.set_buffering(true, 5).unwrap();
        assert_eq!(runtime.wake_at(), Some(15));
        runtime.release(OWNER).unwrap();
        assert!(runtime.clock().is_buffering());
        assert!(matches!(
            runtime.prepare_buffered_history(15).unwrap(),
            CallerMmsReportRuntimeWork::Snapshot(_)
        ));
    });
}
