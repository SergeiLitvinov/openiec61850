//! Original LCB/RCB arbitration, nested report causes and immutable original publications.
use super::*;
fn buffered(
    turn: CallerMmsScheduled<'_, CallerMmsPreparedBufferedReport<'_, '_, '_, '_>>,
    queue: &mut CallerReportOutbox<'_, '_>,
    report_id: &str,
) -> Result<Option<CallerReportOutboxBatch>, CallerMmsReportSampleError> {
    let now = turn.now();
    let plans = [CallerMmsBufferedReportPlan {
        header: turn.work().header(CallerIedReportHeader {
            report_id,
            ..header()
        }),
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
fn snapshot(
    turn: CallerMmsScheduled<'_, CallerMmsPreparedReportSample<'_>>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    queue: &mut CallerReportOutbox<'_, '_>,
) {
    let bindings = members();
    let now = turn.now();
    let plans = [CallerMmsSnapshotReportPlan {
        header: turn.work().header(header()),
        members: &bindings,
        reason: turn.work().reason(),
        not_before: now,
        deadline: now + 100,
    }];
    let mut bytes = [[0; 64]; 2];
    let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut packets = [[0; 256]; 1];
    let mut packets = packets.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    turn.publish_snapshot_reports(
        model,
        CallerMmsSnapshotPublication {
            outbox: queue,
            plans: &plans,
            projection: CallerMmsReadLimits::default(),
            encoding: CallerIedReportEncodeLimits::default(),
            values: &mut values,
            packets: &mut packets,
            inclusion: &mut [0],
            lengths: &mut [0],
            now,
        },
    )
    .unwrap();
}
fn log_control() -> CallerMmsLogControl {
    let mut log = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x48).unwrap());
    log.configure_period(0, Some(1)).unwrap();
    log.configure(0, true, log.triggers()).unwrap();
    log
}
#[test]
fn mixed_original_publications_yield_history_and_queue_pressure_and_preserve_frozen_changes() {
    fixture(true, |model| {
        with_runtime(ReportClass::Buffered, 0, |runtime| {
            runtime.reserve(OWNER).unwrap();
            runtime.enable(OWNER, 0).unwrap();
            stage(runtime, model, 1, [10, 20], None).unwrap();
            runtime.request_general_interrogation(OWNER, 1).unwrap();
            with_write(model, [30, 40], |prepared| {
                prepared.commit();
            });
            let mut log = log_control();
            let mut bytes = [[0; 256]; 1];
            let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"log"),
                &mut slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let mut queue_bytes = [[0; 256]; 2];
            let mut queue_slots = queue_bytes
                .each_mut()
                .map(|b| CallerReportOutboxSlot::new(b));
            let mut limits = queue_limits(2);
            limits.maximum_report_bytes = 100;
            let mut queue = CallerReportOutbox::new(&mut queue_slots, limits, 7, 1).unwrap();
            let mut scheduler = CallerMmsPublicationScheduler::new(2).unwrap();
            let mut targets = [
                CallerMmsPublicationTarget::Log(&mut log),
                CallerMmsPublicationTarget::Report {
                    association: OWNER,
                    runtime,
                },
            ];
            assert_eq!(
                scheduler.wake_at(targets.iter().map(CallerMmsPublicationTarget::source)),
                Ok(Some(1))
            );
            let CallerMmsPublicationWork::Log(turn) =
                scheduler.prepare_next(10, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.index(), 0);
            let bindings = members();
            let mut values = [[0; 64]; 2];
            let mut values = values.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            assert!(
                turn.poll_snapshot(
                    model,
                    &mut journal,
                    CallerMmsLogSnapshot {
                        members: &bindings,
                        projection: CallerMmsReadLimits::default(),
                        values: &mut values,
                        record: record(),
                    }
                )
                .unwrap()
            );
            let CallerMmsPublicationWork::Buffered(turn) =
                scheduler.prepare_next(10, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.index(), 1);
            assert!(buffered(turn, &mut queue, &"r".repeat(129)).is_err());
            for reason in [8, 4] {
                let CallerMmsPublicationWork::Snapshot(turn) =
                    scheduler.prepare_next(10, &mut targets).unwrap()
                else {
                    panic!()
                };
                assert_eq!(turn.index(), 1);
                assert_eq!(turn.work().reason(), reason);
                snapshot(turn, model, &mut queue);
            }
            // Journal pressure yields to the still-pending original report window.
            let CallerMmsPublicationWork::Log(turn) =
                scheduler.prepare_next(11, &mut targets).unwrap()
            else {
                panic!()
            };
            assert!(
                turn.poll_snapshot(
                    model,
                    &mut journal,
                    CallerMmsLogSnapshot {
                        members: &bindings,
                        projection: CallerMmsReadLimits::default(),
                        values: &mut values,
                        record: CallerMmsJournalRecord {
                            entry_id: b"two",
                            time_key: 2,
                            ..record()
                        },
                    }
                )
                .is_err()
            );
            let CallerMmsPublicationWork::Buffered(turn) =
                scheduler.prepare_next(11, &mut targets).unwrap()
            else {
                panic!()
            };
            assert!(buffered(turn, &mut queue, "sample").is_err());
            for sequence in [9, 10] {
                let head = queue.front().unwrap();
                let report = decoded(head);
                assert_eq!(report.sequence, Some(sequence));
                assert_eq!(
                    report.members().next().unwrap().value,
                    BorrowedAccessResult::Success(BorrowedData::Integer(30))
                );
                queue.retire(head.token).unwrap();
            }
            // Dropping the failed log's next turn again leaves the original entry due.
            assert!(matches!(
                scheduler.prepare_next(11, &mut targets).unwrap(),
                CallerMmsPublicationWork::Log(_)
            ));
            let CallerMmsPublicationWork::Buffered(turn) =
                scheduler.prepare_next(11, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.work().changes().pending_count(), 2);
            buffered(turn, &mut queue, "sample").unwrap().unwrap();
            let report = decoded(queue.front().unwrap());
            assert_eq!(report.sequence, Some(11));
            assert_eq!(
                report
                    .members()
                    .map(|member| member.value)
                    .collect::<Vec<_>>(),
                [
                    BorrowedAccessResult::Success(BorrowedData::Integer(10)),
                    BorrowedAccessResult::Success(BorrowedData::Integer(20)),
                ]
            );
            let CallerMmsPublicationSource::Report { runtime, .. } = targets[1].source() else {
                panic!()
            };
            assert_eq!(runtime.clock().sequence(), 12);
            assert_eq!(runtime.changes().pending_count(), 0);
            let CallerMmsPublicationSource::Log(log) = targets[0].source() else {
                panic!()
            };
            assert_eq!(
                (log.entries(), log.integrity_at(), log.last_now()),
                (1, Some(11), Some(10))
            );
            assert_eq!(journal.len(), 1);
        });
    });
}

#[test]
fn mixed_preflight_checks_inactive_owners_all_clocks_bounds_and_quiescent_replacement() {
    assert!(CallerMmsPublicationScheduler::new(0).is_err());
    assert!(CallerMmsPublicationScheduler::new(65).is_err());
    with_runtime(ReportClass::Unbuffered, 0, |runtime| {
        runtime.reserve(OWNER).unwrap();
        let mut log = log_control();
        let mut scheduler = CallerMmsPublicationScheduler::new(2).unwrap();
        let mut targets = [
            CallerMmsPublicationTarget::Log(&mut log),
            CallerMmsPublicationTarget::Report {
                association: REPLACEMENT,
                runtime,
            },
        ];
        assert!(matches!(
            scheduler.prepare_next(100, &mut targets),
            Err(CallerMmsPublicationScheduleError::Report {
                index: 1,
                error: CallerMmsReportRuntimeError::Owner
            })
        ));
        assert!(matches!(
            scheduler.wake_at(targets.iter().map(CallerMmsPublicationTarget::source)),
            Err(CallerMmsPublicationScheduleError::Report { index: 1, .. })
        ));
        let CallerMmsPublicationTarget::Report { association, .. } = &mut targets[1] else {
            panic!()
        };
        *association = OWNER;
        assert!(matches!(
            scheduler.prepare_next(1, &mut targets).unwrap(),
            CallerMmsPublicationWork::Log(_)
        ));
        let CallerMmsPublicationTarget::Report { runtime, .. } = &mut targets[1] else {
            panic!()
        };
        // Validate-only observation must not pin either original RCB clock at the future time.
        runtime.validate_poll(OWNER, 100).unwrap();
        runtime.enable(OWNER, 1).unwrap();
        runtime.request_general_interrogation(OWNER, 1).unwrap();
        {
            let CallerMmsPublicationWork::Snapshot(turn) =
                scheduler.prepare_next(1, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.index(), 1);
            assert_eq!(turn.work().reason(), 4);
        }
        assert!(matches!(
            scheduler.prepare_next(0, &mut targets),
            Err(CallerMmsPublicationScheduleError::Report { index: 1, .. })
        ));
        let mut narrow = CallerMmsPublicationScheduler::new(1).unwrap();
        assert!(matches!(
            narrow.prepare_next(100, &mut targets),
            Err(CallerMmsPublicationScheduleError::Configuration)
        ));
        assert!(matches!(
            narrow.prepare_next(1, &mut targets[..1]).unwrap(),
            CallerMmsPublicationWork::Log(_)
        ));
        let CallerMmsPublicationTarget::Report { runtime, .. } = &mut targets[1] else {
            panic!()
        };
        runtime.disable(OWNER, 1).unwrap();
        runtime.release(OWNER).unwrap();
        runtime.reserve(REPLACEMENT).unwrap();
        assert!(matches!(
            scheduler.prepare_next(100, &mut targets),
            Err(CallerMmsPublicationScheduleError::Report {
                error: CallerMmsReportRuntimeError::Owner,
                ..
            })
        ));
        let CallerMmsPublicationTarget::Report { association, .. } = &mut targets[1] else {
            panic!()
        };
        *association = REPLACEMENT;
        let CallerMmsPublicationTarget::Log(log) = &mut targets[0] else {
            panic!()
        };
        log.configure(1, false, log.triggers()).unwrap();
        assert!(matches!(
            scheduler.prepare_next(2, &mut targets).unwrap(),
            CallerMmsPublicationWork::Idle { wake_at: None }
        ));
        assert!(matches!(
            scheduler.prepare_next(1, &mut targets),
            Err(CallerMmsPublicationScheduleError::Clock)
        ));
    });
}

#[test]
#[allow(
    clippy::drop_non_drop,
    reason = "Explicitly abandon exclusive prepared turns to exercise fairness without publication"
)]
fn local_history_capture_and_logs_share_fairness_without_manufacturing_an_owner() {
    fixture(true, |model| {
        with_runtime(ReportClass::Buffered, 0, |runtime| {
            runtime.set_buffering(true, 0).unwrap();
            stage(runtime, model, 1, [10, 20], None).unwrap();
            assert_eq!(runtime.owner(), None);
            let mut log = log_control();
            let mut scheduler = CallerMmsPublicationScheduler::new(2).unwrap();
            assert!(matches!(
                scheduler.wake_at([CallerMmsPublicationSource::Report {
                    association: OWNER,
                    runtime
                }]),
                Err(CallerMmsPublicationScheduleError::Report {
                    error: CallerMmsReportRuntimeError::Owner,
                    ..
                })
            ));
            let mut targets = [
                CallerMmsPublicationTarget::Log(&mut log),
                CallerMmsPublicationTarget::BufferedHistory(&mut *runtime),
            ];
            assert_eq!(
                scheduler.wake_at(targets.iter().map(CallerMmsPublicationTarget::source)),
                Ok(Some(1))
            );
            let CallerMmsPublicationWork::Log(turn) =
                scheduler.prepare_next(1, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.index(), 0);
            drop(turn);
            let mut short_bytes = [0; 1];
            let mut short_slots = [CallerBrcbHistorySlot::new(&mut short_bytes)];
            let mut short = CallerBrcbReportRuntime::new(
                CallerBrcbHistory::new(&mut short_slots, 1, CallerIedReportEncodeLimits::default())
                    .unwrap(),
            );
            let mut bytes = [[0; 1024]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
            let mut history = CallerBrcbReportRuntime::new(
                CallerBrcbHistory::new(&mut slots, 11, CallerIedReportEncodeLimits::default())
                    .unwrap(),
            );
            let time = [0; 6];
            let header = CallerIedReportHeader {
                report_id: "local",
                class: ReportClass::Buffered,
                options: [0x7b, 0x80],
                sequence: Some(0),
                timestamp: Some(&time),
                data_set: Some("LD/LLN0$set"),
                buffer_overflow: Some(false),
                entry_id: None,
                configuration_revision: Some(1),
                subsequence: None,
                more_segments: false,
                member_count: 2,
            };
            let CallerMmsPublicationWork::Buffered(turn) =
                scheduler.prepare_next(1, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.index(), 1);
            assert!(
                turn.capture_history_bounded(&mut short, header, &time, &mut [0])
                    .is_err()
            );
            assert!(short.history().is_empty());
            let CallerMmsPublicationWork::Log(turn) =
                scheduler.prepare_next(1, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.index(), 0);
            drop(turn);
            let CallerMmsPublicationWork::Buffered(turn) =
                scheduler.prepare_next(1, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.work().header(header).sequence, Some(9));
            assert_eq!(
                turn.capture_history_bounded(&mut history, header, &time, &mut [0])
                    .unwrap(),
                11u64.to_be_bytes()
            );
            let CallerMmsPublicationWork::Log(turn) =
                scheduler.prepare_next(10, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(turn.index(), 0);
            drop(turn);
            let CallerMmsPublicationWork::Snapshot(turn) =
                scheduler.prepare_next(10, &mut targets).unwrap()
            else {
                panic!()
            };
            assert_eq!(
                (
                    turn.index(),
                    turn.work().reason(),
                    turn.work().header(header).sequence
                ),
                (1, 8, Some(10))
            );
            let members = members();
            let plan = CallerMmsSnapshotReportPlan {
                header,
                members: &members,
                reason: 8,
                not_before: 0,
                deadline: 0,
            };
            let mut values = [[0; 64]; 2];
            let mut values = values.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            assert_eq!(
                turn.capture_model_history(
                    model,
                    &mut history,
                    plan,
                    &time,
                    CallerMmsReadLimits::default(),
                    &mut values,
                    &mut [0]
                )
                .unwrap(),
                12u64.to_be_bytes()
            );
            assert_eq!(history.history().len(), 2);
            assert!(matches!(
                scheduler.prepare_next(9, &mut targets),
                Err(CallerMmsPublicationScheduleError::Clock)
            ));
            drop(targets);
            assert_eq!(
                (
                    runtime.owner(),
                    runtime.clock().sequence(),
                    runtime.wake_at()
                ),
                (None, 11, Some(20))
            );
            runtime.set_buffering(false, 10).unwrap();
            assert!(matches!(
                scheduler.wake_at([CallerMmsPublicationSource::BufferedHistory(runtime)]),
                Err(CallerMmsPublicationScheduleError::Report { .. })
            ));
        });
    });
}
