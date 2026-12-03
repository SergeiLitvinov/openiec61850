//! Shared change/snapshot sequence and frozen first-event BufTm windows.
use super::*;
use openiec61850_mms::journal::*;
struct Permit;
impl CallerMmsAccessPolicy for Permit {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
pub(super) fn with_write<R>(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    proposed: [i64; 2],
    apply: impl FnOnce(CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>) -> R,
) -> R {
    with_assignments(model, proposed, false, apply)
}
pub(super) fn with_assignments<R>(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    proposed: [i64; 2],
    process: bool,
    apply: impl FnOnce(CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>) -> R,
) -> R {
    let vars = NAMES.map(|name| BorrowedVariableSpecification {
        name,
        alternate_access: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(1),
        )),
    });
    let values = proposed.map(BorrowedData::Integer);
    let mut bytes = [[0; 64]; 2];
    let mut scratch = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let prepared = if process {
        model.prepare_process_update(
            BorrowedVariables::from_slice(&vars),
            BorrowedDataValues::from_slice(&values),
            CallerMmsWriteLimits::default(),
            &mut scratch,
        )
    } else {
        model.prepare_selected_authorized_write(
            BorrowedVariables::from_slice(&vars),
            BorrowedDataValues::from_slice(&values),
            CallerMmsWriteLimits::default(),
            &mut scratch,
            &mut Permit,
        )
    }
    .unwrap();
    apply(prepared)
}
pub(super) fn mappings() -> [CallerMmsReportMemberMapping<'static>; 2] {
    [0, 1].map(|index| CallerMmsReportMemberMapping {
        index,
        source: index,
        selection: Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(1),
        )),
        reference: Some(if index == 0 { "LD/a" } else { "LD/b" }),
        reason: Some(0x40),
    })
}
pub(super) fn record() -> CallerMmsJournalRecord<'static> {
    CallerMmsJournalRecord {
        entry_id: b"one",
        time: &[0, 0, 0, 1],
        time_key: 1,
        tags: &[b"a", b"b"],
    }
}
pub(super) fn accumulate(
    turn: CallerMmsPreparedReportChange<'_>,
    prepared: CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    buffer: &mut CallerMmsReportChangeBuffer<'_, '_, '_>,
    mappings: &[CallerMmsReportMemberMapping<'_>],
    journal: Option<(
        &mut CallerJournalStore<'_, '_, '_>,
        CallerMmsJournalRecord<'_>,
    )>,
) -> Result<usize, CallerMmsReportSampleError> {
    let mut bytes = [[0; 64]; 2];
    let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    turn.buffer_candidate_reports(
        prepared,
        buffer,
        CallerMmsReportChangeStaging {
            members: mappings,
            projection: CallerMmsReadLimits::default(),
            values: &mut values,
        },
        journal,
    )
}
pub(super) fn flush(
    turn: CallerMmsPreparedReportChange<'_>,
    buffer: &mut CallerMmsReportChangeBuffer<'_, '_, '_>,
    queue: &mut CallerReportOutbox<'_, '_>,
    plans: &[CallerMmsBufferedReportPlan<'_>],
    now: u64,
) -> Result<Option<CallerReportOutboxBatch>, CallerMmsReportSampleError> {
    let mut bytes = [[0; 256]; 2];
    let mut packets = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    turn.publish_buffered_reports(
        buffer,
        CallerMmsBufferedPublication {
            outbox: queue,
            plans,
            encoding: CallerIedReportEncodeLimits::default(),
            packets: &mut packets,
            inclusion: &mut [0],
            lengths: &mut [0; 2],
            now,
        },
    )
}
pub(super) fn buffer_plan<'a>(
    turn: &CallerMmsPreparedReportChange<'_>,
    header: CallerIedReportHeader<'a>,
) -> CallerMmsBufferedReportPlan<'a> {
    CallerMmsBufferedReportPlan {
        header: turn.header(header),
        first_member: 0,
        end_member: 2,
        not_before: turn.now(),
        deadline: turn.now() + 100,
    }
}
#[test]
fn changes_integrity_gi_share_one_counter_and_no_event_does_not_advance() {
    for (class, initial) in [
        (ReportClass::Unbuffered, 255),
        (ReportClass::Buffered, 65535),
    ] {
        fixture(true, |model| {
            let mut bytes = [[0; 256]; 4];
            let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
            let mut queue = CallerReportOutbox::new(&mut slots, queue_limits(4), 7, 1).unwrap();
            let mut clock =
                CallerMmsReportSampleClock::new(config(class, 0x7c, Some(10)), initial).unwrap();
            assert!(clock.prepare_changes(0).unwrap().is_none());
            clock.enable(0).unwrap();
            clock.request_general_interrogation(1).unwrap();
            with_write(model, [10, 20], |prepared| {
                let turn = clock.prepare_changes(1).unwrap().unwrap();
                let mappings = mappings();
                let plans = [CallerMmsCandidateReportPlan {
                    header: turn.header(header()),
                    members: &mappings,
                    not_before: 1,
                    deadline: 100,
                }];
                let mut values_bytes = [[0; 64]; 2];
                let mut values = values_bytes
                    .each_mut()
                    .map(|b| CallerMmsWriteBuffer::new(b));
                let mut packet = [0; 256];
                turn.publish_candidate_reports(
                    prepared,
                    CallerMmsCandidatePublication {
                        outbox: &mut queue,
                        plans: &plans,
                        projection: CallerMmsReadLimits::default(),
                        encoding: CallerIedReportEncodeLimits::default(),
                        values: &mut values,
                        packets: &mut [CallerMmsWriteBuffer::new(&mut packet)],
                        inclusion: &mut [0],
                        lengths: &mut [0],
                        now: 1,
                    },
                    None,
                )
                .unwrap();
            });
            assert_eq!(clock.sequence(), 0);
            let head = queue.front().unwrap();
            assert_eq!(decoded(head).sequence, Some(initial));
            let token = head.token;
            queue.retire(token).unwrap();
            let snapshot_members = members();
            let sample = clock.prepare(10).unwrap().unwrap();
            let plans = [plan(&sample, &snapshot_members)];
            publish(sample, model, &mut queue, &plans, 10).unwrap();
            assert_eq!(decoded(queue.front().unwrap()).sequence, Some(0));
            let token = queue.front().unwrap().token;
            queue.retire(token).unwrap();
            let sample = clock.prepare(10).unwrap().unwrap();
            let plans = [plan(&sample, &snapshot_members)];
            publish(sample, model, &mut queue, &plans, 10).unwrap();
            assert_eq!(decoded(queue.front().unwrap()).sequence, Some(1));
            with_write(model, [30, 40], |prepared| {
                let turn = clock.prepare_changes(11).unwrap().unwrap();
                assert_eq!(turn.triggers().wire_byte(), 0x7c);
                turn.publish_candidate_reports(
                    prepared,
                    CallerMmsCandidatePublication {
                        outbox: &mut queue,
                        plans: &[],
                        projection: CallerMmsReadLimits::default(),
                        encoding: CallerIedReportEncodeLimits::default(),
                        values: &mut [],
                        packets: &mut [],
                        inclusion: &mut [],
                        lengths: &mut [],
                        now: 11,
                    },
                    None,
                )
                .unwrap();
            });
            assert_eq!(clock.sequence(), 2);
            assert_eq!(clock.wake_at(), Some(20));
        });
    }
}
#[test]
fn buftm_merges_reasons_and_latest_values_without_postponing_or_advancing_sequence() {
    fixture(true, |model| {
        let mut slots_bytes = [[0; 64]; 2];
        let [a, b] = slots_bytes.each_mut();
        let mut slots = [
            CallerMmsReportChangeSlot::new(Some("LD/a"), a),
            CallerMmsReportChangeSlot::new(Some("LD/b"), b),
        ];
        let mut buffer =
            CallerMmsReportChangeBuffer::attach(&mut slots, 10, DataLimits::default(), 2).unwrap();
        let mut clock =
            CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x7c, Some(100)), 7)
                .unwrap();
        clock.enable(0).unwrap();
        let mappings = mappings();
        with_write(model, [10, 20], |prepared| {
            accumulate(
                clock.prepare_changes(1).unwrap().unwrap(),
                prepared,
                &mut buffer,
                &mappings,
                None,
            )
            .unwrap()
        });
        assert_eq!(
            (buffer.pending_count(), buffer.ready_at(), clock.sequence()),
            (2, Some(11), 7)
        );
        let mut second = mappings;
        second[0].reason = Some(0x10);
        with_write(model, [30, 40], |prepared| {
            accumulate(
                clock.prepare_changes(3).unwrap().unwrap(),
                prepared,
                &mut buffer,
                &second[..1],
                None,
            )
            .unwrap()
        });
        assert_eq!(
            (buffer.pending_count(), buffer.ready_at(), clock.sequence()),
            (2, Some(11), 7)
        );
        let (reason, bytes) = buffer.pending_member(0).unwrap();
        assert_eq!(reason, 0x50);
        assert_eq!(
            decode_data_borrowed(bytes).unwrap(),
            BorrowedData::Integer(30)
        );
        assert_eq!(
            decode_data_borrowed(buffer.pending_member(1).unwrap().1).unwrap(),
            BorrowedData::Integer(20)
        );
        let mut queue_bytes = [[0; 256]; 2];
        let mut queue_slots = queue_bytes
            .each_mut()
            .map(|b| CallerReportOutboxSlot::new(b));
        let mut queue = CallerReportOutbox::new(&mut queue_slots, queue_limits(2), 7, 1).unwrap();
        let turn = clock.prepare_changes(10).unwrap().unwrap();
        let plans = [buffer_plan(&turn, header())];
        assert!(matches!(
            flush(turn, &mut buffer, &mut queue, &plans, 10),
            Err(CallerMmsReportSampleError::Buffer(
                CallerMmsReportChangeError::NotReady
            ))
        ));
        assert_eq!(buffer.ready_at(), Some(11));
        // A due window preserves its original values and refuses a new model transaction.
        let before = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
        assert!(matches!(
            with_write(model, [50, 60], |prepared| accumulate(
                clock.prepare_changes(11).unwrap().unwrap(),
                prepared,
                &mut buffer,
                &mappings,
                None
            )),
            Err(CallerMmsReportSampleError::Buffer(
                CallerMmsReportChangeError::WindowDue
            ))
        ));
        assert_eq!(
            NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
            before
        );
        let turn = clock.prepare_changes(11).unwrap().unwrap();
        let plans = [buffer_plan(&turn, header())];
        flush(turn, &mut buffer, &mut queue, &plans, 11)
            .unwrap()
            .unwrap();
        assert_eq!(
            (buffer.pending_count(), buffer.ready_at(), clock.sequence()),
            (0, None, 8)
        );
        let report = decoded(queue.front().unwrap());
        assert_eq!(report.sequence, Some(7));
        assert_eq!(
            report
                .members()
                .map(|m| (m.reason, m.value))
                .collect::<Vec<_>>(),
            [
                (
                    Some(0x50),
                    BorrowedAccessResult::Success(BorrowedData::Integer(30))
                ),
                (
                    Some(0x40),
                    BorrowedAccessResult::Success(BorrowedData::Integer(20))
                ),
            ]
        );
        assert_eq!(clock.wake_at(), Some(100));
    });
}
#[test]
fn late_buffer_projection_capacity_reference_reason_and_journal_refusals_preserve_all_participants()
{
    for failure in 0..6 {
        fixture(true, |model| {
            let before = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
            let mut a = [0; 64];
            let mut b = [0; 64];
            let mut slots = [
                CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a),
                CallerMmsReportChangeSlot::new(
                    Some("LD/b"),
                    if failure == 0 { &mut b[..2] } else { &mut b },
                ),
            ];
            let mut buffer = CallerMmsReportChangeBuffer::attach(
                &mut slots,
                if failure == 5 { u64::MAX } else { 10 },
                DataLimits::default(),
                2,
            )
            .unwrap();
            let mut clock =
                CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x70, None), 1)
                    .unwrap();
            clock.enable(0).unwrap();
            let mut mappings = mappings();
            match failure {
                1 => mappings[1].source = 99,
                2 => mappings[1].reference = Some("wrong"),
                3 => mappings[1].reason = Some(8),
                _ => {}
            }
            let mut log_bytes = [0; 256];
            let mut log_slots = [CallerJournalRecordSlot::new(&mut log_bytes)];
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"log"),
                &mut log_slots,
                CallerJournalStoreLimits {
                    max_record_bytes: if failure == 4 { 2 } else { 256 },
                    ..Default::default()
                },
            )
            .unwrap();
            assert!(
                with_write(model, [128, 129], |prepared| accumulate(
                    clock.prepare_changes(1).unwrap().unwrap(),
                    prepared,
                    &mut buffer,
                    &mappings,
                    Some((&mut journal, record()))
                ))
                .is_err(),
                "failure {failure}"
            );
            assert!(journal.is_empty());
            assert_eq!(
                (buffer.pending_count(), buffer.ready_at(), clock.sequence()),
                (0, None, 1)
            );
            assert_eq!(
                NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                before
            );
        });
    }
}
#[test]
fn segmented_buffer_pressure_preserves_original_window_and_retries_once_then_starts_new_window() {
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
            CallerMmsReportSampleClock::new(config(ReportClass::Buffered, 0x7c, Some(100)), 65535)
                .unwrap();
        clock.enable(0).unwrap();
        let mut log_bytes = [0; 256];
        let mut log_slots = [CallerJournalRecordSlot::new(&mut log_bytes)];
        let mut journal = CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"log"),
            &mut log_slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        with_write(model, [10, 20], |prepared| {
            accumulate(
                clock.prepare_changes(1).unwrap().unwrap(),
                prepared,
                &mut buffer,
                &mappings(),
                Some((&mut journal, record())),
            )
            .unwrap()
        });
        assert_eq!(journal.len(), 1);
        let mut queue_bytes = [[0; 256]; 2];
        let mut queue_slots = queue_bytes
            .each_mut()
            .map(|b| CallerReportOutboxSlot::new(b));
        let mut queue = CallerReportOutbox::new(&mut queue_slots, queue_limits(2), 7, 1).unwrap();
        let mut raw = [0; 256];
        let size = encode_ied_report_into(
            header(),
            &[],
            &mut [0],
            CallerIedReportEncodeLimits::default(),
            &mut raw,
        )
        .unwrap();
        let token = queue
            .enqueue_encoded(&raw[..size], ReportClass::Unbuffered, 1, 1, 100)
            .unwrap();
        for attempt in 0..2 {
            let turn = clock.prepare_changes(1).unwrap().unwrap();
            let base = buffer_plan(&turn, header());
            let plans = [
                CallerMmsBufferedReportPlan {
                    header: CallerIedReportHeader {
                        options: [0x54, 0x40],
                        subsequence: Some(0),
                        more_segments: true,
                        ..base.header
                    },
                    end_member: 1,
                    ..base
                },
                CallerMmsBufferedReportPlan {
                    header: CallerIedReportHeader {
                        options: [0x54, 0x40],
                        subsequence: Some(1),
                        ..base.header
                    },
                    first_member: 1,
                    ..base
                },
            ];
            let result = flush(turn, &mut buffer, &mut queue, &plans, 1);
            if attempt == 0 {
                assert!(result.is_err());
                assert_eq!(clock.sequence(), 65535);
                assert_eq!((buffer.pending_count(), buffer.ready_at()), (2, Some(1)));
                assert_eq!(queue.front().unwrap().token, token);
                queue.retire(token).unwrap();
            } else {
                let receipt = result.unwrap().unwrap();
                assert_eq!((receipt.first.serial, receipt.last.serial), (2, 3));
            }
        }
        assert_eq!(clock.sequence(), 0);
        assert_eq!(buffer.pending_count(), 0);
        assert_eq!(journal.len(), 1);
        for i in 0..2 {
            let head = queue.front().unwrap();
            let report = decoded(head);
            assert_eq!(report.sequence, Some(65535));
            assert_eq!(report.subsequence, Some(i));
            assert_eq!(report.members().next().unwrap().index, usize::from(i));
            queue.retire(head.token).unwrap();
        }
        with_write(model, [30, 40], |prepared| {
            accumulate(
                clock.prepare_changes(2).unwrap().unwrap(),
                prepared,
                &mut buffer,
                &mappings()[1..],
                None,
            )
            .unwrap()
        });
        assert_eq!(buffer.ready_at(), Some(2));
        assert_eq!(buffer.pending_count(), 1);
        let turn = clock.prepare_changes(2).unwrap().unwrap();
        let plans = [buffer_plan(&turn, header())];
        flush(turn, &mut buffer, &mut queue, &plans, 2).unwrap();
        let report = decoded(queue.front().unwrap());
        assert_eq!(report.sequence, Some(0));
        assert_eq!(report.members().next().unwrap().index, 1);
    });
}
#[test]
fn buffered_plan_partition_metadata_reasons_and_clear_clock_are_checked_before_admission() {
    for failure in 0..9 {
        fixture(true, |model| {
            let mut a = [0; 64];
            let mut b = [0; 64];
            let mut slots = [
                CallerMmsReportChangeSlot::new(Some("LD/a"), &mut a),
                CallerMmsReportChangeSlot::new(Some("LD/b"), &mut b),
            ];
            let mut buffer =
                CallerMmsReportChangeBuffer::attach(&mut slots, 1, DataLimits::default(), 2)
                    .unwrap();
            let mut clock =
                CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x70, None), 10)
                    .unwrap();
            clock.enable(0).unwrap();
            with_write(model, [10, 20], |prepared| {
                accumulate(
                    clock.prepare_changes(1).unwrap().unwrap(),
                    prepared,
                    &mut buffer,
                    &mappings(),
                    None,
                )
                .unwrap()
            });
            let retained = buffer.pending_member(0).unwrap().1.to_vec();
            let mut bytes = [[0; 256]; 2];
            let mut queue_slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
            let mut queue =
                CallerReportOutbox::new(&mut queue_slots, queue_limits(2), 7, 1).unwrap();
            let turn = clock.prepare_changes(2).unwrap().unwrap();
            let base = buffer_plan(&turn, header());
            let mut plans = [
                CallerMmsBufferedReportPlan {
                    header: CallerIedReportHeader {
                        options: [0x54, 0x40],
                        subsequence: Some(0),
                        more_segments: true,
                        ..base.header
                    },
                    end_member: 1,
                    ..base
                },
                CallerMmsBufferedReportPlan {
                    header: CallerIedReportHeader {
                        options: [0x54, 0x40],
                        subsequence: Some(1),
                        ..base.header
                    },
                    first_member: 1,
                    ..base
                },
            ];
            match failure {
                0 => plans[1].first_member = 0,
                1 => plans[1].end_member = 3,
                2 => plans[1].header.sequence = Some(11),
                3 => plans[1].header.report_id = "other",
                4 => plans[1].header.more_segments = true,
                5 => plans[1].header.member_count = 3,
                6 => plans[1].deadline = 3,
                7 => plans[0].header.sequence = Some(11),
                _ => plans[1].header.subsequence = Some(2),
            }
            assert!(flush(turn, &mut buffer, &mut queue, &plans, 2).is_err());
            assert_eq!(clock.sequence(), 10);
            assert_eq!((buffer.pending_count(), buffer.ready_at()), (2, Some(2)));
            assert_eq!(buffer.pending_member(0).unwrap().1, retained);
            assert!(queue.is_empty());
            assert_eq!(
                buffer.clear(0),
                Err(CallerMmsReportChangeError::ClockRegression)
            );
            buffer.clear(2).unwrap();
            assert_eq!((buffer.pending_count(), buffer.ready_at()), (0, None));
            let turn = clock.prepare_changes(2).unwrap().unwrap();
            assert_eq!(flush(turn, &mut buffer, &mut queue, &[], 2).unwrap(), None);
            assert_eq!(clock.sequence(), 10);
        });
    }
}
#[test]
fn immediate_changes_refuse_disabled_reasons_overlap_and_wrong_time_without_mutating_model() {
    for failure in 0..6 {
        fixture(true, |model| {
            let before = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
            let mut bytes = [[0; 256]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
            let mut queue = CallerReportOutbox::new(&mut slots, queue_limits(2), 7, 1).unwrap();
            let mut clock =
                CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x40, None), 8)
                    .unwrap();
            clock.enable(0).unwrap();
            let mut mappings = mappings();
            match failure {
                0 => mappings[1].reason = Some(0x10),
                1 => mappings[1].reason = None,
                2 => mappings[1].index = 0,
                3 => mappings[1].index = 2,
                _ => {}
            }
            let result = with_write(model, [10, 20], |prepared| {
                let turn = clock.prepare_changes(1).unwrap().unwrap();
                let mut header = turn.header(header());
                if failure == 4 {
                    header.sequence = Some(9);
                }
                let plans = [CallerMmsCandidateReportPlan {
                    header,
                    members: &mappings,
                    not_before: 1,
                    deadline: 100,
                }];
                let mut values_bytes = [[0; 64]; 2];
                let mut values = values_bytes
                    .each_mut()
                    .map(|b| CallerMmsWriteBuffer::new(b));
                let mut packet = [0; 256];
                turn.publish_candidate_reports(
                    prepared,
                    CallerMmsCandidatePublication {
                        outbox: &mut queue,
                        plans: &plans,
                        projection: CallerMmsReadLimits::default(),
                        encoding: CallerIedReportEncodeLimits::default(),
                        values: &mut values,
                        packets: &mut [CallerMmsWriteBuffer::new(&mut packet)],
                        inclusion: &mut [0],
                        lengths: &mut [0],
                        now: if failure == 5 { 2 } else { 1 },
                    },
                    None,
                )
            });
            assert!(matches!(result, Err(CallerMmsReportSampleError::Plan(_))));
            assert_eq!(
                NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                before
            );
            assert_eq!(clock.sequence(), 8);
            assert!(queue.is_empty());
        });
    }
}
