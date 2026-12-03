//! Shared completed-stream rules over independent caller storage; queued for combined verification.
use openiec61850_mms::{
    BitString,
    caller_ied::report::*,
    data::BorrowedData,
    variable_access::{information_report::*, *},
};
fn limits() -> CallerReportAssemblyLimits {
    CallerReportAssemblyLimits {
        envelope: InformationReportLimits {
            max_pdu_size: 256,
            ..InformationReportLimits::default()
        },
        max_segments: 2,
        max_segment_bytes: 256,
        max_total_bytes: 512,
        max_members: 2,
    }
}
fn segment(
    output: &mut [u8],
    sequence: u16,
    revision: u32,
    subsequence: u16,
    more: bool,
    overflow: bool,
) -> usize {
    let ok = BorrowedAccessResult::Success;
    let inclusion = [if subsequence == 0 { 0x80 } else { 0x40 }];
    let fields = [
        ok(BorrowedData::VisibleString(b"events")),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x4a, 0xc0],
        })),
        ok(BorrowedData::Unsigned(u64::from(sequence))),
        ok(BorrowedData::VisibleString(b"LD0/LLN0$events")),
        ok(BorrowedData::Boolean(overflow)),
        ok(BorrowedData::Unsigned(u64::from(revision))),
        ok(BorrowedData::Unsigned(u64::from(subsequence))),
        ok(BorrowedData::Boolean(more)),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &inclusion,
        })),
        ok(BorrowedData::Boolean(true)),
    ];
    encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(&fields),
        },
        InformationReportLimits::default(),
        output,
    )
    .unwrap()
}
#[test]
fn complete_stream_tracks_wrap_gaps_overflow_revision_and_explicit_reconnect_reset() {
    for (class, initial) in [
        (ReportClass::Unbuffered, 255),
        (ReportClass::Buffered, 65535),
    ] {
        let mut id = [0xa5; 129];
        let mut set = [0xa5; 129];
        let mut tracker = CallerReportTracker::new(&mut id, &mut set).unwrap();
        let mut storage = [[0xa5; 256]; 2];
        let mut slots = storage
            .each_mut()
            .map(|bytes| CallerReportSegmentSlot::new(bytes));
        let mut indices = [CallerReportMemberSlot::EMPTY; 2];
        let mut assembler =
            CallerReportAssembler::new(&mut slots, &mut indices, class, limits()).unwrap();
        let mut wire = [0u8; 256];
        for (sequence, revision, overflow, expected) in [
            (initial, 1, false, ReportContinuity::Initial),
            (0, 1, false, ReportContinuity::Continuous),
            (0, 1, false, ReportContinuity::Resynchronize),
            (1, 1, false, ReportContinuity::Continuous),
            (3, 1, false, ReportContinuity::Resynchronize),
            (4, 2, false, ReportContinuity::Resynchronize),
            (5, 2, true, ReportContinuity::Resynchronize),
            (6, 2, false, ReportContinuity::Continuous),
        ] {
            let baseline = tracker.has_baseline();
            let length = segment(&mut wire, sequence, revision, 0, true, overflow);
            assert_eq!(
                assembler.push(&wire[..length]).unwrap(),
                CallerReportAssemblyState::Partial
            );
            assert!(assembler.complete().is_none());
            assert_eq!(tracker.has_baseline(), baseline);
            let length = segment(&mut wire, sequence, revision, 1, false, overflow);
            assert_eq!(
                assembler.push(&wire[..length]).unwrap(),
                CallerReportAssemblyState::Complete
            );
            assert_eq!(
                tracker.observe(assembler.complete().unwrap()).unwrap(),
                expected
            );
            assembler.reset();
            wire.fill(0xa5);
        }
        tracker.reset();
        assert!(!tracker.has_baseline());
        let length = segment(&mut wire, 7, 2, 0, false, false);
        assembler.push(&wire[..length]).unwrap();
        assert_eq!(
            tracker.observe(assembler.complete().unwrap()).unwrap(),
            ReportContinuity::Initial
        );
        let (id, set) = tracker.into_storage();
        assert_eq!(&id[..6], b"events");
        assert_eq!(&set[..b"LD0/LLN0$events".len()], b"LD0/LLN0$events");
    }
}
#[test]
fn identity_admission_requires_full_capacity_without_touching_dirty_storage() {
    let mut short = [0xa5; 128];
    let mut full = [0x5a; 129];
    assert!(matches!(
        CallerReportTracker::new(&mut short, &mut full),
        Err(ReportError::Limit)
    ));
    assert_eq!(short, [0xa5; 128]);
    assert_eq!(full, [0x5a; 129]);
}

#[test]
fn bound_stream_routes_epochs_and_metadata_without_losing_partial_or_complete_publication() {
    let mut storage = [[0xa5; 256]; 2];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerReportSegmentSlot::new(bytes));
    let mut indices = [CallerReportMemberSlot::EMPTY; 2];
    let assembler =
        CallerReportAssembler::new(&mut slots, &mut indices, ReportClass::Unbuffered, limits())
            .unwrap();
    let mut id = [0xa5; 129];
    let mut set = [0xa5; 129];
    let tracker = CallerReportTracker::new(&mut id, &mut set).unwrap();
    let binding = CallerReportBinding {
        report_id: "events",
        data_set: Some("LD0/LLN0$events"),
        configuration_revision: Some(1),
        member_count: Some(2),
    };
    let mut stream = CallerReportStream::new(assembler, tracker, binding, 10).unwrap();
    let mut wire = [0u8; 256];
    let length = segment(&mut wire, 255, 1, 0, true, false);
    assert_eq!(
        stream.push_for(9, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(stream.state(), CallerReportAssemblyState::Empty);
    assert_eq!(
        stream.push_for(10, &wire[..length]).unwrap(),
        CallerReportDelivery::Partial
    );
    let usage = stream.usage();
    let length = segment(&mut wire, 255, 2, 1, false, false);
    assert_eq!(
        stream.push_for(10, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(stream.usage(), usage);
    let length = segment(&mut wire, 255, 1, 1, false, false);
    assert_eq!(
        stream.push_for(10, &wire[..length]).unwrap(),
        CallerReportDelivery::Complete(ReportContinuity::Initial)
    );
    assert!(!stream.discard_partial());
    let completed = stream.usage();
    assert_eq!(
        stream.push_for(10, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(stream.usage(), completed);
    assert!(
        stream
            .reset_for(
                CallerReportBinding {
                    report_id: "",
                    ..binding
                },
                11
            )
            .is_err()
    );
    assert_eq!(stream.epoch(), 10);
    assert!(stream.complete().is_some());
    stream.release();
    let length = segment(&mut wire, 0, 1, 0, false, false);
    assert_eq!(
        stream.push_for(10, &wire[..length]).unwrap(),
        CallerReportDelivery::Complete(ReportContinuity::Continuous)
    );
    stream.reset_for(binding, 11).unwrap();
    assert_eq!(
        stream.push_for(10, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(
        stream.push_for(11, &wire[..length]).unwrap(),
        CallerReportDelivery::Complete(ReportContinuity::Initial)
    );
}
#[test]
fn cancelled_or_malformed_partial_stream_keeps_completed_continuity_baseline() {
    let mut storage = [[0xa5; 256]; 2];
    let mut slots = storage
        .each_mut()
        .map(|bytes| CallerReportSegmentSlot::new(bytes));
    let mut indices = [CallerReportMemberSlot::EMPTY; 2];
    let assembler =
        CallerReportAssembler::new(&mut slots, &mut indices, ReportClass::Unbuffered, limits())
            .unwrap();
    let mut id = [0xa5; 129];
    let mut set = [0xa5; 129];
    let tracker = CallerReportTracker::new(&mut id, &mut set).unwrap();
    let binding = CallerReportBinding {
        report_id: "events",
        data_set: None,
        configuration_revision: None,
        member_count: None,
    };
    let mut stream = CallerReportStream::new(assembler, tracker, binding, 1).unwrap();
    let mut wire = [0u8; 256];
    let length = segment(&mut wire, 10, 1, 0, false, false);
    stream.push_for(1, &wire[..length]).unwrap();
    stream.release();
    let length = segment(&mut wire, 11, 1, 0, true, false);
    stream.push_for(1, &wire[..length]).unwrap();
    assert!(stream.discard_partial());
    assert!(!stream.discard_partial());
    stream.push_for(1, &wire[..length]).unwrap();
    assert!(stream.push_for(1, &[0xff]).is_err());
    assert_eq!(stream.state(), CallerReportAssemblyState::Empty);
    let length = segment(&mut wire, 11, 1, 0, false, false);
    assert_eq!(
        stream.push_for(1, &wire[..length]).unwrap(),
        CallerReportDelivery::Complete(ReportContinuity::Continuous)
    );
}

#[test]
fn caller_queue_preserves_full_fifo_and_retries_retained_pdu_after_release() {
    let mut memory = [[[0xa5; 256]; 2]; 2];
    let [mut first, mut second] = memory.each_mut().map(|region| {
        region
            .each_mut()
            .map(|bytes| CallerReportSegmentSlot::new(bytes))
    });
    let mut indices = [[CallerReportMemberSlot::EMPTY; 2]; 2];
    let (a, b) = indices.split_at_mut(1);
    let mut slots = [
        CallerReportQueueSlot::new(
            CallerReportAssembler::new(&mut first, &mut a[0], ReportClass::Unbuffered, limits())
                .unwrap(),
        ),
        CallerReportQueueSlot::new(
            CallerReportAssembler::new(&mut second, &mut b[0], ReportClass::Unbuffered, limits())
                .unwrap(),
        ),
    ];
    let mut id = [0xa5; 129];
    let mut set = [0xa5; 129];
    let tracker = CallerReportTracker::new(&mut id, &mut set).unwrap();
    let binding = CallerReportBinding {
        report_id: "events",
        data_set: None,
        configuration_revision: None,
        member_count: Some(2),
    };
    let mut queue = CallerReportQueue::new(&mut slots, 2, tracker, binding, 7, 1024).unwrap();
    let mut wire = [0u8; 256];
    for (sequence, expected) in [
        (255, ReportContinuity::Initial),
        (0, ReportContinuity::Continuous),
    ] {
        let length = segment(&mut wire, sequence, 1, 0, false, false);
        assert_eq!(
            queue.push_for(7, &wire[..length]).unwrap(),
            CallerReportDelivery::Complete(expected)
        );
    }
    assert_eq!(queue.len(), 2);
    assert_eq!(queue.capacity(), 2);
    let usage = queue.retained_bytes();
    let length = segment(&mut wire, 1, 1, 0, false, false);
    assert_eq!(queue.push_for(7, &wire[..length]), Err(ReportError::Limit));
    assert_eq!(queue.retained_bytes(), usage);
    assert_eq!(queue.front().unwrap().0, ReportContinuity::Initial);
    assert_eq!(
        queue.front().unwrap().1.segment(0).unwrap().sequence,
        Some(255)
    );
    assert!(queue.pop_front());
    assert_eq!(
        queue.push_for(7, &wire[..length]).unwrap(),
        CallerReportDelivery::Complete(ReportContinuity::Continuous)
    );
    assert_eq!(
        queue.front().unwrap().1.segment(0).unwrap().sequence,
        Some(0)
    );
    assert!(queue.pop_front());
    assert_eq!(
        queue.front().unwrap().1.segment(0).unwrap().sequence,
        Some(1)
    );
    assert!(queue.pop_front());
    assert!(!queue.pop_front());
    assert!(queue.is_empty());
    assert_eq!(queue.retained_bytes(), 0);
}
#[test]
fn caller_queue_partial_cancellation_and_epoch_reset_preserve_published_deliveries() {
    let mut memory = [[[0xa5; 256]; 2]; 2];
    let [mut first, mut second] = memory.each_mut().map(|region| {
        region
            .each_mut()
            .map(|bytes| CallerReportSegmentSlot::new(bytes))
    });
    let mut indices = [[CallerReportMemberSlot::EMPTY; 2]; 2];
    let (a, b) = indices.split_at_mut(1);
    let mut slots = [
        CallerReportQueueSlot::new(
            CallerReportAssembler::new(&mut first, &mut a[0], ReportClass::Unbuffered, limits())
                .unwrap(),
        ),
        CallerReportQueueSlot::new(
            CallerReportAssembler::new(&mut second, &mut b[0], ReportClass::Unbuffered, limits())
                .unwrap(),
        ),
    ];
    let mut id = [0xa5; 129];
    let mut set = [0xa5; 129];
    let tracker = CallerReportTracker::new(&mut id, &mut set).unwrap();
    let binding = CallerReportBinding {
        report_id: "events",
        data_set: None,
        configuration_revision: Some(1),
        member_count: Some(2),
    };
    let mut queue = CallerReportQueue::new(&mut slots, 2, tracker, binding, 7, 512).unwrap();
    let mut wire = [0u8; 256];
    let length = segment(&mut wire, 255, 1, 0, false, false);
    queue.push_for(7, &wire[..length]).unwrap();
    let complete_bytes = queue.retained_bytes();
    let length = segment(&mut wire, 0, 1, 0, true, false);
    assert_eq!(
        queue.push_for(7, &wire[..length]).unwrap(),
        CallerReportDelivery::Partial
    );
    assert_eq!(queue.len(), 1);
    let partial_bytes = queue.retained_bytes();
    assert_eq!(
        queue.push_for(6, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(queue.retained_bytes(), partial_bytes);
    let length = segment(&mut wire, 0, 2, 1, false, false);
    assert_eq!(
        queue.push_for(7, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(queue.retained_bytes(), partial_bytes);
    assert!(queue.push_for(7, &[0xff]).is_err());
    assert_eq!(queue.retained_bytes(), complete_bytes);
    assert_eq!(queue.len(), 1);
    let length = segment(&mut wire, 0, 1, 0, true, false);
    queue.push_for(7, &wire[..length]).unwrap();
    assert!(queue.pop_front()); // Partial tail survives ring head advancement.
    let length = segment(&mut wire, 0, 1, 1, false, false);
    assert_eq!(
        queue.push_for(7, &wire[..length]).unwrap(),
        CallerReportDelivery::Complete(ReportContinuity::Continuous)
    );
    assert_eq!(queue.len(), 1);
    assert!(
        queue
            .reset_for(
                CallerReportBinding {
                    report_id: "",
                    ..binding
                },
                8
            )
            .is_err()
    );
    assert_eq!(queue.epoch(), 7);
    assert_eq!(queue.len(), 1);
    queue.reset_for(binding, 8).unwrap();
    assert!(queue.is_empty());
    assert_eq!(queue.retained_bytes(), 0);
    let length = segment(&mut wire, 10, 1, 0, false, false);
    assert_eq!(
        queue.push_for(7, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(
        queue.push_for(8, &wire[..length]).unwrap(),
        CallerReportDelivery::Complete(ReportContinuity::Initial)
    );
}

fn route_segment(
    output: &mut [u8],
    other: bool,
    sequence: u16,
    subsequence: u16,
    more: bool,
) -> usize {
    let length = segment(output, sequence, 1, subsequence, more, false);
    if other {
        let id = output[..length]
            .windows(6)
            .position(|bytes| bytes == b"events")
            .unwrap();
        output[id..id + 6].copy_from_slice(b"other1");
    }
    length
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the complete atomic scenario and its ordering checks together"
)]
fn router_isolates_mixed_classes_partial_failures_pressure_and_round_robin_delivery() {
    let mut memory = [[[0xa5; 256]; 2]; 2];
    let [mut first, mut second] = memory.each_mut().map(|region| {
        region
            .each_mut()
            .map(|bytes| CallerReportSegmentSlot::new(bytes))
    });
    let mut indices = [[CallerReportMemberSlot::EMPTY; 2]; 2];
    let (a, b) = indices.split_at_mut(1);
    let mut first_slots = [CallerReportQueueSlot::new(
        CallerReportAssembler::new(&mut first, &mut a[0], ReportClass::Unbuffered, limits())
            .unwrap(),
    )];
    let mut second_slots = [CallerReportQueueSlot::new(
        CallerReportAssembler::new(&mut second, &mut b[0], ReportClass::Buffered, limits())
            .unwrap(),
    )];
    let mut id0 = [0xa5; 129];
    let mut set0 = [0xa5; 129];
    let mut id1 = [0xa5; 129];
    let mut set1 = [0xa5; 129];
    let binding = CallerReportBinding {
        report_id: "events",
        data_set: None,
        configuration_revision: Some(1),
        member_count: Some(2),
    };
    let other = CallerReportBinding {
        report_id: "other1",
        ..binding
    };
    let mut queues = [
        CallerReportQueue::new(
            &mut first_slots,
            1,
            CallerReportTracker::new(&mut id0, &mut set0).unwrap(),
            binding,
            7,
            512,
        )
        .unwrap(),
        CallerReportQueue::new(
            &mut second_slots,
            1,
            CallerReportTracker::new(&mut id1, &mut set1).unwrap(),
            other,
            7,
            512,
        )
        .unwrap(),
    ];
    let mut router = CallerReportRouter::new(&mut queues, 2, 7).unwrap();
    let mut wire = [0u8; 256];
    let length = route_segment(&mut wire, false, 255, 0, true);
    assert_eq!(
        router.push_for(7, &wire[..length]).unwrap(),
        CallerReportRoute {
            stream: 0,
            delivery: CallerReportDelivery::Partial
        }
    );
    let partial = router.queue(0).unwrap().retained_bytes();
    let length = route_segment(&mut wire, true, 65535, 0, false);
    assert_eq!(
        router.push_for(7, &wire[..length]).unwrap(),
        CallerReportRoute {
            stream: 1,
            delivery: CallerReportDelivery::Complete(ReportContinuity::Initial)
        }
    );
    assert_eq!(router.next_ready(), Some(1));
    assert!(router.push_for(7, &[0xff]).is_err());
    assert_eq!(router.queue(0).unwrap().retained_bytes(), partial);
    let length = route_segment(&mut wire, false, 255, 0, true);
    let options = wire[..length]
        .windows(5)
        .position(|bytes| bytes == [0x84, 3, 6, 0x4a, 0xc0])
        .unwrap();
    wire[options + 3] |= 0x80;
    assert_eq!(
        router.push_for(7, &wire[..length]),
        Err(ReportError::Malformed)
    );
    assert_eq!(router.queue(0).unwrap().retained_bytes(), 0);
    assert_eq!(router.queue(1).unwrap().len(), 1);
    for subsequence in [0, 1] {
        let length = route_segment(&mut wire, false, 255, subsequence, subsequence == 0);
        router.push_for(7, &wire[..length]).unwrap();
    }
    assert_eq!(router.next_ready(), Some(0));
    assert_eq!(router.next_ready(), Some(1));
    let length = route_segment(&mut wire, false, 0, 0, false);
    assert_eq!(router.push_for(7, &wire[..length]), Err(ReportError::Limit));
    assert_eq!(
        router
            .queue(1)
            .unwrap()
            .front()
            .unwrap()
            .1
            .segment(0)
            .unwrap()
            .sequence,
        Some(65535)
    );
    assert!(router.queue_mut(0).unwrap().pop_front());
    assert_eq!(
        router.push_for(7, &wire[..length]).unwrap().delivery,
        CallerReportDelivery::Complete(ReportContinuity::Continuous)
    );
    let id = wire[..length]
        .windows(6)
        .position(|bytes| bytes == b"events")
        .unwrap();
    wire[id..id + 6].copy_from_slice(b"unused");
    assert_eq!(
        router.push_for(7, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(router.queue(0).unwrap().len(), 1);
    assert_eq!(router.queue(1).unwrap().len(), 1);
    router.queue_mut(1).unwrap().reset_for(binding, 7).unwrap(); // Duplicate RptID table.
    assert_eq!(router.reset_epoch(9), Err(ReportError::Discontinuity));
    assert_eq!(router.epoch(), 7);
    assert_eq!(router.queue(0).unwrap().len(), 1);
    assert_eq!(router.queue(1).unwrap().epoch(), 7);
    let length = route_segment(&mut wire, false, 1, 0, false);
    assert_eq!(
        router.push_for(7, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(router.queue(0).unwrap().len(), 1);
    router.queue_mut(1).unwrap().reset_for(other, 8).unwrap();
    assert_eq!(router.reset_epoch(9), Err(ReportError::Discontinuity));
    assert_eq!(router.epoch(), 7);
    assert_eq!(router.queue(0).unwrap().epoch(), 7);
    assert_eq!(router.queue(0).unwrap().len(), 1);
    assert_eq!(
        router.push_for(7, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    let queues = router.into_queues();
    queues[0].reset_for(binding, 8).unwrap();
    let mut router = CallerReportRouter::new(queues, 2, 8).unwrap();
    assert_eq!(
        router.push_for(7, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(
        router.push_for(8, &wire[..length]).unwrap().delivery,
        CallerReportDelivery::Complete(ReportContinuity::Initial)
    );
    router.reset_epoch(9).unwrap();
    assert_eq!(router.epoch(), 9);
    for i in 0..2 {
        assert_eq!(router.queue(i).unwrap().epoch(), 9);
        assert!(router.queue(i).unwrap().is_empty());
        assert_eq!(router.queue(i).unwrap().retained_bytes(), 0);
    }
    assert_eq!(router.next_ready(), None);
    assert_eq!(
        router.push_for(8, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(
        router.push_for(9, &wire[..length]).unwrap().delivery,
        CallerReportDelivery::Complete(ReportContinuity::Initial)
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Exercise two original queues and atomic deadline recovery together"
)]
fn timed_router_expires_only_partial_tails_and_preserves_fairness_and_continuity() {
    let mut memory = [[[0xa5; 256]; 2]; 2];
    let [mut first, mut second] = memory.each_mut().map(|region| {
        region
            .each_mut()
            .map(|bytes| CallerReportSegmentSlot::new(bytes))
    });
    let mut indices = [[CallerReportMemberSlot::EMPTY; 2]; 2];
    let (a, b) = indices.split_at_mut(1);
    let mut first_slots = [CallerReportQueueSlot::new(
        CallerReportAssembler::new(&mut first, &mut a[0], ReportClass::Unbuffered, limits())
            .unwrap(),
    )];
    let mut second_slots = [CallerReportQueueSlot::new(
        CallerReportAssembler::new(&mut second, &mut b[0], ReportClass::Buffered, limits())
            .unwrap(),
    )];
    let mut id0 = [0xa5; 129];
    let mut set0 = [0xa5; 129];
    let mut id1 = [0xa5; 129];
    let mut set1 = [0xa5; 129];
    let binding = CallerReportBinding {
        report_id: "events",
        data_set: None,
        configuration_revision: Some(1),
        member_count: Some(2),
    };
    let other = CallerReportBinding {
        report_id: "other1",
        ..binding
    };
    let mut queues = [
        CallerReportQueue::new(
            &mut first_slots,
            1,
            CallerReportTracker::new(&mut id0, &mut set0).unwrap(),
            binding,
            7,
            512,
        )
        .unwrap(),
        CallerReportQueue::new(
            &mut second_slots,
            1,
            CallerReportTracker::new(&mut id1, &mut set1).unwrap(),
            other,
            7,
            512,
        )
        .unwrap(),
    ];
    let mut router = CallerReportRouter::new(&mut queues, 2, 7).unwrap();
    let mut wire = [0u8; 256];

    let length = route_segment(&mut wire, false, 10, 0, true);
    assert_eq!(
        router
            .push_with_deadline(7, &wire[..length], 10, 20)
            .unwrap()
            .delivery,
        CallerReportDelivery::Partial
    );
    let partial_bytes = router.queue(0).unwrap().retained_bytes();
    assert_eq!(router.queue(0).unwrap().partial_deadline(), Some(20));
    assert_eq!(
        router.push_for(7, &wire[..length]),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(
        router.push_with_deadline(7, &wire[..length], 9, 20),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(
        router.push_with_deadline(7, &wire[..length], 12, 30),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(router.queue(0).unwrap().retained_bytes(), partial_bytes);
    let length = route_segment(&mut wire, true, 1000, 0, true);
    router
        .push_with_deadline(7, &wire[..length], 15, 40)
        .unwrap();
    let other_bytes = router.queue(1).unwrap().retained_bytes();
    assert!(router.push_with_deadline(7, &[0xff], 100, 200).is_err());
    let length = route_segment(&mut wire, true, 1000, 1, false);
    let id = wire[..length]
        .windows(6)
        .position(|bytes| bytes == b"other1")
        .unwrap();
    wire[id..id + 6].copy_from_slice(b"unused");
    assert_eq!(
        router.push_with_deadline(7, &wire[..length], 100, 200),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(router.queue(0).unwrap().partial_deadline(), Some(20));
    assert_eq!(router.queue(1).unwrap().partial_deadline(), Some(40));
    // Validate every clock before a sweep: queue 0 must not expire when queue 1 regresses.
    router.queue_mut(1).unwrap().expire_partial(25).unwrap();
    assert_eq!(router.expire_partials(20), Err(ReportError::Discontinuity));
    assert_eq!(router.queue(0).unwrap().retained_bytes(), partial_bytes);
    assert_eq!(router.expire_partials(25), Ok(1));
    assert_eq!(router.queue(0).unwrap().retained_bytes(), 0);
    assert_eq!(router.queue(1).unwrap().retained_bytes(), other_bytes);
    assert_eq!(router.queue(1).unwrap().partial_deadline(), Some(40));
    // The original deadline is not refreshed by a subsequent segment.
    let length = route_segment(&mut wire, true, 1000, 1, false);
    assert_eq!(
        router
            .push_with_deadline(7, &wire[..length], 39, 40)
            .unwrap()
            .delivery,
        CallerReportDelivery::Complete(ReportContinuity::Initial)
    );
    assert_eq!(router.queue(1).unwrap().partial_deadline(), None);
    let completed_bytes = router.queue(1).unwrap().retained_bytes();
    assert_eq!(router.expire_partials(40), Ok(0));
    assert_eq!(router.queue(1).unwrap().retained_bytes(), completed_bytes);
    assert_eq!(router.next_ready(), Some(1));
    let length = route_segment(&mut wire, false, 11, 0, false);
    router
        .push_with_deadline(7, &wire[..length], 40, 50)
        .unwrap();
    assert_eq!(router.next_ready(), Some(0));
    assert_eq!(router.next_ready(), Some(1));
    assert_eq!(
        router.push_with_deadline(7, &wire[..length], 41, 50),
        Err(ReportError::Limit)
    );
    assert_eq!(router.queue(0).unwrap().partial_deadline(), None);
    assert!(router.queue_mut(0).unwrap().pop_front());
    let length = route_segment(&mut wire, false, 12, 0, true);
    router
        .push_with_deadline(7, &wire[..length], 41, 50)
        .unwrap();
    let length = route_segment(&mut wire, false, 12, 1, false);
    assert_eq!(
        router.push_with_deadline(7, &wire[..length], 50, 50),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(router.queue(0).unwrap().retained_bytes(), 0);
    assert_eq!(router.queue(1).unwrap().len(), 1);
    let length = route_segment(&mut wire, false, 13, 0, false);
    assert_eq!(
        router
            .push_with_deadline(7, &wire[..length], 51, 60)
            .unwrap()
            .delivery,
        CallerReportDelivery::Complete(ReportContinuity::Resynchronize)
    );
    assert_eq!(router.expire_partials(60), Ok(0));
    router.reset_epoch(8).unwrap();
    assert_eq!(router.expire_partials(0), Ok(0));
    assert_eq!(router.next_ready(), None);
    // Both deadlines mature together. Refill stream zero before the next poll:
    // the older pending recovery in stream one must get its turn.
    for buffered in [false, true] {
        let n = route_segment(&mut wire, buffered, 1, 0, true);
        router.push_with_deadline(8, &wire[..n], 1, 5).unwrap();
    }
    assert_eq!(router.expire_next_partial(4), Ok(None));
    assert_eq!(router.expire_next_partial(5), Ok(Some(0)));
    let n = route_segment(&mut wire, false, 2, 0, true);
    router.push_with_deadline(8, &wire[..n], 5, 6).unwrap();
    assert_eq!(
        router.expire_next_partial(4),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(router.queue(1).unwrap().partial_deadline(), Some(5));
    assert_eq!(router.expire_next_partial(6), Ok(Some(1)));
    assert_eq!(router.expire_next_partial(6), Ok(Some(0)));
    assert_eq!(router.expire_next_partial(6), Ok(None));
    for buffered in [false, true] {
        let n = route_segment(&mut wire, buffered, 3, 0, false);
        assert_eq!(
            router.push_with_deadline(8, &wire[..n], 5, 10),
            Err(ReportError::Discontinuity)
        );
        router.push_with_deadline(8, &wire[..n], 6, 10).unwrap();
    }
    // Recovery would start from stream one. Completed delivery still starts from zero.
    assert_eq!(router.next_ready(), Some(0));
    assert_eq!(router.next_ready(), Some(1));
}

#[test]
fn timed_queue_sweep_keeps_fifo_head_and_ring_tail_accounting() {
    let mut memory = [[[0xa5; 256]; 2]; 2];
    let [mut first, mut second] = memory.each_mut().map(|region| {
        region
            .each_mut()
            .map(|bytes| CallerReportSegmentSlot::new(bytes))
    });
    let mut indices = [[CallerReportMemberSlot::EMPTY; 2]; 2];
    let (a, b) = indices.split_at_mut(1);
    let mut slots = [
        CallerReportQueueSlot::new(
            CallerReportAssembler::new(&mut first, &mut a[0], ReportClass::Unbuffered, limits())
                .unwrap(),
        ),
        CallerReportQueueSlot::new(
            CallerReportAssembler::new(&mut second, &mut b[0], ReportClass::Unbuffered, limits())
                .unwrap(),
        ),
    ];
    let mut id = [0xa5; 129];
    let mut set = [0xa5; 129];
    let tracker = CallerReportTracker::new(&mut id, &mut set).unwrap();
    let binding = CallerReportBinding {
        report_id: "events",
        data_set: None,
        configuration_revision: Some(1),
        member_count: Some(2),
    };
    let mut queue = CallerReportQueue::new(&mut slots, 2, tracker, binding, 7, 512).unwrap();
    let mut wire = [0u8; 256];

    let length = segment(&mut wire, 10, 1, 0, false, false);
    queue.push_with_deadline(7, &wire[..length], 1, 10).unwrap();
    let completed_bytes = queue.retained_bytes();
    let length = segment(&mut wire, 11, 1, 0, true, false);
    queue.push_with_deadline(7, &wire[..length], 2, 10).unwrap();
    assert_eq!(queue.expire_partial(9), Ok(false));
    assert_eq!(queue.expire_partial(10), Ok(true));
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.retained_bytes(), completed_bytes);
    assert_eq!(
        queue.front().unwrap().1.segment(0).unwrap().sequence,
        Some(10)
    );
    let length = segment(&mut wire, 11, 1, 0, true, false);
    queue
        .push_with_deadline(7, &wire[..length], 11, 20)
        .unwrap();
    let length = segment(&mut wire, 11, 2, 1, false, false);
    assert_eq!(
        queue.push_with_deadline(7, &wire[..length], 12, 20),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(queue.partial_deadline(), Some(20));
    assert_eq!(
        queue.push_with_deadline(7, &[0xff], 15, 20),
        Err(ReportError::Malformed)
    );
    assert_eq!(queue.partial_deadline(), None);
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.retained_bytes(), completed_bytes);
    let length = segment(&mut wire, 11, 1, 0, true, false);
    queue
        .push_with_deadline(7, &wire[..length], 16, 20)
        .unwrap();
    assert!(queue.pop_front());
    assert_eq!(queue.partial_deadline(), Some(20));
    let length = segment(&mut wire, 11, 1, 1, false, false);
    assert_eq!(
        queue
            .push_with_deadline(7, &wire[..length], 19, 20)
            .unwrap(),
        CallerReportDelivery::Complete(ReportContinuity::Continuous)
    );
    assert_eq!(queue.partial_deadline(), None);
    assert_eq!(queue.expire_partial(20), Ok(false));
    assert_eq!(queue.len(), 1);
    // An untimed partial cannot acquire a fresh deadline after earlier fragments.
    let length = segment(&mut wire, 12, 1, 0, true, false);
    queue.push_for(7, &wire[..length]).unwrap();
    let retained = queue.retained_bytes();
    assert_eq!(
        queue.push_with_deadline(7, &wire[..length], 21, 30),
        Err(ReportError::Discontinuity)
    );
    assert_eq!(queue.retained_bytes(), retained);
    assert!(queue.discard_partial());
    assert_eq!(queue.partial_deadline(), None);
    queue
        .push_with_deadline(7, &wire[..length], 21, u64::MAX)
        .unwrap();
    assert_eq!(queue.expire_partial(u64::MAX), Ok(true));
    assert_eq!(queue.len(), 1);
}

#[test]
fn timed_single_stream_preserves_ready_output_and_rejects_deadline_bypass() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        let mut bytes = [[0; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerReportSegmentSlot::new(b));
        let mut members = [CallerReportMemberSlot::EMPTY; 2];
        let assembler =
            CallerReportAssembler::new(&mut slots, &mut members, class, limits()).unwrap();
        let (mut id, mut set) = ([0; 129], [0; 129]);
        let tracker = CallerReportTracker::new(&mut id, &mut set).unwrap();
        let binding = CallerReportBinding {
            report_id: "events",
            data_set: None,
            configuration_revision: Some(1),
            member_count: Some(2),
        };
        let mut stream = CallerReportStream::new(assembler, tracker, binding, 7).unwrap();
        let mut wire = [0; 256];
        let n = segment(&mut wire, 10, 1, 0, true, false);
        stream.push_with_deadline(7, &wire[..n], 10, 20).unwrap();
        assert_eq!(stream.partial_deadline(), Some(20));
        let retained = stream.usage();
        assert_eq!(
            stream.push_for(7, &wire[..n]),
            Err(ReportError::Discontinuity)
        );
        assert_eq!(
            stream.push_with_deadline(6, &wire[..n], 20, 20),
            Err(ReportError::Discontinuity)
        );
        assert_eq!(stream.expire_partial(9), Err(ReportError::Discontinuity));
        assert_eq!(
            stream.push_with_deadline(7, &wire[..n], 11, 30),
            Err(ReportError::Discontinuity)
        );
        assert_eq!(stream.usage(), retained);
        assert_eq!(stream.expire_partial(20), Ok(true));
        assert_eq!(stream.partial_deadline(), None);
        assert!(stream.complete().is_none());
        for sub in [0, 1] {
            let n = segment(&mut wire, 11, 1, sub, sub == 0, false);
            stream
                .push_with_deadline(7, &wire[..n], 21 + u64::from(sub), 30)
                .unwrap();
        }
        assert_eq!(stream.expire_partial(30), Ok(false));
        assert!(stream.complete().is_some());
        let retained = stream.usage();
        assert_eq!(
            stream.push_with_deadline(7, &wire[..n], 31, 40),
            Err(ReportError::Discontinuity)
        );
        assert_eq!(stream.usage(), retained);
        stream.release();
        let n = segment(&mut wire, 12, 1, 0, false, false);
        assert_eq!(
            stream.push_with_deadline(7, &wire[..n], 31, 40).unwrap(),
            CallerReportDelivery::Complete(ReportContinuity::Continuous)
        );
        stream.release();
        let n = segment(&mut wire, 13, 1, 0, true, false);
        stream.push_for(7, &wire[..n]).unwrap();
        assert_eq!(
            stream.push_with_deadline(7, &wire[..n], 32, 40),
            Err(ReportError::Discontinuity)
        );
        assert!(stream.discard_partial());
        stream.push_with_deadline(7, &wire[..n], 32, 40).unwrap();
        assert_eq!(
            stream.push_with_deadline(7, &[0xff], 33, 40),
            Err(ReportError::Malformed)
        );
        assert_eq!(stream.partial_deadline(), None);
        stream.reset_for(binding, 8).unwrap();
        assert_eq!(stream.expire_partial(0), Ok(false));
    }
}
