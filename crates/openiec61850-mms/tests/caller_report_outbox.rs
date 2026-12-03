//! Original immutable producer outbox against the shared fragmented MMS runner.
#![allow(
    dead_code,
    reason = "Shared protocol fixture contains other service constructors"
)]
include!("support/borrowed_mms.rs");
use openiec61850_mms::{
    caller_ied::report::*,
    variable_access::{BorrowedAccessResult, information_report::*},
};
fn header() -> CallerIedReportHeader<'static> {
    CallerIedReportHeader {
        report_id: "r",
        class: ReportClass::Unbuffered,
        options: [0x40, 0],
        sequence: Some(1),
        timestamp: None,
        data_set: None,
        buffer_overflow: None,
        entry_id: None,
        configuration_revision: None,
        subsequence: None,
        more_segments: false,
        member_count: 1,
    }
}
fn members() -> [CallerReportMember<'static>; 1] {
    [CallerReportMember {
        index: 0,
        reference: None,
        value: BorrowedAccessResult::Success(openiec61850_mms::data::BorrowedData::Boolean(true)),
        reason: None,
    }]
}
fn limits(count: usize) -> CallerReportOutboxLimits {
    CallerReportOutboxLimits {
        maximum_reports: count,
        maximum_report_bytes: 256,
        maximum_total_bytes: 512,
        encoding: CallerIedReportEncodeLimits::default(),
    }
}
fn packet() -> Vec<u8> {
    let mut bytes = [0; 256];
    let n = encode_ied_report_into(
        header(),
        &members(),
        &mut [0; 1],
        limits(1).encoding,
        &mut bytes,
    )
    .unwrap();
    bytes[..n].to_vec()
}
#[test]
fn lower_pressure_retains_original_packets_and_accepts_each_head_once() {
    let (mut a, mut b) = ([0xa5; 256], [0xa5; 256]);
    let mut slots = [
        CallerReportOutboxSlot::new(&mut a),
        CallerReportOutboxSlot::new(&mut b),
    ];
    let mut outbox = CallerReportOutbox::new(&mut slots, limits(2), 7, 1).unwrap();
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_identify::<Infallible>(7, 50).unwrap();
    let first = outbox
        .enqueue(header(), &members(), &mut [0; 1], 1, 1, 100)
        .unwrap();
    let frozen = outbox.front().unwrap().encoded.to_vec();
    let mut source = frozen.clone();
    let second = outbox
        .enqueue_encoded(&source, ReportClass::Unbuffered, 1, 1, 100)
        .unwrap();
    source.fill(0);
    let retained = outbox.retained_bytes();
    let mut blocked = false;
    for _ in 0..256 {
        if right.queue_data::<Infallible>(&frozen).is_err() {
            blocked = true;
            break;
        }
    }
    assert!(blocked);
    assert!(matches!(
        outbox.try_send(&mut right, 2),
        Err(CallerReportOutboxSendError::Runner(_))
    ));
    assert_eq!(outbox.len(), 2);
    assert_eq!(outbox.retained_bytes(), retained);
    assert_eq!(outbox.front().unwrap().encoded, frozen);
    assert_eq!(
        (
            outbox.front().unwrap().token,
            outbox.front().unwrap().deadline
        ),
        (first, 100)
    );
    assert!(matches!(
        outbox.try_send(&mut right, 1),
        Err(CallerReportOutboxSendError::Queue(
            CallerReportOutboxError::ClockRegression
        ))
    ));
    // Drain injected pressure separately; actual outbox packets are delivered below.
    assert_ne!(drain(&mut right, 1).bytes, [] as [u8; 0]);
    for token in [first, second] {
        assert_eq!(
            outbox.try_send(&mut right, 2).unwrap(),
            CallerReportOutboxDelivery::Accepted {
                token,
                bytes: frozen.len()
            }
        );
        assert_eq!(outbox.retire(token), Err(CallerReportOutboxError::Token));
        let mut wire = drain(&mut right, 1);
        let BorrowedMmsEvent::Data(data) = event(&mut left, &mut wire) else {
            panic!()
        };
        assert_eq!(data, frozen);
        let report =
            decode_information_report_borrowed(data, InformationReportLimits::default()).unwrap();
        assert_eq!(
            CallerIedReport::decode(report, ReportClass::Unbuffered, 1)
                .unwrap()
                .sequence,
            Some(1)
        );
    }
    assert!(outbox.is_empty());
    assert_eq!(outbox.retained_bytes(), 0);
    assert_eq!(
        outbox.try_send(&mut right, 2).unwrap(),
        CallerReportOutboxDelivery::Empty
    );
    left.cancel_operation::<Infallible>(7).unwrap();
}
#[test]
fn future_expiry_regression_and_serial_exhaustion_never_replay_or_discard() {
    let mut bytes = [0; 256];
    let mut slots = [CallerReportOutboxSlot::new(&mut bytes)];
    let mut outbox = CallerReportOutbox::new(&mut slots, limits(1), 7, u64::MAX).unwrap();
    let original = packet();
    let token = outbox
        .enqueue_encoded(&original, ReportClass::Unbuffered, 10, 20, 30)
        .unwrap();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut inactive = server(&mut storage, &mut upper, true);
    assert_eq!(
        outbox.try_send(&mut inactive, 11).unwrap(),
        CallerReportOutboxDelivery::NotDue {
            token,
            not_before: 20
        }
    );
    assert!(matches!(
        outbox.try_send(&mut inactive, 20),
        Err(CallerReportOutboxSendError::Runner(_))
    ));
    assert!(matches!(
        outbox.try_send(&mut inactive, 30),
        Err(CallerReportOutboxSendError::Queue(
            CallerReportOutboxError::Deadline
        ))
    ));
    assert!(matches!(
        outbox.try_send(&mut inactive, 20),
        Err(CallerReportOutboxSendError::Queue(
            CallerReportOutboxError::ClockRegression
        ))
    ));
    assert_eq!(outbox.front().unwrap().encoded, original);
    assert_eq!(outbox.front().unwrap().deadline, 30);
    assert_eq!(
        outbox.retire(CallerReportOutboxToken { epoch: 8, ..token }),
        Err(CallerReportOutboxError::Token)
    );
    outbox.retire(token).unwrap();
    assert_eq!(
        outbox.enqueue_encoded(&original, ReportClass::Unbuffered, 31, 31, 40),
        Err(CallerReportOutboxError::TokenExhausted)
    );
    let slots = outbox.into_slots();
    let mut replacement = CallerReportOutbox::new(slots, limits(1), 8, 1).unwrap();
    let fresh = replacement
        .enqueue_encoded(&original, ReportClass::Unbuffered, 31, 31, 40)
        .unwrap();
    assert_eq!(
        replacement.retire(CallerReportOutboxToken {
            epoch: 7,
            serial: fresh.serial
        }),
        Err(CallerReportOutboxError::Token)
    );
    replacement.retire(fresh).unwrap();
}
#[test]
fn capacity_and_invalid_encoded_profiles_preserve_original_identity_and_slot_bytes() {
    let mut bytes = [0xa5; 256];
    let mut slots = [CallerReportOutboxSlot::new(&mut bytes)];
    let mut outbox = CallerReportOutbox::new(&mut slots, limits(1), 7, 1).unwrap();
    let packet = packet();
    let first = outbox
        .enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 1, 100)
        .unwrap();
    assert_eq!(
        outbox.enqueue_encoded(&packet, ReportClass::Unbuffered, 2, 2, 100),
        Err(CallerReportOutboxError::Capacity)
    );
    assert_eq!(outbox.front().unwrap().token, first);
    assert_eq!(outbox.front().unwrap().encoded, packet);
    outbox.retire(first).unwrap();
    assert!(matches!(
        outbox.enqueue_encoded(&[0], ReportClass::Unbuffered, 90, 90, 100),
        Err(CallerReportOutboxError::Codec(_))
    ));
    let second = outbox
        .enqueue_encoded(&packet, ReportClass::Unbuffered, 2, 2, 100)
        .unwrap();
    assert_eq!(second.serial, first.serial + 1);
    let slots = outbox.into_slots();
    assert!(matches!(
        CallerReportOutbox::new(slots, limits(1), 8, 1),
        Err(CallerReportOutboxError::Storage)
    ));
}
#[test]
fn aggregate_and_packet_quotas_refuse_before_slot_publication() {
    let packet = packet();
    for limited in [
        CallerReportOutboxLimits {
            maximum_total_bytes: packet.len() - 1,
            ..limits(1)
        },
        CallerReportOutboxLimits {
            maximum_report_bytes: packet.len() - 1,
            ..limits(1)
        },
    ] {
        let mut bytes = [0xa5; 256];
        let mut slots = [CallerReportOutboxSlot::new(&mut bytes)];
        let mut outbox = CallerReportOutbox::new(&mut slots, limited, 1, 1).unwrap();
        assert_eq!(
            outbox.enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 1, 100),
            Err(CallerReportOutboxError::Capacity)
        );
        assert!(outbox.is_empty());
        assert_eq!(outbox.retained_bytes(), 0);
        let _ = outbox.into_slots();
        let [slot] = slots;
        let (storage, used) = slot.into_storage();
        assert_eq!(used, 0);
        assert_eq!(storage, &[0xa5; 256]);
    }
}

fn encoded_entry(bytes: &[u8], not_before: u64, deadline: u64) -> CallerReportOutboxEntry<'_> {
    CallerReportOutboxEntry {
        payload: CallerReportOutboxPayload::Encoded {
            bytes,
            class: ReportClass::Unbuffered,
        },
        not_before,
        deadline,
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "One original association exercises wrapped mixed batch ownership through delivery"
)]
fn batch_wraps_slots_and_delivers_mixed_original_packets_in_order() {
    let mut buffers = [[0xa5; 256]; 4];
    let mut slots = buffers.each_mut().map(|b| CallerReportOutboxSlot::new(b));
    let mut outbox = CallerReportOutbox::new(&mut slots, limits(4), 77, 20).unwrap();
    let mut original = packet();
    // Move the physical FIFO head, then leave one unrelated report active.
    let retired = outbox
        .enqueue_encoded(&original, ReportClass::Unbuffered, 1, 1, 100)
        .unwrap();
    outbox.retire(retired).unwrap();
    let prior = outbox
        .enqueue_encoded(&original, ReportClass::Unbuffered, 1, 1, 100)
        .unwrap();
    let h = CallerIedReportHeader {
        class: ReportClass::Buffered,
        sequence: Some(300),
        ..header()
    };
    let values = members();
    let entries = [
        encoded_entry(&original, 2, 101),
        CallerReportOutboxEntry {
            payload: CallerReportOutboxPayload::Produce {
                header: h,
                members: &values,
            },
            not_before: 4,
            deadline: 102,
        },
        encoded_entry(&original, 2, 103),
    ];
    let mut expected_buffered = [0; 256];
    let n = encode_ied_report_into(
        h,
        &values,
        &mut [0],
        limits(4).encoding,
        &mut expected_buffered,
    )
    .unwrap();
    let mut lengths = [usize::MAX; 4];
    let receipt = outbox
        .enqueue_batch(&entries, &mut [0], &mut lengths, 2)
        .unwrap();
    assert_eq!(
        receipt.first,
        CallerReportOutboxToken {
            epoch: 77,
            serial: 22
        }
    );
    assert_eq!(
        receipt.last,
        CallerReportOutboxToken {
            epoch: 77,
            serial: 24
        }
    );
    assert_eq!(receipt.reports, 3);
    assert_eq!(receipt.bytes, original.len() * 2 + n);
    assert_eq!(lengths, [original.len(), n, original.len(), usize::MAX]);
    assert_eq!(outbox.retained_bytes(), receipt.bytes + original.len());
    let frozen = original.clone();
    original.fill(0); // No original source reference survives publication.
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_identify::<Infallible>(7, 50).unwrap();
    for (serial, class, due, deadline, packet) in [
        (
            prior.serial,
            ReportClass::Unbuffered,
            1,
            100,
            frozen.as_slice(),
        ),
        (22, ReportClass::Unbuffered, 2, 101, frozen.as_slice()),
        (23, ReportClass::Buffered, 4, 102, &expected_buffered[..n]),
        (24, ReportClass::Unbuffered, 2, 103, frozen.as_slice()),
    ] {
        let head = outbox.front().unwrap();
        assert_eq!(head.token, CallerReportOutboxToken { epoch: 77, serial });
        assert_eq!(
            (head.class, head.not_before, head.deadline),
            (class, due, deadline)
        );
        assert_eq!(head.encoded, packet);
        if serial == 23 {
            assert!(matches!(
                outbox.try_send(&mut right, 2).unwrap(),
                CallerReportOutboxDelivery::NotDue { not_before: 4, .. }
            ));
        }
        assert_eq!(
            outbox
                .try_send(&mut right, if serial < 23 { 2 } else { 4 })
                .unwrap(),
            CallerReportOutboxDelivery::Accepted {
                token: CallerReportOutboxToken { epoch: 77, serial },
                bytes: packet.len(),
            }
        );
        let mut wire = drain(&mut right, 1);
        let BorrowedMmsEvent::Data(data) = event(&mut left, &mut wire) else {
            panic!()
        };
        assert_eq!(data, packet);
        let report =
            decode_information_report_borrowed(data, InformationReportLimits::default()).unwrap();
        assert_eq!(
            CallerIedReport::decode(report, class, 1).unwrap().sequence,
            Some(if serial == 23 { 300 } else { 1 })
        );
    }
    assert!(outbox.is_empty());
    assert_eq!(outbox.retained_bytes(), 0);
    left.cancel_operation::<Infallible>(7).unwrap();
}

#[test]
fn late_batch_errors_leave_existing_packets_and_serials_unchanged() {
    let mut buffers = [[0xa5; 256]; 3];
    let mut slots = buffers.each_mut().map(|b| CallerReportOutboxSlot::new(b));
    let mut outbox = CallerReportOutbox::new(&mut slots, limits(3), 9, 1).unwrap();
    let packet = packet();
    let prior = outbox
        .enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 1, 100)
        .unwrap();
    let valid = encoded_entry(&packet, 2, 100);
    assert!(matches!(
        outbox.enqueue_batch(
            &[valid, encoded_entry(&[0], 90, 100)],
            &mut [],
            &mut [0; 2],
            90
        ),
        Err(CallerReportOutboxError::Codec(_))
    ));
    // Invalid late input did not observe 90; a valid refusal below observes 2.
    assert_eq!(
        outbox.enqueue_batch(
            &[valid, encoded_entry(&packet, 100, 100)],
            &mut [],
            &mut [0; 2],
            2
        ),
        Err(CallerReportOutboxError::Deadline)
    );
    assert_eq!(
        outbox.enqueue_batch(&[valid, valid], &mut [], &mut [0; 2], 1),
        Err(CallerReportOutboxError::ClockRegression)
    );
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox.retained_bytes(), packet.len());
    assert_eq!(outbox.front().unwrap().token, prior);
    assert_eq!(outbox.front().unwrap().encoded, packet);
    let batch = outbox
        .enqueue_batch(&[valid, valid], &mut [], &mut [0; 2], 2)
        .unwrap();
    assert_eq!((batch.first.serial, batch.last.serial), (2, 3));
    assert_eq!(outbox.len(), 3);
}

#[test]
fn whole_batch_packet_count_aggregate_and_workspace_preflight_is_atomic() {
    let packet = packet();
    let members = members();
    let large = CallerIedReportHeader {
        report_id: "a considerably longer report identity",
        ..header()
    };
    let entries = [
        encoded_entry(&packet, 1, 100),
        CallerReportOutboxEntry {
            payload: CallerReportOutboxPayload::Produce {
                header: large,
                members: &members,
            },
            not_before: 1,
            deadline: 100,
        },
    ];
    for (configured, workspace, inclusion, expected) in [
        (limits(1), 2, 1, CallerReportOutboxError::Capacity),
        (
            CallerReportOutboxLimits {
                maximum_total_bytes: packet.len(),
                ..limits(2)
            },
            2,
            1,
            CallerReportOutboxError::Capacity,
        ),
        (
            CallerReportOutboxLimits {
                maximum_report_bytes: packet.len(),
                ..limits(2)
            },
            2,
            1,
            CallerReportOutboxError::Capacity,
        ),
        (limits(2), 1, 1, CallerReportOutboxError::Storage),
    ] {
        let mut buffers = [[0xa5; 256]; 2];
        let mut slots = buffers.each_mut().map(|b| CallerReportOutboxSlot::new(b));
        let mut outbox = CallerReportOutbox::new(&mut slots, configured, 9, 5).unwrap();
        assert_eq!(
            outbox.enqueue_batch(
                &entries,
                &mut [0; 1][..inclusion],
                &mut [0; 2][..workspace],
                1
            ),
            Err(expected)
        );
        assert!(outbox.is_empty());
        assert_eq!(outbox.retained_bytes(), 0);
        let _ = outbox.into_slots();
        for slot in slots {
            let (storage, length) = slot.into_storage();
            assert_eq!(length, 0);
            assert_eq!(storage, &[0xa5; 256]);
        }
    }
}

#[test]
fn batch_empty_scratch_failure_and_serial_boundary_never_consume_identity() {
    let mut buffers = [[0xa5; 256]; 2];
    let mut slots = buffers.each_mut().map(|b| CallerReportOutboxSlot::new(b));
    let mut outbox = CallerReportOutbox::new(&mut slots, limits(2), 9, u64::MAX).unwrap();
    assert_eq!(
        outbox.enqueue_batch(&[], &mut [], &mut [], 90),
        Err(CallerReportOutboxError::EmptyBatch)
    );
    let members = members();
    let produced = CallerReportOutboxEntry {
        payload: CallerReportOutboxPayload::Produce {
            header: header(),
            members: &members,
        },
        not_before: 1,
        deadline: 100,
    };
    assert!(matches!(
        outbox.enqueue_batch(&[produced, produced], &mut [], &mut [0; 2], 90),
        Err(CallerReportOutboxError::Codec(_))
    ));
    assert_eq!(
        outbox.enqueue_batch(&[produced, produced], &mut [0], &mut [0; 2], 1),
        Err(CallerReportOutboxError::TokenExhausted)
    );
    assert!(outbox.is_empty());
    let receipt = outbox
        .enqueue_batch(&[produced], &mut [0], &mut [0], 1)
        .unwrap();
    assert_eq!(
        receipt.first,
        CallerReportOutboxToken {
            epoch: 9,
            serial: u64::MAX
        }
    );
    assert_eq!(receipt.last, receipt.first);
    outbox.retire(receipt.first).unwrap();
    assert_eq!(
        outbox.enqueue_batch(&[produced], &mut [0], &mut [0], 1),
        Err(CallerReportOutboxError::TokenExhausted)
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "One scheduler lifecycle retains the same original expired, future and ready queues"
)]
fn scheduler_round_robin_skips_future_and_preserves_expired_heads() {
    let mut buffers = [[0; 256]; 4];
    let [a, b, c, d] = buffers.each_mut();
    let (mut sa, mut sb, mut sc) = (
        [
            CallerReportOutboxSlot::new(a),
            CallerReportOutboxSlot::new(b),
        ],
        [CallerReportOutboxSlot::new(c)],
        [CallerReportOutboxSlot::new(d)],
    );
    let (mut qa, mut qb, mut qc) = (
        CallerReportOutbox::new(&mut sa, limits(2), 10, 1).unwrap(),
        CallerReportOutbox::new(&mut sb, limits(1), 11, 1).unwrap(),
        CallerReportOutbox::new(&mut sc, limits(1), 12, 1).unwrap(),
    );
    let packet = packet();
    let batch = qa
        .enqueue_batch(
            &[encoded_entry(&packet, 1, 100); 2],
            &mut [],
            &mut [0; 2],
            1,
        )
        .unwrap();
    let future = qb
        .enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 20, 30)
        .unwrap();
    let expired = qc
        .enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 1, 2)
        .unwrap();
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_identify::<Infallible>(7, 100).unwrap();
    let mut scheduler = CallerReportOutboxScheduler::new(3).unwrap();
    for expected in [
        CallerReportOutboxSchedule::Accepted {
            stream: 0,
            token: batch.first,
            bytes: packet.len(),
        },
        CallerReportOutboxSchedule::Expired {
            stream: 2,
            token: expired,
            deadline: 2,
        },
        CallerReportOutboxSchedule::Accepted {
            stream: 0,
            token: batch.last,
            bytes: packet.len(),
        },
        CallerReportOutboxSchedule::Expired {
            stream: 2,
            token: expired,
            deadline: 2,
        },
    ] {
        let actual = scheduler
            .try_send(&mut [&mut qa, &mut qb, &mut qc], &mut right, 2)
            .unwrap();
        assert_eq!(actual, expected);
        if matches!(actual, CallerReportOutboxSchedule::Accepted { .. }) {
            let mut wire = drain(&mut right, 1);
            let BorrowedMmsEvent::Data(data) = event(&mut left, &mut wire) else {
                panic!()
            };
            assert_eq!(data, packet);
        }
        assert_eq!(qc.front().unwrap().encoded, packet);
        assert_eq!(qc.front().unwrap().token, expired);
    }
    qc.retire(expired).unwrap(); // Only the application discards the expired original.
    assert_eq!(
        scheduler
            .try_send(&mut [&mut qa, &mut qb, &mut qc], &mut right, 2)
            .unwrap(),
        CallerReportOutboxSchedule::Idle { wake_at: Some(20) }
    );
    assert_eq!(
        scheduler
            .try_send(&mut [&mut qa, &mut qb, &mut qc], &mut right, 20)
            .unwrap(),
        CallerReportOutboxSchedule::Accepted {
            stream: 1,
            token: future,
            bytes: packet.len()
        }
    );
    let mut wire = drain(&mut right, 1);
    assert!(matches!(event(&mut left, &mut wire), BorrowedMmsEvent::Data(data) if data == packet));
    assert_eq!(
        scheduler
            .try_send(&mut [&mut qa, &mut qb, &mut qc], &mut right, 20)
            .unwrap(),
        CallerReportOutboxSchedule::Idle { wake_at: None }
    );
    left.cancel_operation::<Infallible>(7).unwrap();
}

#[test]
fn scheduler_lower_pdu_refusal_does_not_starve_other_streams_or_retire_original() {
    let mut buffers = [[0; 256]; 2];
    let [a, b] = buffers.each_mut();
    let (mut sa, mut sb) = (
        [CallerReportOutboxSlot::new(a)],
        [CallerReportOutboxSlot::new(b)],
    );
    let (mut qa, mut qb) = (
        CallerReportOutbox::new(&mut sa, limits(1), 10, 1).unwrap(),
        CallerReportOutbox::new(&mut sb, limits(1), 11, 1).unwrap(),
    );
    let large_id = "r".repeat(100);
    let large = qa
        .enqueue(
            CallerIedReportHeader {
                report_id: &large_id,
                ..header()
            },
            &members(),
            &mut [0],
            1,
            1,
            100,
        )
        .unwrap();
    let original = qa.front().unwrap().encoded.to_vec();
    let packet = packet();
    let small = qb
        .enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 1, 100)
        .unwrap();
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client_with_receive_detail(&mut ls, &mut lu, true, 100, 512, Some(64)),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    assert_eq!(right.transmit_pdu_limit(), 64);
    let mut scheduler = CallerReportOutboxScheduler::new(2).unwrap();
    assert!(
        matches!(scheduler.try_send(&mut [&mut qa, &mut qb], &mut right, 2), Err(CallerReportOutboxScheduleError::Runner { stream: 0, token, .. }) if token == large)
    );
    assert_eq!(
        scheduler
            .try_send(&mut [&mut qa, &mut qb], &mut right, 2)
            .unwrap(),
        CallerReportOutboxSchedule::Accepted {
            stream: 1,
            token: small,
            bytes: packet.len()
        }
    );
    let mut wire = drain(&mut right, 1);
    assert!(matches!(event(&mut left, &mut wire), BorrowedMmsEvent::Data(data) if data == packet));
    assert_eq!(qa.front().unwrap().encoded, original);
    assert_eq!(
        (qa.front().unwrap().token, qa.front().unwrap().deadline),
        (large, 100)
    );
    assert!(
        matches!(scheduler.try_send(&mut [&mut qa, &mut qb], &mut right, 2), Err(CallerReportOutboxScheduleError::Runner { stream: 0, token, .. }) if token == large)
    );
}

#[test]
fn scheduler_preflights_all_clocks_before_any_admission_or_clock_observation() {
    let mut buffers = [[0; 256]; 3];
    let [a, b, c] = buffers.each_mut();
    let (mut sa, mut sb) = (
        [
            CallerReportOutboxSlot::new(a),
            CallerReportOutboxSlot::new(b),
        ],
        [CallerReportOutboxSlot::new(c)],
    );
    let (mut qa, mut qb) = (
        CallerReportOutbox::new(&mut sa, limits(2), 10, 1).unwrap(),
        CallerReportOutbox::new(&mut sb, limits(1), 11, 1).unwrap(),
    );
    let packet = packet();
    let first = qa
        .enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 1, 100)
        .unwrap();
    qb.enqueue_encoded(&packet, ReportClass::Unbuffered, 90, 90, 100)
        .unwrap();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut inactive = server(&mut storage, &mut upper, true);
    let mut scheduler = CallerReportOutboxScheduler::new(2).unwrap();
    assert!(matches!(
        scheduler.try_send(&mut [&mut qa, &mut qb], &mut inactive, 2),
        Err(CallerReportOutboxScheduleError::Queue {
            stream: 1,
            error: CallerReportOutboxError::ClockRegression
        })
    ));
    // First queue did not observe 2, and no token was retired despite being ready.
    qa.enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 1, 100)
        .unwrap();
    assert_eq!(qa.front().unwrap().token, first);
    assert_eq!(qa.len(), 2);
    // Failed clock preflight did not advance the round-robin cursor.
    assert!(
        matches!(scheduler.try_send(&mut [&mut qa, &mut qb], &mut inactive, 90), Err(CallerReportOutboxScheduleError::Runner { stream: 0, token, .. }) if token == first)
    );
    assert!(matches!(
        scheduler.try_send(&mut [&mut qa, &mut qb], &mut inactive, 89),
        Err(CallerReportOutboxScheduleError::ClockRegression)
    ));
    assert_eq!(
        qa.enqueue_encoded(&packet, ReportClass::Unbuffered, 89, 89, 100),
        Err(CallerReportOutboxError::ClockRegression)
    );
}

#[test]
fn scheduler_bounds_empty_calls_and_earliest_future_wakeup() {
    assert!(matches!(
        CallerReportOutboxScheduler::new(0),
        Err(CallerReportOutboxScheduleError::Storage)
    ));
    let mut buffers = [[0; 256]; 2];
    let [a, b] = buffers.each_mut();
    let (mut sa, mut sb) = (
        [CallerReportOutboxSlot::new(a)],
        [CallerReportOutboxSlot::new(b)],
    );
    let (mut qa, mut qb) = (
        CallerReportOutbox::new(&mut sa, limits(1), 10, 1).unwrap(),
        CallerReportOutbox::new(&mut sb, limits(1), 11, 1).unwrap(),
    );
    let packet = packet();
    qa.enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 20, 100)
        .unwrap();
    qb.enqueue_encoded(&packet, ReportClass::Unbuffered, 1, 10, 100)
        .unwrap();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut inactive = server(&mut storage, &mut upper, true);
    let mut scheduler = CallerReportOutboxScheduler::new(1).unwrap();
    assert!(matches!(
        scheduler.try_send(&mut [&mut qa, &mut qb], &mut inactive, 90),
        Err(CallerReportOutboxScheduleError::Storage)
    ));
    assert_eq!(
        scheduler
            .try_send(&mut [&mut qa], &mut inactive, 1)
            .unwrap(),
        CallerReportOutboxSchedule::Idle { wake_at: Some(20) }
    );
    let mut scheduler = CallerReportOutboxScheduler::new(2).unwrap();
    assert_eq!(
        scheduler
            .try_send(&mut [&mut qa, &mut qb], &mut inactive, 1)
            .unwrap(),
        CallerReportOutboxSchedule::Idle { wake_at: Some(10) }
    );
    assert_eq!(
        scheduler.try_send(&mut [], &mut inactive, 2).unwrap(),
        CallerReportOutboxSchedule::Idle { wake_at: None }
    );
    assert!(matches!(
        scheduler.try_send(&mut [], &mut inactive, 1),
        Err(CallerReportOutboxScheduleError::ClockRegression)
    ));
}

#[test]
fn atomic_producer_segments_complete_only_after_original_fifo_tail() {
    let mut buffers = [[0; 256]; 2];
    let mut slots = buffers.each_mut().map(|b| CallerReportOutboxSlot::new(b));
    let mut outbox = CallerReportOutbox::new(&mut slots, limits(2), 9, 1).unwrap();
    let first_members = members();
    let last_members = [CallerReportMember {
        index: 2,
        value: BorrowedAccessResult::Failure(3),
        ..first_members[0]
    }];
    let first = CallerIedReportHeader {
        options: [0x40, 0x40],
        sequence: Some(255),
        subsequence: Some(0),
        more_segments: true,
        member_count: 3,
        ..header()
    };
    let batch = [
        CallerReportOutboxEntry {
            payload: CallerReportOutboxPayload::Produce {
                header: first,
                members: &first_members,
            },
            not_before: 1,
            deadline: 100,
        },
        CallerReportOutboxEntry {
            payload: CallerReportOutboxPayload::Produce {
                header: CallerIedReportHeader {
                    subsequence: Some(1),
                    more_segments: false,
                    ..first
                },
                members: &last_members,
            },
            not_before: 1,
            deadline: 100,
        },
    ];
    let receipt = outbox
        .enqueue_batch(&batch, &mut [0], &mut [0; 2], 1)
        .unwrap();
    let mut receive_buffers = [[0; 256]; 2];
    let mut receive_slots = receive_buffers
        .each_mut()
        .map(|b| CallerReportSegmentSlot::new(b));
    let mut indices = [CallerReportMemberSlot::EMPTY; 3];
    let mut assembler = CallerReportAssembler::new(
        &mut receive_slots,
        &mut indices,
        ReportClass::Unbuffered,
        CallerReportAssemblyLimits {
            envelope: InformationReportLimits {
                max_pdu_size: 256,
                ..InformationReportLimits::default()
            },
            max_segments: 2,
            max_segment_bytes: 256,
            max_total_bytes: 512,
            max_members: 3,
        },
    )
    .unwrap();
    assert_eq!(
        assembler.push(outbox.front().unwrap().encoded),
        Ok(CallerReportAssemblyState::Partial)
    );
    assert!(assembler.complete().is_none());
    outbox.retire(receipt.first).unwrap();
    assert_eq!(
        assembler.push(outbox.front().unwrap().encoded),
        Ok(CallerReportAssemblyState::Complete)
    );
    outbox.retire(receipt.last).unwrap();
    let complete = assembler.complete().unwrap();
    assert_eq!(complete.usage().bytes, receipt.bytes);
    assert_eq!(complete.member(0).unwrap().value, first_members[0].value);
    assert!(complete.member(1).is_none());
    assert_eq!(
        complete.member(2).unwrap().value,
        BorrowedAccessResult::Failure(3)
    );
    assert!(outbox.is_empty());
}
