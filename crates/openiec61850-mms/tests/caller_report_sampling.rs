//! Current-model integrity/GI snapshots and commit-after-admission scheduling.
#![allow(
    clippy::too_many_lines,
    reason = "Retain the original clock/model/outbox across rollback and successful retries"
)]
use openiec61850_mms::{
    caller_ied::{rcb::TriggerOptions, report::*},
    data::*,
    server::*,
    variable_access::{information_report::*, type_description::*, *},
};
#[path = "caller_report_sampling/changes.rs"]
mod changes;
#[path = "caller_report_sampling/detected.rs"]
mod detected;
#[path = "caller_report_sampling/groups.rs"]
mod groups;
#[path = "caller_report_sampling/lcb_service.rs"]
mod lcb_service;
#[path = "caller_report_sampling/rcb_service.rs"]
mod rcb_service;
#[path = "caller_report_sampling/runtime.rs"]
mod runtime;
const NAMES: [ObjectName<'static>; 2] =
    [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
fn config(class: ReportClass, bits: u8, period: Option<u64>) -> CallerMmsReportSampleConfig {
    CallerMmsReportSampleConfig {
        class,
        triggers: TriggerOptions::from_wire(bits).unwrap(),
        integrity_period: period,
    }
}
fn header() -> CallerIedReportHeader<'static> {
    CallerIedReportHeader {
        report_id: "sample",
        class: ReportClass::Unbuffered,
        options: [0x54, 0],
        sequence: Some(0),
        timestamp: None,
        data_set: None,
        buffer_overflow: None,
        entry_id: None,
        configuration_revision: None,
        subsequence: None,
        more_segments: false,
        member_count: 2,
    }
}
fn members() -> [CallerMmsSnapshotMember<'static>; 2] {
    [
        CallerMmsSnapshotMember {
            index: 0,
            variable: BorrowedVariableSpecification {
                name: NAMES[0],
                alternate_access: Some(BorrowedAlternateAccess::Selection(
                    AlternateAccessStep::Index(1),
                )),
            },
            reference: Some("LD/a"),
        },
        CallerMmsSnapshotMember {
            index: 1,
            variable: BorrowedVariableSpecification {
                name: NAMES[1],
                alternate_access: None,
            },
            reference: Some("LD/b"),
        },
    ]
}
fn fixture(writable: bool, test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>)) {
    let integer = BorrowedTypeDescription::Integer(16);
    let schema = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&integer),
    };
    let values = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let mut bytes = [[0xa5; 64]; 2];
    let mut index = 0;
    let mut rows = bytes.each_mut().map(|bytes| {
        let size = encode_data_into(
            BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
            bytes,
        )
        .unwrap();
        let value = CallerMmsValue::attach(
            bytes,
            size,
            Some(BorrowedType::from_node(&schema)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let row = CallerMmsVariable::new(NAMES[index], value, writable);
        index += 1;
        row
    });
    test(&mut CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap());
}
fn queue_limits(count: usize) -> CallerReportOutboxLimits {
    CallerReportOutboxLimits {
        maximum_reports: count,
        maximum_report_bytes: 256,
        maximum_total_bytes: count * 256,
        encoding: CallerIedReportEncodeLimits::default(),
    }
}
fn plan<'a>(
    sample: &CallerMmsPreparedReportSample<'_>,
    members: &'a [CallerMmsSnapshotMember<'a>],
) -> CallerMmsSnapshotReportPlan<'a> {
    CallerMmsSnapshotReportPlan {
        header: sample.header(header()),
        members,
        reason: sample.reason(),
        not_before: sample.now(),
        deadline: sample.now() + 100,
    }
}
fn publish(
    sample: CallerMmsPreparedReportSample<'_>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    queue: &mut CallerReportOutbox<'_, '_>,
    plans: &[CallerMmsSnapshotReportPlan<'_>],
    now: u64,
) -> Result<CallerReportOutboxBatch, CallerMmsReportSampleError> {
    let mut value_bytes = [[0; 64]; 2];
    let mut values = value_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut packet_bytes = [[0; 256]; 2];
    let mut packets = packet_bytes
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::new(b));
    sample.publish_snapshot_reports(
        model,
        CallerMmsSnapshotPublication {
            outbox: queue,
            plans,
            projection: CallerMmsReadLimits::default(),
            encoding: CallerIedReportEncodeLimits::default(),
            values: &mut values,
            packets: &mut packets,
            inclusion: &mut [0],
            lengths: &mut [0; 2],
            now,
        },
    )
}
fn decoded(head: CallerReportOutboxHead<'_>) -> CallerIedReport<'_> {
    CallerIedReport::decode(
        decode_information_report_borrowed(head.encoded, InformationReportLimits::default())
            .unwrap(),
        head.class,
        2,
    )
    .unwrap()
}
#[test]
fn sampling_configuration_clock_monotonicity_enable_disable_and_dropped_due_turn() {
    assert!(matches!(
        CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x0c, Some(0)), 0),
        Err(CallerMmsReportSampleError::Configuration)
    ));
    assert!(matches!(
        CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x0c, Some(10)), 256),
        Err(CallerMmsReportSampleError::Configuration)
    ));
    let mut clock =
        CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x0c, Some(10)), 255)
            .unwrap();
    assert!(!clock.is_enabled());
    assert_eq!(clock.wake_at(), None);
    assert_eq!(
        clock.request_general_interrogation(0),
        Err(CallerMmsReportSampleError::Disabled)
    );
    assert!(clock.prepare(0).unwrap().is_none());
    clock.enable(5).unwrap();
    assert_eq!(clock.wake_at(), Some(15));
    clock.enable(8).unwrap();
    assert_eq!(clock.wake_at(), Some(15));
    assert_eq!(
        clock.enable(7),
        Err(CallerMmsReportSampleError::ClockRegression)
    );
    assert_eq!(
        clock.disable(7),
        Err(CallerMmsReportSampleError::ClockRegression)
    );
    assert!(clock.prepare(14).unwrap().is_none());
    clock.request_general_interrogation(14).unwrap();
    clock.request_general_interrogation(15).unwrap();
    assert_eq!(clock.wake_at(), Some(14));
    let due = clock.prepare(15).unwrap().unwrap();
    assert_eq!(due.cause(), CallerMmsEventTrigger::Integrity);
    assert_eq!(due.reason(), 8);
    assert_eq!(due.header(header()).sequence, Some(255));
    drop(due);
    assert_eq!(clock.sequence(), 255);
    assert!(matches!(
        clock.prepare(14),
        Err(CallerMmsReportSampleError::ClockRegression)
    ));
    assert_eq!(
        clock.prepare(15).unwrap().unwrap().cause(),
        CallerMmsEventTrigger::Integrity
    );
    clock.disable(16).unwrap();
    assert_eq!(clock.wake_at(), None);
    clock.enable(20).unwrap();
    assert_eq!(clock.sequence(), 255);
    assert_eq!(clock.wake_at(), Some(30));
    let mut disabled_gi =
        CallerMmsReportSampleClock::new(config(ReportClass::Buffered, 8, None), 65535).unwrap();
    disabled_gi.enable(0).unwrap();
    assert_eq!(
        disabled_gi.request_general_interrogation(1),
        Err(CallerMmsReportSampleError::GeneralInterrogationDisabled)
    );
    assert_eq!(disabled_gi.wake_at(), None);
}
#[test]
fn deadline_overflow_refuses_without_consuming_cause_or_observing_invalid_time() {
    let mut clock =
        CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x0c, Some(10)), 0)
            .unwrap();
    assert_eq!(
        clock.enable(u64::MAX),
        Err(CallerMmsReportSampleError::TimeOverflow)
    );
    assert!(!clock.is_enabled());
    clock.enable(u64::MAX - 20).unwrap();
    assert_eq!(clock.wake_at(), Some(u64::MAX - 10));
    assert!(matches!(
        clock.prepare(u64::MAX - 1),
        Err(CallerMmsReportSampleError::TimeOverflow)
    ));
    // The failed observation did not advance the last clock or consume the old deadline.
    let due = clock.prepare(u64::MAX - 10).unwrap().unwrap();
    assert_eq!(due.now(), u64::MAX - 10);
    drop(due);
    assert_eq!(clock.wake_at(), Some(u64::MAX - 10));
    let mut no_period =
        CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 4, Some(10)), 0).unwrap();
    no_period.enable(u64::MAX).unwrap();
    assert_eq!(no_period.wake_at(), None);
    no_period.request_general_interrogation(u64::MAX).unwrap();
    assert_eq!(no_period.prepare(u64::MAX).unwrap().unwrap().reason(), 4);
}
#[test]
fn current_model_projection_and_whole_packet_preserve_output_on_late_failures() {
    fixture(false, |model| {
        let members = members();
        let mut output = [0xa5; 256];
        let length = model
            .encode_member_projection_into(
                members[0].variable,
                CallerMmsReadLimits::default(),
                &mut output,
            )
            .unwrap();
        assert_eq!(
            decode_data_borrowed(&output[..length]).unwrap(),
            BorrowedData::Integer(2)
        );
        for capacity in 0..length {
            output.fill(0xa5);
            assert!(
                model
                    .encode_member_projection_into(
                        members[0].variable,
                        CallerMmsReadLimits::default(),
                        &mut output[..capacity]
                    )
                    .is_err()
            );
            assert_eq!(output, [0xa5; 256]);
        }
        let mut value_bytes = [[0; 64]; 2];
        let mut values = value_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let plan = CallerMmsSnapshotReportPlan {
            header: header(),
            members: &members,
            reason: 8,
            not_before: 0,
            deadline: 100,
        };
        let length = model
            .encode_snapshot_report_into(
                plan,
                CallerMmsReadLimits::default(),
                CallerIedReportEncodeLimits::default(),
                &mut values,
                &mut [0],
                &mut output,
            )
            .unwrap();
        assert!(output[length..].iter().all(|b| *b == 0xa5));
        for capacity in 0..length {
            output.fill(0xa5);
            assert!(
                model
                    .encode_snapshot_report_into(
                        plan,
                        CallerMmsReadLimits::default(),
                        CallerIedReportEncodeLimits::default(),
                        &mut values,
                        &mut [0],
                        &mut output[..capacity]
                    )
                    .is_err()
            );
            assert_eq!(output, [0xa5; 256]);
        }
        let mut bad = members;
        bad[1].variable.name = ObjectName::VmdSpecific(b"missing");
        assert!(matches!(
            model.encode_snapshot_report_into(
                CallerMmsSnapshotReportPlan {
                    members: &bad,
                    ..plan
                },
                CallerMmsReadLimits::default(),
                CallerIedReportEncodeLimits::default(),
                &mut values,
                &mut [0],
                &mut output
            ),
            Err(CallerMmsSnapshotReportError::Projection { member: 1, .. })
        ));
        assert_eq!(output, [0xa5; 256]);
        assert!(
            model
                .encode_snapshot_report_into(
                    plan,
                    CallerMmsReadLimits {
                        max_projection_work: 0,
                        ..Default::default()
                    },
                    CallerIedReportEncodeLimits::default(),
                    &mut values,
                    &mut [0],
                    &mut output
                )
                .is_err()
        );
        assert_eq!(output, [0xa5; 256]);
    });
}
#[test]
fn integrity_then_coalesced_gi_snapshot_readonly_model_and_counter_width_wrap() {
    for (class, initial) in [
        (ReportClass::Unbuffered, 255),
        (ReportClass::Buffered, 65535),
    ] {
        fixture(false, |model| {
            let before = NAMES.map(|name| model.get(name).unwrap().encoded().to_vec());
            let mut bytes = [[0; 256]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
            let mut queue = CallerReportOutbox::new(&mut slots, queue_limits(2), 7, 1).unwrap();
            let mut clock =
                CallerMmsReportSampleClock::new(config(class, 0x0c, Some(10)), initial).unwrap();
            clock.enable(0).unwrap();
            clock.request_general_interrogation(9).unwrap();
            clock.request_general_interrogation(10).unwrap();
            let members = members();
            let sample = clock.prepare(10).unwrap().unwrap();
            let plans = [plan(&sample, &members)];
            assert_eq!(
                publish(sample, model, &mut queue, &plans, 10)
                    .unwrap()
                    .first
                    .serial,
                1
            );
            assert_eq!(clock.sequence(), 0);
            assert_eq!(clock.wake_at(), Some(9));
            let head = queue.front().unwrap();
            let first_token = head.token;
            let report = decoded(head);
            assert_eq!(report.sequence, Some(initial));
            assert_eq!(
                report.members().map(|m| m.reason).collect::<Vec<_>>(),
                [Some(8); 2]
            );
            let sample = clock.prepare(10).unwrap().unwrap();
            assert_eq!(sample.reason(), 4);
            let plans = [plan(&sample, &members)];
            assert_eq!(
                publish(sample, model, &mut queue, &plans, 10)
                    .unwrap()
                    .first
                    .serial,
                2
            );
            assert_eq!(clock.sequence(), 1);
            assert_eq!(clock.wake_at(), Some(20));
            assert!(clock.prepare(10).unwrap().is_none());
            queue.retire(first_token).unwrap();
            let report = decoded(queue.front().unwrap());
            assert_eq!(report.sequence, Some(0));
            assert_eq!(
                report.members().map(|m| m.reason).collect::<Vec<_>>(),
                [Some(4); 2]
            );
            assert_eq!(
                NAMES.map(|name| model.get(name).unwrap().encoded().to_vec()),
                before
            );
        });
    }
}
#[test]
fn segmented_snapshot_advances_once_and_freezes_original_values_after_workspace_and_model_reuse() {
    fixture(true, |model| {
        let mut bytes = [[0; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
        let mut queue = CallerReportOutbox::new(&mut slots, queue_limits(2), 7, 1).unwrap();
        let mut clock =
            CallerMmsReportSampleClock::new(config(ReportClass::Buffered, 4, None), 50).unwrap();
        clock.enable(0).unwrap();
        clock.request_general_interrogation(1).unwrap();
        let sample = clock.prepare(1).unwrap().unwrap();
        let members = members();
        let first = plan(&sample, &members[..1]);
        let plans = [
            CallerMmsSnapshotReportPlan {
                header: CallerIedReportHeader {
                    options: [0x54, 0x40],
                    subsequence: Some(0),
                    more_segments: true,
                    ..first.header
                },
                ..first
            },
            CallerMmsSnapshotReportPlan {
                header: CallerIedReportHeader {
                    options: [0x54, 0x40],
                    subsequence: Some(1),
                    ..first.header
                },
                members: &members[1..],
                ..first
            },
        ];
        let receipt = publish(sample, model, &mut queue, &plans, 1).unwrap();
        assert_eq!((receipt.first.serial, receipt.last.serial), (1, 2));
        assert_eq!(clock.sequence(), 51);
        assert_eq!(clock.wake_at(), None);
        let changes = [BorrowedData::Integer(9), BorrowedData::Integer(10)];
        model
            .write_atomic(&NAMES.map(|name| CallerMmsWrite {
                name,
                value: BorrowedData::Array(BorrowedDataValues::from_slice(&changes)),
            }))
            .unwrap();
        for i in 0..2 {
            let head = queue.front().unwrap();
            let report = decoded(head);
            assert_eq!(report.sequence, Some(50));
            assert_eq!(report.subsequence, Some(i));
            assert_eq!(report.more_segments, i == 0);
            let value = report.members().next().unwrap();
            assert_eq!(value.index, usize::from(i));
            if i == 0 {
                assert_eq!(
                    value.value,
                    BorrowedAccessResult::Success(BorrowedData::Integer(2))
                );
            } else {
                let BorrowedAccessResult::Success(BorrowedData::Array(values)) = value.value else {
                    panic!()
                };
                assert_eq!(
                    values.iter().collect::<Vec<_>>(),
                    [BorrowedData::Integer(1), BorrowedData::Integer(2)]
                );
            }
            queue.retire(head.token).unwrap();
        }
    });
}
#[test]
fn logical_snapshot_validation_refuses_wrong_metadata_gaps_overlap_or_partial_tail() {
    for failure in 0..19 {
        fixture(false, |model| {
            let mut bytes = [[0; 256]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
            let mut queue = CallerReportOutbox::new(&mut slots, queue_limits(2), 7, 1).unwrap();
            let mut clock =
                CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x0c, Some(10)), 3)
                    .unwrap();
            clock.enable(0).unwrap();
            let sample = clock.prepare(10).unwrap().unwrap();
            let mut bindings = members();
            if failure == 5 {
                bindings[1].index = 0;
            }
            let first = plan(&sample, &bindings[..1]);
            let mut plans = [
                CallerMmsSnapshotReportPlan {
                    header: CallerIedReportHeader {
                        options: [0x54, 0x40],
                        subsequence: Some(0),
                        more_segments: true,
                        ..first.header
                    },
                    ..first
                },
                CallerMmsSnapshotReportPlan {
                    header: CallerIedReportHeader {
                        options: [0x54, 0x40],
                        subsequence: Some(1),
                        ..first.header
                    },
                    members: &bindings[1..],
                    ..first
                },
            ];
            match failure {
                1 => plans[1].header.sequence = Some(4),
                2 => plans[1].reason = 4,
                3 => plans[1].header.class = ReportClass::Buffered,
                4 => plans[1].members = &[],
                6 => {
                    plans[0].header.member_count = 3;
                    plans[1].header.member_count = 3;
                }
                7 => plans[1].header.report_id = "other",
                8 => plans[1].header.configuration_revision = Some(9),
                9 => plans[1].header.options = [0x54, 0],
                10 => plans[1].header.timestamp = Some(&[0; 6]),
                11 => plans[1].header.data_set = Some("LD/other"),
                12 => plans[1].header.entry_id = Some(&[0; 8]),
                13 => plans[1].header.buffer_overflow = Some(true),
                14 => plans[1].not_before = 11,
                15 => plans[1].deadline = 99,
                16 => plans[1].header.more_segments = true,
                17 => plans[1].header.subsequence = Some(2),
                _ => {} // Missing snapshot, overlapping positions or wrong observation; handled outside this match.
            }
            let active_plans = if failure == 0 { &[][..] } else { &plans[..] };
            assert!(
                matches!(
                    publish(
                        sample,
                        model,
                        &mut queue,
                        active_plans,
                        if failure == 18 { 11 } else { 10 }
                    ),
                    Err(CallerMmsReportSampleError::Plan(_))
                ),
                "failure {failure}"
            );
            assert!(queue.is_empty());
            assert_eq!(clock.sequence(), 3);
            assert_eq!(clock.wake_at(), Some(10));
            assert_eq!(clock.prepare(10).unwrap().unwrap().reason(), 8);
        });
    }
}
#[test]
fn full_queue_and_late_projection_refusal_retry_original_cause_and_sequence_once() {
    for late_projection in [false, true] {
        fixture(false, |model| {
            let mut bytes = [[0; 256]; 2];
            let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
            let mut queue = CallerReportOutbox::new(
                &mut slots,
                queue_limits(if late_projection { 2 } else { 1 }),
                7,
                1,
            )
            .unwrap();
            let mut clock =
                CallerMmsReportSampleClock::new(config(ReportClass::Unbuffered, 0x0c, Some(10)), 8)
                    .unwrap();
            clock.enable(0).unwrap();
            let valid = members();
            let mut bindings = valid;
            if late_projection {
                bindings[1].variable.name = ObjectName::VmdSpecific(b"missing");
            }
            let mut original = [0; 256];
            let original_length = encode_ied_report_into(
                header(),
                &[],
                &mut [0],
                CallerIedReportEncodeLimits::default(),
                &mut original,
            )
            .unwrap();
            let original_token = if late_projection {
                None
            } else {
                Some(
                    queue
                        .enqueue_encoded(
                            &original[..original_length],
                            ReportClass::Unbuffered,
                            1,
                            1,
                            100,
                        )
                        .unwrap(),
                )
            };
            let sample = clock.prepare(10).unwrap().unwrap();
            let plans = [plan(&sample, &bindings)];
            assert!(matches!(
                publish(sample, model, &mut queue, &plans, 10),
                Err(CallerMmsReportSampleError::Snapshot(_))
            ));
            assert_eq!(clock.sequence(), 8);
            assert_eq!(clock.wake_at(), Some(10));
            if let Some(token) = original_token {
                assert_eq!(queue.front().unwrap().token, token);
                assert_eq!(queue.front().unwrap().encoded, &original[..original_length]);
                queue.retire(token).unwrap();
            } else {
                assert!(queue.is_empty());
            }
            let sample = clock.prepare(10).unwrap().unwrap();
            let plans = [plan(&sample, &valid)];
            let receipt = publish(sample, model, &mut queue, &plans, 10).unwrap();
            assert_eq!(receipt.first.serial, if late_projection { 1 } else { 2 });
            assert_eq!(decoded(queue.front().unwrap()).sequence, Some(8));
            assert_eq!(clock.sequence(), 9);
            assert_eq!(clock.wake_at(), Some(20));
            assert!(clock.prepare(10).unwrap().is_none());
        });
    }
}
#[test]
fn empty_snapshot_batch_does_not_observe_queue_and_serial_exhaustion_preserves_sampling() {
    fixture(false, |model| {
        let mut bytes = [[0; 256]; 2];
        let mut slots = bytes.each_mut().map(|b| CallerReportOutboxSlot::new(b));
        let mut queue = CallerReportOutbox::new(&mut slots, queue_limits(2), 7, u64::MAX).unwrap();
        let mut clock =
            CallerMmsReportSampleClock::new(config(ReportClass::Buffered, 4, None), 3).unwrap();
        clock.enable(0).unwrap();
        clock.request_general_interrogation(1).unwrap();
        assert_eq!(
            model
                .publish_snapshot_reports(CallerMmsSnapshotPublication {
                    outbox: &mut queue,
                    plans: &[],
                    projection: CallerMmsReadLimits::default(),
                    encoding: CallerIedReportEncodeLimits::default(),
                    values: &mut [],
                    packets: &mut [],
                    inclusion: &mut [],
                    lengths: &mut [],
                    now: u64::MAX,
                })
                .unwrap(),
            None
        );
        let bindings = members();
        let sample = clock.prepare(1).unwrap().unwrap();
        let first = plan(&sample, &bindings[..1]);
        let plans = [
            CallerMmsSnapshotReportPlan {
                header: CallerIedReportHeader {
                    options: [0x54, 0x40],
                    subsequence: Some(0),
                    more_segments: true,
                    ..first.header
                },
                ..first
            },
            CallerMmsSnapshotReportPlan {
                header: CallerIedReportHeader {
                    options: [0x54, 0x40],
                    subsequence: Some(1),
                    ..first.header
                },
                members: &bindings[1..],
                ..first
            },
        ];
        assert!(matches!(
            publish(sample, model, &mut queue, &plans, 1),
            Err(CallerMmsReportSampleError::Snapshot(
                CallerMmsSnapshotReportError::Reports(CallerReportOutboxError::TokenExhausted)
            ))
        ));
        assert!(queue.is_empty());
        assert_eq!(clock.sequence(), 3);
        let sample = clock.prepare(1).unwrap().unwrap();
        let plans = [plan(&sample, &bindings)];
        assert_eq!(
            publish(sample, model, &mut queue, &plans, 1)
                .unwrap()
                .first
                .serial,
            u64::MAX
        );
        assert_eq!(clock.sequence(), 4);
        assert_eq!(clock.wake_at(), None);
    });
}
