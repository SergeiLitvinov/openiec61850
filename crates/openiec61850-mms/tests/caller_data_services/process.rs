//! Physical input events through the original service owner, independent of peer Write policy.
#![allow(
    clippy::too_many_lines,
    reason = "Follow original model, report payload and journals through late refusals and a complete successful retry"
)]
use super::*;
use openiec61850_mms::{
    caller_ied::{rcb::TriggerOptions, report::*},
    journal::*,
};
const OWNER: CallerMmsReportAssociation = CallerMmsReportAssociation {
    id: 7,
    generation: 1,
};
fn mappings() -> [CallerMmsReportMemberMapping<'static>; 2] {
    [0, 1].map(|index| CallerMmsReportMemberMapping {
        index,
        source: index,
        selection: None,
        reference: Some(if index == 0 { "LD/a" } else { "LD/b" }),
        reason: None,
    })
}
fn bindings() -> [CallerMmsEventBinding<'static>; 2] {
    mappings().map(|member| CallerMmsEventBinding {
        member,
        declaration: TriggerOptions::from_wire(0x40).unwrap(),
        updated: true,
    })
}
fn record(second: bool) -> CallerMmsJournalRecord<'static> {
    CallerMmsJournalRecord {
        entry_id: if second { b"two" } else { b"one" },
        time: &[0, 0, 0, 1],
        time_key: if second { 2 } else { 1 },
        tags: &[b"a", b"b"],
    }
}
fn stage(
    services: &mut CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, Policy<'_>>,
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    now: u64,
    proposed: [i64; 2],
    journal: Option<(
        &mut CallerJournalStore<'_, '_, '_>,
        CallerMmsJournalRecord<'_>,
    )>,
) -> Result<usize, CallerMmsDataServiceError> {
    let proposed = proposed.map(BorrowedData::Integer);
    let binding = bindings();
    let mut members = mappings();
    let mut previous = [0; 32];
    let mut candidate = [0; 32];
    let mut bytes = [[0; 32]; 2];
    let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let staging = CallerMmsReportEventStaging {
        bindings: &binding,
        members: &mut members,
        previous: &mut previous,
        candidate: &mut candidate,
        values: &mut values,
        projection: CallerMmsReadLimits::default(),
    };
    let mut targets = [CallerMmsReportEventTarget::new(runtime, staging)];
    services.stage_process_events(
        BorrowedVariables::from_names(&NAMES),
        BorrowedDataValues::from_slice(&proposed),
        now,
        &mut targets,
        journal,
    )
}
fn runtime(class: ReportClass, test: impl FnOnce(&mut CallerMmsReportRuntime<'_, '_, '_>)) {
    let mut bytes = [[0; 32]; 2];
    let [a, b] = &mut bytes;
    let mut slots = [
        CallerMmsReportChangeSlot::new(Some("LD/a"), a),
        CallerMmsReportChangeSlot::new(Some("LD/b"), b),
    ];
    let buffer =
        CallerMmsReportChangeBuffer::attach(&mut slots, 5, DataLimits::default(), 2).unwrap();
    let mut runtime = CallerMmsReportRuntime::new(
        CallerMmsReportSampleConfig {
            class,
            triggers: TriggerOptions::from_wire(0x40).unwrap(),
            integrity_period: None,
        },
        9,
        buffer,
    )
    .unwrap();
    test(&mut runtime);
}
fn publish(
    runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
    class: ReportClass,
    queue: &mut CallerReportOutbox<'_, '_>,
) {
    let CallerMmsReportRuntimeWork::Buffered(turn) = runtime.prepare_next(OWNER, 6).unwrap() else {
        panic!()
    };
    let header = turn.header(CallerIedReportHeader {
        report_id: "inputs",
        class,
        options: [0x54, 0],
        sequence: Some(0),
        timestamp: None,
        data_set: None,
        buffer_overflow: if class == ReportClass::Buffered {
            Some(false)
        } else {
            None
        },
        entry_id: None,
        configuration_revision: None,
        subsequence: None,
        more_segments: false,
        member_count: 2,
    });
    let plans = [CallerMmsBufferedReportPlan {
        header,
        first_member: 0,
        end_member: 2,
        not_before: 6,
        deadline: 20,
    }];
    let mut bytes = [0; 256];
    let mut packets = [CallerMmsWriteBuffer::new(&mut bytes)];
    turn.publish(CallerMmsBufferedPublication {
        outbox: queue,
        plans: &plans,
        encoding: CallerIedReportEncodeLimits::default(),
        packets: &mut packets,
        inclusion: &mut [0],
        lengths: &mut [0],
        now: 6,
    })
    .unwrap();
}
#[test]
fn process_service_commits_inputs_history_and_original_report_window_without_peer_permission() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        fixture_config_writable(
            Some(0),
            false,
            CallerMmsDataServiceLimits::default(),
            false,
            false,
            |services, calls| {
                runtime(class, |runtime| {
                    let mut bytes = [[0; 256]; 2];
                    let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
                    let mut journal = CallerJournalStore::attach(
                        ObjectName::VmdSpecific(b"log"),
                        &mut slots,
                        CallerJournalStoreLimits::default(),
                    )
                    .unwrap();
                    assert_eq!(
                        stage(
                            services,
                            runtime,
                            0,
                            [10, 20],
                            Some((&mut journal, record(false)))
                        )
                        .unwrap(),
                        0
                    );
                    assert_eq!(runtime.changes().pending_count(), 0);
                    runtime.reserve(OWNER).unwrap();
                    runtime.enable(OWNER, 0).unwrap();
                    assert!(
                        stage(
                            services,
                            runtime,
                            9,
                            [30, 40],
                            Some((&mut journal, record(false)))
                        )
                        .is_err()
                    );
                    assert_eq!(journal.len(), 1);
                    assert_eq!(runtime.changes().pending_count(), 0);
                    assert_eq!(
                        services.model().get(NAMES[0]).unwrap().value().unwrap(),
                        BorrowedData::Integer(10)
                    );
                    assert_eq!(
                        stage(
                            services,
                            runtime,
                            1,
                            [30, 40],
                            Some((&mut journal, record(true)))
                        )
                        .unwrap(),
                        2
                    );
                    assert_eq!(journal.len(), 2);
                    assert_eq!(runtime.changes().ready_at(), Some(6));
                    assert!(stage(services, runtime, 6, [50, 60], None).is_err());
                    assert_eq!(
                        services.model().get(NAMES[0]).unwrap().value().unwrap(),
                        BorrowedData::Integer(30)
                    );
                    let mut bytes = [0; 256];
                    let mut slots = [CallerReportOutboxSlot::new(&mut bytes)];
                    let mut queue = CallerReportOutbox::new(
                        &mut slots,
                        CallerReportOutboxLimits {
                            maximum_reports: 1,
                            maximum_report_bytes: 256,
                            maximum_total_bytes: 256,
                            encoding: CallerIedReportEncodeLimits::default(),
                        },
                        7,
                        1,
                    )
                    .unwrap();
                    publish(runtime, class, &mut queue);
                    let head = queue.front().unwrap();
                    let decoded=CallerIedReport::decode(openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(head.encoded,openiec61850_mms::variable_access::information_report::InformationReportLimits::default()).unwrap(),class,2).unwrap();
                    assert_eq!(decoded.sequence, Some(9));
                    let mut values = decoded.members().map(|m| m.value);
                    assert_eq!(
                        values.next(),
                        Some(BorrowedAccessResult::Success(BorrowedData::Integer(30)))
                    );
                    assert_eq!(
                        values.next(),
                        Some(BorrowedAccessResult::Success(BorrowedData::Integer(40)))
                    );
                    assert_eq!(runtime.clock().sequence(), 10);
                    assert_eq!(runtime.changes().pending_count(), 0);
                    assert_eq!(calls.get(), 0);
                    assert_eq!(services.model().writable(NAMES[0]), Some(false));
                    let mut output = [0x66; 128];
                    assert!(
                        services
                            .handle_service(
                                write(&NAMES, &[BorrowedData::Integer(99); 2]),
                                &mut output
                            )
                            .is_err()
                    );
                    assert_eq!(output, [0x66; 128]);
                });
            },
        );
    }
}
#[test]
fn process_service_routed_logs_refuse_late_missing_record_then_publish_all_original_owners() {
    fixture_config_writable(
        Some(0),
        false,
        CallerMmsDataServiceLimits::default(),
        false,
        false,
        |services, calls| {
            let mut data = [[[0; 256]; 1]; 2];
            let mut slots = data
                .each_mut()
                .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
            let mut journals = slots.each_mut().map(|slots| {
                CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"log"),
                    slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap()
            });
            let mut controls = core::array::from_fn::<_, 2, _>(|_| {
                let mut c = CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x40).unwrap());
                c.configure(0, true, c.triggers()).unwrap();
                c
            });
            for succeeds in [false, true] {
                {
                    let binding = bindings();
                    let mut members = [mappings(); 2];
                    let mut old = [[0; 32]; 2];
                    let mut new = [[0; 32]; 2];
                    let mut bytes = [[[0; 32]; 2]; 2];
                    let mut values = bytes
                        .each_mut()
                        .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
                    let mut staging = members
                        .iter_mut()
                        .zip(old.iter_mut())
                        .zip(new.iter_mut())
                        .zip(values.iter_mut())
                        .map(|(((members, previous), candidate), values)| {
                            CallerMmsReportEventStaging {
                                bindings: &binding,
                                members,
                                previous,
                                candidate,
                                values,
                                projection: CallerMmsReadLimits::default(),
                            }
                        });
                    let [a, b] = &mut journals;
                    let mut pending = [[None]; 2];
                    let [pa, pb] = &mut pending;
                    let mut destinations = [
                        CallerMmsLogJournalDestination {
                            journal: a,
                            pending: pa,
                        },
                        CallerMmsLogJournalDestination {
                            journal: b,
                            pending: pb,
                        },
                    ];
                    let [a, b] = &mut controls;
                    let mut logs = [
                        CallerMmsRoutedLogEventTarget {
                            destination: 0,
                            producer: CallerMmsSharedLogEventTarget {
                                control: a,
                                staging: staging.next().unwrap(),
                                record: Some(record(false)),
                            },
                        },
                        CallerMmsRoutedLogEventTarget {
                            destination: 1,
                            producer: CallerMmsSharedLogEventTarget {
                                control: b,
                                staging: staging.next().unwrap(),
                                record: if succeeds { Some(record(false)) } else { None },
                            },
                        },
                    ];
                    let mut gates = [None, None];
                    let mut batches = [None, None];
                    let values = [BorrowedData::Integer(10), BorrowedData::Integer(20)];
                    let result = services.stage_process_events_routed_logs(
                        BorrowedVariables::from_names(&NAMES),
                        BorrowedDataValues::from_slice(&values),
                        if succeeds { 1 } else { 9 },
                        &mut [],
                        CallerMmsRoutedLogGroup {
                            destinations: &mut destinations,
                            logs: &mut logs,
                            pending: CallerMmsRoutedLogPending {
                                controls: &mut gates,
                                journals: &mut batches,
                            },
                        },
                    );
                    assert_eq!(result.is_ok(), succeeds);
                    assert!(gates.iter().all(Option::is_none));
                    assert!(batches.iter().all(Option::is_none));
                }
                for journal in &journals {
                    assert_eq!(journal.len(), usize::from(succeeds));
                }
                for control in &controls {
                    assert_eq!(control.entries(), u64::from(succeeds));
                    assert_eq!(control.last_now(), Some(u64::from(succeeds)));
                }
                assert_eq!(
                    services.model().get(NAMES[0]).unwrap().value().unwrap(),
                    BorrowedData::Integer(if succeeds { 10 } else { 1 })
                );
            }
            assert_eq!(calls.get(), 0);
            assert_eq!(services.model().writable(NAMES[0]), Some(false));
        },
    );
}
