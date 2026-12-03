//! One completion transaction across original feedback, report windows and routed history.
use super::*;
use openiec61850_mms::{
    caller_ied::{rcb::TriggerOptions, report::*},
    journal::*,
};
const REFERENCE: &str = "LD0/CSWI1.Pos.stVal";
fn mapping() -> CallerMmsReportMemberMapping<'static> {
    CallerMmsReportMemberMapping {
        index: 0,
        source: 0,
        selection: None,
        reference: Some(REFERENCE),
        reason: None,
    }
}
fn bindings() -> [CallerMmsEventBinding<'static>; 1] {
    [CallerMmsEventBinding {
        member: mapping(),
        declaration: TriggerOptions::from_wire(0x40).unwrap(),
        updated: true,
    }]
}
fn record(valid: bool) -> CallerMmsJournalRecord<'static> {
    CallerMmsJournalRecord {
        entry_id: b"feedback",
        time: if valid { &[0, 0, 0, 1] } else { &[0, 0, 1] },
        time_key: 1,
        tags: &[b"stVal"],
    }
}
fn begin(
    control: &mut CallerMmsControlService<'_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
) {
    let mut encoded = [0; 256];
    let n = command(&mut encoded, true, 8, 0, 0);
    let mut policy = Policy {
        allow: true,
        calls: 0,
    };
    let mut handler = |_: CallerControlOperation<'_>| Ok::<(), u16>(());
    dispatch(
        control,
        model,
        OPER,
        Some(&encoded[..n]),
        OWNER,
        0,
        &mut policy,
        &mut handler,
        &mut [0; 512],
    )
    .unwrap();
}
#[test]
fn late_rcb_and_history_refusal_preserve_enhanced_control_then_commit_all_once() {
    for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
        fixture(ControlModel::DirectEnhanced, |model| {
            let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
            let mut control = endpoint(
                ControlModel::DirectEnhanced,
                model,
                &mut cv,
                &mut origin,
                &mut selection,
                &mut accepted,
                &mut info,
            );
            begin(&mut control, model);
            let pending = control.state();
            let mut retained = [[[0; 32]; 1]; 2];
            let mut slots = retained.each_mut().map(|row| {
                row.each_mut()
                    .map(|b| CallerMmsReportChangeSlot::new(Some(REFERENCE), b))
            });
            let mut runtimes = slots.each_mut().map(|slots| {
                let buffer =
                    CallerMmsReportChangeBuffer::attach(slots, 5, DataLimits::default(), 1)
                        .unwrap();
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
                runtime.reserve(OWNER).unwrap();
                runtime.enable(OWNER, 0).unwrap();
                runtime
            });
            let mut journal_bytes = [0; 256];
            let mut journal_slots = [CallerJournalRecordSlot::new(&mut journal_bytes)];
            let mut journal = CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"history"),
                &mut journal_slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap();
            let names = [STATUS];
            let values = [BorrowedData::Boolean(true)];
            let completion = ControlCompletion {
                association: OWNER,
                number: 8,
                termination: CommandTermination::Success,
                variables: BorrowedVariables::from_names(&names),
                values: BorrowedDataValues::from_slice(&values),
            };
            for attempt in 0..3 {
                let result = {
                    let mut declarations = [bindings(); 2];
                    if attempt == 0 {
                        declarations[1][0].member.reference = Some("wrong");
                    }
                    let mut members = [[mapping()]; 2];
                    let mut previous = [[0; 32]; 2];
                    let mut candidate = [[0; 32]; 2];
                    let mut buffers = [[[0; 32]; 1]; 2];
                    let mut event_values = buffers
                        .each_mut()
                        .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
                    let mut staging = declarations
                        .iter()
                        .zip(members.iter_mut())
                        .zip(previous.iter_mut())
                        .zip(candidate.iter_mut())
                        .zip(event_values.iter_mut())
                        .map(|((((bindings, members), previous), candidate), values)| {
                            CallerMmsReportEventStaging {
                                bindings,
                                members,
                                previous,
                                candidate,
                                values,
                                projection: CallerMmsReadLimits::default(),
                            }
                        });
                    let [first, second] = &mut runtimes;
                    let mut targets = [
                        CallerMmsReportEventTarget::new(first, staging.next().unwrap()),
                        CallerMmsReportEventTarget::new(second, staging.next().unwrap()),
                    ];
                    let mut bytes = [0; 32];
                    let mut candidates = [CallerMmsWriteBuffer::new(&mut bytes)];
                    control.complete_events(
                        model,
                        completion,
                        &mut candidates,
                        1,
                        &mut targets,
                        Some((&mut journal, record(attempt != 1))),
                    )
                };
                if attempt < 2 {
                    assert!(matches!(result, Err(ControlServiceError::Publication(_))));
                    assert_eq!(control.state(), pending);
                    assert!(control.information(OWNER).is_none());
                    assert_eq!(journal.len(), 0);
                    for runtime in &runtimes {
                        assert_eq!(runtime.changes().pending_count(), 0);
                        assert_eq!(runtime.changes().ready_at(), None);
                    }
                    assert_eq!(
                        model.get(STATUS).unwrap().value().unwrap(),
                        BorrowedData::Boolean(false)
                    );
                } else {
                    result.unwrap();
                    assert_eq!(control.state(), ControlState::Idle);
                    assert!(control.information(OWNER).is_some());
                    assert_eq!(journal.len(), 1);
                    assert_eq!(
                        model.get(STATUS).unwrap().value().unwrap(),
                        BorrowedData::Boolean(true)
                    );
                    for runtime in &runtimes {
                        assert_eq!(runtime.changes().pending_count(), 1);
                        assert_eq!(runtime.changes().ready_at(), Some(6));
                    }
                    assert!(
                        control
                            .complete_events(model, completion, &mut [], 1, &mut [], None)
                            .is_err()
                    );
                    assert_eq!(journal.len(), 1);
                }
            }
        });
    }
}

#[test]
fn routed_completion_reserves_all_lcbs_and_journals_before_feedback_and_termination() {
    fixture(ControlModel::DirectEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut control = endpoint(
            ControlModel::DirectEnhanced,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        begin(&mut control, model);
        let pending = control.state();
        let mut retained = [[[0; 256]; 1]; 2];
        let mut slots = retained.each_mut().map(|row| {
            row.each_mut()
                .map(|bytes| CallerJournalRecordSlot::new(bytes))
        });
        let mut journals = slots.each_mut().map(|slots| {
            CallerJournalStore::attach(
                ObjectName::VmdSpecific(b"history"),
                slots,
                CallerJournalStoreLimits::default(),
            )
            .unwrap()
        });
        let mut report_bytes = [0; 32];
        let mut report_slots = [CallerMmsReportChangeSlot::new(
            Some(REFERENCE),
            &mut report_bytes,
        )];
        let buffer =
            CallerMmsReportChangeBuffer::attach(&mut report_slots, 5, DataLimits::default(), 1)
                .unwrap();
        let mut runtime = CallerMmsReportRuntime::new(
            CallerMmsReportSampleConfig {
                class: ReportClass::Buffered,
                triggers: TriggerOptions::from_wire(0x40).unwrap(),
                integrity_period: None,
            },
            9,
            buffer,
        )
        .unwrap();
        runtime.reserve(OWNER).unwrap();
        runtime.enable(OWNER, 0).unwrap();
        let mut controls = core::array::from_fn::<_, 2, _>(|_| {
            let mut c = CallerMmsLogControl::new(1, TriggerOptions::from_wire(0x40).unwrap());
            c.configure(0, true, c.triggers()).unwrap();
            c
        });
        let names = [STATUS];
        let values = [BorrowedData::Boolean(true)];
        let completion = ControlCompletion {
            association: OWNER,
            number: 8,
            termination: CommandTermination::Failure {
                additional_cause: 9,
            },
            variables: BorrowedVariables::from_names(&names),
            values: BorrowedDataValues::from_slice(&values),
        };
        for succeeds in [false, true] {
            {
                let declarations = bindings();
                let mut members = [[mapping()]; 2];
                let mut previous = [[0; 32]; 2];
                let mut candidate = [[0; 32]; 2];
                let mut buffers = [[[0; 32]; 1]; 2];
                let mut event_values = buffers
                    .each_mut()
                    .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
                let mut staging = members
                    .iter_mut()
                    .zip(previous.iter_mut())
                    .zip(candidate.iter_mut())
                    .zip(event_values.iter_mut())
                    .map(|(((members, previous), candidate), values)| {
                        CallerMmsReportEventStaging {
                            bindings: &declarations,
                            members,
                            previous,
                            candidate,
                            values,
                            projection: CallerMmsReadLimits::default(),
                        }
                    });
                let [first, second] = &mut journals;
                let mut reservations = [[None]; 2];
                let [pa, pb] = &mut reservations;
                let mut destinations = [
                    CallerMmsLogJournalDestination {
                        journal: first,
                        pending: pa,
                    },
                    CallerMmsLogJournalDestination {
                        journal: second,
                        pending: pb,
                    },
                ];
                let [first, second] = &mut controls;
                let mut logs = [
                    CallerMmsRoutedLogEventTarget {
                        destination: 0,
                        producer: CallerMmsSharedLogEventTarget {
                            control: first,
                            staging: staging.next().unwrap(),
                            record: Some(record(true)),
                        },
                    },
                    CallerMmsRoutedLogEventTarget {
                        destination: 1,
                        producer: CallerMmsSharedLogEventTarget {
                            control: second,
                            staging: staging.next().unwrap(),
                            record: if succeeds { Some(record(true)) } else { None },
                        },
                    },
                ];
                let mut gates = [None, None];
                let mut batches = [None, None];
                let mut bytes = [0; 32];
                let mut candidates = [CallerMmsWriteBuffer::new(&mut bytes)];
                let mut rm = [mapping()];
                let mut previous = [0; 32];
                let mut candidate = [0; 32];
                let mut report_value = [0; 32];
                let mut rv = [CallerMmsWriteBuffer::new(&mut report_value)];
                let mut targets = [CallerMmsReportEventTarget::new(
                    &mut runtime,
                    CallerMmsReportEventStaging {
                        bindings: &declarations,
                        members: &mut rm,
                        previous: &mut previous,
                        candidate: &mut candidate,
                        values: &mut rv,
                        projection: CallerMmsReadLimits::default(),
                    },
                )];
                let result = control.complete_routed_logs(
                    model,
                    completion,
                    &mut candidates,
                    1,
                    &mut targets,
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
            for producer in &controls {
                assert_eq!(producer.entries(), u64::from(succeeds));
                assert_eq!(producer.last_now(), Some(u64::from(succeeds)));
            }
            assert_eq!(
                model.get(STATUS).unwrap().value().unwrap(),
                BorrowedData::Boolean(succeeds)
            );
            assert_eq!(runtime.changes().pending_count(), usize::from(succeeds));
            assert_eq!(runtime.changes().ready_at(), succeeds.then_some(6));
            if succeeds {
                assert_eq!(control.state(), ControlState::Idle);
                assert!(control.information(OWNER).is_some());
            } else {
                assert_eq!(control.state(), pending);
                assert!(control.information(OWNER).is_none());
            }
        }
    });
}

#[test]
fn original_service_completion_routes_feedback_and_history_without_external_candidate_buffers() {
    fixture(ControlModel::DirectEnhanced, |model| {
        let (mut cv, mut origin, mut selection, mut accepted, mut info) = buffers!();
        let mut control = endpoint(
            ControlModel::DirectEnhanced,
            model,
            &mut cv,
            &mut origin,
            &mut selection,
            &mut accepted,
            &mut info,
        );
        begin(&mut control, model);
        let mut slots = [];
        let mut lists =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        let mut policy = LocalPolicy;
        let mut bytes = [0; 256];
        let mut candidates = [CallerMmsWriteBuffer::new(&mut bytes)];
        let mut results = [WriteResult::Failure(0)];
        let mut services = CallerMmsLocalDataServices::new(
            model,
            &mut lists,
            OWNER.id,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut candidates,
                write_results: &mut results,
            },
            CallerMmsDataServiceLimits::default(),
        )
        .unwrap();
        let names = [STATUS];
        let values = [BorrowedData::Boolean(true)];
        let mut completion = ControlCompletion {
            association: RECONNECTED,
            number: 8,
            termination: CommandTermination::Success,
            variables: BorrowedVariables::from_names(&names),
            values: BorrowedDataValues::from_slice(&values),
        };
        let mut history = [0; 256];
        let mut slots = [CallerJournalRecordSlot::new(&mut history)];
        let mut journal = CallerJournalStore::attach(
            ObjectName::VmdSpecific(b"history"),
            &mut slots,
            CallerJournalStoreLimits::default(),
        )
        .unwrap();
        assert_eq!(
            services.complete_control_events(
                &mut control,
                completion,
                1,
                &mut [],
                Some((&mut journal, record(true)))
            ),
            Err(ControlServiceError::Association)
        );
        assert_eq!(journal.len(), 0);
        assert!(control.information(OWNER).is_none());
        completion.association = OWNER;
        services
            .complete_control_events(
                &mut control,
                completion,
                1,
                &mut [],
                Some((&mut journal, record(true))),
            )
            .unwrap();
        assert_eq!(journal.len(), 1);
        assert_eq!(control.state(), ControlState::Idle);
        assert!(control.information(OWNER).is_some());
        assert_eq!(
            model.get(STATUS).unwrap().value().unwrap(),
            BorrowedData::Boolean(true)
        );
    });
}
