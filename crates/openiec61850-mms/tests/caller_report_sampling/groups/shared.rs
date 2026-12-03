//! One shared history, distinct producers and RCBs: global identity/order/quota and late abort.
use super::*;
use core::cell::Cell;
use openiec61850_mms::runner::BorrowedMmsRequest;
#[derive(Clone, Copy, PartialEq)]
enum Failure {
    Duplicate,
    Order,
    Missing,
    LogBinding,
    ReportBinding,
    Capacity,
}
#[test]
fn shared_log_producers_abort_late_refusals_then_retry_at_a_lower_clock_without_partial_state() {
    for failure in [
        Failure::Duplicate,
        Failure::Order,
        Failure::Missing,
        Failure::LogBinding,
        Failure::ReportBinding,
        Failure::Capacity,
    ] {
        fixture(true, |model| {
            streams(true, 7, |streams| {
                let mut bytes = [[0; 256]; 2];
                let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
                let mut limits = CallerJournalStoreLimits::default();
                if failure == Failure::Capacity {
                    limits.max_records = 1;
                }
                let mut journal = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"shared"),
                    &mut slots,
                    limits,
                )
                .unwrap();
                let mut controls = core::array::from_fn::<_, 2, _>(|index| {
                    let triggers = TriggerOptions::from_wire(0x40).unwrap();
                    let mut control = if index == 0 {
                        CallerMmsLogControl::new_with_reason_code(2, triggers)
                    } else {
                        CallerMmsLogControl::new(2, triggers)
                    };
                    control.configure(0, true, control.triggers()).unwrap();
                    control
                });
                let original = NAMES.map(|n| model.get(n).unwrap().encoded().to_vec());
                assert!(
                    stage_shared(
                        model,
                        streams,
                        &mut controls,
                        &mut journal,
                        9,
                        Some(failure)
                    )
                    .is_err()
                );
                assert_eq!(journal.len(), 0);
                assert_eq!(journal.retained_bytes(), 0);
                assert_eq!(
                    NAMES.map(|n| model.get(n).unwrap().encoded().to_vec()),
                    original
                );
                for control in &controls {
                    assert_eq!(control.entries(), 0);
                    assert_eq!(control.last_now(), Some(0));
                }
                for stream in streams.iter() {
                    assert_eq!(stream.changes().pending_count(), 0);
                    assert_eq!(stream.changes().ready_at(), None);
                }
                if failure == Failure::Capacity {
                    controls[1]
                        .configure(0, false, controls[1].triggers())
                        .unwrap();
                    assert!(
                        stage_shared(model, streams, &mut controls, &mut journal, 1, None).is_ok()
                    );
                    assert_eq!(journal.len(), 1);
                    assert_eq!(controls[0].entries(), 1);
                    assert_eq!(controls[1].entries(), 0);
                    assert_eq!(controls[1].last_now(), Some(1));
                } else {
                    assert_eq!(
                        stage_shared(model, streams, &mut controls, &mut journal, 1, None).unwrap(),
                        4
                    );
                    assert_eq!(journal.len(), 2);
                    assert_eq!(journal.entry_at(0).unwrap().cursor.entry_id, b"one");
                    assert_eq!(journal.entry_at(1).unwrap().cursor.entry_id, b"two");
                    for control in &controls {
                        assert_eq!(control.entries(), 1);
                        assert_eq!(control.last_now(), Some(1));
                    }
                    assert_eq!(streams[0].changes().ready_at(), Some(6));
                    assert_eq!(streams[1].changes().ready_at(), Some(8));
                    for i in 0..2 {
                        let entry = journal.entry_at(i).unwrap();
                        let mut first = entry.variables.iter().next().unwrap().value;
                        if i == 0 {
                            let BorrowedData::Structure(fields) = first else {
                                panic!("expected journal reason")
                            };
                            let mut fields = fields.iter();
                            first = fields.next().unwrap();
                            assert!(
                                matches!(fields.next(), Some(BorrowedData::BitString(bits)) if bits.unused_bits == 2 && bits.bytes == [0x40])
                            );
                            assert!(fields.next().is_none());
                        }
                        let BorrowedData::Array(values) = first else {
                            panic!("original complete parent");
                        };
                        assert_eq!(
                            values.iter().collect::<Vec<_>>(),
                            [BorrowedData::Integer(1), BorrowedData::Integer(10)]
                        );
                    }
                    // A full shared store does not block equal-value/no-log-event writes,
                    // even with a duplicate retained ID and missing second producer metadata.
                    assert!(
                        stage_shared(
                            model,
                            streams,
                            &mut controls,
                            &mut journal,
                            2,
                            Some(Failure::Missing)
                        )
                        .is_ok()
                    );
                    assert_eq!(journal.len(), 2);
                    for control in &controls {
                        assert_eq!(control.entries(), 1);
                        assert_eq!(control.last_now(), Some(2));
                    }
                }
            });
        });
    }
}
fn stage_shared(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    streams: &mut [CallerMmsReportRuntime<'_, '_, '_>; 2],
    controls: &mut [CallerMmsLogControl; 2],
    journal: &mut CallerJournalStore<'_, '_, '_>,
    now: u64,
    failure: Option<Failure>,
) -> Result<usize, CallerMmsReportRuntimeError> {
    let good = bindings();
    let mut bad = good;
    bad[1].member.source = 99;
    let mut members = [mappings(); 4];
    let mut previous = [[0; 64]; 4];
    let mut candidate = [[0; 64]; 4];
    let mut data = [[[0; 64]; 2]; 4];
    let mut values = data
        .each_mut()
        .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
    let mut staging = members
        .iter_mut()
        .zip(previous.iter_mut())
        .zip(candidate.iter_mut())
        .zip(values.iter_mut())
        .enumerate()
        .map(
            |(index, (((members, previous), candidate), values))| CallerMmsReportEventStaging {
                bindings: if (index == 1 && failure == Some(Failure::ReportBinding))
                    || (index == 3 && failure == Some(Failure::LogBinding))
                {
                    &bad
                } else {
                    &good
                },
                members,
                previous,
                candidate,
                values,
                projection: CallerMmsReadLimits::default(),
            },
        );
    let mut reports = streams
        .iter_mut()
        .map(|stream| CallerMmsReportEventTarget::new(stream, staging.next().unwrap()))
        .collect::<Vec<_>>();
    let records = [
        Some(record()),
        if failure == Some(Failure::Missing) {
            None
        } else {
            Some(CallerMmsJournalRecord {
                entry_id: if failure == Some(Failure::Duplicate) {
                    b"one"
                } else {
                    b"two"
                },
                time_key: u64::from(failure != Some(Failure::Order)),
                ..record()
            })
        },
    ];
    let mut logs = controls
        .iter_mut()
        .zip(records)
        .map(|(control, record)| CallerMmsSharedLogEventTarget {
            control,
            record,
            staging: staging.next().unwrap(),
        })
        .collect::<Vec<_>>();
    let mut pending = [None, None];
    let mut journal_pending = [None; 3];
    let result = with_write(model, [10, 20], |prepared| {
        prepared.stage_report_events_shared_log(
            now,
            &mut reports,
            journal,
            &mut logs,
            &mut pending,
            &mut journal_pending,
        )
    });
    assert!(pending.iter().all(Option::is_none));
    assert!(journal_pending.iter().all(Option::is_none));
    result
}

struct Policy<'a> {
    permit: bool,
    calls: &'a Cell<usize>,
}
impl CallerMmsAccessPolicy for Policy<'_> {
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.permit
    }
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.permit
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.permit
    }
}
impl CallerNamedListManagementPolicy for Policy<'_> {}
#[test]
fn protected_shared_journal_named_and_explicit_write_preflight_before_any_publication() {
    for named in [false, true] {
        for (short, permit) in [(true, true), (false, false), (false, true)] {
            fixture(true, |model| {
                let original = NAMES.map(|n| model.get(n).unwrap().encoded().to_vec());
                let mut bytes = [[0; 256]; 2];
                let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
                let mut journal = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"shared"),
                    &mut slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap();
                let mut controls = core::array::from_fn::<_, 2, _>(|_| {
                    let mut c =
                        CallerMmsLogControl::new(2, TriggerOptions::from_wire(0x40).unwrap());
                    c.configure(0, true, c.triggers()).unwrap();
                    c
                });
                let variables = NAMES.map(|name| BorrowedVariableSpecification {
                    name,
                    alternate_access: Some(BorrowedAlternateAccess::Selection(
                        AlternateAccessStep::Index(1),
                    )),
                });
                let values = [BorrowedData::Integer(10), BorrowedData::Integer(20)];
                let list = ObjectName::AssociationSpecific(b"original");
                let mut definition = [0; 512];
                let mut definitions = [CallerNamedListSlot::new(&mut definition)];
                let mut lists = CallerNamedListRegistry::attach(
                    &mut definitions,
                    CallerNamedListLimits::default(),
                )
                .unwrap();
                lists
                    .define(
                        BorrowedNamedVariableList {
                            name: list,
                            variables: BorrowedVariables::from_slice(&variables),
                        },
                        Some(1),
                        true,
                    )
                    .unwrap();
                let request = BorrowedServerRequest {
                    invoke_id: 88,
                    value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: if named {
                            BorrowedVariableAccess::VariableListName(list)
                        } else {
                            BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                                &variables,
                            ))
                        },
                        values: BorrowedDataValues::from_slice(&values),
                    }),
                };
                let calls = Cell::new(0);
                let mut policy = Policy {
                    permit,
                    calls: &calls,
                };
                let mut output = [0xa5; 256];
                let result = {
                    let bindings = bindings();
                    let mut members = [mappings(); 2];
                    let mut previous = [[0; 64]; 2];
                    let mut candidate = [[0; 64]; 2];
                    let mut payload = [[[0; 64]; 2]; 2];
                    let mut buffers = payload
                        .each_mut()
                        .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
                    let records = [
                        record(),
                        CallerMmsJournalRecord {
                            entry_id: b"two",
                            ..record()
                        },
                    ];
                    let mut logs = controls
                        .iter_mut()
                        .zip(members.iter_mut())
                        .zip(previous.iter_mut())
                        .zip(candidate.iter_mut())
                        .zip(buffers.iter_mut())
                        .zip(records)
                        .map(
                            |(((((control, members), previous), candidate), values), record)| {
                                CallerMmsSharedLogEventTarget {
                                    control,
                                    record: Some(record),
                                    staging: CallerMmsReportEventStaging {
                                        bindings: &bindings,
                                        members,
                                        previous,
                                        candidate,
                                        values,
                                        projection: CallerMmsReadLimits::default(),
                                    },
                                }
                            },
                        )
                        .collect::<Vec<_>>();
                    let mut pending = [None, None];
                    let mut journal_pending = [None; 2];
                    let mut model_bytes = [[0; 64]; 2];
                    let mut scratch = model_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                    let mut results = [WriteResult::Success; 2];
                    let mut service = CallerMmsLocalDataServices::new(
                        model,
                        &mut lists,
                        1,
                        &mut policy,
                        CallerMmsDataServiceBuffers {
                            write_scratch: &mut scratch,
                            write_results: &mut results,
                        },
                        CallerMmsDataServiceLimits::default(),
                    )
                    .unwrap();
                    let length = if short { 1 } else { output.len() };
                    service.handle_service_buffered_shared_log(
                        request,
                        &mut output[..length],
                        &mut [],
                        1,
                        CallerMmsSharedLogGroup {
                            journal: &mut journal,
                            logs: &mut logs,
                            pending: &mut pending,
                            journal_pending: &mut journal_pending,
                        },
                    )
                };
                let success = permit && !short;
                assert_eq!(result.is_ok(), success);
                assert_eq!(journal.len(), if success { 2 } else { 0 });
                for control in controls {
                    assert_eq!(control.entries(), u64::from(success));
                    assert_eq!(control.last_now(), Some(u64::from(success)));
                }
                if !success {
                    assert_eq!(output, [0xa5; 256]);
                    assert_eq!(
                        NAMES.map(|n| model.get(n).unwrap().encoded().to_vec()),
                        original
                    );
                }
                if short {
                    assert_eq!(calls.get(), 0);
                }
                if let Ok((used, _)) = result {
                    assert_eq!(
                        decode_write_response_borrowed(&output[..used]).unwrap().0,
                        88
                    );
                }
            });
        }
    }
}
