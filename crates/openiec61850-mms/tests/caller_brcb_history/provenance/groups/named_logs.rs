//! Protected qualified report/log publication keeps every original owner on late refusal.
use super::*;

#[test]
fn protected_named_reports_and_multiple_logs_retry_without_partial_publication() {
    with_model(|model| {
        model.enable_versioning(701).unwrap();
        with_runtimes(|first, second| {
            enable(first);
            enable(second);
            with_registry(|registry, identities| {
                let sources = [
                    (identities[0], bindings()[0]),
                    (identities[1], bindings()[1]),
                ];
                let triggers =
                    openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x50).unwrap();
                let mut controls = [
                    CallerMmsLogControl::new(1, triggers),
                    CallerMmsLogControl::new(1, triggers),
                ];
                for control in &mut controls {
                    control.configure(0, true, triggers).unwrap();
                }
                let mut journal_bytes = [[[0; 256]; 2]; 2];
                let mut slots = journal_bytes
                    .each_mut()
                    .map(|bank| bank.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
                let mut index = 0;
                let mut journals = slots.each_mut().map(|slots| {
                    let limits = CallerJournalStoreLimits {
                        max_records: if index == 0 { 2 } else { 1 },
                        ..Default::default()
                    };
                    let name = ObjectName::VmdSpecific(if index == 0 { b"one" } else { b"two" });
                    index += 1;
                    CallerJournalStore::attach(name, slots, limits).unwrap()
                });
                let calls = core::cell::Cell::new(0);
                let mut policy = Policy { calls: &calls };
                let mut write_bytes = [[0; 16]; 2];
                let mut write_scratch =
                    write_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                let mut write_results = [WriteResult::Success; 2];
                let mut service = CallerMmsLocalDataServices::new(
                    model,
                    registry,
                    OWNER.id,
                    &mut policy,
                    CallerMmsDataServiceBuffers {
                        write_scratch: &mut write_scratch,
                        write_results: &mut write_results,
                    },
                    Default::default(),
                )
                .unwrap();
                // Full late journal, stale source and tiny ACK must all leave the same windows
                // usable by a lower-time retry. Only explicit journal maintenance changes storage.
                for phase in 0..5 {
                    if phase == 4 {
                        assert_eq!(journals[1].remove_oldest(1), 1);
                    }
                    let tiny = phase == 0;
                    let stale = phase == 3;
                    let now = if phase == 1 {
                        1
                    } else if phase == 4 {
                        2
                    } else {
                        100
                    };
                    let data = [BorrowedData::Boolean(phase < 2); 2];
                    let request = BorrowedServerRequest {
                        invoke_id: 17,
                        value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_names(&[A, B]),
                            ),
                            values: BorrowedDataValues::from_slice(&data),
                        }),
                    };
                    let maps = [0, 1].map(|source| CallerMmsReportMemberMapping {
                        index: 0,
                        source,
                        selection: None,
                        reference: None,
                        reason: None,
                    });
                    let bindings = maps.map(|member| {
                        [CallerMmsEventBinding {
                            member,
                            declaration: triggers,
                            updated: true,
                        }]
                    });
                    let mut members = maps.map(|m| [m]);
                    let (mut old, mut new, mut bytes) = ([[0; 16]; 2], [[0; 16]; 2], [[0; 16]; 2]);
                    let mut values = bytes.each_mut().map(|b| [CallerMmsWriteBuffer::new(b)]);
                    let staging = members
                        .iter_mut()
                        .zip(old.iter_mut())
                        .zip(new.iter_mut())
                        .zip(values.iter_mut())
                        .zip(bindings.iter())
                        .map(|((((members, previous), candidate), values), bindings)| {
                            CallerMmsReportEventStaging {
                                bindings,
                                members,
                                previous,
                                candidate,
                                values,
                                projection: Default::default(),
                            }
                        });
                    let id = [if phase == 1 { 1 } else { 2 }];
                    let mut logs = controls
                        .iter_mut()
                        .zip(journals.iter_mut())
                        .zip(staging)
                        .enumerate()
                        .map(
                            |(i, ((control, journal), staging))| CallerMmsLogEventTarget {
                                control,
                                journal,
                                staging,
                                record: Some(CallerMmsJournalRecord {
                                    entry_id: &id,
                                    time: &[0; 6],
                                    time_key: now,
                                    tags: if i == 0 {
                                        &[b"a", b"b"]
                                    } else {
                                        &[b"other-a", b"other-b"]
                                    },
                                }),
                            },
                        )
                        .collect::<Vec<_>>();
                    let mut pending = [None, None];
                    let mut selected = sources;
                    if stale {
                        selected[1].0.generation += 1;
                    }
                    let mut output = [0xa5; 256];
                    let result = with_targets(first, second, |targets| {
                        service.handle_service_buffered_named_group_lcbs(
                            request,
                            if tiny { &mut output[..1] } else { &mut output },
                            targets,
                            now,
                            &selected,
                            &mut logs,
                            &mut pending,
                        )
                    });
                    assert!(pending.iter().all(Option::is_none));
                    drop(logs);
                    let success = phase == 1 || phase == 4;
                    assert_eq!(result.is_ok(), success, "phase={phase} result={result:?}");
                    if success {
                        assert_eq!(result.unwrap().1, 2);
                    } else {
                        assert_eq!(output, [0xa5; 256]);
                    }
                    if tiny {
                        assert_eq!(calls.get(), 0);
                    }
                    let expected = phase != 0 && phase != 4;
                    assert_eq!(
                        service.model().get(A).unwrap().value().unwrap(),
                        BorrowedData::Boolean(expected)
                    );
                    assert_eq!(
                        service.model().get(B).unwrap().value().unwrap(),
                        BorrowedData::Boolean(expected)
                    );
                    assert_eq!(
                        journals[0].len(),
                        if phase == 0 {
                            0
                        } else if phase == 4 {
                            2
                        } else {
                            1
                        }
                    );
                    assert_eq!(journals[1].len(), usize::from(phase != 0));
                    for (journal_index, journal) in journals.iter().enumerate() {
                        for entry_index in 0..journal.len() {
                            let entry = journal.entry_at(entry_index).unwrap();
                            let original = phase != 4 || journal_index == 0 && entry_index == 0;
                            assert_eq!(entry.variables.len(), 2);
                            assert_eq!(
                                entry.cursor.entry_id,
                                if original { &[1][..] } else { &[2][..] }
                            );
                            for variable in entry.variables.iter() {
                                assert_eq!(variable.value, BorrowedData::Boolean(original));
                            }
                        }
                    }
                    for (runtime, identity) in [(&*first, identities[0]), (&*second, identities[1])]
                    {
                        assert_eq!(runtime.changes().pending_count(), usize::from(phase != 0));
                        assert_eq!(
                            runtime
                                .changes()
                                .provenance()
                                .map(CallerMmsReportProvenance::dataset),
                            (phase != 0).then_some(identity)
                        );
                        assert_eq!(runtime.clock().sequence(), 0);
                    }
                }
                assert_eq!(first.changes().ready_at(), Some(6));
                assert_eq!(second.changes().ready_at(), Some(6));
            });
        });
    });
}
