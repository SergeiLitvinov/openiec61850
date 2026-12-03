//! Original exclusive LCB services alternate MMS, atomic SGCB/RCB publication and ReadJournal.
use super::*;
#[path = "journal_handoff/coordinated.rs"]
mod coordinated;
struct Policy;
impl CallerMmsLcbAccessPolicy for Policy {
    fn authorize_named_list(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        true
    }
}
type Group<'e, 'w, 'v, 'a, 'n, 's, 'm, 'b, 'c> =
    CallerMmsLcbGroupService<'e, 'w, 'v, CallerMmsLcbService<'a, 'n, 's, 'm, 'b, 'c, Policy>>;
const CONTEXT: CallerMmsLcbServiceContext = CallerMmsLcbServiceContext {
    association: OWNER,
    now: 1,
};
fn services(
    read_only_last: bool,
    full_last: bool,
    test: impl FnOnce(&mut Group<'_, '_, '_, '_, '_, '_, '_, '_, '_>),
) {
    let mut bytes = [[[0; 512]; 2]; 2];
    let mut slots = bytes
        .each_mut()
        .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
    let mut index = 0;
    let mut journals = slots.each_mut().map(|slots| {
        let last = index == 1;
        index += 1;
        CallerJournalStore::attach(
            name(if last { b"second" } else { b"first" }),
            slots,
            CallerJournalStoreLimits {
                max_records: if last && full_last { 1 } else { 2 },
                ..Default::default()
            },
        )
        .unwrap()
    });
    if full_last {
        journals[1]
            .append(
                BorrowedJournalDataEntry {
                    entry_id: b"full",
                    time: &[0, 0, 0, 0],
                    variables: BorrowedJournalEncodedVariables::from_slice(&[(
                        b"old",
                        &[0x83, 1, 0xff],
                    )]),
                },
                0,
            )
            .unwrap();
    }
    let mut controls = core::array::from_fn::<_, 2, _>(|_| {
        let mut c = CallerMmsLogControl::new(1, TriggerOptions::from_wire(0x40).unwrap());
        c.configure(0, true, c.triggers()).unwrap();
        c
    });
    let mut policies = [Policy, Policy];
    let mut inputs = controls
        .iter_mut()
        .zip(journals.iter_mut())
        .zip(policies.iter_mut())
        .enumerate();
    let mut endpoints = core::array::from_fn::<_, 2, _>(|_| {
        let (i, ((control, journal), policy)) = inputs.next().unwrap();
        let binding = CallerMmsLcbBinding {
            domain: "LD",
            logical_node: "LLN0",
            name: if i == 0 { "first" } else { "second" },
            data_set: "LD/settings",
            log_reference: if i == 0 { "LD/first" } else { "LD/second" },
        };
        let work = CallerMmsLcbServiceWorkspace {
            attributes: &mut [],
            commands: &mut [],
            results: &mut [],
        };
        let service = if read_only_last && i == 1 {
            CallerMmsLcbService::new(
                control,
                journal,
                binding,
                CONTEXT,
                work,
                policy,
                ServerServiceLimits::default(),
            )
        } else {
            CallerMmsLcbService::new_exclusive(
                control,
                journal,
                binding,
                CONTEXT,
                work,
                policy,
                ServerServiceLimits::default(),
            )
        }
        .unwrap();
        service
            .with_metadata(CallerMmsLcbMetadata {
                maximum_entry_id: 8,
                includes_date: false,
            })
            .unwrap()
    });
    let mut targets = [CallerMmsLcbGroupTarget {
        endpoint: 0,
        target: CallerMmsLcbReadTarget::Attribute(CallerMmsLcbAttribute::Enabled),
    }; 2];
    let mut bytes = [[0; 256]; 2];
    let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut candidates =
        core::array::from_fn::<_, 2, _>(|_| CallerMmsLogControl::new(1, TriggerOptions::default()));
    let mut results = [WriteResult::Success; 2];
    let mut group = CallerMmsLcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut targets,
            values: &mut values,
            candidates: &mut candidates,
            results: &mut results,
        },
    };
    test(&mut group);
}
fn enabled(group: &mut Group<'_, '_, '_, '_, '_, '_, '_, '_, '_>, expected: [bool; 2]) {
    let names = [
        name(b"LLN0$LG$first$LogEna"),
        name(b"LLN0$LG$second$LogEna"),
    ];
    let mut output = [0xa5; 256];
    let n = group
        .handle_service(
            BorrowedServerRequest {
                invoke_id: 81,
                value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&names),
                    ),
                }),
            },
            &mut output,
        )
        .unwrap();
    let (_, values) = decode_read_response_borrowed(&output[..n]).unwrap();
    assert_eq!(values.len(), 2);
    for (value, expected) in values.iter().zip(expected) {
        assert_eq!(
            value,
            BorrowedAccessResult::Success(BorrowedData::Boolean(expected))
        );
    }
}
fn disable(group: &mut Group<'_, '_, '_, '_, '_, '_, '_, '_, '_>, last_only: bool) {
    let names = if last_only {
        &[name(b"LLN0$LG$second$LogEna")][..]
    } else {
        &[
            name(b"LLN0$LG$first$LogEna"),
            name(b"LLN0$LG$second$LogEna"),
        ][..]
    };
    let values = [BorrowedData::Boolean(false); 2];
    let mut output = [0xa5; 256];
    group
        .handle_service(
            BorrowedServerRequest {
                invoke_id: 82,
                value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(names),
                    ),
                    values: BorrowedDataValues::from_slice(&values[..names.len()]),
                }),
            },
            &mut output,
        )
        .unwrap();
}
fn retained(group: &Group<'_, '_, '_, '_, '_, '_, '_, '_, '_>) -> [(u64, usize, Option<u64>); 2] {
    core::array::from_fn(|i| {
        let endpoint = &group.endpoints[i];
        (
            endpoint.control().entries(),
            endpoint.journal().len(),
            endpoint.control().last_now(),
        )
    })
}
struct ReadPolicy {
    entries: usize,
    allow: bool,
}
impl CallerJournalAccessPolicy for ReadPolicy {
    fn authorize_read(&mut self, _: CallerJournalReadAccess<'_>) -> bool {
        self.allow
    }
    fn authorize_entry(&mut self, _: CallerJournalEntryAccess<'_>) -> bool {
        self.entries += 1;
        true
    }
}
fn read_history(group: &Group<'_, '_, '_, '_, '_, '_, '_, '_, '_>, last_full: bool) {
    for (i, endpoint) in group.endpoints.iter().enumerate() {
        let store = endpoint.journal();
        let query = BorrowedJournalQuery {
            name: store.name(),
            start: None,
            stop: None,
            variables: BorrowedJournalFilters::from_slice(&[]),
            after: None,
        };
        let mut policy = ReadPolicy {
            entries: 0,
            allow: false,
        };
        let mut output = [0xa5; 1024];
        assert!(matches!(
            store.encode_read_response_authorized_into(
                83,
                query,
                |_| None,
                JournalLimits::default(),
                &mut policy,
                &mut output
            ),
            Err(CallerJournalAccessError::AccessDenied { index: None })
        ));
        assert_eq!(output, [0xa5; 1024]);
        assert_eq!(policy.entries, 0);
        policy.allow = true;
        let n = store
            .encode_read_response_authorized_into(
                83,
                query,
                |_| None,
                JournalLimits::default(),
                &mut policy,
                &mut output,
            )
            .unwrap();
        let (_, page) =
            decode_read_journal_borrowed(&output[..n], JournalLimits::default()).unwrap();
        let mut rows = page.entries.iter();
        let row = rows.next().unwrap();
        assert!(rows.next().is_none());
        assert_eq!(
            row.cursor.entry_id,
            if i == 1 && last_full {
                &b"full"[..]
            } else {
                b"one"
            }
        );
        assert_eq!(policy.entries, 1);
        assert_eq!(row.variables.len(), if i == 1 && last_full { 1 } else { 3 });
        let mut variables = row.variables.iter();
        if i == 1 && last_full {
            assert_eq!(variables.next().unwrap().value, BorrowedData::Boolean(true));
        } else {
            let BorrowedData::Structure(fields) = variables.next().unwrap().value else {
                panic!("original SG structure")
            };
            assert_eq!(fields.iter().next(), Some(BorrowedData::Integer(20)));
            assert_eq!(variables.next().unwrap().value, BorrowedData::Unsigned(2));
            assert_eq!(
                variables.next().unwrap().value,
                BorrowedData::UtcTime(&[1; 8])
            );
        }
        assert!(variables.next().is_none());
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Keep the original independent model, actuator and publication owners explicit"
)]
fn publish(
    group: &mut Group<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
    settings: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    reports: &mut [CallerMmsReportRuntime<'_, '_, '_>; 2],
    staging: &mut [CallerMmsReportEventStaging<'_, '_, '_>],
    actuator: &mut Actuator,
    short_last_report: bool,
) -> Result<usize, CallerSettingActivationError<u16>> {
    let records = [Some(record(b"one")); 2];
    let (logs, reports_work) = staging.split_at_mut(2);
    let mut views = logs.iter_mut().map(CallerMmsReportEventStaging::reborrow);
    let mut views = [views.next().unwrap(), views.next().unwrap()];
    let mut loan = group.event_targets(CONTEXT, &mut views, &records).unwrap();
    let first = loan.next().unwrap();
    let second = loan.next().unwrap();
    assert!(loan.next().is_none());
    let mut pending_records = [[None]; 2];
    let [a, b] = pending_records.each_mut();
    let mut destinations = [
        CallerMmsLogJournalDestination {
            journal: first.journal,
            pending: a,
        },
        CallerMmsLogJournalDestination {
            journal: second.journal,
            pending: b,
        },
    ];
    let mut logs = [
        CallerMmsRoutedLogEventTarget {
            destination: 0,
            producer: CallerMmsSharedLogEventTarget {
                control: first.control,
                staging: first.staging,
                record: first.record,
            },
        },
        CallerMmsRoutedLogEventTarget {
            destination: 1,
            producer: CallerMmsSharedLogEventTarget {
                control: second.control,
                staging: second.staging,
                record: second.record,
            },
        },
    ];
    let mut reports_work = reports_work
        .iter_mut()
        .map(CallerMmsReportEventStaging::reborrow);
    let mut windows = [reports_work.next().unwrap(), reports_work.next().unwrap()];
    if short_last_report {
        windows[1].candidate = &mut [];
    }
    let mut windows = windows.into_iter();
    let mut targets = reports
        .each_mut()
        .map(|r| CallerMmsReportEventTarget::new(r, windows.next().unwrap()));
    let mut candidates = [[0; 256]; 3];
    let mut candidates = candidates.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut gates = [None, None];
    let mut batches = [None, None];
    settings.activate_routed_logs_with_candidates(
        model,
        2,
        1,
        [1; 8],
        TypeLimits::default(),
        CallerMmsWriteLimits::default(),
        &mut candidates,
        &mut [0; 768],
        actuator,
        &mut targets,
        CallerMmsRoutedLogGroup {
            destinations: &mut destinations,
            logs: &mut logs,
            pending: CallerMmsRoutedLogPending {
                controls: &mut gates,
                journals: &mut batches,
            },
        },
    )
}
#[test]
fn original_exclusive_lcb_services_resume_mms_and_read_journal_after_atomic_activation_and_refusal()
{
    for failure in 0..4 {
        fixture(false, 100, |settings, model| {
            streams(|reports| {
                services(false, failure == 3, |group| {
                    enabled(group, [true, true]);
                    let binding = binding();
                    let mut members = [binding.map(|b| b.member); 4];
                    let mut old = [[0; 128]; 4];
                    let mut new = [[0; 128]; 4];
                    let mut bytes = [[[0; 128]; 1]; 4];
                    let mut values = bytes
                        .each_mut()
                        .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
                    let mut work = members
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
                    let mut work = core::array::from_fn::<_, 4, _>(|_| work.next().unwrap());
                    let before = retained(group);
                    let mut actuator = Actuator {
                        calls: 0,
                        reject: failure == 2,
                        last: 0,
                    };
                    let result = publish(
                        group,
                        settings,
                        model,
                        reports,
                        &mut work,
                        &mut actuator,
                        failure == 1,
                    );
                    assert_eq!(result.is_ok(), failure == 0);
                    if failure != 0 {
                        assert_eq!(retained(group), before);
                        assert_eq!(settings.core().state().active_group(), 1);
                        assert!(reports.iter().all(|r| r.changes().pending_count() == 0));
                        assert_eq!(actuator.calls, usize::from(failure == 2));
                        actuator.reject = false;
                        if failure == 3 {
                            disable(group, true);
                        }
                        publish(
                            group,
                            settings,
                            model,
                            reports,
                            &mut work,
                            &mut actuator,
                            false,
                        )
                        .unwrap();
                    }
                    enabled(group, [true, failure != 3]);
                    read_history(group, failure == 3);
                    assert_eq!(settings.core().state().active_group(), 2);
                    assert_eq!(group.endpoints[0].control().entries(), 1);
                    assert_eq!(
                        group.endpoints[1].control().entries(),
                        u64::from(failure != 3)
                    );
                    assert!(reports.iter().all(|r| r.changes().pending_count() == 1));
                    disable(group, false);
                    enabled(group, [false, false]);
                    read_history(group, failure == 3);
                    assert!(group.endpoints.iter().all(|e| e.journal().len() == 1));
                });
            });
        });
    }
}
#[test]
fn exclusive_lcb_group_preflights_all_capabilities_cardinalities_contexts_and_record_profiles() {
    for read_only in [false, true] {
        services(read_only, false, |group| {
            let binding = binding();
            let mut members = [binding.map(|b| b.member); 3];
            let mut old = [[0; 128]; 3];
            let mut new = [[0; 128]; 3];
            let mut bytes = [[[0; 128]; 1]; 3];
            let mut values = bytes
                .each_mut()
                .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
            let mut work = members
                .iter_mut()
                .zip(old.iter_mut())
                .zip(new.iter_mut())
                .zip(values.iter_mut())
                .map(
                    |(((members, previous), candidate), values)| CallerMmsReportEventStaging {
                        bindings: &binding,
                        members,
                        previous,
                        candidate,
                        values,
                        projection: CallerMmsReadLimits::default(),
                    },
                );
            let mut work = core::array::from_fn::<_, 3, _>(|_| work.next().unwrap());
            let records = [Some(record(b"one")); 3];
            let before = retained(group);
            let mut definition = [[0; 128]; 2];
            let mut slots = definition.each_mut().map(|b| CallerNamedListSlot::new(b));
            let mut registry =
                CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                    .unwrap();
            registry.enable_bindings(1).unwrap();
            let expected = name(b"settings");
            let other = name(b"other");
            for name in [expected, other] {
                registry
                    .define(
                        BorrowedNamedVariableList {
                            name,
                            variables: BorrowedVariables::from_names(&[SG]),
                        },
                        None,
                        false,
                    )
                    .unwrap();
            }
            let identity = registry.identity(expected, OWNER.id).unwrap();
            let wrong_source = registry.identity(other, OWNER.id).unwrap();
            let mut sources = [None; 2];
            assert!(matches!(
                group.bind_event_sources_into(
                    CONTEXT,
                    &registry,
                    &[identity, wrong_source],
                    &mut sources
                ),
                Err(CallerMmsLcbServiceError::Binding)
            ));
            assert!(sources.iter().all(Option::is_none));
            let bound =
                group.bind_event_sources_into(CONTEXT, &registry, &[identity; 2], &mut sources);
            if read_only {
                assert!(matches!(bound, Err(CallerMmsLcbServiceError::Binding)));
                assert!(sources.iter().all(Option::is_none));
            } else {
                bound.unwrap();
                assert!(
                    sources
                        .iter()
                        .all(|source| { source.unwrap().list().definition.name == expected })
                );
            }
            for count in [0, 1, 3] {
                assert!(matches!(
                    group.event_targets(CONTEXT, &mut work[..count], &records[..2]),
                    Err(CallerMmsLcbServiceError::Workspace)
                ));
                assert!(matches!(
                    group.event_targets(CONTEXT, &mut work[..2], &records[..count]),
                    Err(CallerMmsLcbServiceError::Workspace)
                ));
            }
            for context in [
                CallerMmsLcbServiceContext {
                    association: CallerMmsReportAssociation { id: 8, ..OWNER },
                    ..CONTEXT
                },
                CallerMmsLcbServiceContext {
                    association: CallerMmsReportAssociation {
                        generation: 2,
                        ..OWNER
                    },
                    ..CONTEXT
                },
                CallerMmsLcbServiceContext { now: 2, ..CONTEXT },
            ] {
                assert!(matches!(
                    group.event_targets(context, &mut work[..2], &records[..2]),
                    Err(CallerMmsLcbServiceError::Binding)
                ));
            }
            let mut wrong = [Some(record(b"one")), Some(record(b"too-long-id"))];
            assert!(matches!(
                group.event_targets(CONTEXT, &mut work[..2], &wrong),
                Err(CallerMmsLcbServiceError::Binding)
            ));
            wrong[1] = Some(CallerMmsJournalRecord {
                time: &[0; 6],
                ..record(b"one")
            });
            assert!(matches!(
                group.event_targets(CONTEXT, &mut work[..2], &wrong),
                Err(CallerMmsLcbServiceError::Binding)
            ));
            if read_only {
                assert!(matches!(
                    group.event_targets(CONTEXT, &mut work[..2], &records[..2]),
                    Err(CallerMmsLcbServiceError::Binding)
                ));
            } else {
                let mut loan = group
                    .event_targets(CONTEXT, &mut work[..2], &records[..2])
                    .unwrap();
                let _first = loan.next().unwrap();
                assert_eq!(loan.len(), 1);
            }
            assert_eq!(retained(group), before);
            enabled(group, [true, true]);
        });
    }
}

#[test]
fn exclusive_lcb_revalidates_actual_history_after_a_lower_level_loan_before_mms_disclosure() {
    services(false, false, |group| {
        let binding = binding();
        let mut members = binding.map(|b| b.member);
        let mut previous = [0; 128];
        let mut candidate = [0; 128];
        let mut bytes = [[0; 128]; 1];
        let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let staging = CallerMmsReportEventStaging {
            bindings: &binding,
            members: &mut members,
            previous: &mut previous,
            candidate: &mut candidate,
            values: &mut values,
            projection: CallerMmsReadLimits::default(),
        };
        {
            let loan = group.endpoints[0]
                .event_target(CONTEXT, staging, None)
                .unwrap();
            // The original low-level store accepts six-byte time; this service declared four.
            loan.journal
                .append(
                    BorrowedJournalDataEntry {
                        entry_id: b"old",
                        time: &[0; 6],
                        variables: BorrowedJournalEncodedVariables::from_slice(&[(
                            b"old",
                            &[0x83, 1, 0xff],
                        )]),
                    },
                    0,
                )
                .unwrap();
        }
        let names = [name(b"LLN0$LG$first$LogEna")];
        let request = BorrowedServerRequest {
            invoke_id: 81,
            value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            }),
        };
        let mut output = [0xa5; 256];
        assert_eq!(
            group.handle_service(request, &mut output),
            Err(CallerMmsLcbServiceError::Binding)
        );
        assert_eq!(output, [0xa5; 256]);
        assert_eq!(group.endpoints[0].control().entries(), 0);
        assert_eq!(group.endpoints[0].journal().len(), 1);
        // Explicit local schema correction preserves the same retained history/control.
        group.endpoints[0]
            .configure_metadata(Some(CallerMmsLcbMetadata {
                maximum_entry_id: 8,
                includes_date: true,
            }))
            .unwrap();
        enabled(group, [true, true]);
        assert_eq!(
            group.endpoints[0]
                .journal()
                .entry_at(0)
                .unwrap()
                .cursor
                .time
                .len(),
            6
        );
    });
}

#[test]
fn empty_exclusive_lcb_group_lends_no_journal_or_control() {
    let mut endpoints: [CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Policy>; 0] = [];
    let mut group = CallerMmsLcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut [],
            values: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let mut staging = [];
    let mut loan = group.event_targets(CONTEXT, &mut staging, &[]).unwrap();
    assert_eq!(loan.len(), 0);
    assert!(loan.next().is_none());
}
