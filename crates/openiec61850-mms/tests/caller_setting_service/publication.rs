//! Original activation participates in all admission gates, without a second model or heap.
use super::*;
use openiec61850_mms::{
    caller_ied::{rcb::TriggerOptions, report::ReportClass},
    journal::*,
};
#[path = "publication/handoff.rs"]
mod handoff;
#[path = "publication/journal_handoff.rs"]
mod journal_handoff;
fn binding() -> [CallerMmsEventBinding<'static>; 1] {
    [CallerMmsEventBinding {
        member: CallerMmsReportMemberMapping {
            index: 0,
            source: 0,
            selection: Some(BorrowedAlternateAccess::Selection(
                AlternateAccessStep::Component(b"v"),
            )),
            reference: Some("LD/LLN0.S.v"),
            reason: None,
        },
        declaration: TriggerOptions::from_wire(0x40).unwrap(),
        updated: true,
    }]
}
fn record(id: &'static [u8]) -> CallerMmsJournalRecord<'static> {
    CallerMmsJournalRecord {
        entry_id: id,
        time: &[0, 0, 0, 0],
        time_key: 1,
        tags: &[b"SG", b"Act", b"Time"],
    }
}
fn streams(test: impl FnOnce(&mut [CallerMmsReportRuntime<'_, '_, '_>; 2])) {
    let mut bytes = [[[0; 64]; 1]; 2];
    let mut slots = bytes.each_mut().map(|row| {
        row.each_mut()
            .map(|b| CallerMmsReportChangeSlot::new(Some("LD/LLN0.S.v"), b))
    });
    let mut index = 0;
    let mut reports = slots.each_mut().map(|slots| {
        let changes =
            CallerMmsReportChangeBuffer::attach(slots, 5, DataLimits::default(), 1).unwrap();
        let mut report = CallerMmsReportRuntime::new(
            CallerMmsReportSampleConfig {
                class: if index == 0 {
                    ReportClass::Unbuffered
                } else {
                    ReportClass::Buffered
                },
                triggers: TriggerOptions::from_wire(0x40).unwrap(),
                integrity_period: None,
            },
            0,
            changes,
        )
        .unwrap();
        report.reserve(OWNER).unwrap();
        report.enable(OWNER, 0).unwrap();
        index += 1;
        report
    });
    test(&mut reports);
}
#[test]
fn runtime_activation_requires_all_candidate_slots_and_encoded_value_scratch_before_actuation() {
    for count in 0..=3 {
        fixture(false, 100, |runtime, model| {
            let mut bytes = [[0; 256]; 3];
            let mut candidates = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
            let mut actuator = Actuator {
                calls: 0,
                reject: false,
                last: 0,
            };
            let mut encoded = [0; 256];
            assert_eq!(runtime.activation_assignment_count(), 3);
            assert!(
                runtime
                    .activate_in_model_with_candidates(
                        model,
                        2,
                        1,
                        [1; 8],
                        TypeLimits::default(),
                        CallerMmsWriteLimits::default(),
                        &mut candidates,
                        &mut encoded[..0],
                        &mut actuator
                    )
                    .is_err()
            );
            assert_eq!(actuator.calls, 0);
            let result = runtime.activate_in_model_with_candidates(
                model,
                2,
                2,
                [2; 8],
                TypeLimits::default(),
                CallerMmsWriteLimits::default(),
                &mut candidates[..count],
                &mut encoded,
                &mut actuator,
            );
            assert_eq!(result.is_ok(), count == 3);
            assert_eq!(actuator.calls, usize::from(count == 3));
            assert_eq!(
                runtime.core().state().active_group(),
                if count == 3 { 2 } else { 1 }
            );
        });
    }
}
#[test]
fn activation_admits_all_reports_and_history_before_actuation_then_commits_or_preserves_all() {
    for projected in [false, true] {
        fixture(false, 100, |runtime, model| {
            streams(|streams| {
                let mut journal_bytes = [[0; 256]; 2];
                let mut slots = journal_bytes
                    .each_mut()
                    .map(|b| CallerJournalRecordSlot::new(b));
                let mut journal = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"history"),
                    &mut slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap();
                for failure in 0..4 {
                    let mut candidate_bytes = [[0; 256]; 3];
                    let mut candidates = candidate_bytes
                        .each_mut()
                        .map(|b| CallerMmsWriteBuffer::new(b));
                    let mut binding = binding();
                    let destination_reference = binding[0].member.reference;
                    let definition = [BorrowedVariableSpecification {
                        name: SG,
                        alternate_access: Some(BorrowedAlternateAccess::Selection(
                            AlternateAccessStep::Component(b"v"),
                        )),
                    }];
                    assert_eq!(
                        runtime.activation_event_bindings_into(
                            &definition,
                            TriggerOptions::from_wire(0x40).unwrap(),
                            6,
                            &mut binding,
                        ),
                        Ok(1)
                    );
                    // Explicit copied destination engineering remains separate from source mapping.
                    binding[0].member.reference = destination_reference;
                    let mapping = binding.map(|b| b.member);
                    let mut members = [mapping; 2];
                    let mut old = [[0; 64]; 2];
                    let mut new = [[0; 64]; 2];
                    let mut value_bytes = [[[0; 64]; 1]; 2];
                    let mut values = value_bytes
                        .each_mut()
                        .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
                    let mut staging = members
                        .iter_mut()
                        .zip(old.iter_mut())
                        .zip(new.iter_mut())
                        .zip(values.iter_mut())
                        .enumerate()
                        .map(|(i, (((members, previous), candidate), values))| {
                            CallerMmsReportEventStaging {
                                bindings: &binding,
                                members,
                                previous,
                                candidate: if failure == 0 && i == 1 {
                                    &mut candidate[..0]
                                } else {
                                    candidate
                                },
                                values,
                                projection: CallerMmsReadLimits::default(),
                            }
                        });
                    let mut targets = streams
                        .each_mut()
                        .map(|r| CallerMmsReportEventTarget::new(r, staging.next().unwrap()));
                    let mut actuator = Actuator {
                        calls: 0,
                        reject: failure == 2,
                        last: 0,
                    };
                    let mut metadata = record(b"one");
                    if failure == 1 {
                        metadata.tags = &[b"wrong"];
                    }
                    let result = if projected {
                        runtime.activate_events_with_candidates(
                            model,
                            2,
                            1,
                            [1; 8],
                            TypeLimits::default(),
                            CallerMmsWriteLimits::default(),
                            &mut candidates,
                            &mut [0; 768],
                            &mut actuator,
                            &mut targets,
                            Some((&mut journal, metadata)),
                        )
                    } else {
                        runtime.activate_events::<3, _>(
                            model,
                            2,
                            1,
                            [1; 8],
                            TypeLimits::default(),
                            CallerMmsWriteLimits::default(),
                            &mut candidates,
                            &mut actuator,
                            &mut targets,
                            Some((&mut journal, metadata)),
                        )
                    };
                    assert_eq!(result.is_ok(), failure == 3);
                    assert_eq!(actuator.calls, usize::from(failure >= 2));
                    if failure < 3 {
                        assert_eq!(runtime.core().state().active_group(), 1);
                        assert_eq!(runtime.activation_time(), [0, 0, 0, 0, 0, 0, 0, 0x60]);
                        assert_eq!(journal.len(), 0);
                        let BorrowedData::Structure(v) = model.get(SG).unwrap().value().unwrap()
                        else {
                            panic!("SG")
                        };
                        assert_eq!(v.iter().next(), Some(BorrowedData::Integer(10)));
                        for report in streams.iter() {
                            assert_eq!(report.changes().pending_count(), 0);
                        }
                    } else {
                        assert_eq!(result.unwrap(), 2);
                        assert_eq!(actuator.last, 20);
                        assert_eq!(runtime.core().state().active_group(), 2);
                        assert_eq!(runtime.activation_time(), [1; 8]);
                        assert_eq!(journal.len(), 1);
                        for report in streams.iter() {
                            assert_eq!(report.changes().ready_at(), Some(6));
                            assert_eq!(
                                report.changes().pending_member(0).unwrap().1,
                                &[0x85, 1, 20]
                            );
                        }
                    }
                }
            });
        });
    }
}
#[test]
fn routed_activation_releases_every_gate_on_late_journal_or_application_refusal() {
    for projected in [false, true] {
        fixture(false, 100, |runtime, model| {
            let mut bytes = [[[0; 256]; 2]; 2];
            let mut slots = bytes
                .each_mut()
                .map(|row| row.each_mut().map(|b| CallerJournalRecordSlot::new(b)));
            let [first, second] = slots.each_mut();
            let mut journals = [
                CallerJournalStore::attach(
                    name(b"first"),
                    first,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap(),
                CallerJournalStore::attach(
                    name(b"second"),
                    second,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap(),
            ];
            let mut controls = core::array::from_fn::<_, 3, _>(|_| {
                let mut control =
                    CallerMmsLogControl::new(1, TriggerOptions::from_wire(0x40).unwrap());
                control.configure(0, true, control.triggers()).unwrap();
                control
            });
            let mut definition = [0; 128];
            let mut slots = [CallerNamedListSlot::new(&mut definition)];
            let mut registry =
                CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default())
                    .unwrap();
            registry.enable_bindings(1).unwrap();
            let data_set = name(b"settings");
            registry
                .define(
                    BorrowedNamedVariableList {
                        name: data_set,
                        variables: BorrowedVariables::from_slice(&[
                            BorrowedVariableSpecification {
                                name: SG,
                                alternate_access: binding()[0].member.selection,
                            },
                        ]),
                    },
                    None,
                    false,
                )
                .unwrap();
            let id = registry.identity(data_set, OWNER.id).unwrap();
            let dataset = registry.bind(id, OWNER.id).unwrap();
            for failure in [0, 1, 2, 4, 5, 6, 3] {
                if failure >= 4 && !projected {
                    continue;
                }
                let mut binding = binding();
                if failure == 4 {
                    binding[0].member.selection = None;
                }
                let mut stale_footprint = binding;
                stale_footprint[0].updated = false;
                let mut members = [binding.map(|b| b.member); 3];
                let mut old = [[0; 64]; 3];
                let mut new = [[0; 64]; 3];
                let mut value_bytes = [[[0; 64]; 1]; 3];
                let mut values = value_bytes
                    .each_mut()
                    .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
                let mut staging = members
                    .iter_mut()
                    .zip(old.iter_mut())
                    .zip(new.iter_mut())
                    .zip(values.iter_mut())
                    .enumerate()
                    .map(|(index, (((members, previous), candidate), values))| {
                        CallerMmsReportEventStaging {
                            bindings: match (index, failure) {
                                (2, 5) => &[],
                                (2, 6) => &stale_footprint,
                                _ => &binding,
                            },
                            members,
                            previous,
                            candidate,
                            values,
                            projection: CallerMmsReadLimits::default(),
                        }
                    });
                let mut logs = controls
                    .each_mut()
                    .into_iter()
                    .enumerate()
                    .map(|(i, control)| CallerMmsRoutedLogEventTarget {
                        destination: if !projected && failure == 0 && i == 2 {
                            9
                        } else {
                            usize::from(i == 2)
                        },
                        producer: CallerMmsSharedLogEventTarget {
                            control,
                            staging: staging.next().unwrap(),
                            record: if failure == 1 && i == 2 {
                                None
                            } else {
                                Some(record(if i == 1 { b"two" } else { b"one" }))
                            },
                        },
                    })
                    .collect::<Vec<_>>();
                let mut records = [[None; 2]; 2];
                let mut destinations = journals
                    .iter_mut()
                    .zip(records.iter_mut())
                    .map(|(journal, pending)| CallerMmsLogJournalDestination { journal, pending })
                    .collect::<Vec<_>>();
                let mut pending_controls = [None, None, None];
                let mut pending_journals = [None, None];
                let mut candidate_bytes = [[0; 256]; 3];
                let mut candidates = candidate_bytes
                    .each_mut()
                    .map(|b| CallerMmsWriteBuffer::new(b));
                let mut actuator = Actuator {
                    calls: 0,
                    reject: failure == 2,
                    last: 0,
                };
                let result = if projected {
                    let sources =
                        core::array::from_fn::<_, 3, _>(|index| CallerMmsRoutedLogSource {
                            dataset,
                            binding: CallerMmsLcbBinding {
                                domain: "LD",
                                logical_node: "LLN0",
                                name: ["a", "b", "c"][index],
                                data_set: "LD/settings",
                                log_reference: if index == 2 && failure != 0 {
                                    "LD/second"
                                } else {
                                    "LD/first"
                                },
                            },
                        });
                    runtime.activate_named_routed_logs_with_sources(
                        model,
                        2,
                        1,
                        [1; 8],
                        TypeLimits::default(),
                        CallerMmsWriteLimits::default(),
                        &mut candidates,
                        &mut [0; 768],
                        &mut actuator,
                        &mut [],
                        core::iter::empty(),
                        CallerMmsRoutedLogGroup {
                            destinations: &mut destinations,
                            logs: &mut logs,
                            pending: CallerMmsRoutedLogPending {
                                controls: &mut pending_controls,
                                journals: &mut pending_journals,
                            },
                        },
                        Some(&sources),
                    )
                } else {
                    runtime.activate_routed_logs::<3, _>(
                        model,
                        2,
                        1,
                        [1; 8],
                        TypeLimits::default(),
                        CallerMmsWriteLimits::default(),
                        &mut candidates,
                        &mut actuator,
                        &mut [],
                        CallerMmsRoutedLogGroup {
                            destinations: &mut destinations,
                            logs: &mut logs,
                            pending: CallerMmsRoutedLogPending {
                                controls: &mut pending_controls,
                                journals: &mut pending_journals,
                            },
                        },
                    )
                };
                assert!(pending_controls.iter().all(Option::is_none));
                assert!(pending_journals.iter().all(Option::is_none));
                assert_eq!(result.is_ok(), failure == 3);
                assert_eq!(actuator.calls, usize::from(matches!(failure, 2 | 3)));
                drop(pending_journals);
                drop(destinations);
                drop(logs);
                assert_eq!(journals[0].len(), if failure == 3 { 2 } else { 0 });
                assert_eq!(journals[1].len(), usize::from(failure == 3));
                assert_eq!(
                    runtime.core().state().active_group(),
                    if failure == 3 { 2 } else { 1 }
                );
                for c in &controls {
                    assert_eq!(c.entries(), u64::from(failure == 3));
                }
            }
        });
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Compare original cardinality modes using identical request/policy/publication owners"
)]
fn activation_request<A>(
    runtime_profile: bool,
    runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    lists: Option<&CallerNamedListRegistry<'_, '_>>,
    request: BorrowedServerRequest<'_>,
    dispatch: &mut CallerSettingServiceDispatch<'_, '_, Policy, Actuator>,
    activation: &mut A,
    output: &mut [u8],
) -> Result<Option<usize>, CallerSettingServiceError>
where
    A: CallerSettingServiceActivation<3, Actuator> + CallerSettingRuntimeActivation<Actuator>,
{
    if runtime_profile {
        runtime.handle_mms_runtime(model, lists, request, dispatch, activation, output)
    } else {
        runtime.handle_mms_with_activation::<3, _, _, _>(
            model, lists, request, dispatch, activation, output,
        )
    }
}
#[test]
fn mms_activation_strategy_preserves_reply_policy_order_and_real_history_admission() {
    for runtime_profile in [false, true] {
        fixture(false, 100, |runtime, model| {
            dispatch(|dispatch| {
                let vars = [scalar(NAMES[3])];
                let values = [BorrowedData::Unsigned(2)];
                let mut request_bytes = [0; 256];
                let request_length =
                    openiec61850_mms::variable_access::encode_write_request_into_with_limits(
                        77,
                        BorrowedWriteRequest {
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_slice(&vars),
                            ),
                            values: BorrowedDataValues::from_slice(&values),
                        },
                        dispatch.limits.services.services.variables,
                        &mut request_bytes,
                    )
                    .unwrap();
                let mut bytes = [[0; 256]; 1];
                let mut slots = bytes.each_mut().map(|b| CallerJournalRecordSlot::new(b));
                let mut journal = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"history"),
                    &mut slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap();
                // Full original history refuses activation before the physical callback.
                journal
                    .append(
                        BorrowedJournalDataEntry {
                            entry_id: b"seed",
                            time: &[0, 0, 0, 0],
                            variables: BorrowedJournalEncodedVariables::from_slice(&[(
                                b"seed",
                                [0x83, 1, 0].as_slice(),
                            )]),
                        },
                        0,
                    )
                    .unwrap();
                let mut candidate_bytes = [[0; 256]; 3];
                let mut candidates = candidate_bytes
                    .each_mut()
                    .map(|b| CallerMmsWriteBuffer::new(b));
                let calls = core::cell::Cell::new(0);
                let mut encoded = [0; 768];
                let mut activation = |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
                                      model: &mut CallerMmsModel<'_, '_, '_, '_>,
                                      request: CallerSettingActivationRequest,
                                      limits: &CallerSettingServiceLimits,
                                      handler: &mut Actuator| {
                    calls.set(calls.get() + 1);
                    assert_eq!(request.index, 0);
                    assert_eq!(request.context.association, OWNER);
                    (if runtime_profile {
                        runtime.activate_events_with_candidates(
                            model,
                            request.group,
                            request.context.now,
                            request.context.activation_utc,
                            limits.types,
                            limits.write,
                            &mut candidates,
                            &mut encoded,
                            handler,
                            &mut [],
                            Some((&mut journal, record(b"next"))),
                        )
                    } else {
                        runtime.activate_events::<3, _>(
                            model,
                            request.group,
                            request.context.now,
                            request.context.activation_utc,
                            limits.types,
                            limits.write,
                            &mut candidates,
                            handler,
                            &mut [],
                            Some((&mut journal, record(b"next"))),
                        )
                    })
                    .map(|_| ())
                };
                let mut short = [0xa5; 1];
                assert!(
                    activation_request(
                        runtime_profile,
                        runtime,
                        model,
                        None,
                        write(77, &vars, &values),
                        dispatch,
                        &mut activation,
                        &mut short
                    )
                    .is_err()
                );
                assert_eq!(short, [0xa5]);
                assert_eq!(calls.get(), 0);
                assert_eq!(dispatch.policy.batch, 0);
                dispatch.policy.deny = Some(0);
                let mut output = [0; 512];
                let length = activation_request(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(77, &vars, &values),
                    dispatch,
                    &mut activation,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(results(&output[..length]), [WriteResult::Failure(3)]);
                assert_eq!(calls.get(), 0);
                dispatch.policy.deny = None;
                let limits = dispatch.limits.services;
                {
                    let length = if runtime_profile {
                        let mut service =
                            runtime.mms_service_runtime(model, None, dispatch, &mut activation);
                        let mut adapter = CallerMmsServiceAdapter::new(&mut service, limits);
                        adapter
                            .handle_pdu(&request_bytes[..request_length], &mut output)
                            .unwrap()
                    } else {
                        let mut service = runtime.mms_service_with_activation::<3, _, _, _>(
                            model,
                            None,
                            dispatch,
                            &mut activation,
                        );
                        let mut adapter = CallerMmsServiceAdapter::new(&mut service, limits);
                        adapter
                            .handle_pdu(&request_bytes[..request_length], &mut output)
                            .unwrap()
                    };
                    assert_eq!(results(&output[..length]), [WriteResult::Failure(7)]);
                }
                assert_eq!(calls.get(), 1);
                assert_eq!(dispatch.handler.calls, 0);
                assert_eq!(runtime.core().state().active_group(), 1);
                // A new caller-supplied history destination/record admits this same command.

                let mut next_bytes = [[0; 256]; 1];
                let mut next_slots = next_bytes
                    .each_mut()
                    .map(|b| CallerJournalRecordSlot::new(b));
                let mut next = CallerJournalStore::attach(
                    ObjectName::VmdSpecific(b"next"),
                    &mut next_slots,
                    CallerJournalStoreLimits::default(),
                )
                .unwrap();
                let mut activation = |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
                                      model: &mut CallerMmsModel<'_, '_, '_, '_>,
                                      request: CallerSettingActivationRequest,
                                      limits: &CallerSettingServiceLimits,
                                      handler: &mut Actuator| {
                    (if runtime_profile {
                        runtime.activate_events_with_candidates(
                            model,
                            request.group,
                            request.context.now,
                            request.context.activation_utc,
                            limits.types,
                            limits.write,
                            &mut candidates,
                            &mut encoded,
                            handler,
                            &mut [],
                            Some((&mut next, record(b"next"))),
                        )
                    } else {
                        runtime.activate_events::<3, _>(
                            model,
                            request.group,
                            request.context.now,
                            request.context.activation_utc,
                            limits.types,
                            limits.write,
                            &mut candidates,
                            handler,
                            &mut [],
                            Some((&mut next, record(b"next"))),
                        )
                    })
                    .map(|_| ())
                };
                let length = activation_request(
                    runtime_profile,
                    runtime,
                    model,
                    None,
                    write(77, &vars, &values),
                    dispatch,
                    &mut activation,
                    &mut output,
                )
                .unwrap()
                .unwrap();
                assert_eq!(results(&output[..length]), [WriteResult::Success]);
                assert_eq!(dispatch.handler.calls, 1);
                assert_eq!(runtime.core().state().active_group(), 2);
                assert_eq!(next.len(), 1);
                assert_eq!(journal.len(), 1);
            });
        });
    }
}

fn results(bytes: &[u8]) -> [WriteResult; 1] {
    [decode_write_response_borrowed(bytes)
        .unwrap()
        .1
        .iter()
        .next()
        .unwrap()]
}
