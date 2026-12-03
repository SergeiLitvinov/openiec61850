//! Original MMS RCB services lend their own windows, then resume original wire/lifecycle routing.
use super::*;
use openiec61850_mms::caller_ied::rcb::{CallerRcbAttribute, CallerRcbReference, ReportOptions};
struct Policy;
impl CallerMmsRcbAccessPolicy for Policy {
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        true
    }
}
fn enabled(
    group: &mut CallerMmsRcbGroupService<
        '_,
        '_,
        CallerMmsRcbService<'_, '_, '_, '_, '_, '_, Policy>,
    >,
    expected: bool,
) {
    let names = [name(b"LLN0$RP$r1$RptEna"), name(b"LLN0$BR$r1$RptEna")];
    let mut output = [0xa5; 128];
    let n = group
        .handle_service(
            BorrowedServerRequest {
                invoke_id: 91,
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
    assert!(
        values
            .iter()
            .all(|v| v == BorrowedAccessResult::Success(BorrowedData::Boolean(expected)))
    );
}
#[test]
fn original_mms_group_lends_urcb_brcb_to_sgcb_publication_and_resumes_same_lifecycle() {
    for failure in 0..3 {
        fixture(false, 100, |settings, model| {
            streams(|runtimes| {
                {
                    let mut policies = [Policy, Policy];
                    let mut policies = policies.iter_mut();
                    let context = CallerMmsRcbServiceContext {
                        association: OWNER,
                        now: 1,
                    };
                    let mut endpoints = runtimes.each_mut().map(|runtime| {
                        let class = runtime.clock().config().class;
                        CallerMmsRcbService::new(
                            runtime,
                            CallerMmsRcbBinding {
                                reference: CallerRcbReference::new("LD", "LLN0", "r1", class)
                                    .unwrap(),
                                report_id: "settings",
                                data_set: "LD/settings",
                                configuration_revision: 1,
                                options: ReportOptions::from_wire([0, 0]).unwrap(),
                            },
                            context,
                            CallerMmsRcbServiceWorkspace {
                                attributes: &mut [],
                                commands: &mut [],
                                results: &mut [],
                            },
                            policies.next().unwrap(),
                            ServerServiceLimits::default(),
                        )
                        .unwrap()
                    });
                    let mut targets = [CallerMmsRcbGroupTarget {
                        endpoint: 0,
                        target: CallerMmsRcbReadTarget::Control,
                    }; 2];
                    let mut commands = [CallerMmsReportCommand::Enable(false); 2];
                    let mut candidates = [None, None];
                    let mut results = [WriteResult::Success; 2];
                    let mut group = CallerMmsRcbGroupService {
                        endpoints: &mut endpoints,
                        workspace: CallerMmsRcbGroupWorkspace {
                            targets: &mut targets,
                            commands: &mut commands,
                            candidates: &mut candidates,
                            results: &mut results,
                        },
                    };
                    enabled(&mut group, true);
                    let mut definitions = [[0; 128]; 2];
                    let mut slots = definitions.each_mut().map(|b| CallerNamedListSlot::new(b));
                    let mut registry = CallerNamedListRegistry::attach(
                        &mut slots,
                        CallerNamedListLimits::default(),
                    )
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
                    let id = registry.identity(expected, OWNER.id).unwrap();
                    let wrong = registry.identity(other, OWNER.id).unwrap();
                    let mut sources = [None; 2];
                    assert!(matches!(
                        group.bind_event_sources_into(
                            context,
                            &registry,
                            &[id, wrong],
                            &mut sources
                        ),
                        Err(CallerMmsRcbServiceError::Runtime(
                            CallerMmsReportRuntimeError::Provenance(
                                CallerMmsReportProvenanceError::Dataset(
                                    CallerNamedListBindingError::Reference
                                )
                            )
                        ))
                    ));
                    assert!(sources.iter().all(Option::is_none));
                    group
                        .bind_event_sources_into(context, &registry, &[id; 2], &mut sources)
                        .unwrap();
                    let binding = binding();
                    let mut mappings = [[binding[0].member]; 3];
                    let mut previous = [[0; 128]; 3];
                    let mut candidate = [[0; 128]; 3];
                    let mut value_bytes = [[[0; 128]; 1]; 3];
                    let mut values = value_bytes
                        .each_mut()
                        .map(|row| row.each_mut().map(|bytes| CallerMmsWriteBuffer::new(bytes)));
                    let mut staging = mappings
                        .iter_mut()
                        .zip(previous.iter_mut())
                        .zip(candidate.iter_mut())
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
                    let mut staging = core::array::from_fn::<_, 3, _>(|_| staging.next().unwrap());
                    for count in [0, 1, 3] {
                        assert!(matches!(
                            group.event_targets(context, &mut staging[..count]),
                            Err(CallerMmsRcbServiceError::Workspace)
                        ));
                    }
                    for foreign in [
                        CallerMmsRcbServiceContext {
                            association: CallerMmsReportAssociation { id: 8, ..OWNER },
                            ..context
                        },
                        CallerMmsRcbServiceContext {
                            association: CallerMmsReportAssociation {
                                generation: 2,
                                ..OWNER
                            },
                            ..context
                        },
                        CallerMmsRcbServiceContext { now: 2, ..context },
                    ] {
                        assert!(matches!(
                            group.event_targets(foreign, &mut staging[..2]),
                            Err(CallerMmsRcbServiceError::Binding)
                        ));
                    }
                    group.endpoints[1]
                        .set_context(CallerMmsRcbServiceContext { now: 2, ..context });
                    assert!(matches!(
                        group.event_targets(context, &mut staging[..2]),
                        Err(CallerMmsRcbServiceError::Binding)
                    ));
                    group.endpoints[1].set_context(context);
                    {
                        let mut partial = group.event_targets(context, &mut staging[..2]).unwrap();
                        let _first = partial.next().unwrap();
                        assert!(
                            sources.iter().all(|source| {
                                source.unwrap().list().definition.name == expected
                            })
                        );
                        assert_eq!(partial.len(), 1);
                    }
                    enabled(&mut group, true);
                    let mut scratch = [[0; 256]; 3];
                    let mut scratch = scratch
                        .each_mut()
                        .map(|bytes| CallerMmsWriteBuffer::new(bytes));
                    let mut encoded = [0; 768];
                    let mut actuator = Actuator {
                        calls: 0,
                        reject: failure == 2,
                        last: 0,
                    };
                    {
                        let views = [staging[0].reborrow()];
                        // This view is dropped without publication; the original scratch is reusable.
                        assert_eq!(views[0].bindings.len(), 1);
                        views[0].previous.fill(0xa5);
                    }
                    {
                        let (left, right) = staging[..2].split_at_mut(1);
                        let mut views = [left[0].reborrow(), right[0].reborrow()];
                        if failure == 1 {
                            views[1].candidate = &mut [];
                        }
                        let mut loan = group.event_targets(context, &mut views).unwrap();
                        assert_eq!(loan.len(), 2);
                        let mut targets = [loan.next().unwrap(), loan.next().unwrap()];
                        assert!(loan.next().is_none());
                        let result = settings.activate_events_with_candidates(
                            model,
                            2,
                            1,
                            [1; 8],
                            TypeLimits::default(),
                            CallerMmsWriteLimits::default(),
                            &mut scratch,
                            &mut encoded,
                            &mut actuator,
                            &mut targets,
                            None,
                        );
                        assert_eq!(result.is_ok(), failure == 0);
                    }
                    enabled(&mut group, true);
                    if failure != 0 {
                        assert_eq!(settings.core().state().active_group(), 1);
                        assert_eq!(actuator.calls, usize::from(failure == 2));
                        actuator.reject = false;
                        let mut loan = group.event_targets(context, &mut staging[..2]).unwrap();
                        let mut targets = [loan.next().unwrap(), loan.next().unwrap()];
                        settings
                            .activate_events_with_candidates(
                                model,
                                2,
                                1,
                                [1; 8],
                                TypeLimits::default(),
                                CallerMmsWriteLimits::default(),
                                &mut scratch,
                                &mut encoded,
                                &mut actuator,
                                &mut targets,
                                None,
                            )
                            .unwrap();
                    }
                    assert_eq!(settings.core().state().active_group(), 2);
                    // The same group still controls both original class-specific windows.
                    let names = [name(b"LLN0$RP$r1$RptEna"), name(b"LLN0$BR$r1$RptEna")];
                    let values = [BorrowedData::Boolean(false); 2];
                    let mut output = [0; 128];
                    group
                        .handle_service(
                            BorrowedServerRequest {
                                invoke_id: 92,
                                value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                                    variables: BorrowedVariableAccess::ListOfVariables(
                                        BorrowedVariables::from_names(&names),
                                    ),
                                    values: BorrowedDataValues::from_slice(&values),
                                }),
                            },
                            &mut output,
                        )
                        .unwrap();
                    enabled(&mut group, false);
                }
                assert_eq!(runtimes[0].changes().pending_count(), 0);
                assert_eq!(runtimes[1].changes().pending_count(), 1);
                assert_eq!(
                    runtimes[1].changes().pending_member(0).unwrap().1,
                    &[0x85, 1, 20]
                );
            });
        });
    }
}

#[test]
fn empty_mms_group_lends_no_report_owner_and_keeps_no_staging() {
    let mut endpoints: [CallerMmsRcbService<'_, '_, '_, '_, '_, '_, Policy>; 0] = [];
    let mut group = CallerMmsRcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsRcbGroupWorkspace {
            targets: &mut [],
            commands: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let context = CallerMmsRcbServiceContext {
        association: OWNER,
        now: 1,
    };
    {
        let mut staging = [];
        let mut loan = group.event_targets(context, &mut staging).unwrap();
        assert_eq!(loan.len(), 0);
        assert!(loan.next().is_none());
    }
    group.set_context(context);
}
