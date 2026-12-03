//! Actual mixed IED Write lends its original RCB/LCB owners for each admitted ActSG.
use super::*;
use openiec61850_mms::server::control::CallerControlOperation;
use openiec61850_mms::{
    caller_ied::rcb::{CallerRcbAttribute, CallerRcbReference, ReportOptions},
    server::control_service::*,
};
struct Reports;
impl CallerMmsRcbAccessPolicy for Reports {
    fn authorize_named_list(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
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
struct Access;
impl CallerMmsAccessPolicy for Access {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for Access {}
impl CallerNamedListDirectoryPolicy for Access {}
impl CallerMmsModelDirectoryPolicy for Access {}
impl ControlGroupAttributesPolicy for Access {}
struct SettingsPolicy {
    deny: bool,
}
impl CallerSettingServicePolicy for SettingsPolicy {
    fn authorize_named_list(
        &mut self,
        _: CallerSettingServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerSettingServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerSettingServiceAccess<'_>) -> bool {
        !self.deny
    }
}
struct Controls;
impl ControlServicePolicy for Controls {
    fn authorize(&mut self, _: ControlAccessRequest<'_>) -> bool {
        false
    }
}
struct Coordinator {
    calls: usize,
    mode: u8,
}
// Explicit opt-in for the exact-N profile; the runtime profile deliberately keeps its default.
struct Custom<'a, 'w, 'm>(&'a mut CallerSettingCandidateActivation<'w, 'm>);
impl CallerSettingRuntimeActivation<Actuator> for Custom<'_, '_, '_> {
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut Actuator,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        CallerSettingRuntimeActivation::activate(self.0, runtime, model, request, limits, handler)
    }
}
impl CallerSettingServiceActivation<3, Actuator> for Custom<'_, '_, '_> {
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut Actuator,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        CallerSettingRuntimeActivation::activate(self.0, runtime, model, request, limits, handler)
    }
    fn activate_coordinated(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut Actuator,
        publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError> {
        CallerSettingRuntimeActivation::activate_coordinated(
            self.0,
            runtime,
            model,
            request,
            limits,
            handler,
            publication,
        )
    }
}
impl<R: CallerMmsRcbAccessPolicy + ?Sized, L: CallerMmsLcbAccessPolicy>
    CallerMmsIedSettingCoordinator<R, L> for Coordinator
{
    fn write(
        &mut self,
        reports: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: Option<
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
            >,
        >,
        member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        self.calls += 1;
        assert_eq!(member.index(), 1);
        assert_eq!(member.variable().name, NAMES[3]);
        assert_eq!(member.proposed(), BorrowedData::Unsigned(2));
        if self.mode == 1 {
            return Ok(());
        }
        if self.mode == 5 {
            return Err(CallerSettingServiceError::Workspace);
        }
        let binding = binding();
        let mut mappings = [binding.map(|b| b.member); 4];
        let mut old = [[0; 128]; 4];
        let mut new = [[0; 128]; 4];
        let mut bytes = [[[0; 128]; 1]; 4];
        let mut values = bytes
            .each_mut()
            .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
        let mut staging = mappings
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
        let mut staging = core::array::from_fn::<_, 4, _>(|_| staging.next().unwrap());
        let (rp, lg) = staging.split_at_mut(2);
        let mut loan = reports
            .event_targets(
                CallerMmsRcbServiceContext {
                    association: OWNER,
                    now: 1,
                },
                rp,
            )
            .map_err(|_| CallerSettingServiceError::Profile)?;
        let mut targets = [loan.next().unwrap(), loan.next().unwrap()];
        let records = [Some(record(b"one")); 2];
        let logs = logs.ok_or(CallerSettingServiceError::Profile)?;
        let mut loan = logs
            .event_targets(CONTEXT, lg, &records)
            .map_err(|_| CallerSettingServiceError::Profile)?;
        let mut producers = [loan.next().unwrap(), loan.next().unwrap()];
        let mut publication =
            |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
             model: &mut CallerMmsModel<'_, '_, '_, '_>,
             request: CallerSettingActivationRequest,
             limits: &CallerSettingServiceLimits,
             candidates: &mut [CallerMmsWriteBuffer<'_>],
             encoded: &mut [u8],
             handler: &mut dyn CallerSettingGroupHandler<Error = u16>| {
                let [first, second] = &mut producers;
                let mut records = [[None]; 2];
                let [a, b] = records.each_mut();
                let mut destinations = [
                    CallerMmsLogJournalDestination {
                        journal: &mut *first.journal,
                        pending: a,
                    },
                    CallerMmsLogJournalDestination {
                        journal: &mut *second.journal,
                        pending: b,
                    },
                ];
                let mut logs = [
                    CallerMmsRoutedLogEventTarget {
                        destination: 0,
                        producer: CallerMmsSharedLogEventTarget {
                            control: &mut *first.control,
                            staging: first.staging.reborrow(),
                            record: first.record,
                        },
                    },
                    CallerMmsRoutedLogEventTarget {
                        destination: 1,
                        producer: CallerMmsSharedLogEventTarget {
                            control: &mut *second.control,
                            staging: second.staging.reborrow(),
                            record: second.record,
                        },
                    },
                ];
                let mut controls = [None, None];
                let mut batches = [None, None];
                let mut admit = |group, values: CallerSettingValues<'_, '_, '_>| {
                    handler.activate(group, values)
                };
                runtime
                    .activate_routed_logs_with_candidates(
                        model,
                        request.group,
                        request.context.now,
                        request.context.activation_utc,
                        limits.types,
                        limits.write,
                        candidates,
                        encoded,
                        &mut admit,
                        &mut targets,
                        CallerMmsRoutedLogGroup {
                            destinations: &mut destinations,
                            logs: &mut logs,
                            pending: CallerMmsRoutedLogPending {
                                controls: &mut controls,
                                journals: &mut batches,
                            },
                        },
                    )
                    .map(|_| ())
            };
        let result = member.dispatch(&mut publication);
        match self.mode {
            2 => Ok(()),
            3 => Err(CallerSettingServiceError::Profile),
            _ => result,
        }
    }
}
#[test]
fn coordinated_common_ied_write_uses_current_service_owners_and_keeps_actual_member_outcomes() {
    for named in [false, true] {
        for mode in 0..8 {
            fixture(false, 100, |runtime, model| {
                streams(|runtimes| {
                    services(false, false, |logs| {
                        let mut policies = [Reports, Reports];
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
                                    options: ReportOptions::from_wire([0, 0]).unwrap(),
                                    configuration_revision: 1,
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
                        let mut rt = [CallerMmsRcbGroupTarget {
                            endpoint: 0,
                            target: CallerMmsRcbReadTarget::Control,
                        }; 8];
                        let mut commands = [CallerMmsReportCommand::Enable(false); 8];
                        let mut candidates = [None, None];
                        let mut outcomes = [WriteResult::Success; 8];
                        let mut reports = CallerMmsRcbGroupService {
                            endpoints: &mut endpoints,
                            workspace: CallerMmsRcbGroupWorkspace {
                                targets: &mut rt,
                                commands: &mut commands,
                                candidates: &mut candidates,
                                results: &mut outcomes,
                            },
                        };
                        let mut actuator = Actuator {
                            calls: 0,
                            reject: mode == 2,
                            last: 0,
                        };
                        let mut bytes = [[0; 256]; 3];
                        let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                        let mut encoded = [0; 768];
                        let mut strategy = CallerSettingCandidateActivation {
                            candidates: &mut values,
                            encoded_values: &mut encoded,
                        };
                        let mut custom;
                        let mut normal;
                        let mut legacy;
                        let mut exact;
                        let endpoint: &mut dyn CallerMmsSettingEndpoint = if mode == 6 || mode == 7
                        {
                            custom = Custom(&mut strategy);
                            if mode == 6 {
                                legacy = CallerSettingRuntimeEndpoint::new(
                                    runtime,
                                    &mut actuator,
                                    &mut custom,
                                );
                                &mut legacy
                            } else {
                                exact = CallerSettingEndpoint::<3, _, _>::new(
                                    runtime,
                                    &mut actuator,
                                    &mut custom,
                                );
                                &mut exact
                            }
                        } else {
                            normal = CallerSettingRuntimeEndpoint::new(
                                runtime,
                                &mut actuator,
                                &mut strategy,
                            );
                            &mut normal
                        };
                        let mut refs: [&mut dyn CallerMmsSettingEndpoint; 1] = [endpoint];
                        let mut settings = CallerMmsSettingServiceGroup::new(
                            model,
                            &mut refs,
                            CallerSettingServiceGroupLimits::default(),
                            TypeLimits::default(),
                        )
                        .unwrap();
                        let names = [
                            name(b"LLN0$LG$first$LogEna"),
                            NAMES[3],
                            name(b"LLN0$LG$first$LogEna"),
                            name(b"LLN0$RP$r1$Resv"),
                        ];
                        let values = [
                            BorrowedData::Boolean(false),
                            BorrowedData::Unsigned(2),
                            BorrowedData::Boolean(true),
                            BorrowedData::Boolean(true),
                        ];
                        let mut definitions = [[0; 512]; 1];
                        let mut slots = definitions.each_mut().map(|b| CallerNamedListSlot::new(b));
                        let mut lists = CallerNamedListRegistry::attach(
                            &mut slots,
                            CallerNamedListLimits::default(),
                        )
                        .unwrap();
                        let list = ObjectName::AssociationSpecific(b"commands");
                        lists
                            .define(
                                BorrowedNamedVariableList {
                                    name: list,
                                    variables: BorrowedVariables::from_names(&names),
                                },
                                Some(OWNER.id),
                                false,
                            )
                            .unwrap();
                        let mut owners = [None; 8];
                        let mut spare = [[0; 256]; 8];
                        let mut spare = spare.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                        let mut sp = SettingsPolicy { deny: mode == 4 };
                        let mut sd = CallerSettingGroupDispatch {
                            context: CallerSettingServiceContext {
                                association: OWNER,
                                now: 1,
                                activation_utc: [1; 8],
                            },
                            policy: &mut sp,
                            limits: CallerSettingServiceLimits::default(),
                            failures: CallerSettingFailureProfile {
                                denied: 3,
                                invalid: 7,
                                unavailable: 10,
                                application: 11,
                            },
                            workspace: CallerSettingGroupWorkspace {
                                owners: &mut owners,
                                service: CallerSettingServiceWorkspace {
                                    targets: &mut [],
                                    reads: &mut [],
                                    candidates: &mut spare,
                                    results: &mut [],
                                },
                            },
                        };
                        let mut controls = [];
                        let mut controls = CallerMmsControlGroup::new(
                            model,
                            &mut controls,
                            ControlGroupLimits::default(),
                        )
                        .unwrap();
                        let mut cp = Controls;
                        let mut no_actuator =
                            |_: ObjectName<'_>, _: CallerControlOperation<'_>| -> Result<(), u16> {
                                panic!("empty CO")
                            };
                        let mut ctl = [0; 256];
                        let mut cd = ControlDispatch {
                            association: OWNER,
                            now: 1,
                            max_response_bytes: 4096,
                            policy: &mut cp,
                            handler: &mut no_actuator,
                            value: &mut ctl,
                            candidates: &mut [],
                        };
                        let mut bytes = [[0; 256]; 8];
                        let mut scratch = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                        let mut results = [WriteResult::Success; 8];
                        let mut access = Access;
                        let mut service = CallerMmsLocalDataServices::new(
                            model,
                            &mut lists,
                            OWNER.id,
                            &mut access,
                            CallerMmsDataServiceBuffers {
                                write_scratch: &mut scratch,
                                write_results: &mut results,
                            },
                            CallerMmsDataServiceLimits::default(),
                        )
                        .unwrap();
                        let mut copied = [None; 8];
                        let mut log_targets = [None; 8];
                        let mut results = [WriteResult::Success; 8];
                        let mut bytes = [[0; 256]; 8];
                        let mut reads = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                        let mut workspace = CallerMmsProducerDataWorkspace {
                            data: CallerMmsRcbDataWorkspace {
                                targets: &mut copied,
                                reads: &mut reads,
                                results: &mut results,
                            },
                            logs: &mut log_targets,
                        };
                        let mut coordinator = Coordinator { calls: 0, mode };
                        let mut output = [0xa5; 4096];
                        let mut reply = [0; 4096];
                        let request = BorrowedServerRequest {
                            invoke_id: 93,
                            value: BorrowedMmsRequest::Write(BorrowedWriteRequest {
                                variables: if named {
                                    BorrowedVariableAccess::VariableListName(list)
                                } else {
                                    BorrowedVariableAccess::ListOfVariables(
                                        BorrowedVariables::from_names(&names),
                                    )
                                },
                                values: BorrowedDataValues::from_slice(&values),
                            }),
                        };
                        let mut failures = 0;
                        let mut errors = |_: CallerMmsRcbDataFailure<'_>| {
                            failures += 1;
                            11
                        };
                        assert!(
                            service
                                .handle_ied_data_coordinated(
                                    &mut reports,
                                    logs,
                                    &mut settings,
                                    &mut sd,
                                    &mut controls,
                                    &mut cd,
                                    &mut reply,
                                    request,
                                    &mut workspace,
                                    &mut coordinator,
                                    &mut errors,
                                    &mut output[..1]
                                )
                                .is_err()
                        );
                        assert_eq!(coordinator.calls, 0);
                        assert_eq!(output, [0xa5; 4096]);
                        enabled(logs, [true, true]);
                        let n = service
                            .with_ied_discovery_coordinated(
                                &mut [0; 32],
                                CallerMmsDirectoryLimits::default(),
                                &mut reports,
                                logs,
                                &mut settings,
                                &mut sd,
                                &mut controls,
                                &mut cd,
                                &mut reply,
                                &mut workspace,
                                &mut coordinator,
                                &mut errors,
                            )
                            .handle_service(request, &mut output)
                            .unwrap();
                        let (_, response) = decode_write_response_borrowed(&output[..n]).unwrap();
                        let accepted = matches!(mode, 0 | 3 | 7);
                        let expected = [
                            WriteResult::Success,
                            if accepted {
                                WriteResult::Success
                            } else {
                                WriteResult::Failure(11)
                            },
                            WriteResult::Success,
                            WriteResult::Success,
                        ];
                        assert!(response.iter().eq(expected));
                        assert_eq!(coordinator.calls, 1);
                        assert_eq!(failures, usize::from(!accepted));
                        enabled(logs, [true, true]);
                        assert_eq!(logs.endpoints[0].journal().len(), 0);
                        assert_eq!(logs.endpoints[1].journal().len(), usize::from(accepted));
                        assert_eq!(
                            service.model().get(NAMES[3]).unwrap().value().unwrap(),
                            BorrowedData::Unsigned(if accepted { 2 } else { 1 })
                        );
                        assert_eq!(actuator.calls, usize::from(matches!(mode, 0 | 2 | 3 | 7)));
                        assert!(
                            runtimes
                                .iter()
                                .all(|r| r.changes().pending_count() == usize::from(accepted))
                        );
                    });
                });
            });
        }
    }
}

#[path = "coordinated/source.rs"]
mod source;
