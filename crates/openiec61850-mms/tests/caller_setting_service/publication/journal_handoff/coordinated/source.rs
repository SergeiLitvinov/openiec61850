//! Scoped original MMS views release shared history before the admitted SGCB transaction.
use super::*;
struct Shared<'a, 'n, 's, 'm> {
    controls: [CallerMmsLogControl; 2],
    journal: &'a mut CallerJournalStore<'n, 's, 'm>,
    policies: [Policy; 2],
    calls: usize,
    scopes: usize,
    mode: u8,
    fail_at: Option<usize>,
}
impl CallerMmsIedLogSource<Reports> for Shared<'_, '_, '_, '_> {
    type Policy = Policy;
    fn with_logs<T>(
        &mut self,
        call: impl FnOnce(
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Policy>,
            >,
        ) -> Result<T, CallerMmsLcbServiceError>,
    ) -> Result<T, CallerMmsLcbServiceError> {
        self.scopes += 1;
        if self.fail_at == Some(self.scopes) {
            return Err(CallerMmsLcbServiceError::Workspace);
        }
        let mut rows = self.controls.iter_mut().zip(&mut self.policies).enumerate();
        let mut endpoints = core::array::from_fn::<_, 2, _>(|_| {
            let (i, (control, policy)) = rows.next().unwrap();
            CallerMmsLcbService::new(
                control,
                &*self.journal,
                CallerMmsLcbBinding {
                    domain: "LD",
                    logical_node: "LLN0",
                    name: if i == 0 { "first" } else { "second" },
                    data_set: "LD/settings",
                    log_reference: "LD/shared",
                },
                super::super::CONTEXT,
                CallerMmsLcbServiceWorkspace {
                    attributes: &mut [],
                    commands: &mut [],
                    results: &mut [],
                },
                policy,
                ServerServiceLimits::default(),
            )
            .unwrap()
            .with_metadata(CallerMmsLcbMetadata {
                maximum_entry_id: 8,
                includes_date: false,
            })
            .unwrap()
        });
        let mut targets = [CallerMmsLcbGroupTarget {
            endpoint: 0,
            target: CallerMmsLcbReadTarget::Control,
        }; 4];
        let mut bytes = [[0; 256]; 4];
        let mut values = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut candidates = core::array::from_fn::<_, 2, _>(|_| {
            CallerMmsLogControl::new(1, TriggerOptions::default())
        });
        let mut results = [WriteResult::Success; 4];
        let result = call(&mut CallerMmsLcbGroupService {
            endpoints: &mut endpoints,
            workspace: CallerMmsLcbGroupWorkspace {
                targets: &mut targets,
                values: &mut values,
                candidates: &mut candidates,
                results: &mut results,
            },
        });
        // A factory cannot retroactively relabel a completed operation's actual result.
        if self.mode == 8 {
            Err(CallerMmsLcbServiceError::Binding)
        } else {
            result
        }
    }
    fn coordinates_settings(&self) -> bool {
        true
    }
    fn write_setting(
        &mut self,
        reports: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, Reports>,
        >,
        member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        self.calls += 1;
        assert_eq!(member.index(), 1);
        if self.mode == 1 {
            return Ok(());
        }
        if self.mode == 5 {
            return Err(CallerSettingServiceError::Workspace);
        }
        let binding = binding();
        let mut mappings = [binding.map(|b| b.member); 4];
        let mut previous = [[0; 128]; 4];
        let mut candidate = [[0; 128]; 4];
        let mut bytes = [[[0; 128]; 1]; 4];
        let mut values = bytes
            .each_mut()
            .map(|row| row.each_mut().map(|b| CallerMmsWriteBuffer::new(b)));
        let mut staging = mappings
            .iter_mut()
            .zip(&mut previous)
            .zip(&mut candidate)
            .zip(&mut values)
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
        let controls = &mut self.controls;
        // Every readonly MMS service/catalog view has ended: this is the sole mutable history.
        let journal = &mut *self.journal;
        let mut publication =
            |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
             model: &mut CallerMmsModel<'_, '_, '_, '_>,
             request: CallerSettingActivationRequest,
             limits: &CallerSettingServiceLimits,
             candidates: &mut [CallerMmsWriteBuffer<'_>],
             encoded: &mut [u8],
             handler: &mut dyn CallerSettingGroupHandler<Error = u16>| {
                let mut pending = [None, None];
                let mut destinations = [CallerMmsLogJournalDestination {
                    journal: &mut *journal,
                    pending: &mut pending,
                }];
                let mut producers = controls.iter_mut().zip(lg.iter_mut()).enumerate().map(
                    |(i, (control, staging))| CallerMmsRoutedLogEventTarget {
                        destination: 0,
                        producer: CallerMmsSharedLogEventTarget {
                            control,
                            staging: staging.reborrow(),
                            record: Some(record(if i == 0 { b"one" } else { b"two" })),
                        },
                    },
                );
                let mut logs = [producers.next().unwrap(), producers.next().unwrap()];
                let mut controls = [None, None];
                let mut batches = [None];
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
fn scoped_shared_journal_source_releases_views_and_keeps_current_mms_metadata() {
    for named in [false, true] {
        for mode in 0..12 {
            fixture(false, 100, |runtime, model| {
                streams(|runtimes| {
                    let mut record_bytes = [[0; 512]; 3];
                    let mut slots = record_bytes
                        .each_mut()
                        .map(|b| CallerJournalRecordSlot::new(b));
                    let mut journal = CallerJournalStore::attach(
                        name(b"shared"),
                        &mut slots,
                        CallerJournalStoreLimits {
                            max_records: if mode == 10 { 1 } else { 3 },
                            max_total_bytes: if mode == 10 { 512 } else { 1536 },
                            max_record_bytes: 512,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                    let controls = core::array::from_fn(|_| {
                        let mut c =
                            CallerMmsLogControl::new(1, TriggerOptions::from_wire(0x40).unwrap());
                        c.configure(0, true, c.triggers()).unwrap();
                        c
                    });
                    let mut source = Shared {
                        controls,
                        journal: &mut journal,
                        policies: [Policy, Policy],
                        calls: 0,
                        scopes: 0,
                        mode,
                        fail_at: None,
                    };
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
                    let endpoint: &mut dyn CallerMmsSettingEndpoint = if mode == 6 || mode == 7 {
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
                        BorrowedData::Boolean(matches!(mode, 9 | 10)),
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
                            .handle_ied_data_source(
                                &mut reports,
                                &mut source,
                                &mut settings,
                                &mut sd,
                                &mut controls,
                                &mut cd,
                                &mut reply,
                                request,
                                &mut workspace,
                                &mut errors,
                                &mut output[..1]
                            )
                            .is_err()
                    );
                    assert_eq!(source.calls, 0);
                    assert_eq!(output, [0xa5; 4096]);
                    assert!(source.controls.iter().all(CallerMmsLogControl::enabled));
                    if mode == 11 {
                        source.fail_at = Some(source.scopes + 3);
                        assert!(
                            service
                                .handle_ied_data_source(
                                    &mut reports,
                                    &mut source,
                                    &mut settings,
                                    &mut sd,
                                    &mut controls,
                                    &mut cd,
                                    &mut reply,
                                    request,
                                    &mut workspace,
                                    &mut errors,
                                    &mut output
                                )
                                .is_err()
                        );
                        assert_eq!(source.calls, 0);
                        assert_eq!(source.journal.len(), 0);
                        assert!(source.controls.iter().all(CallerMmsLogControl::enabled));
                        assert_eq!(output, [0xa5; 4096]);
                        source.fail_at = None;
                    }
                    let n = service
                        .with_ied_discovery_source(
                            &mut [0; 32],
                            CallerMmsDirectoryLimits::default(),
                            &mut reports,
                            &mut source,
                            &mut settings,
                            &mut sd,
                            &mut controls,
                            &mut cd,
                            &mut reply,
                            &mut workspace,
                            &mut errors,
                        )
                        .handle_service(request, &mut output)
                        .unwrap();
                    let (_, response) = decode_write_response_borrowed(&output[..n]).unwrap();
                    let accepted = matches!(mode, 0 | 3 | 7 | 8 | 9 | 11);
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
                    assert_eq!(source.calls, 1);
                    assert_eq!(failures, usize::from(!accepted));
                    assert!(source.controls.iter().all(CallerMmsLogControl::enabled));
                    assert!(source.scopes > 1);
                    assert_eq!(
                        source.journal.len(),
                        if accepted {
                            if mode == 9 { 2 } else { 1 }
                        } else {
                            0
                        }
                    );
                    let metadata_names = [
                        name(b"LLN0$LG$first$NewEntr"),
                        name(b"LLN0$LG$second$NewEntr"),
                    ];
                    let request = BorrowedServerRequest {
                        invoke_id: 94,
                        value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                            specification_with_result: false,
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_names(&metadata_names),
                            ),
                        }),
                    };
                    let n = service
                        .with_ied_discovery_source(
                            &mut [0; 32],
                            CallerMmsDirectoryLimits::default(),
                            &mut reports,
                            &mut source,
                            &mut settings,
                            &mut sd,
                            &mut controls,
                            &mut cd,
                            &mut reply,
                            &mut workspace,
                            &mut |_| 11,
                        )
                        .handle_service(request, &mut output)
                        .unwrap();
                    let expected = if accepted { &b"two"[..] } else { &b""[..] };
                    assert!(
                        decode_read_response_borrowed(&output[..n])
                            .unwrap()
                            .1
                            .iter()
                            .all(|v| v
                                == BorrowedAccessResult::Success(BorrowedData::OctetString(
                                    expected
                                )))
                    );
                    assert_eq!(
                        service.model().get(NAMES[3]).unwrap().value().unwrap(),
                        BorrowedData::Unsigned(if accepted { 2 } else { 1 })
                    );
                    assert_eq!(
                        actuator.calls,
                        usize::from(matches!(mode, 0 | 2 | 3 | 7 | 8 | 9 | 11))
                    );
                    assert!(
                        runtimes
                            .iter()
                            .all(|r| r.changes().pending_count() == usize::from(accepted))
                    );
                });
            });
        }
    }
}
