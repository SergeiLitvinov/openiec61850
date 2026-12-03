//! Original no-alloc target consumer; source path is supplied by check-startup.py.
#![cfg_attr(caller_arm, no_std)]
include!(env!("OPENIEC61850_STARTUP_SOURCE"));
use openiec61850_mms::server::*;
#[cfg(caller_network)]
mod mms_tcp;

pub fn startup() {
    let mut bytes = [[0; 512]; PROCESS_COUNT];
    let limits = CallerMmsInitializationLimits::default();
    #[allow(
        unused_mut,
        reason = "Settings extends rows before attachment; other profiles attach directly"
    )]
    let mut rows =
        initialize_process(bytes.each_mut().map(<[u8; 512]>::as_mut_slice), limits).unwrap();
    #[cfg(caller_settings)]
    let mut extra_memory = [0; 16];
    #[cfg(caller_settings)]
    let mut rows = {
        let extra = initialize_caller_model(
            &[CallerMmsVariableSeed {
                name: openiec61850_mms::variable_access::ObjectName::VmdSpecific(b"input"),
                encoded_value: &[0x83, 1, 0],
                encoded_type: &[0x83, 0],
                writable: true,
            }],
            [extra_memory.as_mut_slice()],
            limits,
        )
        .unwrap();
        let mut values = rows.into_iter().chain(extra);
        core::array::from_fn::<_, { PROCESS_COUNT + 1 }, _>(|_| values.next().unwrap())
    };
    #[allow(
        unused_mut,
        reason = "Only the settings profile executes mixed local mutations"
    )]
    let mut model = CallerMmsModel::attach(&mut rows, limits.model).unwrap();
    assert_eq!(
        model.len(),
        PROCESS_COUNT + usize::from(cfg!(caller_settings))
    );
    for (seed, minimum) in PROCESS_SEEDS.iter().zip(PROCESS_INITIAL_CAPACITIES) {
        assert_eq!(seed.encoded_value.len(), minimum);
        assert_eq!(model.get(seed.name).unwrap().encoded(), seed.encoded_value);
    }
    // Equal local source assignments still carry data-update without a heap or peer policy.
    {
        use openiec61850_mms::{data::*, variable_access::*};
        let seed = PROCESS_SEEDS[0];
        let variables = [BorrowedVariableSpecification {
            name: seed.name,
            alternate_access: None,
        }];
        let values = [decode_data_borrowed(seed.encoded_value).unwrap()];
        let mut memory = [0; 512];
        let mut scratch = [CallerMmsWriteBuffer::new(&mut memory)];
        let prepared = model
            .prepare_process_update(
                BorrowedVariables::from_slice(&variables),
                BorrowedDataValues::from_slice(&values),
                Default::default(),
                &mut scratch,
            )
            .unwrap();
        let mut bindings = [CallerMmsEventBinding {
            member: CallerMmsReportMemberMapping {
                index: 0,
                source: 0,
                selection: None,
                reference: None,
                reason: None,
            },
            declaration: openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x10)
                .unwrap(),
            updated: false,
        }];
        prepared
            .infer_event_updates(&mut bindings, Default::default())
            .unwrap();
        assert!(bindings[0].updated);
    }
    let mut definitions = [[0; 512]; DATA_SET_COUNT];
    let mut slots = definitions.each_mut().map(|b| CallerNamedListSlot::new(b));
    let mut lists =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    lists.enable_bindings(1).unwrap();
    let mut scratch = [[0; 512]; DATA_SET_COUNT];
    let mut staging = scratch
        .each_mut()
        .map(|b| CallerNamedListUpdateSlot::new(b));
    let mut identities = [None; DATA_SET_COUNT];
    assert_eq!(
        install_data_sets(
            &model,
            &mut lists,
            Default::default(),
            Default::default(),
            Default::default(),
            DATA_SET_COUNT,
            &mut staging,
            &mut identities
        )
        .unwrap(),
        DATA_SET_COUNT
    );
    assert_eq!(lists.len(), DATA_SET_COUNT);
    assert!(identities.iter().all(Option::is_some));
    assert_eq!(REPORT_SEEDS.len(), REPORT_COUNT);
    assert_eq!(LOG_SEEDS.len(), LOG_COUNT);
    assert_eq!(JOURNAL_SEEDS.len(), JOURNAL_COUNT);
    assert_eq!(SETTING_SEEDS.len(), SETTING_COUNT);
    assert_eq!(
        PROCESS_INITIAL_BYTES,
        PROCESS_INITIAL_CAPACITIES.iter().sum::<usize>()
    );
    assert_eq!(REPORT_MEMBER_COUNTS.len(), REPORT_COUNT);
    assert_eq!(SETTING_STORAGE_COUNTS.len(), SETTING_COUNT);
    assert_eq!(SETTING_ACTIVATION_COUNTS.len(), SETTING_COUNT);
    {
        use openiec61850_mms::server::{control::*, control_service::*};
        let mut references = [[0; 256]; CONTROL_COUNT];
        let mut retained = [[[0xa5; 256]; 5]; CONTROL_COUNT];
        let mut index = 0;
        let resources =
            retained
                .each_mut()
                .map(|[value, origin, selection, accepted, information]| {
                    let mode = control_plans(Default::default()).unwrap()[index].mode();
                    index += 1;
                    ControlPlanInstallation {
                        policy: ControlPolicy {
                            model: mode,
                            ..Default::default()
                        },
                        scheduled_value: value,
                        scheduled_origin: origin,
                        buffers: ControlServiceBuffers {
                            selection,
                            accepted,
                            information,
                        },
                        failure: ControlFailureProfile { error: 1 },
                    }
                });
        let controls = install_controls(
            &model,
            references.each_mut().map(<[u8; 256]>::as_mut_slice),
            resources,
            Default::default(),
        )
        .unwrap();
        assert!(controls.iter().all(|c| c.state() == ControlState::Idle));
        for (bytes, required) in references.iter().zip(CONTROL_REFERENCE_CAPACITIES) {
            assert!(required <= bytes.len());
            assert_eq!(bytes[required..], [0; 256][required..]);
        }
        assert!(retained.iter().flatten().flatten().all(|b| *b == 0xa5));
    }
    {
        use openiec61850_mms::journal::*;
        let mut bytes = [[0xa5; 256]; JOURNAL_COUNT];
        let mut slots = bytes.each_mut().map(|b| [CallerJournalRecordSlot::new(b)]);
        let journals = install_journals(
            slots.each_mut().map(|s| s.as_mut_slice()),
            [Default::default(); JOURNAL_COUNT],
        )
        .unwrap();
        assert!(journals.iter().all(CallerJournalStore::is_empty));
        assert_eq!(journals.len(), JOURNAL_COUNT);
        assert!(bytes.iter().flatten().all(|b| *b == 0xa5));
    }
    #[cfg(caller_producers)]
    {
        for seed in REPORT_SEEDS {
            let mut memory = [[0; 512]; 1];
            assert_eq!(seed.references.len(), memory.len());
            let mut slots = [CallerMmsReportChangeSlot::new(
                Some(seed.references[0]),
                &mut memory[0],
            )];
            let changes = CallerMmsReportChangeBuffer::attach(
                &mut slots,
                u64::from(seed.buffer_time),
                Default::default(),
                1,
            )
            .unwrap();
            let installed = seed
                .install(&model, &lists, changes, Default::default())
                .unwrap();
            assert_eq!(installed.runtime.owner(), None);
            assert!(!installed.runtime.clock().is_enabled());
        }
        {
            use openiec61850_mms::{caller_ied::rcb::*, data::*, variable_access::*};
            let mut a_bytes = [0; 512];
            let mut b_bytes = [0; 512];
            let mut a_slots = report_0_slots([&mut a_bytes]);
            let mut b_slots = report_1_slots([&mut b_bytes]);
            let a = CallerMmsReportChangeBuffer::attach(
                &mut a_slots,
                u64::from(REPORT_SEEDS[0].buffer_time),
                Default::default(),
                1,
            )
            .unwrap();
            let b = CallerMmsReportChangeBuffer::attach(
                &mut b_slots,
                u64::from(REPORT_SEEDS[1].buffer_time),
                Default::default(),
                1,
            )
            .unwrap();
            assert_eq!(REPORT_0_MEMBER_COUNT, 1);
            assert_eq!(REPORT_1_MEMBER_COUNT, 1);
            let [mut a, mut b] =
                install_reports(&model, &lists, [a, b], Default::default()).unwrap();
            struct Policy;
            impl CallerMmsRcbAccessPolicy for Policy {
                fn authorize_batch(
                    &mut self,
                    _: CallerMmsRcbServiceContext,
                    _: bool,
                    _: usize,
                ) -> bool {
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
            let context = CallerMmsRcbServiceContext {
                association: CallerMmsReportAssociation {
                    id: 7,
                    generation: 1,
                },
                now: 1,
            };
            let mut p = Policy;
            let mut q = Policy;
            let mut endpoints = [
                CallerMmsRcbService::new(
                    &mut a.runtime,
                    a.binding,
                    context,
                    CallerMmsRcbServiceWorkspace {
                        attributes: &mut [],
                        commands: &mut [],
                        results: &mut [],
                    },
                    &mut p,
                    Default::default(),
                )
                .unwrap(),
                CallerMmsRcbService::new(
                    &mut b.runtime,
                    b.binding,
                    context,
                    CallerMmsRcbServiceWorkspace {
                        attributes: &mut [],
                        commands: &mut [],
                        results: &mut [],
                    },
                    &mut q,
                    Default::default(),
                )
                .unwrap(),
            ];
            let mut targets = [CallerMmsRcbGroupTarget {
                endpoint: 0,
                target: CallerMmsRcbReadTarget::Attribute(CallerRcbAttribute::Unbuffered(
                    UrcbAttribute::ReportId,
                )),
            }; 4];
            let mut commands = [CallerMmsReportCommand::Enable(false); 4];
            let mut candidates = core::array::from_fn::<_, 2, _>(|_| None);
            let mut results = [WriteResult::Success; 4];
            let mut group = CallerMmsRcbGroupService {
                endpoints: &mut endpoints,
                workspace: CallerMmsRcbGroupWorkspace {
                    targets: &mut targets,
                    commands: &mut commands,
                    candidates: &mut candidates,
                    results: &mut results,
                },
            };
            let mut names = [[0; 64]; 3];
            let [reserve, first, second] = names.each_mut();
            let variables = [
                a.binding
                    .reference
                    .attribute_into(
                        CallerRcbAttribute::Unbuffered(UrcbAttribute::Reserved),
                        64,
                        reserve,
                    )
                    .unwrap(),
                a.binding
                    .reference
                    .attribute_into(
                        CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportEnabled),
                        64,
                        first,
                    )
                    .unwrap(),
                b.binding
                    .reference
                    .attribute_into(
                        CallerRcbAttribute::Buffered(BrcbAttribute::Common(
                            UrcbAttribute::ReportEnabled,
                        )),
                        64,
                        second,
                    )
                    .unwrap(),
            ];
            let proposed = [BorrowedData::Boolean(true); 3];
            let mut input = [0; 512];
            let mut output = [0; 512];
            let length = encode_write_request_into(
                1,
                BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&variables),
                    ),
                    values: BorrowedDataValues::from_slice(&proposed),
                },
                &mut input,
            )
            .unwrap();
            {
                let mut adapter = group.adapter().unwrap();
                let length = adapter.handle_pdu(&input[..length], &mut output).unwrap();
                assert!(
                    decode_write_response_borrowed(&output[..length])
                        .unwrap()
                        .1
                        .iter()
                        .all(|r| r == WriteResult::Success)
                );
            }
            assert!(
                group
                    .endpoints
                    .iter()
                    .all(|e| e.runtime().clock().is_enabled())
            );
            {
                struct OrdinaryPolicy;
                impl CallerMmsAccessPolicy for OrdinaryPolicy {
                    fn authorize_batch(&mut self, r: CallerMmsAccessBatch<'_>) -> bool {
                        assert_eq!(r.variables.len(), 3);
                        assert!(r.values.is_none());
                        true
                    }
                    fn authorize_member(&mut self, r: CallerMmsAccessRequest<'_>) -> bool {
                        assert_eq!(r.index, 1);
                        true
                    }
                }
                struct LogPolicy;
                impl CallerMmsLcbAccessPolicy for LogPolicy {
                    fn authorize_batch(
                        &mut self,
                        _: CallerMmsLcbServiceContext,
                        _: bool,
                        count: usize,
                    ) -> bool {
                        assert_eq!(count, 3);
                        true
                    }
                    fn authorize_attribute(
                        &mut self,
                        _: CallerMmsLcbServiceContext,
                        index: usize,
                        _: CallerMmsLcbAttribute,
                        value: Option<BorrowedData<'_>>,
                    ) -> bool {
                        assert_eq!(index, 2);
                        assert!(value.is_none());
                        true
                    }
                }
                let mut history = [0; 512];
                let mut records = [openiec61850_mms::journal::CallerJournalRecordSlot::new(
                    &mut history,
                )];
                let journal = install_journal_0(&mut records, Default::default()).unwrap();
                let mut log = install_log_0(&model, &lists, &journal, Default::default()).unwrap();
                let mut log_name = [0; 64];
                let enabled = log
                    .binding
                    .attribute_into(CallerMmsLcbAttribute::Enabled, 64, &mut log_name)
                    .unwrap();
                let mut log_policy = LogPolicy;
                let mut endpoints = [CallerMmsLcbService::new(
                    &mut log.control,
                    &journal,
                    log.binding,
                    CallerMmsLcbServiceContext {
                        association: context.association,
                        now: context.now,
                    },
                    CallerMmsLcbServiceWorkspace {
                        attributes: &mut [],
                        commands: &mut [],
                        results: &mut [],
                    },
                    &mut log_policy,
                    Default::default(),
                )
                .unwrap()];
                let mut logs = CallerMmsLcbGroupService {
                    endpoints: &mut endpoints,
                    workspace: CallerMmsLcbGroupWorkspace {
                        targets: &mut [],
                        values: &mut [],
                        candidates: &mut [],
                        results: &mut [],
                    },
                };
                let mut policy = OrdinaryPolicy;
                let mut services = CallerMmsLocalDataServices::new(
                    &mut model,
                    &mut lists,
                    context.association.id,
                    &mut policy,
                    CallerMmsDataServiceBuffers {
                        write_scratch: &mut [],
                        write_results: &mut [],
                    },
                    Default::default(),
                )
                .unwrap();
                let requested = [variables[1], PROCESS_SEEDS[0].name, enabled];
                let length = encode_read_request_into(
                    2,
                    BorrowedReadRequest {
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&requested),
                        ),
                        specification_with_result: false,
                    },
                    &mut input,
                )
                .unwrap();
                let mut target = [None; 3];
                let mut log_targets = [None; 3];
                let mut value_bytes = [[0; 512]; 3];
                let mut values = value_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
                let mut workspace = CallerMmsProducerDataWorkspace {
                    data: CallerMmsRcbDataWorkspace {
                        targets: &mut target,
                        reads: &mut values,
                        results: &mut [],
                    },
                    logs: &mut log_targets,
                };
                let paired = group.service_limits().unwrap();
                let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
                    services
                        .handle_producer_data(
                            &mut group,
                            &mut logs,
                            request,
                            &mut workspace,
                            &mut |_: CallerMmsRcbDataFailure<'_>| 5,
                            output,
                        )?
                        .ok_or(CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Access))
                };
                let mut adapter = CallerMmsServiceAdapter::new(&mut handler, paired);
                let length = adapter.handle_pdu(&input[..length], &mut output).unwrap();
                let (_, results) = decode_read_response_borrowed(&output[..length]).unwrap();
                assert_eq!(
                    results.iter().next(),
                    Some(BorrowedAccessResult::Success(BorrowedData::Boolean(true)))
                );
                assert_eq!(
                    results.iter().nth(1),
                    Some(BorrowedAccessResult::Success(
                        decode_data_borrowed_with_limits(
                            PROCESS_SEEDS[0].encoded_value,
                            DataLimits::default()
                        )
                        .unwrap()
                    ))
                );
                assert_eq!(
                    results.iter().nth(2),
                    Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false)))
                );
            }
            assert_eq!(group.disconnect(context.association, 2).unwrap(), 2);
        }
        use openiec61850_mms::journal::*;
        let mut memory = [0; 512];
        let mut slots = [CallerJournalRecordSlot::new(&mut memory)];
        let journal = install_journal_0(&mut slots, Default::default()).unwrap();
        let installed = install_log_0(&model, &lists, &journal, Default::default()).unwrap();
        assert!(!installed.control.enabled());
        let installed = install_logs(&model, &lists, &[journal], Default::default()).unwrap();
        assert_eq!(installed.len(), LOG_COUNT);
        assert!(installed.iter().all(|l| !l.control.enabled()));
    }
    #[cfg(caller_settings)]
    {
        use openiec61850_mms::server::setting_group::*;
        let mut memory = [[0; 32]; setting_0::STORAGE_COUNT];
        let mut values =
            setting_0::initialize_storage(memory.each_mut().map(<[u8; 32]>::as_mut_slice), limits)
                .unwrap();
        let mut runtime = setting_0::install(
            &model,
            &mut values,
            Default::default(),
            CallerSettingGroupLimits::default(),
        )
        .unwrap();
        assert_eq!(runtime.core().state().active_group(), 2);
        assert_eq!(
            runtime.core().committed(1).unwrap().encoded(0),
            Some([0x85, 1, 11].as_slice())
        );
        assert_eq!(setting_0::ACTIVATION_COUNT, setting_0::BINDINGS.len() + 2);
        use openiec61850_mms::{data::*, variable_access::*};
        struct Policy;
        impl CallerMmsAccessPolicy for Policy {
            fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
                true
            }
            fn authorize_member(&mut self, a: CallerMmsAccessRequest<'_>) -> bool {
                assert_eq!(a.index, 0);
                true
            }
        }
        impl CallerNamedListManagementPolicy for Policy {}
        impl CallerSettingServicePolicy for Policy {
            fn authorize_batch(
                &mut self,
                _: CallerSettingServiceContext,
                _: bool,
                _: usize,
            ) -> bool {
                true
            }
            fn authorize_member(&mut self, _: CallerSettingServiceAccess<'_>) -> bool {
                true
            }
        }
        let mut policy = Policy;
        let mut setting_policy = Policy;
        let mut physical = |group: u16, values: CallerSettingValues<'_, '_, '_>| {
            assert_eq!(group, 1);
            assert_eq!(values.encoded(0), Some([0x85, 1, 33].as_slice()));
            Ok::<(), u16>(())
        };
        let mut target = [CallerSettingTarget::Unknown; 5];
        let mut read_memory = [[0; 64]; 5];
        let mut candidate_memory = [[0; 64]; 5];
        let mut reads = read_memory.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
        let mut candidates = candidate_memory
            .each_mut()
            .map(|b| CallerMmsWriteBuffer::new(b));
        let mut outcomes = [WriteResult::Success; 5];
        let mut dispatch = CallerSettingServiceDispatch {
            context: CallerSettingServiceContext {
                association: CallerMmsReportAssociation {
                    id: 7,
                    generation: 1,
                },
                now: 0,
                activation_utc: [1; 8],
            },
            policy: &mut setting_policy,
            handler: &mut physical,
            workspace: CallerSettingServiceWorkspace {
                targets: &mut target,
                reads: &mut reads,
                candidates: &mut candidates,
                results: &mut outcomes,
            },
            limits: Default::default(),
            failures: CallerSettingFailureProfile {
                denied: 3,
                invalid: 7,
                unavailable: 10,
                application: 9,
            },
        };
        let mut ordinary_memory = [0; 64];
        let mut ordinary_scratch = [CallerMmsWriteBuffer::new(&mut ordinary_memory)];
        let mut ordinary_results = [WriteResult::Success];
        let mut services = CallerMmsLocalDataServices::new(
            &mut model,
            &mut lists,
            7,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut ordinary_scratch,
                write_results: &mut ordinary_results,
            },
            Default::default(),
        )
        .unwrap();
        let paired = services.setting_data_limits(dispatch.limits).services;
        let mut activation = CallerSettingModelActivation;
        let mut service = services
            .setting_data_service::<{ setting_0::ACTIVATION_COUNT }, _, _, _>(
                &mut runtime,
                &mut dispatch,
                &mut activation,
            );
        let mut adapter = CallerMmsServiceAdapter::new(&mut service, paired);
        let metadata = |role| {
            setting_0::ATTRIBUTES
                .iter()
                .find(|a| a.role == role)
                .unwrap()
                .name
        };
        let input = ObjectName::VmdSpecific(b"input");
        let mut request = [0; 512];
        let mut output = [0; 512];
        let variables = [input, metadata(CallerSettingAttribute::Active)];
        let length = encode_read_request_into(
            1,
            BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &variables,
                )),
            },
            &mut request,
        )
        .unwrap();
        let used = adapter.handle_pdu(&request[..length], &mut output).unwrap();
        let (_, values) = decode_read_response_borrowed(&output[..used]).unwrap();
        assert_eq!(
            values.iter().next(),
            Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false)))
        );
        let variables = [
            input,
            metadata(CallerSettingAttribute::Edit),
            setting_0::BINDINGS[0].editable,
            metadata(CallerSettingAttribute::Confirm),
            metadata(CallerSettingAttribute::Active),
        ];
        let values = [
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(1),
            BorrowedData::Integer(33),
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(1),
        ];
        let length = encode_write_request_into(
            2,
            BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &variables,
                )),
                values: BorrowedDataValues::from_slice(&values),
            },
            &mut request,
        )
        .unwrap();
        let used = adapter.handle_pdu(&request[..length], &mut output).unwrap();
        assert!(
            decode_write_response_borrowed(&output[..used])
                .unwrap()
                .1
                .iter()
                .all(|r| r == WriteResult::Success)
        );
        drop(adapter);
        drop(service);
        assert_eq!(runtime.core().state().active_group(), 1);
        assert_eq!(
            services.model().get(input).unwrap().value().unwrap(),
            BorrowedData::Boolean(true)
        );
        assert_eq!(
            services
                .model()
                .get(setting_0::BINDINGS[0].committed)
                .unwrap()
                .encoded(),
            [0x85, 1, 33]
        );
    }
    #[cfg(all(caller_setting_groups, not(caller_startup)))]
    {
        use openiec61850_mms::{data::*, server::setting_group::*, variable_access::*};
        let mut a_bytes = [[0; 32]; setting_0::STORAGE_COUNT];
        let mut b_bytes = [[0; 32]; setting_1::STORAGE_COUNT];
        let mut a_values =
            setting_0::initialize_storage(a_bytes.each_mut().map(<[u8; 32]>::as_mut_slice), limits)
                .unwrap();
        let mut b_values =
            setting_1::initialize_storage(b_bytes.each_mut().map(<[u8; 32]>::as_mut_slice), limits)
                .unwrap();
        assert!(matches!(
            install_settings(
                &model,
                [&mut a_values, &mut b_values[..0]],
                Default::default(),
                Default::default(),
            ),
            Err((1, CallerSettingBindingError::Configuration))
        ));
        let [mut a, mut b] = install_settings(
            &model,
            [&mut a_values, &mut b_values],
            Default::default(),
            CallerSettingGroupLimits {
                edit_timeout: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let owner = CallerMmsReportAssociation {
            id: 3,
            generation: 1,
        };
        for (runtime, timeout) in [
            (&mut a, setting_0::EDIT_TIMEOUT_MS),
            (&mut b, setting_1::EDIT_TIMEOUT_MS),
        ] {
            runtime.core_mut().select_edit(owner, 1, 7).unwrap();
            assert_eq!(
                runtime.core().state().current_edit(7).unwrap().deadline,
                7 + timeout
            );
            assert!(runtime.core_mut().disconnect(owner));
        }
        let mut handler_a = |_: u16, v: CallerSettingValues<'_, '_, '_>| {
            assert_eq!(v.len(), 1);
            Ok::<(), u16>(())
        };
        let mut handler_b = |_: u16, v: CallerSettingValues<'_, '_, '_>| {
            assert_eq!(v.len(), 2);
            Ok::<(), u16>(())
        };
        let mut activate_a = CallerSettingModelActivation;
        let mut activate_b = CallerSettingModelActivation;
        let mut first = setting_0::endpoint(&mut a, &mut handler_a, &mut activate_a);
        let mut second = setting_1::endpoint(&mut b, &mut handler_b, &mut activate_b);
        let mut endpoints: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut first, &mut second];
        let mut group = CallerMmsSettingServiceGroup::new(
            &model,
            &mut endpoints,
            Default::default(),
            Default::default(),
        )
        .unwrap();
        struct Policy;
        impl CallerSettingServicePolicy for Policy {
            fn authorize_batch(
                &mut self,
                _: CallerSettingServiceContext,
                _: bool,
                n: usize,
            ) -> bool {
                assert_eq!(n, 9);
                true
            }
            fn authorize_member(&mut self, _: CallerSettingServiceAccess<'_>) -> bool {
                true
            }
        }
        let mut policy = Policy;
        let mut owners = [None; 9];
        let mut targets = [CallerSettingTarget::Unknown; 9];
        let mut candidate_bytes = [[0; 64]; 9];
        let mut candidates = candidate_bytes
            .each_mut()
            .map(|b| CallerMmsWriteBuffer::new(b));
        let mut results = [WriteResult::Success; 9];
        let mut dispatch = CallerSettingGroupDispatch {
            context: CallerSettingServiceContext {
                association: CallerMmsReportAssociation {
                    id: 7,
                    generation: 1,
                },
                now: 0,
                activation_utc: [1; 8],
            },
            policy: &mut policy,
            workspace: CallerSettingGroupWorkspace {
                owners: &mut owners,
                service: CallerSettingServiceWorkspace {
                    targets: &mut targets,
                    reads: &mut [],
                    candidates: &mut candidates,
                    results: &mut results,
                },
            },
            limits: Default::default(),
            failures: CallerSettingFailureProfile {
                denied: 3,
                invalid: 7,
                unavailable: 10,
                application: 9,
            },
        };
        let metadata = |fields: &[CallerSettingAttributeSeed<'static>], role| {
            fields.iter().find(|a| a.role == role).unwrap().name
        };
        let variables = [
            metadata(&setting_0::ATTRIBUTES, CallerSettingAttribute::Edit),
            metadata(&setting_1::ATTRIBUTES, CallerSettingAttribute::Edit),
            setting_0::BINDINGS[0].editable,
            setting_1::BINDINGS[0].editable,
            setting_1::BINDINGS[1].editable,
            metadata(&setting_0::ATTRIBUTES, CallerSettingAttribute::Confirm),
            metadata(&setting_1::ATTRIBUTES, CallerSettingAttribute::Confirm),
            metadata(&setting_0::ATTRIBUTES, CallerSettingAttribute::Active),
            metadata(&setting_1::ATTRIBUTES, CallerSettingAttribute::Active),
        ];
        let proposed = [
            BorrowedData::Unsigned(2),
            BorrowedData::Unsigned(3),
            BorrowedData::Integer(55),
            BorrowedData::Integer(66),
            BorrowedData::Integer(77),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(2),
            BorrowedData::Unsigned(3),
        ];
        let mut request = [0; 1024];
        let mut output = [0; 1024];
        let length = encode_write_request_into(
            1,
            BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &variables,
                )),
                values: BorrowedDataValues::from_slice(&proposed),
            },
            &mut request,
        )
        .unwrap();
        let paired = dispatch.limits.services;
        struct NoLog;
        impl CallerMmsLcbAccessPolicy for NoLog {}
        let mut report_endpoints: [CallerMmsRcbService<'_, '_, '_, '_, '_, '_, CallerMmsRcbDenyAll>;
            0] = [];
        let mut reports = CallerMmsRcbGroupService {
            endpoints: &mut report_endpoints,
            workspace: CallerMmsRcbGroupWorkspace {
                targets: &mut [],
                commands: &mut [],
                candidates: &mut [],
                results: &mut [],
            },
        };
        let mut log_endpoints: [CallerMmsLcbService<'_, '_, '_, '_, '_, '_, NoLog>; 0] = [];
        let mut logs = CallerMmsLcbGroupService {
            endpoints: &mut log_endpoints,
            workspace: CallerMmsLcbGroupWorkspace {
                targets: &mut [],
                values: &mut [],
                candidates: &mut [],
                results: &mut [],
            },
        };
        let mut ordinary_policy = CallerMmsDenyAll;
        let mut local = CallerMmsLocalDataServices::new(
            &mut model,
            &mut lists,
            dispatch.context.association.id,
            &mut ordinary_policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut [],
                write_results: &mut [],
            },
            Default::default(),
        )
        .unwrap();
        let mut producer_targets = [None; 9];
        let mut log_targets = [None; 9];
        let mut producer_results = [WriteResult::Success; 9];
        let mut workspace = CallerMmsProducerDataWorkspace {
            data: CallerMmsRcbDataWorkspace {
                targets: &mut producer_targets,
                reads: &mut [],
                results: &mut producer_results,
            },
            logs: &mut log_targets,
        };
        let mut service = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            local
                .handle_setting_producer_data(
                    &mut reports,
                    &mut logs,
                    &mut group,
                    &mut dispatch,
                    request,
                    &mut workspace,
                    &mut |_: CallerMmsRcbDataFailure<'_>| 5,
                    output,
                )?
                .ok_or(CallerMmsRcbDataError::Rcb(CallerMmsRcbServiceError::Access))
        };

        let mut adapter = CallerMmsServiceAdapter::new(&mut service, paired);
        let length = adapter.handle_pdu(&request[..length], &mut output).unwrap();
        assert!(
            decode_write_response_borrowed(&output[..length])
                .unwrap()
                .1
                .iter()
                .all(|r| r == WriteResult::Success)
        );
    }
    #[cfg(caller_startup)]
    common_ied(&mut model, &mut lists);
}

/// One real scoped Read spans all original service families on the generated no-heap model.
#[cfg(caller_startup)]
fn common_ied(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    lists: &mut CallerNamedListRegistry<'_, '_>,
) {
    use openiec61850_mms::{
        data::*,
        journal::*,
        server::{control::*, control_service::*, setting_group::*},
        variable_access::*,
    };
    struct Permit;
    impl ControlGroupAttributesPolicy for Permit {}
    impl CallerMmsRcbAccessPolicy for Permit {
        fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, n: usize) -> bool {
            assert_eq!(n, 5);
            true
        }
        fn authorize_attribute(
            &mut self,
            _: CallerMmsRcbServiceContext,
            i: usize,
            _: openiec61850_mms::caller_ied::rcb::CallerRcbAttribute,
            _: Option<BorrowedData<'_>>,
        ) -> bool {
            assert_eq!(i, 1);
            true
        }
    }
    impl CallerMmsLcbAccessPolicy for Permit {
        fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, _: bool, n: usize) -> bool {
            assert_eq!(n, 5);
            true
        }
        fn authorize_attribute(
            &mut self,
            _: CallerMmsLcbServiceContext,
            i: usize,
            _: CallerMmsLcbAttribute,
            _: Option<BorrowedData<'_>>,
        ) -> bool {
            assert_eq!(i, 2);
            true
        }
    }
    impl CallerSettingServicePolicy for Permit {
        fn authorize_batch(&mut self, _: CallerSettingServiceContext, _: bool, n: usize) -> bool {
            assert_eq!(n, 5);
            true
        }
        fn authorize_member(&mut self, r: CallerSettingServiceAccess<'_>) -> bool {
            assert_eq!(r.index, 3);
            true
        }
    }
    impl ControlServicePolicy for Permit {
        fn authorize_ied_batch(
            &mut self,
            _: CallerMmsReportAssociation,
            _: bool,
            n: usize,
        ) -> bool {
            assert_eq!(n, 5);
            true
        }
        fn authorize(&mut self, r: ControlAccessRequest<'_>) -> bool {
            assert!(matches!(
                r.operation,
                ControlAccess::Select | ControlAccess::Operate
            ));
            true
        }
    }
    impl CallerMmsAccessPolicy for Permit {
        fn authorize_batch(&mut self, r: CallerMmsAccessBatch<'_>) -> bool {
            assert_eq!(r.variables.len(), 5);
            true
        }
        fn authorize_member(&mut self, r: CallerMmsAccessRequest<'_>) -> bool {
            assert_eq!(r.index, 4);
            true
        }
    }
    impl CallerNamedListManagementPolicy for Permit {}
    impl CallerNamedListDirectoryPolicy for Permit {}
    impl CallerMmsModelDirectoryPolicy for Permit {
        fn authorize_variable_attributes(
            &mut self,
            _: CallerMmsVariableAttributesAccess<'_>,
        ) -> bool {
            true
        }
    }
    let owner = CallerMmsReportAssociation {
        id: 7,
        generation: 1,
    };
    let context = CallerMmsRcbServiceContext {
        association: owner,
        now: 0,
    };
    let mut reference_bytes = [[0; 256]; CONTROL_COUNT];
    let mut retained = [[[0; 512]; 5]; CONTROL_COUNT];
    let plans = control_plans(Default::default()).unwrap();
    let mut index = 0;
    let resources = retained
        .each_mut()
        .map(|[value, origin, selection, accepted, information]| {
            let profile = plans[index].mode();
            index += 1;
            ControlPlanInstallation {
                policy: ControlPolicy {
                    model: profile,
                    ..Default::default()
                },
                scheduled_value: value,
                scheduled_origin: origin,
                buffers: ControlServiceBuffers {
                    selection,
                    accepted,
                    information,
                },
                failure: ControlFailureProfile { error: 1 },
            }
        });
    let mut endpoints = install_controls(
        model,
        reference_bytes.each_mut().map(<[u8; 256]>::as_mut_slice),
        resources,
        Default::default(),
    )
    .unwrap();
    let mut controls =
        CallerMmsControlGroup::new(model, &mut endpoints, Default::default()).unwrap();
    let mut report_memory = [[0; 512]; REPORT_COUNT];
    let mut index = 0;
    let mut report_slots = report_memory.each_mut().map(|bytes| {
        let reference = REPORT_SEEDS[index].references[0];
        index += 1;
        [CallerMmsReportChangeSlot::new(Some(reference), bytes)]
    });
    let mut index = 0;
    let buffers = report_slots.each_mut().map(|slots| {
        let delay = REPORT_SEEDS[index].buffer_time;
        index += 1;
        CallerMmsReportChangeBuffer::attach(slots, u64::from(delay), DataLimits::default(), 1)
            .unwrap()
    });
    let mut installed = install_reports(model, lists, buffers, Default::default()).unwrap();
    installed[0].runtime.reserve(owner).unwrap();
    let mut policies: [Permit; REPORT_COUNT] = core::array::from_fn(|_| Permit);
    let mut policies = policies.iter_mut();
    let mut report_endpoints = installed.each_mut().map(|r| {
        CallerMmsRcbService::new(
            &mut r.runtime,
            r.binding,
            context,
            CallerMmsRcbServiceWorkspace {
                attributes: &mut [],
                commands: &mut [],
                results: &mut [],
            },
            policies.next().unwrap(),
            Default::default(),
        )
        .unwrap()
    });
    let mut reports = CallerMmsRcbGroupService {
        endpoints: &mut report_endpoints,
        workspace: CallerMmsRcbGroupWorkspace {
            targets: &mut [],
            commands: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let mut history = [0; 512];
    let mut slots = [CallerJournalRecordSlot::new(&mut history)];
    let journal = install_journal_0(&mut slots, Default::default()).unwrap();
    let mut log = install_log_0(model, lists, &journal, Default::default()).unwrap();
    let mut lp = Permit;
    let mut log_endpoints = [CallerMmsLcbService::new(
        &mut log.control,
        &journal,
        log.binding,
        CallerMmsLcbServiceContext {
            association: owner,
            now: 0,
        },
        CallerMmsLcbServiceWorkspace {
            attributes: &mut [],
            commands: &mut [],
            results: &mut [],
        },
        &mut lp,
        Default::default(),
    )
    .unwrap()];
    let mut logs = CallerMmsLcbGroupService {
        endpoints: &mut log_endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut [],
            values: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    let mut a_bytes = [[0; 32]; setting_0::STORAGE_COUNT];
    let mut b_bytes = [[0; 32]; setting_1::STORAGE_COUNT];
    let mut a_values = setting_0::initialize_storage(
        a_bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
        Default::default(),
    )
    .unwrap();
    let mut b_values = setting_1::initialize_storage(
        b_bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
        Default::default(),
    )
    .unwrap();
    let [mut a, mut b] = install_settings(
        model,
        [&mut a_values, &mut b_values],
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let activations = core::cell::Cell::new(0);
    let mut ah = |group: u16, _: CallerSettingValues<'_, '_, '_>| -> Result<(), u16> {
        assert_eq!(group, 2);
        activations.set(activations.get() + 1);
        Ok(())
    };
    let mut bh = |_: u16, _: CallerSettingValues<'_, '_, '_>| -> Result<(), u16> {
        panic!("Read cannot activate")
    };
    let mut aa = CallerSettingModelActivation;
    let mut ba = CallerSettingModelActivation;
    let mut a = setting_0::endpoint(&mut a, &mut ah, &mut aa);
    let mut b = setting_1::endpoint(&mut b, &mut bh, &mut ba);
    let mut setting_endpoints: [&mut dyn CallerMmsSettingEndpoint; 2] = [&mut a, &mut b];
    let mut settings = CallerMmsSettingServiceGroup::new(
        model,
        &mut setting_endpoints,
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let mut cp = Permit;
    let mut sp = Permit;
    let mut data_policy = Permit;
    let mut owners = [None; 5];
    let mut setting_targets = [CallerSettingTarget::Unknown; 5];
    let mut setting_read_bytes = [[0; 512]; 5];
    let mut setting_reads = setting_read_bytes
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::new(b));
    let mut setting_candidate_bytes = [[0; 512]; 5];
    let mut setting_candidates = setting_candidate_bytes
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::new(b));
    let mut setting_results = [WriteResult::Success; 5];
    let mut setting_dispatch = CallerSettingGroupDispatch {
        context: CallerSettingServiceContext {
            association: owner,
            now: 0,
            activation_utc: [0; 8],
        },
        policy: &mut sp,
        workspace: CallerSettingGroupWorkspace {
            owners: &mut owners,
            service: CallerSettingServiceWorkspace {
                targets: &mut setting_targets,
                reads: &mut setting_reads,
                candidates: &mut setting_candidates,
                results: &mut setting_results,
            },
        },
        limits: Default::default(),
        failures: CallerSettingFailureProfile {
            denied: 3,
            invalid: 7,
            unavailable: 10,
            application: 9,
        },
    };
    let mut value = [0; 64];
    let operations = core::cell::Cell::new(0);
    let mut actuator = |_: ObjectName<'_>, op: CallerControlOperation<'_>| -> Result<(), u16> {
        assert_eq!(op.value, BorrowedData::Boolean(true));
        operations.set(operations.get() + 1);
        Ok(())
    };
    let mut control_dispatch = ControlDispatch {
        association: owner,
        now: 0,
        max_response_bytes: 1024,
        policy: &mut cp,
        handler: &mut actuator,
        value: &mut value,
        candidates: &mut [],
    };
    let selected = plans[1]
        .attributes()
        .iter()
        .find(|a| a.role == ControlBindingRole::Select)
        .unwrap()
        .name;
    let mut r_name = [0; 64];
    let mut l_name = [0; 64];
    let rcb = openiec61850_mms::caller_ied::rcb::CallerRcbReference::new(
        REPORT_SEEDS[0].domain,
        REPORT_SEEDS[0].logical_node,
        REPORT_SEEDS[0].name,
        REPORT_SEEDS[0].class,
    )
    .unwrap();
    let report = rcb
        .attribute_into(
            openiec61850_mms::caller_ied::rcb::CallerRcbAttribute::Unbuffered(
                openiec61850_mms::caller_ied::rcb::UrcbAttribute::ReportEnabled,
            ),
            64,
            &mut r_name,
        )
        .unwrap();
    let logging = LOG_SEEDS[0]
        .binding
        .attribute_into(CallerMmsLcbAttribute::Enabled, 64, &mut l_name)
        .unwrap();
    let names = [
        selected,
        report,
        logging,
        setting_0::BINDINGS[0].committed,
        PROCESS_SEEDS[0].name,
    ];
    let mut request = [0; 1024];
    let size = encode_read_request_into(
        1,
        BorrowedReadRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            specification_with_result: true,
        },
        &mut request,
    )
    .unwrap();
    let mut candidate_bytes = [[0; 512]; 5];
    let mut candidates = candidate_bytes
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::new(b));
    let mut write_results = [WriteResult::Success; 5];
    let mut local = CallerMmsLocalDataServices::new(
        model,
        lists,
        owner.id,
        &mut data_policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut candidates,
            write_results: &mut write_results,
        },
        Default::default(),
    )
    .unwrap();
    let mut targets = [None; 5];
    let mut log_targets = [None; 5];
    let mut results = [WriteResult::Success; 5];
    let mut read_bytes = [[0; 512]; 5];
    let mut reads = read_bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut workspace = CallerMmsProducerDataWorkspace {
        data: CallerMmsRcbDataWorkspace {
            targets: &mut targets,
            reads: &mut reads,
            results: &mut results,
        },
        logs: &mut log_targets,
    };
    let mut reply = [0; 1024];
    let mut output = [0; 1024];
    {
        let mut directory = [0; PROCESS_COUNT];
        let mut failures = |failure: CallerMmsRcbDataFailure<'_>| -> i64 {
            assert_eq!(failure.index, 4);
            3
        };
        let mut service = local.with_ied_discovery(
            &mut directory,
            Default::default(),
            &mut reports,
            &mut logs,
            &mut settings,
            &mut setting_dispatch,
            &mut controls,
            &mut control_dispatch,
            &mut reply,
            &mut workspace,
            &mut failures,
        );
        let mut adapter = CallerMmsServiceAdapter::new(&mut service, Default::default());
        let length = adapter.handle_pdu(&request[..size], &mut output).unwrap();
        #[cfg(caller_network)]
        mms_tcp::exercise(&mut adapter, &names, &output[..length]);
        let decoded = decode_read_response_borrowed(&output[..length]).unwrap();
        let mut values = decoded.1.iter();
        assert!(matches!(
            values.next(),
            Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(
                _
            )))
        ));
        assert_eq!(
            values.next(),
            Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false)))
        );
        assert_eq!(
            values.next(),
            Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false)))
        );
        assert_eq!(
            values.next(),
            Some(BorrowedAccessResult::Success(BorrowedData::Integer(11)))
        );
        assert_eq!(
            values.next(),
            Some(BorrowedAccessResult::Success(BorrowedData::Boolean(true)))
        );
        assert!(values.next().is_none());
        assert_eq!(operations.get(), 0);
        assert_eq!(activations.get(), 0);
        // Metadata shares the live service view without selecting or actuating.
        let mut metadata = [0; 512];
        let length = openiec61850_mms::variable_access::type_description::encode_request_into(
            2,
            PROCESS_SEEDS[0].name,
            Default::default(),
            &mut metadata,
        )
        .unwrap();
        adapter
            .handle_pdu(&metadata[..length], &mut output)
            .unwrap();
        let oper = plans[1]
            .attributes()
            .iter()
            .find(|a| a.role == ControlBindingRole::Operate)
            .unwrap()
            .name;
        let write_names = [
            oper,
            report,
            logging,
            ObjectName::DomainSpecific {
                domain_id: b"A",
                item_id: b"LLN0$SP$SGCB$ActSG",
            },
            PROCESS_SEEDS[0].name,
        ];
        let origin = [BorrowedData::Integer(3), BorrowedData::OctetString(b"test")];
        let fields = [
            BorrowedData::Boolean(true),
            BorrowedData::UtcTime(&[0; 8]),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
            BorrowedData::Unsigned(1),
            BorrowedData::UtcTime(&[0; 8]),
            BorrowedData::Boolean(false),
            BorrowedData::BitString(openiec61850_mms::BitString {
                unused_bits: 6,
                bytes: &[0],
            }),
        ];
        let data = [
            BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
            BorrowedData::Boolean(true),
            BorrowedData::Boolean(true),
            BorrowedData::Unsigned(2),
            BorrowedData::Boolean(false),
        ];
        let size = encode_write_request_into(
            3,
            BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &write_names,
                )),
                values: BorrowedDataValues::from_slice(&data),
            },
            &mut request,
        )
        .unwrap();
        let length = adapter.handle_pdu(&request[..size], &mut output).unwrap();
        let mut outcomes = decode_write_response_borrowed(&output[..length])
            .unwrap()
            .1
            .iter();
        for _ in 0..4 {
            assert_eq!(outcomes.next(), Some(WriteResult::Success));
        }
        assert_eq!(outcomes.next(), Some(WriteResult::Failure(3)));
        assert!(outcomes.next().is_none());
        assert_eq!(operations.get(), 1);
        assert_eq!(activations.get(), 1);
    }
    assert_eq!(controls.control(1).unwrap().state(), ControlState::Idle);
    assert_eq!(controls.control(0).unwrap().state(), ControlState::Idle);
}

#[cfg(not(caller_arm))]
fn main() {
    startup();
}
