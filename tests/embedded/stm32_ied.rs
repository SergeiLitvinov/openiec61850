//! Execute the actual board SCL/actuator with the original allocator-free MMS services.
#![cfg_attr(caller_arm, no_std)]
#[allow(
    dead_code,
    reason = "Generated optional service installers share the device model"
)]
mod model {
    include!(env!("OPENIEC61850_STARTUP_SOURCE"));
}
use model::*;
#[cfg(caller_external_peer)]
#[path = "../../examples/stm32f746-multicast/src/brcb.rs"]
mod brcb;
#[path = "../../examples/stm32f746-multicast/src/control.rs"]
mod control;
#[cfg(caller_external_peer)]
mod external_peer;
mod mms_tcp;
#[path = "../../examples/stm32f746-multicast/src/policy.rs"]
mod policy;
#[path = "../../examples/stm32f746-multicast/src/services.rs"]
mod services;
use openiec61850_mms::{
    BitString,
    data::*,
    runner::BorrowedMmsRequest,
    server::{control::*, control_service::*, *},
    variable_access::*,
};
use policy::LabPolicy;
struct Permit;
impl ControlGroupAttributesPolicy for Permit {}
impl CallerMmsAccessPolicy for Permit {
    fn authorize_named_list(&mut self, _: CallerMmsNamedListAccess<'_>) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for Permit {}
impl CallerNamedListDirectoryPolicy for Permit {}
impl CallerMmsModelDirectoryPolicy for Permit {
    fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
        true
    }
    fn authorize_model_directory_candidate(
        &mut self,
        _: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        true
    }
    fn authorize_variable_attributes(&mut self, _: CallerMmsVariableAttributesAccess<'_>) -> bool {
        true
    }
}
fn serve(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    output: &mut control::LabOutput,
    association: CallerMmsReportAssociation,
    now: u64,
    request: BorrowedMmsRequest<'_>,
    out: &mut [u8],
) -> Result<usize, CallerMmsControlDirectoryError> {
    let mut slots = [];
    let mut lists = CallerNamedListRegistry::attach(&mut slots, Default::default()).unwrap();
    let mut bytes = [[0; 256]; 3];
    let mut staging = bytes.each_mut().map(|b| CallerMmsWriteBuffer::new(b));
    let mut results = [WriteResult::Success; 3];
    let mut policy = Permit;
    let mut local = CallerMmsLocalDataServices::new(
        model,
        &mut lists,
        association.id,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut staging,
            write_results: &mut results,
        },
        Default::default(),
    )
    .unwrap();
    let mut control_bytes = [[0; 256]; 3];
    let mut values = control_bytes
        .each_mut()
        .map(|b| CallerMmsWriteBuffer::new(b));
    let mut outcomes = [WriteResult::Success; 3];
    let mut errors = [const { None }; 3];
    let mut reply = [0; 1024];
    let mut workspace = CallerMmsControlDataWorkspace {
        outcomes: &mut outcomes,
        values: &mut values,
        errors: &mut errors,
        reply: &mut reply,
    };
    let mut policy = control::LabControlPolicy;
    let mut value = [0; 256];
    let mut candidate = [0; 256];
    let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate)];
    let mut dispatch = ControlDispatch {
        association,
        now,
        max_response_bytes: 1024,
        policy: &mut policy,
        handler: output,
        value: &mut value,
        candidates: &mut candidates,
    };
    local
        .with_control_discovery(
            &mut [0; PROCESS_COUNT],
            Default::default(),
            controls,
            &mut dispatch,
            &mut workspace,
            &mut |_: ControlGroupFailure<'_>| 3,
        )
        .handle_service(
            BorrowedServerRequest {
                invoke_id: 1,
                value: request,
            },
            out,
        )
}
fn write<'a>(
    names: &'a [ObjectName<'a>],
    values: &'a [BorrowedData<'a>],
) -> BorrowedMmsRequest<'a> {
    BorrowedMmsRequest::Write(BorrowedWriteRequest {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(names)),
        values: BorrowedDataValues::from_slice(values),
    })
}
pub fn startup() {
    assert_eq!(CONTROL_COUNT, 1);
    let mut bytes = [[0; 256]; PROCESS_COUNT];
    let mut rows = initialize_process(
        bytes.each_mut().map(<[u8; 256]>::as_mut_slice),
        Default::default(),
    )
    .unwrap();
    let mut model = CallerMmsModel::attach(&mut rows, Default::default()).unwrap();
    model.enable_versioning(1).unwrap();
    let plans = control_plans(Default::default()).unwrap();
    let mut references = [[0; 256]; CONTROL_COUNT];
    let mut retained = [[[0; 256]; 5]; CONTROL_COUNT];
    let mut endpoints = install_controls(
        &model,
        references.each_mut().map(<[u8; 256]>::as_mut_slice),
        retained
            .each_mut()
            .map(
                |[value, origin, selection, accepted, information]| ControlPlanInstallation {
                    policy: ControlPolicy {
                        model: plans[0].mode(),
                        selection_timeout: 10_000,
                        max_value_size: 256,
                        max_origin_size: 64,
                        cancel_scheduled_on_disconnect: true,
                    },
                    scheduled_value: value,
                    scheduled_origin: origin,
                    buffers: ControlServiceBuffers {
                        selection,
                        accepted,
                        information,
                    },
                    failure: ControlFailureProfile { error: 1 },
                },
            ),
        Default::default(),
    )
    .unwrap();
    let mut controls =
        CallerMmsControlGroup::new(&model, &mut endpoints, Default::default()).unwrap();
    let mut output = control::LabOutput::default();
    let owner = CallerMmsReportAssociation {
        id: 1,
        generation: 1,
    };
    let other = CallerMmsReportAssociation {
        id: 2,
        generation: 1,
    };
    let mut out = [0; 1024];
    serve(
        &mut model,
        &mut controls,
        &mut output,
        owner,
        0,
        BorrowedMmsRequest::GetVariableAccessAttributes {
            name: control::OPER,
            limits: Default::default(),
        },
        &mut out,
    )
    .unwrap();
    let names = [control::OPER];
    let origin = [BorrowedData::Integer(3), BorrowedData::OctetString(b"lab")];
    let fields = [
        BorrowedData::Boolean(true),
        BorrowedData::UtcTime(&[0; 8]),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
        BorrowedData::Unsigned(1),
        BorrowedData::UtcTime(&[0; 8]),
        BorrowedData::Boolean(false),
        BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0],
        }),
    ];
    let command = [BorrowedData::Structure(BorrowedDataValues::from_slice(
        &fields,
    ))];
    let request = write(&names, &command);
    let n = serve(
        &mut model,
        &mut controls,
        &mut output,
        owner,
        0,
        request,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        decode_write_response_borrowed(&out[..n])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(WriteResult::Failure(3))
    );
    assert!(!output.state);
    let token = controls.information_next(owner, 1).expect("command refusal").token;
    controls.acknowledge_information(token).unwrap();
    let sbo = [ObjectName::DomainSpecific {
        domain_id: b"F746LD",
        item_id: b"CSWI1$CO$Pos$SBO",
    }];
    let select = BorrowedMmsRequest::Read(BorrowedReadRequest {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&sbo)),
        specification_with_result: false,
    });
    let n = serve(
        &mut model,
        &mut controls,
        &mut output,
        owner,
        1,
        select,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        decode_read_response_borrowed(&out[..n])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(
            b"F746LD/CSWI1$CO$Pos"
        )))
    );
    // Expiry uses the actual monotonic timer and cannot actuate the output.
    controls
        .poll_next(&model, 10_001, 1, &mut output)
        .unwrap()
        .result
        .unwrap();
    let n = serve(
        &mut model,
        &mut controls,
        &mut output,
        owner,
        10_001,
        request,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        decode_write_response_borrowed(&out[..n])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(WriteResult::Failure(3))
    );
    let token = controls.information_next(owner, 1).expect("command refusal").token;
    controls.acknowledge_information(token).unwrap();
    serve(
        &mut model,
        &mut controls,
        &mut output,
        owner,
        10_002,
        select,
        &mut out,
    )
    .unwrap();
    controls.disconnect(owner);
    // A reconnect can immediately select; the retired owner cannot retain its reservation.
    serve(
        &mut model,
        &mut controls,
        &mut output,
        other,
        10_003,
        select,
        &mut out,
    )
    .unwrap();
    let mut test_fields = fields;
    test_fields[5] = BorrowedData::Boolean(true);
    let test_command = [BorrowedData::Structure(BorrowedDataValues::from_slice(
        &test_fields,
    ))];
    let n = serve(
        &mut model,
        &mut controls,
        &mut output,
        other,
        10_003,
        write(&names, &test_command),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        decode_write_response_borrowed(&out[..n])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(WriteResult::Failure(3))
    );
    assert!(!output.state);
    let token = controls.information_next(other, 1).unwrap().token;
    controls.acknowledge_information(token).unwrap();
    assert_eq!(controls.control(0).unwrap().state(), ControlState::Idle);
    // A valid normal-SBO attempt consumes selection even when the actuator refuses it.
    serve(
        &mut model,
        &mut controls,
        &mut output,
        other,
        10_004,
        select,
        &mut out,
    )
    .unwrap();
    let n = serve(
        &mut model,
        &mut controls,
        &mut output,
        other,
        10_004,
        request,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        decode_write_response_borrowed(&out[..n])
            .unwrap()
            .1
            .iter()
            .next(),
        Some(WriteResult::Success)
    );
    assert!(output.state);
    model
        .update_process_atomic(&[CallerMmsWrite {
            name: control::FEEDBACK,
            value: BorrowedData::Boolean(output.state),
        }])
        .unwrap();
    assert_eq!(
        model.get(control::FEEDBACK).unwrap().value().unwrap(),
        BorrowedData::Boolean(true)
    );
    // Peer ST writes remain forbidden after a successful real command.
    assert!(
        serve(
            &mut model,
            &mut controls,
            &mut output,
            other,
            10_005,
            write(&[control::FEEDBACK], &[BorrowedData::Boolean(false)]),
            &mut out
        )
        .is_err()
    );
    assert_eq!(
        model.get(control::FEEDBACK).unwrap().value().unwrap(),
        BorrowedData::Boolean(true)
    );
    controls.disconnect(other);
    full_services(&mut model, &mut controls);
}

fn full_services(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
) {
    #[cfg(not(caller_external_peer))]
    use openiec61850_mms::journal::*;
    assert_eq!(REPORT_COUNT, 2);
    assert_eq!(LOG_COUNT, 1);
    let mut definition_bytes = [[0; 512]; DATA_SET_COUNT];
    let mut definitions = definition_bytes
        .each_mut()
        .map(|b| CallerNamedListSlot::new(b));
    let mut lists = CallerNamedListRegistry::attach(&mut definitions, Default::default()).unwrap();
    lists.enable_bindings(1).unwrap();
    let mut definition_scratch = [[0; 512]; model::DATA_SET_COUNT];
    let mut definition_staging = definition_scratch
        .each_mut()
        .map(|b| CallerNamedListUpdateSlot::new(b));
    let mut identities = [None; model::DATA_SET_COUNT];
    let _ = model::install_data_sets(
        &model,
        &mut lists,
        Default::default(),
        Default::default(),
        Default::default(),
        model::DATA_SET_COUNT,
        &mut definition_staging,
        &mut identities,
    )
    .unwrap_or_else(|_| panic!("IED services"));
    let mut report_bytes = [[0; 256]; model::REPORT_COUNT];
    let mut report_slots = report_bytes.each_mut().map(|bytes| {
        [CallerMmsReportChangeSlot::new(
            Some(model::REPORT_SEEDS[0].references[0]),
            bytes,
        )]
    });
    let buffers = report_slots.each_mut().map(|slots| {
        CallerMmsReportChangeBuffer::attach(
            slots,
            u64::from(model::REPORT_SEEDS[0].buffer_time),
            openiec61850_mms::data::DataLimits::default(),
            1,
        )
        .unwrap_or_else(|_| panic!("IED services"))
    });
    let mut reports = model::install_reports(&model, &lists, buffers, Default::default())
        .unwrap_or_else(|_| panic!("IED services"));
    let mut history_bytes = [[0; 256]; services::HISTORY];
    let mut history_slots = history_bytes
        .each_mut()
        .map(|bytes| openiec61850_mms::journal::CallerJournalRecordSlot::new(bytes));
    let mut journal = model::install_journal_0(&mut history_slots, services::journal_limits())
        .unwrap_or_else(|_| panic!("IED services"));
    let mut log = model::install_log_0(&model, &lists, &journal, Default::default())
        .unwrap_or_else(|_| panic!("IED services"));
    let mut setting_bytes = [[0; 32]; model::setting_0::STORAGE_COUNT];
    let mut setting_values = model::setting_0::initialize_storage(
        setting_bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
        Default::default(),
    )
    .unwrap_or_else(|_| panic!("IED services"));
    let mut setting = model::setting_0::install(
        &model,
        &mut setting_values,
        Default::default(),
        model::setting_0::configured_limits(Default::default()),
    )
    .unwrap_or_else(|_| panic!("IED services"));
    let mut setting_handler =
        |_: u16,
         _: openiec61850_mms::server::setting_group::CallerSettingValues<'_, '_, '_>|
         -> Result<(), u16> { Ok(()) };
    let mut setting_activation =
        openiec61850_mms::server::setting_group::CallerSettingModelActivation;
    let mut setting_endpoint =
        model::setting_0::endpoint(&mut setting, &mut setting_handler, &mut setting_activation);
    let mut setting_endpoints: [&mut dyn openiec61850_mms::server::setting_group::CallerMmsSettingEndpoint; 1] = [&mut setting_endpoint];
    let mut settings = openiec61850_mms::server::setting_group::CallerMmsSettingServiceGroup::new(
        &model,
        &mut setting_endpoints,
        Default::default(),
        Default::default(),
    )
    .unwrap_or_else(|_| panic!("IED services"));

    let owner = CallerMmsReportAssociation {
        id: 100,
        generation: 1,
    };
    let mut output = control::LabOutput::default();
    model
        .update_process_atomic(&[CallerMmsWrite {
            name: control::FEEDBACK,
            value: BorrowedData::Boolean(false),
        }])
        .unwrap();
    #[cfg(caller_external_peer)]
    {
        let mut brcb_bytes = [[0; 1024]; 8];
        let mut brcb_slots = brcb_bytes.each_mut().map(|b| CallerBrcbHistorySlot::new(b));
        let mut brcb_history = CallerBrcbReportRuntime::new(
            CallerBrcbHistory::new(&mut brcb_slots, 1, Default::default()).unwrap(),
        );
        let principal = CallerBrcbPrincipal::new(&[127, 0, 0, 1]).unwrap();
        reports[1].runtime.set_buffering(true, 0).unwrap();
        let mut queue_bytes = [[0; 1024]; 2];
        let mut queue_slots = queue_bytes
            .each_mut()
            .map(|b| openiec61850_mms::caller_ied::report::CallerReportOutboxSlot::new(b));
        let mut outbox = openiec61850_mms::caller_ied::report::CallerReportOutbox::new(
            &mut queue_slots,
            openiec61850_mms::caller_ied::report::CallerReportOutboxLimits {
                maximum_reports: 2,
                maximum_report_bytes: 1024,
                maximum_total_bytes: 2048,
                encoding: Default::default(),
            },
            owner.id,
            1,
        )
        .unwrap();
        let mut observed = false;
        let mut offline_start = None;
        let mut offline_range = None;
        external_peer::run(|generation, now, turn| {
            let owner = CallerMmsReportAssociation {
                generation,
                ..owner
            };
            if matches!(turn, external_peer::Turn::Disconnected) {
                controls.disconnect(owner);
                settings.disconnect(owner);
                brcb_history.disconnect(owner, now).unwrap();
                for report in &mut reports {
                    report.runtime.disconnect(owner, now).unwrap();
                }
                if generation == 2 {
                    offline_start = Some(brcb_history.history().next_entry_id());
                }
                return true;
            }
            let connection = if let external_peer::Turn::Connected(runner, data, reply) = turn {
                if let Some(start) = offline_start.take() {
                    let end = brcb_history.history().next_entry_id();
                    assert!(end > start);
                    offline_range = Some((u64::from_be_bytes(start), u64::from_be_bytes(end)));
                }
                if data
                    && !services::dispatch(
                        runner,
                        model,
                        &mut lists,
                        &mut reports,
                        &mut log,
                        &journal,
                        &mut settings,
                        controls,
                        &mut output,
                        owner,
                        now,
                        reply,
                        Some((&mut brcb_history, principal)),
                    )
                {
                    return false;
                }
                if generation == 1
                    && !services::tick_report(model, &mut reports[0], owner, &mut outbox, runner, now)
                {
                    return false;
                }
                Some((runner, owner))
            } else {
                None
            };
            let _ = settings.expire(now);
            let state = now % 2000 >= 1000;
            services::update_button_reports(
                model,
                &mut reports,
                &lists,
                identities[0].expect("fixed SCL dataset identity"),
                &mut log,
                &mut journal,
                state,
                &mut observed,
                now,
            );
            services::tick_log(model, &mut log, &mut journal, now);
            brcb::tick(
                model,
                &lists,
                identities[0].expect("fixed SCL dataset identity"),
                &mut reports[1],
                &mut brcb_history,
                connection,
                now,
            );
            model
                .update_process_atomic(&[CallerMmsWrite {
                    name: control::FEEDBACK,
                    value: BorrowedData::Boolean(output.state),
                }])
                .unwrap();
            true
        });
        let (start, end) = offline_range.expect("capture interval across peer reconnect");
        println!("BRCB-OFFLINE-RANGE {start:016x} {end:016x}");
        println!("PASS BRCB capture while TCP disconnected");
    }
    #[cfg(not(caller_external_peer))]
    {
        let rpt_reserve = [ObjectName::DomainSpecific {
            domain_id: b"F746LD",
            item_id: b"LLN0$RP$events$Resv",
        }];
        let rpt_enable = [ObjectName::DomainSpecific {
            domain_id: b"F746LD",
            item_id: b"LLN0$RP$events$RptEna",
        }];
        let rpt_gi = [ObjectName::DomainSpecific {
            domain_id: b"F746LD",
            item_id: b"LLN0$RP$events$GI",
        }];
        let log_enable = [ObjectName::DomainSpecific {
            domain_id: b"F746LD",
            item_id: b"LLN0$LG$logger$LogEna",
        }];
        let act = [ObjectName::DomainSpecific {
            domain_id: b"F746LD",
            item_id: b"LLN0$SP$SGCB$ActSG",
        }];
        let edit = [ObjectName::DomainSpecific {
            domain_id: b"F746LD",
            item_id: b"LLN0$SP$SGCB$EditSG",
        }];
        let confirm = [ObjectName::DomainSpecific {
            domain_id: b"F746LD",
            item_id: b"LLN0$SP$SGCB$CnfEdit",
        }];
        let editing = [model::setting_0::BINDINGS[0].editable];
        let edited = [BorrowedData::Integer(33)];
        let five = [
            ObjectName::DomainSpecific {
                domain_id: b"F746LD",
                item_id: b"CSWI1$CO$Pos$SBO",
            },
            rpt_enable[0],
            log_enable[0],
            model::setting_0::BINDINGS[0].committed,
            ObjectName::DomainSpecific {
                domain_id: b"F746LD",
                item_id: b"GGIO1$ST$Ind$stVal",
            },
        ];
        let yes = [BorrowedData::Boolean(true)];
        let group = [BorrowedData::Unsigned(2)];
        let origin = [
            BorrowedData::Integer(3),
            BorrowedData::OctetString(b"device"),
        ];
        let fields = [
            BorrowedData::Boolean(true),
            BorrowedData::UtcTime(&[0; 8]),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
            BorrowedData::Unsigned(5),
            BorrowedData::UtcTime(&[0; 8]),
            BorrowedData::Boolean(false),
            BorrowedData::BitString(BitString {
                unused_bits: 6,
                bytes: &[0],
            }),
        ];
        let command = [BorrowedData::Structure(BorrowedDataValues::from_slice(
            &fields,
        ))];
        let oper = [control::OPER];
        let feedback = [control::FEEDBACK];
        let requests = [
            write(&rpt_reserve, &yes),
            write(&rpt_enable, &yes),
            write(&rpt_gi, &yes),
            write(&log_enable, &yes),
            write(&edit, &group),
            write(&editing, &edited),
            write(&confirm, &yes),
            write(&act, &group),
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &five,
                )),
                specification_with_result: false,
            }),
            write(&oper, &command),
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &feedback,
                )),
                specification_with_result: false,
            }),
            BorrowedMmsRequest::ReadJournal {
                query: BorrowedJournalQuery {
                    name: journal.name(),
                    start: None,
                    stop: None,
                    variables: BorrowedJournalFilters::from_slice(&[]),
                    after: None,
                },
                limits: Default::default(),
            },
        ];
        let directory =
            BorrowedMmsRequest::GetNameList(openiec61850_mms::services::GetNameListRequest {
                object_class: openiec61850_mms::services::ObjectClass::NamedVariable,
                object_scope: openiec61850_mms::services::ObjectScope::DomainSpecific(b"F746LD"),
                continue_after: None,
            });
        let attributes =
            BorrowedMmsRequest::GetNamedVariableListAttributes(ObjectName::DomainSpecific {
                domain_id: b"F746LD",
                item_id: b"LLN0$signals",
            });
        let requests = core::array::from_fn::<_, 14, _>(|index| {
            if index < requests.len() {
                requests[index]
            } else if index == 12 {
                directory
            } else {
                attributes
            }
        });
        let mut queue_bytes = [[0; 1024]; 2];
        let mut queue_slots = queue_bytes
            .each_mut()
            .map(|b| openiec61850_mms::caller_ied::report::CallerReportOutboxSlot::new(b));
        let mut outbox = openiec61850_mms::caller_ied::report::CallerReportOutbox::new(
            &mut queue_slots,
            openiec61850_mms::caller_ied::report::CallerReportOutboxLimits {
                maximum_reports: 2,
                maximum_report_bytes: 1024,
                maximum_total_bytes: 2048,
                encoding: Default::default(),
            },
            owner.id,
            1,
        )
        .unwrap();
        let mut observed = false;
        let mut phase = 0;
        let seen = core::cell::Cell::new(0);
        let causes = core::cell::Cell::new(0u8);
        mms_tcp::exercise_device(
            &requests,
            4,
            |runner, data, now, reply| {
                if data {
                    assert!(services::dispatch(
                        runner,
                        model,
                        &mut lists,
                        &mut reports,
                        &mut log,
                        &journal,
                        &mut settings,
                        controls,
                        &mut output,
                        owner,
                        now,
                        reply,
                        None
                    ));
                }
                let _ = settings.expire(now);
                if runner.prepared_response().is_some() {
                    let _ = runner
                    .retry_prepared_response::<openiec61850_platform::embedded_ip::CallerIpError>();
                }
                assert!(
                services::tick_report(model, &mut reports[0], owner, &mut outbox, runner, now),
                "saved reply {:?}, admission {:?}",
                runner.prepared_response().map(<[u8]>::len),
                runner
                    .retry_prepared_response::<openiec61850_platform::embedded_ip::CallerIpError>()
            );
                if phase == 0 && reports[0].runtime.clock().is_enabled() {
                    services::update_button(
                        model,
                        &mut reports[0].runtime,
                        &mut log,
                        &mut journal,
                        true,
                        &mut observed,
                        now,
                    );
                    if observed {
                        phase = 1;
                    }
                }
                if phase == 1 && log.control.enabled() {
                    services::update_button(
                        model,
                        &mut reports[0].runtime,
                        &mut log,
                        &mut journal,
                        false,
                        &mut observed,
                        now,
                    );
                    if !observed {
                        phase = 2;
                    }
                }
                services::tick_log(model, &mut log, &mut journal, now);
                model
                    .update_process_atomic(&[CallerMmsWrite {
                        name: control::FEEDBACK,
                        value: BorrowedData::Boolean(output.state),
                    }])
                    .unwrap();
                true
            },
            |index, bytes| match index {
                8 => {
                    let results = decode_read_response_borrowed(bytes).unwrap().1;
                    assert_eq!(results.len(), 5);
                    let mut values = results.iter();
                    assert!(matches!(
                        values.next(),
                        Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(
                            _
                        )))
                    ));
                    assert_eq!(
                        values.next(),
                        Some(BorrowedAccessResult::Success(BorrowedData::Boolean(true)))
                    );
                    assert_eq!(
                        values.next(),
                        Some(BorrowedAccessResult::Success(BorrowedData::Boolean(true)))
                    );
                    assert_eq!(
                        values.next(),
                        Some(BorrowedAccessResult::Success(BorrowedData::Integer(33)))
                    );
                    assert_eq!(
                        values.next(),
                        Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false)))
                    );
                }
                10 => assert_eq!(
                    decode_read_response_borrowed(bytes)
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(BorrowedAccessResult::Success(BorrowedData::Boolean(true)))
                ),
                11 => {
                    let page = decode_read_journal_borrowed(bytes, JournalLimits {
                        encoding: JournalVariableEncoding::ContextTagged,
                        ..Default::default()
                    })
                        .unwrap()
                        .1;
                    assert!(!page.entries.is_empty());
                    for entry in page.entries.iter() {
                        assert_eq!(entry.variables.len(), 1);
                        assert_eq!(entry.variables.iter().next().unwrap().tag, b"Ind");
                    }
                }
                12 => {
                    let page =
                        openiec61850_mms::services::decode_get_name_list_response_borrowed(bytes)
                            .unwrap()
                            .1;
                    assert_eq!(page.identifiers.len(), PROCESS_COUNT);
                    assert!(!page.more_follows);
                    assert!(
                        bytes.len() > 512,
                        "Exercise a complete reply larger than the old frame queue"
                    );
                }
                13 => {
                    let attributes = decode_get_named_variable_list_attributes_response_borrowed(
                        bytes,
                        Default::default(),
                    )
                    .unwrap()
                    .1;
                    assert_eq!(attributes.variables.len(), 1);
                    assert!(!attributes.deletable);
                }
                _ => assert_eq!(
                    decode_write_response_borrowed(bytes)
                        .unwrap()
                        .1
                        .iter()
                        .next(),
                    Some(WriteResult::Success)
                ),
            },
            |bytes| {
                let envelope = openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(bytes,Default::default()).unwrap();
                let report = openiec61850_mms::caller_ied::report::CallerIedReport::decode(
                    envelope,
                    openiec61850_mms::caller_ied::report::ReportClass::Unbuffered,
                    1,
                )
                .unwrap();
                assert_eq!(report.report_id, "F746-signals");
                assert_eq!(report.member_count, 1);
                assert_eq!(report.sequence, Some(u16::try_from(seen.get()).unwrap()));
                for member in report.members() {
                    causes.set(causes.get() | member.reason.unwrap());
                }
                seen.set(seen.get() + 1);
            },
        );
        assert!(seen.get() >= 4);
        assert_eq!(causes.get() & 0x4c, 0x4c);
        assert_eq!(phase, 2);
        assert!(output.state);
        let due = log.control.integrity_at().unwrap();
        let retained = journal.len();
        services::tick_log(model, &mut log, &mut journal, due - 1);
        assert_eq!(journal.len(), retained);
        services::tick_log(model, &mut log, &mut journal, due);
        assert_eq!(journal.len(), retained + 1);
        controls.disconnect(owner);
        let _ = settings.disconnect(owner);
        reports[0].runtime.disconnect(owner, 30000).unwrap();
        // Full history stops this explicitly bounded producer without deleting records.
        for now in 30001..30020 {
            services::update_button(
                model,
                &mut reports[0].runtime,
                &mut log,
                &mut journal,
                now % 2 == 0,
                &mut observed,
                now,
            );
        }
        assert_eq!(journal.len(), services::HISTORY);
        assert!(!log.control.enabled());
    }
}
#[cfg(not(caller_arm))]
fn main() {
    startup();
}
