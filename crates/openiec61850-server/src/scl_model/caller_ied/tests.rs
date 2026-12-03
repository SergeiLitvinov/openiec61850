//! Full SCL process startup and original static-list/CO services, all four modes.
#![allow(
    clippy::too_many_lines,
    reason = "Keep end-to-end engineering startup and runtime admission together"
)]
use super::*;
use alloc::{string::String, vec::Vec};
use openiec61850_mms::{
    data::*,
    runner::BorrowedMmsRequest,
    server::{control::*, control_service::*, *},
    variable_access::*,
};
use openiec61850_scl::{generator::GeneratorLimits, version::SclEdition};
const SOURCE: &[u8] =
    include_bytes!("../../../../openiec61850-scl/tests/fixtures/server/caller_control.icd");
#[test]
fn heterogeneous_scl_groups_export_exact_independent_storage_and_endpoint_bounds() {
    let source = include_bytes!(
        "../../../../openiec61850-scl/tests/fixtures/server/caller_setting_groups.icd"
    );
    let plan = caller_ied_plan_from_document(source, request(), |_| false).unwrap();
    assert_eq!(plan.setting_group_count(), 2);
    assert_eq!(plan.seeds().len(), 18);
    assert_eq!(plan.remaining_services().setting_groups, 0);
    let generated = plan
        .generate_rust_source(GeneratorLimits::default())
        .unwrap();
    for declaration in [
        "pub mod setting_0",
        "pub mod setting_1",
        "pub const STORAGE_COUNT: usize = 3",
        "pub const STORAGE_COUNT: usize = 8",
        "pub const ACTIVATION_COUNT: usize = 3",
        "pub const ACTIVATION_COUNT: usize = 4",
        "pub fn endpoint",
    ] {
        assert!(generated.contains(declaration), "{declaration}");
    }
}
fn request() -> SclCallerIedPlanRequest<'static> {
    SclCallerIedPlanRequest {
        kind: DocumentKind::Icd,
        policy: CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        selection: SclServerSelection {
            ied_name: "I",
            access_point_name: "A",
        },
        vendor: b"v",
        model: b"m",
        revision: b"r",
        build_limits: SclBuildLimits::default(),
        plan_limits: CallerIedPlanLimits::default(),
    }
}
#[test]
fn engineering_graph_exports_all_three_caller_plan_families_through_server_at() {
    use crate::scl_model::{
        SclEngineeringBuildRequest, caller_control_plan_from_engineering,
        caller_data_set_plan_from_engineering, caller_ied_plan_from_engineering,
    };
    use openiec61850_scl::engineering::{EngineeringDocument, EngineeringLimits};
    for mode in 1..=4 {
        let source = input(mode).replace(
            "</IED>",
            r#"<AccessPoint name="alias"><ServerAt apName="A"/></AccessPoint></IED>"#,
        );
        let original = request();
        let mut graph = EngineeringDocument::parse(
            source.as_bytes(),
            original.kind,
            original.policy,
            EngineeringLimits::default(),
        )
        .unwrap();
        let build = SclEngineeringBuildRequest {
            selection: SclServerSelection {
                access_point_name: "alias",
                ..original.selection
            },
            vendor: original.vendor,
            model: original.model,
            revision: original.revision,
            limits: original.build_limits,
        };
        let xml_plan =
            caller_ied_plan_from_document(source.as_bytes(), original, |_| false).unwrap();
        let graph_plan =
            caller_ied_plan_from_engineering(&graph, build, original.plan_limits, |_| false)
                .unwrap();
        assert_eq!(
            graph_plan
                .generate_rust_source(GeneratorLimits::default())
                .unwrap(),
            xml_plan
                .generate_rust_source(GeneratorLimits::default())
                .unwrap()
        );
        let reference = graph_plan.controls()[0].reference();
        let control = caller_control_plan_from_engineering(
            &graph,
            build,
            reference,
            crate::fixed_model::CallerControlPlanLimits::default(),
        )
        .unwrap();
        assert_eq!(control.reference(), reference);
        graph.data_sets[0].name = "Renamed".into();
        let set = caller_data_set_plan_from_engineering(
            &graph,
            build,
            "GRID/LLN0$Renamed",
            crate::fixed_model::CallerDataSetPlanLimits::default(),
        )
        .unwrap();
        assert_eq!(set.reference(), "GRID/LLN0$Renamed");
        assert_eq!(set.schemas(), graph_plan.data_sets()[0].schemas());
        assert!(
            caller_data_set_plan_from_engineering(
                &graph,
                build,
                "GRID/LLN0$missing",
                crate::fixed_model::CallerDataSetPlanLimits::default()
            )
            .is_err()
        );
        let detached =
            caller_ied_plan_from_engineering(&graph, build, original.plan_limits, |_| false)
                .unwrap();
        drop(graph);
        assert!(
            detached
                .data_sets()
                .iter()
                .any(|set| set.reference() == "GRID/LLN0$Renamed")
        );
        assert_eq!(detached.controls()[0].reference(), reference);
        assert!(
            detached
                .generate_rust_source(GeneratorLimits::default())
                .is_ok()
        );
    }
}
fn input(mode: usize) -> String {
    String::from_utf8(SOURCE.to_vec()).unwrap().replace("<Val>4</Val>",&alloc::format!("<Val>{mode}</Val>")).replace(r#"<LN0 lnClass="LLN0" inst="" lnType="L"/>"#,r#"<LN0 lnClass="LLN0" inst="" lnType="L"><DataSet name="A"><FCDA ldInst="D" prefix="P" lnClass="CSWI" lnInst="1" doName="Pos" daName="stVal" fc="ST"/></DataSet><DataSet name="B"><FCDA ldInst="D" prefix="P" lnClass="CSWI" lnInst="1" doName="Pos" daName="ctlModel" fc="CF"/></DataSet></LN0>"#)
}
struct Permit;
impl ControlServicePolicy for Permit {
    fn authorize(&mut self, _: ControlAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerMmsAccessPolicy for Permit {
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
impl CallerNamedListManagementPolicy for Permit {}
#[test]
fn scl_initializes_all_rows_and_installs_real_list_and_control_services() {
    for number in 1..=4 {
        let input = input(number);
        let plan = caller_ied_plan_from_document(input.as_bytes(), request(), |_| false).unwrap();
        assert_eq!(plan.seeds().len(), 7);
        assert_eq!(plan.controls().len(), 1);
        assert_eq!(plan.data_sets().len(), 2);
        assert_eq!(
            plan.remaining_services(),
            crate::fixed_model::CallerIedRemainingServices::default()
        );
        let seeds = plan.seeds().collect::<Vec<_>>();
        let mut memory = [[0xa5; 512]; 7];
        let mut rows = initialize_caller_model(
            &seeds,
            memory.each_mut().map(<[u8; 512]>::as_mut_slice),
            request().plan_limits.initialization,
        )
        .unwrap();
        let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        let mut schema_refs = [Vec::new(), Vec::new()];
        for (refs, set) in schema_refs.iter_mut().zip(plan.data_sets()) {
            *refs = set.schemas().iter().map(Vec::as_slice).collect();
        }
        let sets = core::array::from_fn::<_, 2, _>(|i| CallerMmsDataSetSeed {
            encoded_definition: plan.data_sets()[i].encoded_definition(),
            encoded_types: &schema_refs[i],
        });
        let mut list_memory = [[0x55; 512]; 2];
        let mut slots = list_memory.each_mut().map(|b| CallerNamedListSlot::new(b));
        let mut registry =
            CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
        registry.enable_bindings(17).unwrap();
        let mut staging_memory = [[0; 512]; 2];
        let mut staging = staging_memory
            .each_mut()
            .map(|b| CallerNamedListUpdateSlot::new(b));
        let mut identities = [None; 2];
        // A late target capacity failure must not install the first dataset.
        let mut short_memory = [0; 1];
        let mut good_memory = [0; 512];
        let mut short_staging = [
            CallerNamedListUpdateSlot::new(&mut good_memory),
            CallerNamedListUpdateSlot::new(&mut short_memory),
        ];
        assert!(
            install_caller_data_sets(
                &sets,
                &model,
                &mut registry,
                VariableAccessLimits::default(),
                plan.data_sets()[0].type_limits(),
                CallerMmsReadLimits::default(),
                2,
                &mut short_staging,
                &mut identities
            )
            .is_err()
        );
        assert!(registry.is_empty());
        assert_eq!(identities, [None; 2]);
        install_caller_data_sets(
            &sets,
            &model,
            &mut registry,
            VariableAccessLimits::default(),
            plan.data_sets()[0].type_limits(),
            CallerMmsReadLimits::default(),
            2,
            &mut staging,
            &mut identities,
        )
        .unwrap();
        assert_eq!(registry.len(), 2);
        let mut out = [0; 1024];
        let list = sets[0]
            .definition_for_model(
                &model,
                VariableAccessLimits::default(),
                plan.data_sets()[0].type_limits(),
            )
            .unwrap();
        let used = registry
            .encode_named_read_response_into(
                &model,
                list.name,
                7,
                1,
                CallerMmsReadLimits::default(),
                &mut out,
            )
            .unwrap();
        assert!(used > 0);
        let (id, response) = decode_read_response_borrowed(&out[..used]).unwrap();
        assert_eq!(id, 1);
        assert_eq!(
            response.iter().next(),
            Some(BorrowedAccessResult::Success(BorrowedData::Boolean(false)))
        );
        let control = &plan.controls()[0];
        let attrs = control.attributes().collect::<Vec<_>>();
        let binding_plan =
            ControlBindingPlan::attach(&attrs, control.mode(), control.limits()).unwrap();
        let mut reference = [0; 128];
        let mut value = [0; 64];
        let mut origin = [0; 64];
        let mut selection = [0; 512];
        let mut accepted = [0; 512];
        let mut information = [0; 1024];
        let [mut endpoint] = install_control_plans(
            &[binding_plan],
            &model,
            [&mut reference],
            [ControlPlanInstallation {
                policy: ControlPolicy {
                    model: control.mode(),
                    ..ControlPolicy::default()
                },
                scheduled_value: &mut value,
                scheduled_origin: &mut origin,
                buffers: ControlServiceBuffers {
                    selection: &mut selection,
                    accepted: &mut accepted,
                    information: &mut information,
                },
                failure: ControlFailureProfile { error: 1 },
            }],
        )
        .unwrap();
        let oper = attrs
            .iter()
            .find(|a| a.role == ControlBindingRole::Operate)
            .unwrap()
            .name;
        let BorrowedData::Structure(fields) = model.get(oper).unwrap().value().unwrap() else {
            panic!("command")
        };
        let mut fields = fields.iter().collect::<Vec<_>>();
        fields[0] = BorrowedData::Boolean(true);
        let mut command_bytes = [0; 512];
        let length = encode_data_into_with_limits(
            BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
            DataLimits::default(),
            &mut command_bytes,
        )
        .unwrap();
        let command =
            decode_data_borrowed_with_limits(&command_bytes[..length], DataLimits::default())
                .unwrap();
        let mut policy = Permit;
        let mut calls = 0;
        let mut actuator = |op: CallerControlOperation<'_>| {
            assert_eq!(op.value, BorrowedData::Boolean(true));
            calls += 1;
            Ok::<(), u16>(())
        };
        let mut scratch = [0; 512];
        let mut candidate = [0; 512];
        let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate)];
        let owner = CallerMmsReportAssociation {
            id: 7,
            generation: 1,
        };
        let mut dispatch = ControlDispatch {
            association: owner,
            now: 0,
            max_response_bytes: 1024,
            policy: &mut policy,
            handler: &mut actuator,
            value: &mut scratch,
            candidates: &mut candidates,
        };
        for a in &attrs {
            let request = match a.role {
                ControlBindingRole::Select => Some(BorrowedMmsRequest::Read(BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(core::slice::from_ref(&a.name)),
                    ),
                })),
                ControlBindingRole::SelectWithValue => {
                    Some(BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(core::slice::from_ref(&a.name)),
                        ),
                        values: BorrowedDataValues::from_slice(core::slice::from_ref(&command)),
                    }))
                }
                _ => None,
            };
            if let Some(request) = request {
                endpoint
                    .handle(&mut model, 2, request, &mut dispatch, &mut out)
                    .unwrap();
            }
        }
        endpoint
            .handle(
                &mut model,
                3,
                BorrowedMmsRequest::Write(BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(
                        BorrowedVariables::from_names(&[oper]),
                    ),
                    values: BorrowedDataValues::from_slice(&[command]),
                }),
                &mut dispatch,
                &mut out,
            )
            .unwrap();
        assert_eq!(calls, 1);
        if number >= 3 {
            endpoint
                .complete(
                    &mut model,
                    owner,
                    0,
                    CommandTermination::Success,
                    BorrowedVariables::from_names(&[]),
                    BorrowedDataValues::from_slice(&[]),
                    &mut candidates,
                )
                .unwrap();
        }
        assert_eq!(endpoint.state(), ControlState::Idle);
        let mut services = CallerMmsLocalDataServices::new(
            &mut model,
            &mut registry,
            7,
            &mut policy,
            CallerMmsDataServiceBuffers {
                write_scratch: &mut candidates,
                write_results: &mut [],
            },
            CallerMmsDataServiceLimits::default(),
        )
        .unwrap();
        let used = services
            .handle_service(
                BorrowedServerRequest {
                    invoke_id: 4,
                    value: BorrowedMmsRequest::Read(BorrowedReadRequest {
                        specification_with_result: false,
                        variables: BorrowedVariableAccess::VariableListName(list.name),
                    }),
                },
                &mut out,
            )
            .unwrap();
        assert_eq!(decode_read_response_borrowed(&out[..used]).unwrap().0, 4);

        let source = plan
            .generate_rust_source(GeneratorLimits::default())
            .unwrap();
        assert!(source.contains("PROCESS_COUNT: usize = 7"));
        assert!(source.contains("DATA_SET_SEEDS"));
        assert!(source.contains("pub mod control_0"));
        assert!(!source.contains("openiec61850_server"));
        assert!(
            plan.generate_rust_source(GeneratorLimits {
                max_output_size: source.len() - 1
            })
            .is_err()
        );
    }
}
#[test]
fn export_limits_raw_permissions_and_source_selection_fail_closed() {
    assert!(matches!(
        caller_ied_plan_from_document(SOURCE, request(), |_| true),
        Err(SclCallerIedPlanError::Plan(
            CallerIedPlanError::ControlPermission(_)
        ))
    ));
    for mode in 0..8 {
        let mut r = request();
        match mode {
            0 => r.plan_limits.initialization.model.max_variables = 1,
            1 => r.plan_limits.maximum_controls = 0,
            2 => r.plan_limits.maximum_encoded_bytes = 1,
            3 => r.selection.access_point_name = "missing",
            4 => r.plan_limits.maximum_data_sets = 0,
            5 => r.plan_limits.initialization.model.max_identifier_length = 1,
            6 => r.plan_limits.initialization.data.max_values = 0,
            _ => r.plan_limits.initialization.maximum_encoded_bytes = 1,
        }
        assert!(caller_ied_plan_from_document(input(4).as_bytes(), r, |_| false).is_err());
    }
}

#[test]
fn caller_log_without_reason_exports_only_mms_triggers() {
    let source =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_producers.icd")
            .replace("<LogControl ", r#"<LogControl reasonCode="false" "#);
    let plan = caller_ied_plan_from_document(source.as_bytes(), request(), |_| false).unwrap();
    let log = plan.log_controls().next().unwrap();
    assert_eq!(log.trigger_bits, 0x48);
    let generated = plan
        .generate_rust_source(GeneratorLimits::default())
        .unwrap();
    assert!(generated.contains("integrity_period:100,trigger_bits:72,metadata:"));
    assert!(generated.contains(".with_reason_code(false)"));
    let default_xml = source.replace(r#" reasonCode="false""#, "");
    let default_plan =
        caller_ied_plan_from_document(default_xml.as_bytes(), request(), |_| false).unwrap();
    assert!(
        default_plan
            .generate_rust_source(GeneratorLimits::default())
            .unwrap()
            .contains(".with_reason_code(true)")
    );
}

#[test]
fn complete_source_exports_report_log_and_journal_startup_without_live_state() {
    let input =
        include_bytes!("../../../../openiec61850-scl/tests/fixtures/server/caller_producers.icd");
    let plan = caller_ied_plan_from_document(input, request(), |_| false).unwrap();
    assert_eq!(plan.report_count(), 2);
    let reports = plan.reports().collect::<Vec<_>>();
    assert_eq!(
        (
            reports[0].data_set,
            reports[0].configuration_revision,
            reports[0].buffer_time
        ),
        (0, 11, 17)
    );
    assert_eq!(
        (
            reports[1].data_set,
            reports[1].configuration_revision,
            reports[1].buffer_time
        ),
        (0, 12, 19)
    );
    assert_eq!(reports[0].references, reports[1].references);
    assert_eq!(plan.log_count(), 1);
    assert_eq!(plan.journal_count(), 1);
    let log = plan.log_controls().next().unwrap();
    assert_eq!(
        (
            log.domain,
            log.logical_node,
            log.name,
            log.data_set,
            log.integrity_period
        ),
        ("GRID", "LLN0", "logger", 0, 100)
    );
    let journal = plan.journals().next().unwrap();
    let (domain, item) = log.log_reference.split_once('/').unwrap();
    assert_eq!(journal.domain, domain.as_bytes());
    assert_eq!(journal.item, item.as_bytes());
    assert_ne!(journal.variable, "");
    assert_eq!(
        plan.remaining_services(),
        crate::fixed_model::CallerIedRemainingServices::default()
    );
    assert_eq!(plan.seeds().len(), 10);
    let source = plan
        .generate_rust_source(GeneratorLimits::default())
        .unwrap();
    assert!(source.contains("REPORT_SEEDS: [CallerMmsReportSeed<'static>;2]"));
    assert!(source.contains("LOG_SEEDS: [CallerMmsLogSeed<'static>;1]"));
    assert!(source.contains("JOURNAL_SEEDS: [CallerMmsJournalSeed<'static>;1]"));
    assert!(!source.contains("openiec61850_server"));
    assert!(source.contains("buffer_time:17"));
    assert!(source.contains("configuration_revision:12"));
    assert!(source.contains("GRID/LLN0$ST$Mod$stVal"));
    for entry in [
        "pub fn install_reports",
        "pub fn install_logs",
        "pub fn install_journal_0",
        "pub fn install_log_0",
        "REPORT_0_MEMBER_COUNT",
        "REPORT_1_MEMBER_COUNT",
    ] {
        assert!(
            source.contains(entry),
            "missing generated service installer: {entry}"
        );
    }
    assert!(caller_ied_plan_from_document(input,request(),|name|matches!(name,ObjectName::DomainSpecific{item_id,..} if item_id.windows(4).any(|s|s==b"$LG$"))).is_err());
}

#[test]
fn valid_detached_logs_remain_explicit_and_do_not_block_other_startup_services() {
    let source =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_producers.icd")
            .replace("logName=\"events\"", "logName=\"\"");
    let plan = caller_ied_plan_from_document(source.as_bytes(), request(), |_| false).unwrap();
    assert_eq!(plan.report_count(), 2);
    assert_eq!(plan.log_count(), 0);
    assert_eq!(plan.journal_count(), 1);
    assert_eq!(plan.remaining_services().log_controls, 1);
}

#[test]
fn ordinary_objects_named_like_functional_constraints_keep_explicit_rights() {
    for object in ["LG", "RP", "BR", "CO"] {
        let input =
            include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_producers.icd")
                .replace("name=\"Mod\"", &alloc::format!("name=\"{object}\""))
                .replace("doName=\"Mod\"", &alloc::format!("doName=\"{object}\""));
        let plan=caller_ied_plan_from_document(input.as_bytes(),request(),|name|matches!(name,ObjectName::DomainSpecific{item_id,..} if item_id.split(|b|*b==b'$').nth(1)==Some(b"ST".as_slice()))).unwrap();
        let data=plan.seeds().find(|s|matches!(s.name,ObjectName::DomainSpecific{item_id,..} if item_id.split(|b|*b==b'$').nth(1)==Some(b"ST".as_slice()))).unwrap();
        assert!(data.writable);
        assert_eq!(plan.log_count(), 1);
        assert_eq!(plan.report_count(), 2);
    }
}

#[test]
fn scl_setting_groups_install_private_storage_and_preflight_original_model_activation() {
    use openiec61850_mms::{
        server::setting_group::*, variable_access::type_description::TypeLimits,
    };
    let source =
        include_str!("../../../../openiec61850-scl/tests/fixtures/server/caller_settings.icd")
            .replace(r#"revision="A""#, r#"revision="B""#)
            .replace("actSG=\"2\"", "actSG=\"2\" resvTms=\"3\"");
    let plan = caller_ied_plan_from_document(source.as_bytes(), request(), |_| false).unwrap();
    assert_eq!(plan.setting_group_count(), 1);
    assert_eq!(plan.remaining_services().setting_groups, 0);
    assert_eq!(plan.seeds().len(), 8);
    let seeds = plan.seeds().collect::<Vec<_>>();
    let mut bytes = [[0; 32]; 8];
    let mut rows = initialize_caller_model(
        &seeds,
        bytes.each_mut().map(<[u8; 32]>::as_mut_slice),
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let committed=seeds.iter().find(|s|matches!(s.name,ObjectName::DomainSpecific{item_id,..} if item_id.split(|b|*b==b'$').nth(1)==Some(b"SG".as_slice()))).unwrap();
    let editable=seeds.iter().find(|s|matches!(s.name,ObjectName::DomainSpecific{item_id,..} if item_id.split(|b|*b==b'$').nth(1)==Some(b"SE".as_slice()))).unwrap();
    let binding = [CallerSettingBinding {
        committed: committed.name,
        editable: editable.name,
        encoded_type: committed.encoded_type,
    }];
    let mut attributes = Vec::new();
    for (role, suffix) in [
        (CallerSettingAttribute::Number, b"$NumOfSG".as_slice()),
        (CallerSettingAttribute::Active, b"$ActSG"),
        (CallerSettingAttribute::Edit, b"$EditSG"),
        (CallerSettingAttribute::Confirm, b"$CnfEdit"),
        (CallerSettingAttribute::LastActivation, b"$LActTm"),
        (CallerSettingAttribute::Reservation, b"$ResvTms"),
    ] {
        let source=seeds.iter().find(|s|matches!(s.name,ObjectName::DomainSpecific{item_id,..} if item_id.ends_with(suffix))).unwrap();
        attributes.push(CallerSettingAttributeSeed {
            role,
            name: source.name,
            encoded_type: source.encoded_type,
        });
    }
    let group_seeds = [
        CallerMmsValueSeed {
            encoded_value: &[0x85, 1, 11],
            encoded_type: committed.encoded_type,
        },
        CallerMmsValueSeed {
            encoded_value: &[0x85, 1, 22],
            encoded_type: committed.encoded_type,
        },
    ];
    let descriptor = CallerSettingGroupSeed {
        bindings: &binding,
        attributes: &attributes,
        groups: &group_seeds,
        working: &group_seeds[..1],
        active_group: 2,
    };
    let mut storage_bytes = [[0xa5; 16]; 3];
    // The final private slot must be admitted before the first committed group is copied.
    let [first, second, last] = storage_bytes.each_mut();
    let failure = descriptor
        .initialize_storage(
            [first.as_mut_slice(), second.as_mut_slice(), &mut last[..2]],
            CallerMmsInitializationLimits::default(),
        )
        .unwrap_err();
    assert_eq!(
        failure.error(),
        &CallerMmsInitializationError::Value {
            index: 2,
            error: openiec61850_ber::SliceEncodeError::BufferTooSmall { required: 3 }.into(),
        }
    );
    let (buffers, _) = failure.into_parts();
    assert!(buffers.into_iter().all(|b| b.iter().all(|v| *v == 0xa5)));
    let mut storage = descriptor
        .initialize_storage(
            storage_bytes.each_mut().map(<[u8; 16]>::as_mut_slice),
            CallerMmsInitializationLimits::default(),
        )
        .unwrap();
    assert!(
        descriptor
            .install_storage(
                &model,
                &mut storage[..2],
                TypeLimits::default(),
                CallerSettingGroupLimits::default(),
            )
            .is_err()
    );
    let edit_timeout = plan.setting_groups().next().unwrap().edit_timeout_ms();
    assert_eq!(edit_timeout, 3000);
    let mut installed = descriptor
        .install_storage(
            &model,
            &mut storage,
            TypeLimits::default(),
            CallerSettingGroupLimits {
                edit_timeout,
                ..Default::default()
            },
        )
        .unwrap();
    let owner = CallerMmsReportAssociation {
        id: 7,
        generation: 1,
    };
    installed.core_mut().select_edit(owner, 1, 0).unwrap();
    assert!(installed.core().current_edit(2999).is_some());
    assert!(installed.core().current_edit(3000).is_none());
    installed
        .core_mut()
        .write(owner, 0, &[0x85, 1, 33], 1)
        .unwrap();
    installed.core_mut().confirm_edit(owner, 2).unwrap();
    let before = model.get(committed.name).unwrap().encoded().to_vec();
    let mut calls = 0;
    let mut handler = |g: u16, v: CallerSettingValues<'_, '_, '_>| {
        calls += 1;
        assert_eq!(g, 1);
        assert_eq!(v.encoded(0), Some([0x85, 1, 33].as_slice()));
        Ok::<(), u16>(())
    };
    assert!(
        installed
            .activate_in_model::<2, _>(
                &mut model,
                1,
                3,
                [1; 8],
                TypeLimits::default(),
                &mut handler
            )
            .is_err()
    );
    assert_eq!(model.get(committed.name).unwrap().encoded(), before);
    installed
        .activate_in_model::<3, _>(
            &mut model,
            1,
            4,
            [2; 8],
            TypeLimits::default(),
            &mut handler,
        )
        .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(
        model.get(committed.name).unwrap().value().unwrap(),
        BorrowedData::Integer(33)
    );
    assert_eq!(installed.activation_time(), [2; 8]);
    assert_eq!(installed.core().state().active_group(), 1);
    let generated = plan
        .generate_rust_source(GeneratorLimits::default())
        .unwrap();
    assert!(generated.contains("pub const EDIT_TIMEOUT_MS: u64 = 3000;"));
    assert!(generated.contains("pub mod setting_0"));
    assert!(generated.contains("SETTING_SEEDS"));
    for entry in [
        "pub fn initialize_process",
        "pub fn install_data_sets",
        "pub fn initialize_storage",
        "pub fn install",
        "pub const STORAGE_COUNT: usize = 3",
        "pub const ACTIVATION_COUNT: usize = 3",
        "PROCESS_INITIAL_CAPACITIES",
        "INITIAL_CAPACITIES",
        "pub const SETTING_COUNT: usize = 1",
    ] {
        assert!(generated.contains(entry), "missing startup entry: {entry}");
    }
    assert!(!generated.contains("openiec61850_server"));
    assert!(caller_ied_plan_from_document(source.as_bytes(),request(),|name|matches!(name,ObjectName::DomainSpecific{item_id,..} if item_id.split(|b|*b==b'$').nth(1)==Some(b"SE".as_slice()))).is_err());
}
