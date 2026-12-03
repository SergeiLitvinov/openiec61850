use super::*;
use crate::*;
fn bytes(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
fn source(mode: u8) -> String {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"),"/../openiec61850-scl/tests/fixtures/server/caller_control.icd"))
        .replace("<Val>4</Val>",&format!("<Val>{mode}</Val>"))
        .replace("<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"L\"/>",
            "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"L\"><DataSet name=\"events\"><FCDA ldInst=\"D\" prefix=\"P\" lnClass=\"CSWI\" lnInst=\"1\" doName=\"Pos\" daName=\"stVal\" fc=\"ST\"/></DataSet></LN0>")
}
fn config() -> OpenIec61850SclEngineeringConfig {
    let mut config = super::super::tests::config();
    config.document_kind = 1;
    config.core.edition = OPENIEC61850_SCL_EDITION_2_0;
    config
}
fn graph(source: &str) -> *mut OpenIec61850SclEngineering {
    let mut graph = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config(),
                bytes(source.as_bytes()),
                &raw mut graph,
                &raw mut info,
            )
        },
        0
    );
    graph
}
fn selection() -> OpenIec61850SclEngineeringModelSelection {
    OpenIec61850SclEngineeringModelSelection {
        ied: bytes(b"I"),
        access_point: bytes(b"A"),
    }
}
fn policy() -> OpenIec61850SclCallerPlanPolicy {
    OpenIec61850SclCallerPlanPolicy {
        maximum_source_octets: 4 * 1024 * 1024,
        context: ptr::null_mut(),
        writable: None,
    }
}
fn create(graph: *const OpenIec61850SclEngineering) -> *mut OpenIec61850SclCallerPlan {
    create_selected(graph, selection())
}
fn create_selected(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclEngineeringModelSelection,
) -> *mut OpenIec61850SclCallerPlan {
    let mut out = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_caller_plan_create(
                graph,
                selection,
                policy(),
                &raw mut out,
            )
        },
        0
    );
    out
}
fn copied(plan: *const OpenIec61850SclCallerPlan, field: u32, index: usize) -> Vec<u8> {
    let mut required = 0;
    assert_eq!(
        unsafe {
            openiec61850_scl_caller_plan_copy(
                plan,
                field,
                index,
                ptr::null_mut(),
                0,
                &raw mut required,
            )
        },
        SMALL
    );
    let mut output = vec![0xa5; required + 1];
    assert_eq!(
        unsafe {
            openiec61850_scl_caller_plan_copy(
                plan,
                field,
                index,
                output.as_mut_ptr(),
                output.len(),
                &raw mut required,
            )
        },
        0
    );
    assert_eq!(output[required], 0xa5);
    output.truncate(required);
    output
}
fn process(parent: *const OpenIec61850SclCallerPlan, variables: usize) {
    let generated = copied(parent, 0, 0);
    assert!(generated.windows(13).any(|chunk| chunk == b"PROCESS_SEEDS"));
    for index in 0..variables {
        let mut seed = OpenIec61850SclCallerSeedInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_seed_info(parent, index, &raw mut seed) },
            0
        );
        assert_eq!(seed.writable, 0);
        assert_eq!(copied(parent, 4, index).len(), seed.type_octets);
        assert!(openiec61850_mms::data::decode_data(&copied(parent, 3, index)).is_ok());
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Check plan and detached child lifetimes for all four control modes"
)]
fn native_complete_plans_and_detached_children_preserve_all_four_control_modes() {
    for mode in 1..=4 {
        let source = source(mode).replace(
            "</IED>",
            r#"<AccessPoint name="alias"><ServerAt apName="A"/></AccessPoint></IED>"#,
        );
        let alias = OpenIec61850SclEngineeringModelSelection {
            access_point: bytes(b"alias"),
            ..selection()
        };
        let graph = graph(&source);
        let foreign = graph_clone(&source);
        let document = unsafe { &*graph }.document();
        let access_point = |name| {
            document
                .nodes
                .iter()
                .position(|node| node.name == "AccessPoint" && node.attribute("name") == Some(name))
                .unwrap()
        };
        let mut server = usize::MAX;
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_entry_node(
                    graph,
                    7,
                    access_point("alias"),
                    0,
                    &raw mut server,
                )
            },
            0
        );
        assert_eq!(document.nodes[server].parent, Some(access_point("A")));
        let mut untouched = usize::MAX;
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_entry_node(graph, 7, server, 0, &raw mut untouched)
            },
            ARGUMENT
        );
        assert_eq!(untouched, usize::MAX);
        let parent = create_selected(graph, alias);
        let mut info = OpenIec61850SclCallerPlanInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_info(parent, &raw mut info) },
            0
        );
        assert_eq!((info.variables, info.controls, info.data_sets), (7, 1, 1));
        assert_eq!(
            info.remaining_reports
                + info.remaining_log_controls
                + info.remaining_journals
                + info.remaining_setting_groups,
            0
        );
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_check_engineering(parent, graph) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_check_engineering(parent, foreign) },
            STATE
        );
        let mut control = ptr::null_mut();
        let mut set = ptr::null_mut();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_control(parent, 0, &raw mut control) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_data_set(parent, 0, &raw mut set) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_scl_control_plan_check_engineering(control, graph) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_scl_control_plan_check_engineering(control, foreign) },
            STATE
        );
        let reference = unsafe { &*control }.reference.clone();
        let mut standalone = ptr::null_mut();
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_control_plan_create(
                    graph,
                    alias,
                    bytes(&reference),
                    1024 * 1024,
                    &raw mut standalone,
                )
            },
            0
        );
        assert_eq!(unsafe { &*standalone }.source, unsafe { &*control }.source);
        let mut control_info = OpenIec61850SclControlPlanInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_control_plan_info(control, &raw mut control_info) },
            0
        );
        assert_eq!(control_info.mode, u32::from(mode));
        assert!(control_info.attributes >= 2);
        process(parent, info.variables);
        unsafe {
            openiec61850_scl_caller_plan_destroy(parent);
            openiec61850_scl_engineering_destroy(graph);
            openiec61850_scl_engineering_destroy(foreign);
        }
        detached(control, set, &reference);
        unsafe {
            openiec61850_scl_control_plan_destroy(control);
            openiec61850_scl_control_plan_destroy(standalone);
            openiec61850_scl_data_set_plan_destroy(set);
        }
    }
}
fn detached(
    control: *mut OpenIec61850SclControlPlan,
    set: *mut OpenIec61850SclDataSetPlan,
    reference: &[u8],
) {
    assert_eq!(unsafe { &*control }.reference.as_slice(), reference);
    let mut required = 0;
    assert_eq!(
        unsafe {
            openiec61850_scl_control_plan_copy(control, 1, 0, ptr::null_mut(), 0, &raw mut required)
        },
        SMALL
    );
    assert!(required > 0);
    assert_eq!(
        unsafe {
            openiec61850_scl_data_set_plan_copy(set, 1, 0, ptr::null_mut(), 0, &raw mut required)
        },
        SMALL
    );
}
fn graph_clone(source: &str) -> *mut OpenIec61850SclEngineering {
    graph(source)
}
#[test]
fn native_source_export_retains_reports_logs_journals_and_heterogeneous_settings() {
    let producers = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-scl/tests/fixtures/server/caller_producers.icd"
    ));
    let settings = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../openiec61850-scl/tests/fixtures/server/caller_setting_groups.icd"
    ));
    for (source, expected) in [(producers, (2, 1, 1, 0)), (settings, (0, 0, 0, 2))] {
        let graph = graph(source);
        let plan = create(graph);
        let mut info = OpenIec61850SclCallerPlanInfo::default();
        assert_eq!(
            unsafe { openiec61850_scl_caller_plan_info(plan, &raw mut info) },
            0
        );
        assert_eq!(
            (
                info.reports,
                info.log_controls,
                info.journals,
                info.setting_groups
            ),
            expected
        );
        assert_eq!(
            info.remaining_reports
                + info.remaining_log_controls
                + info.remaining_journals
                + info.remaining_setting_groups,
            0
        );
        let source = String::from_utf8(copied(plan, 0, 0)).unwrap();
        assert!(source.contains("initialize_process"));
        if expected.0 > 0 {
            assert!(source.contains("REPORT_SEEDS") && source.contains("JOURNAL_SEEDS"));
        }
        if expected.3 > 0 {
            assert!(source.contains("SETTING_SEEDS") && source.contains("pub mod setting_1"));
        }
        unsafe {
            openiec61850_scl_caller_plan_destroy(plan);
            openiec61850_scl_engineering_destroy(graph);
        }
    }
}

unsafe extern "C" fn permission(
    context: *mut c_void,
    _: *const u8,
    _: usize,
    item: *const u8,
    length: usize,
) -> u8 {
    let context = unsafe { &mut *context.cast::<(u8, usize)>() };
    context.1 += 1;
    if context.0 == 0 {
        u8::from(
            unsafe { std::slice::from_raw_parts(item, length) }
                .windows(4)
                .any(|v| v == b"$ST$"),
        )
    } else {
        context.0
    }
}
#[test]
fn explicit_policy_source_quota_and_protected_permissions_fail_without_publishing() {
    let graph = graph(&source(4));
    let mut context = (0u8, 0usize);
    let mut selected = policy();
    selected.context = (&raw mut context).cast();
    selected.writable = Some(permission);
    let mut plan = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_caller_plan_create(
                graph,
                selection(),
                selected,
                &raw mut plan,
            )
        },
        0
    );
    assert_eq!(context.1, 7);
    assert!(unsafe { &*plan }.seeds.iter().any(|row| row.writable == 1));
    let retained = plan;
    for (flag, status) in [(1, MALFORMED), (2, ARGUMENT)] {
        context = (flag, 0);
        assert_eq!(
            unsafe {
                openiec61850_scl_engineering_caller_plan_create(
                    graph,
                    selection(),
                    selected,
                    &raw mut plan,
                )
            },
            status
        );
        assert_eq!(plan, retained);
        assert!(context.1 > 0);
    }
    let too_small = OpenIec61850SclCallerPlanPolicy {
        maximum_source_octets: 1,
        ..policy()
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_caller_plan_create(
                graph,
                selection(),
                too_small,
                &raw mut plan,
            )
        },
        LIMIT
    );
    assert_eq!(plan, retained);
    let exact_source = OpenIec61850SclCallerPlanPolicy {
        maximum_source_octets: unsafe { &*plan }.source.len(),
        ..policy()
    };
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_caller_plan_create(
                graph,
                selection(),
                exact_source,
                &raw mut plan,
            )
        },
        LIMIT
    );
    assert_eq!(plan, retained);
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn complete_owned_capacities_and_nested_metadata_are_protected_before_native_output() {
    let graph = graph(&source(4));
    let plan = create(graph);
    let artifact = unsafe { &mut *plan };
    artifact.seeds[0].schema.reserve(32);
    let tail = unsafe {
        artifact.seeds[0]
            .schema
            .as_mut_ptr()
            .add(artifact.seeds[0].schema.len())
    };
    let nested = artifact.controls[0].attributes.as_ptr().cast_mut().cast();
    let mut required = 999;
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_copy(plan, 0, 0, tail, 1, &raw mut required) },
        ARGUMENT
    );
    assert_eq!(required, 999);
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_info(plan, nested) },
        ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_control(plan, 0, plan.cast()) },
        ARGUMENT
    );
    let mut output = [0xa5; 4];
    assert_eq!(
        unsafe {
            openiec61850_scl_caller_plan_copy(
                plan,
                99,
                0,
                output.as_mut_ptr(),
                4,
                &raw mut required,
            )
        },
        ARGUMENT
    );
    assert_eq!(required, 999);
    assert_eq!(output, [0xa5; 4]);
    let mut child = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_control(plan, 0, &raw mut child) },
        0
    );
    let nested = unsafe { &*child }.attributes.as_ptr().cast_mut().cast();
    assert_eq!(
        unsafe { openiec61850_scl_control_plan_info(child, nested) },
        ARGUMENT
    );
    unsafe {
        openiec61850_scl_control_plan_destroy(child);
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn hierarchy_uses_original_policy_and_retains_detached_source_provenance() {
    let source = source(4);
    let graph = graph(&source);
    let foreign = graph_clone(&source);
    let mut cfg = OpenIec61850SclRuntimeConfig {
        core: config().core,
        document_kind: 1,
        max_access_points: 8,
        max_logical_devices: 8,
        max_logical_nodes: 32,
        max_lnode_types: 32,
    };
    let mut runtime = ptr::null_mut();
    let mut result = OpenIec61850SclRuntimeResult {
        diagnostic: 99,
        ..Default::default()
    };
    cfg.document_kind = 2;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_runtime_create(
                graph,
                cfg,
                &raw mut runtime,
                &raw mut result,
            )
        },
        ARGUMENT
    );
    assert!(runtime.is_null());
    assert_eq!(result.diagnostic, 99);
    cfg.document_kind = 1;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_runtime_create(
                graph,
                cfg,
                &raw mut runtime,
                &raw mut result,
            )
        },
        0
    );
    assert_eq!(result.node_count, 6);
    assert_eq!(
        unsafe { openiec61850_scl_runtime_check_engineering(runtime, graph) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_runtime_check_engineering(runtime, foreign) },
        STATE
    );
    hierarchy_negatives(graph, cfg, runtime, &source);
    unsafe {
        openiec61850_scl_engineering_destroy(graph);
        openiec61850_scl_engineering_destroy(foreign);
    }
    let mut text = [0; 128];
    let mut row = OpenIec61850SclRuntimeNode::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_runtime_node(runtime, 5, text.as_mut_ptr(), text.len(), &raw mut row)
        },
        0
    );
    assert_eq!(row.kind, 5);
    unsafe {
        openiec61850_scl_runtime_destroy(runtime);
    }
}
fn hierarchy_negatives(
    graph: *const OpenIec61850SclEngineering,
    mut cfg: OpenIec61850SclRuntimeConfig,
    retained: *mut OpenIec61850SclRuntime,
    source: &str,
) {
    let mut result = OpenIec61850SclRuntimeResult::default();
    let mut legacy = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_runtime_create(
                cfg,
                source.as_ptr(),
                source.len(),
                &raw mut legacy,
                &raw mut result,
            )
        },
        0
    );
    assert_eq!(
        unsafe { openiec61850_scl_runtime_check_engineering(legacy, graph) },
        STATE
    );
    unsafe {
        openiec61850_scl_runtime_destroy(legacy);
    }
    cfg.max_logical_nodes = 1;
    let mut output = retained;
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_runtime_create(
                graph,
                cfg,
                &raw mut output,
                &raw mut result,
            )
        },
        LIMIT
    );
    assert_eq!(output, retained);
    assert_eq!(result.diagnostic, 14);
}
