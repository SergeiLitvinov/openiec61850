//! Counted native startup, real named Read/Write, rollback and original-owner provenance.
use super::*;
use core::slice;
#[path = "control.rs"]
mod control_api;
#[path = "scl_logging.rs"]
mod logging_api;
#[path = "scl_reports.rs"]
mod report_api;
#[path = "scl_settings.rs"]
mod settings_api;

fn source(mode: u8) -> String {
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"),"/../openiec61850-scl/tests/fixtures/server/caller_control.icd"))
        .replace("<Val>4</Val>",&format!("<Val>{mode}</Val>"))
        .replace("<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"L\"/>",
            "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"L\"><DataSet name=\"A\"><FCDA ldInst=\"D\" prefix=\"P\" lnClass=\"CSWI\" lnInst=\"1\" doName=\"Pos\" daName=\"stVal\" fc=\"ST\"/></DataSet><DataSet name=\"Longer\"><FCDA ldInst=\"D\" prefix=\"P\" lnClass=\"CSWI\" lnInst=\"1\" doName=\"Pos\" daName=\"stVal\" fc=\"ST\"/><FCDA ldInst=\"D\" prefix=\"P\" lnClass=\"CSWI\" lnInst=\"1\" doName=\"Pos\" daName=\"ctlModel\" fc=\"CF\"/></DataSet></LN0>")
}
fn graph(source: &str) -> *mut OpenIec61850SclEngineering {
    let config = OpenIec61850SclEngineeringConfig {
        core: OpenIec61850SclConfig {
            compatibility_policy: 0,
            edition: OPENIEC61850_SCL_EDITION_2_0,
            reserved_0: [0; 6],
            max_document_octets: 1_048_576,
            max_depth: 64,
            max_attributes: 64,
            max_name_octets: 128,
            max_text_octets: 65536,
            max_ieds: 8,
            max_substations: 8,
            max_connected_ap_references: 8,
        },
        document_kind: 1,
        max_nodes: 4096,
    };
    let mut graph = ptr::null_mut();
    let mut info = OpenIec61850SclEngineeringInfo::default();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_create(
                config,
                span(source.as_bytes()),
                &raw mut graph,
                &raw mut info,
            )
        },
        0
    );
    graph
}
unsafe extern "C" fn writable(
    _: *mut c_void,
    _: *const u8,
    _: usize,
    item: *const u8,
    length: usize,
) -> u8 {
    u8::from(
        unsafe { slice::from_raw_parts(item, length) }
            .windows(4)
            .any(|chunk| chunk == b"$ST$"),
    )
}
fn plan(graph: *const OpenIec61850SclEngineering) -> *mut OpenIec61850SclCallerPlan {
    let selected = OpenIec61850SclEngineeringModelSelection {
        ied: span(b"I"),
        access_point: span(b"A"),
    };
    let policy = OpenIec61850SclCallerPlanPolicy {
        maximum_source_octets: 4_194_304,
        context: ptr::null_mut(),
        writable: Some(writable),
    };
    let mut plan = ptr::null_mut();
    assert_eq!(
        unsafe {
            openiec61850_scl_engineering_caller_plan_create(graph, selected, policy, &raw mut plan)
        },
        0
    );
    plan
}
fn configuration() -> OpenIec61850ArenaModelConfig {
    OpenIec61850ArenaModelConfig {
        maximum_variables: 16,
        maximum_lists: 4,
        maximum_identifier_bytes: 64,
        maximum_schema_bytes: 1024,
        maximum_value_bytes: 1024,
        maximum_definition_bytes: 1024,
        maximum_batch: 16,
        maximum_pdu: 4096,
        maximum_depth: 16,
        maximum_nodes: 1024,
        maximum_work: 100_000,
    }
}
struct Runtime {
    model: Vec<u128>,
    model_length: usize,
    checkpoint: Vec<u128>,
    checkpoint_length: usize,
    rows: Vec<OpenIec61850ArenaModelVariable>,
    references: [u8; 1024],
}
impl Runtime {
    fn new(plan: *const OpenIec61850SclCallerPlan) -> Self {
        Self::new_with(plan, configuration())
    }
    fn new_with(
        plan: *const OpenIec61850SclCallerPlan,
        config: OpenIec61850ArenaModelConfig,
    ) -> Self {
        let mut model_layout = OpenIec61850ArenaModelLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_publication_layout(config, &raw mut model_layout)
            }),
            0
        );
        let mut checkpoint = OpenIec61850SclCallerStartupLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_startup_layout(plan, &raw mut checkpoint)
            }),
            0
        );
        assert!(model_layout.alignment <= 16 && checkpoint.alignment <= 16);
        let empty = OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        };
        Self {
            model: vec![0; model_layout.bytes.div_ceil(16)],
            model_length: model_layout.bytes,
            checkpoint: vec![0; checkpoint.bytes.div_ceil(16)],
            checkpoint_length: checkpoint.bytes,
            rows: vec![
                OpenIec61850ArenaModelVariable {
                    scope: 0,
                    writable: 0,
                    domain: empty,
                    item: empty,
                    schema: empty,
                    value: empty
                };
                checkpoint.variables
            ],
            references: [0; 1024],
        }
    }
    fn initialize(
        &mut self,
        plan: *const OpenIec61850SclCallerPlan,
        config: OpenIec61850ArenaModelConfig,
        reference_capacity: usize,
    ) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_arena_model_init_scl_caller_plan(
                self.model.as_mut_ptr().cast(),
                self.model_length,
                config,
                plan,
                7001,
                self.checkpoint.as_mut_ptr().cast(),
                self.checkpoint_length,
                OpenIec61850SclCallerStartupWorkspace {
                    rows: self.rows.as_mut_ptr(),
                    row_capacity: self.rows.len(),
                    control_references: self.references.as_mut_ptr(),
                    control_reference_capacity: reference_capacity,
                },
            )
        })
    }
    fn check(&mut self, graph: *const OpenIec61850SclEngineering) -> i32 {
        no_alloc(|| unsafe {
            openiec61850_scl_caller_startup_check(
                self.checkpoint.as_ptr().cast(),
                self.checkpoint_length,
                self.model.as_mut_ptr().cast(),
                self.model_length,
                graph,
            )
        })
    }
    fn clear(&mut self) {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_startup_deinit(
                    self.checkpoint.as_mut_ptr().cast(),
                    self.checkpoint_length,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_model_deinit(self.model.as_mut_ptr().cast(), self.model_length)
            }),
            0
        );
    }
}
#[test]
fn all_control_profiles_start_process_and_lists_without_allocations_and_keep_explicit_pending_services()
 {
    for mode in 1..=4 {
        let source = source(mode);
        let graph = graph(&source);
        let foreign = super_graph(&source);
        let plan = plan(graph);
        let mut runtime = Runtime::new(plan);
        assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
        assert!(runtime.rows.iter().all(|row| row.domain.data.is_null()
            && row.item.data.is_null()
            && row.schema.data.is_null()
            && row.value.data.is_null()));
        let mut info = OpenIec61850SclCallerStartupInfo::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_startup_info(
                    runtime.checkpoint.as_ptr().cast(),
                    runtime.checkpoint_length,
                    &raw mut info,
                )
            }),
            0
        );
        assert_eq!(
            (
                info.variables,
                info.data_sets,
                info.validated_controls,
                info.pending_controls
            ),
            (7, 2, 1, 1)
        );
        assert_eq!((info.namespace, info.generation), (7001, 1));
        assert_eq!(runtime.check(graph), 0);
        assert_eq!(runtime.check(foreign), 6);
        let mut identity = OpenIec61850ArenaNamedListIdentity::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_startup_data_set(
                    runtime.checkpoint.as_ptr().cast(),
                    runtime.checkpoint_length,
                    0,
                    &raw mut identity,
                )
            }),
            0
        );
        assert_eq!(
            (identity.namespace, identity.slot, identity.generation),
            (7001, 0, 1)
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_startup_data_set(
                    runtime.checkpoint.as_ptr().cast(),
                    runtime.checkpoint_length,
                    1,
                    &raw mut identity,
                )
            }),
            0
        );
        assert_eq!(
            (identity.namespace, identity.slot, identity.generation),
            (7001, 1, 1)
        );
        assert_ne!(
            no_alloc(|| unsafe {
                openiec61850_scl_caller_startup_data_set(
                    runtime.checkpoint.as_ptr().cast(),
                    runtime.checkpoint_length,
                    2,
                    &raw mut identity,
                )
            }),
            0
        );
        assert_eq!(
            (identity.namespace, identity.slot, identity.generation),
            (7001, 1, 1)
        );
        unsafe {
            openiec61850_scl_caller_plan_destroy(plan);
            openiec61850_scl_engineering_destroy(graph);
            openiec61850_scl_engineering_destroy(foreign);
        }
        assert_eq!(runtime.check(ptr::null()), 0);
        runtime.clear();
    }
}
fn super_graph(source: &str) -> *mut OpenIec61850SclEngineering {
    graph(source)
}
#[test]
fn short_co_reference_and_late_second_definition_refusal_leave_no_live_target_and_retry_succeeds() {
    let graph = graph(&source(4));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 0), 4);
    assert!(cleared_header(&runtime.model));
    assert!(cleared_header(&runtime.checkpoint));
    let mut first = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(plan, 0, &raw mut first) },
        0
    );
    let mut definition_bytes = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_data_set_plan_copy(
                first,
                1,
                0,
                ptr::null_mut(),
                0,
                &raw mut definition_bytes,
            )
        }),
        5
    );
    let limited = OpenIec61850ArenaModelConfig {
        maximum_definition_bytes: definition_bytes,
        ..configuration()
    };
    assert_eq!(runtime.initialize(plan, limited, 1024), 4);
    assert!(cleared_header(&runtime.model));
    assert!(cleared_header(&runtime.checkpoint));
    assert!(runtime.rows.iter().all(|row| row.value.data.is_null()));
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    assert_eq!(runtime.check(graph), 0);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 6);
    assert_eq!(runtime.check(graph), 0);
    runtime.clear();
    unsafe {
        openiec61850_scl_data_set_plan_destroy(first);
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn startup_regions_and_receipts_reject_aliases_before_touching_either_live_owner() {
    let graph = graph(&source(4));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    let workspace = OpenIec61850SclCallerStartupWorkspace {
        rows: runtime.rows.as_mut_ptr(),
        row_capacity: runtime.rows.len(),
        control_references: runtime.references.as_mut_ptr(),
        control_reference_capacity: runtime.references.len(),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_init_scl_caller_plan(
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                configuration(),
                plan,
                7001,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                workspace,
            )
        }),
        1
    );
    assert_eq!(runtime.model[0], 0);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_startup_info(
                runtime.checkpoint.as_ptr().cast(),
                runtime.checkpoint_length,
                runtime.model.as_mut_ptr().cast(),
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_startup_data_set(
                runtime.checkpoint.as_ptr().cast(),
                runtime.checkpoint_length,
                0,
                runtime.model.as_mut_ptr().cast(),
            )
        }),
        1
    );
    assert_eq!(runtime.check(graph), 0);
    runtime.clear();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_startup_deinit(
                runtime.checkpoint.as_mut_ptr().cast(),
                runtime.checkpoint_length,
            )
        }),
        6
    );
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}
#[test]
fn installed_static_list_supports_real_named_read_write_after_source_artifacts_are_destroyed() {
    let graph = graph(&source(4));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let model = runtime.model.as_mut_ptr().cast();
    let ml = runtime.model_length;
    let list = ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: b"LLN0$A",
    };
    let mut encoded = [0; 1024];
    let read = BorrowedReadRequest {
        specification_with_result: false,
        variables: BorrowedVariableAccess::VariableListName(list),
    };
    let used = encode_read_request_into(1, read, &mut encoded).unwrap();
    let reply = exchange(
        server,
        sl,
        model,
        ml,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_read_response(&reply).unwrap().1.results,
        vec![AccessResult::Success(Data::Boolean(false))]
    );
    let values = [BorrowedData::Boolean(true)];
    let write = BorrowedWriteRequest {
        variables: read.variables,
        values: BorrowedDataValues::from_slice(&values),
    };
    let used = encode_write_request_into(2, write, &mut encoded).unwrap();
    let reply = exchange(
        server,
        sl,
        model,
        ml,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_write_response_borrowed(&reply)
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![WriteResult::Success]
    );
    let used = encode_read_request_into(3, read, &mut encoded).unwrap();
    let reply = exchange(
        server,
        sl,
        model,
        ml,
        &mut driver,
        &mut peer,
        &encoded[..used],
        policy(127, 11),
    );
    assert_eq!(
        decode_read_response(&reply).unwrap().1.results,
        vec![AccessResult::Success(Data::Boolean(true))]
    );
    assert_eq!(runtime.check(ptr::null()), 0);
    publish_new_model(&mut runtime, server, sl);
    assert_eq!(runtime.check(ptr::null()), 6);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
    runtime.clear();
}
#[test]
fn redefining_even_identical_static_definition_invalidates_the_original_startup_checkpoint() {
    let graph = graph(&source(4));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    replace_original_definition(&mut runtime, plan);
    assert_eq!(runtime.check(graph), 6);
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}

fn replace_original_definition(runtime: &mut Runtime, plan: *const OpenIec61850SclCallerPlan) {
    let mut old = OpenIec61850ArenaNamedListIdentity::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_startup_data_set(
                runtime.checkpoint.as_ptr().cast(),
                runtime.checkpoint_length,
                0,
                &raw mut old,
            )
        }),
        0
    );
    let mut child = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_data_set(plan, 0, &raw mut child) },
        0
    );
    let config = OpenIec61850ArenaReconfigurationConfig {
        maximum_updates: 1,
        maximum_controls: 1,
        maximum_catalog_entries: 1,
        maximum_definition_bytes: 1024,
        maximum_commands: 1,
    };
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_reconfiguration_layout(config, &raw mut layout) }),
        0
    );
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let w = bytes.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_reconfiguration_init(w, layout.bytes, config) }),
        0
    );
    let update = OpenIec61850ArenaNamedListUpdate {
        kind: 2,
        expected: old,
        association: 0,
        has_owner: 0,
        owner: 0,
        deletable: 0,
        plan: child,
        definition: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
    };
    let mut current = OpenIec61850ArenaNamedListIdentity::default();
    let request = OpenIec61850ArenaReconfiguration {
        updates: &raw const update,
        update_count: 1,
        controls: ptr::null(),
        control_count: 0,
        definition_identities: &raw mut current,
        control_identities: ptr::null_mut(),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_commit(
                w,
                layout.bytes,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                0,
                request,
            )
        }),
        0
    );
    assert_eq!(current.generation, old.generation + 1);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_reconfiguration_deinit(w, layout.bytes) }),
        0
    );
    unsafe {
        openiec61850_scl_data_set_plan_destroy(child);
    }
}

fn publish_new_model(runtime: &mut Runtime, server: *mut c_void, server_length: usize) {
    let graph = graph(&source(4));
    let plan = plan(graph);
    publish_plan_model(runtime, server, server_length, plan);
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
}
fn publish_plan_model(
    runtime: &mut Runtime,
    server: *mut c_void,
    server_length: usize,
    plan: *const OpenIec61850SclCallerPlan,
) {
    let model = runtime.model.as_mut_ptr().cast();
    let ml = runtime.model_length;
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_init(model, ml, 7001, &raw mut version)
        }),
        0
    );
    // A structural publication must still satisfy the retained list schemas. Rebuild the
    // same complete candidate; dropping original variables correctly refuses publication.
    let mut info = OpenIec61850SclCallerPlanInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_info(plan, &raw mut info) },
        0
    );
    let fields: Vec<_> = (0..info.variables)
        .map(|index| {
            [
                plan_field(plan, 1, index),
                plan_field(plan, 2, index),
                plan_field(plan, 4, index),
                plan_field(plan, 3, index),
            ]
        })
        .collect();
    let rows: Vec<_> = fields
        .iter()
        .map(|fields| OpenIec61850ArenaModelVariable {
            scope: 1,
            writable: 0,
            domain: span(&fields[0]),
            item: span(&fields[1]),
            schema: span(&fields[2]),
            value: span(&fields[3]),
        })
        .collect();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_stage(
                model,
                ml,
                rows.as_ptr(),
                rows.len(),
                &raw mut version,
            )
        }),
        0
    );
    let source = OpenIec61850ArenaEngineeringSource {
        arena: server,
        length: server_length,
    };
    let request = OpenIec61850ArenaModelPublication {
        expected_namespace: 7001,
        expected_generation: 1,
        sources: &raw const source,
        source_count: 1,
        consumers: ptr::null(),
        consumer_count: 0,
        allow_branch_structure: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit(model, ml, 1, request, &raw mut version)
        }),
        0
    );
    assert_eq!(version.generation, 2);
}

fn plan_field(plan: *const OpenIec61850SclCallerPlan, field: u32, index: usize) -> Vec<u8> {
    let mut required = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_copy(
                plan,
                field,
                index,
                ptr::null_mut(),
                0,
                &raw mut required,
            )
        }),
        5
    );
    let mut bytes = vec![0; required];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_scl_caller_plan_copy(
                plan,
                field,
                index,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut required,
            )
        }),
        0
    );
    bytes
}

fn cleared_header(memory: &[u128]) -> bool {
    memory[0].to_ne_bytes()[..8].iter().all(|byte| *byte == 0)
}
