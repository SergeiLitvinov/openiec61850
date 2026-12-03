//! Original CO-only owners: no placeholder RCB/LCB, two name banks and retained replay state.
use super::*;
struct Target {
    item: &'static [u8],
    calls: usize,
}
unsafe extern "C" fn moved_operate(
    context: *mut c_void,
    operation: *const OpenIec61850ArenaServerControlGroupOperation,
) -> u16 {
    let target = unsafe { &mut *context.cast::<Target>() };
    let operation = unsafe { &*operation };
    assert_eq!(
        unsafe { slice::from_raw_parts(operation.item.data, operation.item.length) },
        target.item
    );
    target.calls += 1;
    0
}
fn moved_command(item: &[u8], number: u8) -> Vec<u8> {
    let original = request(1, b"Oper", number, false);
    let (_, write) = decode_write_request_borrowed(&original).unwrap();
    let values: Vec<_> = write.values.iter().collect();
    let name = ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: item,
    };
    let mut output = vec![0; 1024];
    let used = encode_write_request_into(
        2,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&[
                name,
            ])),
            values: BorrowedDataValues::from_slice(&values),
        },
        &mut output,
    )
    .unwrap();
    output.truncate(used);
    output
}
fn stage(runtime: &mut Runtime, plan: *const OpenIec61850SclCallerPlan, generation: u64) {
    let mut info = OpenIec61850SclCallerPlanInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_info(plan, &raw mut info) },
        0
    );
    let columns: Vec<_> = (0..info.variables)
        .map(|i| {
            [
                plan_field(plan, 1, i),
                plan_field(plan, 2, i),
                plan_field(plan, 4, i),
                plan_field(plan, 3, i),
            ]
        })
        .collect();
    let rows: Vec<_> = columns
        .iter()
        .map(|c| OpenIec61850ArenaModelVariable {
            scope: 1,
            writable: u32::from(c[1].windows(4).any(|v| v == b"$ST$")),
            domain: span(&c[0]),
            item: span(&c[1]),
            schema: span(&c[2]),
            value: span(&c[3]),
        })
        .collect();
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_stage(
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                rows.as_ptr(),
                rows.len(),
                &raw mut version,
            )
        }),
        0
    );
    assert_eq!((version.generation, version.staged), (generation, 1));
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep original owners, late refusals, two bank switches and replay/plan-lifetime checks in one lifecycle fixture"
)]
fn native_control_only_publication_refuses_aliases_and_preserves_replay_through_rename_and_swap() {
    run(false);
    run(true);
}
#[allow(
    clippy::too_many_lines,
    reason = "Both source adapters exercise one full original replay and bank-reuse lifecycle"
)]
fn run(native: bool) {
    let mut source_xml = group_source(1);
    let start = source_xml.find("<DataSet").unwrap();
    let end = source_xml.rfind("</DataSet>").unwrap() + "</DataSet>".len();
    source_xml.replace_range(start..end, "");
    let initial_graph = graph(&source_xml);
    let initial_plan = plan(initial_graph);
    let mut runtime = Runtime::new(initial_plan);
    assert_eq!(runtime.initialize(initial_plan, configuration(), 1024), 0);
    let mut controls = GroupRuntime::new();
    assert_eq!(controls.init(&mut runtime, initial_plan, group_config()), 0);
    unsafe {
        openiec61850_scl_caller_plan_destroy(initial_plan);
        openiec61850_scl_engineering_destroy(initial_graph);
    }
    let model = runtime.model.as_mut_ptr().cast();
    let ml = runtime.model_length;
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_init(model, ml, 7001, &raw mut version)
        }),
        0
    );
    let changed = source_xml.replace("lnClass=\"CSWI\" inst=\"1\"", "lnClass=\"CSWI\" inst=\"2\"");
    let graph = graph(&changed);
    let proposed = plan(graph);
    let native_source = crate::control_seed::plans(proposed, 2);
    let native_plans: Vec<_> = native_source
        .iter()
        .map(crate::control_seed::OwnedPlan::descriptor)
        .collect();
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let source = OpenIec61850ArenaEngineeringSource {
        arena: server,
        length: sl,
    };
    let config = OpenIec61850ArenaReconfigurationConfig {
        maximum_updates: 1,
        maximum_controls: 2,
        maximum_catalog_entries: 1,
        maximum_definition_bytes: 1024,
        maximum_commands: 1,
    };
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_reconfiguration_layout(config, &raw mut layout) }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_init(
                memory.as_mut_ptr().cast(),
                layout.bytes,
                config,
            )
        }),
        0
    );
    let original = controls.pointer();
    let services = OpenIec61850ArenaModelServiceOwners {
        controls: original,
        controls_length: controls.length,
        settings: OpenIec61850ArenaIedSettings {
            workspace: ptr::null_mut(),
            workspace_length: 0,
            endpoints: ptr::null(),
            count: 0,
            permissions: 0,
            activation_utc: [0; 8],
            failures: OpenIec61850ArenaSettingFailureProfile {
                denied: 0,
                invalid: 0,
                unavailable: 0,
                application: 0,
            },
        },
    };
    let mut target = Target {
        item: b"PCSWI1$CO$Pos$Oper",
        calls: 0,
    };
    let policy = OpenIec61850ArenaServerControlGroupPolicy {
        association: association(),
        permissions: 15,
        member_error: 9,
        context: ptr::from_mut(&mut target).cast(),
        operate: Some(moved_operate),
        activation_time: None,
    };
    let first = moved_command(target.item, 1);
    assert_eq!(controls.handle(&mut runtime, policy, 1, &first, 4096).0, 0);
    assert_eq!(target.calls, 1);
    let map = [0usize, 1];
    let mappings = OpenIec61850ArenaSclControlRebindings {
        plan: proposed,
        indices: map.as_ptr(),
        count: 2,
    };
    for generation in 1..=2 {
        stage(&mut runtime, proposed, generation);
        let mut out = OpenIec61850ArenaModelVersion {
            namespace: 99,
            generation: 99,
            staged: 99,
            staged_variables: 99,
        };
        let request = OpenIec61850ArenaModelProducerReconfiguration {
            producers: OpenIec61850ArenaProducerReconfiguration {
                definitions: OpenIec61850ArenaReconfiguration {
                    updates: ptr::null(),
                    update_count: 0,
                    controls: ptr::null(),
                    control_count: 0,
                    definition_identities: ptr::null_mut(),
                    control_identities: ptr::null_mut(),
                },
                reports: ptr::null(),
                report_count: 0,
                report_identities: ptr::null_mut(),
            },
            publication: OpenIec61850ArenaModelPublication {
                expected_namespace: 7001,
                expected_generation: generation,
                sources: &raw const source,
                source_count: 1,
                consumers: ptr::null(),
                consumer_count: 0,
                allow_branch_structure: 0,
            },
            version: &raw mut out,
        };
        let apply = |mapping: OpenIec61850ArenaSclControlRebindings| {
            no_alloc(|| unsafe {
                if native {
                    let mut selected = [native_plans[0]; 2];
                    let input = if mapping.plan != proposed {
                        original.cast()
                    } else if mapping.indices == request.version.cast() {
                        request.version.cast()
                    } else {
                        for (out, i) in selected
                            .iter_mut()
                            .zip(slice::from_raw_parts(mapping.indices, mapping.count))
                        {
                            *out = native_plans[*i];
                        }
                        selected.as_ptr()
                    };
                    // The descriptor-only mapping uses fixed stack scratch; the library copies its names.
                    openiec61850_arena_reconfiguration_publish_control_plans(
                        memory.as_mut_ptr().cast(),
                        layout.bytes,
                        model,
                        ml,
                        generation + 1,
                        request,
                        services,
                        ptr::null(),
                        OpenIec61850ArenaControlRebindings {
                            plans: input,
                            count: mapping.count,
                        },
                        0,
                    )
                } else {
                    openiec61850_arena_reconfiguration_publish_control_bindings(
                        memory.as_mut_ptr().cast(),
                        layout.bytes,
                        model,
                        ml,
                        generation + 1,
                        request,
                        services,
                        ptr::null(),
                        mapping,
                    )
                }
            })
        };
        let duplicate = [0usize, 0];
        let mut apply = apply;
        assert_ne!(
            apply(OpenIec61850ArenaSclControlRebindings {
                indices: duplicate.as_ptr(),
                ..mappings
            }),
            0
        );
        assert_ne!(
            apply(OpenIec61850ArenaSclControlRebindings {
                count: 1,
                ..mappings
            }),
            0
        );
        assert_ne!(
            apply(OpenIec61850ArenaSclControlRebindings {
                indices: request.version.cast(),
                ..mappings
            }),
            0
        );
        assert_ne!(
            apply(OpenIec61850ArenaSclControlRebindings {
                plan: original.cast(),
                ..mappings
            }),
            0
        );
        assert_eq!((out.namespace, out.generation), (99, 99));
        let swap = [1usize, 0];
        let final_map = if generation == 1 {
            mappings
        } else {
            OpenIec61850ArenaSclControlRebindings {
                indices: swap.as_ptr(),
                ..mappings
            }
        };
        assert_eq!(apply(final_map), 0);
        assert_eq!(
            (out.namespace, out.generation, out.staged),
            (7001, generation + 1, 0)
        );
        target.item = if generation == 1 {
            b"PCSWI2$CO$Pos$Oper"
        } else {
            b"PCSWI2$CO$Pos2$Oper"
        };
        let repeated = moved_command(target.item, u8::try_from(generation).unwrap());
        let response = controls.handle(&mut runtime, policy, generation + 1, &repeated, 4096);
        assert_eq!((response.0, response.1), (0, 1));
        assert_eq!(
            decode_write_response_borrowed(&response.3[..response.2])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            vec![WriteResult::Failure(9)]
        );
        let mut index = usize::MAX;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_queue_information(
                    controls.pointer(),
                    controls.length,
                    server,
                    sl,
                    association(),
                    2,
                    &raw mut index,
                )
            }),
            0
        );
        let mut wire = drain_server(server, sl, &mut driver);
        assert!(matches!(
            event(&mut peer, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let next = moved_command(target.item, u8::try_from(generation + 1).unwrap());
        let response = controls.handle(&mut runtime, policy, generation + 1, &next, 4096);
        assert_eq!(
            decode_write_response_borrowed(&response.3[..response.2])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            vec![WriteResult::Success]
        );
    }
    assert_eq!(target.calls, 3);
    unsafe {
        openiec61850_scl_caller_plan_destroy(proposed);
        openiec61850_scl_engineering_destroy(graph);
    }
    let last = moved_command(target.item, 4);
    assert_eq!(controls.handle(&mut runtime, policy, 4, &last, 4096).0, 0);
    assert_eq!(target.calls, 4);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_deinit(memory.as_mut_ptr().cast(), layout.bytes)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
    controls.clear();
    runtime.clear();
}
