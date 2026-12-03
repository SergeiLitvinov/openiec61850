//! Three native SGCB bank publications without placeholder RCB/LCB owners.
use super::*;
#[path = "declarations_peer.rs"]
mod peer;
pub(super) fn run_graph(
    owners: &mut Services,
    runtime: &mut Runtime,
    fragmented: bool,
    graph: &mut dyn PeerGraph,
) {
    peer::run_profile(owners, runtime, fragmented, Some(graph));
}
#[test]
fn setting_declarations_without_report_log_targets_reuse_banks_and_keep_original_value_schemas() {
    run(None);
}
#[test]
#[ignore = "Requires run-setting-declarations-peer-test.py and independently linked upstream client"]
fn pinned_upstream_native_setting_declarations() {
    for fragmented in [false, true] {
        run(Some(fragmented));
    }
}
fn run(fragmented: Option<bool>) {
    let xml = source(&source_xml());
    let original = graph(&xml);
    let initial = plan(original);
    let mut c = configuration();
    c.maximum_variables = 64;
    let mut runtime = Runtime::new_with(initial, c);
    assert_eq!(runtime.initialize(initial, c, 1024), 0);
    let model = runtime.model.as_mut_ptr().cast();
    let length = runtime.model_length;
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_init(model, length, 7001, &raw mut version)
        }),
        0
    );
    let mut owners = Services::new_with_edit_timeout(
        initial,
        &mut runtime,
        if fragmented.is_some() { 5_000 } else { 100 },
    );
    let changed = graph(
        &xml.replace("ldName=\"A\"", "ldName=\"renamed_A\"")
            .replace("ldName=\"B\"", "ldName=\"renamed_B\""),
    );
    let proposed = plan(changed);
    let mut info = OpenIec61850SclCallerPlanInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_info(proposed, &raw mut info) },
        0
    );
    let control_sources = crate::control_seed::plans(proposed, info.controls);
    let control_plans: Vec<_> = control_sources
        .iter()
        .map(crate::control_seed::OwnedPlan::descriptor)
        .collect();
    let (mut connection, connection_length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, connection_length, &mut driver, &mut peer, true);
    let source = OpenIec61850ArenaEngineeringSource {
        arena: server,
        length: connection_length,
    };
    let (mut workspace, wl) = transaction_workspace();
    let services = owners.owners();
    let mut receipt = OpenIec61850ArenaServiceReceipt::default();
    let refresh = |index: usize, generation, receipt: &mut OpenIec61850ArenaServiceReceipt| {
        let endpoint = unsafe { &*services.settings.endpoints.add(index) };
        no_alloc(|| unsafe {
            openiec61850_arena_service_receipt_refresh(
                model,
                length,
                services.controls,
                services.controls_length,
                endpoint.arena,
                endpoint.length,
                generation,
                receipt,
            )
        })
    };
    assert_eq!(refresh(0, 1, &mut receipt), 0);
    for generation in 1..=3 {
        super::super::super::publication::stage(&mut runtime, proposed, generation);
        owners.stage_declarations(proposed);
        let mut output = OpenIec61850ArenaModelVersion {
            namespace: 99,
            generation: 99,
            staged: 99,
            staged_variables: 99,
        };
        let mut request = OpenIec61850ArenaModelProducerReconfiguration {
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
                source_count: 0,
                consumers: ptr::null(),
                consumer_count: 0,
                allow_branch_structure: 0,
            },
            version: &raw mut output,
        };
        assert_ne!(
            no_alloc(|| unsafe {
                openiec61850_arena_reconfiguration_publish_setting_declarations(
                    workspace.as_mut_ptr().cast(),
                    wl,
                    model,
                    length,
                    generation + 1,
                    request,
                    owners.owners(),
                    ptr::null(),
                )
            }),
            0
        );
        assert_eq!((output.namespace, output.generation), (99, 99));
        assert_eq!(
            refresh(0, generation + 1, &mut receipt),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(receipt.generation, generation);
        request.publication.source_count = 1;
        assert_eq!(
            no_alloc(|| unsafe {
                if generation == 2 {
                    openiec61850_arena_reconfiguration_publish_control_plans(
                        workspace.as_mut_ptr().cast(),
                        wl,
                        model,
                        length,
                        generation + 1,
                        request,
                        owners.owners(),
                        ptr::null(),
                        OpenIec61850ArenaControlRebindings {
                            plans: if control_plans.is_empty() {
                                ptr::null()
                            } else {
                                control_plans.as_ptr()
                            },
                            count: control_plans.len(),
                        },
                        1,
                    )
                } else {
                    openiec61850_arena_reconfiguration_publish_setting_declarations(
                        workspace.as_mut_ptr().cast(),
                        wl,
                        model,
                        length,
                        generation + 1,
                        request,
                        owners.owners(),
                        ptr::null(),
                    )
                }
            }),
            0
        );
        assert_eq!(
            (output.namespace, output.generation),
            (7001, generation + 1)
        );
        assert_eq!(
            refresh(0, generation, &mut receipt),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(
            refresh(1, generation + 1, &mut receipt),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(receipt.generation, generation);
        assert_eq!(refresh(0, generation + 1, &mut receipt), 0);
        assert_eq!(refresh(0, generation + 1, &mut receipt), 0);
        assert_eq!(
            (receipt.namespace, receipt.generation),
            (7001, generation + 1)
        );
        owners.check_graph(&runtime, changed, 0);
        owners.check_graph(&runtime, original, OPENIEC61850_STATUS_INVALID_STATE);
    }
    unsafe {
        openiec61850_scl_caller_plan_destroy(initial);
        openiec61850_scl_caller_plan_destroy(proposed);
        openiec61850_scl_engineering_destroy(original);
        openiec61850_scl_engineering_destroy(changed);
    }
    if let Some(fragmented) = fragmented {
        peer::run(&mut owners, &mut runtime, fragmented);
    } else {
        owners.activate_renamed();
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, connection_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_reconfiguration_deinit(workspace.as_mut_ptr().cast(), wl)
        }),
        0
    );
    owners.clear();
    runtime.clear();
}
