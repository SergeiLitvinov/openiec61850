//! One model row swap and two source replacements over original shared history, without heap.
use super::super::wire_tests;
use super::*;
pub(super) fn stage(
    runtime: &mut Runtime,
    plan: *const OpenIec61850SclCallerPlan,
    generation: u64,
) {
    let mut info = OpenIec61850SclCallerPlanInfo::default();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_info(plan, &raw mut info) },
        0
    );
    let fields: Vec<_> = (0..info.variables)
        .map(|i| {
            [
                plan_field(plan, 1, i),
                plan_field(plan, 2, i),
                plan_field(plan, 4, i),
                plan_field(plan, 3, i),
            ]
        })
        .collect();
    let rows: Vec<_> = fields
        .iter()
        .map(|f| OpenIec61850ArenaModelVariable {
            scope: 1,
            // Match this fixture's original caller-plan policy, including protected CO/CF
            // and SGCB rows when the publication fixture installs real services.
            writable: u32::from(f[1].windows(4).any(|part| part == b"$ST$")),
            domain: span(&f[0]),
            item: span(&f[1]),
            schema: span(&f[2]),
            value: span(&f[3]),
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
fn check(runtime: &mut Runtime, generation: u64, staged: u32) {
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_inspect(
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                &raw mut version,
            )
        }),
        0
    );
    assert_eq!(
        (version.namespace, version.generation, version.staged),
        (7001, generation, staged)
    );
}
#[test]
fn model_publication_refreshes_two_lcb_sources_atomically_preserving_history_and_retries() {
    let g = graph(&source_xml());
    let original_plan = plan(g);
    let mut c = configuration();
    c.maximum_variables = 64;
    let mut runtime = Runtime::new_with(original_plan, c);
    assert_eq!(runtime.initialize(original_plan, c, 1024), 0);
    let model = runtime.model.as_mut_ptr().cast();
    let ml = runtime.model_length;
    let mut version = OpenIec61850ArenaModelVersion::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_init(model, ml, 7001, &raw mut version)
        }),
        0
    );
    let mut journal = Journal::new(original_plan, 0);
    assert_eq!(journal.init(original_plan, 0, 20_001), 0);
    let mut tracked = [Tracked::new(original_plan), Tracked::new(original_plan)];
    let owners = tracked
        .each_mut()
        .map(|t| t.owners(&mut runtime, &mut journal));
    for (i, t) in tracked.iter_mut().enumerate() {
        init(t, original_plan, owners[i], i, 20_101 + i as u64);
    }
    observe(owners[0], &tracked[0]);
    assert_eq!(usage(owners[0]), 1);
    let retained = journal.memory.clone();
    let new_graph = graph(
        &source_xml()
            .replace("bType=\"BOOLEAN\"", "bType=\"INT32\"")
            .replace("<Val>true</Val>", "<Val>1</Val>"),
    );
    let new_plan = plan(new_graph);
    stage(&mut runtime, new_plan, 1);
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
    let consumers = owners.map(|o| OpenIec61850ArenaModelConsumer {
        kind: 2,
        arena: o.control,
        length: o.control_length,
    });
    let request = OpenIec61850ArenaModelPublication {
        expected_namespace: 7001,
        expected_generation: 1,
        sources: &raw const source,
        source_count: 1,
        consumers: consumers.as_ptr(),
        consumer_count: 2,
        allow_branch_structure: 0,
    };
    let (mut workspace, wl) = staging(2);
    let fresh = [poisoned(tracked[0].length), poisoned(tracked[1].length)];
    let mut fresh = fresh;
    let rows: Vec<_> = (0..2)
        .map(|i| OpenIec61850ArenaSclLogModelRefresh {
            source: tracked[i].source.as_ptr().cast(),
            source_length: tracked[i].length,
            expected: owners[i],
            namespace: 20_201 + i as u64,
            plan: new_plan,
            index: i,
            checkpoint: fresh[i].as_mut_ptr().cast(),
            checkpoint_length: tracked[i].length,
        })
        .collect();
    let mut out = OpenIec61850ArenaModelVersion {
        namespace: 99,
        generation: 99,
        staged: 99,
        staged_variables: 99,
    };
    // A late source-schema mismatch cannot install the first replacement or swap any rows.
    let mut invalid = rows.clone();
    invalid[1].plan = original_plan;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                request,
                workspace.as_mut_ptr().cast(),
                wl,
                invalid.as_ptr(),
                2,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!((out.namespace, out.generation), (99, 99));
    check(&mut runtime, 1, 1);
    for (i, t) in tracked.iter().enumerate() {
        assert_eq!(t.check(owners[i], g), 0);
        assert_eq!(fresh[i][0].to_ne_bytes()[..8], [0; 8]);
    }
    // Omission of an affected original control is refused, even if it is disabled.
    let mut missing = request;
    missing.consumer_count = 1;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                missing,
                workspace.as_mut_ptr().cast(),
                wl,
                rows.as_ptr(),
                2,
                &raw mut out,
            )
        }),
        6
    );
    // Active consumer admission happens after source and candidate proofs, before all mutation.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_configure(
                owners[1].control,
                owners[1].control_length,
                1,
                1,
                0x48,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                request,
                workspace.as_mut_ptr().cast(),
                wl,
                rows.as_ptr(),
                2,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_log_control_configure(
                owners[1].control,
                owners[1].control_length,
                1,
                0,
                0x48,
            )
        }),
        0
    );
    // Descriptor/owner/fresh-output aliases are refused before typed owner loans.
    invalid = rows.clone();
    invalid[1].checkpoint = invalid[0].checkpoint;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                request,
                workspace.as_mut_ptr().cast(),
                wl,
                invalid.as_ptr(),
                2,
                &raw mut out,
            )
        }),
        1
    );
    invalid = rows.clone();
    invalid[1].checkpoint = model;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                request,
                workspace.as_mut_ptr().cast(),
                wl,
                invalid.as_ptr(),
                2,
                &raw mut out,
            )
        }),
        1
    );
    invalid = rows.clone();
    invalid[1].plan = rows[0].source.cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                request,
                workspace.as_mut_ptr().cast(),
                wl,
                invalid.as_ptr(),
                2,
                &raw mut out,
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                request,
                workspace.as_mut_ptr().cast(),
                wl,
                rows.as_ptr(),
                2,
                model.cast(),
            )
        }),
        1
    );
    assert_eq!((out.namespace, out.generation), (99, 99));
    check(&mut runtime, 1, 1);
    assert_eq!(journal.memory, retained);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                request,
                workspace.as_mut_ptr().cast(),
                wl,
                rows.as_ptr(),
                2,
                &raw mut out,
            )
        }),
        0
    );
    assert_eq!((out.namespace, out.generation, out.staged), (7001, 2, 0));
    check(&mut runtime, 2, 0);
    assert_eq!(journal.memory, retained);
    let mut retired: Vec<_> = tracked
        .iter_mut()
        .zip(fresh)
        .map(|(t, fresh)| core::mem::replace(&mut t.source, fresh))
        .collect();
    for (i, t) in tracked.iter().enumerate() {
        assert_eq!(t.check(owners[i], new_graph), 0);
        assert_eq!(t.check(owners[i], g), 6);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_check(
                    retired[i].as_ptr().cast(),
                    t.length,
                    owners[i],
                    ptr::null(),
                )
            }),
            6
        );
    }
    // The old checkpoint cannot mint a new one after structural publication.
    let again = poisoned(tracked[0].length);
    let mut again = again;
    let mut stale = rows[0];
    stale.checkpoint = again.as_mut_ptr().cast();
    stale.namespace = 20_301;
    let next_request = OpenIec61850ArenaModelPublication {
        expected_generation: 2,
        ..request
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_model_publication_commit_scl_logs(
                model,
                ml,
                1,
                next_request,
                workspace.as_mut_ptr().cast(),
                wl,
                &raw const stale,
                1,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!(again[0].to_ne_bytes()[..8], [0; 8]);
    unsafe {
        openiec61850_scl_caller_plan_destroy(original_plan);
        openiec61850_scl_caller_plan_destroy(new_plan);
        openiec61850_scl_engineering_destroy(g);
        openiec61850_scl_engineering_destroy(new_graph);
    }
    for (i, t) in tracked.iter().enumerate() {
        assert_eq!(t.check(owners[i], ptr::null()), 0);
    }
    let names = [ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: b"LLN0$ST$Mod$stVal",
    }];
    let mut encoded = [0; 512];
    let used = encode_read_request_into(
        90,
        BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
        },
        &mut encoded,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&encoded[..used]).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, sl, &mut driver, 2);
    let (_events_memory, events) = wire_tests::events();
    core::mem::swap(&mut tracked[0].source, &mut retired[0]);
    assert_eq!(wire_tests::dispatch(server, sl, &tracked[0], events), 6);
    core::mem::swap(&mut tracked[0].source, &mut retired[0]);
    assert_eq!(wire_tests::dispatch(server, sl, &tracked[0], events), 0);
    let mut wire = drain_server(server, sl, &mut driver);
    let BorrowedMmsEvent::Data(reply) = event(&mut peer, &mut wire) else {
        panic!()
    };
    assert_eq!(
        decode_read_response(reply).unwrap().1.results,
        vec![AccessResult::Success(Data::Integer(1))]
    );
    assert_eq!(usage(owners[0]), 1);
    for (i, t) in tracked.iter_mut().enumerate() {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_scl_log_source_deinit(retired[i].as_mut_ptr().cast(), t.length)
            }),
            0
        );
        t.clear();
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_scl_log_rebind_deinit(workspace.as_mut_ptr().cast(), wl)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
    journal.clear();
    runtime.clear();
}
