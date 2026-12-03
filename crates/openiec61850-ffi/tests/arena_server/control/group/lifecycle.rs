//! Multi-owner timer provenance, atomic installation and fair retained output.
use super::*;
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One counted two-owner timer lifecycle proves retained generation after disconnect and clock refusal"
)]
fn fair_polling_preserves_each_admitted_generation_including_retained_disconnected_work() {
    let graph = graph(&group_source(3));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut group = GroupRuntime::new();
    let mut c = group_config();
    c.endpoint.cancel_scheduled_on_disconnect = 0;
    assert_eq!(group.init(&mut runtime, plan, c), 0);
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    }
    let mut actuator = GroupActuator::default();
    let p = policy(&mut actuator);
    let owner4 = OpenIec61850ArenaServerRcbAssociation {
        generation: 4,
        ..association()
    };
    assert_eq!(
        group
            .handle(&mut runtime, p, 1, &batch(3, b"Oper", &[0], 10, true), 4096)
            .0,
        0
    );
    assert_eq!(
        group
            .handle(
                &mut runtime,
                OpenIec61850ArenaServerControlGroupPolicy {
                    association: owner4,
                    ..p
                },
                2,
                &batch(3, b"Oper", &[1], 10, true),
                4096
            )
            .0,
        0
    );
    let a = group.pointer();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_group_disconnect(a, group.length, association())
        }),
        0
    );
    let model = runtime.model.as_mut_ptr().cast();
    let polling = OpenIec61850ArenaServerControlGroupPolicy {
        association: OpenIec61850ArenaServerRcbAssociation {
            id: 99,
            generation: 99,
        },
        ..p
    };
    let mut out = OpenIec61850ArenaServerControlGroupPoll::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_group_poll(
                a,
                group.length,
                model,
                runtime.model_length,
                polling,
                50,
                0,
                &raw mut out,
            )
        }),
        0
    );
    assert_eq!(out.index, usize::MAX);
    assert_eq!(actuator.calls, 0);
    for (index, generation) in [(0, 3), (1, 4)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_poll(
                    a,
                    group.length,
                    model,
                    runtime.model_length,
                    polling,
                    50,
                    1,
                    &raw mut out,
                )
            }),
            0
        );
        assert_eq!(
            (
                out.index,
                out.association.id,
                out.association.generation,
                out.status
            ),
            (index, 17, generation, 0)
        );
    }
    assert_eq!(actuator.calls, 2);
    assert_eq!(&actuator.targets[..2], &[0, 1]);
    assert_eq!(&actuator.generations[..2], &[3, 4]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_group_poll(
                a,
                group.length,
                model,
                runtime.model_length,
                polling,
                49,
                2,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!(out.association.generation, 4);
    assert_eq!(actuator.calls, 2);
    group.clear();
    runtime.clear();
}
#[test]
fn late_target_profile_refusal_unwinds_prior_installations_and_allows_corrected_retry() {
    let source = group_source(3);
    let original = graph(&source);
    let original_plan = plan(original);
    let changed = source.replace(
        "<Val>3</Val></DAI></DOI></LN>",
        "<Val>1</Val></DAI></DOI></LN>",
    );
    assert_ne!(changed, source);
    let actual = graph(&changed);
    let actual_plan = plan(actual);
    let mut runtime = Runtime::new(actual_plan);
    assert_eq!(runtime.initialize(actual_plan, configuration(), 1024), 0);
    let before = runtime.model.clone();
    let mut group = GroupRuntime::new();
    assert_eq!(group.init(&mut runtime, original_plan, group_config()), 6);
    assert_eq!(runtime.model, before);
    assert!(group.memory[0].to_ne_bytes()[..8].iter().all(|b| *b == 0));
    let limited = OpenIec61850ArenaServerControlGroupConfig {
        maximum_controls: 1,
        ..group_config()
    };
    assert_eq!(group.init(&mut runtime, actual_plan, limited), 4);
    assert_eq!(group.init(&mut runtime, actual_plan, group_config()), 0);
    assert_eq!(group.init(&mut runtime, actual_plan, group_config()), 6);
    let a = group.pointer();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_group_state(
                a,
                group.length,
                0,
                association(),
                runtime.model.as_mut_ptr().cast(),
            )
        }),
        1
    );
    group.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_control_group_deinit(a, group.length) }),
        6
    );
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(original_plan);
        openiec61850_scl_caller_plan_destroy(actual_plan);
        openiec61850_scl_engineering_destroy(original);
        openiec61850_scl_engineering_destroy(actual);
    }
}
#[test]
fn fair_information_queue_keeps_per_control_identity_and_never_repeats_actuation() {
    let (mut runtime, mut group) = fixture(3);
    let mut actuator = GroupActuator::default();
    let p = policy(&mut actuator);
    assert_eq!(
        group
            .handle(
                &mut runtime,
                p,
                1,
                &batch(3, b"Oper", &[0, 1], 11, false),
                4096
            )
            .0,
        0
    );
    assert_eq!(complete(&mut group, &mut runtime, 0, association(), 11), 0);
    assert_eq!(complete(&mut group, &mut runtime, 1, association(), 11), 0);
    let (mut connection, sl) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    let mut driver = driver();
    connect_server(server, sl, &mut driver, &mut peer, true);
    let a = group.pointer();
    let mut index = 99;
    for expected in 0..2 {
        let mut required = 0;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_information(
                    a,
                    group.length,
                    expected,
                    association(),
                    ptr::null_mut(),
                    0,
                    &raw mut required,
                )
            }),
            5
        );
        assert!(required > 0);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_queue_information(
                    a,
                    group.length,
                    server,
                    sl,
                    association(),
                    1,
                    &raw mut index,
                )
            }),
            0
        );
        assert_eq!(index, expected);
        let mut wire = drain_server(server, sl, &mut driver);
        let BorrowedMmsEvent::Data(data) = event(&mut peer, &mut wire) else {
            panic!("group information")
        };
        assert!(openiec61850_mms::variable_access::information_report::decode_information_report_borrowed(data,openiec61850_mms::variable_access::information_report::InformationReportLimits::default()).is_ok());
        assert_eq!(group.state(expected, association()).information_bytes, 0);
        assert_eq!(actuator.calls, 2);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_group_queue_information(
                a,
                group.length,
                server,
                sl,
                association(),
                2,
                &raw mut index,
            )
        }),
        0
    );
    assert_eq!(index, usize::MAX);
    group.clear();
    runtime.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, sl) }),
        0
    );
}
