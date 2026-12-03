//! Refuse raw specialized caches, mismatched authority and overlapping caller regions.
use super::*;
#[test]
fn unbound_setting_rows_never_fall_back_to_the_ordinary_process_cache() {
    let text=group_source(3).replace("<DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"/>","<DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"/><DA name=\"rogue\" bType=\"BOOLEAN\" fc=\"SE\"/>");
    let source = graph(&text);
    let plan = plan(source);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut group = GroupRuntime::new();
    assert_eq!(group.init(&mut runtime, plan, group_config()), 0);
    let mut scratch = Scratch::new();
    let mut actuator = GroupActuator::default();
    let p = ied_policy(&mut actuator);
    let request = read(&[ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: b"PCSWI1$SE$Pos$rogue",
    }]);
    let reply = scratch.handle(&mut runtime, &mut group, p, 1, &request, 4096);
    assert_eq!((reply.0, reply.1), (6, 999));
    assert!(reply.2.iter().all(|b| *b == 0xaa));
    assert_eq!(actuator.calls, 0);
    scratch.clear();
    group.clear();
    runtime.clear();
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(source);
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One original runtime proves independent authority, alias refusal, live-region protection and preserved subsequent reads"
)]
fn independent_schema_permissions_and_region_refusals_preserve_every_runtime_owner() {
    use openiec61850_mms::variable_access::type_description::{self, TypeLimits};
    let (mut runtime, mut group) = fixture(3);
    let mut scratch = Scratch::new();
    let mut actuator = GroupActuator::default();
    let p = ied_policy(&mut actuator);
    let mut request = Vec::new();
    type_description::encode_request(
        71,
        ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: b"PCSWI1$CO$Pos",
        },
        TypeLimits::default(),
        &mut request,
    )
    .unwrap();
    let permit = OpenIec61850ArenaServerIedPolicy {
        controls: OpenIec61850ArenaServerControlGroupPolicy {
            permissions: p.controls.permissions | 16,
            ..p.controls
        },
        ..p
    };
    assert_eq!(
        scratch
            .handle(&mut runtime, &mut group, permit, 1, &request, 4096)
            .0,
        0
    );
    assert_eq!(
        scratch
            .handle(&mut runtime, &mut group, p, 1, &request, 4096)
            .0,
        6
    );
    let deny_leaf = OpenIec61850ArenaServerIedPolicy {
        data: OpenIec61850ArenaModelPolicy {
            permissions: p.data.permissions & !32,
            ..p.data
        },
        ..permit
    };
    assert_eq!(
        scratch
            .handle(&mut runtime, &mut group, deny_leaf, 1, &request, 4096)
            .0,
        6
    );
    let mismatch = OpenIec61850ArenaServerIedPolicy {
        data: OpenIec61850ArenaModelPolicy {
            association: 99,
            ..p.data
        },
        ..p
    };
    assert_eq!(
        scratch
            .handle(
                &mut runtime,
                &mut group,
                mismatch,
                1,
                &read(&[STATUS]),
                4096
            )
            .0,
        1
    );
    let a = scratch.pointer();
    let mut bytes = [0; 256];
    let input = read(&[STATUS]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_handle(
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                group.pointer(),
                group.length,
                a,
                scratch.length,
                p,
                1,
                span(&input),
                bytes.as_mut_ptr(),
                bytes.len(),
                a.cast(),
            )
        }),
        1
    );
    assert_boolean(
        &scratch.handle(&mut runtime, &mut group, p, 1, &input, 4096),
        false,
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_ied_workspace_init(a, scratch.length, workspace_config())
        }),
        6
    );
    scratch.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_ied_workspace_deinit(a, scratch.length) }),
        6
    );
    assert_eq!(actuator.calls, 0);
    group.clear();
    runtime.clear();
}
