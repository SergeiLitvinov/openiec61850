//! Offline fixture export followed by standalone descriptor-only CO initialization.
use super::*;
pub(super) use crate::control_seed::{OwnedPlan, plans};
impl OwnedPlan {
    pub(super) fn init(&self, endpoint: &mut Endpoint, runtime: &mut Runtime) -> i32 {
        let a = endpoint.pointer();
        crate::no_allocator(|| unsafe {
            openiec61850_arena_server_control_init(
                a,
                endpoint.length,
                config(),
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                self.descriptor(),
            )
        })
    }
}
fn fixture() -> (Runtime, Endpoint, OwnedPlan) {
    let graph = graph(&source(1));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut declarations = plans(plan, 1);
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    };
    (runtime, Endpoint::new(), declarations.pop().unwrap())
}
#[test]
fn direct_plan_refusals_preserve_inactive_region_and_allow_original_retry() {
    let (mut runtime, mut endpoint, mut declarations) = fixture();
    let original = declarations.descriptor();
    let a = endpoint.pointer();
    let model = runtime.model.as_mut_ptr().cast();
    let call = |p| {
        crate::no_allocator(|| unsafe {
            openiec61850_arena_server_control_init(
                a,
                endpoint.length,
                config(),
                model,
                runtime.model_length,
                p,
            )
        })
    };
    for p in [
        OpenIec61850ArenaControlPlan {
            mode: 0,
            ..original
        },
        OpenIec61850ArenaControlPlan {
            count: 1,
            ..original
        },
        OpenIec61850ArenaControlPlan {
            attributes: a.cast(),
            ..original
        },
        OpenIec61850ArenaControlPlan {
            attributes: model.cast(),
            ..original
        },
        OpenIec61850ArenaControlPlan {
            attributes: original.attributes.cast::<u8>().wrapping_add(1).cast(),
            ..original
        },
    ] {
        assert_eq!(call(p), 1);
        assert_eq!(endpoint.memory[0], 0);
    }
    assert_eq!(
        call(OpenIec61850ArenaControlPlan {
            maximum_encoded_bytes: 1,
            ..original
        }),
        4
    );
    let saved = declarations.rows[0];
    declarations.rows[0].domain = OpenIec61850Bytes {
        data: a.cast(),
        length: 1,
    };
    assert_eq!(call(original), 1);
    declarations.rows[0].domain = OpenIec61850Bytes {
        data: model.cast(),
        length: 1,
    };
    assert_eq!(call(original), 1);
    declarations.rows[0] = saved;
    let role = declarations.rows[1].role;
    declarations.rows[1].role = saved.role;
    assert_eq!(call(original), 6);
    declarations.rows[1].role = role;
    declarations.rows[0].schema = span(&[0x83, 0]);
    assert_eq!(call(original), 6);
    declarations.rows[0] = saved;
    assert_eq!(endpoint.memory[0], 0);
    assert_eq!(call(original), 0);
    drop(declarations);
    let mut actuator = Actuator::default();
    assert_eq!(
        endpoint
            .handle(
                &mut runtime,
                policy(&mut actuator),
                1,
                &request(1, b"Oper", 7, false)
            )
            .0,
        0
    );
    assert_eq!(actuator.calls, 1);
    endpoint.clear();
    runtime.clear();
}
