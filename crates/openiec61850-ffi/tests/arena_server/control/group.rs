//! Counted declaration-derived group routing and original target/generation preservation.
use super::*;
#[path = "group/ied.rs"]
mod ied_tests;
#[path = "group/lifecycle.rs"]
mod lifecycle_tests;
#[path = "group/metadata.rs"]
mod metadata_tests;
#[path = "group/reconfiguration.rs"]
mod reconfiguration_tests;
fn group_config() -> OpenIec61850ArenaServerControlGroupConfig {
    OpenIec61850ArenaServerControlGroupConfig {
        endpoint: config(),
        maximum_controls: 2,
        maximum_batch: 8,
    }
}
fn group_source(mode: u8) -> String {
    source(mode)
        .replace(
            "<DO name=\"Pos\" type=\"P\"/>",
            "<DO name=\"Pos\" type=\"P\"/><DO name=\"Pos2\" type=\"P\"/>",
        )
        .replace(
            "</DOI></LN>",
            &format!(
                "</DOI><DOI name=\"Pos2\"><DAI name=\"ctlModel\"><Val>{mode}</Val></DAI></DOI></LN>"
            ),
        )
}
struct GroupRuntime {
    memory: Vec<u128>,
    length: usize,
}
impl GroupRuntime {
    fn new() -> Self {
        let mut l = OpenIec61850ArenaServerControlGroupLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_layout(group_config(), &raw mut l)
            }),
            0
        );
        assert!(l.alignment <= 16);
        let mut memory = vec![u128::from_ne_bytes([0xa5; 16]); l.bytes.div_ceil(16)];
        let mut prefix = memory[0].to_ne_bytes();
        prefix[..8].fill(0);
        memory[0] = u128::from_ne_bytes(prefix);
        Self {
            memory,
            length: l.bytes,
        }
    }
    fn pointer(&mut self) -> *mut c_void {
        self.memory.as_mut_ptr().cast()
    }
    fn init(
        &mut self,
        runtime: &mut Runtime,
        plan: *const OpenIec61850SclCallerPlan,
        c: OpenIec61850ArenaServerControlGroupConfig,
    ) -> i32 {
        let a = self.pointer();
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_group_init_scl(
                a,
                self.length,
                c,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                plan,
            )
        })
    }
    fn state(
        &mut self,
        index: usize,
        association: OpenIec61850ArenaServerRcbAssociation,
    ) -> OpenIec61850ArenaServerControlState {
        let a = self.pointer();
        let mut out = OpenIec61850ArenaServerControlState::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_group_state(
                    a,
                    self.length,
                    index,
                    association,
                    &raw mut out,
                )
            }),
            0
        );
        out
    }
    fn handle(
        &mut self,
        runtime: &mut Runtime,
        p: OpenIec61850ArenaServerControlGroupPolicy,
        now: u64,
        request: &[u8],
        capacity: usize,
    ) -> (i32, u32, usize, [u8; 4096]) {
        let a = self.pointer();
        let mut output = [0xaa; 4096];
        let mut used = 999;
        let mut handled = 999;
        let status = no_alloc(|| unsafe {
            openiec61850_arena_server_control_group_handle(
                a,
                self.length,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                p,
                now,
                span(request),
                output.as_mut_ptr(),
                capacity,
                &raw mut used,
                &raw mut handled,
            )
        });
        (status, handled, used, output)
    }
    fn clear(&mut self) {
        let a = self.pointer();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_control_group_deinit(a, self.length) }),
            0
        );
    }
}
fn fixture(mode: u8) -> (Runtime, GroupRuntime) {
    fixture_with(mode, false)
}
fn fixture_with(mode: u8, native: bool) -> (Runtime, GroupRuntime) {
    let graph = graph(&group_source(mode));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut group = GroupRuntime::new();
    if native {
        let declarations = native_tests::plans(plan, 2);
        unsafe {
            openiec61850_scl_caller_plan_destroy(plan);
            openiec61850_scl_engineering_destroy(graph);
        }
        let rows: Vec<_> = declarations
            .iter()
            .map(native_tests::OwnedPlan::descriptor)
            .collect();
        let a = group.pointer();
        assert_eq!(
            crate::no_allocator(|| unsafe {
                openiec61850_arena_server_control_group_init(
                    a,
                    group.length,
                    group_config(),
                    runtime.model.as_mut_ptr().cast(),
                    runtime.model_length,
                    rows.as_ptr(),
                    rows.len(),
                )
            }),
            0
        );
        drop(rows);
        drop(declarations);
    } else {
        assert_eq!(group.init(&mut runtime, plan, group_config()), 0);
        unsafe {
            openiec61850_scl_caller_plan_destroy(plan);
            openiec61850_scl_engineering_destroy(graph);
        }
    }
    (runtime, group)
}
#[derive(Default)]
struct GroupActuator {
    calls: usize,
    targets: [u8; 32],
    generations: [u64; 32],
    refuse_second: bool,
}
unsafe extern "C" fn group_operate(
    context: *mut c_void,
    row: *const OpenIec61850ArenaServerControlGroupOperation,
) -> u16 {
    let state = unsafe { &mut *context.cast::<GroupActuator>() };
    let row = unsafe { &*row };
    assert_eq!(
        unsafe { slice::from_raw_parts(row.domain.data, row.domain.length) },
        b"GRID"
    );
    let item = unsafe { slice::from_raw_parts(row.item.data, row.item.length) };
    let target = if item == b"PCSWI1$CO$Pos$Oper" {
        0
    } else {
        assert_eq!(item, b"PCSWI1$CO$Pos2$Oper");
        1
    };
    assert_eq!(
        unsafe { slice::from_raw_parts(row.operation.value.data, row.operation.value.length) },
        [0x83, 1, 0xff]
    );
    state.targets[state.calls] = target;
    state.generations[state.calls] = row.operation.association_generation;
    state.calls += 1;
    if target == 1 && state.refuse_second {
        7
    } else {
        0
    }
}
fn policy(state: &mut GroupActuator) -> OpenIec61850ArenaServerControlGroupPolicy {
    OpenIec61850ArenaServerControlGroupPolicy {
        association: association(),
        permissions: 15,
        member_error: 9,
        context: ptr::from_mut(state).cast(),
        operate: Some(group_operate),
        activation_time: Some(activation),
    }
}
fn batch(mode: u8, suffix: &[u8], indices: &[usize], number: u8, scheduled: bool) -> Vec<u8> {
    let items = [
        [b"PCSWI1$CO$Pos$".as_slice(), suffix].concat(),
        [b"PCSWI1$CO$Pos2$".as_slice(), suffix].concat(),
    ];
    let names = indices
        .iter()
        .map(|&index| ObjectName::DomainSpecific {
            domain_id: b"GRID",
            item_id: &items[index],
        })
        .collect::<Vec<_>>();
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let mut output = vec![0; 4096];
    let single = request(mode, suffix, number, scheduled);
    let decoded = openiec61850_mms::server::decode_server_request(
        &single,
        &openiec61850_mms::server::ServerServiceLimits::default(),
    )
    .unwrap();
    let size = match decoded.value {
        openiec61850_mms::runner::BorrowedMmsRequest::Read(_) => encode_read_request_into(
            1,
            BorrowedReadRequest {
                specification_with_result: false,
                variables,
            },
            &mut output,
        )
        .unwrap(),
        openiec61850_mms::runner::BorrowedMmsRequest::Write(w) => {
            let value = w.values.iter().next().unwrap();
            let values = vec![value; indices.len()];
            encode_write_request_into(
                2,
                BorrowedWriteRequest {
                    variables,
                    values: BorrowedDataValues::from_slice(&values),
                },
                &mut output,
            )
            .unwrap()
        }
        _ => panic!("fixture command"),
    };
    output.truncate(size);
    output
}
fn complete(
    group: &mut GroupRuntime,
    runtime: &mut Runtime,
    index: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    number: u32,
) -> i32 {
    let a = group.pointer();
    no_alloc(|| unsafe {
        openiec61850_arena_server_control_group_complete(
            a,
            group.length,
            runtime.model.as_mut_ptr().cast(),
            runtime.model_length,
            index,
            owner,
            number,
            1,
            0,
        )
    })
}
#[test]
fn all_modes_route_reversed_pure_batches_after_source_destruction_without_allocating() {
    for (native, mode) in [false, true]
        .into_iter()
        .flat_map(|native| (1..=4).map(move |mode| (native, mode)))
    {
        let (mut runtime, mut group) = fixture_with(mode, native);
        let mut actuator = GroupActuator::default();
        let p = policy(&mut actuator);
        if mode == 2 || mode == 4 {
            let reply = group.handle(
                &mut runtime,
                p,
                1,
                &batch(
                    mode,
                    if mode == 2 { b"SBO" } else { b"SBOw" },
                    &[1, 0],
                    7,
                    false,
                ),
                4096,
            );
            assert_eq!((reply.0, reply.1), (0, 1));
            assert_eq!(group.state(0, association()).kind, 1);
            assert_eq!(group.state(1, association()).kind, 1);
        }
        let reply = group.handle(
            &mut runtime,
            p,
            2,
            &batch(mode, b"Oper", &[1, 0], 7, false),
            4096,
        );
        assert_eq!((reply.0, reply.1), (0, 1));
        assert_eq!(
            decode_write_response_borrowed(&reply.3[..reply.2])
                .unwrap()
                .1
                .iter()
                .collect::<Vec<_>>(),
            vec![WriteResult::Success; 2]
        );
        assert_eq!(actuator.calls, 2);
        assert_eq!(&actuator.targets[..2], &[1, 0]);
        assert_eq!(&actuator.generations[..2], &[3, 3]);
        if mode >= 3 {
            assert_eq!(complete(&mut group, &mut runtime, 0, association(), 7), 0);
            assert_eq!(complete(&mut group, &mut runtime, 1, association(), 7), 0);
            assert!(group.state(0, association()).information_bytes > 0);
            assert!(group.state(1, association()).information_bytes > 0);
        }
        assert_eq!(runtime.check(ptr::null()), 0);
        group.clear();
        runtime.clear();
    }
}
#[test]
fn complete_reply_preflight_and_late_member_refusal_preserve_original_per_member_semantics() {
    let (mut runtime, mut group) = fixture(3);
    let mut actuator = GroupActuator {
        refuse_second: true,
        ..Default::default()
    };
    let p = policy(&mut actuator);
    let request = batch(3, b"Oper", &[0, 1], 8, false);
    let refused = group.handle(&mut runtime, p, 1, &request, 0);
    assert_eq!((refused.0, refused.1, refused.2), (4, 999, 999));
    assert_eq!(actuator.calls, 0);
    assert!(refused.3.iter().all(|b| *b == 0xaa));
    let reply = group.handle(&mut runtime, p, 2, &request, 4096);
    assert_eq!((reply.0, reply.1), (0, 1));
    assert_eq!(
        decode_write_response_borrowed(&reply.3[..reply.2])
            .unwrap()
            .1
            .iter()
            .collect::<Vec<_>>(),
        vec![WriteResult::Success, WriteResult::Failure(9)]
    );
    assert_eq!(group.state(0, association()).kind, 3);
    assert_eq!(actuator.calls, 2);
    assert!(group.state(1, association()).information_bytes > 0);
    group.clear();
    runtime.clear();
}

#[test]
fn direct_group_rolls_back_duplicate_endpoint_and_accepts_empty_source() {
    let graph = graph(&group_source(1));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let declarations = native_tests::plans(plan, 2);
    unsafe {
        openiec61850_scl_caller_plan_destroy(plan);
        openiec61850_scl_engineering_destroy(graph);
    };
    let mut rows: Vec<_> = declarations
        .iter()
        .map(native_tests::OwnedPlan::descriptor)
        .collect();
    let second = rows[1];
    rows[1] = rows[0];
    let mut group = GroupRuntime::new();
    let a = group.pointer();
    let model = runtime.model.as_mut_ptr().cast();
    let call = |rows: &[OpenIec61850ArenaControlPlan]| {
        crate::no_allocator(|| unsafe {
            openiec61850_arena_server_control_group_init(
                a,
                group.length,
                group_config(),
                model,
                runtime.model_length,
                rows.as_ptr(),
                rows.len(),
            )
        })
    };
    assert_eq!(call(&rows), 6);
    assert_eq!(unsafe { a.cast::<u64>().read() }, 0);
    rows[1] = second;
    assert_eq!(call(&rows), 0);
    drop(rows);
    drop(declarations);
    assert_eq!(group.state(0, association()).kind, 0);
    assert_eq!(group.state(1, association()).kind, 0);
    group.clear();
    assert_eq!(
        crate::no_allocator(|| unsafe {
            openiec61850_arena_server_control_group_init(
                a,
                group.length,
                group_config(),
                model,
                runtime.model_length,
                ptr::null(),
                0,
            )
        }),
        0
    );
    group.clear();
    runtime.clear();
}
