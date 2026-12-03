//! Counted native CO installation/lifecycle over real declaration-authored MMS commands.
use super::*;
#[path = "control/group.rs"]
mod group_tests;
#[path = "control/native.rs"]
mod native_tests;
#[path = "control/queue.rs"]
mod queue_tests;
use openiec61850_mms::{
    data::{BorrowedData, BorrowedDataValues},
    variable_access::*,
};
fn config() -> OpenIec61850ArenaServerControlConfig {
    OpenIec61850ArenaServerControlConfig {
        maximum_command_bytes: 1024,
        maximum_origin_bytes: 64,
        maximum_information_bytes: 4096,
        maximum_reference_bytes: 256,
        maximum_pdu: 4096,
        selection_timeout: 100,
        cancel_scheduled_on_disconnect: 1,
        application_error: 1,
    }
}
fn association() -> OpenIec61850ArenaServerRcbAssociation {
    OpenIec61850ArenaServerRcbAssociation {
        id: 17,
        generation: 3,
    }
}
#[derive(Default)]
struct Actuator {
    calls: usize,
    cause: u16,
}
unsafe extern "C" fn operate(
    context: *mut c_void,
    row: *const OpenIec61850ArenaServerControlOperation,
) -> u16 {
    let row = unsafe { &*row };
    let state = unsafe { &mut *context.cast::<Actuator>() };
    assert_eq!(row.association, 17);
    assert_eq!(row.origin_category, 1);
    assert_eq!(
        unsafe { slice::from_raw_parts(row.value.data, row.value.length) },
        [0x83, 1, 0xff]
    );
    assert_eq!(
        unsafe { slice::from_raw_parts(row.origin.data, row.origin.length) },
        b"station"
    );
    state.calls += 1;
    state.cause
}
unsafe extern "C" fn activation(_: *mut c_void, _: *const u8, _: u64, out: *mut u64) -> i32 {
    unsafe { out.write(50) };
    0
}
fn policy(actuator: &mut Actuator) -> OpenIec61850ArenaServerControlPolicy {
    OpenIec61850ArenaServerControlPolicy {
        association: association(),
        permissions: 15,
        context: ptr::from_mut(actuator).cast(),
        operate: Some(operate),
        activation_time: Some(activation),
    }
}
fn request(mode: u8, suffix: &[u8], number: u8, scheduled: bool) -> Vec<u8> {
    let item = [b"PCSWI1$CO$Pos$".as_slice(), suffix].concat();
    let names = [ObjectName::DomainSpecific {
        domain_id: b"GRID",
        item_id: &item,
    }];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let mut encoded = vec![0; 1024];
    let size = if mode == 2 && suffix == b"SBO" {
        encode_read_request_into(
            1,
            BorrowedReadRequest {
                specification_with_result: false,
                variables,
            },
            &mut encoded,
        )
        .unwrap()
    } else {
        let origin = [
            BorrowedData::Integer(1),
            BorrowedData::OctetString(b"station"),
        ];
        let at = if scheduled { [1; 8] } else { [0; 8] };
        let fields = [
            BorrowedData::Boolean(true),
            BorrowedData::UtcTime(&at),
            BorrowedData::Structure(BorrowedDataValues::from_slice(&origin)),
            BorrowedData::Unsigned(u64::from(number)),
            BorrowedData::UtcTime(&[0; 8]),
            BorrowedData::Boolean(false),
            BorrowedData::BitString(openiec61850_mms::BitString {
                unused_bits: 6,
                bytes: &[0],
            }),
        ];
        let values = [BorrowedData::Structure(BorrowedDataValues::from_slice(
            &fields,
        ))];
        encode_write_request_into(
            2,
            BorrowedWriteRequest {
                variables,
                values: BorrowedDataValues::from_slice(&values),
            },
            &mut encoded,
        )
        .unwrap()
    };
    encoded.truncate(size);
    encoded
}
struct Endpoint {
    memory: Vec<u128>,
    length: usize,
}
impl Endpoint {
    fn new() -> Self {
        let mut layout = OpenIec61850ArenaServerControlLayout::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_layout(config(), &raw mut layout)
            }),
            0
        );
        assert!(layout.alignment <= 16);
        Self {
            memory: vec![0; layout.bytes.div_ceil(16)],
            length: layout.bytes,
        }
    }
    fn pointer(&mut self) -> *mut c_void {
        self.memory.as_mut_ptr().cast()
    }
    fn init(
        &mut self,
        runtime: &mut Runtime,
        plan: *const OpenIec61850SclControlPlan,
        c: OpenIec61850ArenaServerControlConfig,
    ) -> i32 {
        let region = self.pointer();
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_init_scl(
                region,
                self.length,
                c,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                plan,
            )
        })
    }
    fn state(&mut self) -> OpenIec61850ArenaServerControlState {
        let mut out = OpenIec61850ArenaServerControlState::default();
        let p = self.pointer();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_control_state(p, self.length, association(), &raw mut out)
            }),
            0
        );
        out
    }
    fn handle(
        &mut self,
        runtime: &mut Runtime,
        p: OpenIec61850ArenaServerControlPolicy,
        now: u64,
        request: &[u8],
    ) -> (i32, u32, usize, [u8; 4096]) {
        let mut reply = [0xaa; 4096];
        let mut used = 999;
        let mut handled = 999;
        let region = self.pointer();
        let status = no_alloc(|| unsafe {
            openiec61850_arena_server_control_handle(
                region,
                self.length,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                p,
                now,
                span(request),
                reply.as_mut_ptr(),
                reply.len(),
                &raw mut used,
                &raw mut handled,
            )
        });
        (status, handled, used, reply)
    }
    fn clear(&mut self) {
        let p = self.pointer();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_control_deinit(p, self.length) }),
            0
        );
    }
}
fn fixture(mode: u8) -> (Runtime, Endpoint) {
    fixture_with(mode, false)
}
fn fixture_with(mode: u8, native: bool) -> (Runtime, Endpoint) {
    let graph = graph(&source(mode));
    let plan = plan(graph);
    let mut runtime = Runtime::new(plan);
    assert_eq!(runtime.initialize(plan, configuration(), 1024), 0);
    let mut control = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_scl_caller_plan_control(plan, 0, &raw mut control) },
        0
    );
    let mut endpoint = Endpoint::new();
    if native {
        let declarations = native_tests::OwnedPlan::new(control);
        unsafe {
            openiec61850_scl_control_plan_destroy(control);
            openiec61850_scl_caller_plan_destroy(plan);
            openiec61850_scl_engineering_destroy(graph);
        }
        assert_eq!(declarations.init(&mut endpoint, &mut runtime), 0);
        assert_eq!(declarations.init(&mut endpoint, &mut runtime), 6);
        // All input descriptors/name/schema buffers die before any command is admitted.
        drop(declarations);
    } else {
        assert_eq!(endpoint.init(&mut runtime, control, config()), 0);
        assert_eq!(endpoint.init(&mut runtime, control, config()), 6);
        unsafe {
            openiec61850_scl_control_plan_destroy(control);
            openiec61850_scl_caller_plan_destroy(plan);
            openiec61850_scl_engineering_destroy(graph);
        }
    }
    (runtime, endpoint)
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One counted all-mode lifecycle retains original source destruction, command and output ownership"
)]
fn native_all_four_modes_execute_original_commands_after_source_destruction_without_allocations() {
    for (native, mode) in [false, true]
        .into_iter()
        .flat_map(|native| (1..=4).map(move |mode| (native, mode)))
    {
        let (mut runtime, mut endpoint) = fixture_with(mode, native);
        let mut actuator = Actuator::default();
        let p = policy(&mut actuator);
        let command = request(mode, b"Oper", 9, false);
        let denied = endpoint.handle(
            &mut runtime,
            OpenIec61850ArenaServerControlPolicy {
                permissions: 0,
                ..p
            },
            1,
            &command,
        );
        assert_eq!((denied.0, denied.1, denied.2), (6, 999, 999));
        assert!(denied.3.iter().all(|b| *b == 0xaa));
        assert_eq!(actuator.calls, 0);
        if mode == 2 || mode == 4 {
            let select = request(mode, if mode == 2 { b"SBO" } else { b"SBOw" }, 9, false);
            let reply = endpoint.handle(&mut runtime, p, 2, &select);
            assert_eq!((reply.0, reply.1), (0, 1));
            assert_eq!(endpoint.state().kind, 1);
        }
        let reply = endpoint.handle(&mut runtime, p, 3, &command);
        assert_eq!((reply.0, reply.1), (0, 1));
        assert!(matches!(
            decode_write_response_borrowed(&reply.3[..reply.2])
                .unwrap()
                .1
                .iter()
                .next(),
            Some(WriteResult::Success)
        ));
        assert_eq!(actuator.calls, 1);
        assert_eq!(endpoint.state().kind, if mode >= 3 { 3 } else { 0 });
        if mode >= 3 {
            let a = endpoint.pointer();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_complete(
                        a,
                        endpoint.length,
                        runtime.model.as_mut_ptr().cast(),
                        runtime.model_length,
                        association(),
                        9,
                        1,
                        0,
                    )
                }),
                0
            );
            assert_eq!(endpoint.state().kind, 0);
            assert!(endpoint.state().information_bytes > 0);
            let mut required = 777;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_information(
                        a,
                        endpoint.length,
                        association(),
                        ptr::null_mut(),
                        0,
                        &raw mut required,
                    )
                }),
                5
            );
            assert!(required > 0);
            let mut bytes = [0; 4096];
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_information(
                        a,
                        endpoint.length,
                        association(),
                        bytes.as_mut_ptr(),
                        bytes.len(),
                        &raw mut required,
                    )
                }),
                0
            );
            let first = bytes;
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_information(
                        a,
                        endpoint.length,
                        association(),
                        bytes.as_mut_ptr(),
                        bytes.len(),
                        &raw mut required,
                    )
                }),
                0
            );
            assert_eq!(bytes, first);
            let wrong = OpenIec61850ArenaServerRcbAssociation {
                generation: 4,
                ..association()
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_information(
                        a,
                        endpoint.length,
                        wrong,
                        bytes.as_mut_ptr(),
                        bytes.len(),
                        &raw mut required,
                    )
                }),
                6
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_disconnect(a, endpoint.length, wrong)
                }),
                0
            );
            assert!(endpoint.state().information_bytes > 0);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_control_disconnect(a, endpoint.length, association())
                }),
                0
            );
            assert_eq!(endpoint.state().information_bytes, 0);
        }
        assert_eq!(runtime.check(ptr::null()), 0);
        endpoint.clear();
        runtime.clear();
    }
}
#[test]
fn native_control_scheduled_poll_uses_original_metadata_once_and_rejects_clock_regression() {
    let (mut runtime, mut endpoint) = fixture(3);
    let mut actuator = Actuator::default();
    let p = policy(&mut actuator);
    let command = request(3, b"Oper", 10, true);
    assert_eq!(endpoint.handle(&mut runtime, p, 1, &command).0, 0);
    assert_eq!(actuator.calls, 0);
    assert_eq!(endpoint.state().kind, 2);
    assert_eq!(endpoint.state().wake_at, 50);
    let a = endpoint.pointer();
    let model = runtime.model.as_mut_ptr().cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_poll(
                a,
                endpoint.length,
                model,
                runtime.model_length,
                p,
                49,
            )
        }),
        0
    );
    assert_eq!(actuator.calls, 0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_poll(
                a,
                endpoint.length,
                model,
                runtime.model_length,
                p,
                48,
            )
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_poll(
                a,
                endpoint.length,
                model,
                runtime.model_length,
                p,
                50,
            )
        }),
        0
    );
    assert_eq!(actuator.calls, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_poll(
                a,
                endpoint.length,
                model,
                runtime.model_length,
                p,
                51,
            )
        }),
        0
    );
    assert_eq!(actuator.calls, 1);
    endpoint.clear();
    runtime.clear();
}
#[test]
fn native_control_failure_output_and_alias_refusal_preserve_original_lifecycle() {
    let (mut runtime, mut endpoint) = fixture(3);
    let mut actuator = Actuator { calls: 0, cause: 7 };
    let p = policy(&mut actuator);
    let command = request(3, b"Oper", 11, false);
    let failed = endpoint.handle(&mut runtime, p, 1, &command);
    assert_eq!(failed.0, 6);
    assert_eq!((failed.1, failed.2), (999, 999));
    assert_eq!(actuator.calls, 1);
    assert!(endpoint.state().information_bytes > 0);
    let a = endpoint.pointer();
    let mut used = 999;
    let mut handled = 999;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_handle(
                a,
                endpoint.length,
                runtime.model.as_mut_ptr().cast(),
                runtime.model_length,
                p,
                2,
                span(&command),
                a.cast(),
                4096,
                &raw mut used,
                &raw mut handled,
            )
        }),
        1
    );
    assert_eq!((used, handled), (999, 999));
    assert!(endpoint.state().information_bytes > 0);
    assert_eq!(actuator.calls, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_control_state(
                a,
                endpoint.length,
                association(),
                runtime.model.as_mut_ptr().cast(),
            )
        }),
        1
    );
    endpoint.clear();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_control_deinit(a, endpoint.length) }),
        6
    );
    runtime.clear();
}
