//! Original caller-server ABI tests, sharing the counted allocator and protocol fixture.
use super::*;
use core::{ffi::c_void, ptr};
#[path = "control_plans.rs"]
mod control_plans;
#[path = "engineering.rs"]
mod engineering_api;
#[path = "group.rs"]
mod group_api;
#[path = "model.rs"]
mod model_api;
#[path = "native_seeds.rs"]
mod native_seeds;
#[path = "native_tcp.rs"]
mod native_tcp;
#[path = "obtain_file.rs"]
mod obtain_file;
#[path = "outbox.rs"]
mod outbox_api;
#[path = "rcb.rs"]
mod rcb_api;
#[path = "reports.rs"]
mod report_api;
fn config() -> OpenIec61850ArenaServerConfig {
    OpenIec61850ArenaServerConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 1000,
        policy: OpenIec61850ServerConfig {
            max_pdu_octets: 1024,
            local_detail_called: 1024,
            max_outstanding_calling: 4,
            max_outstanding_called: 4,
            max_nesting_level: 4,
            version: 1,
            has_local_detail_called: 1,
            has_max_nesting_level: 1,
            parameter_cbb_unused_bits: 0,
            services_supported_unused_bits: 0,
            reserved_0: [0; 4],
        },
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One allocation-counted connection verifies negotiated callback capacity, mutation refusal and terminal query preservation"
)]
fn arena_server_negotiated_peer_budget_reaches_callback_before_mutation() {
    check_callback_transmit_budget(false);
    check_callback_transmit_budget(true);
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the callback, transport and arena lifecycle together"
)]
fn check_callback_transmit_budget(queue_limited: bool) {
    struct Budget {
        capacity: usize,
        calls: usize,
        mutations: usize,
    }
    unsafe extern "C" fn handle(
        context: *mut c_void,
        request: *const u8,
        length: usize,
        output: *mut u8,
        capacity: usize,
        used: *mut usize,
    ) -> i32 {
        static TEXT: [u8; 32_768] = [b'x'; 32_768];
        let state = unsafe { &mut *context.cast::<Budget>() };
        state.calls += 1;
        state.capacity = capacity;
        let input = unsafe { core::slice::from_raw_parts(request, length) };
        let id = decode_confirmed_request(input).unwrap().invoke_id;
        let scratch = unsafe { core::slice::from_raw_parts_mut(output, capacity) };
        let oversized = &TEXT[..capacity.min(TEXT.len())];
        let reply = IdentifyResponse {
            vendor_name: oversized,
            model_name: b"m",
            revision: b"r",
        };
        let Ok(size) = encode_identify_response_into(id, reply, scratch) else {
            return 4;
        };
        state.mutations += 1;
        unsafe {
            used.write(size);
        }
        0
    }
    let mut configuration = config();
    let peer_limit = if queue_limited { 32_768_u32 } else { 128 };
    if queue_limited {
        configuration.maximum_pdu = peer_limit as usize;
        configuration.policy.max_pdu_octets = peer_limit as usize;
        configuration.policy.local_detail_called = peer_limit;
    }
    let (mut memory, length) = arena_with_config(configuration);
    let arena = memory.as_mut_ptr().cast();
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer =
        client_with_receive_detail(&mut storage, &mut upper, true, 100, 512, Some(peer_limit));
    let mut maximum = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_transmit_limit(arena, length, &raw mut maximum)
        }),
        6
    );
    assert_eq!(maximum, 99);
    connect_server(arena, length, &mut driver, &mut peer, true);
    let io_calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_transmit_limit(arena, length, &raw mut maximum)
        }),
        0
    );
    assert_eq!(maximum, peer_limit as usize);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_framed_transmit_limit(arena, length, &raw mut maximum)
        }),
        0
    );
    if queue_limited {
        assert!((128..peer_limit as usize).contains(&maximum));
    } else {
        assert_eq!(maximum, 128);
    }
    assert_eq!(driver.backend.calls, io_calls);
    peer.queue_identify::<Infallible>(7, 50).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(arena, length, &mut driver, 2);
    let mut budget = Budget {
        capacity: 0,
        calls: 0,
        mutations: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch(
                arena,
                length,
                1,
                Some(handle),
                ptr::from_mut(&mut budget).cast(),
            )
        }),
        8
    );
    assert_eq!(
        (budget.capacity, budget.calls, budget.mutations),
        (maximum, 1, 0)
    );
    let calls = driver.backend.calls;
    let io = OpenIec61850ArenaServerIo {
        context: ptr::from_mut(&mut driver).cast(),
        receive: Some(recv),
        transmit: Some(send),
    };
    let mut result = OpenIec61850ArenaServerEvent::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_poll(arena, length, io, 1, 0, &raw mut result)
        }),
        8
    );
    assert_eq!((result.failure_kind, result.handler_status), (5, 4));
    maximum = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_transmit_limit(arena, length, &raw mut maximum)
        }),
        8
    );
    assert_eq!(maximum, 99);
    assert_eq!(driver.backend.calls, calls);
    assert_eq!(driver.backend.tx, [] as [u8; 0]);
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(arena, length) },
        0
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One region verifies every rejected preflight leaves storage unchanged before successful initialization"
)]
fn arena_server_invalid_configuration_preserves_layout_and_region() {
    let mut required = OpenIec61850ArenaServerLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_server_layout(config(), &raw mut required) },
        0
    );
    let mut memory = vec![0u128; required.bytes.div_ceil(16)];
    let initial = memory.clone();
    let arena = memory.as_mut_ptr().cast::<c_void>();
    let mut invalid = [config(); 7];
    invalid[0].maximum_pdu = 255;
    invalid[1].maximum_packet = 65536;
    invalid[2].maximum_operations = 0;
    invalid[3].policy.max_outstanding_called = 5;
    invalid[4].policy.max_pdu_octets = 1025;
    invalid[5].policy.parameter_cbb_unused_bits = 8;
    invalid[6].policy.services_supported_unused_bits = 8;
    for policy in invalid {
        let mut layout = OpenIec61850ArenaServerLayout {
            bytes: 91,
            alignment: 93,
        };
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_layout(policy, &raw mut layout) }),
            1
        );
        assert_eq!((layout.bytes, layout.alignment), (91, 93));
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_init(
                    arena,
                    required.bytes,
                    policy,
                    span(&[0xff]),
                    span(&[0xff]),
                )
            }),
            1
        );
        assert_eq!(memory, initial);
    }
    for (pointer, length, capabilities) in [
        (arena, required.bytes - 1, span(&[0xff])),
        (
            unsafe { arena.byte_add(1) },
            required.bytes - 1,
            span(&[0xff]),
        ),
        (
            arena,
            required.bytes,
            OpenIec61850Bytes {
                data: arena.cast(),
                length: 1,
            },
        ),
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_init(
                    pointer,
                    length,
                    config(),
                    capabilities,
                    span(&[0xff]),
                )
            }),
            1
        );
        assert_eq!(memory, initial);
    }
    let mut padded = config();
    padded.policy.parameter_cbb_unused_bits = 1;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_init(
                arena,
                required.bytes,
                padded,
                span(&[0xff]),
                span(&[0xff]),
            )
        }),
        1
    );
    assert_eq!(memory, initial);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_init(
                arena,
                required.bytes,
                config(),
                span(&[0xff]),
                span(&[0xff]),
            )
        }),
        0
    );
    let mut driver = driver();
    let io = OpenIec61850ArenaServerIo {
        context: ptr::from_mut(&mut driver).cast(),
        receive: Some(recv),
        transmit: Some(send),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_poll(arena, required.bytes, io, 1, 0, arena.cast())
        }),
        1
    );
    assert_eq!(driver.backend.calls, 0);
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(arena, required.bytes) },
        0
    );
}
fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn arena() -> (Vec<u128>, usize) {
    arena_with_config(config())
}
fn arena_with_config(config: OpenIec61850ArenaServerConfig) -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaServerLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_layout(config, &raw mut layout) }),
        0
    );
    assert!(layout.alignment <= core::mem::align_of::<u128>());
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    let mut capabilities = [0xff];
    let status = no_alloc(|| unsafe {
        openiec61850_arena_server_init(
            memory.as_mut_ptr().cast(),
            layout.bytes,
            config,
            span(&capabilities),
            span(&capabilities),
        )
    });
    assert_eq!(status, 0);
    capabilities[0] = 0; // Init must not retain either external capability slice.
    assert_eq!(capabilities, [0]);
    (memory, layout.bytes)
}
struct Driver {
    backend: Backend,
    blocked: bool,
    receives: usize,
}
fn driver() -> Driver {
    Driver {
        backend: Backend {
            rx: Wire {
                chunk: 1,
                ..Default::default()
            },
            tx: Vec::with_capacity(32768),
            calls: 0,
            fail: false,
        },
        blocked: false,
        receives: 0,
    }
}
unsafe extern "C" fn recv(ctx: *mut c_void, out: *mut u8, n: usize) -> isize {
    let driver = unsafe { &mut *ctx.cast::<Driver>() };
    driver.receives += 1;
    unsafe { receive(ptr::from_mut(&mut driver.backend).cast(), out, n) }
}
unsafe extern "C" fn send(ctx: *mut c_void, bytes: *const u8, n: usize) -> isize {
    let driver = unsafe { &mut *ctx.cast::<Driver>() };
    if driver.blocked {
        driver.backend.calls += 1;
        return -1;
    }
    unsafe { transmit(ptr::from_mut(&mut driver.backend).cast(), bytes, n) }
}
fn poll(arena: *mut c_void, length: usize, driver: &mut Driver) -> OpenIec61850ArenaServerEvent {
    poll_at(arena, length, driver, 1)
}
fn poll_at(
    arena: *mut c_void,
    length: usize,
    driver: &mut Driver,
    now: u64,
) -> OpenIec61850ArenaServerEvent {
    let mut event = OpenIec61850ArenaServerEvent::default();
    let io = OpenIec61850ArenaServerIo {
        context: ptr::from_mut(driver).cast(),
        receive: Some(recv),
        transmit: Some(send),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_poll(arena, length, io, now, 0, &raw mut event)
        }),
        0
    );
    event
}
fn until(arena: *mut c_void, length: usize, driver: &mut Driver, kind: u32) {
    for _ in 0..10000 {
        if poll(arena, length, driver).kind == kind {
            return;
        }
    }
    panic!("bounded server event {kind}")
}
fn drain_server(arena: *mut c_void, length: usize, driver: &mut Driver) -> Wire {
    drain_server_at(arena, length, driver, 1)
}
fn drain_server_at(arena: *mut c_void, length: usize, driver: &mut Driver, now: u64) -> Wire {
    for _ in 0..10000 {
        if poll_at(arena, length, driver, now).transmit_idle != 0 && !driver.backend.tx.is_empty() {
            let wire = Wire {
                bytes: driver.backend.tx.clone(),
                chunk: 1,
                ..Default::default()
            };
            driver.backend.tx.clear();
            return wire;
        }
    }
    panic!("bounded server transmit")
}
fn connect_server(
    arena: *mut c_void,
    length: usize,
    driver: &mut Driver,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    accepted: bool,
) {
    peer.begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    driver.backend.rx = drain(peer, 1);
    let mut cc = drain_server(arena, length, driver);
    super::pump(peer, &mut cc);
    assert!(peer.process_next::<Infallible>(1).unwrap().is_none());
    driver.backend.rx = drain(peer, 1);
    until(arena, length, driver, 1);
    let mut required = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_copy_pending(
                arena,
                length,
                ptr::null_mut(),
                0,
                &raw mut required,
            )
        }),
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    let mut copied = [0; 1024];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_copy_pending(
                arena,
                length,
                copied.as_mut_ptr(),
                copied.len(),
                &raw mut required,
            )
        }),
        0
    );
    let request = openiec61850_acse::decode_associate_request_borrowed(
        &copied[..required],
        AcseLimits::default(),
    )
    .unwrap();
    assert!(request.authentication.is_some());
    let mut encoded = [0; 1024];
    let result = if accepted {
        AssociateResult::Accepted
    } else {
        AssociateResult::RejectedPermanent
    };
    let used =
        openiec61850_acse::encode_associate_response_into(&super::response(result), &mut encoded)
            .unwrap();
    let oid = [0x51, 1];
    let results = [OpenIec61850ArenaServerContextResult {
        result: 0,
        has_provider_reason: 0,
        provider_reason: 0,
        transfer_syntax: span(&oid),
    }; 2];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_associate(
                arena,
                length,
                1,
                span(&encoded[..used]),
                results.as_ptr(),
                results.len(),
                span(&[3, 4]),
                span(&[2]),
            )
        }),
        0
    );
    let mut wire = drain_server(arena, length, driver);
    let event = super::event(peer, &mut wire);
    assert_eq!(
        matches!(event, BorrowedMmsEvent::Associated { .. }),
        accepted
    );
    if let BorrowedMmsEvent::Associated { negotiated, .. } = event {
        assert_eq!(negotiated.negotiated_parameter_cbb.bytes, &[0xff]);
        assert_eq!(negotiated.services_supported_called.bytes, &[0xff]);
    } else {
        assert!(matches!(event, BorrowedMmsEvent::AssociationRejected(_)));
    }
}
#[derive(Default)]
struct Handler {
    calls: usize,
    fail: i32,
    wrong: bool,
    large: bool,
}
unsafe extern "C" fn identify(
    ctx: *mut c_void,
    input: *const u8,
    n: usize,
    output: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let handler = unsafe { &mut *ctx.cast::<Handler>() };
    handler.calls += 1;
    if handler.fail != 0 {
        return handler.fail;
    }
    let request =
        decode_identify_request(unsafe { core::slice::from_raw_parts(input, n) }).unwrap();
    let vendor = [b'x'; 850];
    let length = encode_identify_response_into(
        if handler.wrong { request + 1 } else { request },
        IdentifyResponse {
            vendor_name: if handler.large { &vendor } else { b"v" },
            model_name: b"m",
            revision: b"r",
        },
        unsafe { core::slice::from_raw_parts_mut(output, capacity) },
    )
    .unwrap();
    unsafe {
        used.write(length);
    }
    0
}
#[test]
fn arena_server_extended_peer_offer_is_explicit_bounded_and_idle_only() {
    for (enabled, exponent, accepted) in [
        (0, 13, false),
        (1, 12, true),
        (1, 13, true),
        (1, 14, false),
        (0, 7, true),
    ] {
        let (mut memory, length) = arena();
        let arena = memory.as_mut_ptr().cast();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_extended_peer_size_offers(arena, length, 2)
            }),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_extended_peer_size_offers(arena, length, enabled)
            }),
            0
        );
        let mut driver = driver();
        // Authored CR: local reference 1, two TSAPs and one size proposal.
        driver.backend.rx.bytes = vec![
            3, 0, 0, 22, 17, 0xe0, 0, 0, 0, 1, 0, 0xc0, 1, exponent, 0xc2, 2, 0, 1, 0xc1, 2, 0, 1,
        ];
        let io = OpenIec61850ArenaServerIo {
            context: ptr::from_mut(&mut driver).cast(),
            receive: Some(recv),
            transmit: Some(send),
        };
        let mut status = 0;
        let mut event = OpenIec61850ArenaServerEvent::default();
        for _ in 0..100 {
            status = no_alloc(|| unsafe {
                openiec61850_arena_server_poll(arena, length, io, 1, 0, &raw mut event)
            });
            if status != 0 || (event.transmit_idle != 0 && !driver.backend.tx.is_empty()) {
                break;
            }
        }
        if accepted {
            assert_eq!(status, 0);
            let (confirm, rest) =
                openiec61850_osi::decode_connection_packet(&driver.backend.tx).unwrap();
            assert_eq!(rest, [] as [u8; 0]);
            assert_eq!(
                confirm.parameter(0xc0).unwrap(),
                Some(&[exponent.min(8)][..])
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_extended_peer_size_offers(arena, length, 0)
                }),
                OPENIEC61850_STATUS_INVALID_STATE
            );
        } else {
            assert_eq!(status, 8);
            assert_eq!(event.failure_kind, 4);
            assert_eq!(driver.backend.tx, [] as [u8; 0]);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_extended_peer_size_offers(arena, length, 1)
                }),
                OPENIEC61850_STATUS_INVALID_STATE
            );
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_deinit(arena, length) }),
            0
        );
    }
}
#[test]
fn arena_server_full_fragmented_lifecycle_without_allocations() {
    let (mut memory, length) = arena();
    let arena = memory.as_mut_ptr().cast();
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    connect_server(arena, length, &mut driver, &mut peer, true);
    let mut handler = Handler::default();
    peer.queue_identify::<Infallible>(7, 50).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(arena, length, &mut driver, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch(
                arena,
                length,
                1,
                Some(identify),
                ptr::from_mut(&mut handler).cast(),
            )
        }),
        0
    );
    let mut wire = drain_server(arena, length, &mut driver);
    super::event(&mut peer, &mut wire);
    assert_eq!(
        peer.accept_received_identify_response::<Infallible>(1)
            .unwrap()
            .1
            .vendor_name,
        b"v"
    );
    assert_eq!(handler.calls, 1);
    peer.queue_conclude::<Infallible>().unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(arena, length, &mut driver, 3);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_conclude(arena, length, 1) }),
        0
    );
    assert_eq!(
        super::event(&mut peer, &mut drain_server(arena, length, &mut driver)),
        BorrowedMmsEvent::Concluded
    );
    for reason in [
        ReleaseResponseReason::NotFinished,
        ReleaseResponseReason::Normal,
    ] {
        peer.begin_release::<Infallible>(release_request()).unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(arena, length, &mut driver, 4);
        let mut bytes = [0; 128];
        let used =
            openiec61850_acse::encode_release_response_into(release_response(reason), &mut bytes)
                .unwrap();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_release(arena, length, 1, span(&bytes[..used]))
            }),
            0
        );
        let event = super::event(&mut peer, &mut drain_server(arena, length, &mut driver));
        if reason == ReleaseResponseReason::Normal {
            assert!(matches!(event, BorrowedMmsEvent::Released(_)));
        } else {
            assert!(matches!(event, BorrowedMmsEvent::ReleaseRefused(_)));
        }
    }
    let calls = driver.backend.calls;
    assert_eq!(poll(arena, length, &mut driver).phase, 7);
    assert_eq!(driver.backend.calls, calls);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(arena, length) }),
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(arena, length) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
}
#[test]
fn arena_server_callback_failures_are_terminal_and_preserve_original_status() {
    for (fail, wrong, kind) in [(42, false, 5), (0, true, 6)] {
        let (mut memory, length) = arena();
        let arena = memory.as_mut_ptr().cast();
        let mut driver = driver();
        let (mut storage, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut storage, &mut upper, true);
        connect_server(arena, length, &mut driver, &mut peer, true);
        peer.queue_identify::<Infallible>(7, 50).unwrap();
        driver.backend.rx = drain(&mut peer, 1);
        until(arena, length, &mut driver, 2);
        let mut handler = Handler {
            fail,
            wrong,
            ..Default::default()
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch(
                    arena,
                    length,
                    1,
                    Some(identify),
                    ptr::from_mut(&mut handler).cast(),
                )
            }),
            8
        );
        assert_eq!(handler.calls, 1);
        assert_eq!(
            unsafe {
                openiec61850_arena_server_dispatch(
                    arena,
                    length,
                    1,
                    Some(identify),
                    ptr::from_mut(&mut handler).cast(),
                )
            },
            8
        );
        let calls = driver.backend.calls;
        let mut out = OpenIec61850ArenaServerEvent::default();
        let io = OpenIec61850ArenaServerIo {
            context: ptr::from_mut(&mut driver).cast(),
            receive: Some(recv),
            transmit: Some(send),
        };
        assert_eq!(
            unsafe { openiec61850_arena_server_poll(arena, length, io, 1, 0, &raw mut out) },
            8
        );
        assert_eq!((out.failure_kind, out.handler_status), (kind, fail));
        assert_eq!(driver.backend.calls, calls);
        assert_eq!(handler.calls, 1);
        assert_eq!(
            unsafe { openiec61850_arena_server_deinit(arena, length) },
            0
        );
    }
}
#[test]
fn arena_server_deadline_cancel_and_layout_preflight_do_not_touch_io() {
    for (now, cancel, kind, status) in [(1000, 0, 1, 8), (1, 1, 3, 9)] {
        let (mut memory, length) = arena();
        let arena = memory.as_mut_ptr().cast();
        let mut driver = driver();
        let mut out = OpenIec61850ArenaServerEvent::default();
        let io = OpenIec61850ArenaServerIo {
            context: ptr::from_mut(&mut driver).cast(),
            receive: Some(recv),
            transmit: Some(send),
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_poll(arena, length, io, now, cancel, &raw mut out)
            }),
            status
        );
        assert_eq!(out.failure_kind, kind);
        assert_eq!(driver.backend.calls, 0);
        assert_eq!(
            unsafe { openiec61850_arena_server_deinit(arena, length) },
            0
        );
    }
}

#[test]
fn arena_server_saved_reply_drains_without_receiving_or_callback_replay() {
    let (mut memory, length) = arena();
    let arena = memory.as_mut_ptr().cast();
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client_with_tsdu_limit(&mut storage, &mut upper, true, 100, 1024);
    connect_server(arena, length, &mut driver, &mut peer, true);
    driver.blocked = true;
    for id in 1..=3 {
        peer.queue_identify::<Infallible>(id, 50).unwrap();
    }
    driver.backend.rx = drain(&mut peer, 1);
    let mut handler = Handler {
        large: true,
        ..Default::default()
    };
    let mut pressure = None;
    for id in 1..=3 {
        until(arena, length, &mut driver, 2);
        let status = no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch(
                arena,
                length,
                1,
                Some(identify),
                ptr::from_mut(&mut handler).cast(),
            )
        });
        if status == OPENIEC61850_STATUS_RESOURCE_LIMIT {
            pressure = Some(id);
            break;
        }
        assert_eq!(status, 0);
    }
    let completed = pressure.expect("bounded caller queue must refuse a reply");
    assert!(
        completed >= 2,
        "one complete reply must fit an empty declared queue"
    );
    assert_eq!(handler.calls, usize::try_from(completed).unwrap());
    let report = report_api::packet();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(
                arena,
                length,
                1,
                span(&report),
                report_api::limits(),
            )
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let receives = driver.receives;
    outbox_api::assert_saved_reply_refuses(arena, length);
    for _ in 0..3 {
        assert_eq!(poll(arena, length, &mut driver).saved_reply, 1);
    }
    assert_eq!(driver.receives, receives);
    assert_eq!(
        unsafe {
            openiec61850_arena_server_dispatch(
                arena,
                length,
                1,
                Some(identify),
                ptr::from_mut(&mut handler).cast(),
            )
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(handler.calls, usize::try_from(completed).unwrap());
    driver.blocked = false;
    let mut wire = drain_server(arena, length, &mut driver);
    assert_eq!(handler.calls, usize::try_from(completed).unwrap());
    for id in 1..=completed {
        let mut ready = false;
        for _ in 0..10000 {
            if matches!(
                peer.poll_next(&mut wire, context()).unwrap().event,
                Some(BorrowedMmsEvent::Data(_))
            ) {
                ready = true;
                break;
            }
        }
        assert!(ready);
        let (response_id, value) = peer
            .accept_received_identify_response::<Infallible>(1)
            .unwrap();
        assert_eq!(response_id, id);
        assert_eq!(value.vendor_name.len(), 850);
    }
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(arena, length) },
        0
    );
}
#[test]
fn arena_server_rejection_abort_and_clock_regression_have_explicit_lifecycles() {
    for accepted in [false, true] {
        let (mut memory, length) = arena();
        let arena = memory.as_mut_ptr().cast();
        let mut driver = driver();
        let (mut storage, mut upper) = (Storage::new(), Upper::new());
        let mut peer = client(&mut storage, &mut upper, true);
        connect_server(arena, length, &mut driver, &mut peer, accepted);
        if accepted {
            let mut encoded = [0; 128];
            let used = openiec61850_acse::encode_abort_into(abort(), &mut encoded).unwrap();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_server_abort(arena, length, 1, span(&encoded[..used]))
                }),
                0
            );
            assert!(matches!(
                super::event(&mut peer, &mut drain_server(arena, length, &mut driver)),
                BorrowedMmsEvent::Aborted(_)
            ));
        }
        let calls = driver.backend.calls;
        let event = poll(arena, length, &mut driver);
        assert_eq!(event.phase, if accepted { 8 } else { 9 });
        assert_eq!(driver.backend.calls, calls);
        assert_eq!(
            unsafe { openiec61850_arena_server_deinit(arena, length) },
            0
        );
    }
    let (mut memory, length) = arena();
    let arena = memory.as_mut_ptr().cast();
    let mut driver = driver();
    poll(arena, length, &mut driver);
    let calls = driver.backend.calls;
    let mut out = OpenIec61850ArenaServerEvent::default();
    let io = OpenIec61850ArenaServerIo {
        context: ptr::from_mut(&mut driver).cast(),
        receive: Some(recv),
        transmit: Some(send),
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_poll(arena, length, io, 0, 0, &raw mut out)
        }),
        8
    );
    assert_eq!(out.failure_kind, 2);
    assert_eq!(driver.backend.calls, calls);
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(arena, length) },
        0
    );
}
