//! Native client membership retains original typed operation/response owners.
use super::*;
use core::{ffi::c_void, mem};
fn config() -> OpenIec61850ArenaClientConfig {
    OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 1000,
    }
}
fn arena() -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_layout(config(), &raw mut layout) }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    let len = memory.len() * 16;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_init(memory.as_mut_ptr().cast(), len, config())
        }),
        0
    );
    (memory, len)
}
fn backend() -> Backend {
    Backend {
        rx: Wire {
            chunk: 1,
            ..Default::default()
        },
        tx: Vec::with_capacity(32768),
        calls: 0,
        fail: false,
    }
}
fn connect_client(
    a: *mut c_void,
    len: usize,
    b: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let mut cr = drain_client(a, len, b);
    pump(peer, &mut cr);
    assert!(peer.process_next::<Infallible>(1).unwrap().is_none());
    b.rx = drain(peer, 1);
    while b.rx.offset != b.rx.bytes.len() {
        poll(a, len, b);
    }
    let mut cp = drain_client(a, len, b);
    assert!(matches!(
        event(peer, &mut cp),
        BorrowedMmsEvent::AssociationRequested { .. }
    ));
    peer.respond::<Infallible>(
        None,
        None,
        BorrowedContextResults::from_slice(&results()),
        &response(AssociateResult::Accepted),
    )
    .unwrap();
    b.rx = drain(peer, 1);
    accept_peer(a, len, b, 1);
}
fn group_config() -> OpenIec61850ArenaClientGroupConfig {
    OpenIec61850ArenaClientGroupConfig {
        abi_version: 1,
        capacity: 2,
        maximum_connections: 2,
        maximum_handshakes: 2,
        maximum_buffered_octets: usize::MAX,
        deadline_ms: 500,
    }
}
fn group(config: OpenIec61850ArenaClientGroupConfig) -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_group_layout(config, &raw mut layout) }),
        0
    );
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_group_init(memory.as_mut_ptr().cast(), layout.bytes, config)
        }),
        0
    );
    (memory, layout.bytes)
}
fn member(a: *mut c_void, len: usize, b: *mut Backend) -> OpenIec61850ArenaClientGroupMember {
    OpenIec61850ArenaClientGroupMember {
        arena: a,
        length: len,
        io: OpenIec61850ArenaClientIo {
            context: b.cast(),
            receive: Some(receive),
            transmit: Some(transmit),
        },
        context_bytes: mem::size_of::<Backend>(),
        buffered_octets: len
            + mem::size_of::<Backend>()
            + unsafe { (*b).tx.capacity() + (*b).rx.bytes.capacity() },
    }
}
fn attach(
    g: *mut c_void,
    len: usize,
    m: OpenIec61850ArenaClientGroupMember,
) -> OpenIec61850ArenaClientGroupToken {
    let mut t = OpenIec61850ArenaClientGroupToken::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_group_attach(g, len, m, 1, &raw mut t)
        }),
        0
    );
    t
}
fn step(g: *mut c_void, len: usize) -> OpenIec61850ArenaClientGroupEvent {
    let mut e = OpenIec61850ArenaClientGroupEvent::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_group_poll(g, len, 1, 0, &raw mut e) }),
        0
    );
    e
}
fn info(g: *mut c_void, len: usize) -> OpenIec61850ArenaClientGroupInfo {
    let mut i = OpenIec61850ArenaClientGroupInfo::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_group_info(g, len, &raw mut i) }),
        0
    );
    i
}
fn detach(
    g: *mut c_void,
    len: usize,
    t: OpenIec61850ArenaClientGroupToken,
    mut m: OpenIec61850ArenaClientGroupMember,
) {
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_group_detach(g, len, t, &raw mut m) }),
        0
    );
}
fn answer(peer: &mut BorrowedMmsRunner<'_, '_>, b: &mut Backend, model: &[u8]) -> Wire {
    let mut wire = Wire {
        bytes: b.tx.clone(),
        offset: 0,
        chunk: 1,
    };
    b.tx.clear();
    assert!(matches!(event(peer, &mut wire), BorrowedMmsEvent::Data(_)));
    let mut handler = |request: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
        Ok(encode_identify_response_into(
            decode_confirmed_request(request).unwrap().invoke_id,
            IdentifyResponse {
                vendor_name: b"group",
                model_name: model,
                revision: b"1",
            },
            out,
        )
        .unwrap())
    };
    peer.dispatch_received_pdu::<Infallible, _>(&mut [0; 256], &mut handler)
        .unwrap();
    drain(peer, 1)
}
fn take(a: *mut c_void, len: usize, expected: &[u8]) {
    let mut identity = OpenIec61850ArenaIdentity::default();
    let mut bytes = [0xa5; 128];
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_take_identify(
                a,
                len,
                1,
                bytes.as_mut_ptr(),
                1,
                &raw mut identity,
            )
        }),
        5
    );
    assert_eq!(identity.invoke_id, 7);
    assert_eq!(bytes, [0xa5; 128]);
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_take_identify(
                a,
                len,
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut identity,
            )
        }),
        0
    );
    assert_eq!(identity.invoke_id, 7);
    assert_eq!(
        &bytes[identity.vendor_bytes..identity.vendor_bytes + identity.model_bytes],
        expected
    );
}
fn drain_group(g: *mut c_void, gl: usize, backend: *mut Backend) -> Wire {
    for _ in 0..10000 {
        let turn = step(g, gl);
        assert_eq!(turn.member_status, 0);
        if turn.event.transmit_idle != 0 {
            // The group callback has returned before this temporary borrow.
            let backend = unsafe { &mut *backend };
            let bytes = backend.tx.clone();
            backend.tx.clear();
            return Wire {
                bytes,
                offset: 0,
                chunk: 1,
            };
        }
    }
    panic!("bounded original client transmit");
}

#[test]
fn client_group_conclude_release_keep_original_lifecycle_and_return_closed_owners() {
    let (mut memory, len) = arena();
    let a = memory.as_mut_ptr().cast();
    let mut backend = backend();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = server_with_tsdu_limit(&mut storage, &mut upper, true, 1024);
    connect_client(a, len, &mut backend, &mut peer);
    let (mut group_memory, gl) = group(group_config());
    let g = group_memory.as_mut_ptr().cast();
    let backend = &raw mut backend;
    let member = member(a, len, backend);
    let token = attach(g, gl, member);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_close(a, len, 0) }),
        0
    );
    let mut wire = drain_group(g, gl, backend);
    assert_eq!(
        event(&mut peer, &mut wire),
        BorrowedMmsEvent::ConcludeRequested
    );
    peer.respond_conclude::<Infallible>().unwrap();
    unsafe { (*backend).rx = drain(&mut peer, 1) };
    let mut observed = false;
    for _ in 0..1000 {
        if step(g, gl).event.kind == 3 {
            observed = true;
            break;
        }
    }
    assert!(observed);
    assert_eq!(info(g, gl).eligible, 1);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_close(a, len, 1) }),
        0
    );
    let mut wire = drain_group(g, gl, backend);
    assert!(matches!(
        event(&mut peer, &mut wire),
        BorrowedMmsEvent::ReleaseRequested(_)
    ));
    peer.respond_release::<Infallible>(release_response(ReleaseResponseReason::Normal))
        .unwrap();
    unsafe { (*backend).rx = drain(&mut peer, 1) };
    let mut observed = false;
    for _ in 0..1000 {
        let turn = step(g, gl);
        if turn.event.kind == 4 {
            assert_eq!(turn.event.phase, 6);
            observed = true;
            break;
        }
    }
    assert!(observed);
    let usage = info(g, gl);
    assert_eq!((usage.connections, usage.eligible), (1, 0));
    let calls = unsafe { (*backend).calls };
    assert_eq!(step(g, gl).has_connection, 0);
    assert_eq!(unsafe { (*backend).calls }, calls);
    detach(g, gl, token, member);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_group_deinit(g, gl) }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_deinit(a, len) }),
        0
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Independent original client arenas retain the same invoke IDs, wrong/short replies, backpressure, isolated failures and explicit recovery"
)]
fn client_group_routes_original_correlations_and_never_revives_failed_owners() {
    let (mut memory1, len1) = arena();
    let a = memory1.as_mut_ptr().cast();
    let mut b1 = backend();
    let (mut memory2, len2) = arena();
    let b = memory2.as_mut_ptr().cast();
    let mut b2 = backend();
    let (mut s1, mut u1, mut s2, mut u2) =
        (Storage::new(), Upper::new(), Storage::new(), Upper::new());
    let mut peer1 = server_with_tsdu_limit(&mut s1, &mut u1, true, 1024);
    let mut peer2 = server_with_tsdu_limit(&mut s2, &mut u2, true, 1024);
    connect_client(a, len1, &mut b1, &mut peer1);
    connect_client(b, len2, &mut b2, &mut peer2);
    let (mut memory, gl) = group(group_config());
    let g = memory.as_mut_ptr().cast();
    let b1 = &raw mut b1;
    let m1 = member(a, len1, b1);
    let b2 = &raw mut b2;
    let m2 = member(b, len2, b2);
    let t1 = attach(g, gl, m1);
    let t2 = attach(g, gl, m2);
    assert_eq!((t1.slot, t2.slot), (0, 1));
    assert_eq!(info(g, gl).handshakes, 0);
    for (p, n) in [(a, len1), (b, len2)] {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_client_identify(p, n, 7, 90) }),
            0
        );
    }
    for turn in 0..600 {
        let e = step(g, gl);
        assert_eq!(e.token.slot, turn % 2);
        assert_eq!(e.member_status, 0);
    }
    unsafe { (*b1).rx = answer(&mut peer1, &mut *b1, b"first") };
    let correct = answer(&mut peer2, unsafe { &mut *b2 }, b"second");
    let mut wrong = [0; 128];
    let used = encode_identify_response_into(
        99,
        IdentifyResponse {
            vendor_name: b"group",
            model_name: b"wrong",
            revision: b"1",
        },
        &mut wrong,
    )
    .unwrap();
    peer2.queue_data::<Infallible>(&wrong[..used]).unwrap();
    unsafe { (*b2).rx = drain(&mut peer2, 1) };
    let mut pending = [false; 2];
    for _ in 0..2000 {
        let e = step(g, gl);
        assert_eq!(e.member_status, 0);
        if e.event.kind == 2 {
            pending[e.token.slot] = true;
        }
        if pending == [true, true] {
            break;
        }
    }
    assert_eq!(pending, [true, true]);
    let calls = (unsafe { (*b1).calls }, unsafe { (*b2).calls });
    for _ in 0..8 {
        step(g, gl);
    }
    assert_eq!((unsafe { (*b1).calls }, unsafe { (*b2).calls }), calls);
    let mut identity = OpenIec61850ArenaIdentity {
        invoke_id: 91,
        ..Default::default()
    };
    let mut out = [0; 128];
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_take_identify(
                b,
                len2,
                1,
                out.as_mut_ptr(),
                out.len(),
                &raw mut identity,
            )
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(identity.invoke_id, 91);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_discard_data(b, len2) }),
        0
    );
    unsafe { (*b2).rx = correct };
    for _ in 0..1000 {
        let e = step(g, gl);
        if e.token.slot == 1 && e.event.kind == 2 {
            break;
        }
    }
    take(a, len1, b"first");
    take(b, len2, b"second");
    for (p, n) in [(a, len1), (b, len2)] {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_client_identify(p, n, 8, 90) }),
            0
        );
    }
    unsafe { (*b2).fail = true };
    let mut failed = false;
    for _ in 0..2 {
        let e = step(g, gl);
        if e.token.slot == 1 {
            assert_eq!(e.member_status, 8);
            assert_eq!(e.event.terminal, 8);
            failed = true;
        }
    }
    assert!(failed);
    let calls = unsafe { (*b2).calls };
    for _ in 0..4 {
        assert_eq!(step(g, gl).token.slot, 0);
    }
    assert_eq!(unsafe { (*b2).calls }, calls);
    let counts = info(g, gl);
    assert_eq!((counts.connections, counts.eligible), (2, 1));
    detach(g, gl, t2, m2);
    let mut token = OpenIec61850ArenaClientGroupToken::default();
    unsafe { (*b2).fail = false };
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_group_attach(g, gl, m2, 1, &raw mut token)
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_deinit(b, len2) }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_init(b, len2, config()) }),
        0
    );
    let replacement = attach(g, gl, m2);
    assert_eq!(replacement.slot, t2.slot);
    assert!(replacement.generation > t2.generation);
    let mut copied = m2;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_group_member(g, gl, t2, &raw mut copied)
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_group_member(g, gl, replacement, &raw mut copied)
        }),
        0
    );
    assert_eq!(copied.arena, b);
    detach(g, gl, replacement, m2);
    detach(g, gl, t1, m1);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_group_deinit(g, gl) }),
        0
    );
    for (p, n) in [(a, len1), (b, len2)] {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_client_deinit(p, n) }),
            0
        );
    }
}

#[test]
fn client_group_preflight_and_admission_refuse_without_touching_other_owners() {
    let (mut first, len1) = arena();
    let a = first.as_mut_ptr().cast();
    let mut b1 = backend();
    let b1 = &raw mut b1;
    let m1 = member(a, len1, b1);
    let (mut second, len2) = arena();
    let b = second.as_mut_ptr().cast();
    let mut b2 = backend();
    let b2 = &raw mut b2;
    let m2 = member(b, len2, b2);
    let (mut memory, gl) = group(OpenIec61850ArenaClientGroupConfig {
        maximum_handshakes: 1,
        ..group_config()
    });
    let g = memory.as_mut_ptr().cast();
    let t1 = attach(g, gl, m1);
    let mut token = OpenIec61850ArenaClientGroupToken {
        generation: 91,
        ..Default::default()
    };
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_group_attach(g, gl, m2, 2, &raw mut token)
        }),
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(token.generation, 91);
    for candidate in [
        m1,
        OpenIec61850ArenaClientGroupMember {
            io: OpenIec61850ArenaClientIo {
                context: a,
                ..m2.io
            },
            ..m2
        },
        OpenIec61850ArenaClientGroupMember {
            buffered_octets: 1,
            ..m2
        },
    ] {
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_client_group_attach(g, gl, candidate, 1, &raw mut token)
            }),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_group_info(g, gl, a.cast()) }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_group_poll(g, gl, 1, 0, m1.io.context.cast())
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!((unsafe { (*b1).calls }, unsafe { (*b2).calls }), (0, 0));
    assert_eq!(info(g, gl).connections, 1);
    assert_eq!(step(g, gl).token.slot, 0);
    let calls = unsafe { (*b1).calls };
    let mut e = OpenIec61850ArenaClientGroupEvent::default();
    for now in [0, 1] {
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_client_group_poll(g, gl, now, 0, &raw mut e)
            }),
            8
        );
        assert_eq!((e.has_connection, e.failure_kind), (0, 2));
    }
    assert_eq!(unsafe { (*b1).calls }, calls);
    assert_eq!(unsafe { (*b2).calls }, 0);
    detach(g, gl, t1, m1);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_group_deinit(g, gl) }),
        0
    );
    for (p, n) in [(a, len1), (b, len2)] {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_client_deinit(p, n) }),
            0
        );
    }
}

#[test]
#[cfg(feature = "caller-server")]
fn client_and_server_group_storage_and_tokens_cannot_be_crossed() {
    let (mut client, cl) = group(group_config());
    let c = client.as_mut_ptr().cast();
    let sc = OpenIec61850ArenaServerGroupConfig {
        abi_version: 1,
        capacity: 2,
        maximum_connections: 2,
        maximum_handshakes: 2,
        maximum_buffered_octets: usize::MAX,
        deadline_ms: 500,
    };
    let mut layout = OpenIec61850ArenaServerLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_server_group_layout(sc, &raw mut layout) },
        0
    );
    let mut server = vec![0u128; layout.bytes.div_ceil(16)];
    let s = server.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_arena_server_group_init(s, layout.bytes, sc) },
        0
    );
    no_allocator(|| {
        let mut ci = OpenIec61850ArenaClientGroupInfo {
            connections: 91,
            ..Default::default()
        };
        let mut si = OpenIec61850ArenaServerGroupInfo {
            connections: 93,
            ..Default::default()
        };
        assert_eq!(
            unsafe { openiec61850_arena_client_group_info(s, layout.bytes, &raw mut ci) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(
            unsafe { openiec61850_arena_server_group_info(c, cl, &raw mut si) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!((ci.connections, si.connections), (91, 93));
        assert_eq!(
            unsafe { openiec61850_arena_server_group_init(c, cl, sc) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(
            unsafe { openiec61850_arena_client_group_init(s, layout.bytes, group_config()) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(unsafe { openiec61850_arena_client_group_deinit(c, cl) }, 0);
        assert_eq!(
            unsafe { openiec61850_arena_server_group_deinit(s, layout.bytes) },
            0
        );
    });
}
