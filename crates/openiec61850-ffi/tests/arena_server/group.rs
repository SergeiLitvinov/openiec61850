//! Native dynamic membership over original arenas; no parallel connection engine.
use super::*;
use core::mem;
#[path = "device.rs"]
mod device;
fn group_config() -> OpenIec61850ArenaServerGroupConfig {
    OpenIec61850ArenaServerGroupConfig {
        abi_version: 1,
        capacity: 2,
        maximum_connections: 2,
        maximum_handshakes: 2,
        maximum_buffered_octets: usize::MAX,
        deadline_ms: 500,
    }
}
fn group(config: OpenIec61850ArenaServerGroupConfig) -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaServerLayout::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_group_layout(config, &raw mut layout) }),
        0
    );
    assert!(layout.alignment <= mem::align_of::<u128>());
    let mut memory = vec![0u128; layout.bytes.div_ceil(16)];
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_init(memory.as_mut_ptr().cast(), layout.bytes, config)
        }),
        0
    );
    (memory, layout.bytes)
}
fn member(
    arena: *mut c_void,
    length: usize,
    driver: *mut Driver,
) -> OpenIec61850ArenaServerGroupMember {
    OpenIec61850ArenaServerGroupMember {
        arena,
        length,
        io: OpenIec61850ArenaServerIo {
            context: driver.cast(),
            receive: Some(recv),
            transmit: Some(send),
        },
        context_bytes: mem::size_of::<Driver>(),
        buffered_octets: length
            + mem::size_of::<Driver>()
            + unsafe { (*driver).backend.tx.capacity() + (*driver).backend.rx.bytes.capacity() },
    }
}
fn attach(
    group: *mut c_void,
    length: usize,
    member: OpenIec61850ArenaServerGroupMember,
) -> OpenIec61850ArenaServerGroupToken {
    let mut token = OpenIec61850ArenaServerGroupToken::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_attach(group, length, member, 1, &raw mut token)
        }),
        0
    );
    assert_eq!(token.owner, group.cast_const());
    assert_ne!(token.generation, 0);
    token
}
fn step(group: *mut c_void, length: usize) -> OpenIec61850ArenaServerGroupEvent {
    step_at(group, length, 1)
}
fn step_at(group: *mut c_void, length: usize, now: u64) -> OpenIec61850ArenaServerGroupEvent {
    let mut event = OpenIec61850ArenaServerGroupEvent::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_poll(group, length, now, 0, &raw mut event)
        }),
        0
    );
    event
}
fn info(group: *mut c_void, length: usize) -> OpenIec61850ArenaServerGroupInfo {
    let mut info = OpenIec61850ArenaServerGroupInfo::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_info(group, length, &raw mut info)
        }),
        0
    );
    info
}
fn detach(
    group: *mut c_void,
    length: usize,
    token: OpenIec61850ArenaServerGroupToken,
    mut original: OpenIec61850ArenaServerGroupMember,
) -> OpenIec61850ArenaServerGroupMember {
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_detach(group, length, token, &raw mut original)
        }),
        0
    );
    original
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Two original native associations retain independent DATA, replies, failure and incarnation-qualified recovery"
)]
fn native_group_fair_data_saved_decisions_failure_and_dynamic_slot_reuse() {
    let (mut first, len) = arena();
    let a = first.as_mut_ptr().cast();
    let (mut second, len2) = arena();
    let b = second.as_mut_ptr().cast();
    let (mut d1, mut d2) = (driver(), driver());
    let (mut s1, mut u1, mut s2, mut u2) =
        (Storage::new(), Upper::new(), Storage::new(), Upper::new());
    let mut peer1 = client(&mut s1, &mut u1, true);
    let mut peer2 = client(&mut s2, &mut u2, true);
    connect_server(a, len, &mut d1, &mut peer1, true);
    connect_server(b, len2, &mut d2, &mut peer2, true);
    let (mut memory, gl) = group(group_config());
    let g = memory.as_mut_ptr().cast();
    let first_driver = &raw mut d1;
    let second_driver = &raw mut d2;
    let m1 = member(a, len, first_driver);
    let m2 = member(b, len2, second_driver);
    let t1 = attach(g, gl, m1);
    let t2 = attach(g, gl, m2);
    assert_eq!((t1.slot, t2.slot), (0, 1));
    let observed = info(g, gl);
    assert_eq!(
        (observed.connections, observed.handshakes, observed.eligible),
        (2, 0, 2)
    );
    assert_eq!(
        observed.buffered_octets,
        m1.buffered_octets + m2.buffered_octets
    );
    peer1.queue_identify::<Infallible>(7, 50).unwrap();
    peer2.queue_identify::<Infallible>(7, 50).unwrap();
    unsafe { (*first_driver).backend.rx = drain(&mut peer1, 1) };
    unsafe { (*second_driver).backend.rx = drain(&mut peer2, 1) };
    let mut ready = [false; 2];
    for turn in 0..2000 {
        let event = step(g, gl);
        assert_eq!(event.token.slot, turn % 2);
        assert_eq!(event.member_status, 0);
        if event.event.kind == 2 {
            ready[event.token.slot] = true;
        }
        if ready == [true, true] {
            break;
        }
    }
    assert_eq!(ready, [true, true]);
    let receive_counts = (d1.receives, d2.receives);
    for _ in 0..8 {
        step(g, gl);
    }
    assert_eq!((d1.receives, d2.receives), receive_counts);
    let (mut h1, mut h2) = (Handler::default(), Handler::default());
    let mut resolved = m1;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_member(g, gl, t1, &raw mut resolved)
        }),
        0
    );
    assert_eq!(resolved.arena, a);
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_dispatch(
                resolved.arena,
                resolved.length,
                1,
                Some(identify),
                ptr::from_mut(&mut h1).cast(),
            )
        }),
        0
    );
    for _ in 0..2 {
        step(g, gl);
    }
    assert_eq!(d1.backend.tx.len(), 1);
    unsafe { (*first_driver).blocked = true };
    for _ in 0..8 {
        step(g, gl);
    }
    assert_eq!(h1.calls, 1);
    assert_eq!(d2.receives, receive_counts.1);
    let calls = (d1.backend.calls, d2.backend.calls);
    let mut expired = OpenIec61850ArenaServerGroupEvent::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_poll(g, gl, 500, 0, &raw mut expired)
        }),
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    assert_eq!((expired.has_connection, expired.failure_kind), (0, 1));
    assert_eq!((d1.backend.calls, d2.backend.calls), calls);
    let m1 = detach(g, gl, t1, m1);
    let m2 = detach(g, gl, t2, m2);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
        0
    );
    let (mut replacement_group, gl) = group(group_config());
    let g = replacement_group.as_mut_ptr().cast();
    let t1 = attach(g, gl, m1);
    let t2 = attach(g, gl, m2);
    unsafe { (*first_driver).blocked = false };
    for _ in 0..600 {
        step(g, gl);
    }
    let mut wire = Wire {
        bytes: unsafe { core::mem::take(&mut (*first_driver).backend.tx) },
        offset: 0,
        chunk: 1,
    };
    assert!(matches!(
        super::super::event(&mut peer1, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(wire.offset, wire.bytes.len());
    assert_eq!(
        peer1
            .accept_received_identify_response::<Infallible>(1)
            .unwrap()
            .0,
        7
    );
    assert_eq!(h1.calls, 1);
    h2.fail = 77;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_dispatch(
                b,
                len2,
                1,
                Some(identify),
                ptr::from_mut(&mut h2).cast(),
            )
        }),
        8
    );
    let mut failed = false;
    for _ in 0..2 {
        let event = step(g, gl);
        if event.token.slot == 1 {
            assert_eq!(event.member_status, 8);
            assert_eq!(event.event.handler_status, 77);
            failed = true;
        }
    }
    assert!(failed);
    let calls = d2.backend.calls;
    for _ in 0..4 {
        assert_eq!(step(g, gl).token.slot, 0);
    }
    assert_eq!(d2.backend.calls, calls);
    let observed = info(g, gl);
    assert_eq!((observed.connections, observed.eligible), (2, 1));
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let returned = detach(g, gl, t2, m2);
    assert_eq!(returned.arena, b);
    resolved.length = 47;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_member(g, gl, t2, &raw mut resolved)
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(resolved.length, 47);
    let mut token = OpenIec61850ArenaServerGroupToken::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_attach(g, gl, m2, 1, &raw mut token)
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(token.generation, 0);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_deinit(b, len2) }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_init(b, len2, config(), span(&[0xff]), span(&[0xff]))
        }),
        0
    );
    let replacement = attach(g, gl, m2);
    assert_eq!(replacement.slot, t2.slot);
    assert!(replacement.generation > t2.generation);
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_member(g, gl, t2, &raw mut resolved)
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let foreign = OpenIec61850ArenaServerGroupToken {
        owner: a.cast_const(),
        ..replacement
    };
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_member(g, gl, foreign, &raw mut resolved)
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    detach(g, gl, replacement, m2);
    detach(g, gl, t1, m1);
    assert_eq!(info(g, gl).connections, 0);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_deinit(a, len) }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_deinit(b, len2) }),
        0
    );
}

#[test]
fn group_transport_failure_after_reply_prefix_is_isolated() {
    let (mut first, len) = arena();
    let (mut second, len2) = arena();
    let (a, b) = (first.as_mut_ptr().cast(), second.as_mut_ptr().cast());
    let (mut d1, mut d2) = (driver(), driver());
    let (mut s1, mut u1, mut s2, mut u2) =
        (Storage::new(), Upper::new(), Storage::new(), Upper::new());
    let mut peer1 = client(&mut s1, &mut u1, true);
    let mut peer2 = client(&mut s2, &mut u2, true);
    connect_server(a, len, &mut d1, &mut peer1, true);
    connect_server(b, len2, &mut d2, &mut peer2, true);
    peer1.queue_identify::<Infallible>(7, 50).unwrap();
    peer2.queue_identify::<Infallible>(7, 50).unwrap();
    d1.backend.rx = drain(&mut peer1, 1);
    d2.backend.rx = drain(&mut peer2, 1);
    for (owner, size, driver) in [(a, len, &mut d1), (b, len2, &mut d2)] {
        until(owner, size, driver, 2);
    }
    let (mut memory, gl) = group(group_config());
    let g = memory.as_mut_ptr().cast();
    let first_driver = &raw mut d1;
    let (m1, m2) = (member(a, len, first_driver), member(b, len2, &raw mut d2));
    let (t1, t2) = (attach(g, gl, m1), attach(g, gl, m2));
    let (mut h1, mut h2) = (Handler::default(), Handler::default());
    for (owner, size, handler) in [(a, len, &mut h1), (b, len2, &mut h2)] {
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_dispatch(
                    owner,
                    size,
                    1,
                    Some(identify),
                    ptr::from_mut(handler).cast(),
                )
            }),
            0
        );
    }
    assert_eq!(step(g, gl).token.slot, t1.slot);
    assert_eq!(d1.backend.tx.len(), 1);
    unsafe { (*first_driver).backend.fail = true };
    assert_eq!(step(g, gl).token.slot, t2.slot);
    let failure = step(g, gl);
    assert_eq!(failure.token.slot, t1.slot);
    assert_eq!(failure.member_status, OPENIEC61850_STATUS_OPERATION_FAILED);
    assert_eq!((failure.event.failure_kind, failure.failure_kind), (4, 0));
    let calls = d1.backend.calls;
    unsafe { (*first_driver).backend.fail = false };
    for _ in 0..600 {
        assert_eq!(step(g, gl).token.slot, t2.slot);
    }
    assert_eq!(d1.backend.calls, calls);
    assert_eq!(d1.backend.tx.len(), 1);
    assert_eq!((h1.calls, h2.calls), (1, 1));
    let mut wire = Wire {
        bytes: mem::take(&mut d2.backend.tx),
        offset: 0,
        chunk: 1,
    };
    assert!(matches!(
        super::super::event(&mut peer2, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(wire.offset, wire.bytes.len());
    assert_eq!(
        peer2
            .accept_received_identify_response::<Infallible>(1)
            .unwrap()
            .0,
        7
    );
    detach(g, gl, t1, m1);
    detach(g, gl, t2, m2);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
        0
    );
    for (owner, size) in [(a, len), (b, len2)] {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_server_deinit(owner, size) }),
            0
        );
    }
}

#[test]
#[ignore = "Requires a separately built pinned upstream status client"]
fn pinned_upstream_group_transport_failure_isolated() {
    run_upstream_group(false);
}

#[test]
#[ignore = "Requires a separately built pinned upstream status client"]
fn pinned_upstream_group_deadline_resumes_reply() {
    run_upstream_group(true);
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the two loopback association lifecycles and their assertions together"
)]
fn run_upstream_group(resume_after_deadline: bool) {
    use super::native_tcp::{Io, Peer, associate};
    use std::{
        net::{Shutdown, TcpListener},
        process::Command,
        time::{Duration, Instant},
    };

    let executable = std::env::var_os("OPENIEC61850_GROUP_STATUS_PEER").unwrap();
    let start = Instant::now();
    let mut peers = Vec::with_capacity(2);
    let expected_first = if resume_after_deadline {
        "healthy"
    } else {
        "loss"
    };
    let mut drivers = [expected_first, "healthy"].map(|expected| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        peers.push(Peer(
            Command::new(&executable)
                .args([
                    listener.local_addr().unwrap().port().to_string(),
                    "identify".into(),
                    expected.into(),
                ])
                .spawn()
                .unwrap(),
        ));
        let socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(start.elapsed() < Duration::from_secs(5));
                    std::thread::yield_now();
                }
                Err(error) => panic!("{error}"),
            }
        };
        socket.set_nonblocking(true).unwrap();
        socket.set_nodelay(true).unwrap();
        Io {
            socket,
            fragmented: true,
            sends: 0,
            written: 0,
            eof: false,
        }
    });
    let devices = drivers.each_mut().map(device::bind);
    let members = devices.each_ref().map(|(_, binding)| binding.member);
    let limits = OpenIec61850ArenaServerGroupConfig {
        maximum_buffered_octets: members.iter().map(|m| m.buffered_octets).sum(),
        ..group_config()
    };
    let (mut memory, mut gl) = group(limits);
    let (mut replacement, replacement_len) = group(OpenIec61850ArenaServerGroupConfig {
        deadline_ms: 1000,
        ..limits
    });
    let mut g = memory.as_mut_ptr().cast();
    for member in members {
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_extended_peer_size_offers(member.arena, member.length, 1)
            }),
            0
        );
    }
    let mut tokens = members.map(|member| attach(g, gl, member));
    for (index, token) in tokens.iter().enumerate() {
        let owner = OpenIec61850ArenaServerRcbAssociation {
            id: index as u64,
            generation: 7,
        };
        if index == 1 {
            assert_eq!(
                unsafe {
                    openiec61850_arena_server_group_bind_association(
                        g,
                        gl,
                        *token,
                        OpenIec61850ArenaServerRcbAssociation {
                            id: 0,
                            generation: 8,
                        },
                    )
                },
                OPENIEC61850_STATUS_INVALID_STATE
            );
        }
        assert_eq!(
            unsafe { openiec61850_arena_server_group_bind_association(g, gl, *token, owner) },
            0
        );
    }
    assert_eq!(info(g, gl).buffered_octets, limits.maximum_buffered_octets);
    let mut now = 1;
    let mut handlers = [Handler::default(), Handler::default()];
    let mut prefix_start = None;
    let mut interrupted = false;
    let mut outcome_checked = false;
    let mut statuses = [None, None];
    while statuses.iter().any(Option::is_none) || !outcome_checked {
        assert!(start.elapsed() < Duration::from_secs(8));
        let event = step_at(g, gl, now);
        if event.has_connection != 0 {
            let index = event.token.slot;
            let member = members[index];
            if event.event.kind == 1 {
                associate(member.arena, member.length, now);
            } else if event.event.kind == 2 {
                assert_eq!(
                    no_allocator(|| unsafe {
                        openiec61850_arena_server_dispatch(
                            member.arena,
                            member.length,
                            now,
                            Some(identify),
                            ptr::from_mut(&mut handlers[index]).cast(),
                        )
                    }),
                    0
                );
                if index == 0 {
                    prefix_start = Some(drivers[0].written);
                }
            }
            if index == 0 && event.member_status != 0 && !outcome_checked {
                assert!(interrupted && !resume_after_deadline);
                assert_eq!((event.event.failure_kind, event.failure_kind), (4, 0));
                outcome_checked = true;
            }
        }
        if !interrupted && prefix_start.is_some_and(|before| drivers[0].written > before) {
            assert!(drivers[0].written - prefix_start.unwrap() <= 2);
            interrupted = true;
            if resume_after_deadline {
                now = 500;
                let writes = drivers.each_ref().map(|driver| driver.written);
                let mut expired = OpenIec61850ArenaServerGroupEvent::default();
                assert_eq!(
                    no_allocator(|| unsafe {
                        openiec61850_arena_server_group_poll(g, gl, now, 0, &raw mut expired)
                    }),
                    OPENIEC61850_STATUS_OPERATION_FAILED
                );
                assert_eq!((expired.has_connection, expired.failure_kind), (0, 1));
                assert_eq!(drivers.each_ref().map(|driver| driver.written), writes);
                for (token, member) in tokens.into_iter().zip(members) {
                    detach(g, gl, token, member);
                }
                assert_eq!(
                    no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
                    0
                );
                g = replacement.as_mut_ptr().cast();
                gl = replacement_len;
                for (member, token) in members.into_iter().zip(&mut tokens) {
                    assert_eq!(
                        no_allocator(|| unsafe {
                            openiec61850_arena_server_group_attach(g, gl, member, now, token)
                        }),
                        0
                    );
                }
                outcome_checked = true;
            } else {
                drivers[0].socket.shutdown(Shutdown::Both).unwrap();
            }
        }
        for (peer, status) in peers.iter_mut().zip(&mut statuses) {
            if status.is_none() {
                *status = peer.0.try_wait().unwrap();
            }
        }
        std::thread::yield_now();
    }
    assert!(statuses.into_iter().all(|status| status.unwrap().success()));
    assert_eq!(handlers.map(|handler| handler.calls), [1, 1]);
    for (token, member) in tokens.into_iter().zip(members) {
        detach(g, gl, token, member);
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_deinit(member.arena, member.length)
            }),
            0
        );
    }
    for (_, binding) in &devices {
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_model_deinit(binding.model, binding.model_bytes)
            }),
            0
        );
    }
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
        0
    );
}

#[test]
fn group_preflight_rejects_cross_owner_aliases_and_preserves_outputs_without_io() {
    let (mut first, len) = arena();
    let a = first.as_mut_ptr().cast();
    let mut d1 = driver();
    let m1 = member(a, len, &raw mut d1);
    let (mut second, len2) = arena();
    let b = second.as_mut_ptr().cast();
    let mut d2 = driver();
    let m2 = member(b, len2, &raw mut d2);
    let (mut memory, gl) = group(group_config());
    let g = memory.as_mut_ptr().cast();
    let token = attach(g, gl, m1);
    no_allocator(|| {
        let mut out = OpenIec61850ArenaServerGroupToken {
            generation: 91,
            ..Default::default()
        };
        let invalid = [
            m1,
            OpenIec61850ArenaServerGroupMember { arena: g, ..m2 },
            OpenIec61850ArenaServerGroupMember {
                io: OpenIec61850ArenaServerIo {
                    context: a,
                    ..m2.io
                },
                context_bytes: 1,
                ..m2
            },
            OpenIec61850ArenaServerGroupMember {
                context_bytes: 0,
                ..m2
            },
            OpenIec61850ArenaServerGroupMember {
                buffered_octets: 1,
                ..m2
            },
        ];
        for candidate in invalid {
            assert_eq!(
                unsafe {
                    openiec61850_arena_server_group_attach(g, gl, candidate, 1, &raw mut out)
                },
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(out.generation, 91);
        }
        assert_eq!(
            unsafe { openiec61850_arena_server_group_attach(g, gl, m2, 1, a.cast()) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { openiec61850_arena_server_group_poll(g, gl, 1, 0, m1.io.context.cast()) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { openiec61850_arena_server_group_info(g, gl, a.cast()) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            unsafe { openiec61850_arena_server_group_member(g, gl, token, g.cast()) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    });
    assert_eq!((d1.backend.calls, d2.backend.calls), (0, 0));
    assert_eq!(info(g, gl).connections, 1);
    let t2 = attach(g, gl, m2);
    detach(g, gl, t2, m2);
    detach(g, gl, token, m1);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
        0
    );
    for (p, n) in [(a, len), (b, len2)] {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_server_deinit(p, n) }),
            0
        );
    }
}

#[test]
fn native_dynamic_handshake_admission_and_sticky_group_cancel_preserve_owners() {
    let (mut first, len) = arena();
    let a = first.as_mut_ptr().cast();
    let mut d1 = driver();
    let (mut second, len2) = arena();
    let b = second.as_mut_ptr().cast();
    let mut d2 = driver();
    let cfg = OpenIec61850ArenaServerGroupConfig {
        maximum_handshakes: 1,
        ..group_config()
    };
    let (mut memory, gl) = group(cfg);
    let g = memory.as_mut_ptr().cast();
    let first_driver = &raw mut d1;
    let second_driver = &raw mut d2;
    let m1 = member(a, len, first_driver);
    let m2 = member(b, len2, second_driver);
    let t1 = attach(g, gl, m1);
    let mut out = OpenIec61850ArenaServerGroupToken::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_attach(g, gl, m2, 2, &raw mut out)
        }),
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(out.generation, 0);
    assert_eq!(info(g, gl).handshakes, 1);
    // Refused attachment did not observe time or stop an already admitted member.
    assert_eq!(step(g, gl).token.slot, 0);
    detach(g, gl, t1, m1);
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    connect_server(a, len, &mut d1, &mut peer, true);
    let t1 = attach(g, gl, m1);
    let t2 = attach(g, gl, m2);
    let observed = info(g, gl);
    assert_eq!((observed.connections, observed.handshakes), (2, 1));
    let calls = (d1.backend.calls, d2.backend.calls);
    let mut event = OpenIec61850ArenaServerGroupEvent::default();
    for cancelled in [1, 0] {
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_group_poll(g, gl, 1, cancelled, &raw mut event)
            }),
            9
        );
        assert_eq!((event.has_connection, event.failure_kind), (0, 3));
    }
    assert_eq!((d1.backend.calls, d2.backend.calls), calls);
    assert_eq!(info(g, gl).failure_kind, 3);
    detach(g, gl, t1, m1);
    detach(g, gl, t2, m2);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
        0
    );
    for (p, n) in [(a, len), (b, len2)] {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_server_deinit(p, n) }),
            0
        );
    }
}

#[test]
fn group_layout_deadline_clock_and_byte_overflow_are_atomic() {
    let mut out = OpenIec61850ArenaServerLayout {
        bytes: 91,
        alignment: 93,
    };
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_server_group_layout(
                OpenIec61850ArenaServerGroupConfig {
                    capacity: usize::MAX,
                    ..group_config()
                },
                &raw mut out,
            )
        }),
        1
    );
    assert_eq!((out.bytes, out.alignment), (91, 93));
    let (mut first, len) = arena();
    let a = first.as_mut_ptr().cast();
    let mut d1 = driver();
    let mut m1 = member(a, len, &raw mut d1);
    m1.buffered_octets = usize::MAX;
    let (mut second, len2) = arena();
    let b = second.as_mut_ptr().cast();
    let mut d2 = driver();
    let m2 = member(b, len2, &raw mut d2);
    for now in [500, 0] {
        let (mut memory, gl) = group(group_config());
        let g = memory.as_mut_ptr().cast();
        let t = attach(g, gl, m1);
        let mut token = OpenIec61850ArenaServerGroupToken::default();
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_group_attach(g, gl, m2, 1, &raw mut token)
            }),
            OPENIEC61850_STATUS_RESOURCE_LIMIT
        );
        assert_eq!(info(g, gl).connections, 1);
        let mut event = OpenIec61850ArenaServerGroupEvent::default();
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_server_group_poll(g, gl, now, 0, &raw mut event)
            }),
            8
        );
        assert_eq!(event.failure_kind, if now == 500 { 1 } else { 2 });
        assert_eq!(event.has_connection, 0);
        assert_eq!(d1.backend.calls, 0);
        detach(g, gl, t, m1);
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_server_group_deinit(g, gl) }),
            0
        );
    }
    for (p, n) in [(a, len), (b, len2)] {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_server_deinit(p, n) }),
            0
        );
    }
}
