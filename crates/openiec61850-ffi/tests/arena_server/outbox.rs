//! Counted native ownership, atomic batch and fair original-server delivery fixtures.
#![allow(
    clippy::too_many_lines,
    reason = "Original lifecycle fixtures retain the same regions through refusal and recovery"
)]
use super::*;
pub(super) fn queue_config(count: usize) -> OpenIec61850ArenaReportOutboxConfig {
    OpenIec61850ArenaReportOutboxConfig {
        maximum_reports: count,
        maximum_report_bytes: 256,
        maximum_total_bytes: count * 256,
        maximum_members: 1,
        maximum_fields: 16,
        maximum_depth: 8,
        maximum_nodes: 64,
        maximum_value_bytes: 128,
    }
}
pub(super) struct Memory {
    bytes: Vec<u128>,
    length: usize,
}
impl Memory {
    pub(super) fn region(&mut self) -> OpenIec61850ArenaReportOutboxRef {
        OpenIec61850ArenaReportOutboxRef {
            arena: self.bytes.as_mut_ptr().cast(),
            length: self.length,
        }
    }
}
pub(super) fn new_queue(
    config: OpenIec61850ArenaReportOutboxConfig,
    epoch: u64,
    serial: u64,
) -> Memory {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_outbox_layout(config, &raw mut layout) }),
        0
    );
    assert!(layout.alignment <= core::mem::align_of::<u128>());
    let mut memory = Memory {
        bytes: vec![0; layout.bytes.div_ceil(16)],
        length: layout.bytes,
    };
    let r = memory.region();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_init(r.arena, r.length, config, epoch, serial)
        }),
        0
    );
    memory
}
fn new_scheduler(count: usize) -> Memory {
    let mut layout = OpenIec61850ArenaReportOutboxLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_scheduler_layout(count, &raw mut layout) }),
        0
    );
    assert!(layout.alignment <= core::mem::align_of::<u128>());
    let mut memory = Memory {
        bytes: vec![0; layout.bytes.div_ceil(16)],
        length: layout.bytes,
    };
    let r = memory.region();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_scheduler_init(r.arena, r.length, count) }),
        0
    );
    memory
}
fn entry(bytes: &[u8], not_before: u64, deadline: u64) -> OpenIec61850ArenaReportOutboxInput {
    OpenIec61850ArenaReportOutboxInput {
        encoded: span(bytes),
        class_: 1,
        not_before,
        deadline,
    }
}
pub(super) fn enqueue(
    r: OpenIec61850ArenaReportOutboxRef,
    now: u64,
    entries: &[OpenIec61850ArenaReportOutboxInput],
) -> OpenIec61850ArenaReportOutboxBatch {
    let mut result = OpenIec61850ArenaReportOutboxBatch::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_enqueue(
                r.arena,
                r.length,
                now,
                entries.as_ptr(),
                entries.len(),
                &raw mut result,
            )
        }),
        0
    );
    result
}
pub(super) fn head(
    r: OpenIec61850ArenaReportOutboxRef,
) -> (OpenIec61850ArenaReportOutboxHead, Vec<u8>) {
    let mut info = OpenIec61850ArenaReportOutboxHead::default();
    let mut bytes = [0xa5; 256];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_copy_head(
                r.arena,
                r.length,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut info,
            )
        }),
        0
    );
    assert!(bytes[info.required..].iter().all(|b| *b == 0xa5));
    (info, bytes[..info.required].to_vec())
}
pub(super) fn retire(r: OpenIec61850ArenaReportOutboxRef, token: OpenIec61850ArenaReportToken) {
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_outbox_retire(r.arena, r.length, token) }),
        0
    );
}
pub(super) fn deinit_queue(r: OpenIec61850ArenaReportOutboxRef) {
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_outbox_deinit(r.arena, r.length) }),
        0
    );
}

#[test]
fn native_batch_copy_late_refusal_alias_and_serial_identity() {
    let mut memory = new_queue(queue_config(3), 7, 1);
    let r = memory.region();
    let mut original = report_api::packet();
    let first = enqueue(r, 1, &[entry(&original, 1, 100)]);
    let mut result = OpenIec61850ArenaReportOutboxBatch {
        reports: 99,
        ..Default::default()
    };
    let malformed = [entry(&original, 1, 100), entry(&[0], 1, 100)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_enqueue(
                r.arena,
                r.length,
                90,
                malformed.as_ptr(),
                2,
                &raw mut result,
            )
        }),
        3
    );
    assert_eq!(result.reports, 99);
    let bad_class = [OpenIec61850ArenaReportOutboxInput {
        class_: 0,
        ..entry(&original, 1, 100)
    }];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_enqueue(
                r.arena,
                r.length,
                1,
                bad_class.as_ptr(),
                1,
                &raw mut result,
            )
        }),
        1
    );
    let null_empty = [OpenIec61850ArenaReportOutboxInput {
        encoded: OpenIec61850Bytes {
            data: ptr::null(),
            length: 0,
        },
        ..entry(&original, 1, 100)
    }];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_enqueue(
                r.arena,
                r.length,
                90,
                null_empty.as_ptr(),
                1,
                &raw mut result,
            )
        }),
        3
    );
    let aliased = [OpenIec61850ArenaReportOutboxInput {
        encoded: OpenIec61850Bytes {
            data: r.arena.cast(),
            length: 1,
        },
        ..entry(&original, 1, 100)
    }];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_enqueue(
                r.arena,
                r.length,
                1,
                aliased.as_ptr(),
                1,
                &raw mut result,
            )
        }),
        1
    );
    let valid = [entry(&original, 1, 100); 2];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_enqueue(
                r.arena,
                r.length,
                1,
                valid.as_ptr(),
                2,
                r.arena.cast(),
            )
        }),
        1
    );
    let second = enqueue(r, 1, &valid);
    assert_eq!((second.first.serial, second.last.serial), (2, 3));
    let expected = original.clone();
    original.fill(0);
    let (info, bytes) = head(r);
    assert_eq!(bytes, expected);
    assert_eq!(
        (info.token, info.reports, info.bytes),
        (first.first, 3, expected.len() * 3)
    );
    let mut short = [0xa5; 2];
    let mut query = OpenIec61850ArenaReportOutboxHead::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_copy_head(
                r.arena,
                r.length,
                short.as_mut_ptr(),
                short.len(),
                &raw mut query,
            )
        }),
        5
    );
    assert_eq!(short, [0xa5; 2]);
    assert_eq!(query.required, expected.len());
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_retire(
                r.arena,
                r.length,
                OpenIec61850ArenaReportToken {
                    epoch: 8,
                    ..first.first
                },
            )
        }),
        6
    );
    for token in [first.first, second.first, second.last] {
        retire(r, token);
    }
    assert_eq!(head(r).0.present, 0);
    deinit_queue(r);
    assert_eq!(
        unsafe { openiec61850_arena_report_outbox_deinit(r.arena, r.length) },
        6
    );
}

#[test]
fn native_layout_init_and_whole_batch_capacity_boundaries() {
    let good = queue_config(2);
    let mut layout = OpenIec61850ArenaReportOutboxLayout {
        bytes: 99,
        alignment: 99,
    };
    for bad in [
        OpenIec61850ArenaReportOutboxConfig {
            maximum_reports: 0,
            ..good
        },
        OpenIec61850ArenaReportOutboxConfig {
            maximum_total_bytes: 513,
            ..good
        },
        OpenIec61850ArenaReportOutboxConfig {
            maximum_depth: 0,
            ..good
        },
        OpenIec61850ArenaReportOutboxConfig {
            maximum_reports: usize::MAX,
            ..good
        },
    ] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_report_outbox_layout(bad, &raw mut layout) }),
            1
        );
        assert_eq!((layout.bytes, layout.alignment), (99, 99));
    }
    assert_eq!(
        unsafe { openiec61850_arena_report_outbox_layout(good, &raw mut layout) },
        0
    );
    let mut bytes = vec![0u128; layout.bytes.div_ceil(16)];
    let arena = bytes.as_mut_ptr().cast::<c_void>();
    for (base, extent, serial) in [
        (arena, layout.bytes - 1, 1),
        (unsafe { arena.byte_add(1) }, layout.bytes - 1, 1),
        (arena, layout.bytes, 0),
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_outbox_init(base, extent, good, 1, serial)
            }),
            1
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_init(arena, layout.bytes, good, 1, u64::MAX)
        }),
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_report_outbox_init(arena, layout.bytes, good, 1, 1) },
        6
    );
    let r = OpenIec61850ArenaReportOutboxRef {
        arena,
        length: layout.bytes,
    };
    let packet = report_api::packet();
    let entries = [entry(&packet, 1, 100); 2];
    let mut receipt = OpenIec61850ArenaReportOutboxBatch {
        reports: 99,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_outbox_enqueue(
                arena,
                layout.bytes,
                1,
                entries.as_ptr(),
                2,
                &raw mut receipt,
            )
        }),
        4
    );
    assert_eq!(receipt.reports, 99);
    assert_eq!(head(r).0.present, 0);
    let receipt = enqueue(r, 1, &entries[..1]);
    assert_eq!(receipt.first.serial, u64::MAX);
    retire(r, receipt.first);
    deinit_queue(r);
    for config in [
        OpenIec61850ArenaReportOutboxConfig {
            maximum_total_bytes: packet.len(),
            ..queue_config(2)
        },
        OpenIec61850ArenaReportOutboxConfig {
            maximum_report_bytes: packet.len() - 1,
            maximum_total_bytes: 2 * (packet.len() - 1),
            ..queue_config(2)
        },
        queue_config(1),
    ] {
        let mut memory = new_queue(config, 2, 1);
        let r = memory.region();
        let mut receipt = OpenIec61850ArenaReportOutboxBatch::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_outbox_enqueue(
                    r.arena,
                    r.length,
                    1,
                    entries.as_ptr(),
                    2,
                    &raw mut receipt,
                )
            }),
            4
        );
        assert_eq!(head(r).0.present, 0);
        deinit_queue(r);
    }
}

pub(super) fn assert_saved_reply_refuses(arena: *mut c_void, length: usize) {
    let mut queue = new_queue(queue_config(1), 7, 1);
    let q = queue.region();
    let packet = report_api::packet();
    let receipt = enqueue(q, 1, &[entry(&packet, 1, 100)]);
    let mut scheduler = new_scheduler(1);
    let s = scheduler.region();
    let mut result = OpenIec61850ArenaReportSchedule {
        kind: 99,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                s.arena,
                s.length,
                arena,
                length,
                1,
                &raw const q,
                1,
                &raw mut result,
            )
        }),
        6
    );
    assert_eq!(result.kind, 99);
    assert_eq!(head(q).0.token, receipt.first);
    deinit_queue(q);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_scheduler_deinit(s.arena, s.length) }),
        0
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Same original connection retains Identify while native queues interleave ready, expired and future heads"
)]
fn native_scheduler_fair_delivery_retained_expiry_and_original_invocation() {
    let (mut memory, length) = arena();
    let arena = memory.as_mut_ptr().cast();
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    connect_server(arena, length, &mut driver, &mut peer, true);
    peer.queue_identify::<Infallible>(7, 50).unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(arena, length, &mut driver, 2);
    let (mut a, mut b, mut c, mut scheduler) = (
        new_queue(queue_config(2), 10, 1),
        new_queue(queue_config(1), 11, 1),
        new_queue(queue_config(1), 12, 1),
        new_scheduler(3),
    );
    let (qa, qb, qc, s) = (a.region(), b.region(), c.region(), scheduler.region());
    let packet = report_api::packet();
    let aa = enqueue(qa, 0, &[entry(&packet, 0, 100); 2]);
    let bb = enqueue(qb, 0, &[entry(&packet, 0, 100)]);
    let cc = enqueue(qc, 0, &[entry(&packet, 0, 1)]);
    let queues = [qa, qb, qc];
    let mut result = OpenIec61850ArenaReportSchedule::default();
    for (kind, stream, token) in [
        (1, 0, aa.first),
        (1, 1, bb.first),
        (2, 2, cc.first),
        (1, 0, aa.last),
        (2, 2, cc.first),
    ] {
        let calls = driver.backend.calls;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_scheduler_step(
                    s.arena,
                    s.length,
                    arena,
                    length,
                    1,
                    queues.as_ptr(),
                    queues.len(),
                    &raw mut result,
                )
            }),
            0
        );
        assert_eq!(
            (result.kind, result.stream, result.token),
            (kind, stream, token)
        );
        assert_eq!(driver.backend.calls, calls);
        if kind == 1 {
            let mut wire = drain_server(arena, length, &mut driver);
            let BorrowedMmsEvent::Data(data) = super::super::event(&mut peer, &mut wire) else {
                panic!()
            };
            assert_eq!(data, packet);
        } else {
            assert_eq!(result.deadline, 1);
            assert_eq!(head(qc).1, packet);
        }
    }
    retire(qc, cc.first);
    let future = enqueue(qb, 1, &[entry(&packet, 10, 100)]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                s.arena,
                s.length,
                arena,
                length,
                1,
                queues.as_ptr(),
                queues.len(),
                &raw mut result,
            )
        }),
        0
    );
    assert_eq!((result.kind, result.has_wake, result.wake_at), (0, 1, 10));
    retire(qb, future.first);
    let mut handler = Handler::default();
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
    assert_eq!(handler.calls, 1);
    let mut wire = drain_server(arena, length, &mut driver);
    assert!(matches!(
        super::super::event(&mut peer, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        peer.accept_received_identify_response::<Infallible>(1)
            .unwrap()
            .0,
        7
    );
    for q in queues {
        deinit_queue(q);
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_scheduler_deinit(s.arena, s.length) }),
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(arena, length) },
        0
    );
}

#[test]
fn native_scheduler_regions_bounds_inactive_and_terminal_preserve_packets() {
    let (mut server_memory, server_length) = arena();
    let server = server_memory.as_mut_ptr().cast();
    let (mut qmemory, mut smemory) = (new_queue(queue_config(2), 7, 1), new_scheduler(2));
    let (q, s) = (qmemory.region(), smemory.region());
    let packet = report_api::packet();
    let receipt = enqueue(q, 0, &[entry(&packet, 0, 2000)]);
    let mut out = OpenIec61850ArenaReportSchedule {
        kind: 99,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                s.arena,
                s.length,
                server,
                server_length,
                1,
                &raw const q,
                1,
                &raw mut out,
            )
        }),
        6
    );
    assert_eq!(out.kind, 99);
    for aliases in [
        [q, q],
        [
            q,
            OpenIec61850ArenaReportOutboxRef {
                arena: server,
                length: server_length,
            },
        ],
        [q, s],
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_scheduler_step(
                    s.arena,
                    s.length,
                    server,
                    server_length,
                    1,
                    aliases.as_ptr(),
                    2,
                    &raw mut out,
                )
            }),
            1
        );
        assert_eq!(out.kind, 99);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                s.arena,
                s.length,
                server,
                server_length,
                1,
                &raw const q,
                1,
                q.arena.cast(),
            )
        }),
        1
    );
    assert_eq!(
        unsafe { openiec61850_arena_report_scheduler_init(s.arena, s.length, 2) },
        6
    );
    let mut invalid = OpenIec61850ArenaReportOutboxLayout {
        bytes: 99,
        alignment: 99,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_scheduler_layout(0, &raw mut invalid) }),
        1
    );
    assert_eq!((invalid.bytes, invalid.alignment), (99, 99));
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut storage, &mut upper, true);
    connect_server(server, server_length, &mut driver, &mut peer, true);
    let calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                s.arena,
                s.length,
                server,
                server_length,
                1000,
                &raw const q,
                1,
                &raw mut out,
            )
        }),
        8
    );
    assert_eq!(out.kind, 99);
    assert_eq!(driver.backend.calls, calls);
    assert_eq!(head(q).0.token, receipt.first);
    assert_eq!(head(q).1, packet);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                s.arena,
                s.length,
                server,
                server_length,
                1,
                &raw const q,
                1,
                &raw mut out,
            )
        }),
        8
    );
    deinit_queue(q);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_scheduler_deinit(s.arena, s.length) }),
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_report_scheduler_deinit(s.arena, s.length) },
        6
    );
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(server, server_length) },
        0
    );
}

#[test]
fn native_scheduler_negotiated_refusal_yields_to_another_original_queue() {
    let (mut memory, length) = arena();
    let server = memory.as_mut_ptr().cast();
    let mut driver = driver();
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client_with_receive_detail(&mut storage, &mut upper, true, 100, 512, Some(64));
    connect_server(server, length, &mut driver, &mut peer, true);
    let mut a = new_queue(
        OpenIec61850ArenaReportOutboxConfig {
            maximum_value_bytes: 256,
            ..queue_config(1)
        },
        10,
        1,
    );
    let mut b = new_queue(queue_config(1), 11, 1);
    let mut scheduler = new_scheduler(2);
    let (qa, qb, s) = (a.region(), b.region(), scheduler.region());
    let header = openiec61850_mms::caller_ied::report::CallerIedReportHeader {
        report_id: &"r".repeat(100),
        class: openiec61850_mms::caller_ied::report::ReportClass::Unbuffered,
        options: [0, 0],
        sequence: None,
        timestamp: None,
        data_set: None,
        buffer_overflow: None,
        entry_id: None,
        configuration_revision: None,
        subsequence: None,
        more_segments: false,
        member_count: 0,
    };
    let mut large = [0; 256];
    let used = openiec61850_mms::caller_ied::report::encode_ied_report_into(
        header,
        &[],
        &mut [],
        openiec61850_mms::caller_ied::report::CallerIedReportEncodeLimits::default(),
        &mut large,
    )
    .unwrap();
    let large_token = enqueue(qa, 1, &[entry(&large[..used], 1, 100)]).first;
    let packet = report_api::packet();
    let small = enqueue(qb, 1, &[entry(&packet, 1, 100)]).first;
    let queues = [qa, qb];
    let mut out = OpenIec61850ArenaReportSchedule::default();
    let calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                s.arena,
                s.length,
                server,
                length,
                1,
                queues.as_ptr(),
                2,
                &raw mut out,
            )
        }),
        4
    );
    assert_eq!((out.kind, out.stream, out.token), (3, 0, large_token));
    assert_eq!(driver.backend.calls, calls);
    let backpressure = (0..1024).any(|_| {
        let status = no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(
                server,
                length,
                1,
                span(&packet),
                report_api::limits(),
            )
        });
        assert!(matches!(status, 0 | OPENIEC61850_STATUS_INVALID_STATE));
        status != 0
    });
    assert!(backpressure);
    let mut step = || {
        no_alloc(|| unsafe {
            openiec61850_arena_report_scheduler_step(
                s.arena,
                s.length,
                server,
                length,
                1,
                queues.as_ptr(),
                2,
                &raw mut out,
            )
        })
    };
    assert_eq!(step(), OPENIEC61850_STATUS_INVALID_STATE);
    assert_eq!(head(qb).0.token, small);
    assert_eq!(head(qb).1, packet);
    assert_ne!(
        drain_server(server, length, &mut driver).bytes,
        [] as [u8; 0]
    );
    assert_eq!(step(), OPENIEC61850_STATUS_RESOURCE_LIMIT);
    assert_eq!(step(), 0);
    assert_eq!((out.kind, out.stream, out.token), (1, 1, small));
    let mut wire = drain_server(server, length, &mut driver);
    assert!(
        matches!(super::super::event(&mut peer, &mut wire), BorrowedMmsEvent::Data(data) if data == packet)
    );
    assert_eq!(head(qa).0.token, large_token);
    assert_eq!(head(qa).1, large[..used]);
    for q in queues {
        deinit_queue(q);
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_report_scheduler_deinit(s.arena, s.length) }),
        0
    );
    assert_eq!(
        unsafe { openiec61850_arena_server_deinit(server, length) },
        0
    );
}
