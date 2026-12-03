//! Counted copied-region RCB lifecycle/configuration and original server dispatch.
#![allow(
    clippy::too_many_lines,
    reason = "Retain original opaque regions/association through rollback and saved-reply recovery"
)]
use super::*;
#[path = "brcb_history.rs"]
pub(in crate::server_arena) mod brcb_history_api;
#[path = "buffered.rs"]
mod buffered_api;
#[path = "snapshots.rs"]
pub(super) mod snapshots_api;
use openiec61850_mms::caller_ied::report::{
    CallerIedReportEncodeLimits, CallerIedReportHeader, ReportClass, encode_ied_report_into,
};
const OWNER: OpenIec61850ArenaServerRcbAssociation = OpenIec61850ArenaServerRcbAssociation {
    id: 7,
    generation: 1,
};
pub(super) fn rcb_config() -> OpenIec61850ArenaServerRcbConfig {
    OpenIec61850ArenaServerRcbConfig {
        class_: 1,
        members: 2,
        maximum_value_bytes: 128,
        maximum_attributes: 16,
        maximum_pdu: 1024,
        maximum_depth: 8,
        maximum_nodes: 64,
        buffer_time_ms: 1,
        integrity_period_ms: 10,
        trigger_options: 0x7c,
        options: [0x54, 0],
        sequence: 255,
        configuration_revision: 7,
    }
}
fn binding() -> OpenIec61850ArenaServerRcbBinding {
    OpenIec61850ArenaServerRcbBinding {
        domain: span(b"LD"),
        logical_node: span(b"LLN0"),
        name: span(b"r1"),
        report_id: span(b"report"),
        data_set: span(b"LD/set"),
    }
}
fn members() -> [OpenIec61850ArenaServerRcbMember; 2] {
    [
        OpenIec61850ArenaServerRcbMember {
            present: 1,
            reference: span(b"LD/a"),
        },
        OpenIec61850ArenaServerRcbMember {
            present: 1,
            reference: span(b"LD/b"),
        },
    ]
}
pub(super) fn rcb(c: OpenIec61850ArenaServerRcbConfig) -> (Vec<u128>, usize) {
    let mut layout = OpenIec61850ArenaServerRcbLayout::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_layout(c, &raw mut layout) }),
        0
    );
    let mut storage = vec![0; layout.bytes.div_ceil(16)];
    let mut domain = b"LD".to_vec();
    let mut report = b"report".to_vec();
    let mut reference = b"LD/a".to_vec();
    let b = OpenIec61850ArenaServerRcbBinding {
        domain: span(&domain),
        report_id: span(&report),
        ..binding()
    };
    let members = [
        OpenIec61850ArenaServerRcbMember {
            present: 1,
            reference: span(&reference),
        },
        members()[1],
    ];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_init(
                storage.as_mut_ptr().cast(),
                layout.bytes,
                c,
                b,
                members.as_ptr(),
                2,
            )
        }),
        0
    );
    domain.fill(0);
    report.fill(0);
    reference.fill(0);
    (storage, layout.bytes)
}
fn info(arena: *mut c_void, length: usize) -> OpenIec61850ArenaServerRcbState {
    let mut result = OpenIec61850ArenaServerRcbState::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_state(arena, length, &raw mut result) }),
        0
    );
    result
}
fn policy(permissions: u32) -> OpenIec61850ArenaServerRcbPolicy {
    OpenIec61850ArenaServerRcbPolicy {
        association: OWNER,
        permissions,
        has_error: 1,
        error_class: 7,
        error_value: 3,
    }
}
#[test]
fn native_rcb_layout_lifecycle_aliases_and_failed_init_allow_original_retry() {
    for mode in 0..7 {
        let mut c = rcb_config();
        match mode {
            0 => c.class_ = 3,
            1 => c.sequence = 256,
            2 => c.trigger_options = 0x80,
            3 => c.options = [0x80, 0],
            4 => c.maximum_attributes = 0,
            5 => c.members = 1025,
            _ => c.maximum_value_bytes = usize::MAX,
        }
        let mut output = OpenIec61850ArenaServerRcbLayout {
            bytes: 77,
            alignment: 55,
        };
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_layout(c, &raw mut output) }),
            1
        );
        assert_eq!((output.bytes, output.alignment), (77, 55));
    }
    let mut layout = OpenIec61850ArenaServerRcbLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_server_rcb_layout(rcb_config(), &raw mut layout) },
        0
    );
    let mut storage = vec![0u128; (layout.bytes + 64).div_ceil(16)];
    let arena = storage.as_mut_ptr().cast();
    let length = layout.bytes + 64;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_init(
                arena,
                layout.bytes - 1,
                rcb_config(),
                binding(),
                members().as_ptr(),
                2,
            )
        }),
        1
    );
    let aliased = OpenIec61850ArenaServerRcbBinding {
        domain: OpenIec61850Bytes {
            data: arena.cast::<u8>().wrapping_add(layout.bytes + 8),
            length: 2,
        },
        ..binding()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_init(
                arena,
                length,
                rcb_config(),
                aliased,
                members().as_ptr(),
                2,
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_init(
                arena,
                length,
                rcb_config(),
                binding(),
                members().as_ptr(),
                2,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_init(
                arena,
                length,
                rcb_config(),
                binding(),
                members().as_ptr(),
                2,
            )
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_state(arena, length, arena.cast()) }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(arena, length, OWNER, 0, arena.cast(), 1)
        }),
        1
    );
    assert_eq!(info(arena, length).sequence, 255);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(arena, length) }),
        0
    );
    let mut output = OpenIec61850ArenaServerRcbState {
        sequence: 77,
        ..Default::default()
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_state(arena, length, &raw mut output) }),
        6
    );
    assert_eq!(output.sequence, 77);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(arena, length) }),
        6
    );
}
#[test]
fn native_rcb_control_configuration_is_atomic_and_stale_disconnect_does_not_observe_time() {
    for class in [1, 2] {
        let c = OpenIec61850ArenaServerRcbConfig {
            class_: class,
            sequence: if class == 1 { 255 } else { 65535 },
            ..rcb_config()
        };
        let (mut storage, length) = rcb(c);
        let arena = storage.as_mut_ptr().cast();
        let invalid = [
            OpenIec61850ArenaServerRcbCommand { kind: 1, value: 1 },
            OpenIec61850ArenaServerRcbCommand {
                kind: 6,
                value: 0x80,
            },
        ];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    arena,
                    length,
                    OWNER,
                    1,
                    invalid.as_ptr(),
                    invalid.len(),
                )
            }),
            1
        );
        assert_eq!(info(arena, length).owner_present, 0);
        let invalid = [
            OpenIec61850ArenaServerRcbCommand { kind: 1, value: 1 },
            OpenIec61850ArenaServerRcbCommand { kind: 2, value: 1 },
            OpenIec61850ArenaServerRcbCommand { kind: 1, value: 0 },
        ];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    arena,
                    length,
                    OWNER,
                    1,
                    invalid.as_ptr(),
                    invalid.len(),
                )
            }),
            6
        );
        assert_eq!(
            (
                info(arena, length).owner_present,
                info(arena, length).enabled
            ),
            (0, 0)
        );
        let commands = [
            OpenIec61850ArenaServerRcbCommand { kind: 1, value: 1 },
            OpenIec61850ArenaServerRcbCommand { kind: 4, value: 5 },
            OpenIec61850ArenaServerRcbCommand { kind: 5, value: 20 },
            OpenIec61850ArenaServerRcbCommand {
                kind: 6,
                value: 0x6c,
            },
            OpenIec61850ArenaServerRcbCommand {
                kind: 7,
                value: 0x5400,
            },
            OpenIec61850ArenaServerRcbCommand { kind: 2, value: 1 },
            OpenIec61850ArenaServerRcbCommand { kind: 3, value: 1 },
        ];
        // Reference source was overwritten after init; configured data references remain valid.
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_control(
                    arena,
                    length,
                    OWNER,
                    1,
                    commands.as_ptr(),
                    commands.len(),
                )
            }),
            0
        );
        let state = info(arena, length);
        assert_eq!(
            (
                state.owner_present,
                state.owner_id,
                state.owner_generation,
                state.enabled
            ),
            (1, 7, 1, 1)
        );
        assert_eq!(
            (
                state.buffer_time_ms,
                state.integrity_period_ms,
                state.trigger_options,
                state.options
            ),
            (5, 20, 0x6c, [0x54, 0])
        );
        assert_eq!(
            (state.sequence, state.has_wake, state.wake_at),
            (c.sequence, 1, 1)
        );
        let old_generation = OpenIec61850ArenaServerRcbAssociation {
            generation: 2,
            ..OWNER
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_disconnect(arena, length, old_generation, u64::MAX)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_disconnect(arena, length, OWNER, 0)
            }),
            6
        );
        assert_eq!(info(arena, length).enabled, 1);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_rcb_disconnect(arena, length, OWNER, 2)
            }),
            0
        );
        assert_eq!(
            (
                info(arena, length).owner_present,
                info(arena, length).has_wake
            ),
            (0, 0)
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(arena, length) }),
            0
        );
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Keep both independent owners and the trusted original request/policy explicit"
)]
fn exchange(
    server: *mut c_void,
    server_length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    driver: &mut Driver,
    peer: &mut openiec61850_mms::runner::BorrowedMmsRunner<'_, '_>,
    encoded: &[u8],
    p: OpenIec61850ArenaServerRcbPolicy,
) -> Vec<u8> {
    peer.queue_data::<Infallible>(encoded).unwrap();
    driver.backend.rx = drain(peer, 1);
    until(server, server_length, driver, 2);
    let calls = driver.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_rcb(server, server_length, 1, rcb, rcb_length, p)
        }),
        0
    );
    assert_eq!(driver.backend.calls, calls);
    let mut wire = drain_server(server, server_length, driver);
    let BorrowedMmsEvent::Data(bytes) = super::super::event(peer, &mut wire) else {
        panic!()
    };
    bytes.to_vec()
}
#[test]
fn native_copied_rcb_read_and_protected_atomic_write_share_original_server() {
    let (mut connection, server_length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, rcb_length) = rcb(rcb_config());
    let rcb = storage.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, server_length, &mut driver, &mut peer, true);
    for invalid in [
        OpenIec61850ArenaServerRcbPolicy {
            permissions: 8,
            ..policy(7)
        },
        OpenIec61850ArenaServerRcbPolicy {
            error_class: 255,
            ..policy(7)
        },
        OpenIec61850ArenaServerRcbPolicy {
            has_error: 2,
            ..policy(7)
        },
    ] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_server_dispatch_rcb(
                    server,
                    server_length,
                    1,
                    rcb,
                    rcb_length,
                    invalid,
                )
            }),
            1
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_rcb(
                server,
                server_length,
                1,
                server,
                server_length,
                policy(7),
            )
        }),
        1
    );
    let names = [
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$RP$r1$RptID",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$RP$r1$SqNum",
        },
    ];
    let mut encoded = [0; 1024];
    let vars = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let n = encode_read_request_into(
        7,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: vars,
        },
        &mut encoded,
    )
    .unwrap();
    let denied = exchange(
        server,
        server_length,
        rcb,
        rcb_length,
        &mut driver,
        &mut peer,
        &encoded[..n],
        policy(0),
    );
    assert_eq!(decode_confirmed_error(&denied).unwrap().invoke_id, 7);
    let n = encode_read_request_into(
        8,
        BorrowedReadRequest {
            specification_with_result: true,
            variables: vars,
        },
        &mut encoded,
    )
    .unwrap();
    let reply = exchange(
        server,
        server_length,
        rcb,
        rcb_length,
        &mut driver,
        &mut peer,
        &encoded[..n],
        policy(1),
    );
    let (id, read) =
        decode_read_response_with_specification_borrowed(&reply, VariableAccessLimits::default())
            .unwrap();
    assert_eq!(id, 8);
    assert_eq!(read.variables, Some(vars));
    assert_eq!(
        read.results.iter().collect::<Vec<_>>(),
        [
            BorrowedAccessResult::Success(BorrowedData::VisibleString(b"report")),
            BorrowedAccessResult::Success(BorrowedData::Unsigned(255))
        ]
    );
    let names = [
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$RP$r1$Resv",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$RP$r1$BufTm",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$RP$r1$OptFlds",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$RP$r1$RptEna",
        },
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$RP$r1$GI",
        },
    ];
    let values = [
        BorrowedData::Boolean(true),
        BorrowedData::Unsigned(5),
        BorrowedData::BitString(openiec61850_mms::BitString {
            unused_bits: 6,
            bytes: &[0x50, 0],
        }),
        BorrowedData::Boolean(true),
        BorrowedData::Boolean(true),
    ];
    let write = BorrowedWriteRequest {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names)),
        values: BorrowedDataValues::from_slice(&values),
    };
    let n = encode_write_request_into(9, write, &mut encoded).unwrap();
    let denied = exchange(
        server,
        server_length,
        rcb,
        rcb_length,
        &mut driver,
        &mut peer,
        &encoded[..n],
        policy(3),
    );
    assert_eq!(decode_confirmed_error(&denied).unwrap().invoke_id, 9);
    assert_eq!(info(rcb, rcb_length).owner_present, 0);
    let n = encode_write_request_into(10, write, &mut encoded).unwrap();
    let reply = exchange(
        server,
        server_length,
        rcb,
        rcb_length,
        &mut driver,
        &mut peer,
        &encoded[..n],
        policy(7),
    );
    let (id, results) = decode_write_response_borrowed(&reply).unwrap();
    assert_eq!(id, 10);
    assert_eq!(results.len(), 5);
    let state = info(rcb, rcb_length);
    assert_eq!(
        (
            state.owner_id,
            state.enabled,
            state.buffer_time_ms,
            state.options,
            state.sequence
        ),
        (7, 1, 5, [0x50, 0], 255)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(rcb, rcb_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, server_length) }),
        0
    );
}
#[test]
fn native_rcb_saved_ack_retains_original_command_result_without_replay() {
    let (mut connection, server_length) = arena();
    let server = connection.as_mut_ptr().cast();
    let (mut storage, rcb_length) = rcb(rcb_config());
    let rcb = storage.as_mut_ptr().cast();
    let (mut lower, mut upper) = (Storage::new(), Upper::new());
    let mut peer = client(&mut lower, &mut upper, true);
    let mut driver = driver();
    connect_server(server, server_length, &mut driver, &mut peer, true);
    let mut names = [ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$RP$r1$GI",
    }; 12];
    names[0] = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$RP$r1$Resv",
    };
    names[1] = ObjectName::DomainSpecific {
        domain_id: b"LD",
        item_id: b"LLN0$RP$r1$RptEna",
    };
    let values = [BorrowedData::Boolean(true); 12];
    let mut encoded = [0; 1024];
    let n = encode_write_request_into(
        70,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&values),
        },
        &mut encoded,
    )
    .unwrap();
    let request = decode_confirmed_request(&encoded[..n]).unwrap();
    peer.queue_confirmed_request::<Infallible>(70, 50, request.service)
        .unwrap();
    driver.backend.rx = drain(&mut peer, 1);
    until(server, server_length, &mut driver, 2);
    driver.blocked = true;
    let mut encoded_filler = [0; 256];
    let filler = CallerIedReportHeader {
        report_id: "r",
        class: ReportClass::Unbuffered,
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
    let size = encode_ied_report_into(
        filler,
        &[],
        &mut [],
        CallerIedReportEncodeLimits::default(),
        &mut encoded_filler,
    )
    .unwrap();
    let packet = &encoded_filler[..size];
    let mut ack = [0; 128];
    let ack_size = encode_write_response_into(70, &[WriteResult::Success; 12], &mut ack).unwrap();
    assert!(ack_size > packet.len());
    let mut queued = 0;
    for _ in 0..64 {
        let result = no_alloc(|| unsafe {
            openiec61850_arena_server_queue_report(
                server,
                server_length,
                1,
                span(packet),
                report_api::limits(),
            )
        });
        if result != 0 {
            assert_eq!(result, OPENIEC61850_STATUS_INVALID_STATE);
            break;
        }
        queued += 1;
    }
    assert!(queued > 0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_rcb(
                server,
                server_length,
                1,
                rcb,
                rcb_length,
                policy(3),
            )
        }),
        4
    );
    assert_eq!(info(rcb, rcb_length).enabled, 1);
    assert_eq!(poll(server, server_length, &mut driver).saved_reply, 1);
    let commands = [
        OpenIec61850ArenaServerRcbCommand { kind: 2, value: 0 },
        OpenIec61850ArenaServerRcbCommand { kind: 1, value: 0 },
    ];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_rcb_control(rcb, rcb_length, OWNER, 1, commands.as_ptr(), 2)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_dispatch_rcb(
                server,
                server_length,
                1,
                rcb,
                rcb_length,
                policy(3),
            )
        }),
        6
    );
    assert_eq!(
        (
            info(rcb, rcb_length).owner_present,
            info(rcb, rcb_length).enabled
        ),
        (0, 0)
    );
    driver.blocked = false;
    let mut wire = drain_server(server, server_length, &mut driver);
    let mut seen = 0;
    let mut ack = false;
    for _ in 0..100_000 {
        if let Some(BorrowedMmsEvent::Data(data)) =
            peer.poll_next(&mut wire, context()).unwrap().event
        {
            if data[0] == 0xa3 {
                seen += 1;
            } else {
                let (id, results) = decode_write_response_borrowed(data).unwrap();
                assert_eq!(id, 70);
                assert_eq!(results.len(), 12);
                ack = true;
                break;
            }
        }
        if wire.offset == wire.bytes.len() {
            wire = drain_server(server, server_length, &mut driver);
        }
    }
    assert!(ack);
    assert_eq!(seen, queued);
    assert_eq!(info(rcb, rcb_length).owner_present, 0);
    assert_eq!(
        peer.accept_received_write_response::<Infallible>(
            1,
            Some(12),
            VariableAccessLimits::default()
        )
        .unwrap()
        .0,
        70
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_rcb_deinit(rcb, rcb_length) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_server_deinit(server, server_length) }),
        0
    );
}

#[path = "rcb_parent.rs"]
mod parent_api;
