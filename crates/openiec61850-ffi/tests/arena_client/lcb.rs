//! Real fragmented association, typed LCB wire checks and allocation-counted native recovery.
use super::*;
fn text(bytes: &[u8]) -> OpenIec61850ArenaIdentifier {
    OpenIec61850ArenaIdentifier {
        bytes: bytes.as_ptr(),
        length: bytes.len(),
    }
}
pub(super) fn config() -> OpenIec61850ArenaLcbConfig {
    OpenIec61850ArenaLcbConfig {
        domain: text(b"LD"),
        logical_node: text(b"LLN0"),
        instance: text(b"events"),
        data_set: text(b"LD/LLN0$values"),
        log_reference: text(b"LD/LLN0$journal"),
        trigger_fields: 0x44,
        integrity_period: 250,
        profile: OpenIec61850ArenaLcbProfile {
            edition: 21,
            metadata: 1,
            maximum_entry_id: 8,
            time_octets: 6,
            has_unsupported: 1,
            unsupported_error: 4,
        },
    }
}
pub(super) unsafe extern "C" fn evidence(
    context: *mut core::ffi::c_void,
    out: *mut OpenIec61850ArenaSettingEvidence,
) -> i32 {
    if unsafe { *context.cast::<bool>() } {
        unsafe {
            out.write(OpenIec61850ArenaSettingEvidence {
                association_epoch: 9,
                model_version: 3,
            });
        }
        0
    } else {
        1
    }
}
fn inspect(arena: *mut core::ffi::c_void, len: usize) -> OpenIec61850ArenaLcbProgress {
    let mut p = OpenIec61850ArenaLcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_lcb_inspect(arena, len, &raw mut p) }),
        0
    );
    p
}
fn command(arena: *mut core::ffi::c_void, len: usize, command: u32, expected: i32) {
    let mut p = OpenIec61850ArenaLcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_lcb_command(arena, len, 1, command, &raw mut p)
        }),
        expected
    );
}
fn send(
    arena: *mut core::ffi::c_void,
    len: usize,
    b: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
) {
    let phase = inspect(arena, len).phase;
    let mut p = OpenIec61850ArenaLcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_lcb_next(arena, len, 1, id, &raw mut p) }),
        0
    );
    assert_eq!(p.has_pending, 1);
    if phase == 3 {
        assert_eq!(
            (p.admitted, p.wire_started, p.acknowledged, p.uncertain),
            (15, 0, 0, 15)
        );
    }
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_identify(arena, len, id + 100, 50) }),
        6
    );
    let mut wire = drain_client(arena, len, b);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let reading = matches!(phase, 1 | 6 | 7 | 8);
    let variables = if reading {
        let (actual, q) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        q.variables
    } else {
        let (actual, q) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        let values: Vec<_> = q.values.iter().collect();
        if phase == 3 {
            assert!(matches!(
                &values[..],
                [
                    BorrowedData::VisibleString(b"LD/LLN0$values"),
                    BorrowedData::VisibleString(b"LD/LLN0$journal"),
                    BorrowedData::BitString(_),
                    BorrowedData::Unsigned(250)
                ]
            ));
        } else {
            assert_eq!(values.len(), 1);
            assert!(matches!(values[0],BorrowedData::Boolean(v) if v==(phase==4)));
        }
        q.variables
    };
    let BorrowedVariableAccess::ListOfVariables(variables) = variables else {
        panic!()
    };
    let names: Vec<_> = variables
        .iter()
        .map(|v| match v.name {
            ObjectName::DomainSpecific { domain_id, item_id } => {
                assert_eq!(domain_id, b"LD");
                item_id
            }
            _ => panic!(),
        })
        .collect();
    let fields = if reading {
        &[
            "LogEna",
            "DatSet",
            "LogRef",
            "TrgOps",
            "IntgPd",
            "OldEntr",
            "NewEntr",
            "OldEntrTm",
            "NewEntrTm",
        ][..]
    } else if phase == 3 {
        &["DatSet", "LogRef", "TrgOps", "IntgPd"][..]
    } else {
        &["LogEna"][..]
    };
    assert_eq!(names.len(), fields.len());
    for (name, field) in names.into_iter().zip(fields) {
        assert_eq!(name, format!("LLN0$LG$events${field}").as_bytes());
    }
    if phase == 3 {
        assert_eq!(inspect(arena, len).wire_started, 15);
    }
}
fn held(
    arena: *mut core::ffi::c_void,
    len: usize,
    b: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    data: &[u8],
) {
    peer.queue_data::<Infallible>(data).unwrap();
    b.rx = drain(peer, 1);
    accept_peer(arena, len, b, 2);
}
fn read_reply(
    arena: *mut core::ffi::c_void,
    len: usize,
    b: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    enabled: bool,
    bad: bool,
) {
    let values = [
        BorrowedAccessResult::Success(BorrowedData::Boolean(enabled)),
        BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD/LLN0$values")),
        BorrowedAccessResult::Success(BorrowedData::VisibleString(b"LD/LLN0$journal")),
        BorrowedAccessResult::Success(BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: &[0x44],
        })),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(250)),
        BorrowedAccessResult::Success(BorrowedData::OctetString(b"old")),
        BorrowedAccessResult::Failure(4),
        BorrowedAccessResult::Failure(3),
        BorrowedAccessResult::Success(if bad {
            BorrowedData::Boolean(true)
        } else {
            BorrowedData::BinaryTime(&[0; 6])
        }),
    ];
    let mut out = [0; 512];
    let n = encode_read_response_into(id, BorrowedAccessResults::from_slice(&values), &mut out)
        .unwrap();
    held(arena, len, b, peer, &out[..n]);
}
fn accept(
    arena: *mut core::ffi::c_void,
    len: usize,
    expected: i32,
) -> OpenIec61850ArenaLcbProgress {
    let mut p = OpenIec61850ArenaLcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_lcb_accept(arena, len, 1, &raw mut p) }),
        expected
    );
    p
}
fn write_reply(
    arena: *mut core::ffi::c_void,
    len: usize,
    b: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    partial: bool,
) {
    let count = if inspect(arena, len).phase == 3 { 4 } else { 1 };
    let mut outcomes = [WriteResult::Success; 4];
    if partial {
        outcomes[2] = WriteResult::Failure(3);
    }
    let mut out = [0; 128];
    let n = encode_write_response_into(id, &outcomes[..count], &mut out).unwrap();
    held(arena, len, b, peer, &out[..n]);
}
#[allow(
    clippy::too_many_lines,
    reason = "Fresh real association for each complete allocation-counted lifecycle/stop scenario"
)]
pub(super) fn profile() {
    // Every stop scenario owns a fresh original association; no reconnect/retry hides uncertainty.
    for stop in 0..9 {
        let client = OpenIec61850ArenaClientConfig {
            maximum_pdu: 1024,
            maximum_packet: 512,
            maximum_operations: 4,
            deadline_ms: 100,
        };
        let mut layout = OpenIec61850ArenaClientLayout::default();
        assert_eq!(
            unsafe { openiec61850_arena_client_layout(client, &raw mut layout) },
            0
        );
        let mut memory = vec![0u64; layout.bytes.div_ceil(8)];
        let arena = memory.as_mut_ptr().cast();
        let len = memory.len() * 8;
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_init(arena, len, client) }),
            0
        );
        let mut b = Backend {
            rx: Wire {
                chunk: 1,
                ..Default::default()
            },
            tx: Vec::with_capacity(16384),
            calls: 0,
            fail: false,
        };
        let (mut storage, mut upper) = (Storage::new(), Upper::new());
        let mut peer = server(&mut storage, &mut upper, true);
        let mut cr = drain_client(arena, len, &mut b);
        pump(&mut peer, &mut cr);
        assert!(peer.process_next::<Infallible>(1).unwrap().is_none());
        b.rx = drain(&mut peer, 1);
        while b.rx.offset != b.rx.bytes.len() {
            poll(arena, len, &mut b);
        }
        let mut cp = drain_client(arena, len, &mut b);
        assert!(matches!(
            event(&mut peer, &mut cp),
            BorrowedMmsEvent::AssociationRequested { .. }
        ));
        peer.respond::<Infallible>(
            None,
            None,
            BorrowedContextResults::from_slice(&results()),
            &response(AssociateResult::Accepted),
        )
        .unwrap();
        b.rx = drain(&mut peer, 1);
        accept_peer(arena, len, &mut b, 1);
        let mut current = true;
        let source = OpenIec61850ArenaSettingEngineering {
            context: core::ptr::from_mut(&mut current).cast(),
            evidence: Some(evidence),
            expected: OpenIec61850ArenaSettingEvidence {
                association_epoch: 9,
                model_version: 3,
            },
        };
        let mut p = OpenIec61850ArenaLcbProgress::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_lcb_begin(arena, len, 1, 50, config(), source, &raw mut p)
            }),
            0
        );
        send(arena, len, &mut b, &mut peer, 30000);
        // Late malformed metadata and wrong ID must preserve original pending DATA ownership.
        for (id, bad) in [(30001, false), (30000, true)] {
            read_reply(arena, len, &mut b, &mut peer, id, true, bad);
            accept(arena, len, 8);
            assert_eq!(inspect(arena, len).invoke_id, 30000);
            assert_eq!(
                unsafe { openiec61850_arena_client_discard_data(arena, len) },
                0
            );
        }
        read_reply(arena, len, &mut b, &mut peer, 30000, false, false);
        let mut o = OpenIec61850ArenaLcbObservation::default();
        let mut bytes = [0xaa; 32];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_lcb_read_value(
                    arena,
                    len,
                    1,
                    2,
                    bytes.as_mut_ptr(),
                    1,
                    &raw mut o,
                )
            }),
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(o.value.length, 14);
        assert_eq!(bytes, [0xaa; 32]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_lcb_read_value(
                    arena,
                    len,
                    1,
                    2,
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    &raw mut o,
                )
            }),
            0
        );
        assert_eq!(&bytes[..o.value.length], b"LD/LLN0$values");
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_lcb_read_value(
                    arena,
                    len,
                    1,
                    7,
                    core::ptr::null_mut(),
                    0,
                    &raw mut o,
                )
            }),
            0
        );
        assert_eq!((o.status, o.access_error), (2, 4));
        p = accept(arena, len, 0);
        assert_eq!(
            (
                p.phase,
                p.metadata_unsupported,
                p.metadata_access,
                p.continuity
            ),
            (2, 2, 4, 0)
        );
        command(arena, len, 2, 0);
        if stop == 2 {
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_lcb_next(arena, len, 1, 30001, &raw mut p)
                }),
                0
            );
        } else {
            send(arena, len, &mut b, &mut peer, 30001);
        }
        if stop == 0 {
            write_reply(arena, len, &mut b, &mut peer, 30001, false);
            p = accept(arena, len, 0);
            assert_eq!(
                (p.phase, p.acknowledged, p.succeeded, p.uncertain),
                (6, 15, 15, 0)
            );
            send(arena, len, &mut b, &mut peer, 30002);
            read_reply(arena, len, &mut b, &mut peer, 30002, false, false);
            accept(arena, len, 0);
            for (command_id, write_id, enabled) in [(3, 30003, true), (4, 30005, false)] {
                command(arena, len, command_id, 0);
                send(arena, len, &mut b, &mut peer, write_id);
                write_reply(arena, len, &mut b, &mut peer, write_id, false);
                accept(arena, len, 0);
                send(arena, len, &mut b, &mut peer, write_id + 1);
                read_reply(arena, len, &mut b, &mut peer, write_id + 1, enabled, false);
                accept(arena, len, 0);
            }
            command(arena, len, 5, 0);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_lcb_end(arena, len, 0, &raw mut p)
                }),
                0
            );
            assert_eq!((p.phase, p.succeeded, p.uncertain), (10, 63, 0));
        } else {
            if stop == 1 {
                write_reply(arena, len, &mut b, &mut peer, 30001, true);
                p = accept(arena, len, 8);
                assert_eq!(
                    (
                        p.failure,
                        p.failed_attribute,
                        p.access_error,
                        p.acknowledged,
                        p.succeeded,
                        p.uncertain
                    ),
                    (12, 4, 3, 15, 11, 0)
                );
            }
            if stop == 8 {
                let mut reply = [0; 128];
                let n = encode_confirmed_error_into(
                    ConfirmedErrorPdu {
                        invoke_id: 30001,
                        modifier_position: None,
                        service_error: ServiceError {
                            error_class: ErrorClass { class: 7, value: 3 },
                            additional_code: None,
                            additional_description: None,
                            service_specific_information: None,
                        },
                    },
                    ErrorPduLimits::default(),
                    &mut reply,
                )
                .unwrap();
                held(arena, len, &mut b, &mut peer, &reply[..n]);
                let mut negative = OpenIec61850ArenaNegative::default();
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_take_negative(arena, len, 1, &raw mut negative)
                    }),
                    0
                );
                assert_eq!(
                    (negative.invoke_id, negative.category, negative.value),
                    (30001, 7, 3)
                );
                assert_eq!(inspect(arena, len).failure, 15);
            }
            let calls = b.calls;
            if (3..=7).contains(&stop) {
                if stop == 3 {
                    current = false;
                    std::hint::black_box(current);
                }
                if stop == 6 {
                    b.fail = true;
                }
                let io = OpenIec61850ArenaClientIo {
                    context: core::ptr::from_mut(&mut b).cast(),
                    receive: Some(receive),
                    transmit: Some(transmit),
                };
                let mut event = OpenIec61850ArenaClientEvent::default();
                let now = if stop == 4 { 50 } else { u64::from(stop != 7) };
                assert_ne!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_poll(
                            arena,
                            len,
                            io,
                            now,
                            u32::from(stop == 5),
                            &raw mut event,
                        )
                    }),
                    0
                );
                if stop != 6 {
                    assert_eq!(b.calls, calls);
                }
                assert_eq!(
                    inspect(arena, len).failure,
                    match stop {
                        3 => 8,
                        4 => 7,
                        5 => 10,
                        6 => 9,
                        7 => 16,
                        _ => unreachable!(),
                    }
                );
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_lcb_end(arena, len, 1, &raw mut p)
                }),
                0
            );
            if stop != 1 {
                assert_eq!((p.admitted, p.acknowledged, p.uncertain), (15, 0, 15));
            }
            if stop == 2 {
                assert_eq!(p.wire_started, 0);
            }
            let calls = b.calls;
            let io = OpenIec61850ArenaClientIo {
                context: core::ptr::from_mut(&mut b).cast(),
                receive: Some(receive),
                transmit: Some(transmit),
            };
            let mut event = OpenIec61850ArenaClientEvent::default();
            assert_ne!(
                unsafe { openiec61850_arena_client_poll(arena, len, io, 1, 0, &raw mut event) },
                0
            );
            assert_eq!(b.calls, calls);
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_deinit(arena, len) }),
            0
        );
    }
}
