//! Multi-root publication, immutable lease evidence and explicit recovery scenarios.
use super::*;
use core::cell::Cell;

struct Lease {
    epoch: Cell<u64>,
    version: Cell<u64>,
    live: Cell<bool>,
}
unsafe extern "C" fn evidence(
    context: *mut core::ffi::c_void,
    output: *mut OpenIec61850ArenaSettingEvidence,
) -> i32 {
    let lease = unsafe { &*context.cast::<Lease>() };
    if !lease.live.get() {
        return 8;
    }
    unsafe {
        output.write(OpenIec61850ArenaSettingEvidence {
            association_epoch: lease.epoch.get(),
            model_version: lease.version.get(),
        });
    }
    0
}
fn capture(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    boolean: bool,
) {
    let mut progress = OpenIec61850ArenaSettingSessionProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_setting_snapshot_next(arena, len, 1, id, &raw mut progress)
        }),
        0
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!();
    };
    let (actual, request) = openiec61850_mms::variable_access::type_description::decode_request(
        data,
        TypeLimits::default(),
    )
    .unwrap();
    assert_eq!(actual, id);
    let expected = if boolean {
        b"LLN0$SG$Other".as_slice()
    } else {
        b"LLN0$SE$SetVal".as_slice()
    };
    assert_eq!(
        request,
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: expected
        }
    );
    let element = BorrowedTypeDescription::OctetString(-4);
    let root = if boolean {
        BorrowedTypeDescription::Boolean
    } else {
        BorrowedTypeDescription::Array {
            count: 2,
            element: BorrowedType::from_node(&element),
        }
    };
    let mut data = [0; 128];
    let length = encode_response_into(
        id,
        BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&root),
        },
        TypeLimits::default(),
        &mut data,
    )
    .unwrap();
    held(arena, len, backend, peer, &data[..length]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_setting_session_accept(arena, len, 1, &raw mut progress)
        }),
        0
    );
}
#[allow(
    clippy::too_many_lines,
    reason = "One allocation-counted fixture checks atomic multi-root publication, schema switching, guard revocation and original-ID recovery."
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    for case in 0..4 {
        let base = 9400 + case * 20;
        let mut progress = editing(arena, len, backend, peer, base);
        let mut lease = Lease {
            epoch: Cell::new(22),
            version: Cell::new(7),
            live: Cell::new(true),
        };
        let binding = OpenIec61850ArenaSettingEngineering {
            context: core::ptr::from_mut(&mut lease).cast(),
            evidence: Some(evidence),
            expected: OpenIec61850ArenaSettingEvidence {
                association_epoch: 22,
                model_version: 7,
            },
        };
        lease.version.set(8);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_engineering(arena, len, binding)
            }),
            8
        );
        lease.version.set(7);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_engineering(arena, len, binding)
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_engineering(arena, len, binding)
            }),
            6
        ); // Cannot replace immutable evidence, even with an identical binding.
        let mut name = *b"LD/LLN0.Other";
        let mut other = member();
        other.reference = name.as_ptr();
        other.reference_length = name.len();
        other.fc = *b"SG";
        let mut roots = [member(), member()];
        let mut snapshot = OpenIec61850ArenaSettingSnapshotProgress::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_snapshot_begin(
                    arena,
                    len,
                    1,
                    roots.as_ptr(),
                    2,
                    88,
                    &raw mut snapshot,
                )
            }),
            1
        ); // Duplicate roster is rejected before any metadata admission.
        roots[1] = other;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_snapshot_begin(
                    arena,
                    len,
                    1,
                    roots.as_ptr(),
                    2,
                    88,
                    &raw mut snapshot,
                )
            }),
            0
        );
        name.fill(b'x');
        roots[0].fc = *b"SG"; // Roster and names were copied; subsequent edits cannot redirect queries.
        core::hint::black_box(&roots);
        assert_eq!(
            (
                snapshot.roots,
                snapshot.captured,
                snapshot.published,
                snapshot.guarded
            ),
            (2, 0, 0, 1)
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_bind(
                    arena,
                    len,
                    1,
                    base + 3,
                    member(),
                    &raw mut progress,
                )
            }),
            6
        );
        capture(arena, len, backend, peer, base + 3, false);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_snapshot_inspect(arena, len, &raw mut snapshot)
            }),
            0
        );
        assert_eq!((snapshot.captured, snapshot.published), (1, 0));
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_snapshot_select(
                    arena,
                    len,
                    1,
                    0,
                    &raw mut snapshot,
                )
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_command(
                    arena,
                    len,
                    1,
                    base + 4,
                    1,
                    0,
                    &raw mut progress,
                )
            }),
            6
        );
        if case != 1 {
            capture(arena, len, backend, peer, base + 4, true);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_snapshot_inspect(
                        arena,
                        len,
                        &raw mut snapshot,
                    )
                }),
                0
            );
            assert_eq!(
                (
                    snapshot.generation,
                    snapshot.captured,
                    snapshot.published,
                    snapshot.active
                ),
                (88, 2, 1, 1)
            );
            assert!(snapshot.retained_bytes > 0);
            let sg_member = OpenIec61850ArenaMember {
                reference: b"LD/LLN0.Other".as_ptr(),
                reference_length: 13,
                fc: *b"SG",
                ..member()
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_session_value(
                        arena,
                        len,
                        1,
                        base + 10,
                        2,
                        sg_member,
                        OpenIec61850ArenaValue {
                            kind: 3,
                            unsigned_value: 1,
                            ..OpenIec61850ArenaValue::default()
                        },
                        &raw mut progress,
                    )
                }),
                1
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_session_value(
                        arena,
                        len,
                        1,
                        base + 10,
                        1,
                        sg_member,
                        OpenIec61850ArenaValue::default(),
                        &raw mut progress,
                    )
                }),
                0
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_snapshot_select(
                        arena,
                        len,
                        1,
                        0,
                        &raw mut snapshot,
                    )
                }),
                6
            );
            drain_request(arena, len, backend, peer);
            let values = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
            let mut data = [0; 64];
            let encoded_length = encode_read_response_into(
                base + 10,
                BorrowedAccessResults::from_slice(&values),
                &mut data,
            )
            .unwrap();
            held(arena, len, backend, peer, &data[..encoded_length]);
            let mut result = OpenIec61850ArenaAccessResult::default();
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_session_take_value(
                        arena,
                        len,
                        1,
                        core::ptr::null_mut(),
                        0,
                        &raw mut result,
                    )
                }),
                0
            );
            assert_eq!(
                (result.invoke_id, result.failed, result.value.kind),
                (base + 10, 0, 3)
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_snapshot_select(
                        arena,
                        len,
                        1,
                        2,
                        &raw mut snapshot,
                    )
                }),
                1
            );
            // SG is read-only. Select the SE schema and submit a selected scalar octet Write.
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_snapshot_select(
                        arena,
                        len,
                        1,
                        0,
                        &raw mut snapshot,
                    )
                }),
                0
            );
            let mut selected = member();
            selected.selection = 1;
            selected.index = 1;
            let source = OpenIec61850ArenaValue {
                kind: 9,
                bytes: b"abc".as_ptr(),
                length: 3,
                ..OpenIec61850ArenaValue::default()
            };
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_session_value(
                        arena,
                        len,
                        1,
                        base + 5,
                        2,
                        selected,
                        source,
                        &raw mut progress,
                    )
                }),
                0
            );
            drain_request(arena, len, backend, peer);
            if case != 2 {
                ack(
                    arena,
                    len,
                    backend,
                    peer,
                    base + 5,
                    WriteResult::Success,
                    0,
                    &mut progress,
                );
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_setting_session_command(
                            arena,
                            len,
                            1,
                            base + 6,
                            1,
                            0,
                            &raw mut progress,
                        )
                    }),
                    0
                );
                drain_request(arena, len, backend, peer);
            }
        }
        if case == 0 {
            ack(
                arena,
                len,
                backend,
                peer,
                base + 6,
                WriteResult::Success,
                0,
                &mut progress,
            );
            next(arena, len, backend, peer, base + 7, false);
            readback(arena, len, backend, peer, base + 7, 0, 0, &mut progress);
            assert_eq!(progress.phase, 13);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_session_end(arena, len, 0, &raw mut progress)
                }),
                0
            );
            continue;
        }
        if case == 1 {
            lease.live.set(false);
        } else if case == 2 {
            lease.version.set(8);
        } else {
            lease.epoch.set(23);
        }
        let before = backend.calls;
        let io = OpenIec61850ArenaClientIo {
            context: core::ptr::from_mut(backend).cast(),
            receive: Some(receive),
            transmit: Some(transmit),
        };
        let mut event = OpenIec61850ArenaClientEvent::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_poll(arena, len, io, 1, 0, &raw mut event)
            }),
            8
        );
        assert_eq!(backend.calls, before);
        // Restored/ABA evidence cannot resurrect invalidated schemas or pending effects.
        lease.live.set(true);
        lease.version.set(7);
        lease.epoch.set(22);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_snapshot_inspect(arena, len, &raw mut snapshot)
            }),
            8
        );
        assert_eq!(snapshot.published, 0);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_inspect(arena, len, &raw mut progress)
            }),
            8
        );
        assert_eq!(
            (
                progress.phase,
                progress.has_schema,
                progress.selection_possible
            ),
            (14, 0, 1)
        );
        assert_eq!(progress.has_pending, u32::from(case != 1));
        assert_eq!(progress.staged_possible, u32::from(case != 1));
        assert_eq!(progress.confirmation_possible, u32::from(case == 3));
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_end(arena, len, 0, &raw mut progress)
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_end(arena, len, 1, &raw mut progress)
            }),
            0
        );
    }
}
