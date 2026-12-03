//! Allocation-counted original-client SGCB edits with copied metadata/selection provenance.
#[path = "settings/snapshot.rs"]
mod snapshot;
use super::*;
use openiec61850_mms::variable_access::type_description::{
    BorrowedType, BorrowedTypeDescription, BorrowedVariableAttributes, TypeLimits,
    encode_response_into,
};
pub(super) fn config() -> OpenIec61850ArenaSettingSessionConfig {
    OpenIec61850ArenaSettingSessionConfig {
        edit_group: 2,
        reservation: 1,
        maximum_writes: 1,
        maximum_schema_bytes: 256,
        maximum_type_depth: 8,
        maximum_type_nodes: 8,
    }
}
fn member() -> OpenIec61850ArenaMember {
    OpenIec61850ArenaMember {
        reference: b"LD/LLN0.SetVal".as_ptr(),
        reference_length: 14,
        fc: *b"SE",
        selection: 0,
        index: 0,
        count: 0,
        component: core::ptr::null(),
        component_length: 0,
    }
}
fn begin(arena: *mut core::ffi::c_void, len: usize) {
    let mut name = *b"LD/LLN0.SGCB";
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_setting_session_begin(
                arena,
                len,
                1,
                50,
                config(),
                name.as_ptr(),
                name.len(),
            )
        }),
        0
    );
    name.fill(b'x'); // The session never retains the caller name.
}
fn held(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    data: &[u8],
) {
    peer.queue_data::<Infallible>(data).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
}
fn next(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    write: bool,
) {
    let mut progress = OpenIec61850ArenaSettingSessionProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_setting_session_next(arena, len, 1, id, &raw mut progress)
        }),
        0
    );
    assert_eq!(
        (
            progress.has_pending,
            progress.invoke_id,
            progress.deadline_ms
        ),
        (1, id, 50)
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!();
    };
    if write {
        let (actual, req) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        assert_eq!(req.values.iter().next(), Some(BorrowedData::Unsigned(2)));
    } else {
        let (actual, req) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        assert_eq!(req.variables.variable_count(), Some(6));
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit peer status, original ID and expected local admission result."
)]
fn readback(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    edit: u64,
    expected: i32,
    progress: &mut OpenIec61850ArenaSettingSessionProgress,
) {
    let values = [
        BorrowedAccessResult::Success(BorrowedData::Unsigned(3)),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(1)),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(edit)),
        BorrowedAccessResult::Success(BorrowedData::Boolean(false)),
        BorrowedAccessResult::Success(BorrowedData::UtcTime(&[0; 8])),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(10)),
    ];
    let mut data = [0; 128];
    let encoded_length =
        encode_read_response_into(id, BorrowedAccessResults::from_slice(&values), &mut data)
            .unwrap();
    held(arena, len, backend, peer, &data[..encoded_length]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_setting_session_accept(arena, len, 1, progress)
        }),
        expected
    );
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original scalar ACK may be positive or definitively denied."
)]
fn ack(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    value: WriteResult,
    expected: i32,
    progress: &mut OpenIec61850ArenaSettingSessionProgress,
) {
    let mut data = [0; 128];
    let encoded_length = encode_write_response_into(id, &[value], &mut data).unwrap();
    held(arena, len, backend, peer, &data[..encoded_length]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_setting_session_accept(arena, len, 1, progress)
        }),
        expected
    );
}
fn editing(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    base: u32,
) -> OpenIec61850ArenaSettingSessionProgress {
    begin(arena, len);
    let mut progress = OpenIec61850ArenaSettingSessionProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_status(arena, len, 9999, 50, 0) }),
        6
    );
    next(arena, len, backend, peer, base, false);
    readback(arena, len, backend, peer, base, 0, 0, &mut progress);
    assert_eq!(progress.phase, 2);
    next(arena, len, backend, peer, base + 1, true);
    ack(
        arena,
        len,
        backend,
        peer,
        base + 1,
        WriteResult::Success,
        0,
        &mut progress,
    );
    next(arena, len, backend, peer, base + 2, false);
    readback(arena, len, backend, peer, base + 2, 2, 0, &mut progress);
    assert_eq!(
        (
            progress.phase,
            progress.selection_possible,
            progress.status.invoke_id
        ),
        (4, 1, base + 2)
    );
    progress
}
fn drain_request(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let mut wire = drain_client(arena, len, backend);
    assert!(matches!(event(peer, &mut wire), BorrowedMmsEvent::Data(_)));
}
#[allow(
    clippy::too_many_lines,
    reason = "Complete serialized C session covers copied schema/name, selected Data, capacity/repair, budgets and Confirm/release profiles."
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    snapshot::profile(arena, len, backend, peer);
    for retains in [false, true] {
        let base = if retains { 9050 } else { 9000 };
        let mut progress = editing(arena, len, backend, peer, base);
        let root_member = member();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_bind(
                    arena,
                    len,
                    1,
                    base + 3,
                    root_member,
                    &raw mut progress,
                )
            }),
            0
        );
        drain_request(arena, len, backend, peer);
        let element = BorrowedTypeDescription::OctetString(-4);
        let root = BorrowedTypeDescription::Array {
            count: 2,
            element: BorrowedType::from_node(&element),
        };
        let attrs = BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(&root),
        };
        let mut data = [0; 128];
        let encoded_length =
            encode_response_into(base + 3, attrs, TypeLimits::default(), &mut data).unwrap();
        held(arena, len, backend, peer, &data[..encoded_length]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_accept(arena, len, 1, &raw mut progress)
            }),
            0
        );
        assert_eq!(
            (
                progress.phase,
                progress.has_schema,
                progress.writes_admitted
            ),
            (4, 1, 0)
        );
        let mut selected = root_member;
        selected.selection = 1;
        selected.index = 1;
        let bad = OpenIec61850ArenaValue {
            kind: 3,
            unsigned_value: 1,
            ..OpenIec61850ArenaValue::default()
        };
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_value(
                    arena,
                    len,
                    1,
                    base + 4,
                    2,
                    selected,
                    bad,
                    &raw mut progress,
                )
            }),
            1
        );
        let mut foreign = selected;
        foreign.reference = b"XX/LLN0.SetVal".as_ptr();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_value(
                    arena,
                    len,
                    1,
                    base + 4,
                    1,
                    foreign,
                    OpenIec61850ArenaValue::default(),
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
                    base + 4,
                    1,
                    selected,
                    OpenIec61850ArenaValue::default(),
                    &raw mut progress,
                )
            }),
            0
        );
        drain_request(arena, len, backend, peer);
        let bad_results = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
        let encoded_length = encode_read_response_into(
            base + 4,
            BorrowedAccessResults::from_slice(&bad_results),
            &mut data,
        )
        .unwrap();
        held(arena, len, backend, peer, &data[..encoded_length]);
        let mut result = OpenIec61850ArenaAccessResult::default();
        let mut output = [0xcc; 3];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_take_value(
                    arena,
                    len,
                    1,
                    output.as_mut_ptr(),
                    3,
                    &raw mut result,
                )
            }),
            8
        );
        assert_eq!(output, [0xcc; 3]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_access(
                    arena,
                    len,
                    1,
                    output.as_mut_ptr(),
                    3,
                    &raw mut result,
                )
            }),
            6
        );
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
            0
        );
        let values = [BorrowedAccessResult::Success(BorrowedData::OctetString(
            b"abc",
        ))];
        let encoded_length = encode_read_response_into(
            base + 4,
            BorrowedAccessResults::from_slice(&values),
            &mut data,
        )
        .unwrap();
        held(arena, len, backend, peer, &data[..encoded_length]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_take_value(
                    arena,
                    len,
                    1,
                    output.as_mut_ptr(),
                    2,
                    &raw mut result,
                )
            }),
            5
        );
        assert_eq!(result.value.length, 3);
        assert_eq!(output, [0xcc; 3]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_take_value(
                    arena,
                    len,
                    1,
                    output.as_mut_ptr(),
                    3,
                    &raw mut result,
                )
            }),
            0
        );
        assert_eq!(&output, b"abc");
        assert_eq!(result.invoke_id, base + 4);
        let source_value = OpenIec61850ArenaValue {
            kind: 9,
            bytes: b"def".as_ptr(),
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
                    source_value,
                    &raw mut progress,
                )
            }),
            0
        );
        assert_eq!((progress.writes_admitted, progress.staged_possible), (1, 1));
        drain_request(arena, len, backend, peer);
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
                openiec61850_arena_client_setting_session_value(
                    arena,
                    len,
                    1,
                    base + 6,
                    2,
                    selected,
                    source_value,
                    &raw mut progress,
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
                    base + 6,
                    1,
                    0,
                    &raw mut progress,
                )
            }),
            0
        );
        drain_request(arena, len, backend, peer);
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
        assert_eq!(
            (
                progress.confirmed,
                progress.selection_possible,
                progress.staged_possible
            ),
            (1, 1, 0)
        );
        next(arena, len, backend, peer, base + 7, false);
        readback(
            arena,
            len,
            backend,
            peer,
            base + 7,
            if retains { 2 } else { 0 },
            0,
            &mut progress,
        );
        if retains {
            assert_eq!(progress.phase, 10);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_session_command(
                        arena,
                        len,
                        1,
                        base + 8,
                        2,
                        50,
                        &raw mut progress,
                    )
                }),
                0
            );
            drain_request(arena, len, backend, peer);
            ack(
                arena,
                len,
                backend,
                peer,
                base + 8,
                WriteResult::Success,
                0,
                &mut progress,
            );
            next(arena, len, backend, peer, base + 9, false);
            readback(arena, len, backend, peer, base + 9, 0, 0, &mut progress);
        }
        assert_eq!(
            (
                progress.phase,
                progress.selection_possible,
                progress.confirmed
            ),
            (13, 0, 1)
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_end(arena, len, 0, &raw mut progress)
            }),
            0
        );
    }
    recovery(arena, len, backend, peer);
}
#[allow(
    clippy::too_many_lines,
    reason = "Original selection/readback/access/negative/cancel outcomes preserve admitted peer-effect history."
)]
fn recovery(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let mut progress = OpenIec61850ArenaSettingSessionProgress::default();
    for case in 0..4 {
        let id = 9200 + case * 10;
        begin(arena, len);
        next(arena, len, backend, peer, id, false);
        readback(
            arena,
            len,
            backend,
            peer,
            id,
            u64::from(case == 0),
            if case == 0 { 8 } else { 0 },
            &mut progress,
        );
        if case != 0 {
            next(arena, len, backend, peer, id + 1, true);
            if case == 1 {
                ack(
                    arena,
                    len,
                    backend,
                    peer,
                    id + 1,
                    WriteResult::Failure(7),
                    8,
                    &mut progress,
                );
                assert_eq!((progress.has_access_error, progress.access_error), (1, 7));
            } else if case == 2 {
                let mut data = [0; 128];
                let encoded_length = encode_confirmed_error_into(
                    ConfirmedErrorPdu {
                        invoke_id: id + 1,
                        modifier_position: None,
                        service_error: ServiceError {
                            error_class: ErrorClass { class: 7, value: 3 },
                            additional_code: None,
                            additional_description: None,
                            service_specific_information: None,
                        },
                    },
                    ErrorPduLimits::default(),
                    &mut data,
                )
                .unwrap();
                held(arena, len, backend, peer, &data[..encoded_length]);
                let mut error = OpenIec61850ArenaNegative::default();
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_take_negative(arena, len, 1, &raw mut error)
                    }),
                    0
                );
            } else {
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_arena_client_setting_session_cancel(
                            arena,
                            len,
                            &raw mut progress,
                        )
                    }),
                    0
                );
            }
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_session_inspect(arena, len, &raw mut progress)
                }),
                0
            );
            assert_eq!(
                (
                    progress.phase,
                    progress.selection_possible,
                    progress.has_pending
                ),
                (14, 1, 0)
            );
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_arena_client_setting_session_end(arena, len, 0, &raw mut progress)
                }),
                6
            );
        } else {
            assert_eq!(progress.phase, 14);
            assert_eq!(progress.selection_possible, 0);
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_setting_session_end(
                    arena,
                    len,
                    u32::from(case != 0),
                    &raw mut progress,
                )
            }),
            0
        );
    }
}
