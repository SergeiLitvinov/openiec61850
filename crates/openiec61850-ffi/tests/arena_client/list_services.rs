use super::*;
pub(super) fn definition_name(scope: u32) -> ObjectName<'static> {
    match scope {
        1 => ObjectName::VmdSpecific(b"dataset"),
        2 => ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"dataset",
        },
        _ => ObjectName::AssociationSpecific(b"dataset"),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One serialized fixture verifies explicit named scopes and complete outcomes"
)]
pub(super) fn named_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    for scope in 1..=3 {
        let name = OpenIec61850ArenaListName {
            scope,
            domain: if scope == 2 {
                b"LD".as_ptr()
            } else {
                core::ptr::null()
            },
            domain_length: if scope == 2 { 2 } else { 0 },
            item: b"dataset".as_ptr(),
            item_length: 7,
        };
        let expected = match scope {
            1 => ObjectName::VmdSpecific(b"dataset"),
            2 => ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"dataset",
            },
            _ => ObjectName::AssociationSpecific(b"dataset"),
        };
        let id = 400 + scope;
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_read_named(arena, len, id, 50, name) }),
            0
        );
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        let (_, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(
            request.variables,
            BorrowedVariableAccess::VariableListName(expected)
        );
        let results = [
            BorrowedAccessResult::Success(BorrowedData::VisibleString(b"abc")),
            BorrowedAccessResult::Failure(3),
        ];
        let mut response = [0; 128];
        let n = encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&results),
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut out = [OpenIec61850ArenaAccessResult::default(); 2];
        let mut bytes = [0; 3];
        let mut meta = OpenIec61850ArenaBatchResult::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_batch(
                    arena,
                    len,
                    1,
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            5
        );
        assert_eq!((meta.invoke_id, meta.count, meta.bytes), (id, 2, 3));
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_batch(
                    arena,
                    len,
                    1,
                    out.as_mut_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    3,
                    &raw mut meta,
                )
            }),
            0
        );
        assert_eq!(&bytes, b"abc");
        assert_eq!(out[1].access_error, 3);
        let values = [OpenIec61850ArenaValue {
            kind: 3,
            unsigned_value: 1,
            ..Default::default()
        }; 2];
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_write_named(
                    arena,
                    len,
                    id + 10,
                    50,
                    name,
                    values.as_ptr(),
                    2,
                )
            }),
            0
        );
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        let (_, request) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(
            request.variables,
            BorrowedVariableAccess::VariableListName(expected)
        );
        assert_eq!(request.values.len(), 2);
        let n = encode_write_response_into(
            id + 10,
            &[WriteResult::Success, WriteResult::Failure(4)],
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_batch(
                    arena,
                    len,
                    1,
                    out.as_mut_ptr(),
                    2,
                    core::ptr::null_mut(),
                    0,
                    &raw mut meta,
                )
            }),
            0
        );
        assert_eq!(out[1].access_error, 4);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One serialized fixture covers primitive selections and atomic output capacity retry"
)]
pub(super) fn batch_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let reference = b"LD/LLN0.Mod.stVal";
    let mut members = [OpenIec61850ArenaMember {
        reference: reference.as_ptr(),
        reference_length: reference.len(),
        fc: *b"ST",
        selection: 0,
        index: 0,
        count: 0,
        component: core::ptr::null(),
        component_length: 0,
    }; 5];
    members[1].selection = 1;
    members[1].index = 2;
    members[2].selection = 2;
    members[2].index = 3;
    members[2].count = 2;
    members[3].selection = 3;
    members[4].selection = 4;
    members[4].component = b"stVal".as_ptr();
    members[4].component_length = 5;
    let calls = backend.calls;
    members[2].count = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read_batch(arena, len, 300, 50, members.as_ptr(), 5)
        }),
        1
    );
    assert_eq!(backend.calls, calls);
    members[2].count = 2;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_read_batch(arena, len, 300, 50, members.as_ptr(), 5)
        }),
        0
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let (_, request) = decode_read_request_borrowed(data).unwrap();
    let BorrowedVariableAccess::ListOfVariables(vars) = request.variables else {
        panic!()
    };
    let selections = [
        None,
        Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(2),
        )),
        Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::IndexRange {
                low_index: 3,
                number_of_elements: 2,
            },
        )),
        Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::AllElements,
        )),
        Some(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Component(b"stVal"),
        )),
    ];
    assert_eq!(vars.len(), 5);
    for (v, expected) in vars.iter().zip(selections) {
        assert_eq!(v.alternate_access, expected);
    }
    let read = [
        BorrowedAccessResult::Success(BorrowedData::VisibleString(b"abc")),
        BorrowedAccessResult::Failure(3),
        BorrowedAccessResult::Success(BorrowedData::Unsigned(9)),
        BorrowedAccessResult::Success(BorrowedData::OctetString(b"de")),
        BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
    ];
    let mut response = [0; 256];
    let n = encode_read_response_into(
        300,
        BorrowedAccessResults::from_slice(&read[..4]),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut results = [OpenIec61850ArenaAccessResult {
        invoke_id: 99,
        ..Default::default()
    }; 5];
    let mut bytes = [0xa5; 8];
    let mut meta = OpenIec61850ArenaBatchResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_batch(
                arena,
                len,
                1,
                results.as_mut_ptr(),
                5,
                bytes.as_mut_ptr(),
                8,
                &raw mut meta,
            )
        }),
        8
    );
    assert_eq!(results[0].invoke_id, 99);
    assert_eq!(bytes, [0xa5; 8]);
    assert_eq!(
        unsafe { openiec61850_arena_client_discard_data(arena, len) },
        0
    );
    let n = encode_read_response_into(300, BorrowedAccessResults::from_slice(&read), &mut response)
        .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    for (count, capacity) in [(4, 8), (5, 4)] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_take_batch(
                    arena,
                    len,
                    1,
                    results.as_mut_ptr(),
                    count,
                    bytes.as_mut_ptr(),
                    capacity,
                    &raw mut meta,
                )
            }),
            5
        );
        assert_eq!((meta.invoke_id, meta.count, meta.bytes), (300, 5, 5));
        assert!(results.iter().all(|r| r.invoke_id == 99));
        assert_eq!(bytes, [0xa5; 8]);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_batch(
                arena,
                len,
                1,
                results.as_mut_ptr(),
                5,
                bytes.as_mut_ptr(),
                8,
                &raw mut meta,
            )
        }),
        0
    );
    assert_eq!(&bytes[..5], b"abcde");
    assert_eq!(&bytes[5..], &[0xa5; 3]);
    assert_eq!(results[0].value.bytes, bytes.as_ptr());
    assert_eq!(results[3].value.bytes, unsafe { bytes.as_ptr().add(3) });
    assert_eq!(results[1].access_error, 3);
    assert_eq!(results[2].value.unsigned_value, 9);
    let mut values = [OpenIec61850ArenaValue {
        kind: 3,
        unsigned_value: 1,
        ..Default::default()
    }; 5];
    // Scalar replacements cannot preserve range/all-elements array shape. Refusal must
    // leave the invocation and transport queue available for a corrected request.
    let calls = backend.calls;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_write_batch(
                arena,
                len,
                301,
                50,
                members.as_ptr(),
                5,
                values.as_ptr(),
            )
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(backend.calls, calls);
    assert_eq!(drain_client(arena, len, backend).bytes, [] as [u8; 0]);
    let children = [BorrowedData::Boolean(true), BorrowedData::Boolean(false)];
    let mut array_wire = [0; 32];
    let array_length = encode_data_into(
        BorrowedData::Array(BorrowedDataValues::from_slice(&children)),
        &mut array_wire,
    )
    .unwrap();
    for index in [2, 3] {
        values[index] = OpenIec61850ArenaValue {
            kind: 1,
            bytes: array_wire.as_ptr(),
            length: array_length,
            ..Default::default()
        };
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_write_batch(
                arena,
                len,
                301,
                50,
                members.as_ptr(),
                5,
                values.as_ptr(),
            )
        }),
        0
    );
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let (_, request) = decode_write_request_borrowed(data).unwrap();
    assert_eq!(request.values.len(), 5);
    let sent: Vec<_> = request.values.iter().collect();
    for index in [2, 3] {
        assert_eq!(
            sent[index],
            BorrowedData::Array(BorrowedDataValues::from_slice(&children))
        );
    }
    let writes = [
        WriteResult::Success,
        WriteResult::Failure(3),
        WriteResult::Success,
        WriteResult::Failure(4),
        WriteResult::Success,
    ];
    let n = encode_write_response_into(301, &writes, &mut response).unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_batch(
                arena,
                len,
                1,
                results.as_mut_ptr(),
                5,
                core::ptr::null_mut(),
                0,
                &raw mut meta,
            )
        }),
        0
    );
    assert_eq!(meta.bytes, 0);
    assert_eq!(results[3].access_error, 4);
}
