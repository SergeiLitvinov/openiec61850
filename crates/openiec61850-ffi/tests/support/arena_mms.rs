use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};
thread_local! {
    static COUNTING:Cell<bool>=const {Cell::new(false)};
    static ALLOCATIONS:Cell<usize>=const {Cell::new(0)};
    static REQUESTED_BYTES:Cell<usize>=const {Cell::new(0)};
    static DEALLOCATIONS:Cell<usize>=const {Cell::new(0)};
}
struct CountAlloc;
fn record_allocator_call(bytes: usize) {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        let _ = REQUESTED_BYTES.try_with(|v| v.set(v.get().saturating_add(bytes)));
        let _ = ALLOCATIONS.try_with(|v| v.set(v.get() + 1));
    }
}
// SAFETY: delegates unchanged allocator calls to System; observes only the active test thread.
unsafe impl GlobalAlloc for CountAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record_allocator_call(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record_allocator_call(l.size());
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        record_allocator_call(n);
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            let _ = DEALLOCATIONS.try_with(|v| v.set(v.get() + 1));
        }
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static ALLOCATOR: CountAlloc = CountAlloc;
fn measured_allocations<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            COUNTING.with(|v| v.set(false));
        }
    }
    ALLOCATIONS.with(|v| v.set(0));
    REQUESTED_BYTES.with(|v| v.set(0));
    DEALLOCATIONS.with(|v| v.set(0));
    COUNTING.with(|v| v.set(true));
    let reset = Reset;
    let value = f();
    drop(reset);
    (value, ALLOCATIONS.with(Cell::get), REQUESTED_BYTES.with(Cell::get))
}
fn no_alloc<T>(f: impl FnOnce() -> T) -> T {
    let (value, calls, _) = measured_allocations(f);
    assert_eq!(calls, 0);
    value
}
// Managed-owner destruction may free its original allocation; caller-region operations may not.
fn no_allocator<T>(f: impl FnOnce() -> T) -> T {
    let value = no_alloc(f);
    assert_eq!(DEALLOCATIONS.with(Cell::get), 0);
    value
}
struct Backend {
    rx: Wire,
    tx: Vec<u8>,
    calls: usize,
    fail: bool,
}
unsafe extern "C" fn receive(
    context: *mut core::ffi::c_void,
    out: *mut u8,
    length: usize,
) -> isize {
    // SAFETY: test passes the exclusive live backend and the core's writable buffer.
    let b = unsafe { &mut *context.cast::<Backend>() };
    b.calls += 1;
    if b.fail {
        return -2;
    }
    let out = unsafe { core::slice::from_raw_parts_mut(out, length) };
    match b.rx.receive(out).unwrap() {
        ReceiveStatus::Data(n) => isize::try_from(n).unwrap(),
        ReceiveStatus::WouldBlock => -1,
        ReceiveStatus::EndOfStream => 0,
    }
}
unsafe extern "C" fn transmit(
    context: *mut core::ffi::c_void,
    input: *const u8,
    length: usize,
) -> isize {
    // SAFETY: exclusive live backend and core-provided readable bytes.
    let b = unsafe { &mut *context.cast::<Backend>() };
    b.calls += 1;
    if b.fail {
        return -2;
    }
    let bytes = unsafe { core::slice::from_raw_parts(input, length.min(1)) };
    b.tx.extend_from_slice(bytes);
    isize::try_from(bytes.len()).unwrap()
}
fn poll(
    arena: *mut core::ffi::c_void,
    len: usize,
    b: &mut Backend,
) -> OpenIec61850ArenaClientEvent {
    let io = OpenIec61850ArenaClientIo {
        context: core::ptr::from_mut(b).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
    };
    let mut out = OpenIec61850ArenaClientEvent::default();
    // SAFETY: live arena, disjoint output/backend and valid callbacks; calls are serialized.
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_poll(arena, len, io, 1, 0, &raw mut out)
        }),
        0
    );
    out
}
fn drain_client(arena: *mut core::ffi::c_void, len: usize, b: &mut Backend) -> Wire {
    for _ in 0..10000 {
        let event = poll(arena, len, b);
        if event.transmit_idle != 0 {
            let bytes = b.tx.clone();
            b.tx.clear();
            return Wire {
                bytes,
                chunk: 1,
                ..Default::default()
            };
        }
    }
    panic!("bounded client transmit")
}
fn accept_peer(arena: *mut core::ffi::c_void, len: usize, b: &mut Backend, expected: u32) {
    for _ in 0..10000 {
        if poll(arena, len, b).kind == expected {
            return;
        }
    }
    panic!("bounded client receive")
}
#[allow(
    clippy::too_many_lines,
    reason = "Serialized allocation-counted protocol fixture covers every Data alternative"
)]
fn read_write_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let reference = b"LD/LLN0.Mod.stVal";
    let fc = b"ST";
    let children = [BorrowedData::Integer(-1), BorrowedData::Boolean(true)];
    let values = [
        BorrowedData::Boolean(true),
        BorrowedData::Integer(-42),
        BorrowedData::Unsigned(u64::MAX),
        BorrowedData::VisibleString(b"measured"),
        BorrowedData::OctetString(&[0, 255]),
        BorrowedData::BitString(BitString {
            unused_bits: 3,
            bytes: &[0xa8],
        }),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&children)),
        BorrowedData::Array(BorrowedDataValues::from_slice(&children)),
        BorrowedData::BinaryTime(&[0, 0, 0, 1]),
        BorrowedData::UtcTime(&[0, 0, 0, 1, 0, 0, 0, 0]),
        BorrowedData::ObjectIdentifier(oid(&[1, 2, 3])),
        BorrowedData::BooleanArray(BitString {
            unused_bits: 3,
            bytes: &[0xa8],
        }),
        BorrowedData::FloatingPoint(&[8, 63, 128, 0, 0]),
        BorrowedData::GeneralizedTime(b"20261011120000Z"),
        BorrowedData::MmsString(b"text"),
        BorrowedData::Bcd(1234),
    ];
    for (index, value) in values.into_iter().enumerate() {
        let id = u32::try_from(index).unwrap() + 20;
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_client_read(
                    arena,
                    len,
                    id,
                    50,
                    reference.as_ptr(),
                    reference.len(),
                    fc.as_ptr(),
                )
            }),
            0
        );
        let calls = backend.calls;
        assert_eq!(
            unsafe {
                openiec61850_arena_client_read(
                    arena,
                    len,
                    id,
                    50,
                    reference.as_ptr(),
                    reference.len(),
                    fc.as_ptr(),
                )
            },
            6
        );
        assert_eq!(backend.calls, calls);
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        let (actual, request) = decode_read_request_borrowed(data).unwrap();
        assert_eq!(actual, id);
        let BorrowedVariableAccess::ListOfVariables(vars) = request.variables else {
            panic!()
        };
        assert_eq!(
            vars.iter().next().unwrap().name,
            ObjectName::DomainSpecific {
                domain_id: b"LD",
                item_id: b"LLN0$ST$Mod$stVal"
            }
        );
        let results = [BorrowedAccessResult::Success(value)];
        let mut response = [0; 256];
        if index == 0 {
            let bad = [BorrowedAccessResult::Success(value); 2];
            let n = encode_read_response_into(
                id,
                BorrowedAccessResults::from_slice(&bad),
                &mut response,
            )
            .unwrap();
            peer.queue_data::<Infallible>(&response[..n]).unwrap();
            backend.rx = drain(peer, 1);
            accept_peer(arena, len, backend, 2);
            let mut out = OpenIec61850ArenaAccessResult {
                invoke_id: 99,
                ..Default::default()
            };
            assert_eq!(
                no_allocator(|| unsafe {
                    openiec61850_arena_client_take_access(
                        arena,
                        len,
                        1,
                        core::ptr::null_mut(),
                        0,
                        &raw mut out,
                    )
                }),
                8
            );
            assert_eq!(out.invoke_id, 99);
            let calls = backend.calls;
            assert_eq!(
                no_allocator(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
                0
            );
            assert_eq!(backend.calls, calls);
            assert_eq!(backend.tx, [] as [u8; 0]);
        }
        let n = encode_read_response_into(
            id,
            BorrowedAccessResults::from_slice(&results),
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut out = OpenIec61850ArenaAccessResult::default();
        let mut bytes = [0xa5; 256];
        let status = no_allocator(|| unsafe {
            openiec61850_arena_client_take_access(
                arena,
                len,
                1,
                core::ptr::null_mut(),
                0,
                &raw mut out,
            )
        });
        if out.value.length != 0 {
            assert_eq!(status, 5);
            assert_eq!(bytes, [0xa5; 256]);
            assert!(out.value.bytes.is_null());
            assert_eq!(
                no_allocator(|| unsafe {
                    openiec61850_arena_client_take_access(
                        arena,
                        len,
                        1,
                        bytes.as_mut_ptr(),
                        bytes.len(),
                        &raw mut out,
                    )
                }),
                0
            );
            assert_eq!(out.value.bytes, bytes.as_ptr());
            assert_eq!(&bytes[out.value.length..], &[0xa5; 256][out.value.length..]);
        } else {
            assert_eq!(status, 0);
        }
        assert_eq!(out.invoke_id, id);
        assert_eq!(out.failed, 0);
        match value {
            BorrowedData::Boolean(_) => {
                assert_eq!((out.value.kind, out.value.unsigned_value), (3, 1));
            }
            BorrowedData::Integer(_) => {
                assert_eq!((out.value.kind, out.value.signed_value), (5, -42));
            }
            BorrowedData::Unsigned(_) => {
                assert_eq!((out.value.kind, out.value.unsigned_value), (6, u64::MAX));
            }
            BorrowedData::Bcd(_) => {
                assert_eq!((out.value.kind, out.value.signed_value), (13, 1234));
            }
            BorrowedData::Array(_)
            | BorrowedData::Structure(_)
            | BorrowedData::ObjectIdentifier(_) => {
                assert_eq!(
                    decode_data_borrowed(&bytes[..out.value.length]).unwrap(),
                    value
                );
            }
            _ => {}
        }
        let write_id = id + 100;
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_client_write(
                    arena,
                    len,
                    write_id,
                    50,
                    reference.as_ptr(),
                    reference.len(),
                    fc.as_ptr(),
                    out.value,
                )
            }),
            0
        );
        let mut wire = drain_client(arena, len, backend);
        let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
            panic!()
        };
        let (actual, write) = decode_write_request_borrowed(data).unwrap();
        assert_eq!(actual, write_id);
        assert_eq!(write.values.iter().next().unwrap(), value);
        let n = encode_write_response_into(
            write_id,
            &[if index == 0 {
                WriteResult::Failure(3)
            } else {
                WriteResult::Success
            }],
            &mut response,
        )
        .unwrap();
        peer.queue_data::<Infallible>(&response[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        let mut written = OpenIec61850ArenaAccessResult::default();
        assert_eq!(
            no_allocator(|| unsafe {
                openiec61850_arena_client_take_access(
                    arena,
                    len,
                    1,
                    core::ptr::null_mut(),
                    0,
                    &raw mut written,
                )
            }),
            0
        );
        assert_eq!(
            (written.invoke_id, written.failed, written.access_error),
            (
                write_id,
                u32::from(index == 0),
                if index == 0 { 3 } else { 0 }
            )
        );
    }
    let invalid = OpenIec61850ArenaValue {
        kind: 17,
        bytes: b"short".as_ptr(),
        length: 5,
        ..Default::default()
    };
    let calls = backend.calls;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_write(
                arena,
                len,
                200,
                50,
                reference.as_ptr(),
                reference.len(),
                fc.as_ptr(),
                invalid,
            )
        }),
        1
    );
    assert_eq!(
        unsafe {
            openiec61850_arena_client_read(
                arena,
                len,
                200,
                50,
                reference.as_ptr(),
                reference.len(),
                b"ZZ".as_ptr(),
            )
        },
        1
    );
    assert_eq!(backend.calls, calls);
    // Invalid admission above did not consume the intended original identity.
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_read(
                arena,
                len,
                200,
                50,
                reference.as_ptr(),
                reference.len(),
                fc.as_ptr(),
            )
        }),
        0
    );
    let mut wire = drain_client(arena, len, backend);
    assert!(matches!(event(peer, &mut wire), BorrowedMmsEvent::Data(_)));
    let results = [BorrowedAccessResult::Failure(3)];
    let mut response = [0; 64];
    let n = encode_read_response_into(
        200,
        BorrowedAccessResults::from_slice(&results),
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut out = OpenIec61850ArenaAccessResult::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_take_access(
                arena,
                len,
                1,
                core::ptr::null_mut(),
                0,
                &raw mut out,
            )
        }),
        0
    );
    assert_eq!(
        (out.invoke_id, out.failed, out.access_error, out.value.kind),
        (200, 1, 3, 0)
    );
}
fn large_write_profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let mut contents = [b'x'; 850];
    let reference = b"LD/LLN0.Mod.stVal";
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_write(
                arena,
                len,
                901,
                50,
                reference.as_ptr(),
                reference.len(),
                b"ST".as_ptr(),
                OpenIec61850ArenaValue {
                    kind: 10,
                    bytes: contents.as_ptr(),
                    length: contents.len(),
                    ..Default::default()
                },
            )
        }),
        0
    );
    contents.fill(b'z'); // Queueing must copy the complete request before returning.
    let mut wire = drain_client(arena, len, backend);
    let mut offset = 0;
    let mut packets = 0;
    while offset < wire.bytes.len() {
        let packet = &wire.bytes[offset..];
        assert_eq!(&packet[..2], &[3, 0]);
        let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        assert!((7..=512).contains(&length));
        offset += length;
        packets += 1;
    }
    assert_eq!(offset, wire.bytes.len());
    assert!(packets > 1);
    let BorrowedMmsEvent::Data(payload) = event(peer, &mut wire) else {
        panic!()
    };
    let (id, request) = decode_write_request_borrowed(payload).unwrap();
    assert_eq!(id, 901);
    assert_eq!(
        request.values.iter().next(),
        Some(BorrowedData::VisibleString(&[b'x'; 850]))
    );
    let mut response = [0; 64];
    let used = encode_write_response_into(id, &[WriteResult::Success], &mut response).unwrap();
    peer.queue_data::<Infallible>(&response[..used]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut result = OpenIec61850ArenaAccessResult::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_take_access(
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
    assert_eq!((result.invoke_id, result.failed), (901, 0));
}
