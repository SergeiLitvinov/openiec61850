//! Immutable C query, whole-query cycle/byte/count bounds and complete-only flat publication.
use super::*;
pub(crate) fn scan_config() -> OpenIec61850ArenaJournalScanConfig {
    OpenIec61850ArenaJournalScanConfig {
        page: config(0),
        maximum_pages: 4,
        maximum_entries: 8,
        maximum_pdu_bytes: 4096,
        maximum_comparisons: 128,
        maximum_query_bytes: 256,
    }
}
fn begin(
    arena: *mut core::ffi::c_void,
    len: usize,
    c: OpenIec61850ArenaJournalScanConfig,
    q: OpenIec61850ArenaJournalQuery,
) {
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_journal_scan_begin(arena, len, 1, 50, c, q)
        }),
        0
    );
}
fn next(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    remaining: i32,
) {
    let mut p = OpenIec61850ArenaJournalScanProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_journal_scan_next(arena, len, 1, id, &raw mut p)
        }),
        0
    );
    assert_eq!((p.has_pending, p.invoke_id, p.last_id), (1, id, id));
    let mut wire = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut wire) else {
        panic!()
    };
    let (actual, q) = decode_read_journal_request_borrowed(data, JournalLimits::default()).unwrap();
    assert_eq!(actual, id);
    assert_eq!(
        q.name,
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"LLN0$Log"
        }
    );
    assert_eq!(q.stop, Some(JournalStop::Entries(remaining)));
    if remaining != -3 {
        assert!(q.after.is_some());
    }
}
fn page(id: u32, entry: &[u8], more: bool, buffer: &mut [u8]) -> usize {
    let values = [(b"tag".as_slice(), &[0x85, 1, 7][..])];
    let entries = [BorrowedJournalDataEntry {
        entry_id: entry,
        time: &[0, 0, 0, 1],
        variables: BorrowedJournalEncodedVariables::from_slice(&values),
    }];
    encode_read_journal_response_into(id, &entries, more, JournalLimits::default(), buffer).unwrap()
}
fn inspect(arena: *mut core::ffi::c_void, len: usize) -> OpenIec61850ArenaJournalScanProgress {
    let mut p = OpenIec61850ArenaJournalScanProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_journal_scan_inspect(arena, len, &raw mut p)
        }),
        0
    );
    p
}
fn end(arena: *mut core::ffi::c_void, len: usize, cancel: u32) {
    let mut p = OpenIec61850ArenaJournalScanProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_journal_scan_end(arena, len, cancel, &raw mut p)
        }),
        0
    );
    assert_eq!(p.has_pending, 0);
}
fn size(arena: *mut core::ffi::c_void, len: usize, status: i32) -> OpenIec61850ArenaJournalPage {
    let mut result = OpenIec61850ArenaJournalPage::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_journal_scan_take(
                arena,
                len,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
                &raw mut result,
            )
        }),
        status
    );
    result
}
fn completed(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    let c = scan_config();
    let mut q = query();
    let mut item = *b"LLN0$Log";
    q.name.item = item.as_ptr();
    begin(arena, len, c, q);
    item.fill(b'x');
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_status(arena, len, 15999, 50, 0) }),
        6
    );
    let mut buffer = [0; 512];
    let mut bytes = 0;
    for i in 0u8..3 {
        let id = 16000 + u32::from(i);
        next(arena, len, backend, peer, id, -3 + i32::from(i));
        size(arena, len, 6);
        let n = page(id, &[i], true, &mut buffer);
        bytes += n;
        held(arena, len, backend, peer, &buffer[..n]);
        let mut progress = OpenIec61850ArenaJournalScanProgress::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_journal_scan_accept(arena, len, 1, &raw mut progress)
            }),
            0
        );
        assert_eq!(
            (progress.pages, progress.entries, progress.has_pending),
            (usize::from(i) + 1, usize::from(i) + 1, 0)
        );
        assert_eq!(progress.first_id, 16000);
    }
    assert_eq!(inspect(arena, len).phase, 2); // Requested count completes even while peer has more.
    let meta = size(arena, len, 5);
    assert_eq!(
        (
            meta.entries,
            meta.variables,
            meta.encoded_size,
            meta.invoke_id,
            meta.more_follows
        ),
        (3, 3, bytes, 0, 0)
    );
    let mut entries = [core::mem::MaybeUninit::<OpenIec61850ArenaJournalEntry>::uninit(); 3];
    let mut variables = [core::mem::MaybeUninit::<OpenIec61850ArenaJournalVariable>::uninit(); 3];
    let mut bank = [0xaa; 512];
    let mut result = OpenIec61850ArenaJournalPage::default();
    for _ in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_journal_scan_take(
                    arena,
                    len,
                    entries.as_mut_ptr().cast(),
                    3,
                    variables.as_mut_ptr().cast(),
                    3,
                    bank.as_mut_ptr(),
                    bank.len(),
                    &raw mut result,
                )
            }),
            0
        );
        for i in 0..3 {
            let entry = unsafe { entries[i].assume_init() };
            let variable = unsafe { variables[i].assume_init() };
            assert_eq!(entry.first_variable, i);
            assert_eq!(entry.variable_count, 1);
            assert_eq!(unsafe { *entry.entry_id.bytes }, u8::try_from(i).unwrap());
            assert_eq!((variable.value.kind, variable.value.signed_value), (5, 7));
            assert_eq!(
                unsafe { core::slice::from_raw_parts(variable.tag.bytes, variable.tag.length) },
                b"tag"
            );
        }
    }
    end(arena, len, 0);
    assert_eq!(unsafe { *entries[2].assume_init().entry_id.bytes }, 2);
}
fn rejection(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    comparisons: bool,
) {
    let mut c = scan_config();
    if comparisons {
        c.maximum_comparisons = 1;
    }
    begin(arena, len, c, query());
    let mut buffer = [0; 512];
    let mut p = OpenIec61850ArenaJournalScanProgress::default();
    let admitted = if comparisons { 2 } else { 1 };
    for i in 0u8..admitted {
        let id = 16100 + u32::from(i);
        next(arena, len, backend, peer, id, -3 + i32::from(i));
        let n = page(id, &[i], true, &mut buffer);
        held(arena, len, backend, peer, &buffer[..n]);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_journal_scan_accept(arena, len, 1, &raw mut p)
            }),
            0
        );
    }
    let id = 16100 + u32::from(admitted);
    next(arena, len, backend, peer, id, -3 + i32::from(admitted));
    let prior = inspect(arena, len);
    let n = page(id, &[if comparisons { 2 } else { 0 }], false, &mut buffer);
    held(arena, len, backend, peer, &buffer[..n]);
    for _ in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_journal_scan_accept(arena, len, 1, &raw mut p)
            }),
            8
        );
    }
    let after = inspect(arena, len);
    assert_eq!(
        (
            after.pages,
            after.entries,
            after.pdu_bytes,
            after.comparisons,
            after.invoke_id
        ),
        (
            prior.pages,
            prior.entries,
            prior.pdu_bytes,
            prior.comparisons,
            id
        )
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_journal_scan_end(arena, len, 0, &raw mut p)
        }),
        6
    );
    size(arena, len, 6);
    end(arena, len, 1);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
        0
    );
}
fn negative(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    begin(arena, len, scan_config(), query());
    next(arena, len, backend, peer, 16200, -3);
    let mut buffer = [0; 128];
    let n = encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 16200,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass { class: 7, value: 3 },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        ErrorPduLimits::default(),
        &mut buffer,
    )
    .unwrap();
    held(arena, len, backend, peer, &buffer[..n]);
    let mut error = OpenIec61850ArenaNegative::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_negative(arena, len, 1, &raw mut error)
        }),
        0
    );
    assert_eq!(error.invoke_id, 16200);
    assert_eq!(inspect(arena, len).phase, 3);
    size(arena, len, 6);
    end(arena, len, 0);
}
fn quota(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    kind: u32,
) {
    let mut c = scan_config();
    let mut q = query();
    if kind == 0 {
        c.maximum_pdu_bytes = 1;
    }
    if kind == 1 {
        c.maximum_pages = 1;
    }
    if kind == 2 {
        q.after_time = [0u8, 0, 0, 1].as_ptr();
        q.after_time_length = 4;
        q.after_id = [0u8].as_ptr();
        q.after_id_length = 1;
    }
    begin(arena, len, c, q);
    next(arena, len, backend, peer, 16300, -3);
    let mut buffer = [0; 512];
    let n = page(16300, &[0], true, &mut buffer);
    held(arena, len, backend, peer, &buffer[..n]);
    let mut p = OpenIec61850ArenaJournalScanProgress::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_journal_scan_accept(arena, len, 1, &raw mut p)
        }),
        8
    );
    let p = inspect(arena, len);
    assert_eq!(
        (p.pages, p.pdu_bytes, p.invoke_id, p.has_pending),
        (0, 0, 16300, 1)
    );
    assert_eq!(p.cursors, usize::from(kind == 2));
    end(arena, len, 1);
    assert_eq!(
        unsafe { openiec61850_arena_client_discard_data(arena, len) },
        0
    );
}
#[allow(
    clippy::too_many_lines,
    reason = "Independent serialized client fixture verifies deadline fencing without moving the main association clock"
)]
fn deadline() {
    let config = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 100,
    };
    let mut layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe {
            openiec61850_arena_client_journal_scan_layout(config, scan_config(), &raw mut layout)
        },
        0
    );
    let mut memory = vec![0u64; layout.bytes.div_ceil(8)];
    let arena = memory.as_mut_ptr().cast();
    let len = memory.len() * 8;
    assert_eq!(
        unsafe { openiec61850_arena_client_init(arena, len, config) },
        0
    );
    let mut backend = Backend {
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
    let mut cr = drain_client(arena, len, &mut backend);
    pump(&mut peer, &mut cr);
    assert!(peer.process_next::<Infallible>(1).unwrap().is_none());
    backend.rx = drain(&mut peer, 1);
    while backend.rx.offset != backend.rx.bytes.len() {
        poll(arena, len, &mut backend);
    }
    let mut cp = drain_client(arena, len, &mut backend);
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
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_journal_scan_begin(arena, len, 1, 2, scan_config(), query())
        }),
        0
    );
    next(arena, len, &mut backend, &mut peer, 16400, -3);
    let calls = backend.calls;
    let io = OpenIec61850ArenaClientIo {
        context: core::ptr::from_mut(&mut backend).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
    };
    let mut result = OpenIec61850ArenaClientEvent::default();
    for _ in 0..2 {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_poll(arena, len, io, 2, 0, &raw mut result)
            }),
            8
        );
    }
    assert_eq!(backend.calls, calls);
    let p = inspect(arena, len);
    assert_eq!((p.phase, p.has_pending, p.invoke_id), (3, 1, 16400));
    size(arena, len, 6);
    end(arena, len, 1);
    assert_eq!(unsafe { openiec61850_arena_client_deinit(arena, len) }, 0);
}
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
) {
    completed(arena, len, backend, peer);
    rejection(arena, len, backend, peer, false);
    rejection(arena, len, backend, peer, true);
    negative(arena, len, backend, peer);
    for kind in 0..3 {
        quota(arena, len, backend, peer, kind);
    }
    deadline();
}
