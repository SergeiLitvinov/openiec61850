//! Library-owned memory is the original no-heap arena, with one explicit allocation.
use super::*;
pub(super) fn profile() {
    let config = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 1,
        deadline_ms: 100,
    };
    let mut handle = core::ptr::null_mut();
    let mut invalid = config;
    invalid.maximum_operations = 0;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_create(invalid, &raw mut handle) }),
        1
    );
    assert!(handle.is_null());
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_create(config, core::ptr::null_mut()) }),
        1
    );
    ALLOCATIONS.with(|v| v.set(0));
    COUNTING.with(|v| v.set(true));
    let status = unsafe { openiec61850_client_create(config, &raw mut handle) };
    COUNTING.with(|v| v.set(false));
    assert_eq!(status, 0);
    assert_eq!(ALLOCATIONS.with(core::cell::Cell::get), 1);
    assert!(!handle.is_null());
    let original = handle;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_create(invalid, &raw mut handle) }),
        1
    );
    assert_eq!(handle, original);
    let mut backend = Backend {
        rx: Wire::default(),
        tx: Vec::with_capacity(4096),
        calls: 0,
        fail: false,
    };
    let io = OpenIec61850ArenaClientIo {
        context: core::ptr::from_mut(&mut backend).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
    };
    // Outputs overlapping the private allocation are refused before callback entry.
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_poll(handle, io, 1, 0, handle.cast()) }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_transmit_limit(handle, handle.cast()) }),
        1
    );
    assert_eq!(backend.calls, 0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_framed_transmit_limit(handle, handle.cast()) }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let mut framed = 99;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_framed_transmit_limit(handle, &raw mut framed) }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(framed, 99);
    let mut limit = 0;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_transmit_limit(handle, &raw mut limit) }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        limit, 0,
        "negotiated limit is unavailable before association"
    );
    let mut event = OpenIec61850ArenaClientEvent::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_poll(handle, io, 1, 0, &raw mut event) }),
        0
    );
    assert!(backend.calls > 0);
    assert_ne!(
        no_alloc(|| unsafe { openiec61850_client_poll(handle, io, 1, 1, &raw mut event) }),
        0
    );
    let calls = backend.calls;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(handle) }),
        0
    );
    assert_eq!(backend.calls, calls, "destruction must perform no I/O");
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(core::ptr::null_mut()) }),
        0
    );
    foreign(config);
    invalid_layouts(config);
}
fn invalid_layouts(config: OpenIec61850ArenaClientConfig) {
    let mut base = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_client_layout(config, &raw mut base) },
        0
    );
    for memory in [
        OpenIec61850ArenaClientLayout {
            bytes: base.bytes - 1,
            alignment: base.alignment,
        },
        OpenIec61850ArenaClientLayout {
            bytes: base.bytes,
            alignment: 0,
        },
        OpenIec61850ArenaClientLayout {
            bytes: base.bytes,
            alignment: base.alignment + 1,
        },
        OpenIec61850ArenaClientLayout {
            bytes: usize::MAX,
            alignment: base.alignment,
        },
    ] {
        let previous = core::ptr::dangling_mut::<OpenIec61850Client>();
        let mut out = previous;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_client_create_with_layout(config, memory, &raw mut out)
            }),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(out, previous);
    }
}
fn foreign(config: OpenIec61850ArenaClientConfig) {
    let mut layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        unsafe { openiec61850_arena_client_layout(config, &raw mut layout) },
        0
    );
    let allocation = Layout::from_size_align(layout.bytes, layout.alignment).unwrap();
    let arena = unsafe { std::alloc::alloc_zeroed(allocation) };
    assert!(!arena.is_null());
    assert_eq!(
        unsafe { openiec61850_arena_client_init(arena.cast(), layout.bytes, config) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_client_destroy(arena.cast()) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    let mut limit = 0;
    assert_eq!(
        unsafe { openiec61850_client_transmit_limit(arena.cast(), &raw mut limit) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    // Rejection did not destroy or free caller memory.
    assert_eq!(
        unsafe { openiec61850_arena_client_deinit(arena.cast(), layout.bytes) },
        0
    );
    unsafe { std::alloc::dealloc(arena, allocation) };
}
