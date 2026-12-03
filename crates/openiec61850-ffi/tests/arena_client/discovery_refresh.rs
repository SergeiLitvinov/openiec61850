//! Allocation-counted refresh over the original C region, registry and fragmented transport.
use super::*;
use openiec61850_mms::services::{
    decode_get_name_list_request, encode_get_name_list_response_into,
};

fn generation(arena: *mut core::ffi::c_void, len: usize) -> u64 {
    let mut value = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_generation(arena, len, &raw mut value)
        }),
        0
    );
    value
}

fn empty_reply(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    id: u32,
    progress: &mut OpenIec61850ArenaDiscoveryProgress,
) {
    let mut request = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
        panic!("directory request")
    };
    let (actual, query) = decode_get_name_list_request(data).unwrap();
    assert_eq!(actual, id);
    assert_eq!(query.continue_after, None);
    let mut response = [0; 64];
    let n = encode_get_name_list_response_into(id, &[], false, &mut response).unwrap();
    peer.queue_data::<Infallible>(&response[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_accept(arena, len, 1, progress) }),
        0
    );
}

#[allow(
    clippy::too_many_lines,
    reason = "same allocation-counted region checks terminal refresh, retained DATA, local cancellation and stale invoke fences"
)]
pub(super) fn profile(
    arena: *mut core::ffi::c_void,
    len: usize,
    backend: &mut Backend,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    automatic: bool,
) {
    let mut p = OpenIec61850ArenaDiscoveryProgress {
        state: 99,
        pages: 999,
        ..Default::default()
    };
    let base = if automatic { 6150 } else { 5250 };
    assert_eq!(generation(arena, len), 1);
    // Validate outputs before touching the live region, including overlapping/misaligned ones.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 60, arena.cast())
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_generation(arena, len, core::ptr::null_mut())
        }),
        1
    );
    for deadline in [1, 101] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_restart(arena, len, 1, deadline, &raw mut p)
            }),
            1
        );
        assert_eq!((p.state, p.pages), (99, 999));
        assert_eq!(generation(arena, len), 1);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 60, &raw mut p)
        }),
        0
    );
    assert_eq!(generation(arena, len), 2);
    assert_eq!(
        (p.state, p.pages, p.attributes, p.has_pending, p.deadline_ms),
        (1, 0, 0, 0, 60)
    );
    let mut count = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_variable_count(arena, len, 0, &raw mut count)
        }),
        6
    );
    assert_eq!(count, 77);
    // An active fresh observation cannot be superseded even before its first request.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 70, &raw mut p)
        }),
        6
    );
    for i in 0..if automatic { 1 } else { 3 } {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_next(arena, len, 1, base + i, &raw mut p)
            }),
            0
        );
        empty_reply(arena, len, backend, peer, base + i, &mut p);
    }
    assert_eq!(p.state, 3);
    assert_eq!(p.scopes, if automatic { 0 } else { 3 });
    assert_eq!(p.attributes, 0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_cancel(arena, len, &raw mut p) }),
        0
    );
    assert_eq!(p.state, 3); // Completed results remain readable until explicit restart.
    assert_eq!(generation(arena, len), 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 70, &raw mut p)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, base + 10, &raw mut p)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, u32::MAX, &raw mut p)
        }),
        6
    ); // Failed admission must not consume the cross-generation ID range.
    // Keep an actual old response in DATA while locally cancelling its request.
    let mut bytes = [0; 64];
    let n = encode_get_name_list_response_into(base + 10, &[b"old"], false, &mut bytes).unwrap();
    peer.queue_data::<Infallible>(&bytes[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_cancel(arena, len, &raw mut p) }),
        0
    );
    assert_eq!((p.state, p.has_pending, p.pages), (4, 0, 0));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 80, &raw mut p)
        }),
        6
    );
    assert_eq!(generation(arena, len), 3);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 80, &raw mut p)
        }),
        0
    );
    assert_eq!(generation(arena, len), 4);
    // Retired ID cannot be reused by a refreshed observation.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, base + 10, &raw mut p)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, base + 11, &raw mut p)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    peer.queue_data::<Infallible>(&bytes[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
        }),
        8
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_inspect(arena, len, &raw mut p) }),
        0
    );
    assert_eq!(
        (p.state, p.has_pending, p.invoke_id, p.pages),
        (1, 1, base + 11, 0)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
        0
    );
    let n = encode_get_name_list_response_into(base + 11, &[b"LD0"], true, &mut bytes).unwrap();
    peer.queue_data::<Infallible>(&bytes[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
        }),
        0
    );
    assert_eq!((p.state, p.has_pending, p.pages), (1, 0, 1));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, base + 12, &raw mut p)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    let BorrowedMmsEvent::Data(data) = event(peer, &mut request) else {
        panic!("continued directory request");
    };
    let (id, query) = decode_get_name_list_request(data).unwrap();
    assert_eq!(id, base + 12);
    assert_eq!(query.continue_after, Some(b"LD0".as_slice()));
    for (names, more) in [
        (&[b"LD1".as_slice(), b"LD0".as_slice()][..], false),
        (&[][..], true),
    ] {
        let n = encode_get_name_list_response_into(id, names, more, &mut bytes).unwrap();
        peer.queue_data::<Infallible>(&bytes[..n]).unwrap();
        backend.rx = drain(peer, 1);
        accept_peer(arena, len, backend, 2);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
            }),
            8
        );
        assert_eq!(
            (p.state, p.has_pending, p.invoke_id, p.pages),
            (1, 1, id, 1)
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_client_discovery_inspect(arena, len, &raw mut p)
            }),
            0
        );
        assert_eq!(
            (p.state, p.has_pending, p.invoke_id, p.pages),
            (1, 1, id, 1)
        );
        assert_eq!(generation(arena, len), 4);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_arena_client_discard_data(arena, len) }),
            0
        );
    }
    let n = encode_get_name_list_response_into(id, &[b"LD1"], false, &mut bytes).unwrap();
    peer.queue_data::<Infallible>(&bytes[..n]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_accept(arena, len, 1, &raw mut p)
        }),
        0
    );
    assert_eq!((p.has_pending, p.pages), (0, 2));
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_cancel(arena, len, &raw mut p) }),
        0
    );
    assert_eq!((p.state, p.has_pending), (4, 0));
    // Cancelling discovery must leave unrelated operations on the same association intact.
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_identify(arena, len, base + 20, 90) }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_cancel(arena, len, &raw mut p) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 80, &raw mut p)
        }),
        6
    );
    let mut response = [0; 64];
    let length = openiec61850_mms::confirmed::encode_identify_response_into(
        base + 20,
        openiec61850_mms::confirmed::IdentifyResponse {
            vendor_name: b"v",
            model_name: b"m",
            revision: b"r",
        },
        &mut response,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&response[..length]).unwrap();
    backend.rx = drain(peer, 1);
    accept_peer(arena, len, backend, 2);
    let mut info = OpenIec61850ArenaIdentity::default();
    let mut bytes = [0; 8];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_take_identify(
                arena,
                len,
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut info,
            )
        }),
        0
    );
    assert_eq!(info.invoke_id, base + 20);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 80, &raw mut p)
        }),
        0
    );
    assert_eq!(generation(arena, len), 5);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_next(arena, len, 1, u32::MAX, &raw mut p)
        }),
        0
    );
    let mut request = drain_client(arena, len, backend);
    assert!(matches!(
        event(peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_arena_client_discovery_cancel(arena, len, &raw mut p) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_client_discovery_restart(arena, len, 1, 90, &raw mut p)
        }),
        6
    );
    assert_eq!(generation(arena, len), 5);
    assert_eq!((p.state, p.deadline_ms), (4, 80));
}
