//! Allocation-counted real fragmented MMS association in the freestanding API profile.
#![allow(
    dead_code,
    reason = "Shared peer fixture also supports other service profiles"
)]
include!("../../openiec61850-mms/tests/support/borrowed_mms.rs");
use openiec61850_ffi::*;
use openiec61850_mms::error_pdu::*;
use openiec61850_mms::{data::*, variable_access::*};
include!("support/arena_mms.rs");
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One serialized allocator counter covers the complete association lifecycle"
)]
fn caller_mms_association_and_failures_without_allocation() {
    assert_ne!(
        openiec61850_build_features() & OPENIEC61850_BUILD_CALLER_MMS,
        0
    );
    let config = OpenIec61850ArenaClientConfig {
        maximum_pdu: 1024,
        maximum_packet: 512,
        maximum_operations: 4,
        deadline_ms: 100,
    };
    let mut layout = OpenIec61850ArenaClientLayout::default();
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_layout(config, &raw mut layout) }),
        0
    );
    assert!(layout.alignment <= core::mem::align_of::<u64>());
    let mut memory = vec![0u64; layout.bytes.div_ceil(8)];
    let arena = memory.as_mut_ptr().cast();
    let len = memory.len() * 8;
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_init(arena, len, config) }),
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
    let mut peer = server_with_tsdu_limit(&mut storage, &mut upper, true, 1024);
    let mut cr = drain_client(arena, len, &mut backend);
    let (connection, tail) = decode_connection_packet(&cr.bytes).unwrap();
    assert_eq!(tail, [] as [u8; 0]);
    assert_eq!(connection.parameter(0xc0).unwrap(), Some(&[8][..]));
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
    let mut transmit_limit = 99;
    let before_query = backend.calls;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_transmit_limit(arena, len, &raw mut transmit_limit)
        }),
        0
    );
    assert_eq!(transmit_limit, 1024);
    let mut framed_limit = 0;
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_framed_transmit_limit(arena, len, &raw mut framed_limit)
        }),
        0
    );
    assert!((128..=transmit_limit).contains(&framed_limit));
    assert_eq!(backend.calls, before_query);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_identify(arena, len, 7, 50) }),
        0
    );
    let mut request = drain_client(arena, len, &mut backend);
    assert!(matches!(
        event(&mut peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    let mut handler = |input: &[u8], out: &mut [u8]| -> Result<usize, Infallible> {
        let id = decode_confirmed_request(input).unwrap().invoke_id;
        Ok(encode_identify_response_into(
            id,
            IdentifyResponse {
                vendor_name: b"vendor",
                model_name: b"model",
                revision: b"1",
            },
            out,
        )
        .unwrap())
    };
    peer.dispatch_received_pdu::<Infallible, _>(&mut [0; 256], &mut handler)
        .unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 2);
    let calls = backend.calls;
    assert_eq!(poll(arena, len, &mut backend).kind, 2);
    assert_eq!(backend.calls, calls);
    let mut identity = OpenIec61850ArenaIdentity::default();
    let mut bytes = [0xa5; 64];
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_take_identify(
                arena,
                len,
                1,
                bytes.as_mut_ptr(),
                1,
                &raw mut identity,
            )
        }),
        5
    );
    assert_eq!(
        (
            identity.invoke_id,
            identity.vendor_bytes,
            identity.model_bytes,
            identity.revision_bytes
        ),
        (7, 6, 5, 1)
    );
    assert_eq!(bytes, [0xa5; 64]);
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_take_identify(
                arena,
                len,
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut identity,
            )
        }),
        0
    );
    assert_eq!(&bytes[..12], b"vendormodel1");
    read_write_profile(arena, len, &mut backend, &mut peer);
    large_write_profile(arena, len, &mut backend, &mut peer);
    assert_eq!(
        unsafe {
            openiec61850_arena_client_take_identify(
                arena,
                len,
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut identity,
            )
        },
        6
    );
    assert_eq!(
        unsafe { openiec61850_arena_client_identify(arena, len, 8, 50) },
        0
    );
    let mut request = drain_client(arena, len, &mut backend);
    assert!(matches!(
        event(&mut peer, &mut request),
        BorrowedMmsEvent::Data(_)
    ));
    let mut negative = [0; 128];
    let n = encode_confirmed_error_into(
        ConfirmedErrorPdu {
            invoke_id: 8,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass { class: 7, value: 3 },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        ErrorPduLimits::default(),
        &mut negative,
    )
    .unwrap();
    peer.queue_data::<Infallible>(&negative[..n]).unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 2);
    let mut failure = OpenIec61850ArenaNegative::default();
    assert_eq!(
        no_allocator(|| unsafe {
            openiec61850_arena_client_take_negative(arena, len, 1, &raw mut failure)
        }),
        0
    );
    assert_eq!(
        (
            failure.invoke_id,
            failure.kind,
            failure.category,
            failure.value
        ),
        (8, 1, 7, 3)
    );
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_close(arena, len, 0) }),
        0
    );
    let mut request = drain_client(arena, len, &mut backend);
    assert_eq!(
        event(&mut peer, &mut request),
        BorrowedMmsEvent::ConcludeRequested
    );
    peer.respond_conclude::<Infallible>().unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 3);
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_close(arena, len, 1) }),
        0
    );
    let mut request = drain_client(arena, len, &mut backend);
    assert!(matches!(
        event(&mut peer, &mut request),
        BorrowedMmsEvent::ReleaseRequested(_)
    ));
    peer.respond_release::<Infallible>(release_response(ReleaseResponseReason::Normal))
        .unwrap();
    backend.rx = drain(&mut peer, 1);
    accept_peer(arena, len, &mut backend, 4);

    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_deinit(arena, len) }),
        0
    );
    assert_eq!(
        no_allocator(|| unsafe { openiec61850_arena_client_deinit(arena, len) }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    // Failure, timeout and cancellation must not allocate or call back after termination.
    for mode in 0..3 {
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_client_init(arena, len, config) }),
            0
        );
        backend.fail = mode == 0;
        let io = OpenIec61850ArenaClientIo {
            context: core::ptr::from_mut(&mut backend).cast(),
            receive: Some(receive),
            transmit: Some(transmit),
        };
        let mut event = OpenIec61850ArenaClientEvent::default();
        let (now, cancelled) = match mode {
            1 => (100, 0),
            2 => (1, 1),
            _ => (1, 0),
        };
        assert_ne!(
            no_allocator(|| unsafe {
                openiec61850_arena_client_poll(arena, len, io, now, cancelled, &raw mut event)
            }),
            0
        );
        let calls = backend.calls;
        assert_ne!(
            no_allocator(|| unsafe {
                openiec61850_arena_client_poll(arena, len, io, 1, 0, &raw mut event)
            }),
            0
        );
        assert_eq!(backend.calls, calls);
        assert_eq!(
            no_allocator(|| unsafe { openiec61850_arena_client_deinit(arena, len) }),
            0
        );
    }
}

#[path = "caller_mms/client_group.rs"]
mod client_group;
#[path = "caller_mms/group.rs"]
mod group;
