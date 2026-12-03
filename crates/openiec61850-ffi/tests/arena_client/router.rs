//! Timed native multi-stream recovery inside the serialized allocation-counted fixture.
use super::*;

#[allow(
    clippy::too_many_lines,
    reason = "Keep single-stream expiry, completed output and continuity recovery in one serialized scenario"
)]
pub(super) fn timed_single_profile(arena: *mut core::ffi::c_void, len: usize, epoch: u64) {
    let mut event = OpenIec61850ArenaReportEvent::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_reset(arena, len, 0, epoch, &raw mut event)
        }),
        0
    );
    let mut wire = [0; 256];
    let n = stream_wire(&mut wire, 7, 0, true, false, 1, b"events");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_push_with_deadline(
                arena,
                len,
                epoch,
                wire.as_ptr(),
                n,
                10,
                20,
                &raw mut event,
            )
        }),
        0
    );
    assert_eq!(event.state, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_push_with_deadline(
                arena,
                len,
                epoch,
                wire.as_ptr(),
                n,
                11,
                30,
                &raw mut event,
            )
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_push(arena, len, epoch, wire.as_ptr(), n, &raw mut event)
        }),
        6
    );
    let mut deadline = 999;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_partial_deadline(arena, len, &raw mut deadline)
        }),
        0
    );
    assert_eq!(deadline, 20);
    let mut expired = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_expire_partial(arena, len, 9, &raw mut expired)
        }),
        6
    );
    assert_eq!(expired, 77);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_expire_partial(arena, len, 20, &raw mut expired)
        }),
        0
    );
    assert_eq!(expired, 1);
    for sub in [0, 1] {
        let n = stream_wire(&mut wire, 8, sub, sub == 0, false, 1, b"events");
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_push_with_deadline(
                    arena,
                    len,
                    epoch,
                    wire.as_ptr(),
                    n,
                    21 + u64::from(sub),
                    30,
                    &raw mut event,
                )
            }),
            0
        );
    }
    assert_eq!((event.state, event.continuity), (2, 3));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_expire_partial(arena, len, 30, &raw mut expired)
        }),
        0
    );
    assert_eq!(expired, 0);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_reset(arena, len, 1, epoch, &raw mut event)
        }),
        0
    );
    assert_eq!(event.state, 2);
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep original queue publication and atomic expiry recovery together"
)]
pub(super) fn timed_profile(arena: *mut core::ffi::c_void, len: usize, epoch: u64) {
    let mut wire = [0; 256];
    let mut event = OpenIec61850ArenaReportRouteEvent {
        stream: usize::MAX,
        delivery: 0,
        continuity: 0,
        reports: 0,
        retained_bytes: 0,
        epoch,
    };
    let n = stream_wire(&mut wire, 3, 0, true, false, 1, b"events");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push_with_deadline(
                arena,
                len,
                epoch,
                arena.cast(),
                n,
                10,
                20,
                &raw mut event,
            )
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push_with_deadline(
                arena,
                len,
                epoch,
                wire.as_ptr(),
                n,
                10,
                20,
                &raw mut event,
            )
        }),
        0
    );
    let retained = event.retained_bytes;
    assert_eq!(event.reports, 1);
    let mut deadline = 777;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_partial_deadline(arena, len, 0, &raw mut deadline)
        }),
        0
    );
    assert_eq!(deadline, 20);
    for out in [core::ptr::null_mut(), arena.cast()] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_partial_deadline(arena, len, 0, out)
            }),
            1
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_partial_deadline(arena, len, 2, &raw mut deadline)
        }),
        1
    );
    assert_eq!(deadline, 20);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push_with_deadline(
                arena,
                len,
                epoch,
                wire.as_ptr(),
                n,
                12,
                30,
                &raw mut event,
            )
        }),
        6
    );
    assert_eq!(event.stream, usize::MAX);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push(
                arena,
                len,
                epoch,
                wire.as_ptr(),
                n,
                &raw mut event,
            )
        }),
        6
    );
    let n = stream_wire(&mut wire, 700, 0, false, false, 1, b"other");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push_with_deadline(
                arena,
                len,
                epoch,
                wire.as_ptr(),
                n,
                30,
                40,
                &raw mut event,
            )
        }),
        0
    );
    assert_eq!((event.stream, event.reports, event.continuity), (1, 1, 1));
    let mut expired = 777;
    for out in [core::ptr::null_mut(), arena.cast()] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_expire_partials(arena, len, 30, out)
            }),
            1
        );
    }
    // Queue 0 is expired, but the other stream's clock regresses. Preflight must be atomic.
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_expire_partials(arena, len, 20, &raw mut expired)
        }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_expire_next_partial(arena, len, 20, &raw mut expired)
        }),
        6
    );
    assert_eq!(expired, 777);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_inspect(arena, len, 0, &raw mut event)
        }),
        0
    );
    assert_eq!(event.retained_bytes, retained);
    for expected in [0, usize::MAX] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_expire_next_partial(
                    arena,
                    len,
                    30,
                    &raw mut expired,
                )
            }),
            0
        );
        assert_eq!(expired, expected);
    }

    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_expire_partials(arena, len, 30, &raw mut expired)
        }),
        0
    );
    assert_eq!(expired, 0);
    for index in [0, 1] {
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_partial_deadline(
                    arena,
                    len,
                    index,
                    &raw mut deadline,
                )
            }),
            0
        );
        assert_eq!(deadline, 0);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_arena_report_router_inspect(arena, len, index, &raw mut event)
            }),
            0
        );
        assert_eq!(event.reports, 1);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_release(arena, len, 0, 0, &raw mut event)
        }),
        0
    );
    let n = stream_wire(&mut wire, 4, 0, false, false, 1, b"events");
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_report_router_push_with_deadline(
                arena,
                len,
                epoch,
                wire.as_ptr(),
                n,
                31,
                40,
                &raw mut event,
            )
        }),
        0
    );
    assert_eq!(event.continuity, 3); // Expired sequence 3 never advanced the baseline.
}
