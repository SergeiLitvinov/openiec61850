//! Move original owners without invalidating old source queues or requerying metadata.
use super::*;
pub(super) fn profile(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    config: OpenIec61850ArenaRcbConfig,
) {
    let (pool, q) = create(c);
    let mut p = OpenIec61850ArenaRcbProgress::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_park(c.raw, 1, 0, &raw mut p) }),
        0
    );
    assert_eq!(p.phase, 13);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_rcb_pool_destroy(pool) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(c.raw) }),
        6
    );
    duplicates(c, config, &mut p);
    let different = OpenIec61850ArenaIdentifier {
        bytes: b"other".as_ptr(),
        length: 5,
    };
    let other = OpenIec61850ArenaRcbConfig {
        instance: different,
        report_id: different,
        ..config
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_begin(c.raw, 1, 50, other, &raw mut p) }),
        0
    );
    busy(c, &mut p);
    let mut bytes = [0; 256];
    let n = queue::encoded(&mut bytes, 1, false);
    c.reply(peer, &bytes[..n]);
    let mut event = OpenIec61850ArenaReportRouteEvent {
        stream: 99,
        delivery: 0,
        continuity: 0,
        reports: 0,
        retained_bytes: 0,
        epoch: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_route_report_queue(c.raw, 1, q, &raw mut event) }),
        0
    );
    queue::front(q, config.class, 1);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_release(q, 0, &raw mut event) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_end(c.raw, 1, &raw mut p) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_rcb_pool_inspect(pool, 0, &raw mut p) }),
        0
    );
    assert_eq!(p.phase, 13);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_rcb_pool_discard(pool, 0, 0, &raw mut p) }),
        6
    );
    assert_eq!(p.phase, 13);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_activate(c.raw, 1, 0, &raw mut p) }),
        0
    );
    assert_eq!(p.phase, 13);
    let calls = c.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_rcb_pool_destroy(pool) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(c.raw) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_reset(q) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_destroy(q) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_rcb_pool_destroy(core::ptr::null_mut()) }),
        0
    );
    assert_eq!(calls, c.backend.calls);
}
fn duplicates(
    c: &mut Client,
    config: OpenIec61850ArenaRcbConfig,
    p: &mut OpenIec61850ArenaRcbProgress,
) {
    let different = OpenIec61850ArenaIdentifier {
        bytes: b"other".as_ptr(),
        length: 5,
    };
    let calls = c.backend.calls;
    for candidate in [
        config,
        OpenIec61850ArenaRcbConfig {
            report_id: different,
            ..config
        },
        OpenIec61850ArenaRcbConfig {
            instance: different,
            ..config
        },
    ] {
        p.phase = 12345;
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_client_rcb_begin(c.raw, 1, 50, candidate, p) }),
            6
        );
        assert_eq!(p.phase, 12345);
    }
    assert_eq!(calls, c.backend.calls);
}

fn create(c: &mut Client) -> (*mut OpenIec61850RcbPool, *mut OpenIec61850ReportQueue) {
    let mut pool = core::ptr::null_mut();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_pool_create(c.raw, 0, &raw mut pool) }),
        1
    );
    assert!(pool.is_null());
    ALLOCATIONS.with(|v| v.set(0));
    COUNTING.with(|v| v.set(true));
    let status = unsafe { openiec61850_client_rcb_pool_create(c.raw, 2, &raw mut pool) };
    COUNTING.with(|v| v.set(false));
    assert_eq!(status, 0);
    assert_eq!(ALLOCATIONS.with(core::cell::Cell::get), 1);
    let mut duplicate = core::ptr::null_mut();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_pool_create(c.raw, 2, &raw mut duplicate) }),
        6
    );
    assert!(duplicate.is_null());
    let budget = OpenIec61850ArenaReportRouterConfig {
        maximum_pdu: 1024,
        maximum_segments: 2,
        maximum_members: 1,
        maximum_report_bytes: 2048,
        maximum_reports: 2,
        maximum_streams: 1,
        maximum_queue_bytes: 4096,
    };
    let mut q = core::ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_client_report_queue_create(c.raw, 1, budget, &raw mut q) },
        0
    );
    (pool, q)
}

fn busy(c: &mut Client, p: &mut OpenIec61850ArenaRcbProgress) {
    p.phase = 12345;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_park(c.raw, 1, 1, p) }),
        6
    );
    assert_eq!(p.phase, 12345);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_swap(c.raw, 1, 0, p) }),
        6
    );
    assert_eq!(p.phase, 12345);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_rcb_activate(c.raw, 1, 0, p) }),
        6
    );
}
