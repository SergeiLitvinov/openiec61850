//! Allocation, bank, pressure, deadline and borrowed-lifetime contracts on original queues.
use super::*;
pub(super) fn profile(c: &mut Client, peer: &mut BorrowedMmsRunner<'_, '_>, class: u32) {
    let first = queue::create(c);
    let second = queue::create(c);
    let mut group = core::ptr::null_mut();
    let duplicate = [first, second];
    assert_eq!(
        unsafe {
            openiec61850_client_report_group_create(c.raw, 1, duplicate.as_ptr(), 2, &raw mut group)
        },
        1
    );
    assert!(group.is_null());
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_report_group_create(c.raw, 1, duplicate.as_ptr(), 0, &raw mut group)
        }),
        1
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_report_group_create(c.raw, 1, duplicate.as_ptr(), 1, c.raw.cast())
        }),
        1
    );
    ALLOCATIONS.with(|v| v.set(0));
    COUNTING.with(|v| v.set(true));
    let status = unsafe {
        openiec61850_client_report_group_create(c.raw, 1, duplicate.as_ptr(), 1, &raw mut group)
    };
    COUNTING.with(|v| v.set(false));
    assert_eq!(status, 0);
    assert_eq!(ALLOCATIONS.with(core::cell::Cell::get), 1);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_destroy(first) }),
        6
    );
    for bank in [c.raw.cast(), first.cast(), group.cast()] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_report_group_next(group, bank) }),
            1
        );
    }
    unknown(c, peer, group);
    admission(c, peer, class, group, first);
    deadline(c, peer, group);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_group_replace(group, 0, second) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_destroy(first) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_destroy(second) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_group_detach(group, 0) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_destroy(second) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(c.raw) }),
        6
    ); // Empty table still owns its parent lease.
    let before = c.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_group_destroy(group) }),
        0
    );
    assert_eq!(c.backend.calls, before);
}

fn admission(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    class: u32,
    group: *mut OpenIec61850ReportGroup,
    first: *mut OpenIec61850ReportQueue,
) {
    let mut event = OpenIec61850ArenaReportRouteEvent {
        stream: 99,
        delivery: 0,
        continuity: 0,
        reports: 0,
        retained_bytes: 0,
        epoch: 0,
    };
    let mut wire = [0; 256];
    for sequence in 1..=3 {
        let length = queue::encoded(&mut wire, sequence, false);
        c.reply(peer, &wire[..length]);
        if sequence == 3 {
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_report_group_route(group, 1, &raw mut event) }),
                OPENIEC61850_STATUS_OPERATION_FAILED
            );
            assert_eq!((event.stream, event.delivery), (0, 0));
            let calls = c.backend.calls;
            assert_eq!(c.poll().kind, 2);
            assert_eq!(c.backend.calls, calls);
            queue::front(first, class, 1);
            assert_eq!(
                no_alloc(|| unsafe {
                    openiec61850_report_group_release(group, 0, 0, &raw mut event)
                }),
                0
            );
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_report_group_route(group, 1, &raw mut event) }),
            0
        );
        assert_eq!((event.stream, event.delivery), (0, 2));
    }
    let mut member = core::mem::MaybeUninit::<OpenIec61850ArenaReportMember>::uninit();
    let mut info = core::mem::MaybeUninit::<OpenIec61850ArenaReportInfo>::uninit();
    let mut bytes = [0; 256];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_group_take(
                group,
                0,
                member.as_mut_ptr(),
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                info.as_mut_ptr(),
            )
        }),
        0
    );
    assert_eq!(unsafe { info.assume_init() }.sequence, 2);
    for sequence in 2..=3 {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_report_group_next(group, &raw mut event) }),
            0
        );
        assert_eq!(event.stream, 0);
        queue::front(first, class, sequence);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_report_group_release(group, 0, 0, &raw mut event) }),
            0
        );
    }
}

fn deadline(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    group: *mut OpenIec61850ReportGroup,
) {
    let mut wire = [0; 256];
    let mut event = OpenIec61850ArenaReportRouteEvent {
        stream: 99,
        delivery: 0,
        continuity: 0,
        reports: 0,
        retained_bytes: 0,
        epoch: 0,
    };
    let length = queue::encoded(&mut wire, 4, true);
    c.reply(peer, &wire[..length]);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_group_route_with_deadline(group, 1, 10, &raw mut event)
        }),
        0
    );
    let mut due = OpenIec61850ArenaReportGroupDeadline {
        stream: 99,
        deadline_ms: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_group_next_deadline(group, &raw mut due) }),
        0
    );
    assert_eq!((due.stream, due.deadline_ms), (0, 10));
    let mut expired = 0;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_group_expire_partial(group, 0, 10, &raw mut expired)
        }),
        0
    );
    assert_eq!(expired, 1);
}

fn unknown(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    group: *mut OpenIec61850ReportGroup,
) {
    let mut wire = [0; 256];
    let n = queue::encoded(&mut wire, 1, false);
    let offset = wire[..n]
        .windows(6)
        .position(|part| part == b"report")
        .unwrap();
    wire[offset..offset + 6].copy_from_slice(b"absent");
    c.reply(peer, &wire[..n]);
    let mut event = OpenIec61850ArenaReportRouteEvent {
        stream: 99,
        delivery: 1,
        continuity: 0,
        reports: 0,
        retained_bytes: 0,
        epoch: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_group_route(group, 1, &raw mut event) }),
        6
    );
    assert_eq!((event.stream, event.delivery), (usize::MAX, 0));
    let before = c.backend.calls;
    assert_eq!(c.poll().kind, 2);
    assert_eq!(c.backend.calls, before);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_discard_data(c.raw) }),
        0
    );
}
