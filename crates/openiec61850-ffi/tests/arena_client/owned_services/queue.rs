//! Same original association, bounded FIFO pressure, retained DATA and counted ownership.
use super::*;
use openiec61850_mms::variable_access::information_report::*;

pub(super) fn encoded(bytes: &mut [u8], sequence: u64, partial: bool) -> usize {
    let ok = BorrowedAccessResult::Success;
    let mut values = [
        ok(BorrowedData::VisibleString(b"report")),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: if partial {
                &[0x48, 0xc0]
            } else {
                &[0x48, 0x80]
            },
        })),
        ok(BorrowedData::Unsigned(sequence)),
        ok(BorrowedData::VisibleString(b"LD/LLN0$events")),
        ok(BorrowedData::Unsigned(9)),
        ok(BorrowedData::Unsigned(0)),
        ok(BorrowedData::Boolean(true)),
        ok(BorrowedData::BitString(BitString {
            unused_bits: 7,
            bytes: &[0x80],
        })),
        ok(BorrowedData::Boolean(true)),
    ];
    let count = if partial {
        9
    } else {
        values[5] = values[7];
        values[6] = values[8];
        7
    };
    encode_information_report_into(
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(&values[..count]),
        },
        InformationReportLimits::default(),
        bytes,
    )
    .unwrap()
}
pub(super) fn profile(c: &mut Client, peer: &mut BorrowedMmsRunner<'_, '_>, class: u32) {
    let queue = create(c);
    let second = create(c);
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
        let length = encoded(&mut wire, sequence, false);
        c.reply(peer, &wire[..length]);
        if sequence == 3 {
            let status = no_alloc(|| unsafe {
                openiec61850_client_route_report_queue(c.raw, 1, queue, &raw mut event)
            });
            assert_ne!(status, 0);
            assert_eq!(event.stream, usize::MAX);
            let before = c.backend.calls;
            assert_eq!(c.poll().kind, 2);
            assert_eq!(c.backend.calls, before);
            front(queue, class, 1);
            assert_eq!(
                no_alloc(|| unsafe { openiec61850_report_queue_release(queue, 0, &raw mut event) }),
                0
            );
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_client_route_report_queue_with_deadline(
                    c.raw,
                    1,
                    queue,
                    50,
                    &raw mut event,
                )
            }),
            0
        );
        assert_eq!(event.delivery, 2);
        assert_eq!(event.epoch, 9);
    }
    assert_eq!(event.reports, 2);
    for sequence in 2..=3 {
        front(queue, class, sequence);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_report_queue_release(queue, 0, &raw mut event) }),
            0
        );
    }
    assert_eq!(event.reports, 0);
    let mut partial = 99;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_partial_deadline(queue, &raw mut partial) }),
        0
    );
    assert_eq!(partial, 0);
    let mut expired = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_queue_expire_partial(queue, 1, &raw mut expired)
        }),
        0
    );
    assert_eq!(expired, 0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_reset(queue) }),
        0
    );
    timed_tail(c, peer, queue);
    let calls = c.backend.calls;
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_destroy(queue) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_destroy(core::ptr::null_mut()) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(c.raw) }),
        6
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_destroy(second) }),
        0
    );
    assert_eq!(calls, c.backend.calls);
}
pub(super) fn front(queue: *mut OpenIec61850ReportQueue, class: u32, sequence: u32) {
    let mut member = core::mem::MaybeUninit::<OpenIec61850ArenaReportMember>::uninit();
    let mut bytes = [0xcc; 256];
    let mut info = core::mem::MaybeUninit::<OpenIec61850ArenaReportInfo>::uninit();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_queue_take(
                queue,
                member.as_mut_ptr(),
                1,
                bytes.as_mut_ptr(),
                1,
                info.as_mut_ptr(),
            )
        }),
        5
    );
    let short = unsafe { info.assume_init() };
    assert!(short.bytes > 1);
    assert_eq!(bytes[0], 0xcc);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_queue_take(
                queue,
                member.as_mut_ptr(),
                1,
                bytes.as_mut_ptr(),
                bytes.len(),
                info.as_mut_ptr(),
            )
        }),
        0
    );
    let member = unsafe { member.assume_init() };
    let info = unsafe { info.assume_init() };
    assert_eq!(
        (info.class, info.sequence, info.members),
        (class, sequence, 1)
    );
    assert_eq!(
        (member.result.value.kind, member.result.value.unsigned_value),
        (3, 1)
    );
}

pub(super) fn create(c: &mut Client) -> *mut OpenIec61850ReportQueue {
    let config = OpenIec61850ArenaReportRouterConfig {
        maximum_pdu: 1024,
        maximum_segments: 2,
        maximum_members: 1,
        maximum_report_bytes: 2048,
        maximum_reports: 2,
        maximum_streams: 1,
        maximum_queue_bytes: 4096,
    };
    let mut queue = core::ptr::null_mut();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_report_queue_create(
                c.raw,
                1,
                OpenIec61850ArenaReportRouterConfig {
                    maximum_streams: 2,
                    ..config
                },
                &raw mut queue,
            )
        }),
        1
    );
    assert!(queue.is_null());
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_report_queue_create(c.raw, 1, config, c.raw.cast())
        }),
        1
    );
    ALLOCATIONS.with(|v| v.set(0));
    COUNTING.with(|v| v.set(true));
    let status =
        unsafe { openiec61850_client_report_queue_create(c.raw, 1, config, &raw mut queue) };
    COUNTING.with(|v| v.set(false));
    assert_eq!(status, 0);
    assert_eq!(ALLOCATIONS.with(core::cell::Cell::get), 1);
    assert!(!queue.is_null());
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_client_destroy(c.raw) }),
        6
    );
    queue
}

fn timed_tail(
    c: &mut Client,
    peer: &mut BorrowedMmsRunner<'_, '_>,
    queue: *mut OpenIec61850ReportQueue,
) {
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_partial_deadline(queue, c.raw.cast()) }),
        1
    );
    let mut wire = [0; 256];
    let length = encoded(&mut wire, 4, true);
    c.reply(peer, &wire[..length]);
    let mut event = OpenIec61850ArenaReportRouteEvent {
        stream: 99,
        delivery: 0,
        continuity: 0,
        reports: 0,
        retained_bytes: 0,
        epoch: 0,
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_client_route_report_queue_with_deadline(
                c.raw,
                1,
                queue,
                10,
                &raw mut event,
            )
        }),
        0
    );
    assert_eq!((event.delivery, event.reports), (1, 0));
    let mut deadline = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_queue_partial_deadline(queue, &raw mut deadline)
        }),
        0
    );
    assert_eq!(deadline, 10);
    let mut expired = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_queue_expire_partial(queue, 10, &raw mut expired)
        }),
        0
    );
    assert_eq!(expired, 1);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_report_queue_partial_deadline(queue, &raw mut deadline)
        }),
        0
    );
    assert_eq!(deadline, 0);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_report_queue_inspect(queue, &raw mut event) }),
        0
    );
    assert_eq!(event.reports, 0);
}
