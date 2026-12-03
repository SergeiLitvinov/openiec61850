//! Count allocator calls across the whole caller-region lifecycle, including failure paths.
use openiec61850_ffi::*;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    ffi::c_void,
    ptr,
};
thread_local! {
    static ACTIVE:Cell<bool>=const {Cell::new(false)};
    static CALLS:Cell<usize>=const {Cell::new(0)};
}
struct Allocator;
fn record() {
    if ACTIVE.try_with(Cell::get).unwrap_or(false) {
        let _ = CALLS.try_with(|v| v.set(v.get() + 1));
    }
}
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record();
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        record();
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        record();
        unsafe {
            System.dealloc(p, l);
        }
    }
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;
fn no_alloc<T>(f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            ACTIVE.with(|v| v.set(false));
        }
    }
    CALLS.with(|v| v.set(0));
    ACTIVE.with(|v| v.set(true));
    let reset = Reset;
    let result = f();
    drop(reset);
    assert_eq!(CALLS.with(Cell::get), 0, "arena invoked allocator");
    result
}
struct Region {
    pointer: *mut c_void,
    layout: Layout,
}
impl Region {
    fn new(count: usize) -> Self {
        let mut out = OpenIec61850SntpArenaLayout::default();
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_sntp_arena_layout(count, &raw mut out) }),
            0
        );
        let layout = Layout::from_size_align(out.bytes, out.alignment).unwrap();
        let pointer = unsafe { std::alloc::alloc(layout) };
        assert!(!pointer.is_null());
        unsafe {
            pointer.write_bytes(0xa5, layout.size());
        }
        Self {
            pointer: pointer.cast(),
            layout,
        }
    }
    fn len(&self) -> usize {
        self.layout.size()
    }
}
impl Drop for Region {
    fn drop(&mut self) {
        unsafe {
            std::alloc::dealloc(self.pointer.cast(), self.layout);
        }
    }
}
#[derive(Clone, Copy, Default)]
enum Reply {
    #[default]
    Good,
    Block,
    BadOrigin,
    Truncated,
    Oversized,
    Fail,
    Rate,
    Deny,
}
struct Fixture {
    now: u64,
    wall: u64,
    request: [u8; 48],
    sends: usize,
    reads: usize,
    drops: usize,
    reply: Reply,
    send_result: isize,
    cancelled: bool,
    cancel_receive: bool,
    jump_send: Option<u64>,
    jump_mono: Option<(usize, u64)>,
}
impl Default for Fixture {
    fn default() -> Self {
        Self {
            now: 0,
            wall: 100 << 32,
            request: [0; 48],
            sends: 0,
            reads: 0,
            drops: 0,
            reply: Reply::Good,
            send_result: 48,
            cancelled: false,
            cancel_receive: false,
            jump_send: None,
            jump_mono: None,
        }
    }
}
unsafe fn fixture<'a>(context: *mut c_void) -> &'a mut Fixture {
    unsafe { &mut *context.cast() }
}
unsafe extern "C" fn mono(c: *mut c_void) -> u64 {
    let f = unsafe { fixture(c) };
    match f.jump_mono {
        Some((0, now)) => {
            f.now = now;
            f.jump_mono = None;
        }
        Some((remaining, now)) => f.jump_mono = Some((remaining - 1, now)),
        None => {}
    }
    f.now
}
unsafe extern "C" fn wall(c: *mut c_void) -> u64 {
    unsafe { fixture(c).wall }
}
unsafe extern "C" fn cancelled(c: *mut c_void) -> u8 {
    u8::from(unsafe { fixture(c).cancelled })
}
unsafe extern "C" fn destroy(c: *mut c_void) {
    unsafe {
        fixture(c).drops += 1;
    }
}
unsafe extern "C" fn send(c: *mut c_void, bytes: *const u8, len: usize) -> isize {
    let f = unsafe { fixture(c) };
    f.sends += 1;
    if len != 48 {
        return -3;
    }
    f.request
        .copy_from_slice(unsafe { std::slice::from_raw_parts(bytes, len) });
    if let Some(now) = f.jump_send {
        f.now = now;
    }
    f.send_result
}
unsafe extern "C" fn receive(c: *mut c_void, bytes: *mut u8, capacity: usize) -> isize {
    let f = unsafe { fixture(c) };
    f.reads += 1;
    if f.cancel_receive {
        f.cancelled = true;
    }
    match f.reply {
        Reply::Block => return -1,
        Reply::Truncated => return -2,
        Reply::Fail => return -3,
        Reply::Oversized => return isize::try_from(capacity + 1).unwrap(),
        _ => {}
    }
    let mut response = [0; 48];
    response[0] = (f.request[0] & 0x38) | 4;
    response[1] = 2;
    response[24..32].copy_from_slice(&f.request[40..48]);
    let origin = u64::from_be_bytes(f.request[40..48].try_into().unwrap());
    response[32..40].copy_from_slice(&(origin + (1 << 30)).to_be_bytes());
    response[40..48].copy_from_slice(&(origin + (1 << 31)).to_be_bytes());
    match f.reply {
        Reply::BadOrigin => response[24] ^= 1,
        Reply::Rate | Reply::Deny => {
            response[1] = 0;
            response[12..16].copy_from_slice(if matches!(f.reply, Reply::Rate) {
                b"RATE"
            } else {
                b"RSTR"
            });
        }
        _ => {}
    }
    if capacity < 48 {
        return -3;
    }
    unsafe {
        ptr::copy_nonoverlapping(response.as_ptr(), bytes, 48);
    }
    48
}
fn source(f: *mut Fixture, version: u32) -> OpenIec61850SntpPoolSource {
    OpenIec61850SntpPoolSource {
        config: OpenIec61850SntpConfig {
            abi_version: 1,
            reserved: 0,
            min_interval_ms: 15000,
            max_rejected_packets: 4,
            max_delay_ms: 60000,
            max_offset_seconds: 86400,
        },
        driver: OpenIec61850SntpDriver {
            context: f.cast(),
            receive: Some(receive),
            transmit: Some(send),
            monotonic_ms: Some(mono),
            ntp_timestamp: Some(wall),
            is_cancelled: Some(cancelled),
            destroy: Some(destroy),
        },
        version,
        reserved: 0,
    }
}
fn config(quorum: usize) -> OpenIec61850SntpPoolConfig {
    OpenIec61850SntpPoolConfig {
        abi_version: 1,
        oscillator_ppm: 15,
        min_agree: quorum,
        max_age_ms: 1000,
        max_distance_q32: 2 << 32,
        timeout_ms: 100,
    }
}
fn poll(region: &Region, deadline: u64) -> (i32, OpenIec61850SntpPoolResult) {
    let mut result = OpenIec61850SntpPoolResult::default();
    let status = no_alloc(|| unsafe {
        openiec61850_sntp_arena_poll(region.pointer, region.len(), deadline, &raw mut result)
    });
    (status, result)
}

#[test]
fn whole_runtime_count_lifecycle_borrows_sources_without_allocator_or_destroy_callbacks() {
    let region = Region::new(2);
    let mut fixtures = [Fixture::default(), Fixture::default()];
    let context = (&raw mut fixtures).cast::<Fixture>();
    let mut sources = [source(context, 3), source(context.wrapping_add(1), 4)];
    sources[1].driver.destroy = None;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(
                region.pointer,
                region.len(),
                config(2),
                sources.as_ptr(),
                2,
            )
        }),
        0
    );
    sources[0].version = 0;
    sources[0].driver.receive = None; // Creation records are not retained.
    assert!(sources[0].driver.receive.is_none());
    let mut result = OpenIec61850SntpPoolResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_start(region.pointer, region.len(), 1000, &raw mut result)
        }),
        0
    );
    for (i, expected_header) in [0x1b, 0x23].into_iter().enumerate() {
        let (_, r) = poll(&region, 1000);
        assert_eq!((r.action, r.source), (1, i));
        assert_eq!(poll(&region, 1000).1.query.event, 2);
        assert_eq!(fixtures[i].request[0], expected_header);
        unsafe { (*context).wall += 1 << 32 };
        assert_eq!(poll(&region, 1000).1.query.event, 6);
    }
    let (status, selected) = poll(&region, 1000);
    assert_eq!(
        (status, selected.action, selected.source, selected.agreeing),
        (0, 4, 0, 2)
    );
    assert_eq!(selected.query.next_allowed_ms, 15000);
    assert_eq!(selected.query.sample.delay_q32, 3 << 30);
    let (status, idle) = poll(&region, 1000);
    assert_eq!(status, OPENIEC61850_STATUS_INVALID_STATE);
    assert_eq!((idle.running, idle.action, idle.query.error), (0, 0, 3));
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_start(region.pointer, region.len(), 1000, &raw mut result)
        }),
        0
    );
    for _ in 0..2 {
        assert_eq!(poll(&region, 1000).1.query.error, 5);
    }
    assert_eq!(poll(&region, 1000).1.selection_error, 2);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert!(
        fixtures
            .iter()
            .all(|f| f.drops == 0 && f.sends == 1 && f.reads == 1)
    );
    assert_eq!(selected.query.sample.delay_q32, 3 << 30); // Copied result outlives region borrows.
}

#[test]
fn shared_clock_failure_invalidates_the_round_without_allocating_or_touching_the_secondary() {
    let region = Region::new(2);
    let mut fixtures = [Fixture::default(), Fixture::default()];
    let context = (&raw mut fixtures).cast::<Fixture>();
    let mut sources = [source(context, 3), source(context.wrapping_add(1), 4)];
    sources[1].driver.monotonic_ms = None;
    sources[1].driver.ntp_timestamp = None;
    sources[1].driver.is_cancelled = None;
    let primary_clock = sources[0].driver.ntp_timestamp.take();
    let init = |sources: &[OpenIec61850SntpPoolSource]| {
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(
                region.pointer,
                region.len(),
                config(1),
                sources.as_ptr(),
                sources.len(),
            )
        })
    };
    assert_eq!(init(&sources), OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert!(
        fixtures
            .iter()
            .all(|fixture| (fixture.sends, fixture.reads, fixture.drops) == (0, 0, 0))
    );
    sources[0].driver.ntp_timestamp = primary_clock;
    assert_eq!(init(&sources), OPENIEC61850_STATUS_OK);
    let start = || {
        let mut out = OpenIec61850SntpPoolResult::default();
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_start(region.pointer, region.len(), 1000, &raw mut out)
        })
    };
    assert_eq!(start(), OPENIEC61850_STATUS_OK);
    assert_eq!(poll(&region, 1000).1.source, 0);
    assert_eq!(poll(&region, 1000).1.query.event, 2);
    unsafe { (*context).wall += 1 << 32 };
    assert_eq!(poll(&region, 1000).1.query.event, 6);
    assert_eq!(poll(&region, 1000).1.source, 1);

    unsafe { (*context).wall -= 1 << 32 };
    let (status, failed) = poll(&region, 1000);
    assert_eq!(status, OPENIEC61850_STATUS_OPERATION_FAILED);
    assert_eq!(
        (failed.running, failed.action, failed.source),
        (0, 0, usize::MAX)
    );
    assert_eq!(
        (failed.query.error, failed.query.event, failed.agreeing),
        (9, 0, 0)
    );
    assert_eq!((fixtures[1].sends, fixtures[1].reads), (0, 0));

    unsafe { (*context).wall += 2 << 32 };
    assert_eq!(start(), OPENIEC61850_STATUS_OK);
    let (_, limited) = poll(&region, 1000);
    assert_eq!(
        (
            limited.source,
            limited.query.error,
            limited.query.next_allowed_ms
        ),
        (0, 5, 15_000)
    );
    assert_eq!(poll(&region, 1000).1.source, 1);
    assert_eq!(poll(&region, 1000).1.query.event, 2);
    unsafe { (*context).wall += 1 << 32 };
    assert_eq!(poll(&region, 1000).1.query.event, 6);
    let (status, selected) = poll(&region, 1000);
    assert_eq!(
        (status, selected.action, selected.source, selected.agreeing),
        (0, 4, 1, 1)
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
        OPENIEC61850_STATUS_OK
    );
    assert!(fixtures.iter().all(|fixture| fixture.drops == 0));
}

#[test]
fn rejection_preserves_region_outputs_callbacks_and_the_active_query() {
    let region = Region::new(2);
    let mut fixtures = [Fixture::default(), Fixture::default()];
    let context = (&raw mut fixtures).cast::<Fixture>();
    let original = [source(context, 3), source(context.wrapping_add(1), 4)];
    for case in 0..5 {
        let mut sources = original;
        let mut policy = config(2);
        match case {
            0 => sources[1].version = 0,
            1 => sources[1].config.reserved = 1,
            2 => sources[1].driver.context = sources[0].driver.context,
            3 => policy.min_agree = 3,
            _ => sources[1].driver.context = region.pointer,
        }
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_sntp_arena_init(
                    region.pointer,
                    region.len(),
                    policy,
                    sources.as_ptr(),
                    2,
                )
            }),
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert!(
            unsafe { std::slice::from_raw_parts(region.pointer.cast::<u8>(), region.len()) }
                .iter()
                .all(|v| *v == 0xa5)
        );
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(
                region.pointer,
                region.len(),
                config(2),
                original.as_ptr(),
                2,
            )
        }),
        0
    );
    let mut out = OpenIec61850SntpPoolResult {
        action: 77,
        ..OpenIec61850SntpPoolResult::default()
    };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_start(region.pointer, region.len(), 1000, &raw mut out)
        }),
        0
    );
    let alias = unsafe {
        region
            .pointer
            .cast::<u8>()
            .add(region.len() - std::mem::size_of::<OpenIec61850SntpPoolResult>())
    }
    .cast();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_poll(region.pointer, region.len(), 1000, alias)
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(poll(&region, 1000).1.action, 1);
    out.action = 77;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_poll(region.pointer, region.len() - 1, 1000, &raw mut out)
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(out.action, 77);
    assert!(
        fixtures
            .iter()
            .all(|f| f.sends == 0 && f.reads == 0 && f.drops == 0)
    );
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_stop(region.pointer, region.len(), &raw mut out)
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
        0
    );
}

#[test]
fn all_datagram_and_stop_failures_remain_allocation_free_with_original_policy() {
    for reply in [
        Reply::Block,
        Reply::BadOrigin,
        Reply::Truncated,
        Reply::Oversized,
        Reply::Fail,
        Reply::Rate,
        Reply::Deny,
    ] {
        let region = Region::new(1);
        let mut f = Fixture {
            reply,
            ..Fixture::default()
        };
        let context = &raw mut f;
        let source = source(context, 4);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_sntp_arena_init(
                    region.pointer,
                    region.len(),
                    config(1),
                    &raw const source,
                    1,
                )
            }),
            0
        );
        let mut r = OpenIec61850SntpPoolResult::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_sntp_arena_start(region.pointer, region.len(), 1000, &raw mut r)
            }),
            0
        );
        poll(&region, 1000);
        assert_eq!(poll(&region, 1000).1.query.event, 2);
        unsafe { (*context).wall += 1 << 32 };
        let (status, event) = poll(&region, 1000);
        assert_eq!(status, 0);
        match reply {
            Reply::Block => assert_eq!(event.query.event, 1),
            Reply::BadOrigin | Reply::Truncated => {
                assert_eq!(event.query.event, 3);
                unsafe { (*context).reply = Reply::Good };
                assert_eq!(poll(&region, 1000).1.query.event, 6);
            }
            Reply::Oversized => assert_eq!((event.action, event.query.error), (3, 11)),
            Reply::Fail => assert_eq!((event.action, event.query.error), (3, 12)),
            Reply::Rate | Reply::Deny => {
                assert_eq!(event.query.event, 5);
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_sntp_arena_stop(region.pointer, region.len(), &raw mut r)
                    }),
                    0
                );
                assert_eq!(
                    no_alloc(|| unsafe {
                        openiec61850_sntp_arena_start(
                            region.pointer,
                            region.len(),
                            1000,
                            &raw mut r,
                        )
                    }),
                    0
                );
                let (_, refusal) = poll(&region, 1000);
                assert_eq!(
                    refusal.query.error,
                    if matches!(reply, Reply::Rate) { 5 } else { 4 }
                );
                if matches!(reply, Reply::Rate) {
                    assert_eq!(refusal.query.next_allowed_ms, 30000);
                }
            }
            Reply::Good => unreachable!(),
        }
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
            0
        );
        assert_eq!(f.drops, 0);
    }
}

#[test]
fn send_refusal_would_block_and_partial_counts_remain_allocation_free() {
    for send_result in [-1, 7, -3] {
        let region = Region::new(1);
        let mut f = Fixture {
            send_result,
            ..Fixture::default()
        };
        let context = &raw mut f;
        let source = source(context, 4);
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_sntp_arena_init(
                    region.pointer,
                    region.len(),
                    config(1),
                    &raw const source,
                    1,
                )
            }),
            0
        );
        let mut r = OpenIec61850SntpPoolResult::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_sntp_arena_start(region.pointer, region.len(), 1000, &raw mut r)
            }),
            0
        );
        poll(&region, 1000);
        let (_, event) = poll(&region, 1000);
        assert_eq!(event.query.error, if send_result == -1 { 0 } else { 12 });
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
            0
        );
    }
}

#[test]
fn late_peer_sample_is_rejected_in_the_c_arena_without_allocation() {
    let region = Region::new(2);
    let mut fixtures = [Fixture::default(), Fixture::default()];
    let context = (&raw mut fixtures).cast::<Fixture>();
    let sources = [source(context, 3), source(context.wrapping_add(1), 4)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(
                region.pointer,
                region.len(),
                config(1),
                sources.as_ptr(),
                sources.len(),
            )
        }),
        0
    );
    let mut output = OpenIec61850SntpPoolResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_start(region.pointer, region.len(), 1000, &raw mut output)
        }),
        0
    );
    assert_eq!(poll(&region, 1000).1.action, 1);
    assert_eq!(poll(&region, 1000).1.query.event, 2);
    unsafe { (*context).wall += 1 << 32 };
    unsafe { (*context).jump_mono = Some((4, 100)) };
    let (status, late) = poll(&region, 1000);
    assert_eq!(
        (status, late.action, late.source, late.running),
        (0, 3, 0, 1)
    );
    assert_eq!(late.query.error, 7);
    assert_ne!(late.query.event, 6);
    assert_eq!(fixtures[0].reads, 1);
    assert_eq!(fixtures[1].sends, 0);

    assert_eq!(poll(&region, 1000).1.action, 1);
    assert_eq!(poll(&region, 1000).1.query.event, 2);
    unsafe { (*context).wall += 1 << 32 };
    assert_eq!(poll(&region, 1000).1.query.event, 6);
    let (status, selected) = poll(&region, 1000);
    assert_eq!(
        (status, selected.action, selected.source, selected.agreeing),
        (0, 4, 1, 1)
    );
    assert_eq!(fixtures[0].wall, 102 << 32);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
        0
    );
}

#[test]
fn callback_deadline_and_cancellation_retire_without_allocator_or_sample_publication() {
    for cancel in [false, true] {
        let region = Region::new(1);
        let mut f = Fixture {
            cancel_receive: cancel,
            jump_send: (!cancel).then_some(10),
            ..Fixture::default()
        };
        let context = &raw mut f;
        let source = source(context, 4);
        let mut r = OpenIec61850SntpPoolResult::default();
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_sntp_arena_init(
                    region.pointer,
                    region.len(),
                    config(1),
                    &raw const source,
                    1,
                )
            }),
            0
        );
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_sntp_arena_start(region.pointer, region.len(), 10, &raw mut r)
            }),
            0
        );
        poll(&region, 1000);
        let result = if cancel {
            poll(&region, 1000);
            unsafe { (*context).wall += 1 << 32 };
            poll(&region, 1000)
        } else {
            poll(&region, 1000)
        };
        assert_ne!(result.0, 0);
        assert_eq!(
            (result.1.running, result.1.query.error),
            (0, if cancel { 6 } else { 7 })
        );
        assert_ne!(result.1.query.event, 6);
        assert_eq!(f.sends, 1);
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
            0
        );
    }
}

#[test]
fn alignment_source_overlap_and_zero_count_reject_without_callbacks() {
    let region = Region::new(2);
    let mut fixtures = [Fixture::default(), Fixture::default()];
    let context = (&raw mut fixtures).cast::<Fixture>();
    let sources = [source(context, 3), source(context.wrapping_add(1), 4)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(
                region.pointer,
                region.len() - 1,
                config(2),
                sources.as_ptr(),
                2,
            )
        }),
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    let misaligned = unsafe { region.pointer.byte_add(1) };
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(
                misaligned,
                region.len() - 1,
                config(2),
                sources.as_ptr(),
                2,
            )
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let mut layout = OpenIec61850SntpArenaLayout {
        bytes: 42,
        alignment: 43,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_layout(0, &raw mut layout) }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_layout(usize::MAX, &raw mut layout) }),
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!((layout.bytes, layout.alignment), (42, 43));
    let aliased = region.pointer.cast::<OpenIec61850SntpPoolSource>();
    unsafe {
        aliased.write(sources[0]);
        aliased.add(1).write(sources[1]);
    }
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(region.pointer, region.len(), config(2), aliased, 2)
        }),
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(unsafe { ptr::addr_of!((*aliased).version).read() }, 3);
    assert!(
        fixtures
            .iter()
            .all(|f| f.sends == 0 && f.reads == 0 && f.drops == 0)
    );
}

#[test]
fn deinitialized_region_can_be_reused_for_a_different_runtime_source_count() {
    let region = Region::new(2);
    let mut fixtures = [Fixture::default(), Fixture::default()];
    let context = (&raw mut fixtures).cast::<Fixture>();
    let sources = [source(context, 3), source(context.wrapping_add(1), 4)];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(
                region.pointer,
                region.len(),
                config(2),
                sources.as_ptr(),
                2,
            )
        }),
        0
    );
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
        0
    );
    let mut replacement = Fixture::default();
    let replacement_context = &raw mut replacement;
    let source = source(replacement_context, 4);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_init(
                region.pointer,
                region.len(),
                config(1),
                &raw const source,
                1,
            )
        }),
        0
    );
    let mut r = OpenIec61850SntpPoolResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_sntp_arena_start(region.pointer, region.len(), 1000, &raw mut r)
        }),
        0
    );
    assert_eq!(poll(&region, 1000).1.action, 1);
    assert_eq!(poll(&region, 1000).1.query.event, 2);
    unsafe { (*replacement_context).wall += 1 << 32 };
    assert_eq!(poll(&region, 1000).1.query.event, 6);
    assert_eq!(poll(&region, 1000).1.agreeing, 1);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_sntp_arena_deinit(region.pointer, region.len()) }),
        0
    );
    assert!(fixtures.iter().all(|f| f.drops == 0));
    assert_eq!(replacement.drops, 0);
}
