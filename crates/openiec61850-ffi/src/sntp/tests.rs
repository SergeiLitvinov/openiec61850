//! C-boundary ownership, rejection atomicity and driver-failure checks.
use super::*;
use core::ptr;
struct Fixture {
    now: u64,
    wall: u64,
    send_count: usize,
    receive_count: usize,
    dropped: usize,
    receive_result: isize,
    send_result: isize,
    jump: bool,
    request_origin: u64,
}
impl Default for Fixture {
    fn default() -> Self {
        Self {
            now: 0,
            wall: 100 << 32,
            send_count: 0,
            receive_count: 0,
            dropped: 0,
            receive_result: -1,
            send_result: 48,
            jump: false,
            request_origin: 0,
        }
    }
}
unsafe extern "C" fn sample_transmit(
    context: *mut c_void,
    bytes: *const u8,
    length: usize,
) -> isize {
    let state = unsafe { fixture(context) };
    if length != 48 {
        return -1;
    }
    let request = unsafe { core::slice::from_raw_parts(bytes, length) };
    state.request_origin = u64::from_be_bytes(request[40..48].try_into().unwrap());
    state.send_count += 1;
    48
}

unsafe extern "C" fn sample_receive(
    context: *mut c_void,
    bytes: *mut u8,
    capacity: usize,
) -> isize {
    let state = unsafe { fixture(context) };
    if capacity < 48 {
        return -1;
    }
    let mut reply = [0_u8; 48];
    reply[0] = (4 << 3) | 4;
    reply[1] = 1;
    reply[24..32].copy_from_slice(&state.request_origin.to_be_bytes());
    reply[32..40].copy_from_slice(&state.request_origin.to_be_bytes());
    reply[40..48].copy_from_slice(&state.request_origin.to_be_bytes());
    unsafe { ptr::copy_nonoverlapping(reply.as_ptr(), bytes, reply.len()) };
    state.wall += 1 << 24;
    state.receive_count += 1;
    48
}

#[test]
fn completed_pool_output_is_caller_owned_and_idle_poll_does_no_io() {
    let mut fixture = Fixture::default();
    let source = OpenIec61850SntpPoolSource {
        config: config(),
        driver: OpenIec61850SntpDriver {
            transmit: Some(sample_transmit),
            receive: Some(sample_receive),
            ..driver(&mut fixture)
        },
        version: 4,
        reserved: 0,
    };
    let mut handle = ptr::null_mut();
    let mut completed = OpenIec61850SntpPoolResult::default();
    let mut idle = OpenIec61850SntpPoolResult::default();
    unsafe {
        assert_eq!(
            openiec61850_sntp_pool_create(pool_config(), &raw const source, 1, &raw mut handle),
            0
        );
        assert_eq!(
            openiec61850_sntp_pool_start(handle, 100, &raw mut completed),
            0
        );
        for _ in 0..4 {
            assert_eq!(
                openiec61850_sntp_pool_poll(handle, 100, &raw mut completed),
                0
            );
        }
        assert_eq!(
            (completed.action, completed.source, completed.agreeing),
            (4, 0, 1)
        );
        assert_eq!(
            openiec61850_sntp_pool_poll(handle, 100, &raw mut idle),
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!((idle.running, idle.action, idle.query.error), (0, 0, 3));
        assert_eq!(
            (completed.action, completed.source, completed.agreeing),
            (4, 0, 1)
        );
        openiec61850_sntp_pool_destroy(handle);
    }
    assert_eq!(
        (fixture.send_count, fixture.receive_count, fixture.dropped),
        (1, 1, 1)
    );
}
unsafe fn fixture<'a>(context: *mut c_void) -> &'a mut Fixture {
    // SAFETY: every test supplies a live exclusive fixture only during synchronous callbacks.
    unsafe { &mut *context.cast() }
}
unsafe extern "C" fn mono(context: *mut c_void) -> u64 {
    unsafe { fixture(context).now }
}
unsafe extern "C" fn wall(context: *mut c_void) -> u64 {
    unsafe { fixture(context).wall }
}
unsafe extern "C" fn transmit(context: *mut c_void, _bytes: *const u8, _length: usize) -> isize {
    let fixture = unsafe { fixture(context) };
    fixture.send_count += 1;
    if fixture.jump {
        fixture.now = 1000;
    }
    fixture.send_result
}
unsafe extern "C" fn receive(context: *mut c_void, _bytes: *mut u8, _capacity: usize) -> isize {
    let fixture = unsafe { fixture(context) };
    fixture.receive_count += 1;
    fixture.receive_result
}
unsafe extern "C" fn destroy(context: *mut c_void) {
    unsafe {
        fixture(context).dropped += 1;
    }
}
fn driver(fixture: &mut Fixture) -> OpenIec61850SntpDriver {
    OpenIec61850SntpDriver {
        context: ptr::from_mut(fixture).cast(),
        receive: Some(receive),
        transmit: Some(transmit),
        monotonic_ms: Some(mono),
        ntp_timestamp: Some(wall),
        is_cancelled: None,
        destroy: Some(destroy),
    }
}
fn config() -> OpenIec61850SntpConfig {
    OpenIec61850SntpConfig {
        abi_version: 1,
        reserved: 0,
        min_interval_ms: 15_000,
        max_rejected_packets: 3,
        max_delay_ms: 60_000,
        max_offset_seconds: 86_400,
    }
}
#[test]
fn invalid_creation_never_consumes_context_or_changes_output() {
    let mut fixture = Fixture::default();
    let mut output = ptr::dangling_mut::<OpenIec61850SntpClient>();
    let original = output;
    for case in 0..8 {
        let mut config = config();
        let mut driver = driver(&mut fixture);
        match case {
            0 => config.abi_version = 2,
            1 => config.reserved = 1,
            2 => config.min_interval_ms = 1,
            3 => driver.receive = None,
            4 => driver.transmit = None,
            5 => driver.monotonic_ms = None,
            6 => driver.ntp_timestamp = None,
            _ => driver.destroy = None,
        }
        assert_eq!(
            unsafe { openiec61850_sntp_client_create(config, driver, &raw mut output) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(output, original);
    }
    assert_eq!(fixture.dropped, 0);
    assert_eq!(fixture.send_count, 0);
    assert_eq!(fixture.receive_count, 0);
}

fn pool_config() -> OpenIec61850SntpPoolConfig {
    OpenIec61850SntpPoolConfig {
        abi_version: 1,
        oscillator_ppm: 15,
        min_agree: 1,
        max_age_ms: 1000,
        max_distance_q32: 1 << 32,
        timeout_ms: 10,
    }
}
#[test]
fn pool_creation_validation_is_atomic_for_all_drivers_and_pointer_ranges() {
    let mut fixtures = [Fixture::default(), Fixture::default()];
    let original: Vec<_> = fixtures
        .iter_mut()
        .map(|f| OpenIec61850SntpPoolSource {
            config: config(),
            driver: driver(f),
            version: 4,
            reserved: 0,
        })
        .collect();
    let mut out = ptr::dangling_mut::<OpenIec61850SntpPool>();
    let sentinel = out;
    for case in 0..7 {
        let mut sources = original.clone();
        let mut config = pool_config();
        match case {
            0 => sources[1].version = 2,
            1 => sources[1].config.reserved = 1,
            2 => sources[1].driver.destroy = None,
            3 => sources[1].driver.context = sources[0].driver.context,
            4 => config.min_agree = 3,
            5 => config.timeout_ms = 0,
            _ => sources[1].reserved = 1,
        }
        assert_eq!(
            unsafe {
                openiec61850_sntp_pool_create(config, sources.as_ptr(), sources.len(), &raw mut out)
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(out, sentinel);
    }
    assert_eq!(
        unsafe {
            openiec61850_sntp_pool_create(
                pool_config(),
                original.as_ptr(),
                usize::MAX,
                &raw mut out,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let mut aliased = original.clone();
    let alias = aliased.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_sntp_pool_create(pool_config(), aliased.as_ptr(), 2, alias) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert!(
        fixtures
            .iter()
            .all(|f| f.dropped == 0 && f.send_count == 0 && f.receive_count == 0)
    );
}
#[test]
fn pool_pointer_rejection_timeout_global_deadline_and_once_only_release() {
    let mut fixtures = [Fixture::default(), Fixture::default()];
    let sources: Vec<_> = fixtures
        .iter_mut()
        .map(|f| OpenIec61850SntpPoolSource {
            config: config(),
            driver: driver(f),
            version: 3,
            reserved: 0,
        })
        .collect();
    let mut handle = ptr::null_mut();
    let mut out = OpenIec61850SntpPoolResult::default();
    assert_eq!(
        unsafe {
            openiec61850_sntp_pool_create(pool_config(), sources.as_ptr(), 2, &raw mut handle)
        },
        0
    );
    assert_eq!(
        unsafe { openiec61850_sntp_pool_start(handle, 100, &raw mut out) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_sntp_pool_poll(handle, 100, handle.cast()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_sntp_pool_poll(handle, 100, &raw mut out) },
        0
    );
    assert_eq!((out.action, out.source, out.peer_deadline_ms), (1, 0, 10));
    assert_eq!(
        unsafe { openiec61850_sntp_pool_poll(handle, 100, &raw mut out) },
        0
    );
    assert_eq!(fixtures[0].send_count, 1);
    fixtures[0].now = 10;
    assert_eq!(
        unsafe { openiec61850_sntp_pool_poll(handle, 100, &raw mut out) },
        0
    );
    assert_eq!((out.action, out.query.error), (3, 7));
    assert_eq!(
        unsafe { openiec61850_sntp_pool_poll(handle, 15, &raw mut out) },
        0
    );
    assert_eq!((out.action, out.source, out.peer_deadline_ms), (1, 1, 15));
    fixtures[0].now = 15;
    assert_ne!(
        unsafe { openiec61850_sntp_pool_poll(handle, 1000, &raw mut out) },
        0
    );
    assert_eq!((out.running, out.query.error), (0, 7));
    assert_eq!(fixtures[1].send_count, 0);
    assert_eq!(
        unsafe { openiec61850_sntp_pool_stop(handle, &raw mut out) },
        0
    );
    assert_eq!(out.source, usize::MAX);
    unsafe {
        openiec61850_sntp_pool_destroy(handle);
        openiec61850_sntp_pool_destroy(ptr::null_mut());
    }
    assert!(fixtures.iter().all(|f| f.dropped == 1));
}
#[test]
fn explicit_wire_version_rejection_and_selection_preserve_ownership() {
    let mut fixture = Fixture::default();
    let mut output = ptr::dangling_mut::<OpenIec61850SntpClient>();
    let original = output;
    for version in [0, 1, 2, 5, u32::MAX] {
        assert_eq!(
            unsafe {
                openiec61850_sntp_client_create_with_version(
                    config(),
                    driver(&mut fixture),
                    version,
                    &raw mut output,
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(output, original);
    }
    assert_eq!(fixture.dropped, 0);
    assert_eq!(fixture.send_count + fixture.receive_count, 0);
    assert_eq!(
        unsafe {
            openiec61850_sntp_client_create_with_version(
                config(),
                driver(&mut fixture),
                3,
                &raw mut output,
            )
        },
        0
    );
    // SAFETY: successful creation returned a live uniquely owned handle.
    assert_eq!(
        unsafe { &*output }.client.client().version(),
        NtpVersion::V3
    );
    unsafe {
        openiec61850_sntp_client_destroy(output);
    }
    assert_eq!(fixture.dropped, 1);
}
#[test]
fn pointer_rejection_preserves_pending_state_outputs_and_callback_count() {
    let mut fixture = Fixture::default();
    let mut handle = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_sntp_client_create(config(), driver(&mut fixture), &raw mut handle) },
        0
    );
    let mut result = OpenIec61850SntpResult::default();
    assert_eq!(
        unsafe { openiec61850_sntp_client_begin(handle, 1000, &raw mut result) },
        0
    );
    let mut bytes = [0xa5; mem::size_of::<OpenIec61850SntpResult>() + 16];
    let base = bytes.as_mut_ptr();
    // Select a genuinely misaligned live address without dereferencing it.
    let offset = usize::from(base.addr() % mem::align_of::<OpenIec61850SntpResult>() == 0);
    let output = unsafe { base.add(offset) }.cast();
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll(handle, 1000, output) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert!(bytes.iter().all(|byte| *byte == 0xa5));
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll(handle, 1000, handle.cast()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll(handle, 1000, ptr::null_mut()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(fixture.send_count, 0);
    assert_eq!(
        unsafe { (*handle).client.client().state() },
        ClientState::Ready
    );
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll(handle, 1000, &raw mut result) },
        0
    );
    assert_eq!(result.event, 2);
    assert_eq!(
        unsafe { openiec61850_sntp_client_cancel(handle, &raw mut result) },
        0
    );
    assert_eq!(result.state, 0);
    assert_eq!(result.next_allowed_ms, 15_000);
    assert_eq!(
        unsafe { openiec61850_sntp_client_begin(handle, 1000, &raw mut result) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(result.error, 5);
    unsafe {
        openiec61850_sntp_client_destroy(handle);
        openiec61850_sntp_client_destroy(ptr::null_mut());
    }
    assert_eq!(fixture.dropped, 1);
}
#[test]
fn callback_short_send_oversized_receive_and_truncation_are_explicit() {
    for case in 0..3 {
        let mut fixture = Fixture::default();
        if case == 0 {
            fixture.send_result = 47;
        } else {
            fixture.receive_result = if case == 1 { 50 } else { -2 };
        }
        let mut handle = ptr::null_mut();
        assert_eq!(
            unsafe {
                openiec61850_sntp_client_create(config(), driver(&mut fixture), &raw mut handle)
            },
            0
        );
        let mut result = OpenIec61850SntpResult::default();
        assert_eq!(
            unsafe { openiec61850_sntp_client_begin(handle, 1000, &raw mut result) },
            0
        );
        let status = unsafe { openiec61850_sntp_client_poll(handle, 1000, &raw mut result) };
        if case == 0 {
            assert_eq!(status, OPENIEC61850_STATUS_OPERATION_FAILED);
            assert_eq!(result.error, 12);
            assert_eq!(result.state, 0);
        } else {
            assert_eq!(status, 0);
            let status = unsafe { openiec61850_sntp_client_poll(handle, 1000, &raw mut result) };
            if case == 1 {
                assert_eq!(status, OPENIEC61850_STATUS_OPERATION_FAILED);
                assert_eq!(result.error, 11);
                assert_eq!(result.state, 0);
            } else {
                assert_eq!(status, 0);
                assert_eq!(result.event, 3);
                assert_eq!(result.protocol_error, 1);
                assert_eq!(result.state, 2);
            }
        }
        unsafe {
            openiec61850_sntp_client_destroy(handle);
        }
        assert_eq!(fixture.dropped, 1);
    }
}
#[test]
fn post_callback_deadline_retains_send_and_fixed_layout_matches_c() {
    assert_eq!(mem::size_of::<OpenIec61850SntpSample>(), 56);
    assert_eq!(mem::size_of::<OpenIec61850SntpResult>(), 88);
    let mut fixture = Fixture {
        jump: true,
        ..Fixture::default()
    };
    let mut handle = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_sntp_client_create(config(), driver(&mut fixture), &raw mut handle) },
        0
    );
    let mut result = OpenIec61850SntpResult::default();
    assert_eq!(
        unsafe { openiec61850_sntp_client_begin(handle, 1000, &raw mut result) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll(handle, 5000, &raw mut result) },
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    assert_eq!(result.error, 7);
    assert_eq!(result.state, 0);
    assert_eq!(result.next_allowed_ms, 16_000);
    assert_eq!(result.event, 0);
    assert_eq!(result.sample.transmit_timestamp, 0);
    unsafe {
        openiec61850_sntp_client_destroy(handle);
    }
    assert_eq!(fixture.send_count, 1);
    assert_eq!(fixture.dropped, 1);
}

#[test]
fn recurring_abi_rejects_mixed_manual_mode_and_preserves_deadline_and_cooldown() {
    let mut fixture = Fixture::default();
    let mut handle = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_sntp_client_create(config(), driver(&mut fixture), &raw mut handle) },
        0
    );
    let mut scheduled = OpenIec61850SntpScheduleResult::default();
    assert_eq!(
        unsafe {
            openiec61850_sntp_client_start_schedule(handle, 15000, 1000, 0, &raw mut scheduled)
        },
        0
    );
    assert_eq!(scheduled.running, 1);
    assert_eq!(fixture.send_count, 0);
    let mut manual = OpenIec61850SntpResult::default();
    assert_eq!(
        unsafe { openiec61850_sntp_client_begin(handle, 1000, &raw mut manual) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(manual.error, 2);
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll_schedule(handle, &raw mut scheduled) },
        0
    );
    assert_eq!(scheduled.action, 2);
    assert_eq!(scheduled.deadline_ms, 1000);
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll_schedule(handle, &raw mut scheduled) },
        0
    );
    assert_eq!(scheduled.query.event, 2);
    assert_eq!(fixture.send_count, 1);
    fixture.now = 1000;
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll_schedule(handle, &raw mut scheduled) },
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    assert_eq!(scheduled.running, 0);
    assert_eq!(scheduled.query.error, 7);
    assert_eq!(
        unsafe {
            openiec61850_sntp_client_start_schedule(handle, 15000, 1000, 0, &raw mut scheduled)
        },
        0
    );
    assert_eq!(scheduled.next_due_ms, 15000);
    assert_eq!(
        unsafe { openiec61850_sntp_client_stop_schedule(handle, &raw mut scheduled) },
        0
    );
    assert_eq!(scheduled.running, 0);
    unsafe { openiec61850_sntp_client_destroy(handle) };
    assert_eq!(fixture.dropped, 1);
}
#[test]
fn recurring_argument_rejection_keeps_full_output_and_handle_unchanged() {
    let mut fixture = Fixture::default();
    let mut handle = ptr::null_mut();
    assert_eq!(
        unsafe { openiec61850_sntp_client_create(config(), driver(&mut fixture), &raw mut handle) },
        0
    );
    let mut output = OpenIec61850SntpScheduleResult {
        action: 99,
        ..Default::default()
    };
    assert_eq!(
        unsafe { openiec61850_sntp_client_start_schedule(handle, 1, 1000, 0, &raw mut output) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(output.action, 99);
    assert_eq!(
        unsafe { openiec61850_sntp_client_poll_schedule(handle, handle.cast()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(fixture.send_count, 0);
    assert_eq!(fixture.receive_count, 0);
    unsafe { openiec61850_sntp_client_destroy(handle) };
}
