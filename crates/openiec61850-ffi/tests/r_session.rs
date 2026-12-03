//! Caller-storage native lifecycle, alias refusal and protected packet delivery without heap.
use openiec61850_ffi::*;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    ffi::c_void,
};
thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static CALLS: Cell<usize> = const { Cell::new(0) };
}
struct Alloc;
fn record() {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        let _ = CALLS.try_with(|n| n.set(n.get() + 1));
    }
}
// SAFETY: delegates every allocation/deallocation unchanged; observes only the active test thread.
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record();
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record();
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        record();
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record();
        unsafe { System.realloc(pointer, layout, size) }
    }
}
#[global_allocator]
static ALLOC: Alloc = Alloc;
fn no_alloc(f: impl FnOnce()) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            COUNTING.with(|v| v.set(false));
        }
    }
    CALLS.with(|v| v.set(0));
    COUNTING.with(|v| v.set(true));
    let reset = Reset;
    f();
    drop(reset);
    assert_eq!(CALLS.with(Cell::get), 0);
}
fn bytes(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
fn security(encryption: u32, signature: u32, key: &[u8]) -> OpenIec61850RSessionSecurity {
    OpenIec61850RSessionSecurity {
        key_id: 7,
        encryption,
        signature,
        allow_unprotected: u8::from(encryption == 0 && signature == 0),
        key: if encryption == 0 && signature == 0 {
            OpenIec61850Bytes {
                data: std::ptr::null(),
                length: 0,
            }
        } else {
            bytes(key)
        },
    }
}
struct Driver {
    packet: [u8; 512],
    length: usize,
    mode: i32,
    calls: usize,
}
unsafe extern "C" fn transmit(context: *mut c_void, input: *const u8, n: usize) -> isize {
    let d = unsafe { &mut *context.cast::<Driver>() };
    d.calls += 1;
    if d.mode == 0 {
        return -1;
    }
    if d.mode == 2 {
        return 1;
    }
    d.packet[..n].copy_from_slice(unsafe { std::slice::from_raw_parts(input, n) });
    d.length = n;
    isize::try_from(n).unwrap()
}
struct Consumer {
    accept: u8,
    calls: usize,
}
unsafe extern "C" fn consume(
    context: *mut c_void,
    header: *const OpenIec61850RSessionHeader,
    input: *const OpenIec61850RSessionPayload,
    count: usize,
) -> u8 {
    let c = unsafe { &mut *context.cast::<Consumer>() };
    c.calls += 1;
    assert_eq!(count, 2);
    let h = unsafe { *header };
    for p in unsafe { std::slice::from_raw_parts(input, count) } {
        assert_eq!(p.kind, h.kind);
        assert_eq!(
            unsafe { std::slice::from_raw_parts(p.apdu.data, p.apdu.length) },
            [0x61, 1, 0]
        );
    }
    c.accept
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One allocation counter spans all protected native lifecycle operations"
)]
fn native_caller_memory_lifecycle() {
    assert_ne!(
        openiec61850_build_features() & OPENIEC61850_BUILD_CALLER_R_SESSION,
        0
    );
    unsafe {
        let mut layout = OpenIec61850RSessionLayout::default();
        assert_eq!(openiec61850_r_session_layout(&raw mut layout), 0);
        assert!(layout.sender_alignment <= 16 && layout.receiver_alignment <= 16);
        let mut sender = vec![0u128; layout.sender_bytes.div_ceil(16)];
        let mut receiver = vec![0u128; layout.receiver_bytes.div_ceil(16)];
        let sp = sender.as_mut_ptr().cast();
        let sl = sender.len() * 16;
        let rp = receiver.as_mut_ptr().cast();
        let rl = receiver.len() * 16;
        let mut packet = [0; 512];
        let mut scratch = [0; 512];
        let mut workspace = [0; 512];
        let old_key = [1; 32];
        let new_key = [2; 32];
        let mut nonce_epoch = 0x1000_u64;
        no_alloc(|| {
            let mut cases = 0;
            for version in [1, 2] {
                let sender_init = |p, n, config: OpenIec61850RSessionSenderConfig| {
                    assert_eq!(
                        openiec61850_r_session_sender_init_version(p, n, config, 0),
                        OPENIEC61850_STATUS_INVALID_ARGUMENT
                    );
                    assert_eq!(
                        openiec61850_r_session_sender_init_version(p, n, config, 3),
                        OPENIEC61850_STATUS_INVALID_ARGUMENT
                    );
                    if config.security.encryption != 0 {
                        assert_eq!(
                            openiec61850_r_session_sender_init_version(p, n, config, 1),
                            OPENIEC61850_STATUS_OPERATION_FAILED
                        );
                    }
                    if version == 2 {
                        openiec61850_r_session_sender_init(p, n, config)
                    } else {
                        openiec61850_r_session_sender_init_version(p, n, config, version)
                    }
                };
                let receiver_init = |p, n, config: OpenIec61850RSessionReceiverConfig| {
                    assert_eq!(
                        openiec61850_r_session_receiver_init_version(p, n, config, 0),
                        OPENIEC61850_STATUS_INVALID_ARGUMENT
                    );
                    assert_eq!(
                        openiec61850_r_session_receiver_init_version(p, n, config, 3),
                        OPENIEC61850_STATUS_INVALID_ARGUMENT
                    );
                    if config.security.encryption != 0 {
                        assert_eq!(
                            openiec61850_r_session_receiver_init_version(p, n, config, 1),
                            OPENIEC61850_STATUS_OPERATION_FAILED
                        );
                    }
                    if version == 2 {
                        openiec61850_r_session_receiver_init(p, n, config)
                    } else {
                        openiec61850_r_session_receiver_init_version(p, n, config, version)
                    }
                };
                for kind in [1, 2] {
                    for encryption in 0..=2 {
                        if version == 1 && encryption != 0 {
                            continue;
                        }
                        for signature in 0..=3 {
                            for (payload_length, hmac256_length) in [(1, 0), (1, 1), (2, 0), (2, 1)]
                            {
                                cases += 1;
                                nonce_epoch += 2;
                                let key_length = if encryption == 1 { 16 } else { 32 };
                                let sec = security(encryption, signature, &old_key[..key_length]);
                                let policy = OpenIec61850RSessionPolicy {
                                    payload_length,
                                    hmac256_length,
                                    limits: OpenIec61850RSessionLimits {
                                        max_datagram_octets: 512,
                                        max_payloads: 2,
                                        max_apdu_octets: 64,
                                    },
                                };
                                let header = OpenIec61850RSessionHeader {
                                    kind,
                                    sequence: u32::MAX,
                                    key_id: 7,
                                    time_of_next_key: 0,
                                    time_to_next_key: 0,
                                };
                                let scope = OpenIec61850RSessionScope {
                                    source: 42,
                                    key_id: 7,
                                    generation: 1,
                                };
                                assert_eq!(
                                    sender_init(
                                        sp,
                                        sl,
                                        OpenIec61850RSessionSenderConfig {
                                            abi_version: 1,
                                            header,
                                            security: sec,
                                            policy,
                                            nonce_prefix: nonce_epoch.to_be_bytes(),
                                            packet: packet.as_mut_ptr(),
                                            packet_capacity: 512
                                        }
                                    ),
                                    0
                                );
                                assert_eq!(
                                    receiver_init(
                                        rp,
                                        rl,
                                        OpenIec61850RSessionReceiverConfig {
                                            abi_version: 1,
                                            kind,
                                            scope,
                                            security: sec,
                                            policy
                                        }
                                    ),
                                    0
                                );
                                let payload = OpenIec61850RSessionPayload {
                                    kind,
                                    simulation: 0,
                                    app_id: 1,
                                    apdu: bytes(&[0x61, 1, 0]),
                                };
                                let values = [payload, payload];
                                let mut written = 99;
                                assert_eq!(
                                    openiec61850_r_session_sender_prepare(
                                        sp,
                                        sl,
                                        values.as_ptr(),
                                        2,
                                        scratch.as_mut_ptr(),
                                        1,
                                        &raw mut written
                                    ),
                                    5
                                );
                                assert_eq!(written, 99);
                                assert_eq!(
                                    openiec61850_r_session_sender_prepare(
                                        sp,
                                        sl,
                                        values.as_ptr(),
                                        2,
                                        sp.cast(),
                                        sl,
                                        &raw mut written
                                    ),
                                    1
                                );
                                assert_eq!(
                                    openiec61850_r_session_sender_prepare(
                                        sp,
                                        sl,
                                        values.as_ptr(),
                                        2,
                                        scratch.as_mut_ptr(),
                                        512,
                                        &raw mut written
                                    ),
                                    0
                                );
                                let mut driver = Driver {
                                    packet: [0; 512],
                                    length: 0,
                                    mode: 0,
                                    calls: 0,
                                };
                                let driver = &raw mut driver;
                                let dc = driver.cast();
                                let mut sent = 9;
                                assert_eq!(
                                    openiec61850_r_session_sender_flush(
                                        sp,
                                        sl,
                                        Some(transmit),
                                        dc,
                                        &raw mut sent
                                    ),
                                    0
                                );
                                assert_eq!(sent, 0);
                                (*driver).mode = 2;
                                sent = 9;
                                assert_eq!(
                                    openiec61850_r_session_sender_flush(
                                        sp,
                                        sl,
                                        Some(transmit),
                                        dc,
                                        &raw mut sent
                                    ),
                                    8
                                );
                                assert_eq!(sent, 9);
                                let epoch = OpenIec61850RSessionSenderEpoch {
                                    header: OpenIec61850RSessionHeader {
                                        sequence: 0,
                                        ..header
                                    },
                                    security: security(
                                        encryption,
                                        signature,
                                        &new_key[..key_length],
                                    ),
                                    nonce_prefix: (nonce_epoch + 1).to_be_bytes(),
                                };
                                // Plaintext uses a new ID; protected traffic exercises safe same-ID key replacement.
                                let mut epoch = epoch;
                                if encryption == 0 && signature == 0 {
                                    epoch.header.key_id = 8;
                                    epoch.security.key_id = 8;
                                }
                                assert_eq!(openiec61850_r_session_sender_rekey(sp, sl, epoch), 6);
                                (*driver).mode = 1;
                                assert_eq!(
                                    openiec61850_r_session_sender_flush(
                                        sp,
                                        sl,
                                        Some(transmit),
                                        dc,
                                        &raw mut sent
                                    ),
                                    0
                                );
                                assert_eq!(sent, 1);
                                assert_eq!((*driver).calls, 3);
                                let original = (*driver).packet;
                                let mut consumer = Consumer {
                                    accept: 0,
                                    calls: 0,
                                };
                                let consumer = &raw mut consumer;
                                let cc = consumer.cast();
                                let request = OpenIec61850RSessionReceive {
                                    scope,
                                    packet: bytes(&(&(*driver).packet)[..(*driver).length]),
                                    workspace: workspace.as_mut_ptr(),
                                    workspace_capacity: 512,
                                    consumer: Some(consume),
                                    context: cc,
                                };
                                assert_eq!(
                                    openiec61850_r_session_receiver_receive(rp, rl, request),
                                    100
                                );
                                (*consumer).accept = 1;
                                assert_eq!(
                                    openiec61850_r_session_receiver_receive(rp, rl, request),
                                    0
                                );
                                assert_eq!(
                                    openiec61850_r_session_receiver_receive(rp, rl, request),
                                    8
                                );
                                assert_eq!((*consumer).calls, 2);
                                assert_eq!((*driver).packet, original);
                                assert_eq!(
                                    openiec61850_r_session_receiver_receive(
                                        rp,
                                        rl,
                                        OpenIec61850RSessionReceive {
                                            workspace: (&raw mut (*driver).packet).cast(),
                                            ..request
                                        }
                                    ),
                                    1
                                );
                                assert_eq!(
                                    openiec61850_r_session_receiver_rekey(
                                        rp,
                                        rl,
                                        OpenIec61850RSessionScope {
                                            generation: 2,
                                            ..scope
                                        },
                                        sec
                                    ),
                                    1
                                );
                                assert_eq!(openiec61850_r_session_sender_rekey(sp, sl, epoch), 0);
                                let new_scope = OpenIec61850RSessionScope {
                                    generation: 2,
                                    key_id: epoch.header.key_id,
                                    ..scope
                                };
                                assert_eq!(
                                    openiec61850_r_session_receiver_rekey(
                                        rp,
                                        rl,
                                        new_scope,
                                        epoch.security
                                    ),
                                    0
                                );
                                assert_ne!(
                                    openiec61850_r_session_receiver_receive(
                                        rp,
                                        rl,
                                        OpenIec61850RSessionReceive {
                                            scope: new_scope,
                                            ..request
                                        }
                                    ),
                                    0
                                );
                                assert_eq!(
                                    openiec61850_r_session_sender_prepare(
                                        sp,
                                        sl,
                                        values.as_ptr(),
                                        2,
                                        scratch.as_mut_ptr(),
                                        512,
                                        &raw mut written
                                    ),
                                    0
                                );
                                assert_eq!(
                                    openiec61850_r_session_sender_flush(
                                        sp,
                                        sl,
                                        Some(transmit),
                                        dc,
                                        &raw mut sent
                                    ),
                                    0
                                );
                                let request = OpenIec61850RSessionReceive {
                                    scope: new_scope,
                                    packet: bytes(&(&(*driver).packet)[..(*driver).length]),
                                    ..request
                                };
                                assert_eq!(
                                    openiec61850_r_session_receiver_receive(rp, rl, request),
                                    0
                                );
                                let mut info = OpenIec61850RSessionReceiverInfo::default();
                                assert_eq!(
                                    openiec61850_r_session_receiver_info(rp, rl, &raw mut info),
                                    0
                                );
                                assert_eq!(info.highest, 0);
                                assert_eq!(info.has_highest, 1);
                                assert_eq!(openiec61850_r_session_sender_deinit(sp, sl), 0);
                                assert_eq!(openiec61850_r_session_receiver_deinit(rp, rl), 0);
                                assert_eq!(openiec61850_r_session_sender_deinit(sp, sl), 6);
                                assert_eq!(openiec61850_r_session_receiver_deinit(rp, rl), 6);
                            }
                        }
                    }
                }
            }
            assert_eq!(cases, 128);
        });
    }
}

#[path = "r_session/epoch.rs"]
mod epoch;
