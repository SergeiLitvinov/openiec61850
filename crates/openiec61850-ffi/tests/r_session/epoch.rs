//! Allocation-counted durable-source admission, failure atomicity and original key lifetime.
use super::*;
use core::cell::{Cell, UnsafeCell};
// Callback-owned cells remain mutable through the test closure's shared borrow. An escaped
// pointer to a captured &mut Store/packet would violate aliasing under optimized code.
struct EpochStore {
    calls: Cell<usize>,
    last: Cell<u64>,
    mode: Cell<u8>,
}
unsafe extern "C" fn reserve(context: *mut c_void, out: *mut u8) -> i32 {
    let store = unsafe { &*context.cast::<EpochStore>() };
    store.calls.set(store.calls.get() + 1);
    match store.mode.get() {
        0 => return 0,
        2 => return -7,
        5 => return 2,
        _ => {}
    }
    if store.mode.get() == 4 {
        unsafe {
            std::ptr::copy_nonoverlapping(1_u64.to_be_bytes().as_ptr(), out, 8);
        }
        return 1;
    }
    let Some(next) = store.last.get().checked_add(1) else {
        return -9;
    };
    store.last.set(next);
    if store.mode.get() == 3 {
        return -8;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(next.to_be_bytes().as_ptr(), out, 8);
    }
    1
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one allocation-counted C owner lifetime checks original borrows and durable-source refusal boundaries"
)]
fn native_reserved_epochs_are_atomic_without_heap_or_hidden_source_retry() {
    unsafe {
        let mut layout = OpenIec61850RSessionLayout::default();
        assert_eq!(openiec61850_r_session_layout(&raw mut layout), 0);
        let mut arena = vec![0_u128; layout.sender_bytes.div_ceil(16)];
        let pointer = arena.as_mut_ptr().cast();
        let length = arena.len() * 16;
        let old_key = [1; 16];
        let new_key = [2; 16];
        let packet = UnsafeCell::new([0xa5; 512]);
        let mut scratch = [0; 512];
        let store = EpochStore {
            calls: Cell::new(0),
            last: Cell::new(0),
            mode: Cell::new(0),
        };
        let context = (&raw const store).cast_mut().cast();
        let config = OpenIec61850RSessionSenderConfig {
            abi_version: 1,
            header: OpenIec61850RSessionHeader {
                kind: 1,
                key_id: 7,
                ..Default::default()
            },
            security: security(1, 2, &old_key),
            policy: OpenIec61850RSessionPolicy {
                payload_length: 2,
                hmac256_length: 0,
                limits: OpenIec61850RSessionLimits {
                    max_datagram_octets: 512,
                    max_payloads: 2,
                    max_apdu_octets: 64,
                },
            },
            nonce_prefix: [0; 8],
            packet: packet.get().cast::<u8>(),
            packet_capacity: 512,
        };
        let mut ready = 99;
        no_alloc(|| {
            let invalid = OpenIec61850RSessionSenderConfig {
                nonce_prefix: [1; 8],
                ..config
            };
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    invalid,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!((ready, store.calls.get()), (99, 0));
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    config,
                    None,
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(store.calls.get(), 0);
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    config,
                    Some(reserve),
                    packet.get().cast::<u8>().cast(),
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(store.calls.get(), 0);
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    config,
                    Some(reserve),
                    context,
                    config.security.key.data.cast_mut()
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(store.calls.get(), 0);
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    config,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                0
            );
            assert_eq!((ready, store.calls.get()), (0, 1));
            assert!(arena.iter().all(|v| *v == 0));
            assert_eq!(*packet.get(), [0xa5; 512]);
            store.mode.set(2);
            ready = 99;
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    config,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_OPERATION_FAILED
            );
            assert_eq!(ready, 99);
            assert!(arena.iter().all(|v| *v == 0));
            assert_eq!(*packet.get(), [0xa5; 512]);
            store.mode.set(5);
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    config,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_OPERATION_FAILED
            );
            assert_eq!(ready, 99);
            assert!(arena.iter().all(|v| *v == 0));
            store.mode.set(1);
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    config,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                0
            );
            assert_eq!((ready, store.last.get()), (1, 1));
            let calls = store.calls.get();
            ready = 99;
            assert_eq!(
                openiec61850_r_session_sender_init_reserved(
                    pointer,
                    length,
                    config,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_INVALID_STATE
            );
            assert_eq!((ready, store.calls.get()), (99, calls));
            let payload = OpenIec61850RSessionPayload {
                kind: 1,
                simulation: 0,
                app_id: 1,
                apdu: bytes(&[0x61, 1, 0]),
            };
            let mut written = 0;
            assert_eq!(
                openiec61850_r_session_sender_prepare(
                    pointer,
                    length,
                    &raw const payload,
                    1,
                    scratch.as_mut_ptr(),
                    scratch.len(),
                    &raw mut written
                ),
                0
            );
            let epoch = OpenIec61850RSessionSenderEpoch {
                header: OpenIec61850RSessionHeader {
                    sequence: 50,
                    ..config.header
                },
                security: security(1, 2, &new_key),
                nonce_prefix: [0; 8],
            };
            assert_eq!(
                openiec61850_r_session_sender_rekey_reserved(
                    pointer,
                    length,
                    epoch,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_INVALID_STATE
            );
            assert_eq!((ready, store.calls.get()), (99, calls));
            assert_eq!(openiec61850_r_session_sender_discard(pointer, length), 0);
            let mut info = OpenIec61850RSessionSenderInfo::default();
            assert_eq!(
                openiec61850_r_session_sender_info(pointer, length, &raw mut info),
                0
            );
            assert_eq!(info.next_sequence, 1);
            let no_key_change = OpenIec61850RSessionSenderEpoch {
                security: config.security,
                ..epoch
            };
            let calls = store.calls.get();
            assert_eq!(
                openiec61850_r_session_sender_rekey_reserved(
                    pointer,
                    length,
                    no_key_change,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(store.calls.get(), calls);
            store.mode.set(0);
            assert_eq!(
                openiec61850_r_session_sender_rekey_reserved(
                    pointer,
                    length,
                    epoch,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                0
            );
            assert_eq!(ready, 0);
            store.mode.set(3);
            ready = 99;
            assert_eq!(
                openiec61850_r_session_sender_rekey_reserved(
                    pointer,
                    length,
                    epoch,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_OPERATION_FAILED
            );
            assert_eq!((ready, store.last.get()), (99, 2));
            store.mode.set(4);
            assert_eq!(
                openiec61850_r_session_sender_rekey_reserved(
                    pointer,
                    length,
                    epoch,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            );
            assert_eq!(ready, 99);
            assert_eq!(
                openiec61850_r_session_sender_info(pointer, length, &raw mut info),
                0
            );
            assert_eq!(info.next_sequence, 1);
            store.mode.set(1);
            assert_eq!(
                openiec61850_r_session_sender_rekey_reserved(
                    pointer,
                    length,
                    epoch,
                    Some(reserve),
                    context,
                    &raw mut ready
                ),
                0
            );
            assert_eq!((ready, store.last.get()), (1, 3));
            assert_eq!(
                openiec61850_r_session_sender_info(pointer, length, &raw mut info),
                0
            );
            assert_eq!((info.pending_octets, info.next_sequence), (0, 50));
            assert_eq!(
                openiec61850_r_session_sender_prepare(
                    pointer,
                    length,
                    &raw const payload,
                    1,
                    scratch.as_mut_ptr(),
                    scratch.len(),
                    &raw mut written
                ),
                0
            );
            let mut driver = Driver {
                packet: [0; 512],
                length: 0,
                mode: 1,
                calls: 0,
            };
            let mut sent = 99;
            assert_eq!(
                openiec61850_r_session_sender_flush(
                    pointer,
                    length,
                    Some(transmit),
                    (&raw mut driver).cast(),
                    &raw mut sent
                ),
                0
            );
            assert_eq!(sent, 1);
            assert_eq!(&driver.packet[27..35], &3_u64.to_be_bytes());
            let key = openiec61850_r_session::rustcrypto::RustCryptoKey::new(
                7,
                openiec61850_r_session::SecurityProfile {
                    encryption: openiec61850_r_session::Encryption::Aes128Gcm,
                    signature: openiec61850_r_session::Signature::HmacSha256_128,
                },
                &new_key,
            )
            .unwrap();
            let mut work = [0; 512];
            let decoded = openiec61850_r_session::decode_into(
                &driver.packet[..driver.length],
                &key,
                openiec61850_r_session::SessionLimits::default(),
                &mut work,
            )
            .unwrap();
            assert_eq!(decoded.header.sequence, 50);
            assert_eq!(openiec61850_r_session_sender_deinit(pointer, length), 0);
        });
        assert!(arena.iter().all(|v| *v == 0));
    }
}
