//! Authored durable-store model/control-flow tests; not physical persistence acceptance.
use core::cell::Cell;
use openiec61850_r_session::*;
#[derive(Clone, Copy)]
enum Mode {
    Ready,
    Wait,
    FailBefore,
    FailAfter,
    #[cfg(feature = "rustcrypto")]
    Stale,
}
struct Store {
    last: u64,
    calls: usize,
    mode: Mode,
}
impl NonceEpochSource for Store {
    type Error = u8;
    fn reserve_epoch(&mut self) -> Result<Option<[u8; 8]>, u8> {
        self.calls += 1;
        match self.mode {
            Mode::Wait => return Ok(None),
            Mode::FailBefore => return Err(7),
            #[cfg(feature = "rustcrypto")]
            Mode::Stale => return Ok(Some(1_u64.to_be_bytes())),
            _ => {}
        }
        self.last = self.last.checked_add(1).ok_or(9)?;
        if matches!(self.mode, Mode::FailAfter) {
            return Err(8);
        }
        Ok(Some(self.last.to_be_bytes()))
    }
}
fn header(sequence: u32) -> SessionHeader {
    SessionHeader {
        kind: SessionKind::Goose,
        sequence,
        key_id: 7,
        time_of_next_key: 0,
        time_to_next_key: 0,
    }
}
struct Deny {
    calls: Cell<usize>,
}
impl Protection for Deny {
    fn profile(&self) -> SecurityProfile {
        SecurityProfile {
            encryption: Encryption::Aes128Gcm,
            signature: Signature::None,
        }
    }
    fn key_id(&self) -> u32 {
        7
    }
    fn seal(&self, _: &[u8; 12], _: &[u8], _: &mut [u8]) -> Result<[u8; 16], SessionError> {
        self.calls.set(self.calls.get() + 1);
        Err(SessionError::Authentication)
    }
}
#[test]
fn source_wait_failure_and_wrong_key_never_publish_a_sender_or_modify_packet() {
    let mut store = Store {
        last: 0,
        calls: 0,
        mode: Mode::Wait,
    };
    let key = Deny {
        calls: Cell::new(0),
    };
    let mut packet = [0xa5; 256];
    assert!(
        SessionSender::with_reserved_epoch(
            header(0),
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(packet, [0xa5; 256]);
    assert_eq!(store.calls, 1);
    assert_eq!(store.last, 0);
    store.mode = Mode::FailBefore;
    assert!(matches!(
        SessionSender::with_reserved_epoch(
            header(0),
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store
        ),
        Err(SessionEpochError::Source(7))
    ));
    assert_eq!(packet, [0xa5; 256]);
    assert_eq!(store.last, 0);
    store.mode = Mode::FailAfter;
    assert!(matches!(
        SessionSender::with_reserved_epoch(
            header(0),
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store
        ),
        Err(SessionEpochError::Source(8))
    ));
    assert_eq!(packet, [0xa5; 256]);
    assert_eq!(store.last, 1);
    let calls = store.calls;
    assert!(matches!(
        SessionSender::with_reserved_epoch(
            SessionHeader {
                key_id: 8,
                ..header(0)
            },
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store
        ),
        Err(SessionEpochError::Session(SessionError::Key))
    ));
    assert!(matches!(
        SessionSender::with_reserved_epoch(
            header(0),
            &Unprotected { key_id: 7 },
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store
        ),
        Err(SessionEpochError::Session(SessionError::Unsupported))
    ));
    assert_eq!(store.calls, calls);
    assert_eq!(key.calls.get(), 0);
    store.mode = Mode::Ready;
    let sender = SessionSender::with_reserved_epoch(
        header(0),
        &key,
        SessionWireProfile::DEFAULT,
        &mut packet,
        &mut store,
    )
    .unwrap()
    .unwrap();
    assert_eq!(sender.nonce_prefix(), 2_u64.to_be_bytes());
}
#[test]
fn unused_and_failed_crypto_epochs_stay_consumed_and_sequence_never_wraps() {
    let mut store = Store {
        last: 0,
        calls: 0,
        mode: Mode::Ready,
    };
    let key = Deny {
        calls: Cell::new(0),
    };
    let mut packet = [0xa5; 256];
    {
        let sender = SessionSender::with_reserved_epoch(
            header(0),
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store,
        )
        .unwrap()
        .unwrap();
        assert_eq!(sender.nonce_prefix(), 1_u64.to_be_bytes());
    }
    {
        let mut sender = SessionSender::with_reserved_epoch(
            header(u32::MAX),
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store,
        )
        .unwrap()
        .unwrap();
        assert_eq!(sender.nonce_prefix(), 2_u64.to_be_bytes());
        let payloads = [Payload {
            kind: SessionKind::Goose,
            simulation: false,
            app_id: 1,
            apdu: &[0x61, 1, 0],
        }];
        assert_eq!(
            sender.prepare(&payloads, &key, SessionLimits::default(), &mut [0; 256]),
            Err(SessionError::Authentication)
        );
        assert_eq!(sender.next_sequence(), None);
        assert!(sender.pending().is_none());
        assert_eq!(
            sender.prepare(&payloads, &key, SessionLimits::default(), &mut [0; 256]),
            Err(SessionError::SequenceExhausted)
        );
        assert_eq!(key.calls.get(), 1);
    }
    assert_eq!(packet, [0xa5; 256]);
    assert_eq!(store.last, 2);
    store.last = u64::MAX;
    assert!(matches!(
        SessionSender::with_reserved_epoch(
            header(0),
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store
        ),
        Err(SessionEpochError::Source(9))
    ));
    assert_eq!(store.last, u64::MAX);
}
#[cfg(feature = "rustcrypto")]
#[test]
fn encrypted_retry_rekey_and_source_loss_preserve_original_epoch_and_wire() {
    use openiec61850_r_session::rustcrypto::RustCryptoKey;
    for encryption in [Encryption::Aes128Gcm, Encryption::Aes256Gcm] {
        let key_bytes = [0x55; 32];
        let profile = SecurityProfile {
            encryption,
            signature: Signature::HmacSha256_128,
        };
        let key = RustCryptoKey::new(
            7,
            profile,
            &key_bytes[..if encryption == Encryption::Aes128Gcm {
                16
            } else {
                32
            }],
        )
        .unwrap();
        let mut store = Store {
            last: 0,
            calls: 0,
            mode: Mode::Ready,
        };
        let mut packet = [0; 256];
        let mut scratch = [0; 256];
        let mut work = [0; 256];
        let mut sender = SessionSender::with_reserved_epoch(
            header(10),
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut store,
        )
        .unwrap()
        .unwrap();
        let payloads = [Payload {
            kind: SessionKind::Goose,
            simulation: false,
            app_id: 1,
            apdu: &[0x61, 1, 0],
        }];
        sender
            .prepare(&payloads, &key, SessionLimits::default(), &mut scratch)
            .unwrap();
        let n = sender.pending().unwrap().len();
        let mut original = [0; 256];
        original[..n].copy_from_slice(sender.pending().unwrap());
        let decoded =
            decode_into(&original[..n], &key, SessionLimits::default(), &mut work).unwrap();
        assert_eq!(decoded.header.sequence, 10);
        assert_eq!(&original[27..35], &1_u64.to_be_bytes());
        assert!(matches!(
            sender.rekey_reserved(header(0), &key, &mut store),
            Err(SessionEpochError::Session(SessionError::Pending))
        ));
        assert_eq!(store.calls, 1);
        assert_eq!(sender.pending().unwrap(), &original[..n]);
        sender.discard_pending();
        let next = sender.next_sequence();
        let prefix = sender.nonce_prefix();
        store.mode = Mode::Wait;
        assert!(!sender.rekey_reserved(header(0), &key, &mut store).unwrap());
        assert_eq!(
            (sender.next_sequence(), sender.nonce_prefix()),
            (next, prefix)
        );
        store.mode = Mode::FailAfter;
        assert!(matches!(
            sender.rekey_reserved(header(0), &key, &mut store),
            Err(SessionEpochError::Source(8))
        ));
        assert_eq!(
            (sender.next_sequence(), sender.nonce_prefix()),
            (next, prefix)
        );
        store.mode = Mode::Stale;
        assert!(matches!(
            sender.rekey_reserved(header(0), &key, &mut store),
            Err(SessionEpochError::Session(SessionError::Nonce))
        ));
        assert_eq!(
            (sender.next_sequence(), sender.nonce_prefix()),
            (next, prefix)
        );
        store.mode = Mode::Ready;
        assert!(sender.rekey_reserved(header(0), &key, &mut store).unwrap());
        assert_eq!(sender.nonce_prefix(), 3_u64.to_be_bytes());
        assert_eq!(sender.next_sequence(), Some(0));
        sender
            .prepare(&payloads, &key, SessionLimits::default(), &mut scratch)
            .unwrap();
        assert_eq!(&sender.pending().unwrap()[27..35], &3_u64.to_be_bytes());
    }
}
