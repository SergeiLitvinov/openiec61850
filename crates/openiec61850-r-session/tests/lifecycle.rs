//! Original transactional admission and explicit epoch transitions.
use openiec61850_platform::{
    CancellationToken, DatagramPort, DatagramReceive, DatagramTransmit, MonotonicClock,
    NeverCancel, OperationContext, OperationStop,
};
use openiec61850_r_session::*;
fn header(sequence: u32) -> SessionHeader {
    SessionHeader {
        kind: SessionKind::Goose,
        sequence,
        key_id: 7,
        time_of_next_key: 0,
        time_to_next_key: 0,
    }
}
fn scope(generation: u64) -> ReplayScope {
    ReplayScope {
        source: 42,
        key_id: 7,
        generation,
    }
}
fn receiver(security: SecurityProfile) -> SessionReceiver {
    SessionReceiver::new(
        SessionKind::Goose,
        scope(1),
        security,
        SessionWireProfile::DEFAULT,
        SessionLimits::default(),
    )
    .unwrap()
}
fn packet(sequence: u32, key: &impl Protection, out: &mut [u8]) -> usize {
    let payloads = [Payload {
        kind: SessionKind::Goose,
        simulation: false,
        app_id: 1,
        apdu: &[0x61, 1, 0],
    }];
    let mut nonce = [0; 12];
    nonce[8..].copy_from_slice(&sequence.to_be_bytes());
    encode_into(
        SessionMessage {
            header: header(sequence),
            payloads: &payloads,
            nonce: (key.profile().encryption != Encryption::None).then_some(&nonce),
        },
        key,
        SessionLimits::default(),
        &mut [0; 256],
        out,
    )
    .unwrap()
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Exercise all refusal modes on the same replay state"
)]
fn receive_poll_preserves_replay_on_transport_and_consumer_refusal() {
    struct Clock;
    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            10
        }
    }
    struct Port<'a> {
        data: &'a [u8],
        next: Result<DatagramReceive, std::io::Error>,
        calls: usize,
    }
    impl DatagramPort for Port<'_> {
        type Error = std::io::Error;

        fn transmit(&mut self, _: &[u8]) -> Result<DatagramTransmit, Self::Error> {
            unreachable!()
        }
        fn receive(&mut self, buffer: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
            self.calls += 1;
            buffer[..self.data.len()].copy_from_slice(self.data);
            core::mem::replace(&mut self.next, Ok(DatagramReceive::WouldBlock))
        }
    }

    let key = Unprotected { key_id: 7 };
    let mut rx = receiver(key.profile());
    let mut encoded = [0; 256];
    let length = packet(70, &key, &mut encoded);
    let mut port = Port {
        data: &encoded[..length],
        next: Ok(DatagramReceive::WouldBlock),
        calls: 0,
    };
    let mut input = [0; 256];
    let mut work = [0; 256];
    let canceled = CancellationToken::default();
    canceled.cancel();
    let snapshot = rx.replay_snapshot();
    for (context, expected) in [
        (
            OperationContext::new(100, &Clock, &canceled),
            OperationStop::Cancelled,
        ),
        (
            OperationContext::new(10, &Clock, &NeverCancel),
            OperationStop::DeadlineElapsed,
        ),
    ] {
        assert!(matches!(
            rx.poll_with_context(&mut port, scope(1), &key, &mut input, &mut work, context),
            Err(stop) if stop == expected
        ));
        assert_eq!(port.calls, 0);
        assert_eq!(rx.replay_snapshot(), snapshot);
        assert_eq!(input, [0; 256]);
        assert_eq!(work, [0; 256]);
    }
    assert!(matches!(
        rx.poll(&mut port, scope(2), &key, &mut input, &mut work),
        Err(SessionDatagramError::Session(SessionError::Key))
    ));
    assert_eq!(port.calls, 0);
    assert!(
        rx.poll(&mut port, scope(1), &key, &mut input, &mut work)
            .unwrap()
            .is_none()
    );
    port.next = Err(std::io::Error::other("private driver details"));
    assert!(matches!(
        rx.poll(&mut port, scope(1), &key, &mut input, &mut work),
        Err(SessionDatagramError::Transport(_))
    ));
    for (reported_length, truncated) in [(length, true), (257, false)] {
        port.next = Ok(DatagramReceive::Data {
            length: reported_length,
            truncated,
        });
        assert!(matches!(
            rx.poll(&mut port, scope(1), &key, &mut input, &mut work),
            Err(SessionDatagramError::Session(SessionError::Limit))
        ));
    }
    let data = Ok(DatagramReceive::Data {
        length,
        truncated: false,
    });
    port.next = data;
    assert_eq!(
        rx.poll_with_context(
            &mut port,
            scope(1),
            &key,
            &mut input,
            &mut work,
            OperationContext::new(100, &Clock, &NeverCancel),
        )
        .unwrap()
        .unwrap()
        .unwrap()
        .session()
        .header
        .sequence,
        70
    );
    assert_eq!(rx.highest(), None);
    for accepted in [false, true] {
        work.fill(0xa5);
        port.next = Ok(DatagramReceive::Data {
            length,
            truncated: false,
        });
        let result = rx
            .poll_admit(
                &mut port,
                scope(1),
                &key,
                &mut input,
                &mut work,
                |session, checkpoint| {
                    assert_eq!(session.header.sequence, 70);
                    assert_eq!(checkpoint.replay.highest, Some(70));
                    accepted
                },
            )
            .unwrap();
        assert_eq!(result, Some(accepted));
        assert_eq!(rx.highest(), accepted.then_some(70));
        assert!(work[..length].iter().all(|&value| value == 0));
        assert!(work[length..].iter().all(|&value| value == 0xa5));
    }
    assert_eq!(rx.highest(), Some(70));
    port.next = Ok(DatagramReceive::Data {
        length,
        truncated: false,
    });
    assert!(matches!(
        rx.poll(&mut port, scope(1), &key, &mut input, &mut work),
        Err(SessionDatagramError::Session(SessionError::Replay))
    ));
}
#[test]
fn consumer_refusal_replay_scope_and_out_of_order_admission() {
    let key = Unprotected { key_id: 7 };
    let mut rx = receiver(key.profile());
    let mut out = [0; 256];
    let mut work = [0; 256];
    let n = packet(70, &key, &mut out);
    assert_eq!(
        rx.prepare(scope(1), &out[..n], &key, &mut work)
            .unwrap()
            .session()
            .header
            .sequence,
        70
    );
    assert_eq!(rx.highest(), None);
    rx.prepare(scope(1), &out[..n], &key, &mut work)
        .unwrap()
        .commit();
    let original = out;
    work.fill(0xa5);
    assert!(matches!(
        rx.prepare(scope(1), &out[..n], &key, &mut work),
        Err(SessionError::Replay)
    ));
    assert_eq!(out, original);
    assert!(work[..n].iter().all(|byte| *byte == 0));
    assert!(work[n..].iter().all(|byte| *byte == 0xa5));
    for sequence in [69, 7] {
        let n = packet(sequence, &key, &mut out);
        rx.prepare(scope(1), &out[..n], &key, &mut work)
            .unwrap()
            .commit();
    }
    let n = packet(6, &key, &mut out);
    assert!(matches!(
        rx.prepare(scope(1), &out[..n], &key, &mut work),
        Err(SessionError::Replay)
    ));
    assert_eq!(rx.rekey(scope(1), key.profile()), Err(SessionError::Key));
    assert_eq!(
        rx.rekey(
            ReplayScope {
                source: 43,
                ..scope(2)
            },
            key.profile()
        ),
        Err(SessionError::Key)
    );
    assert_eq!(rx.highest(), Some(70));
}

#[test]
fn restore_replay_preserves_committed_highest_and_out_of_order_bits() {
    let key = Unprotected { key_id: 7 };
    let mut rx = receiver(key.profile());
    let mut packet_bytes = [0; 256];
    let mut scratch = [0; 256];
    let n = packet(70, &key, &mut packet_bytes);
    rx.prepare(scope(1), &packet_bytes[..n], &key, &mut scratch)
        .unwrap()
        .commit();
    let n = packet(68, &key, &mut packet_bytes);
    let prepared = rx
        .prepare(scope(1), &packet_bytes[..n], &key, &mut scratch)
        .unwrap();
    let checkpoint = prepared.replay_snapshot();
    assert_eq!(checkpoint.replay.highest, Some(70));
    assert_eq!(checkpoint.replay.seen, 0b101);
    let mut restarted = receiver(key.profile());
    restarted.restore_replay(checkpoint).unwrap();
    assert_eq!(restarted.replay_snapshot(), checkpoint);
    assert_eq!(
        restarted.restore_replay(checkpoint),
        Err(SessionError::Replay)
    );
    for sequence in [70, 68, 6] {
        let n = packet(sequence, &key, &mut packet_bytes);
        assert!(matches!(
            restarted.prepare(scope(1), &packet_bytes[..n], &key, &mut scratch),
            Err(SessionError::Replay)
        ));
    }
    let n = packet(69, &key, &mut packet_bytes);
    restarted
        .prepare(scope(1), &packet_bytes[..n], &key, &mut scratch)
        .unwrap()
        .commit();
    assert_eq!(restarted.replay_snapshot().replay.seen, 0b111);
}

#[test]
fn replay_restore_checks_trusted_floor_without_reopening_delivered_sequences() {
    let key = Unprotected { key_id: 7 };
    let mut restarted = receiver(key.profile());
    let empty = restarted.replay_snapshot();
    let checkpoint = |highest, seen| SessionReplaySnapshot {
        replay: ReplaySnapshot {
            highest: Some(highest),
            seen,
            ..empty.replay
        },
        ..empty
    };
    let floor = checkpoint(70, 0b101);
    for stale in [
        empty,
        checkpoint(69, 1),
        checkpoint(70, 1),
        checkpoint(71, 0b11),
    ] {
        assert_eq!(
            restarted.restore_replay_at_least(stale, floor),
            Err(SessionError::Replay)
        );
        assert_eq!(restarted.replay_snapshot(), empty);
    }
    let later = checkpoint(71, 0b1011);
    assert_eq!(
        restarted.restore_replay_at_least(later, checkpoint(70, 0)),
        Err(SessionError::Format)
    );
    assert_eq!(restarted.replay_snapshot(), empty);
    restarted.restore_replay_at_least(later, floor).unwrap();
    assert_eq!(restarted.replay_snapshot(), later);

    let mut packet_bytes = [0; 256];
    for sequence in [68, 70, 71] {
        let length = packet(sequence, &key, &mut packet_bytes);
        assert!(matches!(
            restarted.prepare(scope(1), &packet_bytes[..length], &key, &mut [0; 256]),
            Err(SessionError::Replay)
        ));
    }
    let mut restarted = receiver(key.profile());
    let aged = checkpoint(134, 1);
    restarted.restore_replay_at_least(aged, floor).unwrap();
    let length = packet(70, &key, &mut packet_bytes);
    assert!(matches!(
        restarted.prepare(scope(1), &packet_bytes[..length], &key, &mut [0; 256]),
        Err(SessionError::Replay)
    ));
}

#[test]
fn replay_restore_refuses_foreign_policy_and_impossible_bitmap() {
    let key = Unprotected { key_id: 7 };
    let mut rx = receiver(key.profile());
    let empty = rx.replay_snapshot();
    for foreign in [
        SessionReplaySnapshot {
            kind: SessionKind::SampledValues,
            ..empty
        },
        SessionReplaySnapshot {
            version: SessionVersion::V1,
            ..empty
        },
        SessionReplaySnapshot {
            replay: ReplaySnapshot {
                scope: scope(2),
                ..empty.replay
            },
            ..empty
        },
    ] {
        assert_eq!(rx.restore_replay(foreign), Err(SessionError::Key));
    }
    for (highest, seen) in [(None, 1), (Some(0), 0), (Some(0), 0b11)] {
        assert_eq!(
            rx.restore_replay(SessionReplaySnapshot {
                replay: ReplaySnapshot {
                    highest,
                    seen,
                    ..empty.replay
                },
                ..empty
            }),
            Err(SessionError::Format)
        );
    }
    assert_eq!(rx.replay_snapshot(), empty);
}
#[test]
fn sender_drain_exhaustion_and_prefix_transition_preserve_state_on_refusal() {
    let mut storage = [0; 256];
    let key = Unprotected { key_id: 7 };
    let mut sender = SessionSender::new(header(u32::MAX), [0; 8], &mut storage);
    let payloads = [Payload {
        kind: SessionKind::Goose,
        simulation: false,
        app_id: 1,
        apdu: &[1],
    }];
    sender
        .prepare(&payloads, &key, SessionLimits::default(), &mut [0; 256])
        .unwrap();
    let pending = sender.pending().unwrap().to_vec();
    assert_eq!(sender.rekey(header(0), [1; 8]), Err(SessionError::Pending));
    assert_eq!(sender.pending(), Some(pending.as_slice()));
    assert_eq!(sender.next_sequence(), None);
    sender.discard_pending();
    assert_eq!(
        sender.prepare(&payloads, &key, SessionLimits::default(), &mut [0; 256]),
        Err(SessionError::SequenceExhausted)
    );
    assert_eq!(sender.rekey(header(0), [0; 8]), Err(SessionError::Nonce));
    sender.rekey(header(0), [1; 8]).unwrap();
    assert_eq!(sender.next_sequence(), Some(0));
    assert_eq!(
        sender.rekey(
            SessionHeader {
                kind: SessionKind::SampledValues,
                ..header(1)
            },
            [2; 8]
        ),
        Err(SessionError::Kind)
    );
    assert_eq!(sender.next_sequence(), Some(0));
}
#[test]
fn withdrawn_sender_clears_pending_and_only_resumes_after_successful_rekey() {
    let mut storage = [0x55; 256];
    let key = Unprotected { key_id: 7 };
    let payloads = [Payload {
        kind: SessionKind::Goose,
        simulation: false,
        app_id: 1,
        apdu: &[1],
    }];
    let prepare = |sender: &mut SessionSender<'_>| {
        sender.prepare(&payloads, &key, SessionLimits::default(), &mut [0; 256])
    };
    let length = {
        let mut sender = SessionSender::new(header(9), [0; 8], &mut storage);
        let length = prepare(&mut sender).unwrap();
        sender.revoke();
        sender.revoke();
        assert!(sender.pending().is_none());
        assert_eq!(sender.next_sequence(), None);
        assert_eq!(sender.rekey(header(0), [0; 8]), Err(SessionError::Nonce));
        assert_eq!(prepare(&mut sender), Err(SessionError::Key));
        sender.rekey(header(12), [1; 8]).unwrap();
        assert_eq!(prepare(&mut sender), Ok(length));
        sender.revoke();
        length
    };
    assert!(storage[..length].iter().all(|b| *b == 0));
    assert!(storage[length..].iter().all(|b| *b == 0x55));
}
#[cfg(feature = "rustcrypto")]
#[test]
fn fresh_key_epoch_rejects_old_ciphertext_and_authentication_does_not_burn_replay() {
    use openiec61850_r_session::rustcrypto::RustCryptoKey;
    let profile = SecurityProfile {
        encryption: Encryption::Aes128Gcm,
        signature: Signature::HmacSha256_256,
    };
    let old = RustCryptoKey::new(7, profile, &[1; 16]).unwrap();
    let new = RustCryptoKey::new(7, profile, &[2; 16]).unwrap();
    let mut rx = receiver(profile);
    let mut out = [0; 256];
    let mut work = [0; 256];
    let n = packet(0, &old, &mut out);
    let saved = out;
    out[n - 1] ^= 1;
    assert!(matches!(
        rx.prepare(scope(1), &out[..n], &old, &mut work),
        Err(SessionError::Authentication)
    ));
    assert_eq!(rx.highest(), None);
    rx.prepare(scope(1), &saved[..n], &old, &mut work)
        .unwrap()
        .commit();
    rx.rekey(scope(2), profile).unwrap();
    assert!(matches!(
        rx.prepare(scope(1), &saved[..n], &old, &mut work),
        Err(SessionError::Key)
    ));
    assert!(matches!(
        rx.prepare(scope(2), &saved[..n], &new, &mut work),
        Err(SessionError::Authentication)
    ));
    assert_eq!(rx.highest(), None);
    let n = packet(0, &new, &mut out);
    rx.prepare(scope(2), &out[..n], &new, &mut work)
        .unwrap()
        .commit();
    assert_eq!(rx.highest(), Some(0));
}
