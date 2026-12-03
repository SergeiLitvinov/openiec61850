//! Original shape, atomicity, crypto-failure, nonce and replay vectors.
use openiec61850_r_session::*;
fn header() -> SessionHeader {
    SessionHeader {
        kind: SessionKind::Goose,
        sequence: 0,
        time_of_next_key: 0,
        time_to_next_key: 0,
        key_id: 0x0102_0304,
    }
}
fn payload() -> Payload<'static> {
    Payload {
        kind: SessionKind::Goose,
        simulation: false,
        app_id: 0x1000,
        apdu: &[0x61, 1, 0],
    }
}

#[test]
fn pinned_receiver_selection_accepts_only_positive_protection_profiles() {
    for version in [SessionVersion::V1, SessionVersion::V2] {
        for (encryption, signature, v1, v2) in [
            (Encryption::None, Signature::None, true, true),
            (Encryption::None, Signature::HmacSha256_80, false, false),
            (Encryption::None, Signature::HmacSha256_128, true, true),
            (Encryption::None, Signature::HmacSha256_256, true, true),
            (Encryption::Aes128Gcm, Signature::None, false, true),
            (Encryption::Aes256Gcm, Signature::None, false, true),
            (
                Encryption::Aes128Gcm,
                Signature::HmacSha256_128,
                false,
                false,
            ),
            (
                Encryption::Aes256Gcm,
                Signature::HmacSha256_256,
                false,
                false,
            ),
        ] {
            let expected = if if version == SessionVersion::V1 {
                v1
            } else {
                v2
            } {
                Ok(SessionWireProfile::PINNED_RECEIVER)
            } else {
                Err(SessionError::Unsupported)
            };
            assert_eq!(
                SessionWireProfile::for_pinned_receiver(
                    version,
                    SecurityProfile {
                        encryption,
                        signature
                    }
                ),
                expected
            );
        }
    }
}

#[test]
fn original_version_two_vector_and_every_short_buffer_preserve_output() {
    let payloads = [payload()];
    let message = SessionMessage {
        header: header(),
        payloads: &payloads,
        nonce: None,
    };
    let provider = Unprotected {
        key_id: header().key_id,
    };
    let limits = SessionLimits::default();
    let expected = [
        1, 0x40, 0xa1, 0x18, 0x80, 0x12, 0, 0, 0, 29, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1, 2, 3,
        4, 0, 0, 0, 0, 9, 0x81, 0, 0x10, 0, 0, 5, 0x61, 1, 0,
    ];
    assert_eq!(
        measure(message, provider.profile(), limits),
        Ok(expected.len())
    );
    for n in 0..expected.len() {
        let mut out = [0xa5; 64];
        assert_eq!(
            encode_into(message, &provider, limits, &mut [0; 64], &mut out[..n]),
            Err(SessionError::Capacity)
        );
        assert_eq!(out, [0xa5; 64]);
        assert!(decode_into(&expected[..n], &provider, limits, &mut [0; 64]).is_err());
    }
    let mut out = [0xa5; 64];
    let n = encode_into(message, &provider, limits, &mut [0; 64], &mut out).unwrap();
    assert_eq!(&out[..n], &expected);
    assert_eq!(&out[n..], &[0xa5; 24]);
    let mut work = [0; 64];
    let decoded = decode_into(&out[..n], &provider, limits, &mut work).unwrap();
    assert_eq!(decoded.header, header());
    assert_eq!(decoded.payloads.collect::<Vec<_>>(), payloads);
    let mut trailing = expected.to_vec();
    trailing.push(0);
    assert_eq!(
        decode_into(&trailing, &provider, limits, &mut work).unwrap_err(),
        SessionError::Format
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Exercise both explicit length profiles and authenticated refusal with original buffers"
)]
fn explicit_length_profiles_never_guess_and_remain_inside_authentication() {
    let provider = Unprotected {
        key_id: header().key_id,
    };
    let payloads = [payload(), payload()];
    let message = SessionMessage {
        header: header(),
        payloads: &payloads,
        nonce: None,
    };
    for encoding in [
        PayloadLengthEncoding::ApduOnly,
        PayloadLengthEncoding::ApduPlusTwo,
    ] {
        let mut packet = [0; 128];
        let mut scratch = [0; 128];
        let length = encode_into_with_encoding(
            message,
            &provider,
            encoding,
            SessionLimits::default(),
            &mut scratch,
            &mut packet,
        )
        .unwrap();
        assert_eq!(
            packet[36],
            if encoding == PayloadLengthEncoding::ApduOnly {
                3
            } else {
                5
            }
        );
        let decoded = decode_into_with_encoding(
            &packet[..length],
            &provider,
            encoding,
            SessionLimits::default(),
            &mut scratch,
        )
        .unwrap();
        assert_eq!(decoded.payloads.collect::<Vec<_>>(), payloads);
        let wrong = if encoding == PayloadLengthEncoding::ApduOnly {
            PayloadLengthEncoding::ApduPlusTwo
        } else {
            PayloadLengthEncoding::ApduOnly
        };
        assert!(
            decode_into_with_encoding(
                &packet[..length],
                &provider,
                wrong,
                SessionLimits::default(),
                &mut scratch
            )
            .is_err()
        );
    }
    #[cfg(feature = "rustcrypto")]
    {
        use openiec61850_r_session::rustcrypto::RustCryptoKey;
        let key = [7; 32];
        let provider = RustCryptoKey::new(
            header().key_id,
            SecurityProfile {
                encryption: Encryption::Aes256Gcm,
                signature: Signature::HmacSha256_128,
            },
            &key,
        )
        .unwrap();
        let nonce = [9; 12];
        let message = SessionMessage {
            nonce: Some(&nonce),
            ..message
        };
        let mut packet = [0; 256];
        let mut scratch = [0; 256];
        let length = encode_into_with_encoding(
            message,
            &provider,
            PayloadLengthEncoding::ApduOnly,
            SessionLimits::default(),
            &mut scratch,
            &mut packet,
        )
        .unwrap();
        assert_eq!(
            decode_into_with_encoding(
                &packet[..length],
                &provider,
                PayloadLengthEncoding::ApduOnly,
                SessionLimits::default(),
                &mut scratch
            )
            .unwrap()
            .payloads
            .len(),
            2
        );
        packet[48] ^= 1;
        assert!(
            decode_into_with_encoding(
                &packet[..length],
                &provider,
                PayloadLengthEncoding::ApduOnly,
                SessionLimits::default(),
                &mut scratch
            )
            .is_err()
        );
    }
}
#[test]
fn late_payload_scope_and_complete_message_quotas_refuse_before_publication() {
    let provider = Unprotected {
        key_id: header().key_id,
    };
    let mut entries = [payload(), payload()];
    entries[1].kind = SessionKind::SampledValues;
    let mut output = [0xa5; 128];
    let mut scratch = [0; 128];
    assert_eq!(
        encode_into(
            SessionMessage {
                header: header(),
                payloads: &entries,
                nonce: None
            },
            &provider,
            SessionLimits::default(),
            &mut scratch,
            &mut output
        ),
        Err(SessionError::Kind)
    );
    assert_eq!(output, [0xa5; 128]);
    entries[1] = Payload {
        simulation: true,
        app_id: 0xffff,
        ..payload()
    };
    let msg = SessionMessage {
        header: header(),
        payloads: &entries,
        nonce: None,
    };
    let n = encode_into(
        msg,
        &provider,
        SessionLimits::default(),
        &mut scratch,
        &mut output,
    )
    .unwrap();
    let decoded = decode_into(
        &output[..n],
        &provider,
        SessionLimits::default(),
        &mut scratch,
    )
    .unwrap();
    assert_eq!(decoded.payloads.collect::<Vec<_>>(), entries);
    assert_eq!(
        decode_into(
            &output[..n],
            &provider,
            SessionLimits {
                max_payloads: 1,
                ..SessionLimits::default()
            },
            &mut scratch
        )
        .unwrap_err(),
        SessionError::Limit
    );
    let mut bad = output;
    bad[41] = 2; // Invalid simulation in the final element.
    assert!(decode_into(&bad[..n], &provider, SessionLimits::default(), &mut scratch).is_err());
    assert_eq!(
        encode_into(
            SessionMessage {
                nonce: Some(&[0; 12]),
                ..msg
            },
            &provider,
            SessionLimits::default(),
            &mut scratch,
            &mut output
        ),
        Err(SessionError::Nonce)
    );
}
#[test]
fn replay_admission_preserves_original_source_epoch_on_refusal_or_drop() {
    let scope = ReplayScope {
        source: 7,
        key_id: header().key_id,
        generation: 1,
    };
    let mut window = ReplayWindow::new(scope);
    window
        .prepare(
            scope,
            SessionHeader {
                sequence: 100,
                ..header()
            },
        )
        .unwrap()
        .commit();
    drop(
        window
            .prepare(
                scope,
                SessionHeader {
                    sequence: 101,
                    ..header()
                },
            )
            .unwrap(),
    );
    assert_eq!(window.highest(), Some(100));
    window
        .prepare(
            scope,
            SessionHeader {
                sequence: 101,
                ..header()
            },
        )
        .unwrap()
        .commit();
    assert!(matches!(
        window.prepare(
            scope,
            SessionHeader {
                sequence: 100,
                ..header()
            }
        ),
        Err(SessionError::Replay)
    ));
    window
        .prepare(
            scope,
            SessionHeader {
                sequence: 50,
                ..header()
            },
        )
        .unwrap()
        .commit();
    assert!(matches!(
        window.prepare(
            scope,
            SessionHeader {
                sequence: 37,
                ..header()
            }
        ),
        Err(SessionError::Replay)
    ));
    assert!(matches!(
        window.prepare(
            ReplayScope {
                generation: 2,
                ..scope
            },
            header()
        ),
        Err(SessionError::Key)
    ));
    assert_eq!(window.highest(), Some(101));
    window
        .prepare(
            scope,
            SessionHeader {
                sequence: u32::MAX,
                ..header()
            },
        )
        .unwrap()
        .commit();
    assert!(matches!(
        window.prepare(scope, header()),
        Err(SessionError::Replay)
    ));
}
struct Refuse(SecurityProfile);
impl Protection for Refuse {
    fn profile(&self) -> SecurityProfile {
        self.0
    }
    fn key_id(&self) -> u32 {
        header().key_id
    }
    fn seal(&self, _: &[u8; 12], _: &[u8], body: &mut [u8]) -> Result<[u8; 16], SessionError> {
        body[0] = 0x42;
        Err(SessionError::Authentication)
    }
    fn sign(&self, _: &[u8], tag: &mut [u8]) -> Result<(), SessionError> {
        tag[0] = 0x42;
        Err(SessionError::Authentication)
    }
}
#[test]
fn failed_crypto_burns_nonce_but_short_storage_does_not() {
    for profile in [
        SecurityProfile {
            encryption: Encryption::Aes128Gcm,
            signature: Signature::None,
        },
        SecurityProfile {
            encryption: Encryption::None,
            signature: Signature::HmacSha256_128,
        },
    ] {
        let mut bytes = [0xa5; 128];
        let mut scratch = [0xa5; 128];
        let provider = Refuse(profile);
        let payloads = [payload()];
        let nonce = [7; 12];
        let length = measure(
            SessionMessage {
                header: header(),
                payloads: &payloads,
                nonce: (profile.encryption != Encryption::None).then_some(&nonce),
            },
            profile,
            SessionLimits::default(),
        )
        .unwrap();
        let mut sender = SessionSender::new(
            SessionHeader {
                sequence: u32::MAX,
                ..header()
            },
            [7; 8],
            &mut bytes,
        );
        assert_eq!(
            sender.prepare(
                &payloads,
                &provider,
                SessionLimits::default(),
                &mut scratch[..1]
            ),
            Err(SessionError::Capacity)
        );
        assert_eq!(scratch, [0xa5; 128]);
        assert_eq!(sender.next_sequence(), Some(u32::MAX));
        assert_eq!(
            sender.prepare(&payloads, &provider, SessionLimits::default(), &mut scratch),
            Err(SessionError::Authentication)
        );
        assert!(sender.pending().is_none());
        assert_eq!(sender.next_sequence(), None);
        assert!(scratch[..length].iter().all(|byte| *byte == 0));
        assert!(scratch[length..].iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            sender.prepare(&payloads, &provider, SessionLimits::default(), &mut scratch),
            Err(SessionError::SequenceExhausted)
        );
        assert_eq!(bytes, [0xa5; 128]);
    }
}
#[cfg(feature = "rustcrypto")]
#[test]
fn protected_profiles_reject_every_single_byte_tamper_without_exposing_payloads() {
    use openiec61850_r_session::rustcrypto::RustCryptoKey;
    let key = [7; 32];
    let nonce = [9; 12];
    let payloads = [
        payload(),
        Payload {
            simulation: true,
            ..payload()
        },
    ];
    for encryption in [
        Encryption::None,
        Encryption::Aes128Gcm,
        Encryption::Aes256Gcm,
    ] {
        for signature in [
            Signature::None,
            Signature::HmacSha256_80,
            Signature::HmacSha256_128,
            Signature::HmacSha256_256,
        ] {
            if encryption == Encryption::None && signature == Signature::None {
                continue;
            }
            let secret = if encryption == Encryption::Aes128Gcm {
                &key[..16]
            } else {
                &key[..]
            };
            let provider = RustCryptoKey::new(
                header().key_id,
                SecurityProfile {
                    encryption,
                    signature,
                },
                secret,
            )
            .unwrap();
            let message = SessionMessage {
                header: header(),
                payloads: &payloads,
                nonce: (encryption != Encryption::None).then_some(&nonce),
            };
            let mut out = [0xa5; 256];
            let mut scratch = [0; 256];
            let n = encode_into(
                message,
                &provider,
                SessionLimits::default(),
                &mut scratch,
                &mut out,
            )
            .unwrap();
            let decoded =
                decode_into(&out[..n], &provider, SessionLimits::default(), &mut scratch).unwrap();
            assert_eq!(decoded.payloads.collect::<Vec<_>>(), payloads);
            for offset in 0..n {
                let mut bad = out;
                bad[offset] ^= 1;
                assert!(
                    decode_into(&bad[..n], &provider, SessionLimits::default(), &mut scratch)
                        .is_err(),
                    "{encryption:?}/{signature:?} offset {offset}"
                );
            }
            for short in 0..n {
                let mut target = [0xa5; 256];
                assert!(
                    encode_into(
                        message,
                        &provider,
                        SessionLimits::default(),
                        &mut scratch,
                        &mut target[..short]
                    )
                    .is_err()
                );
                assert_eq!(target, [0xa5; 256]);
            }
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Exercise all retry outcomes on the original datagram"
)]
fn pending_datagram_retries_exact_original_bytes_and_discard_keeps_sequence_consumed() {
    use openiec61850_platform::{
        CancellationToken, DatagramPort, DatagramReceive, DatagramTransmit, MonotonicClock,
        NeverCancel, OperationContext, OperationStop,
    };
    struct Clock;
    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            10
        }
    }
    struct Port {
        attempt: u8,
        bytes: [u8; 128],
        length: usize,
    }
    impl DatagramPort for Port {
        type Error = SessionError;
        fn transmit(&mut self, b: &[u8]) -> Result<DatagramTransmit, Self::Error> {
            self.attempt += 1;
            match self.attempt {
                1 => Ok(DatagramTransmit::WouldBlock),
                2 => Err(SessionError::Unsupported),
                _ => {
                    self.bytes[..b.len()].copy_from_slice(b);
                    self.length = b.len();
                    Ok(DatagramTransmit::Sent)
                }
            }
        }
        fn receive(&mut self, _: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
            Ok(DatagramReceive::WouldBlock)
        }
    }
    let provider = Unprotected {
        key_id: header().key_id,
    };
    let mut bytes = [0; 128];
    let mut sender = SessionSender::new(header(), [0; 8], &mut bytes);
    let mut port = Port {
        attempt: 0,
        bytes: [0; 128],
        length: 0,
    };
    sender
        .prepare(
            &[payload()],
            &provider,
            SessionLimits::default(),
            &mut [0; 128],
        )
        .unwrap();
    let original = sender.pending().unwrap().to_vec();
    let sequence = sender.next_sequence();
    let canceled = CancellationToken::default();
    canceled.cancel();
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
        assert_eq!(
            sender.flush_with_context(&mut port, context).unwrap_err(),
            expected
        );
        assert_eq!(sender.pending().unwrap(), original);
        assert_eq!(sender.next_sequence(), sequence);
        assert_eq!(port.attempt, 0);
    }
    assert_eq!(
        sender.prepare(
            &[payload()],
            &provider,
            SessionLimits::default(),
            &mut [0; 128]
        ),
        Err(SessionError::Pending)
    );
    assert_eq!(
        sender.flush(&mut port).unwrap(),
        DatagramTransmit::WouldBlock
    );
    assert_eq!(sender.pending().unwrap(), original);
    assert!(sender.flush(&mut port).is_err());
    assert_eq!(sender.pending().unwrap(), original);
    assert_eq!(
        sender
            .flush_with_context(&mut port, OperationContext::new(100, &Clock, &NeverCancel))
            .unwrap()
            .unwrap(),
        DatagramTransmit::Sent
    );
    assert_eq!(&port.bytes[..port.length], original);
    sender
        .prepare(
            &[payload()],
            &provider,
            SessionLimits::default(),
            &mut [0; 128],
        )
        .unwrap();
    sender.discard_pending();
    assert_eq!(sender.next_sequence(), Some(2));
    assert!(sender.pending().is_none());
}

#[cfg(feature = "rustcrypto")]
#[test]
fn legacy_tag_declaration_requires_every_actual_hmac_byte() {
    use openiec61850_r_session::rustcrypto::RustCryptoKey;
    let key = [7; 32];
    let provider = RustCryptoKey::new(
        header().key_id,
        SecurityProfile {
            encryption: Encryption::None,
            signature: Signature::HmacSha256_256,
        },
        &key,
    )
    .unwrap();
    let payloads = [payload()];
    let message = SessionMessage {
        header: header(),
        payloads: &payloads,
        nonce: None,
    };
    let limits = SessionLimits::default();
    let mut packet = [0; 128];
    let mut scratch = [0; 128];
    let n = encode_into_with_profile(
        message,
        &provider,
        SessionWireProfile::PINNED_PUBLISHER,
        limits,
        &mut scratch,
        &mut packet,
    )
    .unwrap();
    assert_eq!(&packet[n - 34..n - 32], &[0x85, 16]);
    assert_eq!(
        decode_into_with_profile(
            &packet[..n],
            &provider,
            SessionWireProfile::PINNED_PUBLISHER,
            limits,
            &mut scratch
        )
        .unwrap()
        .payloads
        .len(),
        1
    );
    assert!(decode_into(&packet[..n], &provider, limits, &mut scratch).is_err());
    for i in n - 32..n {
        let mut bad = packet;
        bad[i] ^= 1;
        assert_eq!(
            decode_into_with_profile(
                &bad[..n],
                &provider,
                SessionWireProfile::PINNED_PUBLISHER,
                limits,
                &mut scratch
            )
            .unwrap_err(),
            SessionError::Authentication
        );
    }
    assert!(
        decode_into_with_profile(
            &packet[..n - 16],
            &provider,
            SessionWireProfile::PINNED_PUBLISHER,
            limits,
            &mut scratch
        )
        .is_err()
    );
}

#[cfg(feature = "rustcrypto")]
#[test]
fn valid_gcm_does_not_bypass_inner_hmac_verification() {
    use openiec61850_r_session::rustcrypto::RustCryptoKey;
    let key = [7; 16];
    let provider = RustCryptoKey::new(
        header().key_id,
        SecurityProfile {
            encryption: Encryption::Aes128Gcm,
            signature: Signature::HmacSha256_128,
        },
        &key,
    )
    .unwrap();
    let payloads = [payload()];
    let nonce = [9; 12];
    let message = SessionMessage {
        header: header(),
        payloads: &payloads,
        nonce: Some(&nonce),
    };
    let mut packet = [0; 128];
    let n = encode_into(
        message,
        &provider,
        SessionLimits::default(),
        &mut [0; 128],
        &mut packet,
    )
    .unwrap();
    let tag: [u8; 16] = packet[n - 16..n].try_into().unwrap();
    let (aad, body) = packet[..n - 18].split_at_mut(43);
    provider.open(&nonce, aad, body, &tag).unwrap();
    *body.last_mut().unwrap() ^= 1; // Invalid HMAC inside otherwise valid GCM.
    let replacement = provider.seal(&nonce, aad, body).unwrap();
    packet[n - 16..n].copy_from_slice(&replacement);
    let mut scratch = [0xa5; 128];
    assert_eq!(
        decode_into(
            &packet[..n],
            &provider,
            SessionLimits::default(),
            &mut scratch
        )
        .unwrap_err(),
        SessionError::Authentication
    );
    assert!(scratch[..n].iter().all(|byte| *byte == 0));
    assert!(scratch[n..].iter().all(|byte| *byte == 0xa5));
}
