//! Independently authored V1 bytes, fixed local policy and transactional lifecycle.
#![cfg(feature = "rustcrypto")]
use openiec61850_r_session::{rustcrypto::RustCryptoKey, *};

fn header(kind: SessionKind) -> SessionHeader {
    SessionHeader {
        kind,
        sequence: 9,
        key_id: 0x0102_0304,
        time_of_next_key: 0,
        time_to_next_key: 0,
    }
}
fn scope() -> ReplayScope {
    ReplayScope {
        source: 42,
        key_id: header(SessionKind::Goose).key_id,
        generation: 1,
    }
}
fn key(encryption: Encryption, signature: Signature) -> RustCryptoKey<'static> {
    RustCryptoKey::new(
        scope().key_id,
        SecurityProfile {
            encryption,
            signature,
        },
        &[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ],
    )
    .unwrap()
}
fn payload(kind: SessionKind) -> Payload<'static> {
    Payload {
        kind,
        simulation: false,
        app_id: 0x1000,
        apdu: &[0x61, 1, 0],
    }
}

#[test]
fn independently_authored_hmac_vector_and_every_truncation() {
    // Python stdlib hmac/sha256 over the explicit 41-byte header+payload, not codec output.
    let expected = [
        1, 64, 161, 24, 128, 18, 0, 0, 0, 29, 0, 0, 0, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4,
        0, 0, 0, 9, 129, 0, 16, 0, 0, 3, 97, 1, 0, 133, 16, 0xf5, 0x9f, 0x83, 0x34, 0x8c, 0xd2,
        0x37, 0x90, 0x3e, 0xf8, 0x5d, 0x24, 0x2f, 0x32, 0x09, 0x8d,
    ];
    let provider = key(Encryption::None, Signature::HmacSha256_128);
    let elements = [payload(SessionKind::Goose)];
    let message = SessionMessage {
        header: header(SessionKind::Goose),
        payloads: &elements,
        nonce: None,
    };
    let limits = SessionLimits::default();
    let wire = SessionWireProfile::PINNED_RECEIVER;
    let mut output = [0xa5; 128];
    let n = encode_into_with_version(
        message,
        &provider,
        wire,
        SessionVersion::V1,
        limits,
        &mut [0; 128],
        &mut output,
    )
    .unwrap();
    assert_eq!(&output[..n], &expected);
    assert!(output[n..].iter().all(|b| *b == 0xa5));
    for n in 0..expected.len() {
        let mut output = [0xa5; 128];
        assert_eq!(
            encode_into_with_version(
                message,
                &provider,
                wire,
                SessionVersion::V1,
                limits,
                &mut [0; 128],
                &mut output[..n]
            ),
            Err(SessionError::Capacity)
        );
        assert_eq!(output, [0xa5; 128]);
        assert!(
            decode_into_with_version(
                &expected[..n],
                &provider,
                wire,
                SessionVersion::V1,
                limits,
                &mut [0; 128]
            )
            .is_err()
        );
    }
    let mut work = [0; 128];
    let decoded = decode_into_with_version(
        &expected,
        &provider,
        wire,
        SessionVersion::V1,
        limits,
        &mut work,
    )
    .unwrap();
    assert_eq!(decoded.header, message.header);
    assert_eq!(decoded.payloads.collect::<Vec<_>>(), elements);
    assert_eq!(
        decode_into_with_profile(&expected, &provider, wire, limits, &mut work).unwrap_err(),
        SessionError::Version
    );
    let mut extra = expected.to_vec();
    extra.push(0);
    assert!(
        decode_into_with_version(
            &extra,
            &provider,
            wire,
            SessionVersion::V1,
            limits,
            &mut work
        )
        .is_err()
    );
    for index in 0..expected.len() {
        let mut corrupt = expected;
        corrupt[index] ^= 1;
        assert!(
            decode_into_with_version(
                &corrupt,
                &provider,
                wire,
                SessionVersion::V1,
                limits,
                &mut work
            )
            .is_err(),
            "byte {index}"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One matrix follows original sender/receiver state through all wire policies"
)]
fn all_local_signature_and_length_policies_preserve_replay_and_rekey() {
    for kind in [SessionKind::Goose, SessionKind::SampledValues] {
        for signature in [
            Signature::None,
            Signature::HmacSha256_80,
            Signature::HmacSha256_128,
            Signature::HmacSha256_256,
            Signature::HmacSha3_80,
            Signature::HmacSha3_128,
            Signature::HmacSha3_256,
        ] {
            for payload_length in [
                PayloadLengthEncoding::ApduOnly,
                PayloadLengthEncoding::ApduPlusTwo,
            ] {
                for hmac256_length in [
                    Hmac256LengthEncoding::Actual32,
                    Hmac256LengthEncoding::Reported16,
                ] {
                    let wire = SessionWireProfile {
                        payload_length,
                        hmac256_length,
                    };
                    let plain = Unprotected {
                        key_id: scope().key_id,
                    };
                    let crypto =
                        (signature != Signature::None).then(|| key(Encryption::None, signature));
                    let provider: &dyn Protection = crypto
                        .as_ref()
                        .map_or(&plain as &dyn Protection, |key| key as &dyn Protection);
                    let limits = SessionLimits::default();
                    let elements = [payload(kind), payload(kind)];
                    let mut storage = [0; 256];
                    let mut sender = SessionSender::with_version(
                        header(kind),
                        [0; 8],
                        wire,
                        SessionVersion::V1,
                        &mut storage,
                    );
                    sender
                        .prepare(&elements, provider, limits, &mut [0; 256])
                        .unwrap();
                    assert_eq!(sender.next_sequence(), Some(10));
                    let packet = sender.pending().unwrap().to_vec();
                    assert_eq!(
                        sender.prepare(&elements, provider, limits, &mut [0; 256]),
                        Err(SessionError::Pending)
                    );
                    assert_eq!(sender.pending().unwrap(), packet);
                    let mut receiver = SessionReceiver::with_version(
                        kind,
                        scope(),
                        provider.profile(),
                        wire,
                        SessionVersion::V1,
                        limits,
                    )
                    .unwrap();
                    let mut work = [0; 256];
                    {
                        let admission = receiver
                            .prepare(scope(), &packet, provider, &mut work)
                            .unwrap();
                        assert_eq!(
                            admission.session().payloads.clone().collect::<Vec<_>>(),
                            elements
                        );
                    }
                    assert_eq!(receiver.highest(), None);
                    receiver
                        .prepare(scope(), &packet, provider, &mut work)
                        .unwrap()
                        .commit();
                    assert!(matches!(
                        receiver.prepare(scope(), &packet, provider, &mut work),
                        Err(SessionError::Replay)
                    ));
                    receiver.revoke();
                    assert!(matches!(
                        receiver.prepare(scope(), &packet, provider, &mut work),
                        Err(SessionError::Key)
                    ));
                    let next = ReplayScope {
                        generation: 2,
                        ..scope()
                    };
                    assert_eq!(
                        receiver.rekey(
                            next,
                            SecurityProfile {
                                encryption: Encryption::Aes256Gcm,
                                signature
                            }
                        ),
                        Err(SessionError::Unsupported)
                    );
                    assert_eq!(receiver.scope(), scope());
                    assert_eq!(receiver.highest(), Some(9));
                    receiver.rekey(next, provider.profile()).unwrap();
                    assert_eq!(receiver.highest(), None);
                    sender.discard_pending();
                    sender.rekey(header(kind), [1; 8]).unwrap();
                    assert_eq!(sender.version(), SessionVersion::V1);
                    sender
                        .prepare(&elements, provider, limits, &mut [0; 256])
                        .unwrap();
                    receiver
                        .prepare(next, sender.pending().unwrap(), provider, &mut work)
                        .unwrap()
                        .commit();
                }
            }
        }
    }
}

#[test]
fn v1_wire_policy_refusal_preserves_committed_replay_and_workspace() {
    let kind = SessionKind::Goose;
    let provider = key(Encryption::None, Signature::HmacSha256_128);
    let wire = SessionWireProfile::PINNED_RECEIVER;
    let limits = SessionLimits::default();
    let mut receiver = SessionReceiver::with_version(
        kind,
        scope(),
        provider.profile(),
        wire,
        SessionVersion::V1,
        limits,
    )
    .unwrap();
    let mut packet = [0; 128];
    let mut workspace = [0; 128];
    let elements = [payload(kind)];
    let mut encode = |sequence| {
        let length = encode_into_with_version(
            SessionMessage {
                header: SessionHeader {
                    sequence,
                    ..header(kind)
                },
                payloads: &elements,
                nonce: None,
            },
            &provider,
            wire,
            SessionVersion::V1,
            limits,
            &mut [0; 128],
            &mut packet,
        )
        .unwrap();
        packet[..length].to_vec()
    };
    let original = encode(9);
    receiver
        .prepare(scope(), &original, &provider, &mut workspace)
        .unwrap()
        .commit();
    let committed = receiver.replay_snapshot();
    let next = encode(10);

    for (offset, value, expected) in [
        (15, 2, SessionError::Version),
        (22, 1, SessionError::Unsupported),
        (23, 0xff, SessionError::Key),
    ] {
        let mut foreign = next.clone();
        foreign[offset] = value;
        workspace.fill(0xa5);
        assert!(
            matches!(receiver.prepare(scope(), &foreign, &provider, &mut workspace), Err(error) if error == expected)
        );
        assert_eq!(workspace, [0xa5; 128]);
        assert_eq!(receiver.replay_snapshot(), committed);
    }
    receiver
        .prepare(scope(), &next, &provider, &mut workspace)
        .unwrap()
        .commit();
    assert_eq!(receiver.highest(), Some(10));
    assert!(matches!(
        receiver.prepare(scope(), &original, &provider, &mut workspace),
        Err(SessionError::Replay)
    ));
}

#[test]
fn encrypted_policy_is_refused_without_sequence_or_backend_consumption() {
    struct Never;
    impl NonceEpochSource for Never {
        type Error = core::convert::Infallible;
        fn reserve_epoch(&mut self) -> Result<Option<[u8; 8]>, Self::Error> {
            panic!("V1 must not reserve an encryption epoch")
        }
    }
    let provider = key(Encryption::Aes256Gcm, Signature::HmacSha256_128);
    let elements = [payload(SessionKind::Goose)];
    let mut storage = [0xa5; 256];
    {
        let mut sender = SessionSender::with_version(
            header(SessionKind::Goose),
            [0; 8],
            SessionWireProfile::DEFAULT,
            SessionVersion::V1,
            &mut storage,
        );
        assert_eq!(
            sender.prepare(
                &elements,
                &provider,
                SessionLimits::default(),
                &mut [0; 256]
            ),
            Err(SessionError::Unsupported)
        );
        assert_eq!(sender.next_sequence(), Some(9));
        assert_eq!(sender.pending(), None);
        assert!(matches!(
            sender.rekey_reserved(header(SessionKind::Goose), &provider, &mut Never),
            Err(SessionEpochError::Session(SessionError::Unsupported))
        ));
        assert!(matches!(
            SessionReceiver::with_version(
                SessionKind::Goose,
                scope(),
                provider.profile(),
                SessionWireProfile::DEFAULT,
                SessionVersion::V1,
                SessionLimits::default()
            ),
            Err(SessionError::Unsupported)
        ));
    }
    assert_eq!(storage, [0xa5; 256]);
}

#[test]
fn gmac_v2_authenticates_nonce_clear_payload_and_tag() {
    let signature = Signature::AesGmac128;
    let security = SecurityProfile {
        encryption: Encryption::None,
        signature,
    };
    let provider = RustCryptoKey::new(scope().key_id, security, &[0; 16]).unwrap();
    // AES-128-GCM known answer for zero key, zero IV, empty plaintext/AAD.
    assert_eq!(
        provider.gmac(&[0; 12], &[]).unwrap(),
        [
            0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61, 0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7,
            0x45, 0x5a
        ]
    );
    assert_eq!(
        SessionVersion::V1.validate_security(security),
        Err(SessionError::Unsupported)
    );
    for kind in [SessionKind::Goose, SessionKind::SampledValues] {
        let mut storage = [0; 128];
        let limits = SessionLimits::default();
        let mut sender = SessionSender::with_profile(
            header(kind),
            [kind as u8; 8],
            SessionWireProfile::DEFAULT,
            &mut storage,
        );
        let element = payload(kind);
        sender
            .prepare(&[element], &provider, limits, &mut [0; 128])
            .unwrap();
        let packet = sender.pending().unwrap();
        assert_eq!(packet[26], 12);
        assert_eq!(&packet[49..52], element.apdu);
        let mut rx =
            SessionReceiver::new(kind, scope(), security, SessionWireProfile::DEFAULT, limits)
                .unwrap();
        let mut work = [0; 128];
        for offset in [27, 49, packet.len() - 1] {
            let mut bad = packet.to_vec();
            bad[offset] ^= 1;
            assert!(matches!(
                rx.prepare(scope(), &bad, &provider, &mut work),
                Err(SessionError::Authentication)
            ));
            assert_eq!(rx.highest(), None);
        }
        rx.prepare(scope(), packet, &provider, &mut work)
            .unwrap()
            .commit();
        assert_eq!(rx.highest(), Some(9));
    }
}
