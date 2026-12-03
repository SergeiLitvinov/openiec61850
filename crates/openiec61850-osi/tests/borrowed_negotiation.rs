//! Original wire vectors and bounded-storage session negotiation regressions.
use openiec61850_osi::*;

fn decode(bytes: &[u8]) -> SessionConnectionSpdu<'_> {
    decode_session_connection(&decode_spdu(bytes).unwrap()).unwrap()
}

#[test]
fn connection_vectors_preserve_capacity_tail_and_optional_empty_values() {
    let options = SessionConnectionOptions {
        protocol_options: 0,
        version: 2,
        session_requirements: Some(2),
        calling_selector: Some(&[0, 1]),
        called_selector: Some(&[0, 1]),
        user_data: Some(&[0x31, 0]),
    };
    let expected = [
        13, 24, 5, 6, 19, 1, 0, 22, 1, 2, 20, 2, 0, 2, 51, 2, 0, 1, 52, 2, 0, 1, 193, 2, 0x31, 0,
    ];
    for kind in [SpduKind::Connect, SpduKind::Accept] {
        for capacity in 0..expected.len() {
            let mut output = [0xa5; 32];
            assert_eq!(
                encode_session_connection_into(kind, options, &mut output[..capacity]),
                Err(SessionConnectionSliceError::BufferTooSmall {
                    required: expected.len()
                })
            );
            assert_eq!(output, [0xa5; 32]);
        }
        let mut output = [0xa5; 32];
        let length = encode_session_connection_into(kind, options, &mut output).unwrap();
        assert_eq!(output[0], if kind == SpduKind::Connect { 13 } else { 14 });
        assert_eq!(&output[1..length], &expected[1..]);
        assert_eq!(&output[length..], &[0xa5; 6]);
        let decoded = decode(&output[..length]);
        assert_eq!(decoded.calling_selector, options.calling_selector);
        assert_eq!(decoded.user_data, options.user_data);
    }
    for present in [false, true] {
        let empty = present.then_some(&[][..]);
        let options = SessionConnectionOptions {
            calling_selector: empty,
            called_selector: empty,
            user_data: empty,
            ..Default::default()
        };
        let mut output = [0; 32];
        let length =
            encode_session_connection_into(SpduKind::Connect, options, &mut output).unwrap();
        let decoded = decode(&output[..length]);
        assert_eq!(decoded.calling_selector, empty);
        assert_eq!(decoded.called_selector, empty);
        assert_eq!(decoded.user_data, empty);
    }
}

#[test]
fn connection_extended_lengths_and_aggregate_limit_are_exact() {
    // Maximum User Data plus its extended PI header and fixed group fits LI=65535.
    let user = vec![0x42; 65536].into_boxed_slice();
    let mut output = vec![0xa5; 65540].into_boxed_slice();
    for length in [0, 1, 244, 245, 254, 255, 256, 65523] {
        let options = SessionConnectionOptions {
            user_data: Some(&user[..length]),
            ..Default::default()
        };
        let size = encode_session_connection_into(SpduKind::Connect, options, &mut output).unwrap();
        let spdu = decode_spdu(&output[..size]).unwrap();
        assert_eq!(spdu.user_information, []);
        assert_eq!(decode(&output[..size]).user_data, Some(&user[..length]));
        let li = if spdu.parameters.len() < 255 { 2 } else { 4 };
        assert_eq!(size, li + spdu.parameters.len());
        let mut tiny = [0xa5; 8];
        assert_eq!(
            encode_session_connection_into(SpduKind::Connect, options, &mut tiny),
            Err(SessionConnectionSliceError::BufferTooSmall { required: size })
        );
        assert_eq!(tiny, [0xa5; 8]);
    }
    for (length, excessive) in [(65524, 65536), (65535, 65547), (65536, 65536)] {
        output.fill(0xa5);
        assert_eq!(
            encode_session_connection_into(
                SpduKind::Accept,
                SessionConnectionOptions {
                    user_data: Some(&user[..length]),
                    ..Default::default()
                },
                &mut output
            ),
            Err(SessionConnectionSliceError::Invalid(
                SessionConnectionError::Encode(SessionEncodeError::ParametersTooLarge(excessive))
            ))
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
    }
    let selector = [0; 17];
    for (kind, options, error) in [
        (
            SpduKind::DataTransfer,
            SessionConnectionOptions::default(),
            SessionConnectionError::UnexpectedSpduKind(SpduKind::DataTransfer),
        ),
        (
            SpduKind::Connect,
            SessionConnectionOptions {
                calling_selector: Some(&selector),
                ..Default::default()
            },
            SessionConnectionError::SessionSelectorTooLong(17),
        ),
        (
            SpduKind::Accept,
            SessionConnectionOptions {
                called_selector: Some(&selector),
                ..Default::default()
            },
            SessionConnectionError::SessionSelectorTooLong(17),
        ),
    ] {
        assert_eq!(
            encode_session_connection_into(kind, options, &mut []),
            Err(SessionConnectionSliceError::Invalid(error))
        );
    }
    let mut exact = [0; 64];
    let length = encode_session_connection_into(
        SpduKind::Connect,
        SessionConnectionOptions {
            calling_selector: Some(&selector[..16]),
            called_selector: Some(&selector[..16]),
            ..Default::default()
        },
        &mut exact,
    )
    .unwrap();
    assert_eq!(decode(&exact[..length]).called_selector.unwrap().len(), 16);
}

#[test]
fn caller_handshake_negotiates_and_capacity_retry_preserves_both_states() {
    for version in [1, 2, 3] {
        let mut selector = [0x91; 16];
        let mut initiator = InitiatorSession::new();
        let mut cn = [0xa5; 128];
        let options = SessionConnectionOptions {
            protocol_options: 3,
            version,
            session_requirements: Some(2),
            calling_selector: Some(&selector),
            ..Default::default()
        };
        let size = match initiator.encode_connect_into(options, &mut []) {
            Err(SessionHandshakeSliceError::BufferTooSmall { required }) => required,
            other => panic!("unexpected {other:?}"),
        };
        for capacity in 0..size {
            assert!(matches!(
                initiator.encode_connect_into(options, &mut cn[..capacity]),
                Err(SessionHandshakeSliceError::BufferTooSmall { .. })
            ));
            assert_eq!(initiator.state(), SessionState::Idle);
            assert_eq!(initiator.established(), None);
            assert_eq!(cn, [0xa5; 128]);
        }
        let size = initiator.encode_connect_into(options, &mut cn).unwrap();
        let debug = format!("{initiator:?}");
        assert!(!debug.contains("bytes:"));
        assert!(!debug.contains("[145"));
        let cn_before = cn;
        assert!(matches!(
            initiator.encode_connect_into(options, &mut cn),
            Err(SessionHandshakeSliceError::Invalid(
                SessionHandshakeError::UnexpectedState { .. }
            ))
        ));
        assert_eq!(cn, cn_before);
        selector.fill(0); // the offer owns a bounded copy, not this caller slice
        let connect = decode(&cn[..size]);
        let mut responder = ResponderSession::new();
        let mut ac = [0xa5; 128];
        let ac_size = match responder.accept_connect_into(
            &connect,
            1,
            version,
            2,
            Some(&[2]),
            Some(&[0x61, 0]),
            &mut [],
        ) {
            Err(SessionHandshakeSliceError::BufferTooSmall { required }) => required,
            other => panic!("unexpected {other:?}"),
        };
        for capacity in 0..ac_size {
            assert!(matches!(
                responder.accept_connect_into(
                    &connect,
                    1,
                    version,
                    2,
                    Some(&[2]),
                    Some(&[0x61, 0]),
                    &mut ac[..capacity]
                ),
                Err(SessionHandshakeSliceError::BufferTooSmall { .. })
            ));
            assert_eq!(responder.state(), SessionState::Idle);
            assert_eq!(responder.established(), None);
            assert_eq!(ac, [0xa5; 128]);
        }
        let (server, length) = responder
            .accept_connect_into(
                &connect,
                1,
                version,
                2,
                Some(&[2]),
                Some(&[0x61, 0]),
                &mut ac,
            )
            .unwrap();
        let accept = decode(&ac[..length]);
        verify_rejected_accepts(&mut initiator, accept, &selector);
        let client = initiator.accept(&accept).unwrap();
        assert_eq!(client, server);
        assert_eq!(client.version, if version == 1 { 1 } else { 2 });
        assert_eq!(client.protocol_options, 1);
        assert_eq!(client.session_requirements, 2);
        assert_eq!(responder.state(), SessionState::Established);
        let before = ac;
        assert!(matches!(
            responder.accept_connect_into(&connect, 1, version, 2, None, None, &mut ac),
            Err(SessionHandshakeSliceError::Invalid(
                SessionHandshakeError::UnexpectedState { .. }
            ))
        ));
        assert_eq!(ac, before);
    }
}

fn verify_rejected_accepts(
    initiator: &mut InitiatorSession,
    accept: SessionConnectionSpdu<'_>,
    selector: &[u8],
) {
    for (version, requirements, kind, error) in [
        (
            0,
            Some(2),
            SpduKind::Accept,
            SessionHandshakeError::InvalidVersionMask(0),
        ),
        (
            accept.version,
            Some(4),
            SpduKind::Accept,
            SessionHandshakeError::RequirementsNotOffered {
                offered: 2,
                selected: 4,
            },
        ),
        (
            accept.version,
            Some(3),
            SpduKind::Accept,
            SessionHandshakeError::ConflictingDuplexRequirements(3),
        ),
        (
            accept.version,
            Some(2),
            SpduKind::Connect,
            SessionHandshakeError::UnexpectedSpduKind(SpduKind::Connect),
        ),
    ] {
        let bad = SessionConnectionSpdu {
            version,
            session_requirements: requirements,
            kind,
            ..accept
        };
        assert_eq!(initiator.accept(&bad), Err(error));
        assert_eq!(initiator.state(), SessionState::AwaitingAccept);
        assert_eq!(initiator.established(), None);
    }
    let mut bad = accept;
    bad.calling_selector = Some(selector);
    assert_eq!(
        initiator.accept(&bad),
        Err(SessionHandshakeError::CallingSelectorMismatch)
    );
    assert_eq!(initiator.state(), SessionState::AwaitingAccept);
}

#[test]
fn negotiation_validation_precedes_capacity_and_preserves_retry() {
    let mut initiator = InitiatorSession::new();
    for version in [0, 4, 255] {
        assert_eq!(
            initiator.encode_connect_into(
                SessionConnectionOptions {
                    version,
                    ..Default::default()
                },
                &mut []
            ),
            Err(SessionHandshakeSliceError::Invalid(
                SessionHandshakeError::InvalidVersionMask(version)
            ))
        );
        assert_eq!(initiator.state(), SessionState::Idle);
    }
    assert!(matches!(
        initiator.encode_connect_into(
            SessionConnectionOptions {
                session_requirements: Some(3),
                ..Default::default()
            },
            &mut []
        ),
        Err(SessionHandshakeSliceError::Invalid(
            SessionHandshakeError::ConflictingDuplexRequirements(3)
        ))
    ));
    let connect = SessionConnectionSpdu {
        kind: SpduKind::Connect,
        protocol_options: 0,
        version: 1,
        session_requirements: Some(2),
        calling_selector: None,
        called_selector: None,
        user_data: None,
    };
    let mut responder = ResponderSession::new();
    assert_eq!(
        responder.accept_connect_into(&connect, 0, 2, 2, None, None, &mut []),
        Err(SessionHandshakeSliceError::Invalid(
            SessionHandshakeError::NoCommonVersion {
                offered: 1,
                supported: 2
            }
        ))
    );
    assert_eq!(responder.state(), SessionState::Idle);
    let oversized = [0; 17];
    assert_eq!(
        responder.accept_connect_into(&connect, 0, 1, 2, Some(&oversized), None, &mut []),
        Err(SessionHandshakeSliceError::Invalid(
            SessionHandshakeError::Connection(SessionConnectionError::SessionSelectorTooLong(17))
        ))
    );
    assert_eq!(responder.state(), SessionState::Idle);
    let mut output = [0; 32];
    responder
        .accept_connect_into(&connect, 0, 1, 2, None, None, &mut output)
        .unwrap();
}

#[cfg(feature = "alloc")]
#[test]
fn owned_encoder_and_handshake_append_identical_wire_bytes() {
    let payload = [0x81; 256];
    let options = SessionConnectionOptions {
        version: 3,
        session_requirements: Some(2),
        calling_selector: Some(&[1]),
        user_data: Some(&payload),
        ..Default::default()
    };
    let mut cn = [0; 512];
    let mut caller = InitiatorSession::new();
    let size = caller.encode_connect_into(options, &mut cn).unwrap();
    let mut owned = InitiatorSession::new();
    let mut bytes = vec![0xaa];
    owned.encode_connect(options, &mut bytes).unwrap();
    assert_eq!(&bytes[1..], &cn[..size]);
    let connect = decode(&cn[..size]);
    let mut ac = [0; 512];
    let mut caller_responder = ResponderSession::new();
    let mut owned_responder = ResponderSession::new();
    let (expected, length) = caller_responder
        .accept_connect_into(&connect, 0, 2, 2, None, Some(&payload), &mut ac)
        .unwrap();
    bytes.truncate(1);
    assert_eq!(
        owned_responder
            .accept_connect(&connect, 0, 2, 2, None, Some(&payload), &mut bytes)
            .unwrap(),
        expected
    );
    assert_eq!(&bytes[1..], &ac[..length]);
    let accept = decode(&ac[..length]);
    assert_eq!(
        caller.accept(&accept).unwrap(),
        owned.accept(&accept).unwrap()
    );
    bytes.truncate(1);
    assert!(encode_session_connection(SpduKind::Other(0), options, &mut bytes).is_err());
    assert_eq!(bytes, [0xaa]);
}
