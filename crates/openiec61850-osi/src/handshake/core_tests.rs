//! Original connection vectors, not independent IEC conformance evidence.
use super::*;
use crate::{decode_connection_packet, decode_connection_tpdu, encode_connection_tpdu_into};

const REQUEST: [u8; 22] = [
    3, 0, 0, 22, 17, 0xe0, 0, 0, 0x11, 0x11, 0, 0xc1, 2, 1, 0, 0xc2, 2, 1, 2, 0xc0, 1, 10,
];
const CONFIRM: [u8; 18] = [
    3, 0, 0, 18, 13, 0xd0, 0x11, 0x11, 0x22, 0x22, 0, 0xc2, 2, 1, 2, 0xc0, 1, 9,
];

#[test]
fn caller_handshake_matches_original_wire_vectors_and_negotiates() {
    let mut initiator = InitiatorHandshake::new(0x1111).unwrap();
    let mut request = [0xa5; 32];
    let length = initiator
        .encode_request_into(Some(&[1, 0]), Some(&[1, 2]), Some(10), &mut request)
        .unwrap();
    assert_eq!(&request[..length], &REQUEST);
    assert_eq!(&request[length..], &[0xa5; 10]);
    let (request, rest) = decode_connection_packet(&request[..length]).unwrap();
    assert_eq!(rest, []);
    let mut responder = ResponderHandshake::new(0x2222).unwrap();
    let mut confirmation = [0xa5; 32];
    let (server, length) = responder
        .accept_request_into(&request, Some(&[1, 2]), Some(9), &mut confirmation)
        .unwrap();
    assert_eq!(&confirmation[..length], &CONFIRM);
    assert_eq!(&confirmation[length..], &[0xa5; 14]);
    let (confirm, _) = decode_connection_packet(&confirmation[..length]).unwrap();
    let client = initiator.accept_confirm(&confirm).unwrap();
    assert_eq!(client.local_reference, server.remote_reference);
    assert_eq!(client.remote_reference, server.local_reference);
    assert_eq!(client.maximum_tpdu_size, 512);
    assert_eq!(server.maximum_tpdu_size, 512);
    assert_eq!(initiator.state(), HandshakeState::Established);
    assert_eq!(responder.state(), HandshakeState::Established);
}
#[test]
fn initiating_capacity_retry_and_invalid_parameters_do_not_advance_state() {
    for capacity in 0..REQUEST.len() {
        let mut initiator = InitiatorHandshake::new(0x1111).unwrap();
        let mut output = [0xa5; 32];
        assert_eq!(
            initiator.encode_request_into(
                Some(&[1, 0]),
                Some(&[1, 2]),
                Some(10),
                &mut output[..capacity]
            ),
            Err(HandshakeSliceError::BufferTooSmall { required: 22 })
        );
        assert_eq!(output, [0xa5; 32]);
        assert_eq!(initiator.state(), HandshakeState::Idle);
        assert_eq!(initiator.established(), None);
        assert_eq!(
            initiator.encode_request_into(Some(&[1, 0]), Some(&[1, 2]), Some(10), &mut output),
            Ok(22)
        );
        let before = output;
        assert!(matches!(
            initiator.encode_request_into(None, None, None, &mut output),
            Err(HandshakeSliceError::Invalid(
                HandshakeError::UnexpectedState { .. }
            ))
        ));
        assert_eq!(output, before);
    }
    let mut initiator = InitiatorHandshake::new(1).unwrap();
    let mut output = [0xa5; 132];
    for exponent in [0, 6, 12, 255] {
        assert_eq!(
            initiator.encode_request_into(None, None, Some(exponent), &mut output),
            Err(HandshakeSliceError::Invalid(HandshakeError::Encode(
                EncodeError::InvalidTpduSizeExponent(exponent)
            )))
        );
        assert_eq!(initiator.state(), HandshakeState::Idle);
        assert_eq!(output, [0xa5; 132]);
    }
}
#[test]
fn responding_capacity_and_invalid_requests_preserve_state_and_output() {
    let (request, _) = decode_connection_packet(&REQUEST).unwrap();
    for capacity in 0..CONFIRM.len() {
        let mut responder = ResponderHandshake::new(0x2222).unwrap();
        let mut output = [0xa5; 32];
        assert_eq!(
            responder.accept_request_into(
                &request,
                Some(&[1, 2]),
                Some(9),
                &mut output[..capacity]
            ),
            Err(HandshakeSliceError::BufferTooSmall { required: 18 })
        );
        assert_eq!(responder.state(), HandshakeState::Idle);
        assert_eq!(responder.established(), None);
        assert_eq!(output, [0xa5; 32]);
        responder
            .accept_request_into(&request, Some(&[1, 2]), Some(9), &mut output)
            .unwrap();
        let before = output;
        assert!(matches!(
            responder.accept_request_into(&request, None, None, &mut output),
            Err(HandshakeSliceError::Invalid(
                HandshakeError::UnexpectedState { .. }
            ))
        ));
        assert_eq!(output, before);
    }
    for (offset, byte) in [(10, 0x10), (6, 1), (21, 12)] {
        let mut packet = REQUEST;
        packet[offset] = byte;
        let (invalid, _) = decode_connection_packet(&packet).unwrap();
        let mut responder = ResponderHandshake::new(1).unwrap();
        let mut output = [0xa5; 132];
        assert!(matches!(
            responder.accept_request_into(&invalid, None, None, &mut output),
            Err(HandshakeSliceError::Invalid(_))
        ));
        assert_eq!(output, [0xa5; 132]);
        assert_eq!(responder.state(), HandshakeState::Idle);
    }
}
#[test]
fn connection_bounds_preflight_exact_tpdu_and_packet_capacity() {
    let selector = [0x5a; 256];
    for length in [0, 1, 116, 117, 118, 119] {
        let connection = Class0Connection {
            source_reference: 1,
            calling_tsap: Some(&selector[..length]),
            ..Class0Connection::default()
        };
        let mut output = [0xa5; 133];
        let required = 9 + length;
        assert_eq!(
            encode_connection_tpdu_into(
                ConnectionKind::Request,
                connection,
                &mut output[..required - 1]
            ),
            Err(SliceEncodeError::BufferTooSmall { required })
        );
        assert_eq!(output, [0xa5; 133]);
        assert_eq!(
            encode_connection_tpdu_into(ConnectionKind::Request, connection, &mut output),
            Ok(required)
        );
        assert_eq!(
            decode_connection_tpdu(&output[..required])
                .unwrap()
                .calling_tsap()
                .unwrap(),
            Some(&selector[..length])
        );
        assert_eq!(output[required], 0xa5);
        let mut packet = [0xa5; 133];
        assert_eq!(
            encode_connection_packet_into(
                ConnectionKind::Request,
                connection,
                &mut packet[..required + 3]
            ),
            Err(SliceEncodeError::BufferTooSmall {
                required: required + 4
            })
        );
        assert_eq!(packet, [0xa5; 133]);
        assert_eq!(
            encode_connection_packet_into(ConnectionKind::Request, connection, &mut packet),
            Ok(required + 4)
        );
        assert_eq!(&packet[4..required + 4], &output[..required]);
        assert_eq!(packet[required + 4], 0xa5);
    }
    for length in [120, 255, 256] {
        let mut output = [0xa5; 133];
        let connection = Class0Connection {
            source_reference: 1,
            calling_tsap: Some(&selector[..length]),
            ..Class0Connection::default()
        };
        assert!(matches!(
            encode_connection_packet_into(ConnectionKind::Request, connection, &mut output),
            Err(SliceEncodeError::Invalid(_))
        ));
        assert_eq!(output, [0xa5; 133]);
    }
    let connection = Class0Connection {
        source_reference: 1,
        user_data: &selector[..122],
        ..Class0Connection::default()
    };
    let mut output = [0xa5; 133];
    assert_eq!(
        encode_connection_packet_into(ConnectionKind::Request, connection, &mut output),
        Err(SliceEncodeError::Invalid(
            EncodeError::ConnectionTpduTooLarge(129)
        ))
    );
    assert_eq!(output, [0xa5; 133]);
}
#[test]
fn invalid_confirm_does_not_establish_and_omitted_size_retains_default() {
    let mut initiator = InitiatorHandshake::new(0x1111).unwrap();
    initiator
        .encode_request_into(None, None, None, &mut [0; 132])
        .unwrap();
    let mut wrong = CONFIRM;
    wrong[7] = 0x12;
    let (confirm, _) = decode_connection_packet(&wrong).unwrap();
    assert_eq!(
        initiator.accept_confirm(&confirm),
        Err(HandshakeError::InvalidTransportReference(0x1112))
    );
    assert_eq!(initiator.state(), HandshakeState::AwaitingConfirm);
    let mut request = [0; 132];
    let mut initiator = InitiatorHandshake::new(1).unwrap();
    let length = initiator
        .encode_request_into(None, None, None, &mut request)
        .unwrap();
    let (request, _) = decode_connection_packet(&request[..length]).unwrap();
    let mut responder = ResponderHandshake::new(2).unwrap();
    let mut confirm = [0; 132];
    let (server, length) = responder
        .accept_request_into(&request, None, None, &mut confirm)
        .unwrap();
    let (confirm, _) = decode_connection_packet(&confirm[..length]).unwrap();
    assert_eq!(
        initiator
            .accept_confirm(&confirm)
            .unwrap()
            .maximum_tpdu_size,
        65531
    );
    assert_eq!(server.maximum_tpdu_size, 65531);
}
#[cfg(feature = "alloc")]
#[test]
fn owned_and_caller_handshakes_preserve_wire_and_append_behavior() {
    for exponent in [None, Some(7), Some(9), Some(11)] {
        let mut a = InitiatorHandshake::new(1).unwrap();
        let mut b = a;
        let mut owned = Vec::from([0xa5]);
        let mut borrowed = [0xa5; 132];
        a.encode_request(Some(&[1, 0]), None, exponent, &mut owned)
            .unwrap();
        let length = b
            .encode_request_into(Some(&[1, 0]), None, exponent, &mut borrowed)
            .unwrap();
        assert_eq!(&owned[1..], &borrowed[..length]);
        assert_eq!(owned[0], 0xa5);
        assert_eq!(a.state(), b.state());
        let (request, _) = decode_connection_packet(&borrowed[..length]).unwrap();
        let mut a = ResponderHandshake::new(2).unwrap();
        let mut b = a;
        let mut owned = Vec::from([0xa5]);
        let mut borrowed = [0xa5; 132];
        let server_a = a
            .accept_request(&request, Some(&[1, 2]), Some(8), &mut owned)
            .unwrap();
        let (server_b, length) = b
            .accept_request_into(&request, Some(&[1, 2]), Some(8), &mut borrowed)
            .unwrap();
        assert_eq!(server_a, server_b);
        assert_eq!(&owned[1..], &borrowed[..length]);
        assert_eq!(owned[0], 0xa5);
        assert_eq!(a.state(), b.state());
    }
}
