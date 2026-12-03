//! Unsecured independent-wire profile and application readback.
use openiec61850_ethernet::apdu::{
    SvNumericEncoding, decode_goose_apdu, decode_sampled_values_apdu_with_encoding,
};
use openiec61850_r_session::{
    SessionError, SessionHeader, SessionKind, SessionLimits,
    unsecured_v2::{self, Element, TunnelAddress},
};
use std::{net::UdpSocket, process::Command, time::Duration};

fn management_response(input: &[u8], output: &mut [u8]) -> usize {
    use openiec61850_ethernet::apdu::management::{Directory, respond};
    respond(
        input,
        Some(Directory {
            control: "CB",
            data_set: "DS",
            revision: 7,
            first_offset: 1,
            members: &["X", "Y"],
        }),
        Default::default(),
        output,
    )
    .unwrap()
}

#[test]
fn rejects_partial_input_and_preserves_output() {
    let header = SessionHeader {
        kind: SessionKind::Management,
        sequence: 1,
        key_id: 0,
        time_of_next_key: 0,
        time_to_next_key: 0,
    };
    let e = Element {
        tunnel: None,
        simulation: false,
        app_id: 7,
        data: &[1, 2, 3],
    };
    let mut packet = [0xaa; 80];
    let limits = SessionLimits::default();
    let mut bad = e;
    bad.tunnel = Some(TunnelAddress {
        destination: [0; 6],
        vlan: 0,
    });
    assert_eq!(
        unsecured_v2::encode(header, &[e, bad], limits, &mut packet),
        Err(SessionError::Kind)
    );
    assert_eq!(packet, [0xaa; 80]);
    let n = unsecured_v2::encode(header, &[e, e], limits, &mut packet).unwrap();
    let original = packet;
    for (offset, value) in [
        (31 + 9, 0x83),
        (31 + 9 + 5, 4),
        (22, 1),
        (26, 16),
        (30, 17),
        (5, 18),
    ] {
        packet = original;
        packet[offset] = value;
        assert!(unsecured_v2::decode(&packet[..n], limits).is_err());
    }
    assert!(matches!(
        unsecured_v2::decode(
            &original[..n],
            SessionLimits {
                max_payloads: 1,
                ..limits
            }
        ),
        Err(SessionError::Limit)
    ));
}

#[test]
#[ignore = "requires separately built cB-Sigma UDP peer"]
fn independent_management_and_tunneled_goose_sv() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut peer = Command::new(std::env::var_os("OPENIEC_SIGMA_TUNNEL_PEER").unwrap())
        .arg(socket.local_addr().unwrap().to_string())
        .spawn()
        .unwrap();
    let limits = SessionLimits::default();
    for kind in [SessionKind::Management, SessionKind::Tunneled] {
        let mut input = [0; 2048];
        let (n, from) = socket.recv_from(&mut input).unwrap();
        let (mut h, elements) = unsecured_v2::decode(&input[..n], limits).unwrap();
        assert_eq!(
            (h.kind, h.sequence, h.time_of_next_key, h.time_to_next_key),
            (kind, 19, 11, 2)
        );
        let mut elements: Vec<_> = elements.collect();
        let mut responses = [[0; 128]; 2];
        assert!(elements[0].simulation);
        assert_eq!(elements[0].app_id, 7);
        if kind == SessionKind::Management {
            assert_eq!(elements.len(), 2);
            for (e, out) in elements.iter_mut().zip(&mut responses) {
                assert!(e.tunnel.is_none());
                let n = management_response(e.data, out);
                e.data = &out[..n];
            }
        } else {
            assert_eq!(elements.len(), 2);
            for (e, vlan) in elements.iter().zip([0x8100_8005, 0]) {
                let address = e.tunnel.unwrap();
                assert_eq!(
                    (address.destination, address.vlan),
                    ([1, 12, 205, 4, 0, 1], vlan)
                );
                assert_eq!(
                    u16::from_be_bytes([e.data[4], e.data[5]]) as usize,
                    e.data.len() - 2
                );
            }
            let pdu = decode_sampled_values_apdu_with_encoding(
                &elements[0].data[10..],
                Default::default(),
                SvNumericEncoding::FixedWidth,
            )
            .unwrap();
            let sample = pdu.asdus().next().unwrap().unwrap();
            assert_eq!(
                (
                    sample.stream_id,
                    sample.sample_count,
                    sample.configuration_revision
                ),
                ("MU", 42, 3)
            );
            let g = decode_goose_apdu(&elements[1].data[10..], Default::default()).unwrap();
            assert_eq!(
                (g.goose_id, g.state_number, g.sequence_number),
                (Some("lab"), 3, 4)
            );
        }
        h.sequence += 1;
        let mut output = [0; 2048];
        let n = unsecured_v2::encode(h, &elements, limits, &mut output).unwrap();
        socket.send_to(&output[..n], from).unwrap();
    }
    assert!(peer.wait().unwrap().success());
}

#[cfg(feature = "rustcrypto")]
#[test]
#[ignore = "requires separately built cB-Sigma UDP peer"]
fn authenticated_management_and_tunneled_goose_sv() {
    use openiec61850_r_session::{
        Encryption, SecurityProfile, Signature, gmac64::Gmac64Key, iv16::tunnel,
        rustcrypto::RustCryptoKey,
    };
    for (mac, short, size) in [
        ("aes-gmac-64", true, 16),
        ("aes-gmac-64", true, 32),
        ("aes-gmac-128", false, 16),
        ("aes-gmac-128", false, 32),
    ] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let byte = if short { 0xab } else { 0xcd };
        let material = vec![byte; size];
        let key64 = Gmac64Key::new(7, &material, |_| Ok(())).unwrap();
        let key128 = RustCryptoKey::new(
            7,
            SecurityProfile {
                signature: Signature::AesGmac128,
                encryption: Encryption::None,
            },
            &material,
        )
        .unwrap();
        let mut peer = Command::new(std::env::var_os("OPENIEC_SIGMA_TUNNEL_PEER").unwrap())
            .arg(socket.local_addr().unwrap().to_string())
            .arg(mac)
            .arg(format!("{byte:02x}").repeat(size))
            .spawn()
            .unwrap();
        for kind in [SessionKind::Management, SessionKind::Tunneled] {
            let limits = SessionLimits::default();
            let mut input = [0; 2048];
            let (n, from) = socket.recv_from(&mut input).unwrap();
            let decode = |packet: &[u8]| {
                if short {
                    tunnel::decode_gmac64(packet, &key64, limits).map(|_| ())
                } else {
                    tunnel::decode_gmac128(packet, &key128, limits).map(|_| ())
                }
            };
            for offset in [13, 27, 47, n - 1] {
                let mut changed = input;
                changed[offset] ^= 1;
                assert_eq!(decode(&changed[..n]), Err(SessionError::Authentication));
            }
            let (mut h, mut elements): (SessionHeader, Vec<_>) = if short {
                let (h, e) = tunnel::decode_gmac64(&input[..n], &key64, limits).unwrap();
                (h, e.collect())
            } else {
                let (h, e) = tunnel::decode_gmac128(&input[..n], &key128, limits).unwrap();
                (h, e.collect())
            };
            let mut responses = [[0; 128]; 2];
            assert_eq!((h.kind, h.key_id, h.sequence), (kind, 7, 19));
            if kind == SessionKind::Tunneled {
                assert_eq!(elements.len(), 2);
                assert_eq!(elements[0].tunnel.unwrap().vlan, 0x8100_8005);
                assert_eq!(elements[1].tunnel.unwrap().vlan, 0);
                let sv = decode_sampled_values_apdu_with_encoding(
                    &elements[0].data[10..],
                    Default::default(),
                    SvNumericEncoding::FixedWidth,
                )
                .unwrap();
                assert_eq!(sv.asdus().next().unwrap().unwrap().sample_count, 42);
                let g = decode_goose_apdu(&elements[1].data[10..], Default::default()).unwrap();
                assert_eq!((g.state_number, g.sequence_number), (3, 4));
            } else {
                assert_eq!(elements.len(), 2);
                for (e, out) in elements.iter_mut().zip(&mut responses) {
                    let n = management_response(e.data, out);
                    e.data = &out[..n];
                }
            }
            h.sequence += 1;
            // Each ephemeral peer process supplies fresh IVs; use its IV in a disjoint response domain.
            let mut iv: [u8; 16] = input[27..43].try_into().unwrap();
            iv[0] ^= 0x80;
            let mut scratch = [0; 2048];
            let mut output = [0; 2048];
            let length = if short {
                tunnel::encode_gmac64(h, &elements, &iv, &key64, limits, &mut scratch, &mut output)
            } else {
                tunnel::encode_gmac128(
                    h,
                    &elements,
                    &iv,
                    &key128,
                    limits,
                    &mut scratch,
                    &mut output,
                )
            }
            .unwrap();
            socket.send_to(&output[..length], from).unwrap();
        }
        assert!(peer.wait().unwrap().success());
    }
}
