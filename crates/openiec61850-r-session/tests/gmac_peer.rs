//! Both data-plane directions against a separately built, independent Go endpoint.
#![cfg(feature = "rustcrypto")]
#[allow(
    dead_code,
    reason = "Shared peer fixtures include other test scenarios"
)]
#[path = "../../openiec61850-ethernet/examples/support/stm32_profile.rs"]
mod protocol;
use openiec61850_ethernet::goose::GooseTransmission;
use openiec61850_r_session::{gmac64::Gmac64Key, rustcrypto::RustCryptoKey, *};
use std::{
    io::{BufRead, BufReader},
    net::UdpSocket,
    process::{Command, Stdio},
    time::Duration,
};

#[test]
fn full_tag_requires_matching_policy_and_preserves_output_on_error() {
    let secret = [0x36; 32];
    let provider = |signature| {
        RustCryptoKey::new(
            2,
            SecurityProfile {
                encryption: Encryption::None,
                signature,
            },
            &secret,
        )
        .unwrap()
    };
    let full = provider(Signature::AesGmac128);
    let other = provider(Signature::HmacSha256_128);
    let short = Gmac64Key::new(2, &secret, |_| Ok(())).unwrap();
    let header = SessionHeader {
        kind: SessionKind::Goose,
        key_id: 2,
        sequence: 1,
        time_of_next_key: 0,
        time_to_next_key: 0,
    };
    let p = Payload {
        kind: header.kind,
        app_id: 1,
        simulation: false,
        apdu: b"test",
    };
    let limits = SessionLimits::default();
    let mut output = [0x23; 128];
    assert_eq!(
        iv16::encode_gmac128(
            header,
            &[p],
            &[3; 16],
            &other,
            limits,
            &mut [0; 128],
            &mut output
        ),
        Err(SessionError::Unsupported)
    );
    assert_eq!(output, [0x23; 128]);
    let n = iv16::encode_gmac128(
        header,
        &[p],
        &[4; 16],
        &full,
        limits,
        &mut [0; 128],
        &mut output,
    )
    .unwrap();
    assert!(matches!(
        iv16::decode(&output[..n], &short, limits),
        Err(SessionError::Format)
    ));
    assert!(matches!(
        iv16::decode_gmac128(&output[..n], &other, limits),
        Err(SessionError::Unsupported)
    ));
    assert!(iv16::decode_gmac128(&output[..n - 1], &full, limits).is_err());
    output[12] ^= 1;
    assert!(matches!(
        iv16::decode_gmac128(&output[..n], &full, limits),
        Err(SessionError::Authentication)
    ));
}

#[test]
#[ignore = "Requires separately pinned independent executable; run the R-Session harness with --sigma-source"]
fn independent_udp_gmac_peers() {
    for size in [16, 32] {
        for short in [true, false] {
            let name = if short { "aes-gmac-64" } else { "aes-gmac-128" };
            let bytes = vec![if short { 0xa3 } else { 0xbc }; size];
            let mut peer = Command::new(std::env::var_os("OPENIEC_SIGMA_GMAC_PEER").unwrap())
                .args([name, &format!("{:02x}", bytes[0]).repeat(size)])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut addr = String::new();
            BufReader::new(peer.stdout.take().unwrap())
                .read_line(&mut addr)
                .unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.connect(addr.trim()).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            let k64 = Gmac64Key::new(7, &bytes, |_| Ok(())).unwrap();
            let full = RustCryptoKey::new(
                7,
                SecurityProfile {
                    encryption: Encryption::None,
                    signature: Signature::AesGmac128,
                },
                &bytes,
            )
            .unwrap();
            for (seq, kind) in [SessionKind::Goose, SessionKind::SampledValues]
                .into_iter()
                .enumerate()
            {
                let mut frame = [0; 256];
                let n = match kind {
                    SessionKind::Goose => protocol::goose(
                        protocol::HOST,
                        GooseTransmission {
                            state_number: 1,
                            sequence_number: 0,
                            configuration_revision: 1,
                            time_allowed_to_live_ms: 1000,
                            simulation: false,
                            needs_commissioning: false,
                        },
                        false,
                        &mut frame,
                    ),
                    SessionKind::SampledValues => protocol::sv(protocol::HOST, 1, &mut frame),
                    SessionKind::Management | SessionKind::Tunneled => {
                        unreachable!("GOOSE/SV fixture")
                    }
                };
                let p = Payload {
                    kind,
                    app_id: u16::from_be_bytes(frame[14..16].try_into().unwrap()),
                    simulation: false,
                    apdu: &frame[22..n],
                };
                let header = SessionHeader {
                    kind,
                    key_id: 7,
                    sequence: u32::try_from(seq).unwrap(),
                    time_of_next_key: 0,
                    time_to_next_key: 0,
                };
                let limits = SessionLimits::default();
                let mut data = [0; 512];
                let iv = (seq as u128).to_be_bytes();
                let n = if short {
                    iv16::encode(header, &[p], &iv, &k64, limits, &mut [0; 512], &mut data)
                } else {
                    iv16::encode_gmac128(header, &[p], &iv, &full, limits, &mut [0; 512], &mut data)
                }
                .unwrap();
                socket.send(&data[..n]).unwrap();
                let n = socket.recv(&mut data).unwrap();
                let decode = |packet: &[u8]| -> Result<(), SessionError> {
                    let reply = if short {
                        iv16::decode(packet, &k64, limits)
                    } else {
                        iv16::decode_gmac128(packet, &full, limits)
                    }?;
                    assert_eq!(reply.header.sequence, 100 + header.sequence);
                    assert_eq!(reply.payloads.collect::<Vec<_>>(), [p]);
                    Ok(())
                };
                decode(&data[..n]).unwrap();
                data[n - 1] ^= 1;
                assert_eq!(decode(&data[..n]), Err(SessionError::Authentication));
            }
            assert!(peer.wait().unwrap().success());
            println!(
                "Independent UDP {name}, AES-{}, both directions R-GOOSE/R-SV PASS",
                size * 8
            );
        }
    }
}
