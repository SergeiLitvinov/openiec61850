//! Independently linked public-API peer; run through run-r-session-peer-test.py.
#![cfg(feature = "rustcrypto")]
#![allow(
    dead_code,
    reason = "Share the authored full lab profile with the standalone board consumer"
)]
#[path = "../../openiec61850-ethernet/examples/support/stm32_profile.rs"]
mod protocol;
use openiec61850_ethernet::{apdu::*, goose::GooseTransmission};
use openiec61850_r_session::rustcrypto::RustCryptoKey;
use openiec61850_r_session::*;
use std::{
    io::{BufRead, BufReader, Read},
    net::UdpSocket,
    process::{Child, Command, Stdio},
    time::Duration,
};
const KEY_ID: u32 = 0x0102_0304;

// Captured from cB-Sigma/iec61850 f121ba3 SealRoutable with an authored
// three-byte payload, a public test key and the publisher's default IV.
#[test]
fn independent_gmac64_publisher_uses_a_distinct_wire_profile() {
    use aes_gcm::{
        AesGcm, KeyInit,
        aead::{AeadInPlace, consts::U16},
        aes::Aes128,
    };
    let key = [0xab; 16];
    let aes = AesGcm::<Aes128, U16>::new((&key).into());
    let provider = gmac64::Gmac64Key::new(7, &key, |_| Ok(())).unwrap();
    for packet in [
        b"\x01\x40\xa1\x27\x80\x25\x00\x00\x00\x38\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07\x10\xa7\x23\xcd\xda\x4d\xa8\xb5\x20\xac\xf6\x63\x3a\x22\x28\xba\x82\x00\x00\x00\x09\x81\x00\x00\x01\x00\x03\x01\x02\x03\x85\x08\xda\xc6\xe2\x2d\x59\x8e\x1e\x73",
        b"\x01\x40\xa2\x27\x80\x25\x00\x00\x00\x38\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07\x10\xad\x6a\x19\x20\x56\x59\xbe\xb1\x70\xd4\xb1\x23\xe0\x46\xa7\x83\x00\x00\x00\x09\x82\x00\x00\x01\x00\x03\x01\x02\x03\x85\x08\x3e\xb5\x79\x98\x3e\x29\x06\x60",
    ] {
        assert_eq!(packet[26], 16);
        let end = packet.len() - 10;
        assert_eq!(packet[end..end + 2], [0x85, 8]);
        let tag = aes.encrypt_in_place_detached((&packet[27..43]).into(), &packet[2..end], &mut []).unwrap();
        assert_eq!(tag[..8], packet[end + 2..]);
        let decoded = iv16::decode(packet, &provider, SessionLimits::default()).unwrap();
        let payload = decoded.payloads.clone().next().unwrap();
        let mut encoded = [0; 128];
        let length = iv16::encode(decoded.header, &[payload], packet[27..43].try_into().unwrap(),
            &provider, SessionLimits::default(), &mut [0;128], &mut encoded).unwrap();
        assert_eq!(&encoded[..length], packet);
        encoded[47+6] ^= 1;
        assert!(matches!(iv16::decode(&encoded[..length], &provider, SessionLimits::default()),Err(SessionError::Authentication)));
        assert!(decode_into_with_profile(packet, &provider, SessionWireProfile::DEFAULT,
            SessionLimits::default(), &mut [0; 128]).is_err());
    }
}
fn security(profile: u8) -> SecurityProfile {
    SecurityProfile {
        encryption: match profile {
            4 | 11 => Encryption::Aes128Gcm,
            5 => Encryption::Aes256Gcm,
            _ => Encryption::None,
        },
        signature: match profile {
            1 => Signature::HmacSha256_80,
            2 | 11 => Signature::HmacSha256_128,
            3 => Signature::HmacSha256_256,
            _ => Signature::None,
        },
    }
}
// Test-only coordinated allocator model; no physical persistence claim.
struct Epochs(u64);
impl NonceEpochSource for Epochs {
    type Error = core::convert::Infallible;
    fn reserve_epoch(&mut self) -> Result<Option<[u8; 8]>, Self::Error> {
        self.0 += 1;
        Ok(Some(self.0.to_be_bytes()))
    }
}
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn header(kind: SessionKind, sequence: u32) -> SessionHeader {
    SessionHeader {
        kind,
        sequence,
        key_id: KEY_ID,
        time_of_next_key: 0,
        time_to_next_key: 0,
    }
}
fn validate(kind: SessionKind, count: u16, apdu: &[u8]) {
    if kind == SessionKind::Goose {
        let p = decode_goose_apdu(apdu, ApduLimits::default()).unwrap();
        assert_eq!(p.control_block_reference, protocol::CONTROL);
        assert_eq!(p.data_set, protocol::DATASET);
        assert_eq!(p.configuration_revision, 1);
        assert_eq!(p.data_entry_count, 1);
        assert_eq!(p.state_number, u32::from(count) + 1);
        assert_eq!(p.all_data.len(), 3);
        assert_eq!(&p.all_data[..2], &[0x83, 1]);
        assert_eq!(p.all_data[2] != 0, count != 0);
    } else {
        let p = decode_sampled_values_apdu_with_encoding(
            apdu,
            ApduLimits::default(),
            SvNumericEncoding::FixedWidth,
        )
        .unwrap();
        assert_eq!(p.asdu_count, 1);
        let a = p.asdus().next().unwrap().unwrap();
        assert_eq!(a.stream_id, protocol::STREAM);
        assert_eq!(a.configuration_revision, 1);
        assert_eq!(a.sample_count, count);
        assert_eq!(a.sample.len(), 32);
        for (index, channel) in a.sample.as_chunks::<8>().0.iter().enumerate() {
            assert_eq!(
                &channel[..4],
                &((i32::from(count) - 50) * (i32::try_from(index).unwrap() + 1)).to_be_bytes()
            );
            assert_eq!(&channel[4..], &0x800u32.to_be_bytes());
        }
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep both public peer directions and protection profiles in one verified lifecycle"
)]
#[ignore = "Requires a separately built pinned GPL upstream executable; use tests/interop/run-r-session-peer-test.py"]
fn pinned_upstream_routed_goose_sv_protected_both_directions() {
    run_peer(SessionVersion::V2);
}
#[test]
#[ignore = "Requires a separately built pinned GPL upstream executable; use tests/interop/run-r-session-peer-test.py"]
fn pinned_upstream_version_one_public_receiver() {
    run_peer(SessionVersion::V1);
}
#[allow(
    clippy::too_many_lines,
    reason = "Both wire versions share the original independent public peer and authored APDUs"
)]
fn run_peer(version: SessionVersion) {
    let executable = std::env::var_os("OPENIEC61850_RSESSION_PEER").expect("external peer path");
    let key: Vec<u8> = (0..32).collect();
    let mut epochs = Epochs(0);
    for (protocol_name, kind, app_id) in [
        ("goose", SessionKind::Goose, 0x1000),
        ("sv", SessionKind::SampledValues, 0x4000),
    ] {
        if version == SessionVersion::V2 {
            observe_gmac64_publisher(&executable, protocol_name, kind, &key[..16]);
        }
        for profile in [0, 2, 3, 4, 5, 11] {
            if version == SessionVersion::V1 && profile > 3 {
                continue;
            }
            let plain = Unprotected { key_id: KEY_ID };
            let crypto = (profile != 0).then(|| {
                RustCryptoKey::new(
                    KEY_ID,
                    security(profile),
                    if profile == 4 || profile == 11 {
                        &key[..16]
                    } else {
                        &key
                    },
                )
                .unwrap()
            });
            let provider: &dyn Protection = crypto
                .as_ref()
                .map_or(&plain as &dyn Protection, |key| key as &dyn Protection);
            if version == SessionVersion::V2 {
                let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
                listener
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let port = listener.local_addr().unwrap().port();
                let mut peer = Peer(
                    Command::new(&executable)
                        .args([
                            "send",
                            protocol_name,
                            &profile.to_string(),
                            &port.to_string(),
                        ])
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .unwrap(),
                );
                for count in 0..2 {
                    let mut bytes = [0; 2048];
                    let (n, _) = listener.recv_from(&mut bytes).unwrap();
                    let mut scratch = [0; 2048];
                    let decoded = decode_into_with_profile(
                        &bytes[..n],
                        provider,
                        SessionWireProfile::PINNED_PUBLISHER,
                        SessionLimits::default(),
                        &mut scratch,
                    )
                    .unwrap();
                    assert_eq!(decoded.header, header(kind, u32::from(count)));
                    let mut payloads = decoded.payloads;
                    let payload = payloads.next().unwrap();
                    assert!(payloads.next().is_none());
                    assert_eq!(payload.app_id, app_id);
                    validate(kind, count, payload.apdu);
                }
                assert!(peer.0.wait().unwrap().success());
                println!("RSESSION-INTEROP receive {protocol_name} {profile} PASS");
                drop(listener);
            }
            let reserve = UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = reserve.local_addr().unwrap().port();
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            let source_port = sender.local_addr().unwrap().port();
            drop(reserve);
            let mut peer = Peer(
                Command::new(&executable)
                    .args([
                        if version == SessionVersion::V1 {
                            "receive-v1"
                        } else {
                            "receive"
                        },
                        protocol_name,
                        &profile.to_string(),
                        &port.to_string(),
                        &source_port.to_string(),
                    ])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let mut output = BufReader::new(peer.0.stdout.take().unwrap());
            let mut ready = String::new();
            for _ in 0..16 {
                ready.clear();
                if output.read_line(&mut ready).unwrap() == 0 || ready.trim() == "READY" {
                    break;
                }
            }
            if ready.trim() != "READY" {
                let status = peer.0.wait().unwrap();
                let mut details = String::new();
                peer.0
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut details)
                    .unwrap();
                panic!(
                    "receiver startup {version:?} {protocol_name} {profile}: {status} {details}"
                );
            }
            for count in 0..2 {
                let mut ethernet = [0; 256];
                let n = if kind == SessionKind::Goose {
                    protocol::goose(
                        protocol::BOARD,
                        GooseTransmission {
                            state_number: u32::from(count) + 1,
                            sequence_number: 0,
                            configuration_revision: 1,
                            time_allowed_to_live_ms: 1000,
                            simulation: false,
                            needs_commissioning: false,
                        },
                        count != 0,
                        &mut ethernet,
                    )
                } else {
                    protocol::sv(protocol::BOARD, count, &mut ethernet)
                };
                // The pinned SV receiver rejects its own publisher's two-byte
                // optional SmpMod. Exercise a valid profile with that field absent;
                // do not change the original fixed-width numeric codec.
                let mut sv_apdu = [0; 256];
                let apdu = if kind == SessionKind::SampledValues {
                    let decoded = decode_sampled_values_apdu_with_encoding(
                        &ethernet[22..n],
                        ApduLimits::default(),
                        SvNumericEncoding::FixedWidth,
                    )
                    .unwrap();
                    let asdu = decoded.asdus().next().unwrap().unwrap();
                    let length = encode_sampled_values_asdus_with_encoding(
                        &[SampledValuesAsdu {
                            sample_mode: None,
                            ..asdu
                        }],
                        &mut sv_apdu,
                        ApduLimits::default(),
                        SvNumericEncoding::FixedWidth,
                    )
                    .unwrap();
                    &sv_apdu[..length]
                } else {
                    &ethernet[22..n]
                };
                let payloads = [Payload {
                    kind,
                    simulation: false,
                    app_id,
                    apdu,
                }];
                let mut packet = [0; 512];
                let checked_wire =
                    SessionWireProfile::for_pinned_receiver(version, provider.profile());
                let wire = if profile == 11 {
                    assert_eq!(checked_wire, Err(SessionError::Unsupported));
                    // Still reproduce the receiver defect through the raw framing API.
                    SessionWireProfile::PINNED_RECEIVER
                } else {
                    checked_wire.unwrap()
                };
                let mut session = if provider.profile().encryption == Encryption::None {
                    SessionSender::with_version(
                        header(kind, u32::from(count)),
                        [0; 8],
                        wire,
                        version,
                        &mut packet,
                    )
                } else {
                    SessionSender::with_reserved_epoch(
                        header(kind, u32::from(count)),
                        provider,
                        wire,
                        &mut packet,
                        &mut epochs,
                    )
                    .unwrap()
                    .unwrap()
                };
                session
                    .prepare(&payloads, provider, SessionLimits::default(), &mut [0; 512])
                    .unwrap();
                sender
                    .send_to(session.pending().unwrap(), ("127.0.0.1", port))
                    .unwrap();
                std::thread::sleep(Duration::from_millis(20));
            }
            let status = peer.0.wait().unwrap();
            let mut diagnostics = String::new();
            peer.0
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut diagnostics)
                .unwrap();
            if profile == 11 {
                // Public Mbed TLS tracing proves that this pinned receiver hashes
                // ciphertext, whereas its publisher hashes plaintext before GCM.
                // Keep the observed publisher construction and record the refusal;
                // do not weaken protection or silently invent a fallback profile.
                assert_eq!(status.code(), Some(1), "{diagnostics}");
                assert!(
                    diagnostics.contains("RSESSION received=0 invalid=0"),
                    "{diagnostics}"
                );
                println!("RSESSION-KNOWN-REFUSAL send {protocol_name} {profile} CONFIRMED");
            } else {
                assert!(
                    status.success(),
                    "upstream receive {protocol_name} {profile}: {diagnostics}"
                );
                if version == SessionVersion::V1 {
                    println!("RSESSION-V1 send {protocol_name} {profile} PASS");
                } else {
                    println!("RSESSION-INTEROP send {protocol_name} {profile} PASS");
                }
            }
        }
    }
    if version == SessionVersion::V2 {
        assert_eq!(epochs.0, 12);
        println!("RSESSION EPOCH PEER PASS reservations=12");
    } else {
        assert_eq!(epochs.0, 0);
    }
}

fn observe_gmac64_publisher(
    executable: &std::ffi::OsStr,
    protocol: &str,
    kind: SessionKind,
    key: &[u8],
) {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let result = Command::new(executable)
        .args(["send", protocol, "6", &port.to_string()])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let provider = gmac64::Gmac64Key::new(KEY_ID, key, |_| Ok(())).unwrap();
    for sequence in 0..2 {
        let mut packet = [0; 2048];
        let length = listener.recv(&mut packet).unwrap();
        let wire = &packet[..length];
        // Verify it really is this publisher's application frame before counting a refusal.
        assert_eq!(
            wire[2],
            if kind == SessionKind::Goose {
                0xa1
            } else {
                0xa2
            }
        );
        assert_eq!(wire[10..14], u32::to_be_bytes(sequence));
        assert_eq!(wire[14..16], [0, 2]);
        assert_eq!(wire[22..26], KEY_ID.to_be_bytes());
        assert_eq!(
            wire[26], 0,
            "revisit the GMAC-64 peer matrix if a nonce is present"
        );
        let payload_length = u32::from_be_bytes(wire[27..31].try_into().unwrap()) as usize;
        assert_eq!(
            wire[31..].len(),
            payload_length,
            "unexpected signature trailer"
        );
        assert!(matches!(
            decode_into_with_profile(
                wire,
                &provider,
                SessionWireProfile::PINNED_PUBLISHER,
                SessionLimits::default(),
                &mut [0; 2048]
            ),
            Err(SessionError::Nonce)
        ));
    }
    println!("RSESSION GMAC64 publisher {protocol} refused_nonce=2");
}

#[test]
#[ignore = "Requires the pinned external R-Session peer"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn pinned_management_and_tunnel_envelopes() {
    let executable = std::env::var_os("OPENIEC61850_RSESSION_PEER").unwrap();
    let key_bytes = core::array::from_fn::<_, 32, _>(|i| u8::try_from(i).unwrap());
    let key = RustCryptoKey::new(KEY_ID, security(2), &key_bytes).unwrap();
    let body = [0x52, 0, 0xff, 0x31];
    for (name, kind) in [
        ("management", SessionKind::Management),
        ("tunnel", SessionKind::Tunneled),
    ] {
        for version in [SessionVersion::V1, SessionVersion::V2] {
            let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
            listener
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let reserved = UdpSocket::bind("127.0.0.1:0").unwrap();
            let dest = reserved.local_addr().unwrap();
            drop(reserved);
            let mut peer = Peer(
                Command::new(&executable)
                    .args([
                        "envelope",
                        name,
                        &dest.port().to_string(),
                        &listener.local_addr().unwrap().port().to_string(),
                    ])
                    .spawn()
                    .unwrap(),
            );
            let mut packet = [0; 256];
            let mut scratch = [0; 256];
            let (n, _) = listener.recv_from(&mut packet).unwrap();
            let decoded = decode_into_with_profile(
                &packet[..n],
                &key,
                SessionWireProfile::PINNED_PUBLISHER,
                SessionLimits::default(),
                &mut scratch,
            )
            .unwrap();
            assert_eq!(decoded.header.kind, kind);
            let mut elements = decoded.payloads;
            let element = elements.next().unwrap();
            assert_eq!(
                (element.kind, element.app_id, element.apdu),
                (kind, 0x4567, body.as_slice())
            );
            assert!(elements.next().is_none());
            for (sequence, outbound) in [(1, kind), (2, SessionKind::Goose)] {
                let payload = Payload {
                    kind: outbound,
                    simulation: false,
                    app_id: 0x4567,
                    apdu: &body,
                };
                let n = encode_into_with_version(
                    SessionMessage {
                        header: header(outbound, sequence),
                        payloads: &[payload],
                        nonce: None,
                    },
                    &key,
                    SessionWireProfile::PINNED_RECEIVER,
                    version,
                    SessionLimits::default(),
                    &mut scratch,
                    &mut packet,
                )
                .unwrap();
                if outbound == kind {
                    let scope = ReplayScope {
                        source: 1,
                        key_id: KEY_ID,
                        generation: 1,
                    };
                    let mut receiver = SessionReceiver::with_version(
                        kind,
                        scope,
                        security(2),
                        SessionWireProfile::PINNED_RECEIVER,
                        version,
                        SessionLimits::default(),
                    )
                    .unwrap();
                    packet[n - 1] ^= 1;
                    assert_eq!(
                        receiver.receive_admit(
                            scope,
                            &packet[..n],
                            &key,
                            &mut scratch,
                            |_, _| panic!("invalid tag delivered")
                        ),
                        Err(SessionError::Authentication)
                    );
                    packet[n - 1] ^= 1;
                    assert_eq!(
                        receiver.receive_admit(
                            scope,
                            &packet[..n],
                            &key,
                            &mut scratch,
                            |decoded, _| decoded.payloads.clone().next().unwrap().apdu == body
                        ),
                        Ok(true)
                    );
                    assert_eq!(
                        receiver.receive_admit(
                            scope,
                            &packet[..n],
                            &key,
                            &mut scratch,
                            |_, _| panic!("duplicate delivered")
                        ),
                        Err(SessionError::Replay)
                    );
                }
                listener.send_to(&packet[..n], dest).unwrap();
            }
            assert!(peer.0.wait().unwrap().success());
            println!("ENVELOPE {name} {version:?} PASS");
        }
    }
}
