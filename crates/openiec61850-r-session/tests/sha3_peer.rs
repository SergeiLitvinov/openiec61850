//! Signed SPDU exchange with the separately built dscsystems codec.
#![cfg(feature = "rustcrypto")]
use openiec61850_r_session::{rustcrypto::RustCryptoKey, *};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
#[ignore = "requires the pinned external binary built by --dsc-source"]
fn independent_sha3_exchange() {
    let peer = std::env::var_os("OPENIEC_DSC_SHA3_PEER").unwrap();
    for (version, v) in [(SessionVersion::V1, "1"), (SessionVersion::V2, "2")] {
        for (signature, id) in [
            (Signature::HmacSha3_80, "6"),
            (Signature::HmacSha3_128, "7"),
            (Signature::HmacSha3_256, "8"),
        ] {
            let key = RustCryptoKey::new(
                7,
                SecurityProfile {
                    encryption: Encryption::None,
                    signature,
                },
                &[0x51; 32],
            )
            .unwrap();
            for (kind, si) in [
                (SessionKind::Goose, "161"),
                (SessionKind::SampledValues, "162"),
            ] {
                let header = SessionHeader {
                    kind,
                    sequence: 42,
                    key_id: 7,
                    time_of_next_key: 0,
                    time_to_next_key: 0,
                };
                let payload = Payload {
                    kind,
                    simulation: true,
                    app_id: 0x4001,
                    apdu: &[1, 2, 3],
                };
                let msg = SessionMessage {
                    header,
                    payloads: &[payload],
                    nonce: None,
                };
                let limits = SessionLimits::default();
                let wire = SessionWireProfile::PINNED_RECEIVER;
                let mut tx = [0; 128];
                let n = encode_into_with_version(
                    msg,
                    &key,
                    wire,
                    version,
                    limits,
                    &mut [0; 128],
                    &mut tx,
                )
                .unwrap();
                let mut child = Command::new(&peer)
                    .args([v, id, si])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                child.stdin.take().unwrap().write_all(&tx[..n]).unwrap();
                let output = child.wait_with_output().unwrap();
                assert!(output.status.success());
                let mut rx = output.stdout;
                let mut work = [0; 128];
                let reply =
                    decode_into_with_version(&rx, &key, wire, version, limits, &mut work).unwrap();
                assert_eq!(
                    reply.header,
                    SessionHeader {
                        sequence: 43,
                        ..header
                    }
                );
                assert_eq!(reply.payloads.collect::<Vec<_>>(), [payload]);
                *rx.last_mut().unwrap() ^= 1;
                assert_eq!(
                    decode_into_with_version(&rx, &key, wire, version, limits, &mut work)
                        .unwrap_err(),
                    SessionError::Authentication
                );
                rx[9] ^= 1;
                assert_eq!(
                    decode_into_with_version(&rx, &key, wire, version, limits, &mut work)
                        .unwrap_err(),
                    SessionError::Format
                );
            }
        }
    }
}

#[allow(
    dead_code,
    reason = "Only frame creation from the shared board profile is needed"
)]
#[path = "../../openiec61850-ethernet/examples/support/stm32_profile.rs"]
mod protocol;
use openiec61850_ethernet::goose::GooseTransmission;
use openiec61850_platform::{DatagramPort, DatagramTransmit, StdUdpPort};
use std::{
    io::{BufRead, BufReader},
    net::UdpSocket,
    time::{Duration, Instant},
};

fn application_frame(kind: SessionKind, step: u16, output: &mut [u8]) -> Payload<'_> {
    let n = match kind {
        SessionKind::Goose => protocol::goose(
            protocol::HOST,
            GooseTransmission {
                state_number: u32::from(step) + 1,
                sequence_number: 0,
                configuration_revision: 1,
                time_allowed_to_live_ms: 1000,
                simulation: false,
                needs_commissioning: false,
            },
            step % 2 == 1,
            output,
        ),
        SessionKind::SampledValues => protocol::sv(protocol::HOST, step, output),
        SessionKind::Management | SessionKind::Tunneled => unreachable!("GOOSE/SV fixture"),
    };
    Payload {
        kind,
        simulation: false,
        app_id: u16::from_be_bytes([output[14], output[15]]),
        apdu: &output[22..n],
    }
}

fn poll_delivery(
    receiver: &mut SessionReceiver,
    port: &mut StdUdpPort,
    key: &RustCryptoKey<'_>,
    expected: Payload<'_>,
    seq: u32,
) -> Result<(), SessionError> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let scope = receiver.scope();
    loop {
        match receiver.poll_admit(
            port,
            scope,
            key,
            &mut [0; 1025],
            &mut [0; 1024],
            |session, _| {
                assert_eq!(session.header.key_id, scope.key_id);
                assert_eq!(session.header.sequence, seq);
                assert_eq!(session.payloads.clone().collect::<Vec<_>>(), [expected]);
                true
            },
        ) {
            Ok(Some(true)) => return Ok(()),
            Ok(None) if Instant::now() < deadline => std::thread::yield_now(),
            Err(SessionDatagramError::Session(e)) => return Err(e),
            other => panic!("unexpected UDP receive result {other:?}"),
        }
    }
}

fn open_udp_peer(
    v: &str,
    id: &str,
    si: &str,
    relay: &UdpSocket,
) -> (std::process::Child, StdUdpPort) {
    let mut child = Command::new(std::env::var_os("OPENIEC_DSC_SHA3_PEER").unwrap())
        .args([v, id, si, &relay.local_addr().unwrap().to_string()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut addr = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut addr)
        .unwrap();
    let egress =
        StdUdpPort::bind("127.0.0.1:0".parse().unwrap(), addr.trim().parse().unwrap()).unwrap();
    (child, egress)
}

fn udp_scenario(
    version: SessionVersion,
    v: &str,
    signature: Signature,
    id: &str,
    kind: SessionKind,
    si: &str,
) {
    let local = "127.0.0.1:0".parse().unwrap();
    // Forward each reply unchanged. The same bound relay sends its delayed copies.
    let relay = UdpSocket::bind(local).unwrap();
    relay
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let mut ingress = StdUdpPort::bind(local, relay.local_addr().unwrap()).unwrap();
    let (mut child, mut egress) = open_udp_peer(v, id, si, &relay);
    let header = SessionHeader {
        kind,
        sequence: 0,
        key_id: 7,
        time_of_next_key: 0,
        time_to_next_key: 0,
    };
    let profile = SecurityProfile {
        encryption: Encryption::None,
        signature,
    };
    let limits = SessionLimits::default();
    let wire = SessionWireProfile::PINNED_RECEIVER;
    let scope = ReplayScope {
        source: 1,
        key_id: 7,
        generation: 1,
    };
    let mut receiver =
        SessionReceiver::with_version(kind, scope, profile, wire, version, limits).unwrap();
    let mut storage = [0; 1024];
    let mut sender = SessionSender::with_version(header, [0; 8], wire, version, &mut storage);
    let mut previous_tx = Vec::new();
    let mut previous_rx = Vec::new();
    for step in 0..4u16 {
        let key = if step < 2 {
            RustCryptoKey::new(7, profile, &[0x51; 32])
        } else {
            RustCryptoKey::new(8, profile, &[0xa2; 32])
        }
        .unwrap();
        let mut frame = [0; 256];
        let payload = application_frame(kind, step, &mut frame);
        if step == 2 {
            receiver
                .rekey(
                    ReplayScope {
                        key_id: 8,
                        generation: 2,
                        ..scope
                    },
                    profile,
                )
                .unwrap();
            sender
                .rekey(
                    SessionHeader {
                        key_id: 8,
                        ..header
                    },
                    [1; 8],
                )
                .unwrap();
        }
        if step > 0 {
            assert_eq!(
                egress.transmit(&previous_tx).unwrap(),
                DatagramTransmit::Sent
            );
            relay
                .send_to(&previous_rx, ingress.local_addr().unwrap())
                .unwrap();
            let refusal = if step == 2 {
                SessionError::Key
            } else {
                SessionError::Replay
            };
            assert_eq!(
                poll_delivery(&mut receiver, &mut ingress, &key, payload, u32::from(step)),
                Err(refusal)
            );
        }
        sender
            .prepare(&[payload], &key, limits, &mut [0; 1024])
            .unwrap();
        previous_tx = sender.pending().unwrap().to_vec();
        assert_eq!(sender.flush(&mut egress).unwrap(), DatagramTransmit::Sent);
        let mut reply = [0; 1024];
        let (n, source) = relay.recv_from(&mut reply).unwrap();
        assert!(source.ip().is_loopback());
        previous_rx = reply[..n].to_vec();
        relay
            .send_to(&previous_rx, ingress.local_addr().unwrap())
            .unwrap();
        poll_delivery(&mut receiver, &mut ingress, &key, payload, u32::from(step)).unwrap();
    }
    assert!(child.wait().unwrap().success());
    println!("SHA3-UDP V{v} sig={id} si={si} PASS");
}

#[test]
#[ignore = "requires the pinned external UDP session built by --dsc-source"]
fn independent_sha3_udp_lifecycle() {
    for (version, v) in [(SessionVersion::V1, "1"), (SessionVersion::V2, "2")] {
        for (sig, id) in [
            (Signature::HmacSha3_80, "6"),
            (Signature::HmacSha3_128, "7"),
            (Signature::HmacSha3_256, "8"),
        ] {
            for (kind, si) in [
                (SessionKind::Goose, "161"),
                (SessionKind::SampledValues, "162"),
            ] {
                udp_scenario(version, v, sig, id, kind, si);
            }
        }
    }
}

#[cfg(feature = "host-group-keys")]
#[path = "sha3_peer/gdoi.rs"]
mod gdoi;

#[path = "sha3_peer/groups.rs"]
mod groups;
