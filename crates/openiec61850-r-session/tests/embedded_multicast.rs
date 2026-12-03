//! Protected R-Session over original fixed-buffer Ethernet/IP/UDP adapters.
#![cfg(feature = "rustcrypto")]
#![allow(
    dead_code,
    reason = "Share the complete authored board and Ethernet fixtures"
)]
#[path = "../../openiec61850-platform/tests/support/embedded_ip.rs"]
mod network;
#[path = "../../openiec61850-ethernet/examples/support/stm32_profile.rs"]
mod protocol;

use network::{Network, step};
use openiec61850_ethernet::goose::GooseTransmission;
use openiec61850_platform::embedded_ip::{CallerUdpPeer, smoltcp};
use openiec61850_platform::{DatagramPort, DatagramTransmit};
use openiec61850_r_session::rustcrypto::RustCryptoKey;
use openiec61850_r_session::*;
use smoltcp::{
    iface::SocketStorage,
    socket::udp,
    wire::{IpEndpoint, Ipv4Address},
};

fn udp_socket<'a>(
    port: u16,
    rx_meta: &'a mut [udp::PacketMetadata],
    tx_meta: &'a mut [udp::PacketMetadata],
    rx_data: &'a mut [u8],
    tx_data: &'a mut [u8],
) -> udp::Socket<'a> {
    let mut socket = udp::Socket::new(
        udp::PacketBuffer::new(rx_meta, rx_data),
        udp::PacketBuffer::new(tx_meta, tx_data),
    );
    socket.bind(port).unwrap();
    socket
}

#[test]
fn protected_routed_multicast_retains_packet_and_commits_replay_only_on_admission() {
    for kind in [SessionKind::Goose, SessionKind::SampledValues] {
        exercise(kind);
    }
}

#[allow(
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "Exercise the complete multicast lifecycle with paired fixed RX/TX buffers"
)]
fn exercise(kind: SessionKind) {
    let (mut left_rx, mut left_tx, mut right_rx, mut right_tx) =
        ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut left_slots, mut right_slots) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let mut left = Network::new(1, &mut left_rx, &mut left_tx, &mut left_slots);
    let mut right = Network::new(2, &mut right_rx, &mut right_tx, &mut right_slots);
    let [
        mut left_rx_meta,
        mut left_tx_meta,
        mut right_rx_meta,
        mut right_tx_meta,
    ] = [[udp::PacketMetadata::EMPTY; 1]; 4];
    let [
        mut left_rx_data,
        mut left_tx_data,
        mut right_rx_data,
        mut right_tx_data,
    ] = [[0; 256]; 4];
    let source = IpEndpoint::new(Ipv4Address::new(192, 0, 2, 1).into(), 12000);
    let remote = IpEndpoint::new(Ipv4Address::new(192, 0, 2, 2).into(), 12002);
    let address = Ipv4Address::new(239, 192, 0, 1);
    let group = IpEndpoint::new(address.into(), remote.port);
    right.interface.join_multicast_group(address).unwrap();
    let tx = left.sockets.add(udp_socket(
        source.port,
        &mut left_rx_meta,
        &mut left_tx_meta,
        &mut left_rx_data,
        &mut left_tx_data,
    ));
    let rx = right.sockets.add(udp_socket(
        remote.port,
        &mut right_rx_meta,
        &mut right_tx_meta,
        &mut right_rx_data,
        &mut right_tx_data,
    ));

    let scope = ReplayScope {
        source: 1,
        key_id: 7,
        generation: 1,
    };
    let security = SecurityProfile {
        encryption: Encryption::Aes128Gcm,
        signature: Signature::HmacSha256_128,
    };
    let key = RustCryptoKey::new(scope.key_id, security, &[9; 16]).unwrap();
    let header = SessionHeader {
        kind,
        sequence: 17,
        key_id: scope.key_id,
        time_of_next_key: 0,
        time_to_next_key: 0,
    };
    let limits = SessionLimits {
        max_datagram_bytes: 256,
        max_payloads: 1,
        max_apdu_bytes: 128,
    };
    let mut frame = [0; 256];
    let (app_id, end) = match kind {
        SessionKind::Goose => (
            0x1000,
            protocol::goose(
                protocol::BOARD,
                GooseTransmission {
                    state_number: 1,
                    sequence_number: 0,
                    configuration_revision: 1,
                    time_allowed_to_live_ms: 1000,
                    simulation: false,
                    needs_commissioning: false,
                },
                true,
                &mut frame,
            ),
        ),
        SessionKind::SampledValues => (0x4000, protocol::sv(protocol::BOARD, 1, &mut frame)),
        SessionKind::Management | SessionKind::Tunneled => unreachable!("GOOSE/SV fixture"),
    };
    let apdu = &frame[22..end]; // Original Ethernet header and 8-byte application envelope.
    let mut retained = [0; 256];
    let mut sender = SessionSender::new(header, [1; 8], &mut retained);
    let length = sender
        .prepare(
            &[Payload {
                kind,
                simulation: false,
                app_id,
                apdu,
            }],
            &key,
            limits,
            &mut [0; 256],
        )
        .unwrap();
    let mut original = [0; 256];
    original[..length].copy_from_slice(sender.pending().unwrap());
    let original = &original[..length];
    let mut receiver =
        SessionReceiver::new(kind, scope, security, SessionWireProfile::DEFAULT, limits).unwrap();
    let (mut packet, mut workspace) = ([0; 256], [0; 256]);

    for attempt in 0..3 {
        {
            let mut port = CallerUdpPeer::with_multicast_destination(
                left.sockets.get_mut(tx),
                remote,
                group,
                256,
            )
            .unwrap();
            match attempt {
                0 => {
                    assert_eq!(port.transmit(original).unwrap(), DatagramTransmit::Sent);
                    assert_eq!(
                        sender.flush(&mut port).unwrap(),
                        DatagramTransmit::WouldBlock
                    );
                    assert_eq!(sender.pending(), Some(original));
                }
                1 => assert_eq!(sender.flush(&mut port).unwrap(), DatagramTransmit::Sent),
                _ => assert_eq!(port.transmit(original).unwrap(), DatagramTransmit::Sent),
            }
        }
        for now in attempt * 100..(attempt + 1) * 100 {
            step(&mut left, &mut right, now);
            if right.sockets.get::<udp::Socket>(rx).can_recv() {
                break;
            }
        }
        let mut port = CallerUdpPeer::new(right.sockets.get_mut(rx), source, 256).unwrap();
        let result = receiver.poll(&mut port, scope, &key, &mut packet, &mut workspace);
        if attempt == 2 {
            assert!(matches!(
                result,
                Err(SessionDatagramError::Session(SessionError::Replay))
            ));
        } else {
            let prepared = result.unwrap().unwrap();
            assert_eq!(prepared.session().header, header);
            let received = prepared.session().payloads.clone().next().unwrap();
            assert_eq!((received.app_id, received.apdu), (app_id, apdu));
            if attempt == 1 {
                prepared.commit();
            }
        }
        assert_eq!(&packet[..length], original);
        assert_eq!(receiver.highest(), (attempt != 0).then_some(17));
    }
    assert!(sender.pending().is_none());
    assert_eq!(sender.next_sequence(), Some(18));
}
