//! Freestanding integration consumer: caller frame/socket memory and protected routed output.
#![cfg_attr(caller_arm, no_std)]
use openiec61850_platform::embedded_ip::{CallerIpDevice, CallerIpPoller, smoltcp};
use openiec61850_r_session::rustcrypto::RustCryptoKey;
use openiec61850_r_session::*;
pub fn smoke() {
    use smoltcp::{
        iface::{Config, Interface, SocketSet, SocketStorage},
        socket::tcp,
        time::Instant,
        wire::{EthernetAddress, HardwareAddress, IpCidr, Ipv4Address},
    };
    let (mut rx, mut tx) = ([0; 590], [0; 590]);
    let mut device = CallerIpDevice::new(&mut rx, &mut tx).unwrap();
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress([
        2, 0, 0, 0, 0, 1,
    ])));
    config.random_seed = 1; // Authored test fixture, never a production entropy source.
    let mut interface = Interface::new(config, &mut device, Instant::from_millis(0));
    interface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(Ipv4Address::new(192, 0, 2, 1).into(), 24))
            .unwrap();
    });
    let mut slots = [SocketStorage::EMPTY];
    let mut sockets = SocketSet::new(&mut slots[..]);
    let (mut tcp_rx, mut tcp_tx) = ([0; 128], [0; 128]);
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut tcp_rx[..]),
        tcp::SocketBuffer::new(&mut tcp_tx[..]),
    );
    socket.listen(102).unwrap();
    sockets.add(socket);
    let mut poller = CallerIpPoller::default();
    assert!(
        !poller
            .poll(1, &mut interface, &mut sockets, &mut device)
            .unwrap()
            .transmit_pending
    );
    // Isolated key/nonce fixture; no key is installed on a physical device.
    let secret = [7; 32];
    let provider = RustCryptoKey::new(
        7,
        SecurityProfile {
            encryption: Encryption::Aes256Gcm,
            signature: Signature::HmacSha256_128,
        },
        &secret,
    )
    .unwrap();
    let header = SessionHeader {
        kind: SessionKind::Goose,
        sequence: 0,
        time_of_next_key: 0,
        time_to_next_key: 0,
        key_id: 7,
    };
    let mut packet = [0; 128];
    let mut sender = SessionSender::new(header, [1; 8], &mut packet);
    let payloads = [Payload {
        kind: SessionKind::Goose,
        simulation: false,
        app_id: 0x1000,
        apdu: &[0x61, 1, 0],
    }];
    sender
        .prepare(
            &payloads,
            &provider,
            SessionLimits::default(),
            &mut [0; 128],
        )
        .unwrap();
    let mut scratch = [0; 128];
    let decoded = decode_into(
        sender.pending().unwrap(),
        &provider,
        SessionLimits::default(),
        &mut scratch,
    )
    .unwrap();
    assert_eq!(decoded.header, header);
    assert_eq!(decoded.payloads.into_iter().next().unwrap(), payloads[0]);
    let scope = ReplayScope {
        source: 9,
        key_id: 7,
        generation: 1,
    };
    let mut replay = ReplayWindow::new(scope);
    replay.prepare(scope, decoded.header).unwrap().commit();
    assert_eq!(replay.highest(), Some(0));
}
#[cfg(not(caller_arm))]
fn main() {
    smoke();
}
