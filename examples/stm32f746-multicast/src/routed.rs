//! Isolated lab: HMAC-authenticated ingress and multicast echo.
use openiec61850_platform::{
    DatagramTransmit,
    embedded_ip::{CallerUdpPeer, smoltcp},
};
use openiec61850_r_session::{
    HmacSha256Key, Protection, ReplayScope, SessionHeader, SessionKind, SessionLimits,
    SessionReceiver, SessionSender, SessionWireProfile, Signature,
};
use smoltcp::{
    iface::{Interface, SocketHandle, SocketSet},
    socket::udp,
    wire::{IpEndpoint, Ipv4Address},
};

#[cfg(not(feature = "ied"))]
include!(concat!(env!("OUT_DIR"), "/ied_network.rs"));
include!(concat!(env!("OUT_DIR"), "/routed_host.rs"));
const CAPACITY: usize = 512;
const INGRESS_GROUP: Ipv4Address = Ipv4Address::new(239, 192, 77, 2);
const EGRESS_GROUP: Ipv4Address = Ipv4Address::new(239, 192, 77, 1);
const LIMITS: SessionLimits = SessionLimits {
    max_datagram_bytes: CAPACITY,
    max_payloads: 1,
    max_apdu_bytes: 256,
};
const SCOPE: ReplayScope = ReplayScope {
    source: 1,
    key_id: 7,
    generation: 1,
};

pub struct Storage {
    rx_meta: [[udp::PacketMetadata; 1]; 2],
    tx_meta: [[udp::PacketMetadata; 1]; 2],
    rx: [[u8; CAPACITY]; 2],
    tx: [[u8; CAPACITY]; 2],
    retained: [[u8; CAPACITY]; 2],
}
impl Storage {
    pub fn new() -> Self {
        Self {
            rx_meta: [[udp::PacketMetadata::EMPTY; 1]; 2],
            tx_meta: [[udp::PacketMetadata::EMPTY; 1]; 2],
            rx: [[0; CAPACITY]; 2],
            tx: [[0; CAPACITY]; 2],
            retained: [[0; CAPACITY]; 2],
        }
    }

    pub fn install<'a>(
        &'a mut self,
        interface: &mut Interface,
        sockets: &mut SocketSet<'a>,
        address: [u8; 4],
    ) -> Routed<'a> {
        interface.join_multicast_group(INGRESS_GROUP).unwrap();
        let mut handles = self
            .rx_meta
            .iter_mut()
            .zip(&mut self.tx_meta)
            .zip(self.rx.iter_mut().zip(&mut self.tx))
            .enumerate()
            .map(|(index, ((rx_meta, tx_meta), (rx, tx)))| {
                let mut socket = udp::Socket::new(
                    udp::PacketBuffer::new(&mut rx_meta[..], &mut rx[..]),
                    udp::PacketBuffer::new(&mut tx_meta[..], &mut tx[..]),
                );
                socket.bind(12000 + u16::try_from(index).unwrap()).unwrap();
                sockets.add(socket)
            });
        let handles = [handles.next().unwrap(), handles.next().unwrap()];
        let [goose, sv] = &mut self.retained;
        let key = HmacSha256Key::new(SCOPE.key_id, Signature::HmacSha256_128, &[0x46; 16]).unwrap();
        let channels = [
            Channel::new(SessionKind::Goose, &key, goose),
            Channel::new(SessionKind::SampledValues, &key, sv),
        ];
        rtt_target::rprintln!(
            "ROUTED READY {:?} host={:?} ingress={} egress={} ports=12000/12001",
            address,
            HOST,
            INGRESS_GROUP,
            EGRESS_GROUP
        );
        Routed {
            handles,
            channels,
            key,
            next_status: 0,
        }
    }
}

pub struct Routed<'a> {
    handles: [SocketHandle; 2],
    channels: [Channel<'a>; 2],
    key: HmacSha256Key<'static>,
    next_status: u64,
}
impl Routed<'_> {
    pub fn turn(&mut self, sockets: &mut SocketSet<'_>, now: u64) {
        for (index, (channel, handle)) in self.channels.iter_mut().zip(self.handles).enumerate() {
            let socket = sockets.get_mut::<udp::Socket>(handle);
            // Leave the TCP/MMS turn as soon as no UDP work is queued.
            if socket.can_recv() || channel.sender.pending().is_some() {
                channel.turn(socket, 12000 + u16::try_from(index).unwrap(), &self.key);
            }
        }
        if now >= self.next_status {
            let [goose, sv] = &self.channels;
            rtt_target::rprintln!(
                "ROUTED goose={}/{}/{} sv={}/{}/{}",
                goose.accepted,
                goose.sent,
                goose.rejected,
                sv.accepted,
                sv.sent,
                sv.rejected
            );
            self.next_status = now + 1000;
        }
    }
}

struct Channel<'a> {
    sender: SessionSender<'a>,
    receiver: SessionReceiver,
    accepted: u32,
    rejected: u32,
    sent: u32,
}
impl<'a> Channel<'a> {
    fn new(kind: SessionKind, key: &HmacSha256Key<'_>, retained: &'a mut [u8]) -> Self {
        let sender = SessionSender::new(
            SessionHeader {
                kind,
                sequence: 0,
                key_id: SCOPE.key_id,
                time_of_next_key: 0,
                time_to_next_key: 0,
            },
            [0; 8], // HMAC-only profile does not generate or consume a GCM nonce.
            retained,
        );
        let receiver = SessionReceiver::new(
            kind,
            SCOPE,
            key.profile(),
            SessionWireProfile::DEFAULT,
            LIMITS,
        )
        .unwrap();
        Self {
            sender,
            receiver,
            accepted: 0,
            rejected: 0,
            sent: 0,
        }
    }

    fn turn(&mut self, socket: &mut udp::Socket<'_>, local: u16, key: &HmacSha256Key<'_>) {
        let source = IpEndpoint::new(Ipv4Address::from(HOST).into(), local + 100);
        let group = IpEndpoint::new(EGRESS_GROUP.into(), local);
        let mut port =
            CallerUdpPeer::with_multicast_destination(socket, source, group, CAPACITY).unwrap();
        if self.sender.pending().is_none() {
            let (mut packet, mut decode) = ([0; CAPACITY], [0; CAPACITY]);
            match self.receiver.poll_admit(
                &mut port,
                SCOPE,
                key,
                &mut packet,
                &mut decode,
                |session, _| {
                    let payload = session.payloads.clone().next().unwrap();
                    self.sender
                        .prepare(&[payload], key, LIMITS, &mut [0; CAPACITY])
                        .is_ok()
                },
            ) {
                Ok(Some(true)) => self.accepted += 1,
                Ok(None) => {}
                Ok(Some(false)) | Err(_) => self.rejected += 1,
            }
        }
        if self.sender.pending().is_some()
            && matches!(self.sender.flush(&mut port), Ok(DatagramTransmit::Sent))
        {
            self.sent += 1;
        }
    }
}

#[cfg(not(feature = "ied"))]
pub fn run<P: openiec61850_platform::EthernetPort>(
    port: &mut P,
    turn: &mut impl FnMut(&mut P, Result<Option<&[u8]>, ()>, u64) -> bool,
) -> ! {
    use openiec61850_platform::embedded_ip::{CallerIpDevice, CallerIpPoller};
    use smoltcp::{
        iface::{Config, SocketStorage},
        time::Instant,
        wire::{EthernetAddress, HardwareAddress, IpCidr},
    };
    let (mut rx, mut tx, mut frame) = ([0; 1514], [0; 1514], [0; 1522]);
    let mut device = CallerIpDevice::new(&mut rx, &mut tx).unwrap();
    let config = Config::new(HardwareAddress::Ethernet(EthernetAddress(
        super::protocol::BOARD.octets(),
    )));
    let mut interface = Interface::new(config, &mut device, Instant::from_millis(0));
    interface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(Ipv4Address::from(ADDRESS).into(), PREFIX))
            .unwrap();
    });
    let mut slots = [SocketStorage::EMPTY; 2];
    let mut sockets = SocketSet::new(&mut slots[..]);
    let mut storage = Storage::new();
    let mut routed = storage.install(&mut interface, &mut sockets, ADDRESS);
    let mut poller = CallerIpPoller::default();
    loop {
        let now = super::milliseconds();
        let mut l2 = Ok(None);
        if !device.receive_pending() {
            match port.receive(&mut frame) {
                Ok(Some(input)) if matches!(input.bytes.get(12..14), Some([8, 0] | [8, 6])) => {
                    if device.offer_frame(input.bytes).is_err() {
                        l2 = Err(());
                    }
                }
                Ok(Some(input)) => l2 = Ok(Some(input.bytes)),
                Ok(None) => {}
                Err(_) => l2 = Err(()),
            }
        }
        poller
            .poll(now, &mut interface, &mut sockets, &mut device)
            .unwrap();
        let _ = device.flush(port);
        routed.turn(&mut sockets, now);
        turn(port, l2, now);
    }
}
