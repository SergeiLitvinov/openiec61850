use core::cell::Cell;
use openiec61850_platform::{
    NeverCancel, OperationContext, OperationStop,
    embedded_ip::{CallerUdpPeer, smoltcp},
};
use openiec61850_sntp::{
    BorrowedClient, ClientError, ClientLimits, ClientState, NtpTimestamp, NtpVersion, PollEvent,
    TimestampClock,
};
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::udp,
    wire::{IpEndpoint, Ipv4Address},
};

include!(concat!(env!("OUT_DIR"), "/sntp_peer.rs"));

const QUERY_PERIOD_MS: u64 = 20_000;
const QUERY_TIMEOUT_MS: u64 = 1_000;
const LOCAL_PORT: u16 = 10124;

pub struct Storage {
    receive_meta: [udp::PacketMetadata; 2],
    send_meta: [udp::PacketMetadata; 1],
    receive: [u8; 256],
    send: [u8; 48],
}

impl Storage {
    pub const fn new() -> Self {
        Self {
            receive_meta: [udp::PacketMetadata::EMPTY; 2],
            send_meta: [udp::PacketMetadata::EMPTY; 1],
            receive: [0; 256],
            send: [0; 48],
        }
    }

    pub fn install<'a>(&'a mut self, sockets: &mut SocketSet<'a>) -> Probe {
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(&mut self.receive_meta[..], &mut self.receive[..]),
            udp::PacketBuffer::new(&mut self.send_meta[..], &mut self.send[..]),
        );
        socket.bind(LOCAL_PORT).unwrap();
        let peer = IpEndpoint::new(Ipv4Address::from(PEER).into(), PORT);
        #[cfg(not(feature = "sntp-multi"))]
        rtt_target::rprintln!("SNTP LAB ready local_port={} peer={}", LOCAL_PORT, peer);
        Probe {
            handle: sockets.add(socket),
            peer,
            #[cfg(feature = "sntp-multi")]
            observations: [None; 3],
            round: 0,
            slot: 0,
            clients: core::array::from_fn(|i| {
                BorrowedClient::new(
                    ClientLimits::default(),
                    if i < 3 && cfg!(feature = "sntp-multi") {
                        NtpVersion::V3
                    } else {
                        NtpVersion::V4
                    },
                )
                .unwrap()
            }),
            next_query: 2_000,
            deadline: 0,
            origin: 0,
        }
    }
}

struct LabTimestamp(Cell<u64>);
impl TimestampClock for LabTimestamp {
    fn timestamp(&self) -> NtpTimestamp {
        let ms = crate::milliseconds();
        // Synthetic origin for an isolated lab responder, deliberately separate from IED time.
        let value = ((0xe000_0000 + ms / 1_000) << 32) | ((ms % 1_000) << 32) / 1_000;
        self.0.set(value);
        NtpTimestamp(value)
    }
}

const CLIENTS: usize = if cfg!(feature = "sntp-multi") { 6 } else { 1 };
pub struct Probe {
    handle: SocketHandle,
    peer: IpEndpoint,
    clients: [BorrowedClient; CLIENTS],
    round: u32,
    slot: usize,
    #[cfg(feature = "sntp-multi")]
    observations: [Option<openiec61850_sntp::Observation>; 3],
    next_query: u64,
    deadline: u64,
    origin: u64,
}

impl Probe {
    pub fn turn(&mut self, sockets: &mut SocketSet<'_>, now: u64) {
        let index = if cfg!(feature = "sntp-multi") {
            (self.round as usize % 2) * 3 + self.slot
        } else {
            0
        };
        let client = &mut self.clients[index];
        match client.state() {
            ClientState::Disabled => return,
            ClientState::Idle => {
                if now < self.next_query.max(client.next_allowed_ms()) {
                    return;
                }
                self.next_query = now + QUERY_PERIOD_MS;
                self.deadline = now + QUERY_TIMEOUT_MS;
                self.origin = 0;
                let context = OperationContext::new(self.deadline, &super::Clock, &NeverCancel);
                if let Err(_error) = client.begin(context) {
                    #[cfg(not(feature = "sntp-multi"))]
                    rtt_target::rprintln!("SNTP LAB begin {:?}", _error);
                }
                return;
            }
            ClientState::Ready | ClientState::Waiting => {}
        }
        let socket = sockets.get_mut::<udp::Socket<'_>>(self.handle);
        let mut peer = self.peer;
        peer.port += self.slot as u16;
        let mut port = CallerUdpPeer::new(socket, peer, 48).unwrap();
        let context = OperationContext::new(self.deadline, &super::Clock, &NeverCancel);
        let timestamp = LabTimestamp(Cell::new(0));
        match client.poll(&mut port, &timestamp, context) {
            Ok(PollEvent::Sent) => self.origin = timestamp.0.get(),
            Ok(PollEvent::Sample(sample)) => {
                #[cfg(feature = "sntp-multi")]
                {
                    self.observations[self.slot] = Some(openiec61850_sntp::Observation {
                        sample,
                        received_ms: now,
                    });
                }
                rtt_target::rprintln!(
                    "SNTP LAB sample origin={:016x} stratum={} offset_q32={} delay_q32={}",
                    self.origin,
                    sample.stratum,
                    sample.offset_q32,
                    sample.delay_q32,
                );
            }
            Ok(PollEvent::Kiss(_code)) => {
                #[cfg(not(feature = "sntp-multi"))]
                rtt_target::rprintln!("SNTP LAB kiss {:?}", _code);
            }
            Err(ClientError::Stopped(OperationStop::DeadlineElapsed)) => {
                rtt_target::rprintln!("SNTP LAB timeout origin={:016x}", self.origin);
            }
            Err(_error) => {
                #[cfg(not(feature = "sntp-multi"))]
                rtt_target::rprintln!("SNTP LAB query {:?}", _error);
            }
            _ => {}
        }
        #[cfg(feature = "sntp-multi")]
        if client.state() == ClientState::Idle {
            self.slot += 1;
            self.next_query = now + 20;
            if self.slot == 3 {
                let policy = openiec61850_sntp::SelectionPolicy {
                    min_agree: 2,
                    max_age_ms: 5000,
                    max_distance_q32: 1 << 32,
                    oscillator_ppm: 15,
                };
                match policy.select(&self.observations, now) {
                    Ok(s) => {
                        rtt_target::rprintln!(
                            "SNTP MULTI round={} selected={} agreeing={} offset={} delay={}",
                            self.round,
                            s.source,
                            s.agreeing,
                            s.observation.sample.offset_q32,
                            s.observation.sample.delay_q32
                        );
                    }
                    Err(_) => {
                        rtt_target::rprintln!("SNTP MULTI round={} no-quorum", self.round);
                    }
                }
                self.round = self.round.wrapping_add(1);
                self.slot = 0;
                self.observations.fill(None);
                self.next_query = now + 16_000;
            }
        }
    }
}
