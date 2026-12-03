use openiec61850_ethernet::apdu::{
    ApduLimits, SvNumericEncoding, decode_sampled_values_apdu_with_encoding,
};
use openiec61850_platform::embedded_ip::smoltcp::{
    socket::udp,
    wire::{IpEndpoint, Ipv4Address},
};
use openiec61850_r_session::{
    ReplayScope, ReplayWindow, SessionError, SessionKind, SessionLimits, grant_channel, iv16,
};

#[cfg(not(feature = "cold-grant"))]
pub type Lab = Session;
#[cfg(feature = "cold-grant")]
#[path = "cold_grant.rs"]
mod cold;
#[cfg(feature = "cold-grant")]
pub use cold::Lab;
pub struct Session {
    floor: u32,
    last_sequence: u32,
    receiver: grant_channel::Receiver,
    replay: ReplayWindow,
    scope: ReplayScope,
    grants: u32,
    accepted: u32,
    denied: u32,
    invalid: u32,
    max_cycles: u32,
    recovered: bool,
}
impl Session {
    pub fn new(session: [u8; 32], group: [u8; 16], generation: u32, secret: [u8; 32]) -> Self {
        let scope = ReplayScope {
            source: 1,
            key_id: generation,
            generation: u64::from(generation),
        };
        Self {
            floor: 0,
            last_sequence: 0,
            receiver: grant_channel::Receiver::new(&session, group, generation, secret),
            replay: ReplayWindow::new(scope),
            scope,
            grants: 0,
            accepted: 0,
            denied: 0,
            invalid: 0,
            max_cycles: 0,
            recovered: false,
        }
    }
    pub fn turn(&mut self, now: u64, socket: &mut udp::Socket<'_>) {
        let authority = IpEndpoint::new(Ipv4Address::new(192, 168, 77, 1).into(), 12012);
        if let Ok((data, metadata)) = socket.recv() {
            if metadata.endpoint == authority {
                if let Ok(reply) = data.try_into() {
                    if self.receiver.receive(now, reply).is_ok() {
                        self.grants += 1;
                        if self.grants == 1 {
                            rtt_target::rprintln!("GRANT NETWORK READY");
                        }
                    }
                }
            }
        }
        if socket.can_send() {
            if let Ok(Some(request)) = self.receiver.poll(now) {
                let _ = socket.send_slice(&request, authority);
            }
        }
    }
    pub fn sample(&mut self, now: u64, packet: &[u8]) {
        let before = crate::metrics::now();
        let result = (|| {
            let key = self.receiver.verifier(|| now)?;
            let session = iv16::decode(packet, &key, SessionLimits::default())?;
            let sequence = session.header.sequence;
            if sequence < self.floor {
                return Err(SessionError::Replay);
            }
            if session.header.kind != SessionKind::SampledValues {
                return Err(SessionError::Kind);
            }
            let token = self.replay.prepare(self.scope, session.header)?;
            let payload = session
                .payloads
                .into_iter()
                .next()
                .ok_or(SessionError::Format)?;
            if payload.app_id != crate::protocol::SV_ID {
                return Err(SessionError::Format);
            }
            let sv = decode_sampled_values_apdu_with_encoding(
                payload.apdu,
                ApduLimits::default(),
                SvNumericEncoding::FixedWidth,
            )
            .map_err(|_| SessionError::Format)?;
            let sample = sv
                .asdus()
                .next()
                .ok_or(SessionError::Format)?
                .map_err(|_| SessionError::Format)?;
            if u32::from(sample.sample_count) != sequence % 100 {
                return Err(SessionError::Format);
            }
            token.commit();
            Ok(sequence)
        })();
        let cycles = crate::metrics::now().wrapping_sub(before);
        match result {
            Ok(sequence) => {
                self.last_sequence = sequence;
                self.accepted += 1;
                self.max_cycles = self.max_cycles.max(cycles);
                if self.denied > 0 && !self.recovered {
                    self.recovered = true;
                    rtt_target::rprintln!("GRANT RESUMED seq={}", sequence);
                }
                if sequence == 799 {
                    rtt_target::rprintln!(
                        "GRANT DONE accepted={} denied={} invalid={} grants={} max_cycles={}",
                        self.accepted,
                        self.denied,
                        self.invalid,
                        self.grants,
                        self.max_cycles
                    );
                }
            }
            Err(SessionError::Key | SessionError::Replay) => {
                if self.denied == 0 {
                    rtt_target::rprintln!("GRANT CLOSED accepted={}", self.accepted);
                }
                self.denied += 1;
            }
            Err(_) => self.invalid += 1,
        }
    }
}
