//! SRAM-only missed-revocation fixture. RTT provisions one disposable root and
//! boot nonce. Every traffic key must arrive over Ethernet in a fresh envelope.
use openiec61850_ethernet::apdu::{
    ApduLimits, SvNumericEncoding, decode_goose_apdu, decode_sampled_values_apdu_with_encoding,
};
use openiec61850_platform::embedded_ip::smoltcp::{
    socket::udp,
    wire::{IpEndpoint, Ipv4Address},
};
use openiec61850_r_session::{enrollment::Attempt, *};

pub(crate) static DROP_NEXT_OFFER: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

const LEASE_MS: u64 = 3000;
struct Active {
    #[cfg(not(feature = "signed-push"))]
    offer: enrollment::Offer,
    spi: u32,
    key: [u8; 32],
    receiver: SessionReceiver,
    floor: u32,
    until: u64,
}
#[cfg(feature = "signed-push")]
struct Association {
    receiver: gdoi::signed::PushReceiver,
    spi: u32,
    group: [u8; 64],
    len: usize,
}
#[cfg(feature = "signed-push")]
impl Association {
    fn provision(channel: &mut rtt_target::DownChannel) -> Self {
        let mut data = [0; 202];
        crate::gmac64_bench::read(channel, &mut data);
        Self {
            receiver: gdoi::signed::PushReceiver::new(
                data[..16].try_into().unwrap(),
                data[16..48].try_into().unwrap(),
                data[48..64].try_into().unwrap(),
                u32::from_be_bytes(data[129..133].try_into().unwrap()),
                &data[64..129],
            )
            .unwrap(),
            spi: u32::from_be_bytes(data[133..137].try_into().unwrap()),
            len: usize::from(data[137]),
            group: data[138..].try_into().unwrap(),
        }
    }
}
pub struct Lab {
    #[cfg(feature = "signed-push")]
    associations: [Association; 2],
    root: [u8; 32],
    boot: [u8; 16],
    counter: u64,
    attempt: Option<Attempt>,
    started: u64,
    retry: u64,
    active: Option<Active>,
    interrupted_until: Option<u64>,
    checkpoint: Option<SessionReplaySnapshot>,
}
impl Lab {
    pub fn provision(channel: &mut rtt_target::DownChannel) -> Self {
        let mut root = [0; 32];
        let mut boot = [0; 16];
        crate::gmac64_bench::read(channel, &mut root);
        crate::gmac64_bench::read(channel, &mut boot);
        Self {
            #[cfg(feature = "signed-push")]
            associations: core::array::from_fn(|_| Association::provision(channel)),
            root,
            boot,
            counter: 0,
            attempt: None,
            started: 0,
            retry: 0,
            active: None,
            interrupted_until: None,
            checkpoint: None,
        }
    }
    pub fn turn(&mut self, now: u64, socket: &mut udp::Socket<'_>) {
        let carrier = crate::CARRIER.load(core::sync::atomic::Ordering::Relaxed);
        if !carrier {
            if let Some(active) = self.active.take() {
                self.interrupted_until = Some(active.until);
                self.checkpoint = Some(active.receiver.replay_snapshot());
            }
            self.attempt = None;
        }
        if self.interrupted_until.is_some_and(|until| now >= until) {
            self.interrupted_until = None;
            rtt_target::rprintln!("BOARD LEASE EXPIRED");
        }
        if !carrier {
            return;
        }
        if self.active.as_ref().is_some_and(|a| now >= a.until) {
            self.checkpoint = self.active.take().map(|a| a.receiver.replay_snapshot());
            rtt_target::rprintln!("BOARD LEASE EXPIRED");
        }
        #[cfg(feature = "signed-push")]
        if let Some(a) = self.active.as_mut() {
            if let Ok((packet, from)) = socket.recv()
                && packet.len() >= 28
                && from.endpoint == IpEndpoint::new(Ipv4Address::new(192, 168, 77, 1).into(), 12012)
            {
                let idx =
                    usize::from(a.receiver.replay_snapshot().kind == SessionKind::SampledValues);
                let sa = &mut self.associations[idx];
                let result = sa
                    .group
                    .get(..sa.len)
                    .and_then(|group| sa.receiver.open(packet, group, sa.spi, &mut [0; 1472]).ok());
                // A later announcement of the same SPI must preserve its traffic replay window.
                if let Some(new) = result
                    && a.spi != sa.spi
                {
                    let mut scope = a.receiver.scope();
                    scope.key_id = sa.spi;
                    scope.generation += 1;
                    a.receiver
                        .rekey(
                            scope,
                            SecurityProfile {
                                encryption: Encryption::None,
                                signature: Signature::HmacSha256_128,
                            },
                        )
                        .unwrap();
                    a.key = new.key;
                    a.spi = sa.spi;
                    a.floor = 0;
                    a.until = a.until.min(now + u64::from(new.lifetime) * 1000);
                    rtt_target::rprintln!("BOARD PUSH INSTALLED {}", sa.spi);
                } else {
                    rtt_target::rprintln!("BOARD PUSH REFUSED");
                }
            }
        }
        #[cfg(not(feature = "signed-push"))]
        if let Some(active) = &self.active {
            if let Ok((packet, from)) = socket.recv()
                && from.endpoint == IpEndpoint::new(Ipv4Address::new(192, 168, 77, 1).into(), 12012)
                && packet == active.offer
            {
                rtt_target::rprintln!("BOARD DUPLICATE OFFER {}", active.spi);
            }
            return;
        }
        #[cfg(feature = "signed-push")]
        if self.active.is_some() {
            return;
        }
        let peer = IpEndpoint::new(Ipv4Address::new(192, 168, 77, 1).into(), 12012);
        if let Ok((data, from)) = socket.recv() {
            if from.endpoint == peer && now.saturating_sub(self.started) < 1000 {
                if data.len() == core::mem::size_of::<enrollment::Offer>()
                    && DROP_NEXT_OFFER.swap(false, core::sync::atomic::Ordering::Relaxed)
                {
                    rtt_target::rprintln!("BOARD OFFER DROPPED");
                    return;
                }
                if let Ok(offer) = data.try_into()
                    && let Some(attempt) = self.attempt.take()
                {
                    if let Ok(c) = attempt.finish(&self.root, offer) {
                        let kind = match c.group {
                            g if g == [1; 16] => SessionKind::Goose,
                            g if g == [2; 16] => SessionKind::SampledValues,
                            _ => return,
                        };
                        let scope = ReplayScope {
                            source: 1,
                            key_id: c.generation,
                            generation: u64::from(c.generation),
                        };
                        let mut receiver = SessionReceiver::new(
                            kind,
                            scope,
                            SecurityProfile {
                                encryption: Encryption::None,
                                signature: Signature::HmacSha256_128,
                            },
                            SessionWireProfile::PINNED_RECEIVER,
                            SessionLimits::default(),
                        )
                        .unwrap();
                        if let Some(saved) = self
                            .checkpoint
                            .filter(|s| s.kind == kind && s.replay.scope == scope)
                        {
                            receiver.restore_replay(saved).unwrap();
                        }
                        self.interrupted_until = None;
                        self.active = Some(Active {
                            #[cfg(not(feature = "signed-push"))]
                            offer: *offer,
                            spi: c.generation,
                            key: c.traffic,
                            receiver,
                            floor: c.floor,
                            until: self.started + LEASE_MS,
                        });
                        rtt_target::rprintln!("BOARD INSTALLED {}", c.generation);
                        return;
                    }
                    rtt_target::rprintln!("BOARD REFUSED OFFER");
                }
            }
        }
        if now >= self.retry && socket.can_send() {
            if self.attempt.is_none() || now.saturating_sub(self.started) >= 1000 {
                self.counter = self.counter.checked_add(1).unwrap();
                self.attempt = Some(Attempt::new(&self.root, self.boot, self.counter));
                self.started = now;
            }
            let _ = socket.send_slice(self.attempt.as_ref().unwrap().request(), peer);
            self.retry = now + 100;
        }
    }
    pub fn sample(&mut self, now: u64, packet: &[u8]) {
        let Some(a) = self.active.as_mut().filter(|a| now < a.until) else {
            if let Some(remaining) = self
                .interrupted_until
                .and_then(|until| until.checked_sub(now))
                .filter(|ms| *ms > 0)
            {
                rtt_target::rprintln!("OLD LEASE REMAINING {} ms", remaining);
                rtt_target::rprintln!("BOARD EARLY CLOSED");
            } else {
                rtt_target::rprintln!("BOARD CLOSED");
            }
            return;
        };
        let key = HmacSha256Key::new(a.spi, Signature::HmacSha256_128, &a.key).unwrap();
        let mut work = [0; 512];
        match a
            .receiver
            .prepare(a.receiver.scope(), packet, &key, &mut work)
        {
            Ok(token) => {
                let session = token.session();
                let seq = session.header.sequence;
                if seq < a.floor {
                    return;
                }
                let mut elements = session.payloads.clone();
                let Some(p) = elements.next() else { return };
                if elements.next().is_some() {
                    return;
                }
                let valid = match p.kind {
                    SessionKind::Management | SessionKind::Tunneled => false,
                    SessionKind::Goose => {
                        p.app_id == crate::protocol::GOOSE_ID
                            && decode_goose_apdu(p.apdu, ApduLimits::default()).is_ok_and(|m| {
                                m.control_block_reference == crate::protocol::CONTROL
                            })
                    }
                    SessionKind::SampledValues => {
                        p.app_id == crate::protocol::SV_ID
                            && decode_sampled_values_apdu_with_encoding(
                                p.apdu,
                                ApduLimits::default(),
                                SvNumericEncoding::FixedWidth,
                            )
                            .is_ok_and(|m| {
                                m.asdus().next().is_some_and(|a| {
                                    a.is_ok_and(|a| a.stream_id == crate::protocol::STREAM)
                                })
                            })
                    }
                };
                if valid {
                    token.commit();
                    rtt_target::rprintln!("BOARD ACCEPT {} {}", a.spi, seq);
                }
            }
            Err(SessionError::Key) => {
                rtt_target::rprintln!("BOARD STALE {}", a.spi);
            }
            Err(_) => {
                rtt_target::rprintln!("BOARD REFUSED DATA");
            }
        }
    }
}
