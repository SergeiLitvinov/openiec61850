//! SRAM-only certificate registration fixture. Only identity, trust and selectors enter via RTT.
use heapless::Vec;
use openiec61850_platform::embedded_ip::smoltcp::{
    socket::udp,
    wire::{IpEndpoint, Ipv4Address},
};
use openiec61850_r_session::{
    gdoi::pull::{Datagram, Identity, Initiator, Registration},
    *,
};
use stm32_eth::hal::rng::RngExt;

#[cfg(feature = "cold-native")]
#[path = "native_flash.rs"]
mod native_flash;
#[cfg(feature = "cold-native")]
pub(super) fn clock_ns() -> u64 {
    stm32_eth::ptp::EthernetPTP::get_time().total_nanos() as u64
}
struct Credentials {
    secret: [u8; 32],
    cert: Vec<u8, 768>,
    subject: Vec<u8, 128>,
    ca: Vec<u8, 768>,
    crl: Vec<u8, 768>,
    unix_at_boot: u64,
    center: Vec<u8, 128>,
}
impl Credentials {
    fn view(&self) -> Identity<'_> {
        Identity::for_authority(&self.cert, &self.subject, &self.secret, &self.center)
    }
}
fn blob<const N: usize>(ch: &mut rtt_target::DownChannel) -> Vec<u8, N> {
    let mut n = [0; 2];
    crate::gmac64_bench::read(ch, &mut n);
    let mut bytes = Vec::new();
    bytes.resize(usize::from(u16::from_be_bytes(n)), 0).unwrap();
    crate::gmac64_bench::read(ch, &mut bytes);
    bytes
}
struct Group {
    reg: Registration,
    rx: SessionReceiver,
    traffic_until: u64,
    kek_until: u64,
}
const PROFILE: SecurityProfile = SecurityProfile {
    signature: Signature::HmacSha256_128,
    encryption: Encryption::None,
};
pub struct Lab {
    ids: Credentials,
    groups: [Vec<u8, 128>; 2],
    rng: stm32_eth::hal::rng::Rng,
    #[cfg(not(feature = "cold-native"))]
    channel: rtt_target::DownChannel,
    #[cfg(feature = "cold-native")]
    cold: native_flash::State,
    commissioned: u64,
    retired: [Option<SessionReplaySnapshot>; 2],
    restart_at: u64,
    index: usize,
    client: Option<Initiator>,
    out: Datagram,
    retry: u64,
    attempts: u8,
    step: u8,
    registered: [Option<Group>; 2],
}
impl Lab {
    #[cfg(not(feature = "cold-native"))]
    pub fn provision(mut channel: rtt_target::DownChannel, rng: stm32_eth::stm32::RNG) -> Self {
        let ch = &mut channel;
        let mut secret = [0; 32];
        crate::gmac64_bench::read(ch, &mut secret);
        let mut time = [0; 8];
        crate::gmac64_bench::read(ch, &mut time);
        let ids = Credentials {
            secret,
            unix_at_boot: u64::from_be_bytes(time),
            cert: blob(ch),
            subject: blob(ch),
            center: blob(ch),
            ca: blob(ch),
            crl: blob(ch),
        };
        Self::new(ids, [blob(ch), blob(ch)], rng.init(), channel)
    }
    #[cfg(feature = "cold-native")]
    pub fn cold(
        flash: stm32_eth::stm32::FLASH,
        rng: stm32_eth::stm32::RNG,
        nor: crate::replay_nor::Nor,
    ) -> Self {
        let (ids, groups, cold) =
            native_flash::State::load(flash, nor).expect("invalid commissioning");
        Self::new(ids, groups, rng.init(), cold)
    }
    fn new(
        ids: Credentials,
        groups: [Vec<u8, 128>; 2],
        rng: stm32_eth::hal::rng::Rng,
        #[cfg(not(feature = "cold-native"))] channel: rtt_target::DownChannel,
        #[cfg(feature = "cold-native")] cold: native_flash::State,
    ) -> Self {
        Self {
            ids,
            groups,
            rng,
            #[cfg(not(feature = "cold-native"))]
            channel,
            #[cfg(feature = "cold-native")]
            cold,
            commissioned: crate::milliseconds(),
            retired: [None, None],
            restart_at: 0,
            index: 0,
            client: None,
            out: Datagram::new(),
            retry: 0,
            attempts: 0,
            step: 0,
            registered: [None, None],
        }
    }
    fn invalidate(&mut self, now: u64) {
        for (i, entry) in self.registered.iter_mut().enumerate() {
            if let Some(g) = entry.take() {
                self.retired[i] = Some(g.rx.replay_snapshot());
            }
        }
        #[cfg(feature = "cold-native")]
        {
            self.cold.spis = [0; 2];
        }
        self.index = 0;
        self.client = None;
        self.out.clear();
        self.restart_at = now;
    }
    pub fn turn(&mut self, now: u64, socket: &mut udp::Socket<'_>) {
        let peer = IpEndpoint::new(Ipv4Address::new(192, 168, 77, 1).into(), 12012);
        #[cfg(feature = "cold-native")]
        if !self.cold.tick(
            now,
            socket,
            &mut self.rng,
            &mut self.ids.unix_at_boot,
            &mut self.commissioned,
        ) {
            return;
        }
        let utc = self.ids.unix_at_boot + now.saturating_sub(self.commissioned) / 1000;
        #[cfg(not(feature = "cold-native"))]
        let mut command = [0];
        #[cfg(not(feature = "cold-native"))]
        if self.channel.read(&mut command) == 1 && command == *b"U" {
            // Trusted commissioning link updates the issuer CRL. Drop all
            // admission before registering under the replacement policy.
            let candidate: Vec<u8, 768> = blob(&mut self.channel);
            let authority = openiec61850_r_session::gdoi::pull::authority::CenterAuthority {
                ca: &self.ids.ca,
                crl: &self.ids.crl,
                unix_seconds: utc,
            };
            if authority.check_replacement(&candidate).is_err() {
                rtt_target::rprintln!("NATIVE CRL REFUSED");
                return;
            }
            self.invalidate(now);
            self.ids.crl = candidate;
            rtt_target::rprintln!("NATIVE TRUST UPDATED");
        }
        if self.index == 2
            && self
                .registered
                .iter()
                .flatten()
                .any(|g| now >= g.traffic_until || now >= g.kek_until)
        {
            self.invalidate(now);
        }
        if self.index < 2 && self.client.is_none() && now >= self.restart_at {
            let mut random = [0; 108];
            for word in random.chunks_exact_mut(4) {
                word.copy_from_slice(&self.rng.get_rand().unwrap().to_be_bytes());
            }
            self.client = Some(
                Initiator::start(
                    &random,
                    &self.ids.view(),
                    &self.groups[self.index],
                    &mut self.out,
                )
                .unwrap(),
            );
            self.retry = 0;
            self.attempts = 0;
            self.step = 1;
        }
        #[cfg(feature = "cold-native")]
        if let Ok((p, src)) = socket.peek()
            && src.endpoint == IpEndpoint::new(Ipv4Address::new(192, 168, 77, 1).into(), 12013)
        {
            let updated = p
                .strip_prefix(b"CRL2")
                .is_some_and(|der| self.cold.update(der, utc));
            let _ = socket.recv();
            if updated {
                self.invalidate(now);
            }
            return;
        }
        if let Ok((packet, from)) = socket.recv()
            && from.endpoint == peer
            && packet.len() >= 28
        {
            if packet[18] == 33 {
                for (idx, entry) in self.registered.iter_mut().enumerate() {
                    if let Some(g) = entry
                        && now < g.kek_until
                        && g.reg.current_spi != g.reg.next_spi
                        && let Ok(key) = g.reg.push.open(
                            packet,
                            &self.groups[idx],
                            g.reg.next_spi,
                            &mut [0; 1472],
                        )
                    {
                        let mut scope = g.rx.scope();
                        scope.key_id = g.reg.next_spi;
                        scope.generation += 1;
                        g.rx.rekey(scope, PROFILE).unwrap();
                        g.reg.current_spi = g.reg.next_spi;
                        g.traffic_until = g.kek_until.min(now + u64::from(key.lifetime) * 1000);
                        g.reg.current = key;
                        rtt_target::rprintln!("NATIVE PUSH {} {}", idx, g.reg.current_spi);
                    }
                }
            } else if let Some(client) = self.client.as_mut() {
                let root = openiec61850_r_session::gdoi::pull::authority::CenterAuthority {
                    ca: &self.ids.ca,
                    crl: &self.ids.crl,
                    unix_seconds: utc,
                };
                #[cfg(not(feature = "cold-native"))]
                let result =
                    client.receive_with_authority(packet, &self.ids.view(), &mut self.out, &root);
                #[cfg(feature = "cold-native")]
                let result = client.receive_with_intermediate(
                    packet,
                    &self.ids.view(),
                    &mut self.out,
                    &root,
                    &self.cold.issuer,
                );
                match result {
                    Ok(Some(reg)) => {
                        let kind = if self.index == 0 {
                            SessionKind::Goose
                        } else {
                            SessionKind::SampledValues
                        };
                        let scope = ReplayScope {
                            source: 1,
                            key_id: reg.current_spi,
                            generation: 1,
                        };
                        let mut rx = SessionReceiver::new(
                            kind,
                            scope,
                            PROFILE,
                            SessionWireProfile::PINNED_RECEIVER,
                            SessionLimits::default(),
                        )
                        .unwrap();
                        if let Some(mut old) = self.retired[self.index]
                            && old.replay.scope.key_id == scope.key_id
                        {
                            old.replay.scope = scope;
                            rx.restore_replay(old).unwrap();
                        }
                        rtt_target::rprintln!("NATIVE PULL {} {}", self.index, reg.current_spi);
                        self.registered[self.index] = Some(Group {
                            traffic_until: now + u64::from(reg.current.lifetime) * 1000,
                            kek_until: now + u64::from(reg.kek_lifetime) * 1000,
                            reg,
                            rx,
                        });
                        #[cfg(feature = "cold-native")]
                        {
                            self.cold.spis[self.index] = scope.key_id;
                        }
                        self.index += 1;
                        self.client = None;
                    }
                    Ok(None) => {
                        self.retry = 0;
                        self.attempts = 0;
                        self.step += 1;
                    }
                    Err(_) => {
                        #[cfg(feature = "cold-native")]
                        if self.step == 3 {
                            self.cold.auth_refusals = self.cold.auth_refusals.saturating_add(1);
                        }
                        rtt_target::rprintln!("NATIVE REGISTRATION REFUSED {}", self.step);
                        self.client = None;
                        self.restart_at = now + 3000;
                        self.out.clear();
                    }
                }
            }
        }
        if self.client.is_some() && now >= self.retry && socket.can_send() {
            if self.attempts >= 5 {
                self.client = None;
                self.restart_at = now + 3000;
                self.out.clear();
                rtt_target::rprintln!("NATIVE TIMEOUT {}", self.step);
                return;
            }
            if socket.send_slice(&self.out, peer).is_ok() {
                self.retry = now + 2000;
                self.attempts += 1;
            }
        }
    }
    pub fn sample(
        &mut self,
        now: u64,
        packet: &[u8],
        #[cfg(feature = "cold-native")] arrival: Option<openiec61850_platform::CaptureTimestamp>,
    ) {
        for (idx, entry) in self.registered.iter_mut().enumerate() {
            if let Some(g) = entry
                && now < g.traffic_until
            {
                let key = HmacSha256Key::new(
                    g.reg.current_spi,
                    Signature::HmacSha256_128,
                    &g.reg.current.key,
                )
                .unwrap();
                let mut scratch = [0; 512];
                if let Ok(token) = g.rx.prepare(g.rx.scope(), packet, &key, &mut scratch) {
                    let seq = token.session().header.sequence;
                    #[cfg(feature = "cold-native")]
                    if !self.cold.admit(idx, &g.reg.current.key, seq) {
                        continue;
                    }
                    #[cfg(feature = "cold-native")]
                    {
                        let completed = clock_ns();
                        if completed / 1_000_000 >= g.traffic_until {
                            continue;
                        }
                        self.cold.delivered(idx, seq, arrival, completed);
                    }
                    token.commit();
                    rtt_target::rprintln!("NATIVE DATA {} {} {}", idx, g.reg.current_spi, seq);
                }
            }
        }
    }
}
