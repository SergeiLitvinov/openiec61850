//! Physical acceptance fixture. The linker excludes the last Flash sector.
//! Its first 8 KiB hold the commissioned identity and trust bundle.
use super::*;
use openiec61850_r_session::gdoi::pull::authority::IntermediateCa;
use stm32_eth::hal::{flash::Flash, rng::Rng};

const BASE: usize = 0x080c0000;
const START: usize = 8192;
const END: usize = 256 * 1024;
#[path = "native_replay.rs"]
mod replay;
const SLOT: usize = 1024;
const COMMIT: usize = SLOT - 1;

fn bytes<const N: usize>(offset: usize) -> [u8; N] {
    // The immutable commissioning slot and append-only log are outside the image.
    unsafe { core::ptr::read_volatile((BASE + offset) as *const [u8; N]) }
}
fn read<const N: usize>(addr: usize) -> [u8; N] {
    unsafe { core::ptr::read_volatile(addr as *const [u8; N]) }
}

fn program(flash: &mut Flash, addr: usize, data: &[u8]) -> Option<()> {
    flash.unlock();
    let written = flash.blocking_program(addr - 0x0800_0000, data).is_ok();
    flash.lock();
    (written
        && data
            .iter()
            .enumerate()
            .all(|(i, b)| read::<1>(addr + i)[0] == *b))
    .then_some(())
}

fn field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (n, rest) = input.split_at_checked(2)?;
    let (v, tail) = rest.split_at_checked(u16::from_be_bytes(n.try_into().ok()?) as usize)?;
    *input = tail;
    Some(v)
}
fn mac(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut tag = [0; 32];
    HmacSha256Key::new(1, Signature::HmacSha256_256, key)
        .unwrap()
        .sign(msg, &mut tag)
        .unwrap();
    tag
}
pub(super) struct State {
    pub issuer: IntermediateCa<'static>,
    key: [u8; 32],
    flash: Flash,
    next_crl: usize,
    pub updates: u32,
    pub auth_refusals: u32,
    replay: replay::Journal,
    nonce: [u8; 16],
    challenge_at: Option<u64>,
    report_at: u64,
    pub spis: [u32; 2],
    accepted: [u32; 2],
    denied: [u32; 2],
    last: [u32; 2],
    max_delivery_us: [u32; 2],
    timed: [u32; 2],
}
impl State {
    pub(super) fn load(
        flash: stm32_eth::stm32::FLASH,
        nor: crate::replay_nor::Nor,
    ) -> Option<(Credentials, [Vec<u8, 128>; 2], Self)> {
        if bytes::<4>(0) != *b"R5C2" {
            return None;
        }
        let len = usize::from(u16::from_be_bytes(bytes(4)));
        if len > START - 6 {
            return None;
        }
        // This immutable prefix is only written while the CPU is halted at commissioning.
        let mut data = unsafe { core::slice::from_raw_parts((BASE + 6) as *const u8, len) };
        let key = field(&mut data)?.try_into().ok()?;
        let ids = Credentials {
            secret: field(&mut data)?.try_into().ok()?,
            unix_at_boot: 0,
            cert: Vec::from_slice(field(&mut data)?).ok()?,
            subject: Vec::from_slice(field(&mut data)?).ok()?,
            center: Vec::from_slice(field(&mut data)?).ok()?,
            ca: Vec::from_slice(field(&mut data)?).ok()?,
            crl: Vec::from_slice(field(&mut data)?).ok()?,
        };
        let mut issuer = IntermediateCa {
            certificate: field(&mut data)?,
            crl: field(&mut data)?,
        };
        let groups = [
            Vec::from_slice(field(&mut data)?).ok()?,
            Vec::from_slice(field(&mut data)?).ok()?,
        ];
        if !data.is_empty() {
            return None;
        }
        let mut next_crl = START;
        let mut updates = 0;
        while next_crl + SLOT <= END {
            let slot = bytes::<SLOT>(next_crl);
            if slot == [255; SLOT] {
                break;
            }
            let offset = next_crl;
            next_crl += SLOT;
            if slot[COMMIT] != 0 {
                continue;
            }
            let n = u16::from_be_bytes(slot[..2].try_into().ok()?) as usize;
            if n + 34 > COMMIT || mac(&key, &slot[..n + 2]) != slot[n + 2..n + 34] {
                return None;
            }
            // Committed slots are immutable until physical recommissioning.
            issuer.crl =
                unsafe { core::slice::from_raw_parts((BASE + offset + 2) as *const u8, n) };
            updates += 1;
        }
        let flash = Flash::new(flash);
        let replay = replay::Journal::load(nor, &key)?;
        Some((
            ids,
            groups,
            Self {
                issuer,
                key,
                flash,
                next_crl,
                updates,
                auth_refusals: 0,
                replay,
                nonce: [0; 16],
                challenge_at: None,
                report_at: 0,
                spis: [0; 2],
                accepted: [0; 2],
                denied: [0; 2],
                last: [0; 2],
                max_delivery_us: [0; 2],
                timed: [0; 2],
            },
        ))
    }
    pub(super) fn admit(&mut self, group: usize, key: &[u8; 32], seq: u32) -> bool {
        let id: [u8; 16] = mac(key, &[b'R', group as u8])[..16].try_into().unwrap();
        if !self.replay.admit(&self.key, id, seq) {
            self.denied[group] = self.denied[group].saturating_add(1);
            return false;
        }
        true
    }
    pub(super) fn delivered(
        &mut self,
        group: usize,
        seq: u32,
        arrival: Option<openiec61850_platform::CaptureTimestamp>,
        completed: u64,
    ) {
        if let Some(ts) = arrival.and_then(|ts| {
            completed.checked_sub(ts.seconds() * 1_000_000_000 + u64::from(ts.nanoseconds()))
        }) {
            self.timed[group] = self.timed[group].saturating_add(1);
            self.max_delivery_us[group] =
                self.max_delivery_us[group].max(u32::try_from(ts / 1000).unwrap_or(u32::MAX));
        }
        self.last[group] = seq;
        self.accepted[group] = self.accepted[group].saturating_add(1);
    }
    pub(super) fn update(&mut self, candidate: &[u8], now: u64) -> bool {
        use openiec61850_r_session::gdoi::pull::authority::CenterAuthority;
        let authority = CenterAuthority {
            ca: self.issuer.certificate,
            crl: self.issuer.crl,
            unix_seconds: now,
        };
        let n = candidate.len();
        if n + 34 > COMMIT
            || self.next_crl + SLOT > END
            || authority.check_replacement(candidate).is_err()
        {
            return false;
        }
        let mut slot = [0; SLOT];
        slot[..2].copy_from_slice(&(n as u16).to_be_bytes());
        slot[2..n + 2].copy_from_slice(candidate);
        let tag = mac(&self.key, &slot[..n + 2]);
        slot[n + 2..n + 34].copy_from_slice(&tag);
        let addr = BASE + self.next_crl;
        self.next_crl += SLOT;
        if program(&mut self.flash, addr, &slot[..n + 34]).is_none()
            || program(&mut self.flash, addr + COMMIT, &[0]).is_none()
        {
            panic!("CRL storage failure");
        }
        self.issuer.crl = unsafe { core::slice::from_raw_parts((addr + 2) as *const u8, n) };
        self.updates += 1;
        true
    }
    pub(super) fn tick(
        &mut self,
        now: u64,
        sock: &mut udp::Socket<'_>,
        rng: &mut Rng,
        epoch: &mut u64,
        anchor: &mut u64,
    ) -> bool {
        let peer = IpEndpoint::new(Ipv4Address::new(192, 168, 77, 1).into(), 12013);
        if *epoch == 0 {
            if self.challenge_at.is_none_or(|start| now - start >= 5000) {
                for word in self.nonce.chunks_exact_mut(4) {
                    word.copy_from_slice(&rng.get_rand().unwrap().to_be_bytes());
                }
                self.challenge_at = Some(now);
                self.report_at = now;
            }
            if let Ok((p, src)) = sock.recv()
                && src.endpoint == peer
                && p.len() == 60
                && &p[..4] == b"RTC1"
                && p[4..20] == self.nonce
                && HmacSha256Key::new(1, Signature::HmacSha256_256, &self.key)
                    .unwrap()
                    .verify(&p[..28], &p[28..])
                    .is_ok()
            {
                let t = u64::from_be_bytes(p[20..28].try_into().unwrap());
                if (1..=253402300799).contains(&t) {
                    *epoch = t;
                    *anchor = now;
                }
            }
        }
        if now >= self.report_at && sock.can_send() {
            let mut msg = [0; 124];
            msg[..4].copy_from_slice(if *epoch == 0 { b"REQ1" } else { b"OBS1" });
            msg[4..20].copy_from_slice(&self.nonce);
            for (dst, v) in msg[20..44].chunks_exact_mut(4).zip(
                self.spis
                    .into_iter()
                    .chain(self.accepted)
                    .chain(self.denied),
            ) {
                dst.copy_from_slice(&v.to_be_bytes());
            }
            for (dst, v) in msg[44..92].chunks_exact_mut(4).zip([
                self.updates,
                self.auth_refusals,
                self.replay.generation,
                self.last[0],
                self.last[1],
                self.replay.nor.completed,
                self.replay.nor.longest,
                self.replay.max_switch_cycles,
                self.max_delivery_us[0],
                self.max_delivery_us[1],
                self.timed[0],
                self.timed[1],
            ]) {
                dst.copy_from_slice(&v.to_be_bytes());
            }
            let tag = mac(&self.key, &msg[..92]);
            msg[92..].copy_from_slice(&tag);
            let _ = sock.send_slice(&msg, peer);
            self.report_at = now + 500;
        }
        *epoch != 0
    }
}
