//! Autonomous flash lab. The single disposable provisioning slot is personalized
//! offline before installation. A blank template must never enter service.
use super::Session;
use openiec61850_platform::embedded_ip::smoltcp::{
    socket::udp,
    wire::{IpEndpoint, Ipv4Address},
};
use openiec61850_r_session::{
    HmacSha256Key, Protection, Signature,
    enrollment::{Attempt, Offer},
};

const BLANK: [u8; 32] = *b"R54:unprovisioned:device-root!!!";
#[used]
static DEVICE_ROOT: [u8; 32] = BLANK;
pub struct Lab {
    root: [u8; 32],
    boot: [u8; 16],
    counter: u64,
    attempt: Option<Attempt>,
    started: u64,
    retry: u64,
    live: Option<Session>,
    last_grant: u64,
    next_report: u64,
    report_key: [u8; 32],
}
impl Lab {
    pub fn cold(boot: [u8; 16]) -> Self {
        // Read the personalized Flash slot, including when LLVM knows the template.
        let root = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(DEVICE_ROOT)) };
        assert!(!root.starts_with(b"R54:unpr"), "empty enrollment slot");
        Self {
            root,
            boot,
            counter: 0,
            attempt: None,
            started: 0,
            retry: 0,
            live: None,
            last_grant: 0,
            next_report: 0,
            report_key: [0; 32],
        }
    }
    pub fn sample(&mut self, now: u64, packet: &[u8]) {
        if let Some(s) = &mut self.live {
            s.sample(now, packet);
        }
    }
    pub fn turn(&mut self, now: u64, socket: &mut udp::Socket<'_>) {
        let peer = IpEndpoint::new(Ipv4Address::new(192, 168, 77, 1).into(), 12012);
        if let Some(s) = &mut self.live {
            let before = s.grants;
            s.turn(now, socket);
            if s.grants != before {
                self.last_grant = now;
            }
            if now < self.last_grant || now - self.last_grant >= 2400 {
                self.live = None;
                self.retry = now;
            } else {
                if now >= self.next_report && socket.can_send() {
                    let mut out = [0; 76];
                    out[..4].copy_from_slice(b"RGT1");
                    out[4..20].copy_from_slice(&self.boot);
                    for (field, v) in out[20..44].chunks_exact_mut(4).zip([
                        s.last_sequence,
                        s.accepted,
                        s.denied,
                        s.invalid,
                        s.max_cycles,
                        s.grants,
                    ]) {
                        field.copy_from_slice(&v.to_be_bytes());
                    }
                    let (msg, tag) = out.split_at_mut(44);
                    HmacSha256Key::new(1, Signature::HmacSha256_256, &self.report_key)
                        .unwrap()
                        .sign(msg, tag)
                        .unwrap();
                    let _ = socket.send_slice(&out, peer);
                    self.next_report = now + 500;
                }
                return;
            }
        }
        if let Ok((bytes, from)) = socket.recv() {
            if from.endpoint == peer && now.saturating_sub(self.started) < 1500 {
                if let Ok(offer) = <&Offer>::try_from(bytes) {
                    if let Some(attempt) = self.attempt.take() {
                        if let Ok(c) = attempt.finish(&self.root, offer) {
                            let mut session =
                                Session::new(c.session, c.group, c.generation, c.traffic);
                            session.floor = c.floor;
                            HmacSha256Key::new(1, Signature::HmacSha256_256, &c.session)
                                .unwrap()
                                .sign(b"RGT1 device telemetry", &mut self.report_key)
                                .unwrap();
                            self.live = Some(session);
                            self.last_grant = now;
                            self.next_report = now + 500;
                            return;
                        }
                    }
                }
            }
        }
        if now >= self.retry && socket.can_send() {
            if self.attempt.is_none() || now.saturating_sub(self.started) >= 1500 {
                self.counter = self
                    .counter
                    .checked_add(1)
                    .expect("enrollment counter exhausted");
                self.attempt = Some(Attempt::new(&self.root, self.boot, self.counter));
                self.started = now;
            }
            let _ = socket.send_slice(self.attempt.as_ref().unwrap().request(), peer);
            self.retry = now + 200;
        }
    }
}
