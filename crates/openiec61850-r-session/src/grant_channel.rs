//! Pairwise, polling, bounded authorization for an already provisioned group key.
//! Provision a fresh random 256-bit channel key per device and enrollment, including
//! after either endpoint resets. Never persist or roll back a live channel instance.
//! The channel key must be independent of the multicast traffic key.
use crate::{
    SessionError as E,
    gmac64::{BLOCK_ATTEMPTS, BLOCK_LIFETIME_MS, Gmac64Key, KeyUse},
};
use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInPlace};
use core::cell::Cell;
use sha2::{Digest, Sha256};

/// A fixed datagram: direction/version, transaction number, ciphertext and full tag.
pub type Packet = [u8; 29];
struct Channel {
    cipher: Aes256Gcm,
    scope: [u8; 52],
}
impl Channel {
    fn new(key: &[u8; 32], group: [u8; 16], generation: u32, fingerprint: [u8; 32]) -> Self {
        let mut scope = [0; 52];
        scope[..16].copy_from_slice(&group);
        scope[16..20].copy_from_slice(&generation.to_be_bytes());
        scope[20..].copy_from_slice(&fingerprint);
        Self {
            cipher: Aes256Gcm::new(key.into()),
            scope,
        }
    }
    fn seal(&self, direction: [u8; 4], seq: u64, value: u8) -> Result<Packet, E> {
        let mut packet = [0; 29];
        packet[..4].copy_from_slice(&direction);
        packet[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut payload = [value];
        let tag = self
            .cipher
            .encrypt_in_place_detached((&packet[..12]).into(), &self.scope, &mut payload)
            .map_err(|_| E::Authentication)?;
        packet[12] = payload[0];
        packet[13..].copy_from_slice(&tag);
        Ok(packet)
    }
    fn open(&self, direction: [u8; 4], packet: &Packet) -> Result<(u64, u8), E> {
        if packet[..4] != direction {
            return Err(E::Format);
        }
        let mut payload = [packet[12]];
        self.cipher
            .decrypt_in_place_detached(
                (&packet[..12]).into(),
                &self.scope,
                &mut payload,
                (&packet[13..]).into(),
            )
            .map_err(|_| E::Authentication)?;
        Ok((
            u64::from_be_bytes(packet[4..12].try_into().map_err(|_| E::Format)?),
            payload[0],
        ))
    }
}

/// Per-enrollment authority. Cache the original decision for loss/retransmission.
pub struct Authority {
    channel: Channel,
    highest: u64,
    reply: Packet,
}
impl Authority {
    /// Create only with fresh pairwise enrollment material (see module contract).
    pub fn new(key: &[u8; 32], group: [u8; 16], generation: u32, fingerprint: [u8; 32]) -> Self {
        Self {
            channel: Channel::new(key, group, generation, fingerprint),
            highest: 0,
            reply: [0; 29],
        }
    }
    /// Check current membership and durably charge exactly one block inside `debit`.
    /// # Errors
    /// Malformed, foreign or obsolete request. A quota refusal is an authenticated denial.
    pub fn respond(&mut self, packet: &Packet, debit: impl FnOnce() -> bool) -> Result<Packet, E> {
        let (seq, value) = self.channel.open(*b"RGQ1", packet)?;
        if value != 1 || seq == 0 || seq < self.highest {
            return Err(E::Format);
        }
        if seq != self.highest {
            self.reply = self.channel.seal(*b"RGA1", seq, u8::from(debit()))?;
            self.highest = seq;
        }
        Ok(self.reply)
    }
}

/// Single-device receive lease. Call poll in the normal network loop and deliver replies
/// from the engineered endpoint. All times are trusted monotonic milliseconds.
pub struct Receiver {
    channel: Channel,
    secret: [u8; 32],
    generation: u32,
    seq: u64,
    pending: Option<(u64, Packet)>,
    next_send: u64,
    deadline: u64,
    remaining: Cell<u32>,
    last: Cell<u64>,
    failed: Cell<bool>,
}
impl Receiver {
    /// Enroll with separate session and traffic keys.
    pub fn new(session: &[u8; 32], group: [u8; 16], generation: u32, secret: [u8; 32]) -> Self {
        Self {
            channel: Channel::new(session, group, generation, Sha256::digest(secret).into()),
            secret,
            generation,
            seq: 0,
            pending: None,
            next_send: 0,
            deadline: 0,
            remaining: Cell::new(0),
            last: Cell::new(0),
            failed: Cell::new(false),
        }
    }
    fn clock(&self, now: u64) -> Result<(), E> {
        if now < self.last.replace(now) {
            self.failed.set(true);
        }
        if self.failed.get() {
            Err(E::Key)
        } else {
            Ok(())
        }
    }
    /// Returns at most one request. Retry lost packets verbatim, renew with 32 attempts
    /// or 500 ms in reserve. A pending request never extends the existing grant.
    /// # Errors
    /// Clock regression or exhausted transaction numbers require new enrollment.
    pub fn poll(&mut self, now: u64) -> Result<Option<Packet>, E> {
        self.clock(now)?;
        if now < self.next_send
            || (self.remaining.get() > 32 && self.deadline.saturating_sub(now) > 500)
        {
            return Ok(None);
        }
        if self
            .pending
            .is_none_or(|(started, _)| now - started >= BLOCK_LIFETIME_MS)
        {
            self.seq = self.seq.checked_add(1).ok_or(E::Key)?;
            self.pending = Some((now, self.channel.seal(*b"RGQ1", self.seq, 1)?));
        }
        self.next_send = now.saturating_add(100);
        Ok(self.pending.map(|(_, p)| p))
    }
    /// Install a matching live decision once. A denial immediately withdraws remaining credit.
    /// # Errors
    /// Authentication, stale/duplicate response, clock or authority refusal.
    pub fn receive(&mut self, now: u64, packet: &Packet) -> Result<(), E> {
        self.clock(now)?;
        let (seq, value) = self.channel.open(*b"RGA1", packet)?;
        let (start, _) = self.pending.ok_or(E::Key)?;
        if seq != self.seq || now - start >= BLOCK_LIFETIME_MS {
            return Err(E::Key);
        }
        self.pending = None;
        self.remaining
            .set(if value == 1 { BLOCK_ATTEMPTS } else { 0 });
        self.deadline = start.saturating_add(BLOCK_LIFETIME_MS);
        if value == 1 { Ok(()) } else { Err(E::Key) }
    }
    /// Borrow the current receive-only provider. The clock is read at every use.
    /// # Errors
    /// Bad key, expired or exhausted block, or clock regression.
    pub fn verifier<'a>(
        &'a self,
        clock: impl Fn() -> u64 + 'a,
    ) -> Result<Gmac64Key<'a, impl Fn(KeyUse) -> Result<(), E> + 'a>, E> {
        Gmac64Key::new(self.generation, &self.secret, move |usage| {
            let now = clock();
            self.clock(now)?;
            if usage != KeyUse::Verify || self.remaining.get() == 0 || now >= self.deadline {
                return Err(E::Key);
            }
            self.remaining.set(self.remaining.get() - 1);
            Ok(())
        })
    }
}
