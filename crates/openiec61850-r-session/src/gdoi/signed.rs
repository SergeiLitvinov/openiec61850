//! AES-256-CBC / ECDSA-P256-SHA256 receive profile for an enrolled group.
use super::{PushEnvelope, RekeySequence};
use aes_gcm::aes::{
    Aes256,
    cipher::{BlockDecrypt, KeyInit},
};
use p256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// One immediately active HMAC-SHA256-128 TEK selected by enrolled group and SPI.
pub struct TrafficKey {
    /// Integrity key for the selected SPI.
    pub key: [u8; 32],
    /// Remaining signed lifetime in seconds.
    pub lifetime: u32,
}

impl Drop for TrafficKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Uniform refusal for malformed, unauthenticated, stale or unsupported updates.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused;

/// Credential material and replay floor for one independently provisioned Rekey SA.
pub struct PushReceiver {
    sequence: RekeySequence,
    kek: [u8; 32],
    iv: [u8; 16],
    signer: VerifyingKey,
}

impl Drop for PushReceiver {
    fn drop(&mut self) {
        self.kek.zeroize();
    }
}

impl PushReceiver {
    /// Install the KEK, IV, sequence floor and pinned SEC1 center public key from trusted enrollment.
    /// # Errors
    /// Rejects an invalid P-256 public key.
    pub fn new(
        spi: [u8; 16],
        kek: [u8; 32],
        iv: [u8; 16],
        floor: u32,
        public_key: &[u8],
    ) -> Result<Self, Refused> {
        Ok(Self {
            sequence: RekeySequence::from_authenticated_pull(spi, floor),
            kek,
            iv,
            signer: VerifyingKey::from_sec1_bytes(public_key).map_err(|_| Refused)?,
        })
    }
    /// Open one PUSH for an expected TEK SPI and exact OID-specific group selector.
    /// Uses caller scratch for plaintext, wiping it before return. Only a verified,
    /// policy-matched update advances the sequence floor.
    /// # Errors
    /// Refuses invalid signatures, stale updates, insufficient scratch and unsupported policies.
    pub fn open(
        &mut self,
        packet: &[u8],
        group: &[u8],
        spi: u32,
        scratch: &mut [u8],
    ) -> Result<TrafficKey, Refused> {
        let envelope = PushEnvelope::parse(packet).map_err(|_| Refused)?;
        self.sequence
            .check_spi(envelope.rekey_spi())
            .map_err(|_| Refused)?;
        let cipher = envelope.ciphertext();
        if cipher.len() % 16 != 0 || envelope.first_payload() != 18 {
            return Err(Refused);
        }
        let plain = scratch.get_mut(..cipher.len()).ok_or(Refused)?;
        plain.copy_from_slice(cipher);
        let aes = Aes256::new((&self.kek).into());
        let mut prev = self.iv;
        for block in plain.as_chunks_mut::<16>().0 {
            let next = *block;
            aes.decrypt_block((&mut *block).into());
            for (byte, mask) in block.iter_mut().zip(prev) {
                *byte ^= mask;
            }
            prev = next;
        }
        let result = self.verify(&packet[..28], plain, group, spi);
        plain.zeroize();
        let (seq, key) = result?;
        self.sequence
            .accept_authenticated_push(envelope.rekey_spi(), seq)
            .map_err(|_| Refused)?;
        Ok(key)
    }
    fn verify(
        &self,
        hdr: &[u8],
        plain: &[u8],
        group: &[u8],
        spi: u32,
    ) -> Result<(u32, TrafficKey), Refused> {
        let pad = usize::from(*plain.last().ok_or(Refused)?);
        if !(1..=16).contains(&pad)
            || !plain[plain.len() - pad..]
                .iter()
                .all(|&b| usize::from(b) == pad)
        {
            return Err(Refused);
        }
        let payloads = &plain[..plain.len() - pad];
        let mut rest = payloads;
        let (next, seq) = payload(&mut rest)?;
        if next != 1 {
            return Err(Refused);
        }
        let sequence = u32::from_be_bytes(seq.try_into().map_err(|_| Refused)?);
        let (next, sa) = payload(&mut rest)?;
        if next != 17 {
            return Err(Refused);
        }
        let (next, kd) = payload(&mut rest)?;
        if next != 9 {
            return Err(Refused);
        }
        let prefix = payloads.len() - rest.len();
        let (next, sig) = payload(&mut rest)?;
        if next != 0 || !rest.is_empty() {
            return Err(Refused);
        }
        let digest = Sha256::new()
            .chain_update(b"rekey")
            .chain_update(hdr)
            .chain_update(&payloads[..prefix]);
        self.signer
            .verify_prehash(
                &digest.finalize(),
                &Signature::from_slice(sig).map_err(|_| Refused)?,
            )
            .map_err(|_| Refused)?;
        let lifetime = active_policy(sa, group, spi)?;
        Ok((
            sequence,
            TrafficKey {
                lifetime,
                key: integrity_key(kd, spi)?,
            },
        ))
    }
}

fn payload<'a>(rest: &mut &'a [u8]) -> Result<(u8, &'a [u8]), Refused> {
    let hdr = rest.get(..4).ok_or(Refused)?;
    if hdr[1] != 0 {
        return Err(Refused);
    }
    let n = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    let body = rest.get(4..n).ok_or(Refused)?;
    *rest = &rest[n..];
    Ok((hdr[0], body))
}

pub(super) fn active_policy(sa: &[u8], group: &[u8], spi: u32) -> Result<u32, Refused> {
    let hdr = sa.get(..12).ok_or(Refused)?;
    if hdr[..9] != [0, 0, 0, 2, 0, 0, 0, 0, 0] || hdr[10..] != [0, 0] {
        return Err(Refused);
    }
    let mut rest = &sa[12..];
    let mut kind = hdr[9];
    let mut found = None;
    while kind != 0 {
        let (next, body) = payload(&mut rest)?;
        if kind == 16 {
            let fields = body
                .strip_prefix(&[3])
                .and_then(|b| b.strip_prefix(group))
                .ok_or(Refused)?;
            if fields.len() != 24
                || fields[4..8] != [0, 2, 0, 1]
                || fields[12..16] != [0, 1, 0, 4]
                || fields[20..22] != [0x80, 2]
                || fields[22] != 0
                || fields[23] > 100
            {
                return Err(Refused);
            }
            if fields[..4] == spi.to_be_bytes() {
                let lifetime = u32::from_be_bytes(fields[8..12].try_into().map_err(|_| Refused)?);
                if fields[16..20] != [0; 4] || lifetime == 0 || found.replace(lifetime).is_some() {
                    return Err(Refused);
                }
            }
        } else if kind != 15 {
            return Err(Refused);
        }
        kind = next;
    }
    if !rest.is_empty() {
        return Err(Refused);
    }
    found.ok_or(Refused)
}

pub(super) fn integrity_key(kd: &[u8], spi: u32) -> Result<[u8; 32], Refused> {
    let hdr = kd.get(..4).ok_or(Refused)?;
    if hdr[2..] != [0, 0] {
        return Err(Refused);
    }
    let mut rest = &kd[4..];
    let mut key = None;
    for _ in 0..u16::from_be_bytes([hdr[0], hdr[1]]) {
        let (kind, body) = payload(&mut rest)?;
        if kind == 1 {
            if body.len() != 41 || body[0] != 4 || body[5..9] != [0, 2, 0, 32] {
                return Err(Refused);
            }
            if body[1..5] == spi.to_be_bytes() && key.replace(&body[9..]).is_some() {
                return Err(Refused);
            }
        } else if kind != 2 {
            return Err(Refused);
        }
    }
    if !rest.is_empty() {
        return Err(Refused);
    }
    key.ok_or(Refused)?.try_into().map_err(|_| Refused)
}
