//! Experimental IEC 62351-6:2020 clause 8 authentication-only profile.
//! The buffer starts at the inner EtherType. MAC addresses, VLAN, FCS and
//! padding are external. Pin a separate key per stream and protocol. The
//! application owns key validity, trusted time, replay state and IV uniqueness.
//! A verified MAC alone does not establish freshness or validate the APDU.
use crate::{Encryption, Protection, SessionError as E, Signature, rustcrypto::RustCryptoKey};
use subtle::ConstantTimeEq;

#[cfg(all(feature = "host-l2", any(windows, unix)))]
pub mod durable;
mod schedule;
pub use schedule::{ClockSample, Grant, ManagedStream, ScheduleError};

const HEADER: usize = 10;
const MAX: usize = 1502;

/// Stream and key generation pinned by local configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stream {
    /// Inner GOOSE or Sampled Values EtherType.
    pub ether_type: u16,
    /// Expected Ethernet application identifier.
    pub app_id: u16,
    /// KDC time of current key in Unix seconds.
    pub current_key_time: u32,
}

/// Only returned after authentication against the configured stream and key.
#[derive(PartialEq, Eq)]
pub struct Authenticated<'a> {
    /// Original application bytes. Validate semantics and replay before delivery.
    pub apdu: &'a [u8],
    /// Signed seconds to the next key. Never changes local key policy.
    pub next_key_seconds: i32,
}

fn crc(data: &[u8]) -> [u8; 2] {
    let mut value = u16::MAX;
    for byte in data {
        value ^= u16::from(*byte);
        for _ in 0..8 {
            value = (value >> 1) ^ if value & 1 == 0 { 0 } else { 0x8408 };
        }
    }
    (!value).to_le_bytes()
}

fn minimal(mut bytes: &[u8]) -> &[u8] {
    while bytes.len() > 1
        && ((bytes[0] == 0 && bytes[1] < 128) || (bytes[0] == 255 && bytes[1] >= 128))
    {
        bytes = &bytes[1..];
    }
    bytes
}

// All supported extension fields and their enclosing sequences fit short BER lengths.
fn field(buf: &mut [u8], at: &mut usize, tag: u8, value: &[u8]) -> Result<(), E> {
    let end = *at + 2 + value.len();
    let dst = buf.get_mut(*at..end).ok_or(E::Capacity)?;
    dst[0] = tag;
    dst[1] = u8::try_from(value.len()).map_err(|_| E::Limit)?;
    dst[2..].copy_from_slice(value);
    *at = end;
    Ok(())
}

fn read<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8], E> {
    let [kind, len, rest @ ..] = *input else {
        return Err(E::Format);
    };
    if *kind != tag || *len >= 128 {
        return Err(E::Format);
    }
    let (value, tail) = rest.split_at_checked(usize::from(*len)).ok_or(E::Format)?;
    *input = tail;
    Ok(value)
}

fn policy(key: &RustCryptoKey<'_>) -> Result<(usize, bool), E> {
    let profile = key.profile();
    if profile.encryption != Encryption::None {
        return Err(E::Unsupported);
    }
    match profile.signature {
        Signature::HmacSha256_128 | Signature::HmacSha256_256 => {
            if key.key_octets() != 32 {
                return Err(E::Key);
            }
            Ok((profile.signature.len(), false))
        }
        Signature::AesGmac128 => Ok((16, true)),
        _ => Err(E::Unsupported),
    }
}

impl Stream {
    fn check(self, apdu: &[u8]) -> Result<(), E> {
        match (self.ether_type, apdu.first()) {
            (0x88b8, Some(0x61)) | (0x88ba, Some(0x60)) => Ok(()),
            _ => Err(E::Kind),
        }
    }

    /// Write one extended PDU. Supply a fresh, unique 16-byte CSPRNG IV for
    /// each GMAC operation under this key. HMAC takes None. Use only the returned prefix.
    /// # Errors
    /// Unsupported profile, invalid IV, APDU kind, size, capacity or cryptographic failure.
    pub fn protect(
        &self,
        key: &RustCryptoKey<'_>,
        next: i32,
        iv: Option<&[u8; 16]>,
        apdu: &[u8],
        output: &mut [u8],
    ) -> Result<usize, E> {
        let (size, gmac) = policy(key)?;
        if gmac != iv.is_some() {
            return Err(E::Nonce);
        }
        self.check(apdu)?;
        let mut ext = [0u8; 64];
        let mut at = 4;
        field(&mut ext, &mut at, 0x80, &[1])?;
        field(
            &mut ext,
            &mut at,
            0x81,
            minimal(&i64::from(self.current_key_time).to_be_bytes()),
        )?;
        field(&mut ext, &mut at, 0x82, minimal(&next.to_be_bytes()))?;
        if let Some(value) = iv {
            field(&mut ext, &mut at, 0x83, value)?;
        }
        field(&mut ext, &mut at, 0x84, &key.key_id().to_be_bytes())?;
        let length = at + 2 + size;
        ext[..4].copy_from_slice(&[
            0xa0,
            u8::try_from(length - 2).map_err(|_| E::Limit)?,
            0xa4,
            u8::try_from(at - 4).map_err(|_| E::Limit)?,
        ]);
        if apdu.len() > MAX - HEADER - length {
            return Err(E::Limit);
        }
        let base = HEADER + apdu.len();
        let total = base + length;
        let dst = output.get_mut(..total).ok_or(E::Capacity)?;
        dst[..2].copy_from_slice(&self.ether_type.to_be_bytes());
        dst[2..4].copy_from_slice(&self.app_id.to_be_bytes());
        dst[4..6].copy_from_slice(&u16::try_from(base - 2).map_err(|_| E::Limit)?.to_be_bytes());
        dst[6..8].copy_from_slice(&u16::try_from(length).map_err(|_| E::Limit)?.to_be_bytes());
        let check = crc(&dst[..8]);
        dst[8..10].copy_from_slice(&check);
        dst[HEADER..base].copy_from_slice(apdu);
        dst[base..base + at].copy_from_slice(&ext[..at]);
        let (body, mac) = dst.split_at_mut(base + at);
        mac[0] = 0x85;
        mac[1] = u8::try_from(size).map_err(|_| E::Limit)?;
        if let Some(nonce) = iv {
            mac[2..].copy_from_slice(&key.gmac_iv16(nonce, body)?);
        } else {
            key.sign(body, &mut mac[2..])?;
        }
        Ok(total)
    }

    /// Authenticate a complete PDU against pinned local configuration.
    /// # Errors
    /// Rejects unsigned messages, unexpected extension fields, wrong key generation,
    /// truncation, noncanonical lengths, trailing data and incorrect tags.
    pub fn verify<'a>(
        &self,
        key: &RustCryptoKey<'_>,
        packet: &'a [u8],
    ) -> Result<Authenticated<'a>, E> {
        let (size, gmac) = policy(key)?;
        if !(HEADER..=MAX).contains(&packet.len()) {
            return Err(E::Limit);
        }
        let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
        let base = 2 + usize::from(word(4));
        if word(0) != self.ether_type
            || word(2) != self.app_id
            || base < HEADER
            || base + usize::from(word(6)) != packet.len()
            || packet[8..10] != crc(&packet[..8])
        {
            return Err(E::Format);
        }
        let mut trailer = &packet[base..];
        let mut ext = read(&mut trailer, 0xa0)?;
        let mut auth = read(&mut ext, 0xa4)?;
        let mac = read(&mut ext, 0x85)?;
        if !trailer.is_empty() || !ext.is_empty() || mac.len() != size {
            return Err(E::Format);
        }
        if read(&mut auth, 0x80)? != [1] {
            return Err(E::Version);
        }
        if read(&mut auth, 0x81)? != minimal(&i64::from(self.current_key_time).to_be_bytes()) {
            return Err(E::Key);
        }
        let next = read(&mut auth, 0x82)?;
        if !(1..=4).contains(&next.len()) || minimal(next) != next {
            return Err(E::Format);
        }
        let mut time = [if next[0] < 128 { 0 } else { 255 }; 4];
        time[4 - next.len()..].copy_from_slice(next);
        let iv = if gmac {
            Some(read(&mut auth, 0x83)?.try_into().map_err(|_| E::Nonce)?)
        } else {
            None
        };
        if read(&mut auth, 0x84)? != key.key_id().to_be_bytes() || !auth.is_empty() {
            return Err(E::Key);
        }
        let body = &packet[..packet.len() - size - 2];
        if let Some(nonce) = iv {
            let expected = key.gmac_iv16(nonce, body)?;
            if !bool::from(expected.as_slice().ct_eq(mac)) {
                return Err(E::Authentication);
            }
        } else {
            key.verify(body, mac)?;
        }
        let apdu = &packet[HEADER..base];
        self.check(apdu)?;
        Ok(Authenticated {
            apdu,
            next_key_seconds: i32::from_be_bytes(time),
        })
    }
}
