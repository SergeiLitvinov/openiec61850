//! Explicit unpadded V2 GMAC profiles observed with cB-Sigma f121ba3.
//! Stateless codec: callers own source admission, replay tracking and IV allocation.
use super::{
    DecodedSession, E, Payload, PayloadLengthEncoding, Payloads, Protection, SessionHeader,
    SessionLimits, SessionMessage, inspect_payloads, kind, payload_length, u16_at, u32_at,
};
use crate::gmac64::{Gmac64Key, KeyUse};
use crate::rustcrypto::RustCryptoKey;
use subtle::ConstantTimeEq;

pub mod tunnel;

const PAYLOAD: usize = 47;

/// Verify a datagram before returning borrowed application payloads.
/// # Errors
/// Invalid framing, limits, key, quota, or tag.
pub fn decode<'a>(
    packet: &'a [u8],
    key: &Gmac64Key<'_, impl Fn(KeyUse) -> Result<(), E>>,
    limits: SessionLimits,
) -> Result<DecodedSession<'a>, E> {
    decode_checked(packet, key.key_id(), limits, |iv, bytes| {
        key.tag_iv16(KeyUse::Verify, iv, bytes)
    })
}

/// Authenticate an unpadded V2 packet with a 16-byte IV and full GMAC tag.
/// Configure the provider for authentication-only AES-GMAC-128.
/// # Errors
/// Invalid framing, policy, limits, key or authentication tag.
pub fn decode_gmac128<'a>(
    packet: &'a [u8],
    key: &RustCryptoKey<'_>,
    limits: SessionLimits,
) -> Result<DecodedSession<'a>, E> {
    decode_checked(packet, key.key_id(), limits, |iv, bytes| {
        key.gmac_iv16(iv, bytes)
    })
}

fn decode_checked<const N: usize>(
    packet: &[u8],
    key_id: u32,
    limits: SessionLimits,
    authenticate: impl FnOnce(&[u8; 16], &[u8]) -> Result<[u8; N], E>,
) -> Result<DecodedSession<'_>, E> {
    let (header, bytes) = verify_body(packet, key_id, limits, authenticate)?;
    let encoding = PayloadLengthEncoding::ApduOnly;
    let remaining = inspect_payloads(bytes, header, limits, encoding)?;
    Ok(DecodedSession {
        header,
        payloads: Payloads {
            bytes,
            remaining,
            encoding,
        },
    })
}

fn verify_body<const N: usize>(
    packet: &[u8],
    key_id: u32,
    limits: SessionLimits,
    authenticate: impl FnOnce(&[u8; 16], &[u8]) -> Result<[u8; N], E>,
) -> Result<(SessionHeader, &[u8]), E> {
    if packet.len() > limits.max_datagram_bytes.min(65507) {
        return Err(E::Limit);
    }
    if packet.len() < PAYLOAD + 2 + N
        || packet[..2] != [1, 0x40]
        || packet[3..6] != [0x27, 0x80, 0x25]
        || packet[14..16] != [0, 2]
        || packet[26] != 16
    {
        return Err(E::Format);
    }
    let end = packet.len() - (2 + N);
    if u32_at(packet, 6)? as usize != packet.len() - 10
        || u32_at(packet, 43)? as usize != end - PAYLOAD
        || packet[end..end + 2] != [0x85, u8::try_from(N).map_err(|_| E::Limit)?]
    {
        return Err(E::Format);
    }
    let header = SessionHeader {
        kind: kind(packet[2], false)?,
        key_id: u32_at(packet, 22)?,
        sequence: u32_at(packet, 10)?,
        time_of_next_key: u32_at(packet, 16)?,
        time_to_next_key: u16_at(packet, 20)?,
    };
    if header.key_id != key_id {
        return Err(E::Key);
    }
    let tag = authenticate(
        packet[27..43].try_into().map_err(|_| E::Nonce)?,
        &packet[2..end],
    )?;
    if !bool::from(tag.as_slice().ct_eq(&packet[end + 2..])) {
        return Err(E::Authentication);
    }
    Ok((header, &packet[PAYLOAD..end]))
}

/// Encode using a caller-issued IV unique across all senders and restarts for this key.
/// Use dedicated key material for this wire profile. Output is published only on success.
/// # Errors
/// Invalid shape, key, quota or insufficient caller memory.
pub fn encode(
    header: SessionHeader,
    payloads: &[Payload<'_>],
    iv: &[u8; 16],
    key: &Gmac64Key<'_, impl Fn(KeyUse) -> Result<(), E>>,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<usize, E> {
    encode_checked(
        header,
        payloads,
        iv,
        key.key_id(),
        limits,
        scratch,
        output,
        |iv, bytes| key.tag_iv16(KeyUse::Sign, iv, bytes),
    )
}

/// Publish a full-tag V2 datagram with a caller-issued unique 16-byte IV.
/// # Errors
/// Invalid shape, key policy, quota or insufficient caller memory.
pub fn encode_gmac128(
    header: SessionHeader,
    payloads: &[Payload<'_>],
    iv: &[u8; 16],
    key: &RustCryptoKey<'_>,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<usize, E> {
    encode_checked(
        header,
        payloads,
        iv,
        key.key_id(),
        limits,
        scratch,
        output,
        |iv, bytes| key.gmac_iv16(iv, bytes),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Both public wire profiles share the same bounded encoding path"
)]
fn encode_checked<const N: usize>(
    header: SessionHeader,
    payloads: &[Payload<'_>],
    iv: &[u8; 16],
    key_id: u32,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
    authenticate: impl FnOnce(&[u8; 16], &[u8]) -> Result<[u8; N], E>,
) -> Result<usize, E> {
    if header.key_id != key_id {
        return Err(E::Key);
    }
    let size = payload_length(
        SessionMessage {
            header,
            payloads,
            nonce: None,
        },
        limits,
    )?;
    publish_body(
        header,
        iv,
        size,
        limits,
        scratch,
        output,
        |b| {
            let mut pos = 0;
            for p in payloads {
                b[pos] = p.kind.payload_byte();
                b[pos + 1] = u8::from(p.simulation);
                b[pos + 2..pos + 4].copy_from_slice(&p.app_id.to_be_bytes());
                b[pos + 4..pos + 6].copy_from_slice(
                    &u16::try_from(p.apdu.len())
                        .map_err(|_| E::Limit)?
                        .to_be_bytes(),
                );
                pos += 6;
                b[pos..pos + p.apdu.len()].copy_from_slice(p.apdu);
                pos += p.apdu.len();
            }
            Ok(())
        },
        authenticate,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Explicit caller storage and authentication provider"
)]
fn publish_body<const N: usize>(
    header: SessionHeader,
    iv: &[u8; 16],
    size: usize,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
    write: impl FnOnce(&mut [u8]) -> Result<(), E>,
    authenticate: impl FnOnce(&[u8; 16], &[u8]) -> Result<[u8; N], E>,
) -> Result<usize, E> {
    let len = size.checked_add(PAYLOAD + 2 + N).ok_or(E::Limit)?;
    if len > limits.max_datagram_bytes.min(65507) {
        return Err(E::Limit);
    }
    if len > scratch.len().min(output.len()) {
        return Err(E::Capacity);
    }
    let b = &mut scratch[..len];
    b[..6].copy_from_slice(&[1, 0x40, header.kind.session_byte(), 0x27, 0x80, 0x25]);
    b[6..10].copy_from_slice(&u32::try_from(len - 10).map_err(|_| E::Limit)?.to_be_bytes());
    b[10..14].copy_from_slice(&header.sequence.to_be_bytes());
    b[14..16].copy_from_slice(&[0, 2]);
    b[16..20].copy_from_slice(&header.time_of_next_key.to_be_bytes());
    b[20..22].copy_from_slice(&header.time_to_next_key.to_be_bytes());
    b[22..26].copy_from_slice(&header.key_id.to_be_bytes());
    b[26] = 16;
    b[27..43].copy_from_slice(iv);
    b[43..47].copy_from_slice(&u32::try_from(size).map_err(|_| E::Limit)?.to_be_bytes());
    let pos = PAYLOAD + size;
    write(&mut b[PAYLOAD..pos])?;
    let tag = authenticate(iv, &b[2..pos])?;
    b[pos..pos + 2].copy_from_slice(&[0x85, u8::try_from(N).map_err(|_| E::Limit)?]);
    b[pos + 2..].copy_from_slice(&tag);
    output[..len].copy_from_slice(b);
    Ok(len)
}
