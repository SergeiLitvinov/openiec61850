//! Strict explicitly selected version-1/version-2 framing. Whole output publication follows crypto admission.
#[cfg(feature = "rustcrypto")]
pub mod iv16;
pub mod unsecured_v2;
use crate::{
    Encryption, PayloadLengthEncoding, Protection, SecurityProfile, SessionError as E,
    SessionHeader, SessionKind, SessionLimits, SessionVersion, SessionWireProfile, Signature,
};

/// One borrowed APDU, retaining the exact caller application identity.
/// Debug redacts process APDU bytes; explicit access to apdu retains the original view.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Payload<'a> {
    /// GOOSE or sampled values; must agree with the enclosing session kind.
    pub kind: SessionKind,
    /// Explicit simulation indication.
    pub simulation: bool,
    /// Complete unsigned application identifier.
    pub app_id: u16,
    /// Existing APDU codec bytes, without Ethernet/application headers.
    pub apdu: &'a [u8],
}
impl core::fmt::Debug for Payload<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Payload")
            .field("kind", &self.kind)
            .field("simulation", &self.simulation)
            .field("apdu", &"[REDACTED]")
            .finish()
    }
}
/// Borrowed inputs for a single complete datagram.
#[derive(Clone, Copy)]
pub struct SessionMessage<'a> {
    /// Common session metadata; version is a separate local policy.
    pub header: SessionHeader,
    /// Ordered, nonempty APDU elements.
    pub payloads: &'a [Payload<'a>],
    /// Exactly twelve unique bytes for AES-GCM or GMAC; absent otherwise.
    /// Stateless callers must ensure uniqueness per key, including failed preparations.
    pub nonce: Option<&'a [u8; 12]>,
}
fn payload_length(message: SessionMessage<'_>, limits: SessionLimits) -> Result<usize, E> {
    if message.payloads.is_empty() || message.payloads.len() > limits.max_payloads {
        return Err(E::Limit);
    }
    let mut length = 0usize;
    for payload in message.payloads {
        if payload.kind != message.header.kind {
            return Err(E::Kind);
        }
        if payload.apdu.is_empty()
            || payload.apdu.len() > limits.max_apdu_bytes
            || payload.apdu.len() > 65533
        {
            return Err(E::Limit);
        }
        length = length
            .checked_add(6)
            .and_then(|n| n.checked_add(payload.apdu.len()))
            .ok_or(E::Limit)?;
    }
    Ok(length)
}
fn frame_length(
    payload: usize,
    profile: SecurityProfile,
    limits: SessionLimits,
    version: SessionVersion,
) -> Result<usize, E> {
    version.validate_security(profile)?;
    let length = version
        .header_bytes()
        .checked_add(payload)
        .and_then(|n| {
            n.checked_add(
                12 * usize::from(profile.needs_nonce()) + 18 * usize::from(profile.encrypted()),
            )
        })
        .and_then(|n| {
            n.checked_add(if profile.signature.len() == 0 {
                0
            } else {
                2 + profile.signature.len()
            })
        })
        .ok_or(E::Limit)?;
    if length > limits.max_datagram_bytes || length > 65507 {
        return Err(E::Limit);
    }
    Ok(length)
}
/// Validate complete input/nonce/resource shape and measure the protected datagram.
/// This performs no cryptography and is not authentication or APDU semantic validation.
/// # Errors
/// Inconsistent payload kinds, empty/oversized data, quota, overflow or nonce shape.
pub fn measure(
    message: SessionMessage<'_>,
    profile: SecurityProfile,
    limits: SessionLimits,
) -> Result<usize, E> {
    measure_with_version(message, profile, SessionVersion::V2, limits)
}
/// Measure one locally selected version before crypto or sequence consumption.
/// # Errors
/// Existing shape/nonce/resource refusal or version-1 encryption.
pub fn measure_with_version(
    message: SessionMessage<'_>,
    profile: SecurityProfile,
    version: SessionVersion,
    limits: SessionLimits,
) -> Result<usize, E> {
    measure_shape(message, profile, version, limits).map(|(_, length)| length)
}

fn measure_shape(
    message: SessionMessage<'_>,
    profile: SecurityProfile,
    version: SessionVersion,
    limits: SessionLimits,
) -> Result<(usize, usize), E> {
    version.validate_security(profile)?;
    if profile.needs_nonce() != message.nonce.is_some() {
        return Err(E::Nonce);
    }
    let payload = payload_length(message, limits)?;
    Ok((payload, frame_length(payload, profile, limits, version)?))
}
/// Encode in caller scratch, protect, then publish the whole packet into output.
/// Every error preserves all output bytes. Provider refusal clears the staged scratch
/// region. No implicit entropy,
/// key lookup, clock, retry or APDU semantic acceptance occurs. Borrowing forbids aliasing.
/// # Errors
/// Input/key/nonce/quota/storage or provider refusal.
pub fn encode_into(
    message: SessionMessage<'_>,
    protection: &(impl Protection + ?Sized),
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<usize, E> {
    encode_into_with_encoding(
        message,
        protection,
        PayloadLengthEncoding::ApduPlusTwo,
        limits,
        scratch,
        output,
    )
}
/// Encode with an explicitly engineered element-length interpretation. The default
/// `encode_into` uses the observed publisher's plus-two profile; use `ApduOnly` for
/// the pinned receiver. Profile selection precedes authentication/encryption, so
/// the exact emitted length field is protected with the rest of the packet.
/// # Errors
/// The same whole preflight, storage, key and provider refusals as `encode_into`.
pub fn encode_into_with_encoding(
    message: SessionMessage<'_>,
    protection: &(impl Protection + ?Sized),
    encoding: PayloadLengthEncoding,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<usize, E> {
    encode_into_with_profile(
        message,
        protection,
        SessionWireProfile {
            payload_length: encoding,
            ..SessionWireProfile::DEFAULT
        },
        limits,
        scratch,
        output,
    )
}
/// Encode with explicit wire interpretations before applying protection. Actual MAC
/// length comes from key policy; a legacy declaration never truncates the tag.
/// # Errors
/// Complete shape, storage, key, quota or provider refusal. Output stays unchanged.
pub fn encode_into_with_profile(
    message: SessionMessage<'_>,
    protection: &(impl Protection + ?Sized),
    wire: SessionWireProfile,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<usize, E> {
    encode_into_with_version(
        message,
        protection,
        wire,
        SessionVersion::V2,
        limits,
        scratch,
        output,
    )
}
/// Encode one fixed local version through the same complete admission/protection/publication path.
/// V1 carries exact algorithm IDs and forbids encryption; version selection never comes from input.
/// # Errors
/// Existing frame/provider refusal or unsupported version/security; output is unchanged.
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit version, provider, immutable profile and disjoint caller buffers"
)]
pub fn encode_into_with_version(
    message: SessionMessage<'_>,
    protection: &(impl Protection + ?Sized),
    wire: SessionWireProfile,
    version: SessionVersion,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<usize, E> {
    EncodingPlan::new(
        message,
        protection.profile(),
        protection.key_id(),
        version,
        limits,
        scratch,
        output,
    )?
    .encode(protection, wire)
}

pub(crate) struct EncodingPlan<'a, 'buffer> {
    message: SessionMessage<'a>,
    profile: SecurityProfile,
    version: SessionVersion,
    payload: usize,
    scratch: &'buffer mut [u8],
    output: &'buffer mut [u8],
}
impl<'a, 'buffer> EncodingPlan<'a, 'buffer> {
    pub(crate) fn new(
        message: SessionMessage<'a>,
        profile: SecurityProfile,
        key_id: u32,
        version: SessionVersion,
        limits: SessionLimits,
        scratch: &'buffer mut [u8],
        output: &'buffer mut [u8],
    ) -> Result<Self, E> {
        let (payload, length) = measure_shape(message, profile, version, limits)?;
        if message.header.key_id != key_id {
            return Err(E::Key);
        }
        if scratch.len().min(output.len()) < length {
            return Err(E::Capacity);
        }
        Ok(Self {
            message,
            profile,
            version,
            payload,
            scratch: &mut scratch[..length],
            output: &mut output[..length],
        })
    }

    pub(crate) fn encode(
        self,
        protection: &(impl Protection + ?Sized),
        wire: SessionWireProfile,
    ) -> Result<usize, E> {
        let Self {
            message,
            profile,
            version,
            payload,
            scratch: bytes,
            output,
        } = self;
        let length = bytes.len();
        let encoding = wire.payload_length;
        let nonce_length = usize::from(profile.needs_nonce()) * 12;
        let start = version.header_bytes() + nonce_length;
        let end = start + payload;
        bytes[..6].copy_from_slice(&[
            1,
            0x40,
            message.header.kind.session_byte(),
            0x18,
            0x80,
            0x12,
        ]);
        bytes[6..10].copy_from_slice(
            &u32::try_from(payload + 20)
                .map_err(|_| E::Limit)?
                .to_be_bytes(),
        );
        bytes[10..14].copy_from_slice(&message.header.sequence.to_be_bytes());
        bytes[14..16].copy_from_slice(&version.number().to_be_bytes());
        bytes[16..20].copy_from_slice(&message.header.time_of_next_key.to_be_bytes());
        bytes[20..22].copy_from_slice(&message.header.time_to_next_key.to_be_bytes());
        let key_start = version.key_offset();
        bytes[key_start..key_start + 4].copy_from_slice(&message.header.key_id.to_be_bytes());
        match version {
            SessionVersion::V1 => {
                bytes[22] = 0;
                bytes[23] = profile.signature.wire_id();
            }
            SessionVersion::V2 => {
                bytes[26] = u8::try_from(nonce_length).map_err(|_| E::Nonce)?;
            }
        }
        if let Some(nonce) = message.nonce {
            bytes[27..39].copy_from_slice(nonce);
        }
        bytes[start - 4..start]
            .copy_from_slice(&u32::try_from(payload).map_err(|_| E::Limit)?.to_be_bytes());
        let mut cursor = start;
        for element in message.payloads {
            bytes[cursor] = element.kind.payload_byte();
            bytes[cursor + 1] = u8::from(element.simulation);
            bytes[cursor + 2..cursor + 4].copy_from_slice(&element.app_id.to_be_bytes());
            bytes[cursor + 4..cursor + 6].copy_from_slice(
                &u16::try_from(element.apdu.len() + encoding.extra())
                    .map_err(|_| E::Limit)?
                    .to_be_bytes(),
            );
            bytes[cursor + 6..cursor + 6 + element.apdu.len()].copy_from_slice(element.apdu);
            cursor += 6 + element.apdu.len();
        }
        let signature = profile.signature.len();
        if signature != 0 {
            let (authenticated, trailer) = bytes.split_at_mut(cursor);
            trailer[..2].copy_from_slice(&[
                0x85,
                u8::try_from(wire.signature_declaration(profile.signature))
                    .map_err(|_| E::Limit)?,
            ]);
            let tag = &mut trailer[2..2 + signature];
            let result = sign_payload(profile, protection, message.nonce, authenticated, tag);
            if let Err(error) = result {
                bytes.fill(0);
                return Err(error);
            }
            cursor += 2 + signature;
        }
        if profile.encrypted() {
            let nonce = message.nonce.ok_or(E::Nonce)?;
            let signed_length = cursor - start;
            let (aad, rest) = bytes.split_at_mut(start);
            let tag = match protection.seal(nonce, aad, &mut rest[..signed_length]) {
                Ok(tag) => tag,
                Err(error) => {
                    bytes.fill(0);
                    return Err(error);
                }
            };
            bytes[cursor..cursor + 2].copy_from_slice(&[0x85, 16]);
            bytes[cursor + 2..cursor + 18].copy_from_slice(&tag);
        }
        debug_assert_eq!(
            end + usize::from(profile.encrypted()) * 18
                + if signature == 0 { 0 } else { 2 + signature },
            length
        );
        output.copy_from_slice(bytes);
        Ok(length)
    }
}
fn sign_payload(
    profile: SecurityProfile,
    protection: &(impl Protection + ?Sized),
    nonce: Option<&[u8; 12]>,
    authenticated: &[u8],
    tag: &mut [u8],
) -> Result<(), E> {
    if matches!(
        profile.signature,
        crate::Signature::AesGmac64 | crate::Signature::AesGmac128
    ) {
        protection
            .gmac(nonce.ok_or(E::Nonce)?, authenticated)
            .map(|full| tag.copy_from_slice(&full[..tag.len()]))
    } else {
        protection.sign(authenticated, tag)
    }
}
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, E> {
    Ok(u32::from_be_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(E::Format)?
            .try_into()
            .map_err(|_| E::Format)?,
    ))
}
fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, E> {
    Ok(u16::from_be_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or(E::Format)?
            .try_into()
            .map_err(|_| E::Format)?,
    ))
}
fn kind(byte: u8, payload: bool) -> Result<SessionKind, E> {
    match (byte, payload) {
        (0xa0, false) | (0x80, true) => Ok(SessionKind::Tunneled),
        (0xa3, false) | (0x83, true) => Ok(SessionKind::Management),
        (0xa1, false) | (0x81, true) => Ok(SessionKind::Goose),
        (0xa2, false) | (0x82, true) => Ok(SessionKind::SampledValues),
        _ => Err(E::Kind),
    }
}
fn inspect_payloads(
    mut bytes: &[u8],
    header: SessionHeader,
    limits: SessionLimits,
    encoding: PayloadLengthEncoding,
) -> Result<usize, E> {
    let mut count = 0;
    while !bytes.is_empty() {
        if bytes.len() < 6 {
            return Err(E::Format);
        }
        if kind(bytes[0], true)? != header.kind {
            return Err(E::Kind);
        }
        if bytes[1] > 1 {
            return Err(E::Format);
        }
        let length = usize::from(u16_at(bytes, 4)?)
            .checked_sub(encoding.extra())
            .ok_or(E::Format)?;
        if length == 0 || length > limits.max_apdu_bytes {
            return Err(E::Limit);
        }
        bytes = bytes.get(6 + length..).ok_or(E::Format)?;
        count += 1;
        if count > limits.max_payloads {
            return Err(E::Limit);
        }
    }
    if count == 0 {
        return Err(E::Limit);
    }
    Ok(count)
}
/// Fully authenticated/validated session views borrowing only caller workspace.
/// Protection depends on the explicitly selected provider; `Unprotected` provides none.
#[derive(Clone, Debug)]
pub struct DecodedSession<'a> {
    /// Complete checked header under the locally selected wire version.
    pub header: SessionHeader,
    /// Fully validated ordered element iterator.
    pub payloads: Payloads<'a>,
}
/// Exact-size iterator created only after the entire packet passes admission.
/// Debug reports remaining count/encoding, never the retained plaintext.
#[derive(Clone)]
pub struct Payloads<'a> {
    bytes: &'a [u8],
    remaining: usize,
    encoding: PayloadLengthEncoding,
}
impl core::fmt::Debug for Payloads<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Payloads")
            .field("remaining", &self.remaining)
            .field("encoding", &self.encoding)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for Payloads<'a> {
    type Item = Payload<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let length =
            usize::from(u16::from_be_bytes([self.bytes[4], self.bytes[5]])) - self.encoding.extra();
        let element = Payload {
            kind: kind(self.bytes[0], true).expect("validated payload kind"),
            simulation: self.bytes[1] != 0,
            app_id: u16::from_be_bytes([self.bytes[2], self.bytes[3]]),
            apdu: &self.bytes[6..6 + length],
        };
        self.bytes = &self.bytes[6 + length..];
        self.remaining -= 1;
        Some(element)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for Payloads<'_> {}
impl core::iter::FusedIterator for Payloads<'_> {}
/// Check exact framing/key/profile, authenticate/decrypt GCM, verify any inner HMAC,
/// and validate every element before exposing a view. Algorithms cannot weaken local policy.
/// If decoding fails after copying the packet, the copied workspace region is cleared.
/// Original datagram and workspace outside that region are unchanged.
/// Source/destination admission and replay commit remain explicit and precede application use.
/// # Errors
/// Malformed/truncated/trailing/unsupported input, key/nonce/quota/storage or authentication.
pub fn decode_into<'work>(
    packet: &[u8],
    protection: &(impl Protection + ?Sized),
    limits: SessionLimits,
    workspace: &'work mut [u8],
) -> Result<DecodedSession<'work>, E> {
    decode_into_with_encoding(
        packet,
        protection,
        PayloadLengthEncoding::ApduPlusTwo,
        limits,
        workspace,
    )
}
/// Decode one explicitly configured length profile with the same strict framing,
/// exact key/algorithm policy and full MAC/GCM verification as `decode_into`.
/// The default function accepts the observed publisher's plus-two format only.
/// # Errors
/// The same packet, key, resource and authentication refusals as `decode_into`.
pub fn decode_into_with_encoding<'work>(
    packet: &[u8],
    protection: &(impl Protection + ?Sized),
    encoding: PayloadLengthEncoding,
    limits: SessionLimits,
    workspace: &'work mut [u8],
) -> Result<DecodedSession<'work>, E> {
    decode_into_with_profile(
        packet,
        protection,
        SessionWireProfile {
            payload_length: encoding,
            ..SessionWireProfile::DEFAULT
        },
        limits,
        workspace,
    )
}
/// Decode an explicit endpoint wire profile, retaining the complete key-selected MAC.
/// A publisher's sixteen-byte declaration never permits a truncated HMAC-256:
/// all 32 actual bytes must exist and verify. No heuristic or key-policy fallback.
/// # Errors
/// Framing/profile/key/quota/storage or complete authentication refusal.
pub fn decode_into_with_profile<'work>(
    packet: &[u8],
    protection: &(impl Protection + ?Sized),
    wire: SessionWireProfile,
    limits: SessionLimits,
    workspace: &'work mut [u8],
) -> Result<DecodedSession<'work>, E> {
    decode_into_with_version(
        packet,
        protection,
        wire,
        SessionVersion::V2,
        limits,
        workspace,
    )
}
/// Decode exactly the selected local version and key profile; no version or algorithm fallback.
/// V1 algorithm IDs must match the configured provider before MAC or payload admission.
/// # Errors
/// Existing frame/provider refusal, foreign version/algorithm or version-1 encryption.
pub fn decode_into_with_version<'work>(
    packet: &[u8],
    protection: &(impl Protection + ?Sized),
    wire: SessionWireProfile,
    version: SessionVersion,
    limits: SessionLimits,
    workspace: &'work mut [u8],
) -> Result<DecodedSession<'work>, E> {
    decode_checked(packet, protection, wire, version, limits, workspace, |_| {
        Ok(())
    })
    .map(|(decoded, ())| decoded)
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep wire validation, authentication and admission order visible in one place"
)]
pub(crate) fn decode_checked<'work, T>(
    packet: &[u8],
    protection: &(impl Protection + ?Sized),
    wire: SessionWireProfile,
    version: SessionVersion,
    limits: SessionLimits,
    workspace: &'work mut [u8],
    admit: impl FnOnce(SessionHeader) -> Result<T, E>,
) -> Result<(DecodedSession<'work>, T), E> {
    let encoding = wire.payload_length;
    if packet.len() > limits.max_datagram_bytes || packet.len() > 65507 {
        return Err(E::Limit);
    }
    if packet.len() < 31 || packet[..2] != [1, 0x40] {
        return Err(E::Format);
    }
    if u16_at(packet, 14)? != version.number() {
        return Err(E::Version);
    }
    let profile = protection.profile();
    version.validate_security(profile)?;
    if packet.len() < version.header_bytes() {
        return Err(E::Format);
    }
    if version == SessionVersion::V1 {
        if packet[22] != 0 {
            return Err(E::Unsupported);
        }
        if packet[23] != profile.signature.wire_id() {
            return Err(E::Key);
        }
    }
    let header = SessionHeader {
        kind: kind(packet[2], false)?,
        sequence: u32_at(packet, 10)?,
        time_of_next_key: u32_at(packet, 16)?,
        time_to_next_key: u16_at(packet, 20)?,
        key_id: u32_at(packet, version.key_offset())?,
    };
    if header.key_id != protection.key_id() {
        return Err(E::Key);
    }
    let nonce_length = if version == SessionVersion::V2 {
        usize::from(packet[26])
    } else {
        0
    };
    if nonce_length != usize::from(profile.needs_nonce()) * 12 {
        return Err(E::Nonce);
    }
    let start = version.header_bytes() + nonce_length;
    let payload = usize::try_from(u32_at(packet, start - 4)?).map_err(|_| E::Limit)?;
    if frame_length(payload, profile, limits, version)? != packet.len() {
        return Err(E::Format);
    }
    let declared = usize::try_from(u32_at(packet, 6)?).map_err(|_| E::Limit)?;
    // A publisher's three length declarations must agree as a set. The
    // counted layout has been exercised for the signature-only SHA3 profiles.
    let valid_lengths = match packet[3..6] {
        [24, 0x80, 18] => declared == payload + 20,
        [session_len, 0x80, 10] => {
            wire == SessionWireProfile::PINNED_RECEIVER
                && profile.encryption == Encryption::None
                && matches!(
                    profile.signature,
                    Signature::HmacSha3_80 | Signature::HmacSha3_128 | Signature::HmacSha3_256
                )
                && usize::from(session_len) == start - 8
                && declared == packet.len() - 10
        }
        _ => false,
    };
    if !valid_lengths {
        return Err(E::Format);
    }
    let end = start + payload;
    let signature = profile.signature.len();
    let signed_end = end + if signature == 0 { 0 } else { 2 + signature };
    if workspace.len() < packet.len() {
        return Err(E::Capacity);
    }
    let decoded = &mut workspace[..packet.len()];
    decoded.copy_from_slice(packet);
    let result = (|| {
        if profile.encrypted() {
            if packet[signed_end..signed_end + 2] != [0x85, 16] {
                return Err(E::Format);
            }
            let nonce = packet[27..39].try_into().map_err(|_| E::Nonce)?;
            let tag = packet[signed_end + 2..signed_end + 18]
                .try_into()
                .map_err(|_| E::Format)?;
            protection.open(
                nonce,
                &packet[..start],
                &mut decoded[start..signed_end],
                tag,
            )?;
        }
        if signature != 0 {
            if decoded[end..end + 2]
                != [
                    0x85,
                    u8::try_from(wire.signature_declaration(profile.signature))
                        .map_err(|_| E::Limit)?,
                ]
            {
                return Err(E::Format);
            }
            let tag = &decoded[end + 2..signed_end];
            if profile.signature == crate::Signature::AesGmac128 {
                protection.verify_gmac(
                    packet[27..39].try_into().map_err(|_| E::Nonce)?,
                    &decoded[..end],
                    tag.try_into().map_err(|_| E::Format)?,
                )?;
            } else if profile.signature == crate::Signature::AesGmac64 {
                protection.verify_gmac64(
                    packet[27..39].try_into().map_err(|_| E::Nonce)?,
                    &decoded[..end],
                    tag.try_into().map_err(|_| E::Format)?,
                )?;
            } else {
                protection.verify(&decoded[..end], tag)?;
            }
        }
        let count = inspect_payloads(&decoded[start..end], header, limits, encoding)?;
        Ok((count, admit(header)?))
    })();
    let (count, admission) = match result {
        Ok(value) => value,
        Err(error) => {
            decoded.fill(0);
            return Err(error);
        }
    };
    Ok((
        DecodedSession {
            header,
            payloads: Payloads {
                bytes: &decoded[start..end],
                remaining: count,
                encoding,
            },
        },
        admission,
    ))
}
