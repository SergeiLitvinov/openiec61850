//! Caller-storage bindings to the original routed-session sender, receiver and crypto provider.
use crate::abi_support::{region, separate};
use crate::{
    OPENIEC61850_ABI_VERSION_1, OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OPENIEC61850_STATUS_OPERATION_FAILED as FAILED, OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT,
    OpenIec61850Bytes,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_r_session::{
    Encryption, Hmac256LengthEncoding, Payload, PayloadLengthEncoding, Protection, ReplayScope,
    SecurityProfile, SessionError, SessionHeader, SessionKind, SessionLimits, SessionReceiver,
    SessionSender, SessionVersion, SessionWireProfile, Signature, Unprotected,
    rustcrypto::RustCryptoKey,
};
mod types;
pub use types::*;
mod sender;
pub use sender::*;
mod receiver;
pub use receiver::*;

#[derive(Debug)]
struct DriverError;
impl core::fmt::Display for DriverError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("R-Session datagram driver refused")
    }
}
impl core::error::Error for DriverError {}
const MAX_PAYLOADS: usize = 64;
type Region = (*const u8, usize);
fn version(value: u32) -> Result<SessionVersion, i32> {
    match value {
        1 => Ok(SessionVersion::V1),
        2 => Ok(SessionVersion::V2),
        _ => Err(ARG),
    }
}
fn kind(value: u32) -> Result<SessionKind, i32> {
    match value {
        1 => Ok(SessionKind::Goose),
        2 => Ok(SessionKind::SampledValues),
        3 => Ok(SessionKind::Management),
        4 => Ok(SessionKind::Tunneled),
        _ => Err(ARG),
    }
}
fn header(value: OpenIec61850RSessionHeader) -> Result<SessionHeader, i32> {
    Ok(SessionHeader {
        kind: kind(value.kind)?,
        sequence: value.sequence,
        key_id: value.key_id,
        time_of_next_key: value.time_of_next_key,
        time_to_next_key: value.time_to_next_key,
    })
}
fn copied_header(value: SessionHeader) -> OpenIec61850RSessionHeader {
    OpenIec61850RSessionHeader {
        kind: match value.kind {
            SessionKind::Goose => 1,
            SessionKind::SampledValues => 2,
            SessionKind::Management => 3,
            SessionKind::Tunneled => 4,
        },
        sequence: value.sequence,
        key_id: value.key_id,
        time_of_next_key: value.time_of_next_key,
        time_to_next_key: value.time_to_next_key,
    }
}
fn scope(value: OpenIec61850RSessionScope) -> ReplayScope {
    ReplayScope {
        source: value.source,
        key_id: value.key_id,
        generation: value.generation,
    }
}
fn policy(value: OpenIec61850RSessionPolicy) -> Result<(SessionLimits, SessionWireProfile), i32> {
    let l = value.limits;
    if !(31..=65507).contains(&l.max_datagram_octets)
        || !(1..=MAX_PAYLOADS).contains(&l.max_payloads)
        || !(1..=65533).contains(&l.max_apdu_octets)
    {
        return Err(ARG);
    }
    let wire = SessionWireProfile {
        payload_length: match value.payload_length {
            1 => PayloadLengthEncoding::ApduOnly,
            2 => PayloadLengthEncoding::ApduPlusTwo,
            _ => return Err(ARG),
        },
        hmac256_length: match value.hmac256_length {
            0 => Hmac256LengthEncoding::Actual32,
            1 => Hmac256LengthEncoding::Reported16,
            _ => return Err(ARG),
        },
    };
    Ok((
        SessionLimits {
            max_datagram_bytes: l.max_datagram_octets,
            max_payloads: l.max_payloads,
            max_apdu_bytes: l.max_apdu_octets,
        },
        wire,
    ))
}
fn error(value: SessionError) -> i32 {
    match value {
        SessionError::Limit => LIMIT,
        SessionError::Capacity => SMALL,
        SessionError::Format | SessionError::Version | SessionError::Kind => MALFORMED,
        SessionError::Nonce => ARG,
        SessionError::Pending | SessionError::NoPending | SessionError::SequenceExhausted => STATE,
        SessionError::Key
        | SessionError::Authentication
        | SessionError::Unsupported
        | SessionError::Replay => FAILED,
    }
}
enum Key<'a> {
    Plain(Unprotected),
    Protected(RustCryptoKey<'a>),
}
impl Key<'_> {
    fn provider(&self) -> &dyn Protection {
        match self {
            Self::Plain(key) => key,
            Self::Protected(key) => key,
        }
    }
}
fn algorithms(encryption: u32, signature: u32) -> Result<SecurityProfile, i32> {
    let encryption = match encryption {
        0 => Encryption::None,
        1 => Encryption::Aes128Gcm,
        2 => Encryption::Aes256Gcm,
        _ => return Err(ARG),
    };
    let signature = match signature {
        0 => Signature::None,
        1 => Signature::HmacSha256_80,
        2 => Signature::HmacSha256_128,
        3 => Signature::HmacSha256_256,
        8 => Signature::HmacSha3_256,
        7 => Signature::HmacSha3_128,
        6 => Signature::HmacSha3_80,
        5 => Signature::AesGmac128,
        _ => return Err(ARG),
    };
    Ok(SecurityProfile {
        encryption,
        signature,
    })
}

/// Validate an explicitly selected outgoing policy for upstream receiver revision 664aa00b.
/// Does not inspect keys, allocate, reserve an epoch or change any setting.
/// Use the same algorithms and wire policy when creating the sender and check again
/// before changing algorithms. The application still engineers the APDU.
#[unsafe(no_mangle)]
pub extern "C" fn openiec61850_r_session_validate_pinned_receiver(
    protocol_version: u32,
    encryption: u32,
    signature: u32,
    allow_unprotected: u8,
    wire_policy: OpenIec61850RSessionPolicy,
) -> i32 {
    status((|| {
        let security = algorithms(encryption, signature)?;
        let plain =
            security.encryption == Encryption::None && security.signature == Signature::None;
        if allow_unprotected != u8::from(plain) {
            return Err(ARG);
        }
        let (_, wire) = policy(wire_policy)?;
        let expected =
            SessionWireProfile::for_pinned_receiver(version(protocol_version)?, security)
                .map_err(error)?;
        if wire != expected {
            return Err(ARG);
        }
        Ok(())
    })())
}

/// Caller guarantees immutable key storage survives until successful rekey or deinitialization.
unsafe fn key<'a>(value: OpenIec61850RSessionSecurity) -> Result<(Key<'a>, Region), i32> {
    let security = algorithms(value.encryption, value.signature)?;
    let r = region(value.key.data, value.key.length).ok_or(ARG)?;
    if security.encryption == Encryption::None && security.signature == Signature::None {
        if value.allow_unprotected != 1 || value.key.length != 0 || !value.key.data.is_null() {
            return Err(ARG);
        }
        return Ok((
            Key::Plain(Unprotected {
                key_id: value.key_id,
            }),
            r,
        ));
    }
    if value.allow_unprotected != 0 || !(16..=64).contains(&value.key.length) {
        return Err(ARG);
    }
    let bytes = unsafe { slice::from_raw_parts(value.key.data, value.key.length) };
    Ok((
        Key::Protected(RustCryptoKey::new(value.key_id, security, bytes).map_err(error)?),
        r,
    ))
}
fn arena<T>(pointer: *mut c_void, length: usize) -> Result<Region, i32> {
    if length < mem::size_of::<T>() || !(pointer.addr()).is_multiple_of(mem::align_of::<T>()) {
        return Err(ARG);
    }
    region(pointer.cast::<u8>(), length).ok_or(ARG)
}
unsafe fn unused(r: Region, magic: u64) -> Result<(), i32> {
    let value = unsafe { ptr::read_unaligned(r.0.cast::<u64>()) };
    if value == magic || value == 0x6185_0a00_5253_5301 || value == 0x6185_0a00_5253_5201 {
        Err(STATE)
    } else {
        Ok(())
    }
}
fn disjoint_from(read: Region, writes: &[Region]) -> Result<(), i32> {
    if writes
        .iter()
        .any(|w| crate::ranges_overlap(read.0, read.1, w.0, w.1))
    {
        Err(ARG)
    } else {
        Ok(())
    }
}
unsafe fn payloads(
    input: *const OpenIec61850RSessionPayload,
    count: usize,
    limits: SessionLimits,
    excluded: &[Region],
    out: &mut [Payload<'_>; MAX_PAYLOADS],
) -> Result<(), i32> {
    if count == 0 || count > MAX_PAYLOADS || count > limits.max_payloads {
        return Err(ARG);
    }
    disjoint_from(region(input, count).ok_or(ARG)?, excluded)?;
    let input = unsafe { slice::from_raw_parts(input, count) };
    for (source, destination) in input.iter().zip(out) {
        if source.simulation > 1
            || source.apdu.length == 0
            || source.apdu.length > limits.max_apdu_bytes
        {
            return Err(ARG);
        }
        disjoint_from(
            region(source.apdu.data, source.apdu.length).ok_or(ARG)?,
            excluded,
        )?;
        *destination = Payload {
            kind: kind(source.kind)?,
            simulation: source.simulation != 0,
            app_id: source.app_id,
            apdu: unsafe { slice::from_raw_parts(source.apdu.data, source.apdu.length) },
        };
    }
    Ok(())
}
const EMPTY_PAYLOAD: Payload<'static> = Payload {
    kind: SessionKind::Goose,
    simulation: false,
    app_id: 0,
    apdu: &[],
};
fn status(result: Result<(), i32>) -> i32 {
    result.err().unwrap_or(0)
}
unsafe fn replacement(old: Region, new: Region, old_id: u32, new_id: u32) -> Result<(), i32> {
    if old_id == new_id && old.1 == new.1 {
        let equal = old.1 == 0
            || unsafe {
                slice::from_raw_parts(old.0, old.1) == slice::from_raw_parts(new.0, new.1)
            };
        if equal {
            return Err(ARG);
        }
    }
    Ok(())
}
/// Copy current sender/receiver region layout; allocate stable aligned initialized storage.
/// # Safety
/// Aligned writable output, valid for one complete result.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_r_session_layout(
    out: *mut OpenIec61850RSessionLayout,
) -> i32 {
    status((|| {
        region(out, 1).ok_or(ARG)?;
        unsafe {
            out.write(OpenIec61850RSessionLayout {
                sender_bytes: mem::size_of::<sender::State>(),
                sender_alignment: mem::align_of::<sender::State>(),
                receiver_bytes: mem::size_of::<receiver::State>(),
                receiver_alignment: mem::align_of::<receiver::State>(),
            });
        }
        Ok(())
    })())
}
