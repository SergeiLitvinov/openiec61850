//! Authentication-only V2 management and tunnel elements with a 16-byte IV.
//! Source admission, replay state and unique IV allocation belong to the caller.
use crate::gmac64::{Gmac64Key, KeyUse};
use crate::rustcrypto::RustCryptoKey;
pub use crate::unsecured_v2::{Element, TunnelAddress};
use crate::unsecured_v2::{element_size, read_elements, tag, write_elements};
use crate::{Protection, SessionError as E, SessionHeader, SessionLimits};

/// Verify the GMAC64 tag before inspecting the complete element list.
/// # Errors
/// Invalid key, authentication failure, inconsistent framing or exceeded limits.
pub fn decode_gmac64<'a>(
    packet: &'a [u8],
    key: &Gmac64Key<'_, impl Fn(KeyUse) -> Result<(), E>>,
    limits: SessionLimits,
) -> Result<(SessionHeader, impl Iterator<Item = Element<'a>> + 'a), E> {
    if key.key_id() == 0 {
        return Err(E::Key);
    }
    let (header, bytes) = super::verify_body(packet, key.key_id(), limits, |iv, bytes| {
        key.tag_iv16(KeyUse::Verify, iv, bytes)
    })?;
    Ok((header, read_elements(header.kind, bytes, limits)?))
}

/// Sign a complete message with GMAC64 using a caller-issued unique IV.
/// Only a successful operation publishes bytes to output.
/// # Errors
/// Invalid key, signature policy, element, size limit or insufficient caller storage.
pub fn encode_gmac64(
    header: SessionHeader,
    elements: &[Element<'_>],
    iv: &[u8; 16],
    key: &Gmac64Key<'_, impl Fn(KeyUse) -> Result<(), E>>,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<usize, E> {
    if header.key_id == 0 || header.key_id != key.key_id() {
        return Err(E::Key);
    }
    let size = element_size(header.kind, elements, limits)?;
    let element_tag = tag(header.kind)?;
    super::publish_body(
        header,
        iv,
        size,
        limits,
        scratch,
        output,
        |body| {
            write_elements(element_tag, elements, body);
            Ok(())
        },
        |iv, bytes| key.tag_iv16(KeyUse::Sign, iv, bytes),
    )
}

/// Verify the GMAC128 tag before inspecting the complete element list.
/// # Errors
/// Invalid key, authentication failure, inconsistent framing or exceeded limits.
pub fn decode_gmac128<'a>(
    packet: &'a [u8],
    key: &RustCryptoKey<'_>,
    limits: SessionLimits,
) -> Result<(SessionHeader, impl Iterator<Item = Element<'a>> + 'a), E> {
    if key.key_id() == 0 {
        return Err(E::Key);
    }
    let (header, bytes) = super::verify_body(packet, key.key_id(), limits, |iv, bytes| {
        key.gmac_iv16(iv, bytes)
    })?;
    Ok((header, read_elements(header.kind, bytes, limits)?))
}

/// Sign a complete message with GMAC128 using a caller-issued unique IV.
/// Only a successful operation publishes bytes to output.
/// # Errors
/// Invalid key, signature policy, element, size limit or insufficient caller storage.
pub fn encode_gmac128(
    header: SessionHeader,
    elements: &[Element<'_>],
    iv: &[u8; 16],
    key: &RustCryptoKey<'_>,
    limits: SessionLimits,
    scratch: &mut [u8],
    output: &mut [u8],
) -> Result<usize, E> {
    if header.key_id == 0 || header.key_id != key.key_id() {
        return Err(E::Key);
    }
    let size = element_size(header.kind, elements, limits)?;
    let element_tag = tag(header.kind)?;
    super::publish_body(
        header,
        iv,
        size,
        limits,
        scratch,
        output,
        |body| {
            write_elements(element_tag, elements, body);
            Ok(())
        },
        |iv, bytes| key.gmac_iv16(iv, bytes),
    )
}
