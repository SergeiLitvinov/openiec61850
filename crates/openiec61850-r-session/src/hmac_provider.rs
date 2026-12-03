use crate::{Encryption, Protection, SecurityProfile, SessionError, Signature};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Borrowed HMAC-SHA256 provider for authentication-only deployments.
/// The `rustcrypto-hmac` feature builds this provider without AES-GCM.
pub struct HmacSha256Key<'a> {
    key_id: u32,
    signature: Signature,
    key: &'a [u8],
}
impl<'a> HmacSha256Key<'a> {
    /// Bind one explicit tag size and application-owned key.
    ///
    /// # Errors
    /// Refuses an unsigned policy or keys outside 16–64 bytes.
    pub fn new(key_id: u32, signature: Signature, key: &'a [u8]) -> Result<Self, SessionError> {
        if !matches!(
            signature,
            Signature::HmacSha256_80 | Signature::HmacSha256_128 | Signature::HmacSha256_256
        ) {
            return Err(SessionError::Unsupported);
        }
        if !(16..=64).contains(&key.len()) {
            return Err(SessionError::Key);
        }
        Ok(Self {
            key_id,
            signature,
            key,
        })
    }
}
impl Protection for HmacSha256Key<'_> {
    fn profile(&self) -> SecurityProfile {
        SecurityProfile {
            encryption: Encryption::None,
            signature: self.signature,
        }
    }
    fn key_id(&self) -> u32 {
        self.key_id
    }
    fn sign(&self, message: &[u8], tag: &mut [u8]) -> Result<(), SessionError> {
        sign(self.key, self.signature, message, tag)
    }
    fn verify(&self, message: &[u8], tag: &[u8]) -> Result<(), SessionError> {
        verify(self.key, self.signature, message, tag)
    }
}

fn mac(
    key: &[u8],
    signature: Signature,
    message: &[u8],
    length: usize,
) -> Result<Hmac<Sha256>, SessionError> {
    if length != signature.len() {
        return Err(SessionError::Authentication);
    }
    if !matches!(
        signature,
        Signature::HmacSha256_80 | Signature::HmacSha256_128 | Signature::HmacSha256_256
    ) {
        return Err(SessionError::Unsupported);
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| SessionError::Key)?;
    mac.update(message);
    Ok(mac)
}
pub(crate) fn sign(
    key: &[u8],
    signature: Signature,
    message: &[u8],
    tag: &mut [u8],
) -> Result<(), SessionError> {
    let digest = mac(key, signature, message, tag.len())?
        .finalize()
        .into_bytes();
    tag.copy_from_slice(&digest[..tag.len()]);
    Ok(())
}
pub(crate) fn verify(
    key: &[u8],
    signature: Signature,
    message: &[u8],
    tag: &[u8],
) -> Result<(), SessionError> {
    mac(key, signature, message, tag.len())?
        .verify_truncated_left(tag)
        .map_err(|_| SessionError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_only_checks_exact_tag_length_and_rejects_tampering() {
        let key = HmacSha256Key::new(7, Signature::HmacSha256_128, &[0x0b; 20]).unwrap();
        let expected = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b,
        ];
        let mut tag = [0; 16];
        key.sign(b"Hi There", &mut tag).unwrap();
        assert_eq!(tag, expected);
        key.verify(b"Hi There", &tag).unwrap();
        assert_eq!(
            key.verify(b"Hi There", &tag[..15]),
            Err(SessionError::Authentication)
        );
        tag[0] ^= 1;
        assert_eq!(
            key.verify(b"Hi There", &tag),
            Err(SessionError::Authentication)
        );
    }
}
