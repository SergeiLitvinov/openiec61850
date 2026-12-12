//! Optional no-alloc provider. Keys are borrowed from application-managed storage.
//! No RNG, key derivation, key erasure, PKI or nonce lifecycle is hidden here.
use crate::hmac_provider;
use crate::{Encryption, Protection, SecurityProfile, SessionError, Signature};
use aes_gcm::{
    Aes128Gcm, Aes256Gcm, AesGcm, Nonce,
    aead::consts::U16,
    aead::{AeadInPlace, KeyInit},
    aes::{Aes128, Aes256},
};

/// Borrowed, key-bound AES-GCM/HMAC provider; secret bytes are never Debug-formatted.
/// Application storage must remain confidential and be erased after all borrows end.
pub struct RustCryptoKey<'a> {
    key_id: u32,
    profile: SecurityProfile,
    key: &'a [u8],
}
impl<'a> RustCryptoKey<'a> {
    #[cfg(all(feature = "host-l2", any(windows, unix)))]
    pub(crate) fn key_digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(self.key).into()
    }

    pub(crate) fn key_octets(&self) -> usize {
        self.key.len()
    }

    pub(crate) fn gmac_iv16(&self, iv: &[u8; 16], bytes: &[u8]) -> Result<[u8; 16], SessionError> {
        if self.profile.signature != Signature::AesGmac128
            || self.profile.encryption != Encryption::None
        {
            return Err(SessionError::Unsupported);
        }
        let tag = match self.key.len() {
            16 => AesGcm::<Aes128, U16>::new(self.key.into()).encrypt_in_place_detached(
                iv.into(),
                bytes,
                &mut [],
            ),
            32 => AesGcm::<Aes256, U16>::new(self.key.into()).encrypt_in_place_detached(
                iv.into(),
                bytes,
                &mut [],
            ),
            _ => return Err(SessionError::Key),
        }
        .map_err(|_| SessionError::Authentication)?;
        Ok(tag.into())
    }
    /// Bind one explicit algorithm pair and key. No packet-driven policy negotiation.
    /// # Errors
    /// AES key length mismatch, HMAC key outside the declared 16–64 byte profile,
    /// or selection of no protection (use explicit `Unprotected` for that).
    pub fn new(key_id: u32, profile: SecurityProfile, key: &'a [u8]) -> Result<Self, SessionError> {
        if profile.signature == Signature::AesGmac64 {
            return Err(SessionError::Unsupported);
        }
        if profile.signature == Signature::AesGmac128 {
            if profile.encryption != Encryption::None {
                return Err(SessionError::Unsupported);
            }
            if !matches!(key.len(), 16 | 32) {
                return Err(SessionError::Key);
            }
        }
        match profile.encryption {
            Encryption::Aes128Gcm if key.len() != 16 => return Err(SessionError::Key),
            Encryption::Aes256Gcm if key.len() != 32 => return Err(SessionError::Key),
            Encryption::None if profile.signature == Signature::None => {
                return Err(SessionError::Unsupported);
            }
            _ => {}
        }
        if profile.signature != Signature::None && !(16..=64).contains(&key.len()) {
            return Err(SessionError::Key);
        }
        Ok(Self {
            key_id,
            profile,
            key,
        })
    }
}
impl Protection for RustCryptoKey<'_> {
    fn profile(&self) -> SecurityProfile {
        self.profile
    }
    fn key_id(&self) -> u32 {
        self.key_id
    }
    fn seal(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; 16], SessionError> {
        let tag = match self.profile.encryption {
            Encryption::Aes128Gcm => Aes128Gcm::new_from_slice(self.key)
                .map_err(|_| SessionError::Key)?
                .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, payload),
            Encryption::Aes256Gcm => Aes256Gcm::new_from_slice(self.key)
                .map_err(|_| SessionError::Key)?
                .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, payload),
            Encryption::None => return Err(SessionError::Unsupported),
        }
        .map_err(|_| SessionError::Authentication)?;
        Ok(tag.into())
    }
    fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        payload: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), SessionError> {
        match self.profile.encryption {
            Encryption::Aes128Gcm => Aes128Gcm::new_from_slice(self.key)
                .map_err(|_| SessionError::Key)?
                .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, payload, tag.into()),
            Encryption::Aes256Gcm => Aes256Gcm::new_from_slice(self.key)
                .map_err(|_| SessionError::Key)?
                .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, payload, tag.into()),
            Encryption::None => return Err(SessionError::Unsupported),
        }
        .map_err(|_| SessionError::Authentication)
    }
    fn gmac(&self, nonce: &[u8; 12], message: &[u8]) -> Result<[u8; 16], SessionError> {
        if self.profile.signature != Signature::AesGmac128 {
            return Err(SessionError::Unsupported);
        }
        let cipher = if self.key.len() == 16 {
            Encryption::Aes128Gcm
        } else {
            Encryption::Aes256Gcm
        };
        Self {
            profile: SecurityProfile {
                encryption: cipher,
                signature: Signature::None,
            },
            ..*self
        }
        .seal(nonce, message, &mut [])
    }
    fn verify_gmac(
        &self,
        nonce: &[u8; 12],
        message: &[u8],
        tag: &[u8; 16],
    ) -> Result<(), SessionError> {
        if self.profile.signature != Signature::AesGmac128 {
            return Err(SessionError::Unsupported);
        }
        let cipher = if self.key.len() == 16 {
            Encryption::Aes128Gcm
        } else {
            Encryption::Aes256Gcm
        };
        Self {
            profile: SecurityProfile {
                encryption: cipher,
                signature: Signature::None,
            },
            ..*self
        }
        .open(nonce, message, &mut [], tag)
    }
    fn sign(&self, message: &[u8], tag: &mut [u8]) -> Result<(), SessionError> {
        if matches!(
            self.profile.signature,
            Signature::HmacSha3_80 | Signature::HmacSha3_128 | Signature::HmacSha3_256
        ) {
            use hmac::{Mac, SimpleHmac};
            if tag.len() != self.profile.signature.len() {
                return Err(SessionError::Authentication);
            }
            let mut mac = <SimpleHmac<sha3::Sha3_256> as Mac>::new_from_slice(self.key)
                .map_err(|_| SessionError::Key)?;
            mac.update(message);
            tag.copy_from_slice(&mac.finalize().into_bytes()[..tag.len()]);
            return Ok(());
        }
        hmac_provider::sign(self.key, self.profile.signature, message, tag)
    }
    fn verify(&self, message: &[u8], tag: &[u8]) -> Result<(), SessionError> {
        if matches!(
            self.profile.signature,
            Signature::HmacSha3_80 | Signature::HmacSha3_128 | Signature::HmacSha3_256
        ) {
            use hmac::{Mac, SimpleHmac};
            if tag.len() != self.profile.signature.len() {
                return Err(SessionError::Authentication);
            }
            let mut mac = <SimpleHmac<sha3::Sha3_256> as Mac>::new_from_slice(self.key)
                .map_err(|_| SessionError::Key)?;
            mac.update(message);
            return mac
                .verify_truncated_left(tag)
                .map_err(|_| SessionError::Authentication);
        }
        hmac_provider::verify(self.key, self.profile.signature, message, tag)
    }
}
