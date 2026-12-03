//! Short-tag GMAC requires a shared admission policy across all instances of a key.
use crate::rustcrypto::RustCryptoKey;
use crate::{Encryption, Protection, SecurityProfile, SessionError, Signature};
use subtle::ConstantTimeEq;

/// Maximum attempts and maximum lifetime of one optional offline verification grant.
pub const BLOCK_ATTEMPTS: u32 = 128;
/// Measured from the start of the authenticated request, including transport time.
pub const BLOCK_LIFETIME_MS: u64 = 2_000;
pub(crate) const BLOCK_OP: u8 = 4;

/// Bind a receiver on a no-heap device. The callback must exchange the supplied
/// request over a fresh authenticated, replay-protected connection to the pinned
/// authority, returning success only for its zero status response. The authority
/// debits the entire block once. Never persist, copy or refund unused grants.
/// Supply a trusted monotonic millisecond clock that advances through sleep.
/// Drop the provider on reset, clock discontinuity, rotation or revocation notice.
/// # Errors
/// Authentication, timeout, invalid key or an expired grant.
pub fn reserve_receiver<'a>(
    group: [u8; 16],
    generation: u32,
    secret: &'a [u8; 32],
    now_ms: impl Fn() -> u64 + 'a,
    exchange: impl FnOnce(&[u8; 57]) -> Result<(), SessionError>,
) -> Result<Gmac64Key<'a, impl Fn(KeyUse) -> Result<(), SessionError> + 'a>, SessionError> {
    use core::cell::Cell;
    use sha2::{Digest, Sha256};
    let mut request = [0; 57];
    request[..4].copy_from_slice(b"RGK1");
    request[4..20].copy_from_slice(&group);
    request[20] = BLOCK_OP;
    request[21..25].copy_from_slice(&generation.to_be_bytes());
    request[25..].copy_from_slice(&Sha256::digest(secret));
    let start = now_ms();
    let deadline = start
        .checked_add(BLOCK_LIFETIME_MS)
        .ok_or(SessionError::Key)?;
    exchange(&request)?;
    let received = now_ms();
    if !(start..deadline).contains(&received) {
        return Err(SessionError::Key);
    }
    let last = Cell::new(received);
    let remaining = Cell::new(BLOCK_ATTEMPTS);
    Gmac64Key::new(generation, secret, move |usage| {
        let now = now_ms();
        if now < last.get() || now >= deadline {
            remaining.set(0);
        }
        last.set(now);
        if usage != KeyUse::Verify || remaining.get() == 0 {
            return Err(SessionError::Key);
        }
        remaining.set(remaining.get() - 1);
        Ok(())
    })
}

/// SP 800-38D Appendix C, Table 2, 2^17-byte row. The session datagram bound
/// of 65507 bytes is stricter. Count unsuccessful verification attempts too.
pub const GMAC64_VERIFICATION_LIMIT: u32 = 1 << 29;

/// An application-owned gate over one specific secret key and its generation.
/// Return success only for an active key. For Verify, first durably consume an
/// invocation from the shared lifetime budget, including across restarts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyUse {
    /// Check that generation is still authorized to sign.
    Sign,
    /// Check authorization and consume one verification attempt.
    Verify,
}

/// Borrowed GMAC-64 provider. All users of the secret must share the same gate
/// and nonce namespace. Install a dedicated fresh key on every rotation.
pub struct Gmac64Key<'a, F> {
    aes: RustCryptoKey<'a>,
    admit: F,
}

impl<'a, F: Fn(KeyUse) -> Result<(), SessionError>> Gmac64Key<'a, F> {
    /// Bind a 128- or 256-bit AES key to the original authorization callback.
    /// # Errors
    /// Invalid key size.
    pub fn new(id: u32, key: &'a [u8], admit: F) -> Result<Self, SessionError> {
        let aes = RustCryptoKey::new(
            id,
            SecurityProfile {
                encryption: Encryption::None,
                signature: Signature::AesGmac128,
            },
            key,
        )?;
        Ok(Self { aes, admit })
    }
    fn tag(
        &self,
        usage: KeyUse,
        nonce: &[u8; 12],
        message: &[u8],
    ) -> Result<[u8; 16], SessionError> {
        if message.len() > 65507 {
            return Err(SessionError::Limit);
        }
        (self.admit)(usage)?;
        self.aes.gmac(nonce, message)
    }
    pub(crate) fn tag_iv16(
        &self,
        usage: KeyUse,
        iv: &[u8; 16],
        bytes: &[u8],
    ) -> Result<[u8; 8], SessionError> {
        (self.admit)(usage)?;
        let tag = self.aes.gmac_iv16(iv, bytes)?;
        Ok(core::array::from_fn(|i| tag[i]))
    }
}
impl<F: Fn(KeyUse) -> Result<(), SessionError>> Protection for Gmac64Key<'_, F> {
    fn key_id(&self) -> u32 {
        self.aes.key_id()
    }
    fn profile(&self) -> SecurityProfile {
        SecurityProfile {
            encryption: Encryption::None,
            signature: Signature::AesGmac64,
        }
    }
    fn gmac(&self, nonce: &[u8; 12], message: &[u8]) -> Result<[u8; 16], SessionError> {
        self.tag(KeyUse::Sign, nonce, message)
    }
    fn verify_gmac64(
        &self,
        nonce: &[u8; 12],
        message: &[u8],
        tag: &[u8; 8],
    ) -> Result<(), SessionError> {
        let expected = self.tag(KeyUse::Verify, nonce, message)?;
        if bool::from(expected[..8].ct_eq(tag)) {
            Ok(())
        } else {
            Err(SessionError::Authentication)
        }
    }
}
