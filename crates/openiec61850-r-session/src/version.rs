//! Fixed local wire-version policy. Packet metadata never selects a different security profile.
use crate::{Encryption, SecurityProfile, SessionError};
/// Explicit routed-session version; legacy constructors and codec functions retain V2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionVersion {
    /// Observed version-1 header with explicit algorithm identifiers; encryption is unsupported.
    V1,
    /// Existing version-2 header with the key-engineered protection and optional GCM nonce.
    V2,
}
impl SessionVersion {
    /// Exact unsigned protocol-version field.
    pub const fn number(self) -> u16 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
    /// Reject version-1 encryption before backend calls, sequence consumption or publication.
    /// This does not authenticate a packet or establish normative profile acceptance.
    /// # Errors
    /// Unsupported encrypted version-1 policy.
    pub const fn validate_security(self, profile: SecurityProfile) -> Result<(), SessionError> {
        if (matches!(self, Self::V1) && profile.needs_nonce())
            || (matches!(
                profile.signature,
                crate::Signature::AesGmac128 | crate::Signature::AesGmac64
            ) && !matches!(profile.encryption, Encryption::None))
        {
            Err(SessionError::Unsupported)
        } else {
            Ok(())
        }
    }
    pub(crate) const fn header_bytes(self) -> usize {
        match self {
            Self::V1 => 32,
            Self::V2 => 31,
        }
    }
    pub(crate) const fn key_offset(self) -> usize {
        match self {
            Self::V1 => 24,
            Self::V2 => 22,
        }
    }
}
