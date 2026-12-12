//! Allocation-free routed GOOSE/SV sessions, with explicit key/nonce/replay ownership.
//!
//! Wire evidence: project-authored public-API UDP observations against separately built
//! upstream 664aa00b447292afdf86330745df1b25328aa98f, Mbed TLS 3.6.7. No upstream
//! implementation code was copied or translated. The observed version-2 profile
//! remains the default; version 1 is selected explicitly. This is provisional peer compatibility,
//! not normative IEC acceptance.
//! Cryptographic primitives are supplied by an explicit provider; optional RustCrypto
//! supports AES-GCM, full-tag GMAC, HMAC-SHA256 and HMAC-SHA3-256 without alloc. No entropy, keys, IP routes,
//! multicast memberships or receive trust policy are silently installed.
#![no_std]
#[cfg(all(feature = "sqlite-epochs", any(windows, unix)))]
extern crate std;
mod codec;
mod datagram;
pub mod gdoi;
mod version;
pub use version::SessionVersion;
mod epoch;
pub use epoch::{NonceEpochSource, SessionEpochError};
#[cfg(feature = "rustcrypto-hmac")]
mod hmac_provider;
#[cfg(feature = "rustcrypto-hmac")]
pub use hmac_provider::HmacSha256Key;
mod receiver;
mod replay;
pub use receiver::{PreparedSessionReceive, SessionReceiver, SessionReplaySnapshot};
#[cfg(feature = "rustcrypto")]
pub mod enrollment;
#[cfg(feature = "rustcrypto")]
pub mod gmac64;
#[cfg(feature = "rustcrypto")]
pub mod grant_channel;
#[cfg(feature = "rustcrypto")]
pub mod l2;
#[cfg(feature = "rustcrypto")]
pub use codec::iv16;
pub use codec::unsecured_v2;
#[cfg(feature = "rustcrypto")]
pub mod rustcrypto;
mod scheduled_key;
mod sender;
pub use codec::{
    DecodedSession, Payload, Payloads, SessionMessage, decode_into, decode_into_with_encoding,
    decode_into_with_profile, decode_into_with_version, encode_into, encode_into_with_encoding,
    encode_into_with_profile, encode_into_with_version, measure, measure_with_version,
};
pub use datagram::{SessionDatagramError, SessionDatagramError as SessionSendError};
pub use scheduled_key::{GroupKeyProvider, ScheduledTrafficKey};
#[cfg(all(feature = "sqlite-epochs", any(windows, unix)))]
pub mod sqlite_epochs;
pub use replay::{PreparedReplay, ReplayScope, ReplaySnapshot, ReplayWindow};
pub use sender::SessionSender;

/// Observed routed application session identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionKind {
    /// R-GOOSE session, containing GOOSE payloads.
    Goose,
    /// R-SV session, containing sampled-value payloads.
    SampledValues,
    /// Tunneled payload bytes; the application selects and validates the inner format.
    Tunneled,
    /// Management APDU bytes delivered to the explicitly selected management consumer.
    Management,
}
/// Explicit element-length interpretation. The pinned peer's publisher and receiver
/// disagree by two bytes; neither profile is promoted to normative IEC acceptance.
/// No received-byte heuristic or automatic fallback chooses between them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadLengthEncoding {
    /// Actual APDU octets, accepted by the pinned public receiver.
    ApduOnly,
    /// Actual APDU octets plus two, emitted by the pinned public publisher.
    ApduPlusTwo,
}
impl PayloadLengthEncoding {
    pub(crate) const fn extra(self) -> usize {
        match self {
            Self::ApduOnly => 0,
            Self::ApduPlusTwo => 2,
        }
    }
}
impl SessionKind {
    pub(crate) const fn session_byte(self) -> u8 {
        match self {
            Self::Tunneled => 0xa0,
            Self::Management => 0xa3,
            Self::Goose => 0xa1,
            Self::SampledValues => 0xa2,
        }
    }
    pub(crate) const fn payload_byte(self) -> u8 {
        match self {
            Self::Tunneled => 0x80,
            Self::Management => 0x83,
            Self::Goose => 0x81,
            Self::SampledValues => 0x82,
        }
    }
}
/// Exact declaration of a 256-bit HMAC tag; verification always covers all 32 bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hmac256LengthEncoding {
    /// Declare the actual 32 tag bytes.
    Actual32,
    /// The pinned publisher declares 16 but emits 32. The full actual tag is required.
    Reported16,
}
/// Explicit independent wire interpretations, fixed by endpoint engineering.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionWireProfile {
    /// Interpretation of each payload's APDU length field.
    pub payload_length: PayloadLengthEncoding,
    /// Interpretation of the pinned publisher's inconsistent HMAC-256 declaration.
    pub hmac256_length: Hmac256LengthEncoding,
}
impl SessionWireProfile {
    /// Default: observed plus-two payload length with exact authentication-tag length.
    pub const DEFAULT: Self = Self {
        payload_length: PayloadLengthEncoding::ApduPlusTwo,
        hmac256_length: Hmac256LengthEncoding::Actual32,
    };
    /// Explicit incoming profile observed from the pinned upstream publisher.
    pub const PINNED_PUBLISHER: Self = Self {
        payload_length: PayloadLengthEncoding::ApduPlusTwo,
        hmac256_length: Hmac256LengthEncoding::Reported16,
    };
    /// Explicit outgoing profile for the pinned upstream receiver.
    pub const PINNED_RECEIVER: Self = Self {
        payload_length: PayloadLengthEncoding::ApduOnly,
        hmac256_length: Hmac256LengthEncoding::Actual32,
    };
    /// Select the outgoing framing for an explicitly engineered security policy
    /// exercised against the pinned upstream receiver (revision `664aa00b`).
    /// Call again before changing the version or key's algorithms. This checks only
    /// session framing and protection; the application still engineers the APDU.
    ///
    /// # Errors
    /// Returns [SessionError::Unsupported] for combinations outside the positive
    /// peer matrix, including combined AES-GCM/HMAC and HMAC-SHA256-80. No fallback.
    pub const fn for_pinned_receiver(
        version: SessionVersion,
        security: SecurityProfile,
    ) -> Result<Self, SessionError> {
        match (version, security.encryption, security.signature) {
            (
                SessionVersion::V1 | SessionVersion::V2,
                Encryption::None,
                Signature::None | Signature::HmacSha256_128 | Signature::HmacSha256_256,
            )
            | (
                SessionVersion::V2,
                Encryption::Aes128Gcm | Encryption::Aes256Gcm,
                Signature::None,
            ) => Ok(Self::PINNED_RECEIVER),
            _ => Err(SessionError::Unsupported),
        }
    }
    pub(crate) const fn signature_declaration(self, signature: Signature) -> usize {
        if matches!(signature, Signature::HmacSha256_256)
            && matches!(self.hmac256_length, Hmac256LengthEncoding::Reported16)
        {
            16
        } else {
            signature.len()
        }
    }
}
/// Common fixed session metadata. Key timing is engineering metadata, not a local timer.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SessionHeader {
    /// Application session kind.
    pub kind: SessionKind,
    /// Sequence in one sender/key epoch; this implementation refuses implicit wrap.
    pub sequence: u32,
    /// Explicit next-key time metadata.
    pub time_of_next_key: u32,
    /// Explicit time-to-next-key metadata.
    pub time_to_next_key: u16,
    /// Externally engineered security-association key identifier.
    pub key_id: u32,
}
impl core::fmt::Debug for SessionHeader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionHeader")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Explicit payload encryption selection; AES-GCM always authenticates its header/ciphertext.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Encryption {
    /// No encryption. A signature is independently selected.
    None,
    /// AES-128-GCM, twelve-byte nonce, sixteen-byte authentication tag.
    Aes128Gcm,
    /// AES-256-GCM, twelve-byte nonce, sixteen-byte authentication tag.
    Aes256Gcm,
}
/// Explicit HMAC over the header and plaintext payload, applied before optional GCM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signature {
    /// No additional signature; this alone does not disable AES-GCM authentication.
    None,
    /// Leftmost 80 HMAC-SHA256 bits; primitive-supported, independent peer acceptance separate.
    HmacSha256_80,
    /// Leftmost 128 HMAC-SHA256 bits.
    HmacSha256_128,
    /// Full HMAC-SHA256.
    HmacSha256_256,
    /// Short-tag V2 GMAC with an explicitly budgeted key provider.
    AesGmac64,
    /// AES-GMAC with a full tag and explicit V2 nonce (engineered profile).
    AesGmac128,
    /// HMAC-SHA3-256 truncated to 80 bits.
    HmacSha3_80,
    /// HMAC-SHA3-256 truncated to 128 bits.
    HmacSha3_128,
    /// Full 256-bit HMAC-SHA3-256.
    HmacSha3_256,
}
impl Signature {
    pub(crate) const fn wire_id(self) -> u8 {
        match self {
            Self::None => 0,
            Self::HmacSha256_80 => 1,
            Self::HmacSha256_128 => 2,
            Self::HmacSha256_256 => 3,
            Self::AesGmac64 => 4,
            Self::AesGmac128 => 5,
            Self::HmacSha3_80 => 6,
            Self::HmacSha3_128 => 7,
            Self::HmacSha3_256 => 8,
        }
    }
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::None => 0,
            Self::AesGmac64 => 8,
            Self::HmacSha256_80 | Self::HmacSha3_80 => 10,
            Self::HmacSha256_128 | Self::HmacSha3_128 | Self::AesGmac128 => 16,
            Self::HmacSha256_256 | Self::HmacSha3_256 => 32,
        }
    }
}
/// Algorithms fixed by trusted local key engineering, never chosen by received bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityProfile {
    /// Payload encryption.
    pub encryption: Encryption,
    /// Optional HMAC, included in the protected body before GCM encryption.
    pub signature: Signature,
}
impl SecurityProfile {
    pub(crate) const fn needs_nonce(self) -> bool {
        self.encrypted() || matches!(self.signature, Signature::AesGmac64 | Signature::AesGmac128)
    }
    pub(crate) const fn encrypted(self) -> bool {
        !matches!(self.encryption, Encryption::None)
    }
}
/// Strict framing, quota, key, authentication or replay refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    /// Datagram, payload count or APDU exceeds an explicit quota.
    Limit,
    /// Caller workspace/output does not fit the complete operation.
    Capacity,
    /// Truncated, inconsistent, unknown or trailing wire fields.
    Format,
    /// The packet version differs from the explicitly selected local version.
    Version,
    /// A session or payload discriminator is unsupported/inconsistent.
    Kind,
    /// The packet key identity differs from the explicitly supplied provider/window.
    Key,
    /// Missing, incorrect-length or forbidden nonce.
    Nonce,
    /// Signature/GCM verification or provider operation failed.
    Authentication,
    /// Provider does not implement the requested protection operation.
    Unsupported,
    /// Duplicate or too-old sequence.
    Replay,
    /// The sender has exhausted its epoch's sequence/nonce space.
    SequenceExhausted,
    /// A retained datagram must first be sent or explicitly discarded.
    Pending,
    /// No datagram is prepared.
    NoPending,
}
impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Limit => "R-Session quota exceeded",
            Self::Capacity => "R-Session storage too small",
            Self::Format => "invalid R-Session framing",
            Self::Version => "unsupported R-Session version",
            Self::Kind => "unsupported R-Session application kind",
            Self::Key => "R-Session key identity mismatch",
            Self::Nonce => "invalid R-Session nonce",
            Self::Authentication => "R-Session authentication refused",
            Self::Unsupported => "unsupported R-Session protection operation",
            Self::Replay => "R-Session replay refused",
            Self::SequenceExhausted => "R-Session sequence exhausted",
            Self::Pending => "R-Session output still pending",
            Self::NoPending => "no R-Session output prepared",
        })
    }
}
impl core::error::Error for SessionError {}
/// Deterministic wire/resource bounds, including the complete protected datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionLimits {
    /// Complete UDP payload bytes; IPv4's UDP payload ceiling is also enforced.
    pub max_datagram_bytes: usize,
    /// Complete element count; empty messages are refused.
    pub max_payloads: usize,
    /// Maximum APDU bytes per payload, excluding session/element headers.
    pub max_apdu_bytes: usize,
}
impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_datagram_bytes: 65507,
            max_payloads: 16,
            max_apdu_bytes: 65533,
        }
    }
}
/// Key-bound provider. Operations must not allocate or perform I/O in a no-heap deployment.
/// Error paths may change scratch/tag buffers. They must never report unauthenticated success.
pub trait Protection {
    /// Trusted locally installed algorithm pair.
    fn profile(&self) -> SecurityProfile;
    /// Exact installed key ID; no packet-driven algorithm/key fallback is permitted.
    fn key_id(&self) -> u32;
    /// Seal in-place payload and return its GCM tag. Header is authenticated as AAD.
    /// # Errors
    /// Unsupported selection or encryption refusal.
    fn seal(
        &self,
        _nonce: &[u8; 12],
        _aad: &[u8],
        _payload: &mut [u8],
    ) -> Result<[u8; 16], SessionError> {
        Err(SessionError::Unsupported)
    }
    /// Authenticate/decrypt in-place payload; callers expose it only after complete validation.
    /// # Errors
    /// Authentication, unsupported selection or decryption refusal.
    fn open(
        &self,
        _nonce: &[u8; 12],
        _aad: &[u8],
        _payload: &mut [u8],
        _tag: &[u8; 16],
    ) -> Result<(), SessionError> {
        Err(SessionError::Unsupported)
    }
    /// Verify a short GMAC. Implementations must durably debit a shared per-key
    /// verification budget before each attempt, including failures (SP 800-38D, Appendix C).
    /// # Errors
    /// Inactive generation, exhausted budget or invalid tag.
    fn verify_gmac64(
        &self,
        _nonce: &[u8; 12],
        _message: &[u8],
        _tag: &[u8; 8],
    ) -> Result<(), SessionError> {
        Err(SessionError::Unsupported)
    }
    /// Compute a full GMAC over the authenticated plaintext frame.
    /// # Errors
    /// Unsupported profile or provider failure.
    fn gmac(&self, _nonce: &[u8; 12], _message: &[u8]) -> Result<[u8; 16], SessionError> {
        Err(SessionError::Unsupported)
    }
    /// Verify the full GMAC before exposing plaintext.
    /// # Errors
    /// Unsupported profile or authentication failure.
    fn verify_gmac(
        &self,
        _nonce: &[u8; 12],
        _message: &[u8],
        _tag: &[u8; 16],
    ) -> Result<(), SessionError> {
        Err(SessionError::Unsupported)
    }
    /// Produce the configured HMAC over header and plaintext payload into an exact tag.
    /// # Errors
    /// Unsupported selection or provider refusal.
    fn sign(&self, _message: &[u8], _tag: &mut [u8]) -> Result<(), SessionError> {
        Err(SessionError::Unsupported)
    }
    /// Constant-time verification of the configured exact-length plaintext HMAC.
    /// # Errors
    /// Authentication, unsupported selection or provider refusal.
    fn verify(&self, _message: &[u8], _tag: &[u8]) -> Result<(), SessionError> {
        Err(SessionError::Unsupported)
    }
}
/// Explicit opt-in to unauthenticated, unencrypted software-peer/lab traffic.
/// Key IDs, counters and peer-address filtering provide no cryptographic identity here.
pub struct Unprotected {
    /// Locally configured key metadata used for exact identity matching only.
    pub key_id: u32,
}
impl Protection for Unprotected {
    fn profile(&self) -> SecurityProfile {
        SecurityProfile {
            encryption: Encryption::None,
            signature: Signature::None,
        }
    }
    fn key_id(&self) -> u32 {
        self.key_id
    }
}
