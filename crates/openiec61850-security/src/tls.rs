//! Provider-neutral optional TLS record/session adapter.
//!
//! Standard baseline: IEC 62351-3:2023, Edition 2.0. Verification: `PROVISIONAL`.

use std::error::Error;

use crate::certificate::{
    CertificateGeneration, CredentialHandle, TrustStoreHandle, ValidatedPeerIdentity,
};

/// Explicit transport-security selection.
///
/// There is deliberately no opportunistic mode: a failed required handshake cannot downgrade to
/// plaintext without a new explicit application decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportSecurity {
    /// Plain TCP/OSI transport. No authenticated peer identity may be reported.
    Unsecured,
    /// TLS is mandatory before protocol bytes are exchanged.
    TlsRequired(TlsPolicy),
}

/// TLS endpoint role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsRole {
    /// Initiates a TLS connection.
    Client,
    /// Accepts a TLS connection.
    Server,
}

/// Negotiated TLS protocol version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsVersion {
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
}

/// Peer-certificate revocation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationPolicy {
    /// A current successful revocation result is mandatory.
    Required,
    /// Provider checks revocation when available and reports the result.
    BestEffort,
    /// Revocation is explicitly disabled and the channel must be marked weakened.
    Disabled,
}

/// Explicit set of TLS protocol versions permitted by policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsVersions(u8);

impl TlsVersions {
    const TLS12: u8 = 1 << 0;
    const TLS13: u8 = 1 << 1;

    /// Permits both TLS 1.2 and TLS 1.3.
    #[must_use]
    pub const fn tls12_and_13() -> Self {
        Self(Self::TLS12 | Self::TLS13)
    }

    /// Permits only TLS 1.2.
    #[must_use]
    pub const fn tls12_only() -> Self {
        Self(Self::TLS12)
    }

    /// Permits only TLS 1.3.
    #[must_use]
    pub const fn tls13_only() -> Self {
        Self(Self::TLS13)
    }

    /// Creates an empty invalid set, useful for configuration validation.
    #[must_use]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Returns whether a version is permitted.
    #[must_use]
    pub const fn contains(self, version: TlsVersion) -> bool {
        let bit = match version {
            TlsVersion::Tls12 => Self::TLS12,
            TlsVersion::Tls13 => Self::TLS13,
        };
        self.0 & bit != 0
    }

    const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Peer-certificate authentication requirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerAuthentication {
    /// A validated peer certificate is mandatory.
    Required,
    /// Provider may accept an absent certificate and must report no protected identity.
    Optional,
    /// Peer-certificate authentication is explicitly disabled.
    Disabled,
}

/// TLS session-resumption policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionResumption {
    /// Full handshakes only.
    Disabled,
    /// Provider-controlled resumption is permitted under the same current policy generation.
    Enabled,
}

/// Provider-neutral IEC 62351-3 policy bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsPolicy {
    /// Permitted protocol versions.
    pub versions: TlsVersions,
    /// Peer-certificate authentication policy.
    pub peer_authentication: PeerAuthentication,
    /// Revocation policy.
    pub revocation: RevocationPolicy,
    /// Session-resumption policy.
    pub resumption: SessionResumption,
    /// Monotonic handshake deadline duration.
    pub handshake_timeout_ms: u64,
    /// Maximum plaintext bytes accepted/emitted per adapter call.
    pub max_plaintext_octets: usize,
    /// Maximum ciphertext bytes accepted/emitted per adapter call.
    pub max_ciphertext_octets: usize,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            versions: TlsVersions::tls12_and_13(),
            peer_authentication: PeerAuthentication::Required,
            revocation: RevocationPolicy::Required,
            resumption: SessionResumption::Disabled,
            handshake_timeout_ms: 10_000,
            max_plaintext_octets: 1024 * 1024,
            max_ciphertext_octets: 1024 * 1024 + 64 * 1024,
        }
    }
}

impl TlsPolicy {
    /// Returns whether all structural bounds are usable.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        !self.versions.is_empty()
            && self.handshake_timeout_ms != 0
            && self.max_plaintext_octets != 0
            && self.max_ciphertext_octets >= self.max_plaintext_octets
    }
}

/// Inputs required to start a TLS session through an opt-in provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsSessionConfig<'a> {
    /// Client or server role.
    pub role: TlsRole,
    /// Validated policy.
    pub policy: TlsPolicy,
    /// Opaque local credential/private-key handle.
    pub credential: CredentialHandle,
    /// Opaque peer trust-store handle.
    pub trust_store: TrustStoreHandle,
    /// DNS/device name expected by a client, when applicable.
    pub expected_peer_name: Option<&'a str>,
    /// Monotonic time at which session creation starts.
    pub started_at_ms: u64,
}

/// Observable TLS handshake lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsState {
    /// Handshake needs more ciphertext or output draining.
    Handshaking,
    /// Protected application data may flow.
    Established,
    /// Local close-notify is being sent or peer close-notify was received.
    Closing,
    /// Session is terminal and cannot process more data.
    Closed,
}

/// Result of one bounded TLS adapter operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsProgress {
    /// Input prefix consumed.
    pub consumed: usize,
    /// Plaintext output prefix initialized by [`TlsSession::receive`].
    pub plaintext_produced: usize,
    /// Ciphertext output prefix initialized.
    pub ciphertext_produced: usize,
    /// Adapter needs additional peer ciphertext.
    pub wants_read: bool,
    /// Adapter retains TLS output that must be drained.
    pub wants_write: bool,
}

/// Established protected-channel metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsChannelInfo {
    /// Negotiated protocol version.
    pub version: TlsVersion,
    /// Provider/IANA cipher-suite identifier.
    pub cipher_suite: u16,
    /// Whether the session was resumed.
    pub resumed: bool,
    /// Whether revocation was successfully checked.
    pub revocation_checked: bool,
    /// Validated identity claims; authorization remains an application decision.
    pub peer_identity: ValidatedPeerIdentity,
    /// Credential/trust configuration generation bound to this channel.
    pub generation: CertificateGeneration,
}

/// One provider-created TLS session using caller-owned I/O buffers.
pub trait TlsSession {
    /// Provider-specific TLS failure.
    type Error: Error + Send + Sync + 'static;

    /// Returns the current lifecycle state.
    fn state(&self) -> TlsState;

    /// Processes peer ciphertext and writes plaintext/handshake output into caller buffers.
    ///
    /// # Errors
    ///
    /// Returns a provider error for authentication, framing, policy, deadline, or capacity failure.
    fn receive(
        &mut self,
        now_ms: u64,
        ciphertext: &[u8],
        plaintext_output: &mut [u8],
        ciphertext_output: &mut [u8],
    ) -> Result<TlsProgress, Self::Error>;

    /// Protects plaintext and writes TLS records into caller-owned output.
    ///
    /// # Errors
    ///
    /// Returns a provider error if the session is not established or output is insufficient.
    fn send(
        &mut self,
        plaintext: &[u8],
        ciphertext_output: &mut [u8],
    ) -> Result<TlsProgress, Self::Error>;

    /// Starts or continues an orderly TLS close.
    ///
    /// # Errors
    ///
    /// Returns a provider error if close-notify output cannot be produced.
    fn close(&mut self, ciphertext_output: &mut [u8]) -> Result<TlsProgress, Self::Error>;

    /// Whether an authenticated peer close-notify has been received.
    /// A raw transport EOF alone must never set this flag.
    fn peer_has_closed(&self) -> bool;

    /// Returns protected-channel metadata only after establishment.
    fn channel_info(&self) -> Option<&TlsChannelInfo>;
}

/// Opt-in TLS implementation provider.
pub trait TlsProvider {
    /// Concrete session type.
    type Session: TlsSession<Error = Self::Error>;
    /// Provider-specific TLS failure.
    type Error: Error + Send + Sync + 'static;

    /// Starts a session with no plaintext fallback.
    ///
    /// # Errors
    ///
    /// Returns a configuration, credential, provider, or initial-handshake error.
    fn start(&mut self, config: TlsSessionConfig<'_>) -> Result<Self::Session, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_bounded_mutual_authentication() {
        let policy = TlsPolicy::default();
        assert!(policy.is_valid());
        assert_eq!(policy.peer_authentication, PeerAuthentication::Required);
        assert_eq!(policy.revocation, RevocationPolicy::Required);
        assert_eq!(policy.resumption, SessionResumption::Disabled);
    }

    #[test]
    fn insecure_mode_is_explicit_and_never_opportunistic() {
        let profile = TransportSecurity::Unsecured;
        assert_eq!(profile, TransportSecurity::Unsecured);
        let invalid = TlsPolicy {
            versions: TlsVersions::none(),
            ..TlsPolicy::default()
        };
        assert!(!invalid.is_valid());
    }
}
