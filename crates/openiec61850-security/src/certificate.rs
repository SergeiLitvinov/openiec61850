//! Opaque certificate/key-provider boundary and atomic metadata lifecycle.
//!
//! Standard baseline: IEC 62351-9:2023, Edition 2.0. Verification: `PROVISIONAL`.

use std::error::Error;
use std::fmt;
use std::num::NonZeroU64;

/// Opaque provider-owned credential/private-key handle.
///
/// The handle is an identifier, never private-key material.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CredentialHandle(NonZeroU64);

impl CredentialHandle {
    /// Creates a non-zero opaque handle.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Returns the provider-local identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Opaque provider-owned trust-store handle.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TrustStoreHandle(NonZeroU64);

impl TrustStoreHandle {
    /// Creates a non-zero opaque handle.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Returns the provider-local identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Monotonic provider configuration generation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CertificateGeneration(NonZeroU64);

impl CertificateGeneration {
    /// Creates a non-zero generation.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Returns the integer generation.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Purpose restricting how an opaque credential may be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialPurpose {
    /// TLS server authentication.
    TlsServer,
    /// TLS client authentication.
    TlsClient,
    /// IEC 62351-4 application/E2E protection.
    MmsEndToEnd,
    /// IEC 62351-6 GOOSE signing/authentication.
    Goose,
    /// IEC 62351-6 Sampled Values signing/authentication.
    SampledValues,
}

/// Non-secret metadata for one provider-owned credential generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialMetadata {
    /// Opaque credential/private-key handle.
    pub credential: CredentialHandle,
    /// Opaque trust store used to validate peers.
    pub trust_store: TrustStoreHandle,
    /// Atomic configuration generation.
    pub generation: CertificateGeneration,
    /// Credential purpose; incompatible reuse is forbidden.
    pub purpose: CredentialPurpose,
    /// Inclusive validity start in provider-defined UTC seconds.
    pub not_before_utc_s: u64,
    /// Exclusive validity end in provider-defined UTC seconds.
    pub not_after_utc_s: u64,
}

/// Certificate/key lifecycle failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateLifecycleError {
    /// Validity interval is empty or already expired at staging time.
    InvalidValidity,
    /// Candidate generation does not increase monotonically.
    StaleGeneration,
    /// No candidate is staged.
    NothingStaged,
    /// Candidate is not yet valid at activation time.
    NotYetValid,
    /// Active credential has expired or no active credential exists.
    NoUsableCredential,
    /// Candidate purpose differs from the active lifecycle purpose.
    PurposeMismatch,
}

impl fmt::Display for CertificateLifecycleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidValidity => formatter.write_str("invalid certificate validity interval"),
            Self::StaleGeneration => formatter.write_str("stale certificate generation"),
            Self::NothingStaged => formatter.write_str("no certificate generation is staged"),
            Self::NotYetValid => formatter.write_str("staged certificate is not yet valid"),
            Self::NoUsableCredential => formatter.write_str("no usable active credential"),
            Self::PurposeMismatch => formatter.write_str("certificate purpose mismatch"),
        }
    }
}

impl Error for CertificateLifecycleError {}

/// Successful atomic credential rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertificateRotation {
    /// Previously active metadata, absent when replacing a revoked credential.
    pub previous: Option<CredentialMetadata>,
    /// Newly active metadata.
    pub current: CredentialMetadata,
}

/// Provider-independent atomic credential-generation lifecycle.
///
/// This type owns metadata only. Secret loading, validation, signing, and zeroization remain inside
/// a concrete [`CertificateProvider`].
#[derive(Clone, Debug)]
pub struct CertificateLifecycle {
    purpose: CredentialPurpose,
    latest_generation: CertificateGeneration,
    active: Option<CredentialMetadata>,
    staged: Option<CredentialMetadata>,
}

impl CertificateLifecycle {
    /// Creates a lifecycle with one active usable generation.
    ///
    /// # Errors
    ///
    /// Returns a validity error when the initial generation is unusable at `now_utc_s`.
    pub fn new(
        active: CredentialMetadata,
        now_utc_s: u64,
    ) -> Result<Self, CertificateLifecycleError> {
        validate_interval(active, now_utc_s)?;
        if now_utc_s < active.not_before_utc_s {
            return Err(CertificateLifecycleError::NotYetValid);
        }
        Ok(Self {
            purpose: active.purpose,
            latest_generation: active.generation,
            active: Some(active),
            staged: None,
        })
    }

    /// Stages a newer generation without changing active sessions.
    ///
    /// Future-dated credentials may be staged. Failed staging leaves both generations unchanged.
    ///
    /// # Errors
    ///
    /// Returns validity, generation, or purpose errors.
    pub fn stage(
        &mut self,
        candidate: CredentialMetadata,
        now_utc_s: u64,
    ) -> Result<(), CertificateLifecycleError> {
        validate_interval(candidate, now_utc_s)?;
        if candidate.purpose != self.purpose {
            return Err(CertificateLifecycleError::PurposeMismatch);
        }
        if candidate.generation <= self.latest_generation {
            return Err(CertificateLifecycleError::StaleGeneration);
        }
        self.latest_generation = candidate.generation;
        self.staged = Some(candidate);
        Ok(())
    }

    /// Atomically activates a staged generation.
    ///
    /// # Errors
    ///
    /// Returns an error without changing active/staged state when no usable candidate exists.
    pub fn activate(
        &mut self,
        now_utc_s: u64,
    ) -> Result<CertificateRotation, CertificateLifecycleError> {
        let candidate = self
            .staged
            .ok_or(CertificateLifecycleError::NothingStaged)?;
        if now_utc_s < candidate.not_before_utc_s {
            return Err(CertificateLifecycleError::NotYetValid);
        }
        if now_utc_s >= candidate.not_after_utc_s {
            return Err(CertificateLifecycleError::InvalidValidity);
        }
        let previous = self.active;
        self.active = Some(candidate);
        self.staged = None;
        Ok(CertificateRotation {
            previous,
            current: candidate,
        })
    }

    /// Returns active usable metadata.
    ///
    /// # Errors
    ///
    /// Returns [`CertificateLifecycleError::NoUsableCredential`] if revoked or expired.
    pub fn active(&self, now_utc_s: u64) -> Result<CredentialMetadata, CertificateLifecycleError> {
        let active = self
            .active
            .ok_or(CertificateLifecycleError::NoUsableCredential)?;
        if now_utc_s < active.not_before_utc_s || now_utc_s >= active.not_after_utc_s {
            Err(CertificateLifecycleError::NoUsableCredential)
        } else {
            Ok(active)
        }
    }

    /// Revokes matching local metadata and returns whether anything changed.
    pub fn revoke(&mut self, credential: CredentialHandle) -> bool {
        let mut changed = false;
        if self
            .active
            .is_some_and(|active| active.credential == credential)
        {
            self.active = None;
            changed = true;
        }
        if self
            .staged
            .is_some_and(|staged| staged.credential == credential)
        {
            self.staged = None;
            changed = true;
        }
        changed
    }

    /// Discards a staged generation without affecting the active one.
    pub fn discard_staged(&mut self) {
        self.staged = None;
    }
}

/// Certificate chain presented for provider-defined validation.
#[derive(Clone, Copy)]
pub struct PeerCertificate<'a> {
    /// DER certificates, leaf first.
    pub chain_der: &'a [&'a [u8]],
    /// Expected DNS/device name when the protocol supplies one.
    pub expected_name: Option<&'a str>,
    /// Trust-store generation requested by the TLS/session policy.
    pub trust_store: TrustStoreHandle,
    /// Validation time in UTC seconds.
    pub now_utc_s: u64,
}

impl fmt::Debug for PeerCertificate<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerCertificate")
            .field("chain_certificates", &self.chain_der.len())
            .field("expected_name_present", &self.expected_name.is_some())
            .field("trust_store", &self.trust_store)
            .field("now_utc_s", &self.now_utc_s)
            .finish()
    }
}

/// Non-secret validated peer identity returned by a provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedPeerIdentity {
    /// Stable provider-derived principal.
    pub principal: String,
    /// Certificate fingerprint bytes; not an authorization decision.
    pub certificate_fingerprint: Vec<u8>,
    /// Trust-store/configuration generation used for validation.
    pub generation: CertificateGeneration,
}

/// Opt-in certificate, trust, and opaque-key provider.
pub trait CertificateProvider {
    /// Provider-specific failure.
    type Error: Error + Send + Sync + 'static;

    /// Returns currently selected credential metadata for a purpose.
    ///
    /// # Errors
    ///
    /// Returns a provider error when no usable credential exists.
    fn credential(
        &self,
        purpose: CredentialPurpose,
        now_utc_s: u64,
    ) -> Result<CredentialMetadata, Self::Error>;

    /// Validates a peer chain and returns identity claims, not authorization.
    ///
    /// # Errors
    ///
    /// Returns a provider error for chain, name, validity, revocation, or policy failure.
    fn validate_peer(
        &self,
        certificate: PeerCertificate<'_>,
    ) -> Result<ValidatedPeerIdentity, Self::Error>;

    /// Atomically reloads provider configuration and returns its new generation.
    ///
    /// # Errors
    ///
    /// A failed reload must retain the last known-good provider configuration.
    fn reload(&mut self) -> Result<CertificateGeneration, Self::Error>;
}

fn validate_interval(
    metadata: CredentialMetadata,
    now_utc_s: u64,
) -> Result<(), CertificateLifecycleError> {
    if metadata.not_before_utc_s >= metadata.not_after_utc_s
        || now_utc_s >= metadata.not_after_utc_s
    {
        Err(CertificateLifecycleError::InvalidValidity)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(generation: u64, not_before: u64, not_after: u64) -> CredentialMetadata {
        CredentialMetadata {
            credential: CredentialHandle::new(generation).expect("handle"),
            trust_store: TrustStoreHandle::new(1).expect("trust"),
            generation: CertificateGeneration::new(generation).expect("generation"),
            purpose: CredentialPurpose::TlsServer,
            not_before_utc_s: not_before,
            not_after_utc_s: not_after,
        }
    }

    #[test]
    fn stages_future_generation_and_activates_atomically() {
        let mut lifecycle = CertificateLifecycle::new(metadata(1, 0, 100), 10).expect("lifecycle");
        lifecycle.stage(metadata(2, 20, 200), 10).expect("stage");
        assert_eq!(
            lifecycle.activate(19),
            Err(CertificateLifecycleError::NotYetValid)
        );
        assert_eq!(lifecycle.active(19).expect("old").generation.get(), 1);
        let rotation = lifecycle.activate(20).expect("activate");
        assert_eq!(rotation.current.generation.get(), 2);
    }

    #[test]
    fn stale_stage_and_revocation_do_not_fall_back_silently() {
        let mut lifecycle = CertificateLifecycle::new(metadata(2, 0, 100), 1).expect("lifecycle");
        assert_eq!(
            lifecycle.stage(metadata(1, 0, 100), 1),
            Err(CertificateLifecycleError::StaleGeneration)
        );
        assert!(lifecycle.revoke(CredentialHandle::new(2).expect("handle")));
        assert_eq!(
            lifecycle.active(2),
            Err(CertificateLifecycleError::NoUsableCredential)
        );
        lifecycle
            .stage(metadata(3, 0, 200), 2)
            .expect("recovery stage");
        let rotation = lifecycle.activate(2).expect("recovery activation");
        assert!(rotation.previous.is_none());
        assert_eq!(rotation.current.generation.get(), 3);
    }
}
