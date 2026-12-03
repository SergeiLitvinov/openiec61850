//! Application-side journal evidence bound to one mutually authenticated TLS 1.3 session.
//! The application carries the snapshot, challenge and tag outside MMS. Source authorization,
//! coherent storage and rollback-safe history epochs belong to the application.
use super::{TlsRequiredStream, WriteState};
use crate::rustls::RustlsSession;
use openiec61850_mms::{
    IedClient,
    ied::logs::{LogHistoryCaptureError, LogHistoryObservation},
    journal::{BorrowedJournalCursor, BorrowedLogHistorySnapshot, LogHistoryProfile},
    variable_access::ObjectName,
};
use openiec61850_platform::{ByteStream, MonotonicClock};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

mod record;
use openiec61850_server::{
    authorization::{AuthenticationEvidence, AuthorizationPolicy, AuthorizationSubject},
    connection_set::{MmsServerConnections, ServerConnectionId},
    fixed_model::{FixedMmsModel, JournalHistoryRequest},
};
pub use record::{JOURNAL_REPLY_BYTES, JournalEvidenceQuery};

/// Hosted source that invalidates all prior checkpoints when a journal is
/// reinstalled. Activate the journal with `FixedMmsModel::activate_journal_epoch`
/// and provision that epoch to clients through the trusted application channel.
pub struct MountedJournalSource<'a> {
    /// Server leaf certificate fingerprint.
    pub fingerprint: &'a [u8; 32],
    /// Exact MMS journal name.
    pub journal: ObjectName<'a>,
    /// Position guarantees provided by the store.
    pub profile: LogHistoryProfile,
}

impl MountedJournalSource<'_> {
    /// Read the epoch from the same model being queried on every request.
    /// An inactive or replaced store cannot answer a request for its predecessor.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    pub fn reply<S: ByteStream, C: MonotonicClock, D: ByteStream, K: MonotonicClock>(
        &self,
        connections: &mut MmsServerConnections<TlsRequiredStream<S, RustlsSession, C>>,
        id: ServerConnectionId,
        carrier: &TlsRequiredStream<D, RustlsSession, K>,
        model: &FixedMmsModel,
        policy: &(impl AuthorizationPolicy + ?Sized),
        now_ms: u64,
        request: &[u8],
        tag: &[u8; 32],
    ) -> Option<[u8; JOURNAL_REPLY_BYTES]> {
        let epoch = model.journal_epoch(self.journal)?;
        HostedJournalSource {
            fingerprint: self.fingerprint,
            journal: self.journal,
            profile: self.profile,
            history: &epoch,
        }
        .reply(
            connections,
            id,
            carrier,
            model,
            policy,
            now_ms,
            request,
            tag,
        )
    }
}

/// Server-owned identity and history contract for one journal.
#[derive(Clone, Copy)]
pub struct HostedJournalSource<'a> {
    /// Fingerprint of the server leaf certificate on the MMS association.
    pub fingerprint: &'a [u8; 32],
    /// Current authoritative epoch for this journal.
    pub history: &'a [u8],
    /// Exact MMS journal name.
    pub journal: ObjectName<'a>,
    /// Position guarantees provided by the store.
    pub profile: LogHistoryProfile,
}

impl HostedJournalSource<'_> {
    /// Answer one complete request on its authenticated route. Pass the current
    /// server polling time and the policy used for MMS journal access. Each
    /// invocation checks the live association, source configuration and policy.
    /// Any refusal yields no reply bytes.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    pub fn reply<S: ByteStream, C: MonotonicClock, D: ByteStream, K: MonotonicClock>(
        &self,
        connections: &mut MmsServerConnections<TlsRequiredStream<S, RustlsSession, C>>,
        id: ServerConnectionId,
        carrier: &TlsRequiredStream<D, RustlsSession, K>,
        model: &FixedMmsModel,
        policy: &(impl AuthorizationPolicy + ?Sized),
        now_ms: u64,
        request: &[u8],
        tag: &[u8; 32],
    ) -> Option<[u8; JOURNAL_REPLY_BYTES]> {
        let (association, stream) = connections.live_association(id, now_ms)?;
        let query = stream.verify_routed_request(carrier, request, tag)?;
        if query.journal != self.journal
            || query.history != self.history
            || query.profile != self.profile
        {
            return None;
        }
        let subject = AuthorizationSubject {
            association,
            principal: Some(&stream.channel_info()?.peer_identity.principal),
            evidence: AuthenticationEvidence {
                acse: false,
                tls: true,
            },
        };
        let snapshot = model
            .journal_history_snapshot_authorized(
                JournalHistoryRequest {
                    journal: self.journal,
                    cursor: query.cursor,
                    source: self.fingerprint,
                    history: self.history,
                    profile: self.profile,
                    observed_at_ms: now_ms,
                },
                subject,
                policy,
            )
            .ok()?;
        stream.journal_history_reply(&query, snapshot)
    }
}

fn profile_code(profile: LogHistoryProfile) -> Option<u8> {
    match profile {
        LogHistoryProfile::Unsupported => None,
        LogHistoryProfile::AppendOnlyRetainedAnchor => Some(1),
        LogHistoryProfile::AppendOnlyDenseRetainedAnchor => Some(2),
        LogHistoryProfile::AppendOnlyReverseRetainedAnchor => Some(3),
    }
}

fn context(snapshot: BorrowedLogHistorySnapshot<'_>, challenge: &[u8; 32]) -> Option<[u8; 32]> {
    fn field(hash: &mut Sha256, bytes: &[u8]) {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    snapshot.validate(snapshot.observed_at_ms, 0).ok()?;
    let profile = profile_code(snapshot.profile)?;
    let mut hash = Sha256::new();
    hash.update(challenge);
    hash.update([profile]);
    field(&mut hash, snapshot.source);
    field(&mut hash, snapshot.history);
    match snapshot.journal {
        ObjectName::VmdSpecific(item) => {
            hash.update([0]);
            field(&mut hash, item);
        }
        ObjectName::DomainSpecific { domain_id, item_id } => {
            hash.update([1]);
            field(&mut hash, domain_id);
            field(&mut hash, item_id);
        }
        ObjectName::AssociationSpecific(_) => return None,
    }
    field(&mut hash, snapshot.cursor.time);
    field(&mut hash, snapshot.cursor.entry_id);
    hash.update([u8::from(snapshot.anchor_position.is_some())]);
    if let Some(position) = snapshot.anchor_position {
        hash.update(position.to_be_bytes());
    }
    for value in [
        snapshot.retained_from,
        snapshot.next_position,
        snapshot.observed_at_ms,
    ] {
        hash.update(value.to_be_bytes());
    }
    Some(hash.finalize().into())
}

impl<S: ByteStream, C: MonotonicClock> TlsRequiredStream<S, RustlsSession, C> {
    fn history_tag(
        &self,
        server: bool,
        snapshot: BorrowedLogHistorySnapshot<'_>,
        challenge: &[u8; 32],
    ) -> Option<[u8; 32]> {
        self.channel_tag(
            server,
            b"EXPORTER-openiec61850-journal-history-v1",
            &context(snapshot, challenge)?,
        )
    }

    fn channel_tag(
        &self,
        server: bool,
        label: &'static [u8],
        digest: &[u8; 32],
    ) -> Option<[u8; 32]> {
        if self.transport.is_none() || self.eof || self.write_state != WriteState::Open {
            return None;
        }
        self.session.journal_tag(server, label, digest)
    }

    /// Authenticate a coherent snapshot already authorized for this server-side connection.
    /// Use the server certificate fingerprint as source and the client's fresh challenge.
    #[must_use]
    pub fn journal_history_tag(
        &self,
        snapshot: BorrowedLogHistorySnapshot<'_>,
        challenge: &[u8; 32],
    ) -> Option<[u8; 32]> {
        self.history_tag(true, snapshot, challenge)
    }
}

/// Verify and capture a fresh snapshot on the original protected IED client. The caller
/// supplies its own outstanding challenge and expected history epoch. Consume the challenge
/// once on success. Observation and verification times must use the same monotonic domain.
///
/// # Errors
/// Inactive channel, invalid tag, source, history or age, or capture capacity exceeded.
#[allow(
    clippy::too_many_arguments,
    reason = "Keep explicit arguments and the existing call signature"
)]
pub fn capture_journal_history<S: ByteStream, C: MonotonicClock>(
    client: &IedClient<TlsRequiredStream<S, RustlsSession, C>>,
    snapshot: BorrowedLogHistorySnapshot<'_>,
    challenge: &[u8; 32],
    tag: &[u8; 32],
    expected_history: &[u8],
    maximum_bytes: usize,
    now_ms: u64,
    maximum_age_ms: u64,
) -> Result<LogHistoryObservation, LogHistoryCaptureError> {
    verify_capture(
        client,
        snapshot,
        challenge,
        tag,
        expected_history,
        maximum_bytes,
        snapshot.observed_at_ms,
        now_ms,
        maximum_age_ms,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep explicit arguments and the existing call signature"
)]
fn verify_capture<S: ByteStream, C: MonotonicClock>(
    client: &IedClient<TlsRequiredStream<S, RustlsSession, C>>,
    snapshot: BorrowedLogHistorySnapshot<'_>,
    challenge: &[u8; 32],
    tag: &[u8; 32],
    expected_history: &[u8],
    maximum_bytes: usize,
    local_observation_ms: u64,
    now_ms: u64,
    maximum_age_ms: u64,
) -> Result<LogHistoryObservation, LogHistoryCaptureError> {
    let invalid = LogHistoryCaptureError::InvalidMetadata;
    let stream = client.transport().ok_or(invalid)?;
    let expected = stream
        .history_tag(false, snapshot, challenge)
        .ok_or(invalid)?;
    if !bool::from(expected.ct_eq(tag)) {
        return Err(invalid);
    }
    let source = &stream
        .channel_info()
        .ok_or(invalid)?
        .peer_identity
        .certificate_fingerprint;
    client.capture_fresh_log_history_for_source(
        BorrowedLogHistorySnapshot {
            observed_at_ms: local_observation_ms,
            ..snapshot
        },
        source,
        expected_history,
        maximum_bytes,
        now_ms,
        maximum_age_ms,
    )
}

/// Outstanding single-use challenge on the borrowed client association. Sending
/// the challenge and receiving the reply use the application's evidence channel.
pub struct PendingJournalObservation<'a, S: ByteStream, C: MonotonicClock> {
    client: &'a IedClient<TlsRequiredStream<S, RustlsSession, C>>,
    journal: ObjectName<'a>,
    cursor: BorrowedJournalCursor<'a>,
    history: &'a [u8],
    profile: LogHistoryProfile,
    challenge: [u8; 32],
    started_ms: u64,
    maximum_age_ms: u64,
}

impl<'a, S: ByteStream, C: MonotonicClock> PendingJournalObservation<'a, S, C> {
    /// Start a locally timed observation. The source must capture its authorized
    /// coordinates after receiving the challenge. Use a common client clock epoch
    /// for all connections participating in recovery.
    ///
    /// # Errors
    /// No active TLS channel, invalid selector or unavailable cryptographic randomness.
    pub fn begin(
        client: &'a IedClient<TlsRequiredStream<S, RustlsSession, C>>,
        journal: ObjectName<'a>,
        cursor: BorrowedJournalCursor<'a>,
        history: &'a [u8],
        profile: LogHistoryProfile,
        maximum_age_ms: u64,
    ) -> Result<Self, LogHistoryCaptureError> {
        let invalid = LogHistoryCaptureError::InvalidMetadata;
        let stream = client.transport().ok_or(invalid)?;
        if stream
            .channel_info()
            .is_none_or(|info| info.version != crate::tls::TlsVersion::Tls13)
            || stream.eof
            || stream.transport.is_none()
            || stream.write_state != WriteState::Open
            || matches!(journal, ObjectName::AssociationSpecific(_))
            || history.is_empty()
            || cursor.entry_id.is_empty()
            || profile == LogHistoryProfile::Unsupported
            || openiec61850_mms::iec_values::MmsBinaryTime::from_octets(cursor.time).is_err()
        {
            return Err(invalid);
        }
        let mut challenge = [0; 32];
        ::rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut challenge)
            .map_err(|_| invalid)?;
        Ok(Self {
            client,
            journal,
            cursor,
            history,
            profile,
            challenge,
            started_ms: stream.clock.try_now_ms().ok_or(invalid)?,
            maximum_age_ms,
        })
    }

    /// Send these bytes with the requested journal, cursor, epoch and profile.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.challenge
    }

    /// Consume the request and verify a freshly captured source reply. Authenticate the
    /// original server timestamp; use the local challenge start as the conservative
    /// observation time for subsequent client freshness and continuity assessments.
    ///
    /// # Errors
    /// Query mismatch, expired request, regressing clock, authentication or copy failure.
    pub fn finish(
        self,
        snapshot: BorrowedLogHistorySnapshot<'_>,
        tag: &[u8; 32],
        maximum_bytes: usize,
    ) -> Result<LogHistoryObservation, LogHistoryCaptureError> {
        let invalid = LogHistoryCaptureError::InvalidMetadata;
        if snapshot.journal != self.journal
            || snapshot.cursor != self.cursor
            || snapshot.profile != self.profile
            || snapshot.history != self.history
        {
            return Err(invalid);
        }
        let now = self
            .client
            .transport()
            .ok_or(invalid)?
            .clock
            .try_now_ms()
            .ok_or(invalid)?;
        verify_capture(
            self.client,
            snapshot,
            &self.challenge,
            tag,
            self.history,
            maximum_bytes,
            self.started_ms,
            now,
            self.maximum_age_ms,
        )
    }
}
