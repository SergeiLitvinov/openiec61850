//! Opt-in external history evidence; ordinary MMS metadata is insufficient.
use super::LogQueryCheckpoint;
use crate::journal::{
    BorrowedJournalCursor, BorrowedLogHistorySnapshot, HistoryWatermark, LogHistoryAssessment,
    LogHistoryProfile, LogHistoryReason, LogHistoryStatus, supports_recovery_selectors,
};
use crate::{
    client::MmsClientState,
    ied::{ClientIdentity as Arc, IedClient},
    journal::{JournalCursor, JournalName, JournalQuery, JournalStart},
    variable_access::ObjectName,
};
use alloc::vec::Vec;
use openiec61850_platform::ByteStream;
mod advance;

/// Local refusal to capture an external journal observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogHistoryCaptureError {
    /// Invalid metadata or inactive association.
    InvalidMetadata,
    /// The copied octets exceed the configured bound.
    ByteLimit,
    /// Storage could not be reserved for the owned observation.
    Allocation,
}

/// Trusted external observation input. No such fields are synthesized from ReadJournal.
/// Public data is an adapter assertion, not an authenticated receipt by itself.
#[derive(Clone, Copy)]
pub struct LogHistorySnapshot<'a> {
    /// Explicitly admitted source contract.
    pub profile: LogHistoryProfile,
    /// Authenticated stable source identity, independent of TCP address.
    pub source: &'a [u8],
    /// Source-issued immutable history namespace; never a library-generated reboot counter.
    pub history: &'a [u8],
    /// Exact observed journal scope/name.
    pub journal: ObjectName<'a>,
    /// Exact requested opaque TimeOfDay/EntryID pair, even when absent from retention.
    pub cursor: &'a JournalCursor,
    /// Original append position of that retained cursor; None means the anchor is absent.
    pub anchor_position: Option<u64>,
    /// First retained append position (inclusive).
    pub retained_from: u64,
    /// Next unallocated append position (exclusive retained end).
    pub next_position: u64,
    /// Local monotonic time when fresh coherent source evidence was obtained. Use the same
    /// clock domain across associations; this timestamp must not restart on reconnection.
    pub observed_at_ms: u64,
}

impl<'a> LogHistorySnapshot<'a> {
    /// Adapt a borrowed source snapshot to the owned client's exact checkpoint cursor.
    /// Performs no allocation, authorization or association binding.
    /// # Errors
    /// The source snapshot and supplied cursor carry different time or EntryID bytes.
    pub fn from_borrowed(
        snapshot: BorrowedLogHistorySnapshot<'a>,
        cursor: &'a JournalCursor,
    ) -> Result<Self, LogHistoryCaptureError> {
        if snapshot.cursor.time != cursor.time || snapshot.cursor.entry_id != cursor.entry_id {
            return Err(LogHistoryCaptureError::InvalidMetadata);
        }
        Ok(Self {
            profile: snapshot.profile,
            source: snapshot.source,
            history: snapshot.history,
            journal: snapshot.journal,
            cursor,
            anchor_position: snapshot.anchor_position,
            retained_from: snapshot.retained_from,
            next_position: snapshot.next_position,
            observed_at_ms: snapshot.observed_at_ms,
        })
    }
}
/// Copied, bounded, immutable external metadata bound to one original IED/MMS association.
/// No Debug serializes source/history identifiers. Creation performs no I/O or authentication.
pub struct LogHistoryObservation {
    identity: Arc<()>,
    association: Arc<()>,
    profile: LogHistoryProfile,
    source: Vec<u8>,
    history: Vec<u8>,
    journal: JournalName,
    cursor: JournalCursor,
    anchor_position: Option<u64>,
    retained_from: u64,
    next_position: u64,
    observed_at_ms: u64,
}
fn result(status: LogHistoryStatus, reason: LogHistoryReason) -> LogHistoryAssessment {
    LogHistoryAssessment { status, reason }
}
fn unverifiable(reason: LogHistoryReason) -> LogHistoryAssessment {
    result(LogHistoryStatus::Unverifiable, reason)
}
fn named(name: &JournalName, wire: ObjectName<'_>) -> bool {
    match (name, wire) {
        (JournalName::Vmd(a), ObjectName::VmdSpecific(b))
        | (JournalName::Association(a), ObjectName::AssociationSpecific(b)) => a == b,
        (JournalName::Domain(a, b), ObjectName::DomainSpecific { domain_id, item_id }) => {
            a == domain_id && b == item_id
        }
        _ => false,
    }
}
impl<S: ByteStream> IedClient<S> {
    /// Copy a snapshot only if it matches the source and history identities obtained
    /// from trusted application metadata for the current association.
    /// This comparison does not authenticate the transport or the snapshot.
    /// # Errors
    /// Identity mismatch, unsupported profile, or the same refusal as
    /// [`Self::capture_borrowed_log_history_observation`].
    pub fn capture_log_history_for_source(
        &self,
        snapshot: BorrowedLogHistorySnapshot<'_>,
        expected_source: &[u8],
        expected_history: &[u8],
        maximum_bytes: usize,
    ) -> Result<LogHistoryObservation, LogHistoryCaptureError> {
        self.capture_fresh_log_history_for_source(
            snapshot,
            expected_source,
            expected_history,
            maximum_bytes,
            snapshot.observed_at_ms,
            0,
        )
    }

    /// Capture source-bound evidence after checking its age against the local monotonic clock.
    /// The observation time and `now_ms` must use the same clock across associations.
    /// # Errors
    /// Stale or future evidence, or any refusal from
    /// [`Self::capture_log_history_for_source`].
    pub fn capture_fresh_log_history_for_source(
        &self,
        snapshot: BorrowedLogHistorySnapshot<'_>,
        expected_source: &[u8],
        expected_history: &[u8],
        maximum_bytes: usize,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<LogHistoryObservation, LogHistoryCaptureError> {
        if snapshot.source != expected_source || snapshot.history != expected_history {
            return Err(LogHistoryCaptureError::InvalidMetadata);
        }
        snapshot
            .validate(now_ms, maximum_age_ms)
            .map_err(|_| LogHistoryCaptureError::InvalidMetadata)?;
        self.capture_borrowed_log_history_observation(snapshot, maximum_bytes)
    }

    /// Copy already authenticated/coherent external history metadata under a copied-octet bound.
    /// The adapter owns profile validation, source authentication and fresh association binding.
    /// This method trusts those assertions; it cannot derive them from a successful ReadJournal.
    /// No I/O, sequence reset, history epoch generation or traversal mutation occurs.
    /// # Errors
    /// Inactive client, zero/exceeded byte bound, empty identity or inconsistent interval.
    pub fn capture_log_history_observation(
        &self,
        snapshot: LogHistorySnapshot<'_>,
        maximum_bytes: usize,
    ) -> Result<LogHistoryObservation, &'static str> {
        self.capture_borrowed_log_history_observation(
            BorrowedLogHistorySnapshot {
                profile: snapshot.profile,
                source: snapshot.source,
                history: snapshot.history,
                journal: snapshot.journal,
                cursor: BorrowedJournalCursor {
                    time: &snapshot.cursor.time,
                    entry_id: &snapshot.cursor.entry_id,
                },
                anchor_position: snapshot.anchor_position,
                retained_from: snapshot.retained_from,
                next_position: snapshot.next_position,
                observed_at_ms: snapshot.observed_at_ms,
            },
            maximum_bytes,
        )
        .map_err(|error| match error {
            LogHistoryCaptureError::InvalidMetadata => "invalid external journal history metadata",
            LogHistoryCaptureError::ByteLimit => "journal history byte limit",
            LogHistoryCaptureError::Allocation => "journal history allocation failed",
        })
    }

    /// Capture an owned observation directly from borrowed source, name and cursor bytes.
    /// # Errors
    /// Invalid metadata, byte quota refusal or allocation failure.
    pub fn capture_borrowed_log_history_observation(
        &self,
        snapshot: BorrowedLogHistorySnapshot<'_>,
        maximum_bytes: usize,
    ) -> Result<LogHistoryObservation, LogHistoryCaptureError> {
        if !matches!(self.state(), MmsClientState::Ready | MmsClientState::Busy)
            || maximum_bytes == 0
        {
            return Err(LogHistoryCaptureError::InvalidMetadata);
        }
        snapshot
            .validate_structure()
            .map_err(|_| LogHistoryCaptureError::InvalidMetadata)?;
        let mut bytes = 0usize;
        let mut add = |n: usize| -> Result<(), LogHistoryCaptureError> {
            bytes = bytes
                .checked_add(n)
                .filter(|n| *n <= maximum_bytes)
                .ok_or(LogHistoryCaptureError::ByteLimit)?;
            Ok(())
        };
        for field in [
            snapshot.source,
            snapshot.history,
            snapshot.cursor.time,
            snapshot.cursor.entry_id,
        ] {
            add(field.len())?;
        }
        let copy = |bytes: &[u8]| -> Result<Vec<u8>, LogHistoryCaptureError> {
            let mut owned = Vec::new();
            owned
                .try_reserve_exact(bytes.len())
                .map_err(|_| LogHistoryCaptureError::Allocation)?;
            owned.extend_from_slice(bytes);
            Ok(owned)
        };
        let journal = match snapshot.journal {
            ObjectName::VmdSpecific(v) => {
                add(v.len())?;
                JournalName::Vmd(copy(v)?)
            }
            ObjectName::AssociationSpecific(v) => {
                add(v.len())?;
                JournalName::Association(copy(v)?)
            }
            ObjectName::DomainSpecific { domain_id, item_id } => {
                add(domain_id.len())?;
                add(item_id.len())?;
                JournalName::Domain(copy(domain_id)?, copy(item_id)?)
            }
        };
        Ok(LogHistoryObservation {
            identity: self.control_identity.clone(),
            association: self.client.identity.clone(),
            profile: snapshot.profile,
            source: copy(snapshot.source)?,
            history: copy(snapshot.history)?,
            journal,
            cursor: JournalCursor {
                time: copy(snapshot.cursor.time)?,
                entry_id: copy(snapshot.cursor.entry_id)?,
            },
            anchor_position: snapshot.anchor_position,
            retained_from: snapshot.retained_from,
            next_position: snapshot.next_position,
            observed_at_ms: snapshot.observed_at_ms,
        })
    }
}
impl LogHistoryObservation {
    fn borrowed(&self) -> BorrowedLogHistorySnapshot<'_> {
        let journal = match &self.journal {
            JournalName::Vmd(v) => ObjectName::VmdSpecific(v),
            JournalName::Domain(domain_id, item_id) => {
                ObjectName::DomainSpecific { domain_id, item_id }
            }
            JournalName::Association(v) => ObjectName::AssociationSpecific(v),
        };
        BorrowedLogHistorySnapshot {
            profile: self.profile,
            source: &self.source,
            history: &self.history,
            journal,
            cursor: BorrowedJournalCursor {
                time: &self.cursor.time,
                entry_id: &self.cursor.entry_id,
            },
            anchor_position: self.anchor_position,
            retained_from: self.retained_from,
            next_position: self.next_position,
            observed_at_ms: self.observed_at_ms,
        }
    }
    pub(super) fn phase_matches<S: ByteStream>(
        &self,
        client: &IedClient<S>,
        since_ms: u64,
    ) -> bool {
        matches!(client.state(), MmsClientState::Ready | MmsClientState::Busy)
            && Arc::ptr_eq(&self.identity, &client.control_identity)
            && Arc::ptr_eq(&self.association, &client.client.identity)
            && self.observed_at_ms >= since_ms
    }
    fn admissible<S: ByteStream>(
        &self,
        client: &IedClient<S>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<(), LogHistoryAssessment> {
        if !matches!(
            self.profile,
            LogHistoryProfile::AppendOnlyRetainedAnchor
                | LogHistoryProfile::AppendOnlyDenseRetainedAnchor
                | LogHistoryProfile::AppendOnlyReverseRetainedAnchor
        ) {
            return Err(result(
                LogHistoryStatus::Unsupported,
                LogHistoryReason::ProfileUnsupported,
            ));
        }
        if !matches!(client.state(), MmsClientState::Ready | MmsClientState::Busy)
            || !Arc::ptr_eq(&self.identity, &client.control_identity)
            || !Arc::ptr_eq(&self.association, &client.client.identity)
        {
            return Err(unverifiable(LogHistoryReason::AssociationMismatch));
        }
        self.borrowed().validate(now_ms, maximum_age_ms)
    }
}
/// Borrows the original checkpoint and a qualified original-association observation.
/// Positive assessment is conditional on the trusted adapter's external source contract.
/// This is not a standard MMS continuity certificate and does not resume a traversal.
pub struct LogHistoryAnchor<'a> {
    checkpoint: &'a LogQueryCheckpoint,
    observation: &'a LogHistoryObservation,
}
impl LogQueryCheckpoint {
    /// Bind a retained anchor on the original association; no evidence yields Unverifiable.
    /// Supports forward VMD/domain queries. Inclusive time selectors and variable filters
    /// require the ordinary retained-anchor profile. A time stop requires ordered dated bounds.
    /// # Errors
    /// Missing/stale/mismatched evidence, unsupported scope or absent anchor.
    pub fn bind_history<'a, S: ByteStream>(
        &'a self,
        client: &IedClient<S>,
        observation: Option<&'a LogHistoryObservation>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<LogHistoryAnchor<'a>, LogHistoryAssessment> {
        let observation =
            self.check_history_observation(client, observation, now_ms, maximum_age_ms)?;
        if observation.anchor_position.is_none() {
            return Err(unverifiable(LogHistoryReason::AnchorAbsent));
        }
        Ok(LogHistoryAnchor {
            checkpoint: self,
            observation,
        })
    }

    fn check_history_observation<'a, S: ByteStream>(
        &self,
        client: &IedClient<S>,
        observation: Option<&'a LogHistoryObservation>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<&'a LogHistoryObservation, LogHistoryAssessment> {
        if !self.is_original_client(client) {
            return Err(unverifiable(LogHistoryReason::AssociationMismatch));
        }
        let observation = observation.ok_or_else(|| unverifiable(LogHistoryReason::NoEvidence))?;
        if !supports_recovery_selectors(
            observation.profile,
            self.start(),
            self.stop(),
            !self.filters().is_empty(),
            self.initial_after().is_some(),
        ) || matches!(self.journal(), JournalName::Association(_))
        {
            return Err(result(
                LogHistoryStatus::Unsupported,
                LogHistoryReason::QueryUnsupported,
            ));
        }
        observation.admissible(client, now_ms, maximum_age_ms)?;
        if matches!(self.start(), Some(JournalStart::Entry(_))) && !self.entry_start_verified() {
            return Err(unverifiable(LogHistoryReason::ContextChanged));
        }
        if observation.journal != *self.journal() || observation.cursor != *self.cursor() {
            return Err(unverifiable(LogHistoryReason::ContextChanged));
        }
        Ok(observation)
    }
}
impl LogHistoryAnchor<'_> {
    /// Assess the exact original logical query on an active current association. This pure check
    /// consumes no budgets, refreshes no deadline and performs no reads/retries/LCB writes.
    /// `query.after` is the original initial lower cursor, not a replacement context.
    /// Observed positions belong to the external profile, never to parsed EntryID bytes.
    pub fn assess_resume<S: ByteStream>(
        &self,
        client: &IedClient<S>,
        query: JournalQuery<'_>,
        observation: Option<&LogHistoryObservation>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> LogHistoryAssessment {
        let checkpoint = self.checkpoint;
        if !named(checkpoint.journal(), query.name)
            || checkpoint.start() != query.start
            || checkpoint.stop() != query.stop
            || checkpoint.initial_after() != query.after
            || !checkpoint
                .filters()
                .iter()
                .map(Vec::as_slice)
                .eq(query.variables.iter().copied())
        {
            return unverifiable(LogHistoryReason::ContextChanged);
        }
        self.assess_observation(client, observation, now_ms, maximum_age_ms)
    }
    fn assess_observation<S: ByteStream>(
        &self,
        client: &IedClient<S>,
        observation: Option<&LogHistoryObservation>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> LogHistoryAssessment {
        let Some(current) = observation else {
            return unverifiable(LogHistoryReason::NoEvidence);
        };
        if let Err(refusal) = current.admissible(client, now_ms, maximum_age_ms) {
            return refusal;
        }
        if !supports_recovery_selectors(
            current.profile,
            self.checkpoint.start(),
            self.checkpoint.stop(),
            !self.checkpoint.filters().is_empty(),
            self.checkpoint.initial_after().is_some(),
        ) {
            return result(
                LogHistoryStatus::Unsupported,
                LogHistoryReason::QueryUnsupported,
            );
        }
        self.observation
            .borrowed()
            .assess_resume(Some(current.borrowed()), now_ms, maximum_age_ms)
    }
}

// Owned form is constructed only while the original association can qualify its evidence.
// Moving it after disconnect does not reassert authentication on that disconnected channel.
pub(super) struct OwnedLogHistoryAnchor {
    pub(super) checkpoint: LogQueryCheckpoint,
    observation: LogHistoryObservation,
    watermark: HistoryWatermark,
}
impl OwnedLogHistoryAnchor {
    pub(super) fn advance<S: ByteStream>(
        &self,
        checkpoint: LogQueryCheckpoint,
        observation: LogHistoryObservation,
        client: &IedClient<S>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<Self, LogHistoryAssessment> {
        let validation = advance::validate(
            self,
            &checkpoint,
            &observation,
            client,
            now_ms,
            maximum_age_ms,
        );
        if validation
            .as_ref()
            .err()
            .is_none_or(|a| a.invalidates_checkpoint())
        {
            self.watermark.check(observation.borrowed())?;
        }
        validation?;
        Ok(Self {
            checkpoint,
            watermark: observation.borrowed().into(),
            observation,
        })
    }
    pub(super) fn qualify<S: ByteStream>(
        checkpoint: LogQueryCheckpoint,
        observation: LogHistoryObservation,
        client: &IedClient<S>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<Self, LogHistoryAssessment> {
        checkpoint.bind_history(client, Some(&observation), now_ms, maximum_age_ms)?;
        Ok(Self {
            checkpoint,
            watermark: observation.borrowed().into(),
            observation,
        })
    }
    pub(super) fn query<'a>(&'a self, variables: &'a [&'a [u8]]) -> JournalQuery<'a> {
        let name = match self.checkpoint.journal() {
            JournalName::Vmd(v) => ObjectName::VmdSpecific(v),
            JournalName::Domain(domain_id, item_id) => {
                ObjectName::DomainSpecific { domain_id, item_id }
            }
            JournalName::Association(v) => ObjectName::AssociationSpecific(v),
        };
        JournalQuery {
            name,
            start: self.checkpoint.start(),
            stop: self.checkpoint.stop(),
            variables,
            after: self.checkpoint.initial_after(),
        }
    }
    pub(super) fn assess<S: ByteStream>(
        &self,
        client: &IedClient<S>,
        observation: Option<&LogHistoryObservation>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> LogHistoryAssessment {
        let assessment = LogHistoryAnchor {
            checkpoint: &self.checkpoint,
            observation: &self.observation,
        }
        .assess_observation(client, observation, now_ms, maximum_age_ms);
        observation.map_or(assessment, |current| {
            self.watermark.qualify(current.borrowed(), assessment)
        })
    }

    pub(super) fn record_observation(&mut self, observation: &LogHistoryObservation) {
        self.watermark = observation.borrowed().into();
    }
}
