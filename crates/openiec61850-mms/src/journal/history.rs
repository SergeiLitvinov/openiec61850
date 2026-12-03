//! Allocation-free external journal-history assessment shared by owned and caller paths.
use super::{BorrowedJournalCursor, JournalStart, JournalStop};
use crate::{iec_values::MmsBinaryTime, variable_access::ObjectName};

fn dated_time(bytes: &[u8]) -> Option<u64> {
    MmsBinaryTime::from_octets(bytes)
        .and_then(MmsBinaryTime::unix_milliseconds_utc)
        .ok()
}

#[cfg(test)]
#[test]
fn recovery_time_validation_distinguishes_time_of_day_from_invalid_time() {
    let time_of_day = [0, 0, 0, 7];
    let invalid = [0xff; 4];
    assert!(recovery_times_match(
        &time_of_day,
        None,
        [&time_of_day[..]].into_iter()
    ));
    assert!(!recovery_times_match(
        &time_of_day,
        None,
        [&invalid[..]].into_iter()
    ));
    assert!(!recovery_times_match(&invalid, None, core::iter::empty()));
    assert!(!supports_recovery_selectors(
        LogHistoryProfile::AppendOnlyRetainedAnchor,
        Some(JournalStart::Time(&invalid)),
        None,
        true,
        false,
    ));
}

pub(crate) fn recovery_times_match<'a>(
    begin: &[u8],
    end: Option<&[u8]>,
    mut times: impl Iterator<Item = &'a [u8]>,
) -> bool {
    let Ok(begin) = MmsBinaryTime::from_octets(begin) else {
        return false;
    };
    // A valid time-of-day start supplies no date for an absolute comparison.
    let Ok(begin) = begin.unix_milliseconds_utc() else {
        return end.is_none() && times.all(|time| MmsBinaryTime::from_octets(time).is_ok());
    };
    let end = match end {
        Some(end) => {
            let Some(end) = dated_time(end) else {
                return false;
            };
            end
        }
        None => u64::MAX,
    };
    times.all(|time| dated_time(time).is_some_and(|time| (begin..=end).contains(&time)))
}

pub(crate) fn supports_recovery_selectors(
    profile: LogHistoryProfile,
    start: Option<JournalStart<'_>>,
    stop: Option<JournalStop<'_>>,
    filtered: bool,
    initial_after: bool,
) -> bool {
    if matches!(stop, Some(JournalStop::Entries(count)) if count < 0) {
        return profile == LogHistoryProfile::AppendOnlyReverseRetainedAnchor
            && start.is_none()
            && !filtered;
    }
    if profile == LogHistoryProfile::AppendOnlyReverseRetainedAnchor {
        return false;
    }
    if (filtered || start.is_some() || matches!(stop, Some(JournalStop::Time(_))))
        && profile != LogHistoryProfile::AppendOnlyRetainedAnchor
    {
        return false;
    }
    if matches!(start, Some(JournalStart::Entry(_))) {
        return entry_start_recovery_id(start, stop, initial_after).is_some();
    }
    if let Some(JournalStart::Time(begin)) = start
        && MmsBinaryTime::from_octets(begin).is_err()
    {
        return false;
    }
    match stop {
        Some(JournalStop::Entries(count)) => count > 0,
        Some(JournalStop::Time(end)) => {
            let Some(JournalStart::Time(begin)) = start else {
                return false;
            };
            matches!((dated_time(begin), dated_time(end)), (Some(begin), Some(end)) if begin <= end)
        }
        None => true,
    }
}

pub(crate) fn entry_start_recovery_id<'a>(
    start: Option<JournalStart<'a>>,
    stop: Option<JournalStop<'_>>,
    initial_after: bool,
) -> Option<&'a [u8]> {
    match start {
        Some(JournalStart::Entry(id))
            if !initial_after
                && (stop.is_none() || matches!(stop, Some(JournalStop::Entries(n)) if n > 0)) =>
        {
            Some(id)
        }
        _ => None,
    }
}

/// Explicit external source contract, not an IEC/MMS wire extension or inferred device epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogHistoryProfile {
    /// No supported source-history contract has been admitted.
    Unsupported,
    /// Trusted source has immutable append positions, contiguous prefix-only retention and
    /// stable source/history namespaces. Positions are separate from opaque MMS EntryIDs.
    /// Each fresh coherent observation binds the exact cursor to its original append position.
    /// The engineered journal's forward exclusive-cursor traversal must preserve that order.
    /// Reuse/reset/rollback must change history identity; the position space must never wrap.
    /// The adapter must authenticate identity/freshness on the stated association and verify
    /// this source contract independently. Merely filling in fields establishes none of it.
    /// Position spacing may be sparse; a numerical gap after an absent anchor proves no
    /// unread-record loss without the separately admitted dense contract.
    AppendOnlyRetainedAnchor,
    /// The retained-anchor contract, additionally with dense positions increasing by exactly
    /// one for every journal entry, and unfiltered forward traversal returning that exact order.
    /// This separately admitted contract permits counted anchor advancement; the ordinary
    /// retained-anchor profile makes no dense-position assertion. A trusted production adapter
    /// must verify this property independently, not infer it from EntryID bytes or page counts.
    AppendOnlyDenseRetainedAnchor,
    /// Immutable append positions and unfiltered reverse exclusive-cursor traversal.
    /// The adapter must establish that the retention boundary has not advanced since
    /// the original query began. The client checks that it remains unchanged across observations.
    AppendOnlyReverseRetainedAnchor,
}
/// Evidence-qualified outcome, only under the explicitly admitted external profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogHistoryStatus {
    /// Fresh source evidence retains the identical anchor in the same immutable history.
    ContinuityProven,
    /// Dense source positions prove unread eviction or a gap in the admitted dense traversal.
    LossDetected,
    /// Evidence is absent, stale, changed, inconsistent or insufficient.
    Unverifiable,
    /// The explicit source/query profile is unsupported.
    Unsupported,
}
/// Stable native assessment reason; these codes never reinterpret an EntryID numerically.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogHistoryReason {
    /// Fresh retained identical anchor under the admitted profile.
    RetainedAnchor,
    /// Ordinary wire cursors or an empty tail provide no external evidence.
    NoEvidence,
    /// No supported external source profile.
    ProfileUnsupported,
    /// Filtering, time/start bounds, reverse count or association-scoped journal.
    QueryUnsupported,
    /// Logical journal/query/filter/original lower cursor changed.
    ContextChanged,
    /// Observation was captured on a different IED/MMS association or an inactive client.
    AssociationMismatch,
    /// Authenticated source identity changed.
    SourceChanged,
    /// History namespace changed; positions are no longer comparable.
    HistoryChanged,
    /// New metadata is older than the admitted observation or retention/frontier regressed.
    MetadataRegression,
    /// Observation exceeds the caller's freshness bound.
    StaleEvidence,
    /// Observation is in the future relative to the supplied monotonic time.
    ClockRegression,
    /// Same opaque cursor now has a different append position.
    AnchorReused,
    /// Anchor is absent; absence alone proves no unread-record loss.
    AnchorAbsent,
    /// Retained interval/anchor information is internally inconsistent.
    InconsistentMetadata,
    /// Dense retained prefix advanced beyond the first position after the checkpoint.
    UnreadRecordsEvicted,
    /// Dense source positions prove that the copied forward interval omitted records.
    RecordsSkipped,
    /// Dense position/count arithmetic is inconsistent, reversed or exhausted.
    PositionMismatch,
    /// The source retention boundary advanced, so unread older records cannot be assured.
    ReverseRetentionAdvanced,
}
/// Detached assessment only; grants no fresh quota/deadline or automatic replay/read/purge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogHistoryAssessment {
    /// Qualification under the explicit source contract.
    pub status: LogHistoryStatus,
    /// Native reason, kept separate from any remote application error.
    pub reason: LogHistoryReason,
}

impl LogHistoryAssessment {
    /// A proven gap or a reused immutable anchor permanently invalidates this traversal.
    /// Reuse alone does not prove any particular number of missing records.
    pub(crate) fn invalidates_checkpoint(self) -> bool {
        self.status == LogHistoryStatus::LossDetected
            || self.reason == LogHistoryReason::AnchorReused
    }
}

/// Borrowed, externally authenticated/coherent source assertion. No association identity,
/// authentication or operation admission is created by filling fields or obtaining a positive
/// assessment. Bind it to the original caller owner/association outside this pure evaluator.
/// Source/cursor spans must stay immutable for the lifetime of the snapshot; no allocation occurs.
#[derive(Clone, Copy)]
pub struct BorrowedLogHistorySnapshot<'a> {
    /// Explicit externally verified source contract.
    pub profile: LogHistoryProfile,
    /// Stable authenticated source identity, not its TCP address.
    pub source: &'a [u8],
    /// Immutable source-issued history namespace; reset/reuse requires a new namespace.
    pub history: &'a [u8],
    /// Exact journal scope/name.
    pub journal: ObjectName<'a>,
    /// Exact opaque cursor being observed.
    pub cursor: BorrowedJournalCursor<'a>,
    /// Original append position of that retained cursor, or absent.
    pub anchor_position: Option<u64>,
    /// First retained append position, inclusive.
    pub retained_from: u64,
    /// Next unallocated append position, exclusive; positions never wrap.
    pub next_position: u64,
    /// Time of fresh coherent observation, in one shared monotonic domain across associations.
    pub observed_at_ms: u64,
}

/// Last qualified source coordinates, independent of the cursor used to prove continuity.
#[derive(Clone, Copy)]
pub(crate) struct HistoryWatermark {
    observed_at_ms: u64,
    retained_from: u64,
    next_position: u64,
}

impl From<BorrowedLogHistorySnapshot<'_>> for HistoryWatermark {
    fn from(snapshot: BorrowedLogHistorySnapshot<'_>) -> Self {
        Self {
            observed_at_ms: snapshot.observed_at_ms,
            retained_from: snapshot.retained_from,
            next_position: snapshot.next_position,
        }
    }
}

impl HistoryWatermark {
    pub(crate) fn check(
        self,
        snapshot: BorrowedLogHistorySnapshot<'_>,
    ) -> Result<(), LogHistoryAssessment> {
        if snapshot.observed_at_ms < self.observed_at_ms
            || snapshot.retained_from < self.retained_from
            || snapshot.next_position < self.next_position
        {
            return Err(unknown(LogHistoryReason::MetadataRegression));
        }
        Ok(())
    }

    pub(crate) fn qualify(
        self,
        snapshot: BorrowedLogHistorySnapshot<'_>,
        assessment: LogHistoryAssessment,
    ) -> LogHistoryAssessment {
        if assessment.status == LogHistoryStatus::ContinuityProven
            || assessment.invalidates_checkpoint()
        {
            return self.check(snapshot).err().unwrap_or(assessment);
        }
        assessment
    }
}
fn result(status: LogHistoryStatus, reason: LogHistoryReason) -> LogHistoryAssessment {
    LogHistoryAssessment { status, reason }
}
fn unknown(reason: LogHistoryReason) -> LogHistoryAssessment {
    result(LogHistoryStatus::Unverifiable, reason)
}
impl BorrowedLogHistorySnapshot<'_> {
    fn metadata(&self) -> Result<(), LogHistoryAssessment> {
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
        self.validate_structure()
    }

    pub(crate) fn validate_structure(&self) -> Result<(), LogHistoryAssessment> {
        if self.source.is_empty()
            || self.history.is_empty()
            || self.cursor.entry_id.is_empty()
            || MmsBinaryTime::from_octets(self.cursor.time).is_err()
            || self.retained_from > self.next_position
            || self
                .anchor_position
                .is_some_and(|p| p < self.retained_from || p >= self.next_position)
        {
            return Err(unknown(LogHistoryReason::InconsistentMetadata));
        }
        Ok(())
    }
    /// Validate supported metadata and freshness without I/O, copying or source authentication.
    /// Does not establish association binding, query applicability or a retained anchor.
    /// # Errors
    /// Unsupported profile, inconsistent metadata, future or stale observation.
    pub fn validate(&self, now_ms: u64, maximum_age_ms: u64) -> Result<(), LogHistoryAssessment> {
        self.metadata()?;
        let age = now_ms
            .checked_sub(self.observed_at_ms)
            .ok_or_else(|| unknown(LogHistoryReason::ClockRegression))?;
        if age > maximum_age_ms {
            return Err(unknown(LogHistoryReason::StaleEvidence));
        }
        Ok(())
    }
    fn same_history(
        &self,
        current: &BorrowedLogHistorySnapshot<'_>,
    ) -> Result<(), LogHistoryAssessment> {
        if current.journal != self.journal {
            return Err(unknown(LogHistoryReason::ContextChanged));
        }
        if matches!(self.journal, ObjectName::AssociationSpecific(_)) {
            return Err(result(
                LogHistoryStatus::Unsupported,
                LogHistoryReason::QueryUnsupported,
            ));
        }
        if current.source != self.source {
            return Err(unknown(LogHistoryReason::SourceChanged));
        }
        if current.history != self.history {
            return Err(unknown(LogHistoryReason::HistoryChanged));
        }
        if current.observed_at_ms < self.observed_at_ms
            || current.retained_from < self.retained_from
            || current.next_position < self.next_position
        {
            return Err(unknown(LogHistoryReason::MetadataRegression));
        }
        Ok(())
    }
    /// Assess one retained historical anchor under the external source contract. Current evidence
    /// must be fresh; the previously admitted immutable baseline does not need to be recaptured.
    /// No query/association is inferred, no budget is granted, and no payload is published.
    pub fn assess_resume(
        &self,
        current: Option<BorrowedLogHistorySnapshot<'_>>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> LogHistoryAssessment {
        let Some(current) = current else {
            return unknown(LogHistoryReason::NoEvidence);
        };
        if let Err(error) = self
            .metadata()
            .and_then(|()| current.validate(now_ms, maximum_age_ms))
        {
            return error;
        }
        if current.journal != self.journal || current.cursor != self.cursor {
            return unknown(LogHistoryReason::ContextChanged);
        }
        if let Err(error) = self.same_history(&current) {
            return error;
        }
        if self.profile == LogHistoryProfile::AppendOnlyReverseRetainedAnchor
            || current.profile == LogHistoryProfile::AppendOnlyReverseRetainedAnchor
        {
            if current.profile != self.profile {
                return result(
                    LogHistoryStatus::Unsupported,
                    LogHistoryReason::ProfileUnsupported,
                );
            }
            if current.retained_from != self.retained_from {
                return unknown(LogHistoryReason::ReverseRetentionAdvanced);
            }
        }
        let Some(position) = self.anchor_position else {
            return unknown(LogHistoryReason::InconsistentMetadata);
        };
        match current.anchor_position {
            Some(value) if value != position => unknown(LogHistoryReason::AnchorReused),
            Some(_) => result(
                LogHistoryStatus::ContinuityProven,
                LogHistoryReason::RetainedAnchor,
            ),
            // The original metadata check proves position < next_position <= u64::MAX.
            None if self.profile == LogHistoryProfile::AppendOnlyDenseRetainedAnchor
                && current.profile == LogHistoryProfile::AppendOnlyDenseRetainedAnchor
                && current.retained_from > position + 1 =>
            {
                result(
                    LogHistoryStatus::LossDetected,
                    LogHistoryReason::UnreadRecordsEvicted,
                )
            }
            None if current.retained_from > position => unknown(LogHistoryReason::AnchorAbsent),
            None => unknown(LogHistoryReason::InconsistentMetadata),
        }
    }
    /// Qualify a counted dense interval and a new retained anchor. The caller must derive delta
    /// from its protected accepted-entry accounting, not from IDs or externally guessed counts.
    /// Old consumed records may already be evicted. This is not operation admission or a
    /// replacement for independently authenticated/coherent source and association binding.
    /// # Errors
    /// Unsupported dense profile, metadata/freshness/history failure, missing candidate,
    /// omitted positions or inconsistent/overflowing position-count arithmetic.
    pub fn validate_advance(
        &self,
        current: BorrowedLogHistorySnapshot<'_>,
        accepted_delta: usize,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<(), LogHistoryAssessment> {
        if self.profile != LogHistoryProfile::AppendOnlyDenseRetainedAnchor
            || current.profile != LogHistoryProfile::AppendOnlyDenseRetainedAnchor
        {
            return Err(result(
                LogHistoryStatus::Unsupported,
                LogHistoryReason::ProfileUnsupported,
            ));
        }
        self.metadata()?;
        current.validate(now_ms, maximum_age_ms)?;
        self.same_history(&current)?;
        let delta = u64::try_from(accepted_delta)
            .ok()
            .filter(|n| *n != 0)
            .ok_or_else(|| unknown(LogHistoryReason::PositionMismatch))?;
        let expected = self
            .anchor_position
            .and_then(|p| p.checked_add(delta))
            .ok_or_else(|| unknown(LogHistoryReason::PositionMismatch))?;
        let Some(actual) = current.anchor_position else {
            // A dense retention boundary beyond the next unread position proves loss
            // even when the candidate anchor is no longer retained.
            if current.retained_from.saturating_sub(expected) > 1 {
                return Err(result(
                    LogHistoryStatus::LossDetected,
                    LogHistoryReason::UnreadRecordsEvicted,
                ));
            }
            return Err(unknown(LogHistoryReason::AnchorAbsent));
        };
        if current.cursor == self.cursor && Some(actual) != self.anchor_position {
            return Err(unknown(LogHistoryReason::AnchorReused));
        }
        if actual > expected {
            return Err(result(
                LogHistoryStatus::LossDetected,
                LogHistoryReason::RecordsSkipped,
            ));
        }
        if actual != expected || current.cursor == self.cursor {
            return Err(unknown(LogHistoryReason::PositionMismatch));
        }
        Ok(())
    }
}
