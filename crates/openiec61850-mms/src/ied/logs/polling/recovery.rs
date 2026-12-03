//! Explicit retained recovery; source-qualified publication is a separate phase.
use super::super::{
    LogHistoryAssessment, LogHistoryObservation, LogHistoryReason, LogHistorySnapshot,
    LogHistoryStatus,
};
use super::checkpoint::{copy_cursor, copy_octets};
use super::{
    Arc, ByteStream, IedClient, IedError, JournalCursor, JournalEntry, JournalQuery, JournalStart,
    JournalStop, LogQueryCheckpoint, LogQueryContinuation, LogQueryEvent, LogQueryLimits,
    LogQueryOutcome, LogQueryRecovery, OperationContext, OwnedLogHistoryAnchor, Start, Stop, Vec,
};
use crate::client::MmsClientError;
use core::{fmt, mem};
use openiec61850_platform::OperationStop;
mod staged;
pub use staged::{LogQueryHistoryEvidence, LogQueryHistoryStage, LogRecoveredQuery};

/// Recovery refusal or original operation failure. Payloads and provider text are not formatted.
pub enum LogQueryResumeError<E> {
    /// Original transport/protocol/stop cause; inspect explicitly for controlled diagnosis.
    Operation(IedError<E>),
    /// Native source-history assessment, without a synthesized positive result.
    History(LogHistoryAssessment),
    /// Local state/identity/quota contract refusal.
    Invalid(&'static str),
}
impl<E> fmt::Debug for LogQueryResumeError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation(_) => f.write_str("Operation([REDACTED])"),
            Self::History(value) => f.debug_tuple("History").field(value).finish(),
            Self::Invalid(_) => f.write_str("Invalid([REDACTED])"),
        }
    }
}
impl<E> fmt::Display for LogQueryResumeError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operation(_) => f.write_str("journal recovery operation failed"),
            Self::History(value) => write!(
                f,
                "journal recovery history: {:?}/{:?}",
                value.status, value.reason
            ),
            Self::Invalid(_) => f.write_str("invalid journal recovery state"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for LogQueryResumeError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Operation(error) => Some(error),
            _ => None,
        }
    }
}
fn stopped<E>(reason: OperationStop) -> LogQueryResumeError<E> {
    LogQueryResumeError::Operation(IedError::Client(MmsClientError::Stopped(reason)))
}
fn clock_regressed<E>() -> LogQueryResumeError<E> {
    LogQueryResumeError::History(LogHistoryAssessment {
        status: LogHistoryStatus::Unverifiable,
        reason: LogHistoryReason::ClockRegression,
    })
}
fn check_stop<E>(
    context: OperationContext<'_>,
    now_ms: u64,
    deadline: u64,
) -> Result<u64, LogQueryResumeError<E>> {
    let context = context.with_deadline(deadline);
    let remaining = context.remaining_ms().map_err(stopped)?;
    if now_ms >= context.deadline_ms() {
        return Err(stopped(OperationStop::DeadlineElapsed));
    }
    Ok(now_ms.max(context.deadline_ms() - remaining))
}
pub(super) fn is_transport_loss<E>(error: &MmsClientError<E>) -> bool {
    use crate::connection::{MmsConnectionError, MmsPumpStatus};
    use openiec61850_osi::TpktStreamError;
    match error {
        MmsClientError::Unexpected(status) => matches!(status.as_ref(), MmsPumpStatus::EndOfStream),
        MmsClientError::Connection(MmsConnectionError::Framing(
            TpktStreamError::Transport(_) | TpktStreamError::TruncatedAtEndOfStream { .. },
        )) => true,
        _ => false,
    }
}

struct Retained {
    history: OwnedLogHistoryAnchor,
    resume_cursor: JournalCursor,
    entries: Vec<JournalEntry>,
    seen: Vec<usize>,
    limits: LogQueryLimits,
    requested: usize,
}
/// Private accepted entries/cycle history with original accounting. No Clone or partial data view.
/// Explicit transfer disposes the old association; a successful admission consumes this state once.
pub struct LogQueryRecoveryState {
    retained: Option<Retained>,
    accounting: LogQueryRecovery,
    clock_floor_ms: u64,
}
impl<S: ByteStream> IedClient<S> {
    /// Opt into private accepted-page retention on EOF, driver or truncated-TPKT failure.
    /// Stop/protocol/quota/peer failures stay final. Original query/page/entry/byte limits
    /// still bound it; fixed containers/allocator overhead are not encoded-byte accounting.
    /// No retries or snapshots are automatic. Admit source history after each accepted nonempty
    /// page if later recovery is required; a new accepted cursor invalidates the prior receipt.
    /// # Errors
    /// The same preflight/queue failures as begin_query_log, with no I/O.
    pub fn begin_recoverable_query_log(
        &mut self,
        query: JournalQuery<'_>,
        limits: LogQueryLimits,
        deadline_ms: u64,
    ) -> Result<LogQueryContinuation<S::Error>, IedError<S::Error>> {
        let mut traversal = self.begin_query_log(query, limits, deadline_ms)?;
        traversal.retain_recovery = true;
        Ok(traversal)
    }
}
impl<E> LogQueryContinuation<E> {
    /// Qualify and own source evidence for the latest fully accepted cursor while its original
    /// association is active. Copies only bounded checkpoint context, not the retained payloads.
    /// Invalid replacement preserves the previously admitted receipt and all query accounting.
    /// # Errors
    /// Non-recoverable/completed query, missing cursor, context budget or source-history refusal.
    pub fn admit_recovery_history<S: ByteStream<Error = E>>(
        &mut self,
        client: &IedClient<S>,
        observation: LogHistoryObservation,
        maximum_context_bytes: usize,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<(), LogQueryResumeError<E>> {
        if !self.retain_recovery || self.outcome == LogQueryOutcome::Confirmed {
            return Err(LogQueryResumeError::Invalid(
                "log recovery is not enabled or has completed",
            ));
        }
        if now_ms < self.clock_floor_ms {
            return Err(clock_regressed());
        }
        self.clock_floor_ms = now_ms;
        let checkpoint = self
            .checkpoint(maximum_context_bytes)
            .map_err(LogQueryResumeError::Invalid)?
            .ok_or(LogQueryResumeError::Invalid("no accepted journal cursor"))?;
        let history =
            OwnedLogHistoryAnchor::qualify(checkpoint, observation, client, now_ms, maximum_age_ms)
                .map_err(LogQueryResumeError::History)?;
        self.history = Some(history);
        Ok(())
    }
    /// Move private accepted pages and cycle history once, after failure or explicit suspension.
    /// Preconditions are checked before ending the original association. No additional send occurs,
    /// no request/page allowance is refunded, and no partial entries are published.
    /// Drop releases retained payloads; ordinary non-recoverable traversal remains unchanged.
    /// # Errors
    /// Wrong original client, disabled/consumed state or no latest qualified accepted history.
    pub fn take_recovery<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<LogQueryRecoveryState, LogQueryResumeError<E>> {
        if !Arc::ptr_eq(&self.identity, &client.control_identity)
            || !Arc::ptr_eq(&self.association, &client.client.identity)
        {
            return Err(LogQueryResumeError::Invalid(
                "different log recovery client",
            ));
        }
        if !self.retain_recovery
            || self.entries.is_empty()
            || self.outcome == LogQueryOutcome::Confirmed
        {
            return Err(LogQueryResumeError::Invalid(
                "no retained recoverable journal pages",
            ));
        }
        let observed_ms = check_stop(context, now_ms.max(self.clock_floor_ms), self.deadline)
            .inspect_err(|_| {
                client.disconnect();
                self.retain_recovery = false;
                self.discard();
                self.outcome = LogQueryOutcome::Failed;
            })?;
        if now_ms < self.clock_floor_ms {
            return Err(clock_regressed());
        }
        self.clock_floor_ms = observed_ms;
        let history = self.history.as_ref().ok_or(LogQueryResumeError::Invalid(
            "latest journal cursor lacks qualified history",
        ))?;
        let resume_cursor =
            copy_cursor(history.checkpoint.cursor()).map_err(LogQueryResumeError::Invalid)?;
        let history = self.history.take().ok_or(LogQueryResumeError::Invalid(
            "latest journal cursor lacks qualified history",
        ))?;
        client.disconnect();
        if self.outcome == LogQueryOutcome::InProgress {
            self.outcome = LogQueryOutcome::Abandoned;
        }
        let accounting = self.recovery();
        let retained = Retained {
            resume_cursor,
            history,
            entries: mem::take(&mut self.entries),
            seen: mem::take(&mut self.seen),
            limits: self.limits,
            requested: self.requested,
        };
        self.retain_recovery = false;
        self.terminal = true;
        self.accepted_cursor = None;
        Ok(LogQueryRecoveryState {
            retained: Some(retained),
            accounting,
            clock_floor_ms: observed_ms,
        })
    }
}
impl LogQueryRecoveryState {
    /// Irreversibly dispose an unconsumed private prefix without I/O or quota refunds.
    /// Already consumed/failed state retains its terminal accounting.
    pub fn abandon(&mut self) {
        if self.retained.take().is_some() {
            self.accounting.outcome = LogQueryOutcome::Abandoned;
        }
    }
    /// Original counters/deadline at transfer, including unanswered admitted requests. An
    /// observed stop before admission marks the retained state Failed without refunding counts.
    pub const fn recovery(&self) -> LogQueryRecovery {
        self.accounting
    }
    /// Whether admission or an observed stop/loss retired this state.
    pub fn is_consumed(&self) -> bool {
        self.retained.is_none()
    }
    /// Admitted source-history anchor while unconsumed, including explicit dense advancement.
    /// It need not be the latest traversal cursor. Use resume_cursor() for the next wire request.
    pub fn checkpoint(&self) -> Option<&LogQueryCheckpoint> {
        self.retained.as_ref().map(|r| &r.history.checkpoint)
    }
    /// Latest source-qualified traversal cursor used on the next wire request. This may be
    /// newer than the admitted history anchor returned by checkpoint(). No EntryID ordering
    /// is inferred; the admitted history anchor must still be retained by the external source.
    pub fn resume_cursor(&self) -> Option<&JournalCursor> {
        self.retained.as_ref().map(|r| &r.resume_cursor)
    }
    /// Explicitly queue one remaining read after the saved cursor on a current association.
    /// Validation/source refusal leaves this state intact. Successful admission consumes it;
    /// subsequent polling requires fresh stage-bound evidence before/after each transport turn.
    /// Original pages/entries/bytes/deadline and duplicate history are not reset.
    /// The supplied monotonic time must not predate the handoff.
    /// # Errors
    /// Consumed state, stop, quota, source-history refusal or original queue failure.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep resume validation, request admission and ownership transfer in order"
    )]
    pub fn begin_resume<S: ByteStream>(
        &mut self,
        client: &mut IedClient<S>,
        observation: Option<&LogHistoryObservation>,
        context: OperationContext<'_>,
        now_ms: u64,
        maximum_age_ms: u64,
    ) -> Result<LogRecoveredQuery<S::Error>, LogQueryResumeError<S::Error>> {
        if self.retained.is_none() {
            return Err(LogQueryResumeError::Invalid("log recovery state consumed"));
        }
        let observed_ms =
            check_stop(context, now_ms, self.accounting.deadline_ms).inspect_err(|_| {
                self.retained = None;
                self.accounting.outcome = LogQueryOutcome::Failed;
            })?;
        if now_ms < self.clock_floor_ms {
            return Err(clock_regressed());
        }
        // A refused attempt still observed time. Keep that lower bound so a
        // retry cannot make an expired observation fresh by rewinding now_ms.
        self.clock_floor_ms = observed_ms;
        let now_ms = observed_ms;
        let retained = self
            .retained
            .as_ref()
            .ok_or(LogQueryResumeError::Invalid("log recovery state consumed"))?;
        if self.accounting.requested_pages >= retained.limits.max_pages
            || self.accounting.accepted_entries > retained.limits.max_entries
            || self.accounting.accepted_bytes >= retained.limits.max_bytes
            || retained.entries.len() >= retained.requested
        {
            return Err(LogQueryResumeError::Invalid(
                "log recovery whole-query quota exhausted",
            ));
        }
        let assessment = retained
            .history
            .assess(client, observation, now_ms, maximum_age_ms);
        if assessment.status != LogHistoryStatus::ContinuityProven {
            if assessment.invalidates_checkpoint() {
                self.retained = None;
                self.accounting.outcome = LogQueryOutcome::Failed;
            }
            return Err(LogQueryResumeError::History(assessment));
        }
        let retained_filters = retained.history.checkpoint.filters();
        let mut filters = Vec::new();
        filters
            .try_reserve_exact(retained_filters.len())
            .map_err(|_| LogQueryResumeError::Invalid("journal filter allocation failed"))?;
        filters.extend(retained_filters.iter().map(Vec::as_slice));
        let initial_cursor = retained
            .history
            .checkpoint
            .initial_after()
            .map(copy_cursor)
            .transpose()
            .map_err(LogQueryResumeError::Invalid)?;
        let original = retained.history.query(&filters);
        let stop = match original.stop {
            Some(JournalStop::Entries(count)) => {
                let consumed = i32::try_from(retained.entries.len())
                    .map_err(|_| LogQueryResumeError::Invalid("log entry count width"))?;
                let remaining = if count < 0 {
                    count + consumed
                } else {
                    count - consumed
                };
                Some(JournalStop::Entries(remaining))
            }
            other => other,
        };
        let entry_start = match original.start {
            Some(JournalStart::Entry(id)) => {
                Some(copy_octets(id).map_err(LogQueryResumeError::Invalid)?)
            }
            _ => None,
        };
        let query = JournalQuery {
            start: if entry_start.is_some() {
                None
            } else {
                original.start
            },
            stop,
            after: Some(&retained.resume_cursor),
            ..original
        };
        let mut operation = client
            .begin_query_log(query, retained.limits, self.accounting.deadline_ms)
            .map_err(LogQueryResumeError::Operation)?;
        // No user callbacks/I/O can consume self between validation and this move.
        let Some(mut retained) = self.retained.take() else {
            operation
                .abandon(client)
                .map_err(LogQueryResumeError::Invalid)?;
            return Err(LogQueryResumeError::Invalid("log recovery state consumed"));
        };
        if let Some(observation) = observation {
            retained.history.record_observation(observation);
        }
        operation.initial_id = self.accounting.initial_invoke_id;
        if let Some(entry_start) = entry_start {
            operation.start = Some(Start::Entry(entry_start));
        }
        operation.initial_cursor = initial_cursor;
        operation.accepted_cursor = Some(retained.resume_cursor);
        if let Some(JournalStop::Entries(n)) = retained.history.checkpoint.stop() {
            operation.stop = Some(Stop::Entries(n));
        }
        operation.requested = retained.requested;
        operation.entries = retained.entries;
        operation.seen = retained.seen;
        operation.pages = self.accounting.requested_pages + 1;
        operation.bytes = self.accounting.accepted_bytes;
        operation.accepted_pages = self.accounting.accepted_pages;
        operation.accepted_entries = self.accounting.accepted_entries;
        operation.accepted_bytes = self.accounting.accepted_bytes;
        Ok(LogRecoveredQuery::new(
            operation,
            retained.history,
            client,
            maximum_age_ms,
            now_ms,
        ))
    }
}
