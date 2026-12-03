//! Move-only caller-memory recovery. External evidence is not synthesized from MMS.
use super::{
    ByteStream, CallerIedClient, CallerIedClientError, CallerJournalTraversal,
    CallerJournalTraversalState, CallerLogPageSlot, CallerLogQuery, CallerLogQueryCheckpoint,
    CallerLogQueryError, CallerLogQueryPhase, CallerLogQueryRecovery, CallerLogSnapshot,
    CallerMmsPollError, Infallible, MmsPhase, OperationContext,
};
use crate::journal::{
    BorrowedJournalQuery, BorrowedLogHistorySnapshot, HistoryWatermark, LogHistoryAssessment,
    LogHistoryReason, LogHistoryStatus, supports_recovery_selectors,
};
use crate::runner::{BorrowedMmsEvent, CallerMmsIoProgress, CallerMmsPollTurn};
use openiec61850_platform::OperationStop;
mod dense;
pub use dense::{CallerLogHistoryEvidence, CallerLogHistoryStage};

fn checked_time(context: OperationContext<'_>) -> Result<u64, OperationStop> {
    context
        .remaining_ms()
        .map(|remaining| context.deadline_ms() - remaining)
}

fn assess_query_resume(
    query: BorrowedJournalQuery<'_>,
    original: BorrowedLogHistorySnapshot<'_>,
    current: BorrowedLogHistorySnapshot<'_>,
    now: u64,
    age: u64,
) -> LogHistoryAssessment {
    if !supports_recovery_selectors(
        current.profile,
        query.start,
        query.stop,
        !query.variables.is_empty(),
        query.after.is_some(),
    ) {
        return LogHistoryAssessment {
            status: LogHistoryStatus::Unsupported,
            reason: LogHistoryReason::QueryUnsupported,
        };
    }
    original.assess_resume(Some(current), now, age)
}

/// Caller-owned association identity storage. It is nonzero-sized and neither Copy nor Clone.
/// An outstanding binding/observation keeps this storage borrowed, preventing safe reuse for
/// a different association. It is a local identity, not an authenticated device epoch.
/// An old binding prevents reusing its marker even after the original query is dropped:
/// ```compile_fail
/// use openiec61850_mms::caller_ied::logs::{CallerLogQuery, CallerLogAssociationToken};
/// fn cannot_reuse(
///     first: CallerLogQuery<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
///     second: CallerLogQuery<'_, '_, '_, '_, '_, '_, '_, '_, '_>,
///     token: &mut CallerLogAssociationToken,
/// ) {
///     let Ok(bound) = first.bind_history(token) else { return; };
///     let binding = bound.history_binding();
///     drop(bound);
///     let _ = second.bind_history(token);
///     core::hint::black_box(binding);
/// }
/// ```
#[derive(Default)]
pub struct CallerLogAssociationToken {
    _identity: u8,
}
impl CallerLogAssociationToken {
    /// Create unused identity storage before constructing the associated query.
    pub const fn new() -> Self {
        Self { _identity: 0 }
    }
}

/// Identity of the idle associated client admitted by `bind_history` or retained resume.
#[derive(Clone, Copy)]
pub struct CallerLogHistoryBinding<'e> {
    token: &'e CallerLogAssociationToken,
}
impl<'e> CallerLogHistoryBinding<'e> {
    /// Bind an independently authenticated, coherent observation to this association.
    /// The adapter must verify that the evidence actually comes from this peer/association.
    /// This performs no authentication, freshness validation, I/O or operation admission.
    pub const fn observe(
        self,
        snapshot: BorrowedLogHistorySnapshot<'e>,
    ) -> CallerLogHistoryObservation<'e> {
        CallerLogHistoryObservation {
            binding: self,
            snapshot,
        }
    }
}
/// Immutable externally asserted metadata with a borrowed local association identity.
/// This value cannot outlive the marker or source storage; no Debug exposes identifiers.
#[derive(Clone, Copy)]
pub struct CallerLogHistoryObservation<'e> {
    binding: CallerLogHistoryBinding<'e>,
    snapshot: BorrowedLogHistorySnapshot<'e>,
}

/// Recovery refuses without publishing any retained entries.
pub enum CallerLogResumeError<E> {
    /// Existing query admission/correlation/storage failure.
    Query(CallerLogQueryError<E>),
    /// Existing bounded transport/protocol failure.
    Poll(CallerMmsPollError<E>),
    /// Source-history qualification; no device payload is formatted.
    History(LogHistoryAssessment),
    /// Original absolute deadline or explicit cancellation.
    Stop(OperationStop),
    /// Transport reported clean EOF; this is not successful MMS release or continuity evidence.
    ConnectionLost,
    /// Invalid lifecycle, identity or ownership transfer.
    State,
}
impl<E> core::fmt::Debug for CallerLogResumeError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Query(_) => f.write_str("Query([REDACTED])"),
            Self::Poll(_) => f.write_str("Poll([REDACTED])"),
            Self::History(value) => f.debug_tuple("History").field(value).finish(),
            Self::Stop(value) => f.debug_tuple("Stop").field(value).finish(),
            Self::ConnectionLost => f.write_str("ConnectionLost"),
            Self::State => f.write_str("State"),
        }
    }
}
impl<E> core::fmt::Display for CallerLogResumeError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerLogResumeError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Query(error) => Some(error),
            Self::Poll(error) => Some(error),
            _ => None,
        }
    }
}
fn history(reason: LogHistoryReason) -> LogHistoryAssessment {
    LogHistoryAssessment {
        status: LogHistoryStatus::Unverifiable,
        reason,
    }
}

/// Associated caller query with optional original-source recovery protection.
/// There is no mutable/raw-query escape: recovered complete pages remain staged until `publish`.
/// Explicit raw-owner extraction exposes bytes, never a complete result capability.
pub struct CallerHistoryLogQuery<'e, 'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> {
    query: CallerLogQuery<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a>,
    binding: CallerLogHistoryBinding<'e>,
    anchor: Option<CallerLogHistoryObservation<'e>>,
    watermark: Option<HistoryWatermark>,
    anchor_entries: usize,
    history_sequence: u64,
    history_since_ms: u64,
    history_pending: bool,
    blocked: bool,
    invalidated: Option<LogHistoryAssessment>,
}
impl<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> CallerLogQuery<'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a> {
    /// Bind a fresh query to unique caller identity storage, before any request admission.
    /// No I/O. The wrapper never exposes mutable association access or implicit reconnect.
    /// # Errors
    /// Used, nonassociated, busy or inactive query; returns the unchanged owner.
    #[allow(
        clippy::result_large_err,
        reason = "Return original owners without allocation"
    )]
    pub fn bind_history<'e>(
        self,
        token: &'e mut CallerLogAssociationToken,
    ) -> Result<CallerHistoryLogQuery<'e, 'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a>, Self> {
        if self.phase != CallerLogQueryPhase::Active
            || self.requests != 0
            || self.client.mms().phase() != MmsPhase::Associated
            || self.client.mms().pending_count() != 0
        {
            return Err(self);
        }
        Ok(CallerHistoryLogQuery {
            query: self,
            binding: CallerLogHistoryBinding { token },
            anchor: None,
            watermark: None,
            anchor_entries: 0,
            history_sequence: 0,
            history_since_ms: 0,
            history_pending: false,
            blocked: false,
            invalidated: None,
        })
    }
}
impl<'e, 'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a>
    CallerHistoryLogQuery<'e, 'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a>
{
    /// Copy only the association binding; immutable evidence may then be supplied independently
    /// of this movable query owner. The binding does not grant client mutation or admission.
    pub const fn history_binding(&self) -> CallerLogHistoryBinding<'e> {
        self.binding
    }
    /// Whether a stop/history/protocol failure has blocked further admission/publication.
    /// Explicit retention can still preserve the original state for a new association.
    pub const fn is_blocked(&self) -> bool {
        self.blocked
    }
    /// Original immutable accounting, including request attempts across every association.
    pub const fn recovery(&self) -> CallerLogQueryRecovery {
        self.query.recovery()
    }
    /// Borrow the latest accepted cursor without exposing partial entries.
    pub fn checkpoint(&self) -> Option<CallerLogQueryCheckpoint<'_>> {
        self.query.checkpoint()
    }
    /// Repair only unused page storage under the original query's unchanged admission policy.
    /// # Errors
    /// Blocked owner or original storage refusal; returns the supplied bytes unchanged.
    pub fn replace_next_page_storage(
        &mut self,
        bytes: &'a mut [u8],
    ) -> Result<&'a mut [u8], &'a mut [u8]> {
        if self.blocked {
            return Err(bytes);
        }
        self.query.replace_next_page_storage(bytes)
    }
    /// Move original accepted page owners to a fresh bank without resetting any allowance.
    /// # Errors
    /// Blocked owner or original bank refusal; returns the supplied bank unchanged.
    pub fn replace_page_slots(
        &mut self,
        slots: &'s mut [CallerLogPageSlot<'a>],
    ) -> Result<&'s mut [CallerLogPageSlot<'a>], &'s mut [CallerLogPageSlot<'a>]> {
        if self.blocked {
            return Err(slots);
        }
        self.query.replace_page_slots(slots)
    }
    /// Move original cursor owners without changing the retained source anchor or query budgets.
    /// # Errors
    /// Blocked owner or original bank refusal; returns the supplied bank unchanged.
    pub fn replace_history_slots(
        &mut self,
        slots: &'h mut [crate::journal::CallerJournalCursorSlot<'b>],
    ) -> Result<
        &'h mut [crate::journal::CallerJournalCursorSlot<'b>],
        &'h mut [crate::journal::CallerJournalCursorSlot<'b>],
    > {
        if self.blocked {
            return Err(slots);
        }
        self.query.replace_history_slots(slots)
    }
    /// Repair unused cursor storage, preserving previously retained cursor bytes.
    /// # Errors
    /// Blocked owner or original slot refusal; returns supplied bytes unchanged.
    pub fn replace_cursor_storage(
        &mut self,
        index: usize,
        bytes: &'b mut [u8],
    ) -> Result<&'b mut [u8], &'b mut [u8]> {
        if self.blocked {
            return Err(bytes);
        }
        self.query.replace_cursor_storage(index, bytes)
    }
    /// Route unsolicited reports separately, without accepting a journal response or renewing
    /// source evidence. Association epoch/router provenance remains the caller's responsibility.
    /// # Errors
    /// Original envelope/router/pressure failure.
    pub fn accept_reports<E>(
        &self,
        epoch: u64,
        router: &mut super::super::report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<super::super::report::CallerReportRoute, CallerIedClientError<E>> {
        self.query.accept_reports(epoch, router)
    }
    /// Release raw original owners for explicit local cleanup. Retained bytes are not a complete
    /// result capability; used traversal cannot enter the ordinary fresh-query constructor.
    pub fn into_parts(
        self,
    ) -> (
        CallerIedClient<'p, 'm, 'o, 'r>,
        CallerJournalTraversal<'q, 'h, 'b>,
        &'s mut [CallerLogPageSlot<'a>],
        CallerLogQueryRecovery,
    ) {
        self.query.into_parts()
    }
    /// Configure once before any original request; reconnect never refreshes this allowance.
    /// # Errors
    /// Original query refusal or blocked owner.
    pub fn set_request_limit(
        &mut self,
        limit: usize,
    ) -> Result<(), CallerLogResumeError<Infallible>> {
        if self.blocked {
            return Err(CallerLogResumeError::State);
        }
        self.query
            .set_request_limit(limit)
            .map_err(CallerLogResumeError::Query)
    }
    fn check<E>(
        &mut self,
        evidence: Option<CallerLogHistoryObservation<'e>>,
        now: u64,
        age: u64,
        minimum_observed_at: u64,
    ) -> Result<(), CallerLogResumeError<E>> {
        // Deferred dense validation is repairable, not a terminal source failure.
        if self.history_pending {
            return Err(CallerLogResumeError::State);
        }
        let error = if self.blocked {
            Some(CallerLogResumeError::State)
        } else if now >= self.query.traversal.effective_deadline_ms() {
            Some(CallerLogResumeError::Stop(OperationStop::DeadlineElapsed))
        } else if now < self.history_since_ms {
            Some(CallerLogResumeError::History(history(
                LogHistoryReason::ClockRegression,
            )))
        } else if self.query.client.mms().phase() != MmsPhase::Associated {
            Some(CallerLogResumeError::History(history(
                LogHistoryReason::AssociationMismatch,
            )))
        } else if let Some(anchor) = self.anchor {
            let assessment = match evidence {
                Some(current)
                    if core::ptr::eq(current.binding.token, self.binding.token)
                        && current.snapshot.observed_at_ms < minimum_observed_at =>
                {
                    history(LogHistoryReason::StaleEvidence)
                }
                Some(current) if core::ptr::eq(current.binding.token, self.binding.token) => {
                    let assessment = assess_query_resume(
                        self.query.traversal.original_query(),
                        anchor.snapshot,
                        current.snapshot,
                        now,
                        age,
                    );
                    let assessment = self
                        .watermark
                        .unwrap_or_else(|| anchor.snapshot.into())
                        .qualify(current.snapshot, assessment);
                    if assessment.status == LogHistoryStatus::ContinuityProven {
                        self.watermark = Some(current.snapshot.into());
                    }
                    assessment
                }
                Some(_) => history(LogHistoryReason::AssociationMismatch),
                None => history(LogHistoryReason::NoEvidence),
            };
            (assessment.status != LogHistoryStatus::ContinuityProven)
                .then_some(CallerLogResumeError::History(assessment))
        } else {
            None
        };
        if let Some(error) = error {
            if let CallerLogResumeError::History(a) = &error
                && a.invalidates_checkpoint()
            {
                self.invalidated = Some(*a);
            }
            self.blocked = true;
            return Err(error);
        }
        Ok(())
    }
    /// Admit one page only after fresh original-anchor evidence. Before first recovery no
    /// external evidence is needed. The provider must observe the admitted anchor, not a guessed tail.
    /// # Errors
    /// History/identity/deadline or original request admission failure.
    pub fn advance<E>(
        &mut self,
        now: u64,
        maximum_age_ms: u64,
        mut evidence: impl FnMut() -> Option<CallerLogHistoryObservation<'e>>,
    ) -> Result<u32, CallerLogResumeError<E>> {
        let observation = evidence();
        self.check(observation, now, maximum_age_ms, 0)?;
        self.check_history_sequence()?;
        let id = self
            .query
            .advance_inner(now, true)
            .map_err(CallerLogResumeError::Query)?;
        self.rotate_history_stage(now);
        Ok(id)
    }
    fn pump_history_io<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
        before_io_ms: u64,
    ) -> Result<CallerMmsIoProgress, CallerLogResumeError<S::Error>> {
        let result = self.query.client.mms_mut().pump_io(stream, context);
        // A failing driver may already have performed I/O. Its clock sample still
        // belongs to this operation and must survive explicit detachment.
        self.rotate_history_stage(before_io_ms.max(context.now_ms()));
        let io = result
            .inspect_err(|_| self.blocked = true)
            .map_err(CallerLogResumeError::Poll)?;
        if io.receive == Some(openiec61850_osi::TpktReceiveStatus::EndOfStream) {
            self.blocked = true;
            return Err(CallerLogResumeError::ConnectionLost);
        }
        Ok(io)
    }
    /// Bounded injected I/O with evidence and the original deadline checked before and after
    /// transport. Source evidence is reobtained after I/O; response acceptance remains explicit.
    /// # Errors
    /// History/stop/identity or original bounded transport/protocol failure.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
        maximum_age_ms: u64,
        mut evidence: impl FnMut() -> Option<CallerLogHistoryObservation<'e>>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerLogResumeError<S::Error>> {
        let context = self.query.traversal.cap_poll_context(context);
        if let Err(error) = context.checkpoint() {
            self.blocked = true;
            return Err(CallerLogResumeError::Stop(error));
        }
        let observation = evidence();
        let now = checked_time(context).map_err(|error| {
            self.blocked = true;
            CallerLogResumeError::Stop(error)
        })?;
        self.check(observation, now, maximum_age_ms, 0)?;
        self.check_history_sequence()?;
        let io = self.pump_history_io(stream, context, now)?;
        let observation = evidence();
        let now = checked_time(context).map_err(|error| {
            self.blocked = true;
            CallerLogResumeError::Stop(error)
        })?;
        self.check(observation, now, maximum_age_ms, self.history_since_ms)?;
        let event = match self.query.client.mms_mut().process_next(now) {
            Ok(event) => event,
            Err(error) => {
                self.blocked = true;
                return Err(CallerLogResumeError::Query(CallerLogQueryError::Client(
                    CallerIedClientError::Mms(error),
                )));
            }
        };
        if matches!(
            event,
            Some(
                BorrowedMmsEvent::AssociationRejected(_)
                    | BorrowedMmsEvent::Released(_)
                    | BorrowedMmsEvent::Aborted(_)
            )
        ) {
            self.blocked = true;
        }
        Ok(CallerMmsPollTurn { io, event })
    }
    /// Accept a fully validated page, but keep complete recovered results staged. Both evidence
    /// checks must pass; a failed second check hides even a now-complete retained traversal.
    /// # Errors
    /// History/deadline/identity or original response/whole-query/storage failure.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        maximum_age_ms: u64,
        mut evidence: impl FnMut() -> Option<CallerLogHistoryObservation<'e>>,
    ) -> Result<CallerLogQueryPhase, CallerLogResumeError<E>> {
        self.check(evidence(), now, maximum_age_ms, 0)?;
        self.check_history_sequence()?;
        let phase = self
            .query
            .accept_response_inner(now, true)
            .map_err(CallerLogResumeError::Query)?;
        self.rotate_history_stage(now);
        self.check(evidence(), now, maximum_age_ms, 0)?;
        Ok(phase)
    }
    /// Explicit complete-only publication under fresh evidence on this association. A successful
    /// call returns a borrowed immutable result; no persistent publication flag survives polling.
    /// # Errors
    /// Incomplete, blocked, expired or evidence-invalid owner.
    pub fn publish<E>(
        &mut self,
        now: u64,
        maximum_age_ms: u64,
        mut evidence: impl FnMut() -> Option<CallerLogHistoryObservation<'e>>,
    ) -> Result<CallerLogSnapshot<'_, 'a>, CallerLogResumeError<E>> {
        self.check(evidence(), now, maximum_age_ms, 0)?;
        self.query.complete().ok_or(CallerLogResumeError::State)
    }
    /// Explicit local cancellation. Preserves all retained pages/cursors/accounting; no Drop I/O.
    /// # Errors
    /// Original pending-operation cancellation failure.
    pub fn cancel<E>(&mut self) -> Result<(), CallerLogResumeError<E>> {
        self.blocked = true;
        self.query.cancel().map_err(CallerLogResumeError::Query)
    }
    /// Detach original caller storage and source anchor after explicit local pending-ID cleanup.
    /// First detachment requires metadata for the exact accepted cursor on the original binding.
    /// Repeated detachment must pass None and preserves the currently admitted immutable anchor.
    /// A completed but unpublished recovered result can also be retained for later validation.
    /// # Errors
    /// Regressed clock, missing/wrong/stale original evidence, absent accepted anchor or
    /// local cleanup failure.
    /// Returns the owner intact except for any successful explicit cleanup.
    #[allow(
        clippy::result_large_err,
        clippy::type_complexity,
        reason = "Return caller owners without heap"
    )]
    pub fn retain(
        mut self,
        baseline: Option<CallerLogHistoryObservation<'e>>,
        now: u64,
        maximum_age_ms: u64,
    ) -> Result<
        (
            CallerIedClient<'p, 'm, 'o, 'r>,
            CallerRetainedLogQuery<'e, 'q, 'h, 'b, 's, 'a>,
        ),
        (Self, CallerLogResumeError<Infallible>),
    > {
        if now < self.history_since_ms {
            return Err((
                self,
                CallerLogResumeError::History(history(LogHistoryReason::ClockRegression)),
            ));
        }
        let anchor = match (self.anchor, baseline) {
            (Some(anchor), None) => anchor,
            (None, Some(anchor)) => {
                let assessment = if core::ptr::eq(anchor.binding.token, self.binding.token) {
                    self.query.checkpoint().map_or_else(
                        || history(LogHistoryReason::NoEvidence),
                        |cp| cp.assess_history(Some(anchor.snapshot), now, maximum_age_ms),
                    )
                } else {
                    history(LogHistoryReason::AssociationMismatch)
                };
                if assessment.status != LogHistoryStatus::ContinuityProven {
                    return Err((self, CallerLogResumeError::History(assessment)));
                }
                anchor
            }
            _ => return Err((self, CallerLogResumeError::State)),
        };
        let anchor_entries = if self.anchor.is_some() {
            self.anchor_entries
        } else {
            self.query.traversal.usage().entries
        };
        if let Err(error) = self.query.cancel() {
            return Err((self, CallerLogResumeError::Query(error)));
        }
        let CallerLogQuery {
            client,
            traversal,
            slots,
            phase,
            initial_id,
            last_id,
            pending: _,
            pages,
            requests,
            request_limit,
        } = self.query;
        Ok((
            client,
            CallerRetainedLogQuery {
                traversal,
                slots,
                phase,
                initial_id,
                last_id,
                pages,
                requests,
                request_limit,
                anchor,
                watermark: self.watermark.unwrap_or_else(|| anchor.snapshot.into()),
                anchor_entries,
                history_since_ms: now,
                invalidated: self.invalidated,
            },
        ))
    }
}

/// Original caller storage plus immutable source anchor, detached from every transport owner.
/// No cloning, partial-result publication, allowance reset or automatic reconnect is provided.
pub struct CallerRetainedLogQuery<'e, 'q, 'h, 'b, 's, 'a> {
    traversal: CallerJournalTraversal<'q, 'h, 'b>,
    slots: &'s mut [CallerLogPageSlot<'a>],
    phase: CallerLogQueryPhase,
    initial_id: Option<u32>,
    last_id: Option<u32>,
    pages: usize,
    requests: usize,
    request_limit: Option<usize>,
    anchor: CallerLogHistoryObservation<'e>,
    watermark: HistoryWatermark,
    anchor_entries: usize,
    history_since_ms: u64,
    invalidated: Option<LogHistoryAssessment>,
}
impl<'e, 'q, 'h, 'b, 's, 'a> CallerRetainedLogQuery<'e, 'q, 'h, 'b, 's, 'a> {
    /// Original accounting; detached queries have no pending operation on any client.
    pub const fn recovery(&self) -> CallerLogQueryRecovery {
        CallerLogQueryRecovery {
            phase: self.phase,
            initial_invoke_id: self.initial_id,
            invoke_id: self.last_id,
            pending: None,
            deadline_ms: self.traversal.deadline_ms(),
            usage: self.traversal.usage(),
            requested_pages: self.requests,
            request_limit: self.request_limit,
        }
    }
    /// A previously proven dense-history loss permanently refuses further resume/publication.
    pub const fn loss_detected(&self) -> bool {
        matches!(
            self.invalidated,
            Some(LogHistoryAssessment {
                status: LogHistoryStatus::LossDetected,
                ..
            })
        )
    }
    /// Admitted source anchor for the original query. Explicit dense advancement can move it;
    /// it is never inferred from numeric EntryID order.
    pub const fn original_history(&self) -> BorrowedLogHistorySnapshot<'e> {
        self.anchor.snapshot
    }
    /// Explicitly admit original state on a fresh idle associated client and distinct marker.
    /// Current metadata must freshly retain the admitted anchor under the same source history.
    /// The monotonic clock must be at or beyond the last retained phase and detachment time.
    /// No I/O, new request ID, page quota or extended deadline is granted by this handoff.
    /// # Errors
    /// Deadline, client state or history refusal. All owners, including the unused marker,
    /// are returned; proven dense-history loss or anchor reuse is permanently latched. Other refusal preserves
    /// state. An unverifiable cursor never silently restarts traversal.
    #[allow(
        clippy::result_large_err,
        clippy::type_complexity,
        reason = "Return caller owners without heap"
    )]
    pub fn resume<'p, 'm, 'o, 'r>(
        mut self,
        client: CallerIedClient<'p, 'm, 'o, 'r>,
        token: &'e mut CallerLogAssociationToken,
        current: BorrowedLogHistorySnapshot<'e>,
        now: u64,
        maximum_age_ms: u64,
    ) -> Result<
        CallerHistoryLogQuery<'e, 'q, 'p, 'm, 'o, 'r, 'h, 'b, 's, 'a>,
        (
            Self,
            CallerIedClient<'p, 'm, 'o, 'r>,
            &'e mut CallerLogAssociationToken,
            CallerLogResumeError<Infallible>,
        ),
    > {
        let error = if self.invalidated.is_some() {
            Some(CallerLogResumeError::State)
        } else if now >= self.traversal.effective_deadline_ms() {
            Some(CallerLogResumeError::Stop(OperationStop::DeadlineElapsed))
        } else if now < self.history_since_ms {
            Some(CallerLogResumeError::History(history(
                LogHistoryReason::ClockRegression,
            )))
        } else if client.mms().phase() != MmsPhase::Associated
            || client.mms().pending_count() != 0
            || core::ptr::eq(self.anchor.binding.token, token)
        {
            Some(CallerLogResumeError::State)
        } else {
            let assessment = assess_query_resume(
                self.traversal.original_query(),
                self.anchor.snapshot,
                current,
                now,
                maximum_age_ms,
            );
            let assessment = self.watermark.qualify(current, assessment);
            (assessment.status != LogHistoryStatus::ContinuityProven)
                .then_some(CallerLogResumeError::History(assessment))
        };
        if let Some(error) = error {
            if let CallerLogResumeError::History(a) = &error
                && a.invalidates_checkpoint()
            {
                self.invalidated = Some(*a);
            }
            return Err((self, client, token, error));
        }
        self.traversal.resume_retained();
        let phase = if self.traversal.state() == CallerJournalTraversalState::Complete {
            CallerLogQueryPhase::Complete
        } else {
            CallerLogQueryPhase::Active
        };
        Ok(CallerHistoryLogQuery {
            query: CallerLogQuery {
                client,
                traversal: self.traversal,
                slots: self.slots,
                phase,
                initial_id: self.initial_id,
                last_id: self.last_id,
                pending: None,
                pages: self.pages,
                requests: self.requests,
                request_limit: self.request_limit,
            },
            binding: CallerLogHistoryBinding { token },
            anchor: Some(self.anchor),
            watermark: Some(current.into()),
            anchor_entries: self.anchor_entries,
            history_sequence: 0,
            history_since_ms: now,
            history_pending: false,
            blocked: false,
            invalidated: None,
        })
    }
}
