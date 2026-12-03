//! Phase-fenced dense-history qualification over the original caller query and shared evaluator.
use super::{
    BorrowedLogHistorySnapshot, ByteStream, CallerHistoryLogQuery, CallerLogHistoryBinding,
    CallerLogHistoryObservation, CallerLogQueryError, CallerLogQueryPhase, CallerLogResumeError,
    Infallible, LogHistoryAssessment, LogHistoryReason, LogHistoryStatus, MmsPhase,
    OperationContext, OperationStop, checked_time, history,
};
use crate::{
    journal::{BorrowedJournalCursor, LogHistoryProfile},
    runner::{BorrowedMmsEvent, CallerMmsPollTurn},
};

/// Local phase fence, not source authentication or an IEC device epoch. A fresh fence is issued
/// after request admission, transport work, page acceptance and explicit history qualification.
/// The association marker remains borrowed; counter exhaustion refuses rather than wrapping.
#[derive(Clone, Copy)]
pub struct CallerLogHistoryStage<'e> {
    binding: CallerLogHistoryBinding<'e>,
    sequence: u64,
    since_ms: u64,
}
/// External observation bound to exactly one issued phase. Obtain fresh coherent source evidence
/// after issuance. Recapturing stale data is a faulty trusted adapter, not authenticated freshness.
#[derive(Clone, Copy)]
pub struct CallerLogHistoryEvidence<'e> {
    observation: CallerLogHistoryObservation<'e>,
    stage: CallerLogHistoryStage<'e>,
}
impl<'e> CallerLogHistoryBinding<'e> {
    /// Bind independently verified source metadata to an issued phase, without allocation/I/O.
    /// # Errors
    /// Different association or an observation predating phase issuance.
    pub fn observe_stage(
        self,
        stage: CallerLogHistoryStage<'e>,
        snapshot: BorrowedLogHistorySnapshot<'e>,
    ) -> Result<CallerLogHistoryEvidence<'e>, &'static str> {
        if !core::ptr::eq(self.token, stage.binding.token)
            || snapshot.observed_at_ms < stage.since_ms
        {
            return Err("different or stale caller journal phase");
        }
        Ok(CallerLogHistoryEvidence {
            observation: self.observe(snapshot),
            stage,
        })
    }
}
impl<'e> CallerHistoryLogQuery<'e, '_, '_, '_, '_, '_, '_, '_, '_, '_> {
    /// Current admitted source anchor. Explicit dense advancement can move it; original query,
    /// lower cursor, whole count, payload/cycle history and resource allowances stay unchanged.
    pub fn history_anchor(&self) -> Option<BorrowedLogHistorySnapshot<'e>> {
        self.anchor.map(|a| a.snapshot)
    }
    /// Phase for independent source observation, available while the protected owner is live.
    pub fn history_stage(&self) -> Option<CallerLogHistoryStage<'e>> {
        (!self.blocked && self.anchor.is_some()).then_some(CallerLogHistoryStage {
            binding: self.binding,
            sequence: self.history_sequence,
            since_ms: self.history_since_ms,
        })
    }
    /// Transport/page/anchor work is staged and still needs explicit source qualification.
    /// Ordinary request admission, response acceptance and publication refuse in this state.
    pub const fn history_pending(&self) -> bool {
        self.history_pending
    }
    pub(super) fn check_history_sequence<E>(&mut self) -> Result<(), CallerLogResumeError<E>> {
        if self.history_sequence == u64::MAX {
            self.blocked = true;
            return Err(CallerLogResumeError::State);
        }
        Ok(())
    }
    pub(super) fn rotate_history_stage(&mut self, now: u64) {
        // Every committing caller first checks exhaustion; none of these operations reenter.
        self.history_sequence += 1;
        self.history_since_ms = self.history_since_ms.max(now);
    }
    fn local<E>(&mut self, now: u64) -> Result<(), CallerLogResumeError<E>> {
        if self.blocked || self.query.phase == CallerLogQueryPhase::Failed {
            return Err(CallerLogResumeError::State);
        }
        if now >= self.query.traversal.effective_deadline_ms() {
            self.blocked = true;
            return Err(CallerLogResumeError::Stop(OperationStop::DeadlineElapsed));
        }
        if now < self.history_since_ms {
            return self.source_failure(history(LogHistoryReason::ClockRegression));
        }
        if self.query.client.mms().phase() != MmsPhase::Associated {
            return self.source_failure(history(LogHistoryReason::AssociationMismatch));
        }
        self.check_history_sequence()
    }
    fn dense<E>(
        &mut self,
        now: u64,
    ) -> Result<CallerLogHistoryObservation<'e>, CallerLogResumeError<E>> {
        self.local(now)?;
        let anchor = self.anchor.ok_or(CallerLogResumeError::State)?;
        if anchor.snapshot.profile != LogHistoryProfile::AppendOnlyDenseRetainedAnchor {
            return Err(CallerLogResumeError::History(LogHistoryAssessment {
                status: LogHistoryStatus::Unsupported,
                reason: LogHistoryReason::ProfileUnsupported,
            }));
        }
        Ok(anchor)
    }
    fn phase<E>(
        &self,
        evidence: CallerLogHistoryEvidence<'e>,
    ) -> Result<(), CallerLogResumeError<E>> {
        if !core::ptr::eq(self.binding.token, evidence.stage.binding.token)
            || !core::ptr::eq(self.binding.token, evidence.observation.binding.token)
            || self.history_sequence != evidence.stage.sequence
            || self.history_since_ms != evidence.stage.since_ms
            || evidence.observation.snapshot.observed_at_ms < self.history_since_ms
        {
            return Err(CallerLogResumeError::State);
        }
        Ok(())
    }
    fn source_failure<E, T>(
        &mut self,
        assessment: LogHistoryAssessment,
    ) -> Result<T, CallerLogResumeError<E>> {
        if assessment.status != LogHistoryStatus::Unsupported {
            self.blocked = true;
            if assessment.invalidates_checkpoint() {
                self.invalidated = Some(assessment);
            }
        }
        Err(CallerLogResumeError::History(assessment))
    }
    /// Establish the first source anchor on this association without forcing a reconnect.
    /// Requires a fully accepted nonempty page and no pending request. Next obtain new phase
    /// evidence and call `qualify_history`; original counters, deadlines and buffers never reset.
    /// # Errors
    /// Existing anchor, wrong lifecycle/association, unsupported query or invalid source metadata.
    pub fn admit_history<E>(
        &mut self,
        observation: CallerLogHistoryObservation<'e>,
        now: u64,
        maximum_age_ms: u64,
    ) -> Result<(), CallerLogResumeError<E>> {
        self.local(now)?;
        if self.anchor.is_some() || self.history_pending || self.query.pending.is_some() {
            return Err(CallerLogResumeError::State);
        }
        if !core::ptr::eq(self.binding.token, observation.binding.token) {
            return Err(CallerLogResumeError::History(history(
                LogHistoryReason::AssociationMismatch,
            )));
        }
        let checkpoint = self.query.checkpoint().ok_or(CallerLogResumeError::State)?;
        let assessment = checkpoint.assess_history(Some(observation.snapshot), now, maximum_age_ms);
        if assessment.status != LogHistoryStatus::ContinuityProven {
            return Err(CallerLogResumeError::History(assessment));
        }
        self.anchor = Some(observation);
        self.watermark = Some(observation.snapshot.into());
        self.anchor_entries = self.query.traversal.usage().entries;
        self.history_pending = true;
        self.rotate_history_stage(now);
        Ok(())
    }
    /// Qualify the current admitted anchor with new phase-bound evidence. This performs no
    /// transport work, entry acceptance, anchor advancement or resource allowance reset.
    /// # Errors
    /// Wrong/stale local receipt, deadline, source/association/history or freshness refusal.
    pub fn qualify_history<E>(
        &mut self,
        now: u64,
        maximum_age_ms: u64,
        evidence: CallerLogHistoryEvidence<'e>,
    ) -> Result<(), CallerLogResumeError<E>> {
        self.local(now)?;
        self.phase(evidence)?;
        let anchor = self.anchor.ok_or(CallerLogResumeError::State)?;
        let snapshot = evidence.observation.snapshot;
        let assessment = anchor
            .snapshot
            .assess_resume(Some(snapshot), now, maximum_age_ms);
        let assessment = self
            .watermark
            .unwrap_or_else(|| anchor.snapshot.into())
            .qualify(snapshot, assessment);
        if assessment.status != LogHistoryStatus::ContinuityProven {
            return self.source_failure(assessment);
        }
        self.watermark = Some(snapshot.into());
        self.history_pending = false;
        self.rotate_history_stage(now);
        Ok(())
    }
    fn candidate<E>(
        &mut self,
        evidence: CallerLogHistoryEvidence<'e>,
        cursor: BorrowedJournalCursor<'_>,
        accepted_entries: usize,
        now: u64,
        maximum_age_ms: u64,
    ) -> Result<(), CallerLogResumeError<E>> {
        let snapshot = evidence.observation.snapshot;
        if snapshot.journal != self.query.traversal.original_query().name
            || snapshot.cursor != cursor
        {
            return Err(CallerLogResumeError::History(history(
                LogHistoryReason::ContextChanged,
            )));
        }
        let delta = accepted_entries
            .checked_sub(self.anchor_entries)
            .ok_or_else(|| {
                CallerLogResumeError::History(history(LogHistoryReason::PositionMismatch))
            })?;
        let anchor = self.anchor.ok_or(CallerLogResumeError::State)?;
        let mut validation = anchor
            .snapshot
            .validate_advance(snapshot, delta, now, maximum_age_ms);
        if validation
            .as_ref()
            .err()
            .is_none_or(|a| a.invalidates_checkpoint())
        {
            validation = self
                .watermark
                .unwrap_or_else(|| anchor.snapshot.into())
                .check(snapshot)
                .and(validation);
        }
        if let Err(assessment) = validation {
            return self.source_failure(assessment);
        }
        Ok(())
    }
    fn commit_anchor(&mut self, evidence: CallerLogHistoryEvidence<'e>, now: u64) {
        self.anchor = Some(evidence.observation);
        self.watermark = Some(evidence.observation.snapshot.into());
        self.anchor_entries = self.query.traversal.usage().entries;
        // Even a completed query needs a fresh phase before publication/another request.
        self.history_pending = true;
        self.rotate_history_stage(now);
    }
    /// Advance to the latest already accepted cursor using protected entry accounting and the
    /// shared dense-position evaluator. The old consumed anchor need not still be retained.
    /// Obtain a fresh new-anchor phase receipt and qualify before publication/further requests.
    /// # Errors
    /// No new accepted entries, pending work, wrong receipt/context, unsupported dense contract,
    /// source failure, skipped positions or overflowing/inconsistent counted endpoints.
    pub fn advance_history<E>(
        &mut self,
        now: u64,
        maximum_age_ms: u64,
        evidence: CallerLogHistoryEvidence<'e>,
    ) -> Result<(), CallerLogResumeError<E>> {
        self.dense(now)?;
        if self.history_pending || self.query.pending.is_some() {
            return Err(CallerLogResumeError::State);
        }
        if self.query.traversal.usage().entries <= self.anchor_entries {
            return Err(CallerLogResumeError::State);
        }
        self.phase(evidence)?;
        // Copy only the borrowed descriptor; the candidate itself must use independent immutable
        // caller storage, so no source span can alias cursor bytes mutated by future acceptance.
        let cursor = self
            .query
            .traversal
            .accepted_cursor()
            .ok_or(CallerLogResumeError::State)?;
        if evidence.observation.snapshot.cursor != cursor
            || evidence.observation.snapshot.journal != self.query.traversal.original_query().name
        {
            return Err(CallerLogResumeError::History(history(
                LogHistoryReason::ContextChanged,
            )));
        }
        // Avoid holding a borrow of the query while evaluating/latching a source refusal.
        let cursor = evidence.observation.snapshot.cursor;
        self.candidate(
            evidence,
            cursor,
            self.query.traversal.usage().entries,
            now,
            maximum_age_ms,
        )?;
        self.commit_anchor(evidence, now);
        Ok(())
    }
    /// Pump only the already admitted page on an explicit dense source, deferring post-I/O
    /// qualification. First turn requires current-phase retained-anchor evidence. While staged,
    /// pass None to finish fragmented I/O; no new request or result publication is admitted.
    /// After every turn obtain the newly issued phase and either qualify the old anchor or use
    /// `accept_response_dense` to bridge the complete page to its independently observed endpoint.
    /// # Errors
    /// Missing/wrong initial receipt, profile/state, stop, EOF or original transport/protocol error.
    pub fn poll_next_staged<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
        maximum_age_ms: u64,
        evidence: Option<CallerLogHistoryEvidence<'e>>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerLogResumeError<S::Error>> {
        let context = self.query.traversal.cap_poll_context(context);
        let now = checked_time(context).map_err(|stop| {
            self.blocked = true;
            CallerLogResumeError::Stop(stop)
        })?;
        let anchor = self.dense(now)?;
        let pending = self.query.pending.ok_or(CallerLogResumeError::State)?;
        if self.history_pending {
            if evidence.is_some()
                || self
                    .query
                    .client
                    .mms()
                    .response_invoke_id::<Infallible>()
                    .ok()
                    == Some(pending)
            {
                return Err(CallerLogResumeError::State);
            }
        } else {
            let evidence = evidence.ok_or(CallerLogResumeError::State)?;
            self.phase(evidence)?;
            let current = evidence.observation.snapshot;
            let assessment = anchor
                .snapshot
                .assess_resume(Some(current), now, maximum_age_ms);
            let assessment = self
                .watermark
                .unwrap_or_else(|| anchor.snapshot.into())
                .qualify(current, assessment);
            if assessment.status != LogHistoryStatus::ContinuityProven {
                return self.source_failure(assessment);
            }
            self.watermark = Some(current.into());
        }
        self.history_pending = true;
        let io = self.pump_history_io(stream, context, now)?;
        let now = checked_time(context).map_err(|stop| {
            self.blocked = true;
            CallerLogResumeError::Stop(stop)
        })?;
        if now < self.history_since_ms {
            return self.source_failure(history(LogHistoryReason::ClockRegression));
        }
        let event = match self.query.client.mms_mut().process_next(now) {
            Ok(event) => event,
            Err(error) => {
                self.blocked = true;
                return Err(CallerLogResumeError::Query(CallerLogQueryError::Client(
                    super::CallerIedClientError::Mms(error),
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
    /// Latest complete pending page endpoint, for independent source observation only. No page
    /// bytes/entries are published, copied or accepted; partial/malformed/cyclic pages refuse.
    /// # Errors
    /// Wrong lifecycle or original correlation/page/whole-query validation failure.
    pub fn pending_history_cursor<E>(
        &self,
        now: u64,
    ) -> Result<Option<BorrowedJournalCursor<'_>>, CallerLogResumeError<E>> {
        if self.blocked || !self.history_pending {
            return Err(CallerLogResumeError::State);
        }
        let id = self.query.pending.ok_or(CallerLogResumeError::State)?;
        let payload = self.query.client.mms().received_payload().map_err(|e| {
            CallerLogResumeError::Query(CallerLogQueryError::Client(
                super::CallerIedClientError::Mms(e),
            ))
        })?;
        let page = self
            .query
            .traversal
            .validate_response(id, now, payload)
            .map_err(|e| CallerLogResumeError::Query(CallerLogQueryError::Journal(e)))?;
        Ok(page.entries.iter().last().map(|entry| entry.cursor))
    }
    /// Validate the staged complete page and its exact counted dense endpoint before accepting
    /// bytes or retiring the original ID. Consumed anchors may already be evicted. Successful
    /// admission advances the source anchor, then requires a new phase before publication.
    /// # Errors
    /// Wrong receipt/context/profile, no nonempty endpoint, source loss/freshness failure or
    /// original page/cycle/aggregate/storage refusal. Capacity errors preserve the same receipt,
    /// pending response, bytes, counters and source anchor for caller storage repair.
    pub fn accept_response_dense<E>(
        &mut self,
        now: u64,
        maximum_age_ms: u64,
        evidence: CallerLogHistoryEvidence<'e>,
    ) -> Result<CallerLogQueryPhase, CallerLogResumeError<E>> {
        self.dense(now)?;
        self.phase(evidence)?;
        if !self.history_pending {
            return Err(CallerLogResumeError::State);
        }
        let id = self.query.pending.ok_or(CallerLogResumeError::State)?;
        let payload = self.query.client.mms().received_payload().map_err(|e| {
            CallerLogResumeError::Query(CallerLogQueryError::Client(
                super::CallerIedClientError::Mms(e),
            ))
        })?;
        // A correlated peer negative is terminal, never a dense-history endpoint assertion.
        if matches!(payload.first(), Some(0xa2 | 0xa4)) {
            let result = self
                .query
                .accept_response(now)
                .map_err(CallerLogResumeError::Query);
            if self.query.phase == CallerLogQueryPhase::Failed {
                self.blocked = true;
            }
            return result;
        }
        let page = self
            .query
            .traversal
            .validate_response(id, now, payload)
            .map_err(|e| CallerLogResumeError::Query(CallerLogQueryError::Journal(e)))?;
        let cursor = page
            .entries
            .iter()
            .last()
            .ok_or(CallerLogResumeError::State)?
            .cursor;
        if evidence.observation.snapshot.cursor != cursor {
            return Err(CallerLogResumeError::History(history(
                LogHistoryReason::ContextChanged,
            )));
        }
        let entries = self
            .query
            .traversal
            .usage()
            .entries
            .checked_add(page.entries.len())
            .ok_or_else(|| {
                CallerLogResumeError::History(history(LogHistoryReason::PositionMismatch))
            })?;
        let cursor = evidence.observation.snapshot.cursor;
        self.candidate(evidence, cursor, entries, now, maximum_age_ms)?;
        let phase = self
            .query
            .accept_response(now)
            .map_err(CallerLogResumeError::Query)?;
        self.commit_anchor(evidence, now);
        Ok(phase)
    }
}
