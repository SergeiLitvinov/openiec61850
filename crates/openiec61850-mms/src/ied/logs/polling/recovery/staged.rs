//! Phase-bound external observations gate both transport work and publication.
use super::{
    Arc, ByteStream, IedClient, IedError, LogHistoryObservation, LogHistorySnapshot,
    LogHistoryStatus, LogQueryCheckpoint, LogQueryContinuation, LogQueryEvent, LogQueryOutcome,
    LogQueryRecovery, LogQueryRecoveryState, LogQueryResumeError, OperationContext,
    OwnedLogHistoryAnchor, Retained, check_stop, clock_regressed, copy_cursor, is_transport_loss,
};
use core::{fmt, mem};

/// Opaque local phase fence for the current recovery association. Not source authentication.
/// A new fence is issued after transport work and after an event is released.
pub struct LogQueryHistoryStage {
    identity: Arc<()>,
    association: Arc<()>,
    token: Arc<()>,
    since_ms: u64,
}
impl LogQueryHistoryStage {
    fn new<S: ByteStream>(client: &IedClient<S>, now_ms: u64) -> Self {
        Self {
            identity: client.control_identity.clone(),
            association: client.client.identity.clone(),
            token: Arc::new(()),
            since_ms: now_ms,
        }
    }
    fn matches<S: ByteStream>(&self, client: &IedClient<S>) -> bool {
        Arc::ptr_eq(&self.identity, &client.control_identity)
            && Arc::ptr_eq(&self.association, &client.client.identity)
    }
}
/// Freshly constructed external observation bound to one exact local recovery phase.
/// Adapter authentication/coherence obligations are unchanged; the fence prevents receipt reuse,
/// not deliberate recapture of stale data by a faulty trusted adapter.
pub struct LogQueryHistoryEvidence {
    observation: LogHistoryObservation,
    token: Arc<()>,
}
impl<S: ByteStream> IedClient<S> {
    /// Capture external metadata for the currently issued recovery phase. Obtain fresh source
    /// evidence after that phase is issued; filling fields does not authenticate a backend.
    /// # Errors
    /// Wrong association, observation predates the stage, or original observation-copy refusal.
    pub fn capture_log_recovery_evidence(
        &self,
        stage: &LogQueryHistoryStage,
        snapshot: LogHistorySnapshot<'_>,
        maximum_bytes: usize,
    ) -> Result<LogQueryHistoryEvidence, &'static str> {
        if !stage.matches(self) || snapshot.observed_at_ms < stage.since_ms {
            return Err("different or stale journal recovery phase");
        }
        let observation = self.capture_log_history_observation(snapshot, maximum_bytes)?;
        self.bind_log_recovery_observation(stage, observation)
    }
    /// Bind an already copied observation to this exact issued phase, without recopying metadata.
    /// It must belong to the active current association and have been observed after the phase
    /// was issued. This fence is not source authentication; poll still checks history/freshness.
    /// # Errors
    /// Inactive/different association or observation predating the issued phase.
    pub fn bind_log_recovery_observation(
        &self,
        stage: &LogQueryHistoryStage,
        observation: LogHistoryObservation,
    ) -> Result<LogQueryHistoryEvidence, &'static str> {
        if !stage.matches(self) || !observation.phase_matches(self, stage.since_ms) {
            return Err("different or stale journal recovery phase");
        }
        Ok(LogQueryHistoryEvidence {
            observation,
            token: stage.token.clone(),
        })
    }
}
/// One explicitly resumed traversal. Entries/reports remain private until post-I/O source
/// evidence qualifies the issued phase. No raw traversal or partial entry view escapes.
/// Repeated handoff retains the admitted anchor. Explicit dense-source evidence can advance it.
pub struct LogRecoveredQuery<E> {
    operation: LogQueryContinuation<E>,
    history: OwnedLogHistoryAnchor,
    maximum_age_ms: u64,
    stage: Option<LogQueryHistoryStage>,
    pending: Option<LogQueryEvent>,
    active: bool,
}
impl<E> fmt::Debug for LogRecoveredQuery<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogRecoveredQuery([REDACTED])")
    }
}
impl<E> LogRecoveredQuery<E> {
    pub(super) fn new<S: ByteStream<Error = E>>(
        mut operation: LogQueryContinuation<E>,
        history: OwnedLogHistoryAnchor,
        client: &IedClient<S>,
        maximum_age_ms: u64,
        now_ms: u64,
    ) -> Self {
        operation.retain_recovery = true;
        operation.clock_floor_ms = now_ms;
        Self {
            operation,
            history,
            maximum_age_ms,
            stage: Some(LogQueryHistoryStage::new(client, now_ms)),
            pending: None,
            active: true,
        }
    }
    /// Current local phase requiring a newly captured external observation, or None when terminal.
    pub fn history_stage(&self) -> Option<&LogQueryHistoryStage> {
        self.stage.as_ref()
    }
    /// Current admitted journal/query/history anchor, not a payload view. Explicit successful
    /// advance_history can move its cursor while retaining the original logical query/count.
    pub fn checkpoint(&self) -> &LogQueryCheckpoint {
        &self.history.checkpoint
    }
    /// Latest wire-accepted cursor awaiting post-I/O qualification, if newer records exist.
    /// This is source-observation input, not a continuity claim or a partial payload view.
    pub fn pending_history_cursor(&self) -> Option<&super::JournalCursor> {
        (self.active
            && self.pending.is_some()
            && self.operation.accepted_entries
                > self.history.checkpoint.recovery().accepted_entries)
            .then_some(self.operation.accepted_cursor.as_ref())
            .flatten()
    }
    /// Admit a new history anchor using this post-I/O phase's independently obtained dense
    /// source observation for pending_history_cursor(). Exact counted append positions must
    /// bridge the old anchor and all copied new records. The consumed old anchor may be evicted.
    /// The held event remains private; a new phase requires fresh evidence for the new anchor
    /// before publication. No I/O, retry, quota refund or deadline extension occurs.
    /// # Errors
    /// Local/phase/context-bound or unsupported-profile refusals preserve the current phase.
    /// Other source failures and observed stop atomically discard retained/held payloads.
    pub fn advance_history<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
        evidence: LogQueryHistoryEvidence,
        maximum_context_bytes: usize,
    ) -> Result<(), LogQueryResumeError<E>> {
        if !self.matches(client) || !self.active {
            return Err(LogQueryResumeError::Invalid(
                "different or terminal resumed query",
            ));
        }
        let now_ms = self.observe_turn(client, context, now_ms)?;
        if self.pending_history_cursor().is_none()
            || !self
                .stage
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(&s.token, &evidence.token))
        {
            return Err(LogQueryResumeError::Invalid(
                "no new cursor or different recovery phase",
            ));
        }
        let mut checkpoint = self
            .operation
            .checkpoint(maximum_context_bytes)
            .map_err(LogQueryResumeError::Invalid)?
            .ok_or(LogQueryResumeError::Invalid(
                "missing pending history cursor",
            ))?;
        checkpoint.mark_pending();
        let history = match self.history.advance(
            checkpoint,
            evidence.observation,
            client,
            now_ms,
            self.maximum_age_ms,
        ) {
            Ok(value) => value,
            Err(assessment) => {
                if assessment.status != LogHistoryStatus::Unsupported {
                    self.stop(client, LogQueryOutcome::Failed);
                }
                return Err(LogQueryResumeError::History(assessment));
            }
        };
        let now_ms = check_stop(context, now_ms, self.operation.deadline).inspect_err(|_| {
            self.stop(client, LogQueryOutcome::Failed);
        })?;
        self.operation.clock_floor_ms = now_ms;
        self.history = history;
        self.stage = Some(LogQueryHistoryStage::new(client, now_ms));
        Ok(())
    }
    /// Original wire-admission accounting. Confirmed is withheld until final post-I/O evidence;
    /// wire counters can advance while the source-qualified event is still held privately.
    pub fn recovery(&self) -> LogQueryRecovery {
        let mut value = self.operation.recovery();
        if self.active {
            value.outcome = LogQueryOutcome::InProgress;
        }
        value
    }
    /// Move the qualified prefix and original accounting to another explicit recovery state.
    /// The admitted history anchor is retained; resume_cursor() advances to the latest
    /// accepted cursor. A held post-I/O event must be qualified/released before suspension.
    /// Supported transport loss preserves only this qualified prefix. No I/O occurs here.
    /// On refusal ownership is returned, permitting the caller to finish the current phase;
    /// observed stop still irreversibly discards the payloads in that returned owner.
    /// `maximum_context_bytes` bounds a copied latest checkpoint, not allocator overhead.
    /// # Errors
    /// Wrong client, stopped/completed/unqualified traversal or copied-context quota refusal.
    #[allow(
        clippy::result_large_err,
        reason = "Return the unique owner without an extra heap allocation"
    )]
    pub fn into_recovery<S: ByteStream<Error = E>>(
        mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
        maximum_context_bytes: usize,
    ) -> Result<LogQueryRecoveryState, (Self, LogQueryResumeError<E>)> {
        if !self.matches(client) {
            return Err((
                self,
                LogQueryResumeError::Invalid("different resumed log client"),
            ));
        }
        if let Err(error) = self.observe_turn(client, context, now_ms) {
            return Err((self, error));
        }
        if self.pending.is_some()
            || !self.operation.retain_recovery
            || self.operation.entries.is_empty()
            || self.operation.outcome == LogQueryOutcome::Confirmed
        {
            return Err((
                self,
                LogQueryResumeError::Invalid("no qualified recoverable prefix"),
            ));
        }
        let cursor = match self.operation.checkpoint_identity(maximum_context_bytes) {
            Ok(Some((_, cursor))) => cursor,
            Ok(None) => {
                return Err((
                    self,
                    LogQueryResumeError::Invalid("missing recovery cursor"),
                ));
            }
            Err(error) => return Err((self, LogQueryResumeError::Invalid(error))),
        };
        let resume_cursor = match copy_cursor(cursor) {
            Ok(cursor) => cursor,
            Err(error) => return Err((self, LogQueryResumeError::Invalid(error))),
        };
        client.disconnect();
        if self.operation.outcome == LogQueryOutcome::InProgress {
            self.operation.outcome = LogQueryOutcome::Abandoned;
        }
        let accounting = self.operation.recovery();
        let retained = Retained {
            history: self.history,
            resume_cursor,
            entries: mem::take(&mut self.operation.entries),
            seen: mem::take(&mut self.operation.seen),
            limits: self.operation.limits,
            requested: self.operation.requested,
        };
        Ok(LogQueryRecoveryState {
            retained: Some(retained),
            accounting,
            clock_floor_ms: self.operation.clock_floor_ms,
        })
    }
    fn observe_turn<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<u64, LogQueryResumeError<E>> {
        let observed_ms = match check_stop(context, now_ms, self.operation.deadline) {
            Ok(observed) => observed,
            Err(error) => {
                self.stop(client, LogQueryOutcome::Failed);
                return Err(error);
            }
        };
        if now_ms < self.operation.clock_floor_ms {
            return Err(clock_regressed());
        }
        self.operation.clock_floor_ms = observed_ms;
        Ok(observed_ms)
    }
    fn matches<S: ByteStream<Error = E>>(&self, client: &IedClient<S>) -> bool {
        Arc::ptr_eq(&self.operation.identity, &client.control_identity)
            && Arc::ptr_eq(&self.operation.association, &client.client.identity)
    }
    fn stop<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        outcome: LogQueryOutcome,
    ) {
        client.disconnect();
        self.operation.retain_recovery = false;
        self.operation.discard();
        self.operation.outcome = outcome;
        self.pending = None;
        self.stage = None;
        self.active = false;
    }
    /// Explicitly dispose an unfinished or transport-failed resumed query and its held entries.
    /// Completed/disposed calls are no-op; abandoned payloads cannot be recovered later.
    /// # Errors
    /// Wrong current association, preserving both clients and this traversal.
    pub fn abandon<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
    ) -> Result<(), &'static str> {
        if !self.matches(client) {
            return Err("different resumed log client");
        }
        if self.active || self.operation.retain_recovery {
            self.stop(client, LogQueryOutcome::Abandoned);
        }
        Ok(())
    }
    /// One bounded turn. Missing evidence waits without I/O. A fresh pre-I/O observation allows
    /// one original traversal poll; its event is held and Progress returned with a new phase.
    /// A new post-I/O observation releases that held event without another transport poll.
    /// Wrong/reused phase refuses without consuming the valid current phase. History loss or
    /// stop fails atomically and discards held payloads; no quota/deadline is refreshed.
    /// # Errors
    /// Identity/terminal/phase refusal, source-history failure or original query/stop failure.
    pub fn poll<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        context: OperationContext<'_>,
        now_ms: u64,
        evidence: Option<&LogQueryHistoryEvidence>,
    ) -> Result<LogQueryEvent, LogQueryResumeError<E>> {
        if !self.matches(client) {
            return Err(LogQueryResumeError::Invalid("different resumed log client"));
        }
        if !self.active {
            return Err(LogQueryResumeError::Invalid(
                "resumed log query is terminal",
            ));
        }
        let now_ms = self.observe_turn(client, context, now_ms)?;
        let Some(evidence) = evidence else {
            return Ok(LogQueryEvent::WouldBlock);
        };
        if !self
            .stage
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(&s.token, &evidence.token))
        {
            return Err(LogQueryResumeError::Invalid(
                "different or reused journal recovery phase",
            ));
        }
        let assessment = self.history.assess(
            client,
            Some(&evidence.observation),
            now_ms,
            self.maximum_age_ms,
        );
        if assessment.status != LogHistoryStatus::ContinuityProven {
            self.stop(client, LogQueryOutcome::Failed);
            return Err(LogQueryResumeError::History(assessment));
        }
        let now_ms = check_stop(context, now_ms, self.operation.deadline).inspect_err(|_| {
            self.stop(client, LogQueryOutcome::Failed);
        })?;
        self.operation.clock_floor_ms = now_ms;
        self.history.record_observation(&evidence.observation);
        if let Some(event) = self.pending.take() {
            if matches!(event, LogQueryEvent::Complete(_)) {
                self.active = false;
                self.stage = None;
                self.operation.retain_recovery = false;
                self.operation.outcome = LogQueryOutcome::Confirmed;
            } else {
                self.stage = Some(LogQueryHistoryStage::new(client, now_ms));
            }
            return Ok(event);
        }
        match self.operation.poll(client, context, now_ms) {
            Ok(event) => {
                self.pending = Some(event);
                self.stage = Some(LogQueryHistoryStage::new(
                    client,
                    self.operation.clock_floor_ms,
                ));
                Ok(LogQueryEvent::Progress)
            }
            Err(error) => {
                if matches!(&error, IedError::Client(error) if is_transport_loss(error))
                    && self.operation.retain_recovery
                {
                    // There is no held event in this branch: the preceding post-I/O gate
                    // qualified the retained prefix before another transport poll was allowed.
                    self.active = false;
                    self.stage = None;
                } else {
                    self.stop(client, LogQueryOutcome::Failed);
                }
                Err(LogQueryResumeError::Operation(error))
            }
        }
    }
}
