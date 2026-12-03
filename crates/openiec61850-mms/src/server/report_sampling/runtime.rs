//! Original-association ownership over the shared caller clock and fixed change buffer.
use super::{
    CallerMmsBufferedPublication, CallerMmsPreparedReportChange, CallerMmsPreparedReportSample,
    CallerMmsReportChangeBuffer, CallerMmsReportChangeStaging, CallerMmsReportSampleClock,
    CallerMmsReportSampleConfig, CallerMmsReportSampleError, CallerMmsReportWork,
};
use crate::{
    caller_ied::report::{CallerIedReportHeader, CallerReportOutboxBatch, ReportClass},
    journal::CallerJournalStore,
    server::{CallerMmsCandidateReportError, CallerMmsJournalRecord, CallerMmsPreparedWrite},
};
mod atomic;
pub use atomic::*;
mod control;
pub(in crate::server) use control::Candidate as RebindingCandidate;
mod group;
pub use control::{CallerMmsPreparedReportControl, CallerMmsReportCommand};
pub use group::CallerMmsReportEventTarget;
/// Application-supplied original association identity plus generation; no reconnect is inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsReportAssociation {
    /// Application association key; zero is permitted.
    pub id: u64,
    /// Original transport/association generation; change it when reusing an id.
    pub generation: u64,
}
/// Ownership or shared scheduling/publication refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsReportRuntimeError {
    /// Original named source/model/window provenance refused before publication.
    Provenance(super::CallerMmsReportProvenanceError),
    /// Another association owns the RCB, or the operation has no matching original owner.
    Owner,
    /// Reservation cannot be released while sampling remains enabled.
    Enabled,
    /// Empty/excess command batch relative to the explicit caller bound.
    Commands,
    /// Configuration requires no retained change window, or an explicit staged discard.
    PendingChanges,
    /// A configured data-reference option has no valid reference for every fixed member.
    References,
    /// Original shared clock/buffer/producer/publication failure.
    Report(CallerMmsReportSampleError),
    /// Original/final candidate event projection or ordered binding refusal.
    Events(crate::server::CallerMmsEventError),
    /// Change-driven LogControl configuration/time/admission failure.
    Log(crate::server::CallerMmsLogControlError),
}
impl core::fmt::Display for CallerMmsReportRuntimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Provenance(e) => e.fmt(f),
            Self::Owner => f.write_str("report operation does not match the original owner"),
            Self::Enabled => f.write_str("disable reporting before releasing its reservation"),
            Self::Commands => f.write_str("invalid report control command batch"),
            Self::PendingChanges => {
                f.write_str("drain or explicitly discard changes before reconfiguration")
            }
            Self::References => {
                f.write_str("configured report references are incomplete or invalid")
            }
            Self::Report(e) => e.fmt(f),
            Self::Events(e) => e.fmt(f),
            Self::Log(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsReportRuntimeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Provenance(e) => Some(e),
            Self::Report(e) => Some(e),
            Self::Events(e) => Some(e),
            Self::Log(e) => Some(e),
            _ => None,
        }
    }
}
/// Temporary original/final projection and selected-value workspace for one atomic process Write.
/// No binding or request pointer is retained after staging completes.
pub struct CallerMmsReportEventStaging<'work, 'name, 'memory> {
    /// Explicit ordered data-set declarations and original Write-source/update footprints.
    pub bindings: &'work [crate::server::CallerMmsEventBinding<'name>],
    /// Selected mapping scratch, capacity at least the complete binding count.
    pub members: &'work mut [crate::server::CallerMmsReportMemberMapping<'name>],
    /// Independent old-projection scratch.
    pub previous: &'work mut [u8],
    /// Independent final-projection scratch.
    pub candidate: &'work mut [u8],
    /// Reusable final-value slots, one per selected event.
    pub values: &'work mut [crate::server::CallerMmsWriteBuffer<'memory>],
    /// Common retained/candidate Read projection limits.
    pub projection: crate::server::CallerMmsReadLimits,
}
impl<'name, 'memory> CallerMmsReportEventStaging<'_, 'name, 'memory> {
    /// Temporarily lend the original event scratch without moving or copying its buffers.
    /// The parent staging cannot be used until this view ends. This observes no clock,
    /// grants no access and changes no retained runtime/model/window state.
    pub fn reborrow(&mut self) -> CallerMmsReportEventStaging<'_, 'name, 'memory> {
        CallerMmsReportEventStaging {
            bindings: self.bindings,
            members: &mut *self.members,
            previous: &mut *self.previous,
            candidate: &mut *self.candidate,
            values: &mut *self.values,
            projection: self.projection,
        }
    }
}
/// Failed attachment returns the unchanged original change buffer for recovery.
#[derive(Debug)]
pub struct CallerMmsReportRuntimeAttachError<'slots, 'name, 'memory> {
    /// Rejected clock/counter profile.
    pub error: CallerMmsReportSampleError,
    /// Original buffer with its retained pending window and metadata.
    pub buffer: CallerMmsReportChangeBuffer<'slots, 'name, 'memory>,
}
/// One caller-owned server report stream with bound original owner, clock and change storage.
/// Reserve/enable/GI/disable/release/disconnect are original-association operations; model
/// updates are local process operations and still commit while reporting is disabled.
/// This uses the existing producer/scheduling/buffer cores, without allocation or I/O.
/// Class-specific disable clears URCB accumulation and retains the buffered pending window.
/// Explicit persistent BR buffering also retains local sampling across disable/disconnect.
/// Retaining one BufTm window is not BRCB history/resume/ACK or a full standard RCB profile.
/// Bind external outboxes/transports to this same owner/generation and gate queued delivery
/// separately. No already queued/lower-admitted bytes are discarded or rerouted here.
#[derive(Debug)]
pub struct CallerMmsReportRuntime<'slots, 'name, 'memory> {
    clock: CallerMmsReportSampleClock,
    changes: CallerMmsReportChangeBuffer<'slots, 'name, 'memory>,
    owner: Option<CallerMmsReportAssociation>,
}
impl<'slots, 'name, 'memory> CallerMmsReportRuntime<'slots, 'name, 'memory> {
    /// Detect enabled original/final projection changes and atomically commit process Write,
    /// optional history and the fixed BufTm accumulator through the existing shared engines.
    /// Every declared binding is validated even while disabled or when its value is equal.
    /// Declaration/update footprint is application engineering, not inferred provenance.
    /// # Errors
    /// Invalid data-set/reference/order/projection, time/window or journal admission.
    /// Failure preserves model/history/pending values/counter; scratch and observations may change.
    pub fn stage_detected_changes(
        &mut self,
        now: u64,
        prepared: CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
        staging: CallerMmsReportEventStaging<'_, '_, '_>,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        let mut targets = [CallerMmsReportEventTarget::new(self, staging)];
        prepared.stage_report_events(now, &mut targets, journal)
    }
    /// Bind the original buffer and a new disabled explicit class/counter clock.
    /// The application is responsible for adopting any pre-existing window under this profile.
    /// # Errors
    /// Invalid clock/counter configuration; returns the unchanged original buffer.
    #[allow(
        clippy::result_large_err,
        reason = "Return the original caller-owned buffer for recovery without allocation or losing pending events"
    )]
    pub fn new(
        config: CallerMmsReportSampleConfig,
        sequence: u16,
        changes: CallerMmsReportChangeBuffer<'slots, 'name, 'memory>,
    ) -> Result<Self, CallerMmsReportRuntimeAttachError<'slots, 'name, 'memory>> {
        match CallerMmsReportSampleClock::new(config, sequence) {
            Ok(clock) => Ok(Self {
                clock,
                changes,
                owner: None,
            }),
            Err(error) => Err(CallerMmsReportRuntimeAttachError {
                error,
                buffer: changes,
            }),
        }
    }
    // Only fresh unpublished startup runtimes are dismantled by the batch installer.
    pub(in crate::server) fn into_startup_buffer(
        self,
    ) -> CallerMmsReportChangeBuffer<'slots, 'name, 'memory> {
        self.changes
    }
    /// Original reservation identity, if any.
    pub const fn owner(&self) -> Option<CallerMmsReportAssociation> {
        self.owner
    }
    /// Read-only shared clock/counter state; no mutable ownership bypass escapes.
    pub const fn clock(&self) -> &CallerMmsReportSampleClock {
        &self.clock
    }
    /// Read-only original accumulation; no mutable source or byte pointer escapes.
    pub const fn changes(&self) -> &CallerMmsReportChangeBuffer<'slots, 'name, 'memory> {
        &self.changes
    }
    /// Set local persistent BR capture independently of wire RptEna/reservation. The same
    /// clock, counter, fairness and pending window survive disconnect/reconnect. Repeating
    /// start never postpones integrity. Stop retains frozen changes and cancels integrity
    /// only when wire reporting is also disabled; GI always requires the live remote owner.
    /// Stop local capture before configuration or rebinding, then explicitly drain/discard
    /// any pending window. This does not authorize delivery or create a background thread.
    /// # Errors
    /// Unbuffered class, regressing clock/buffer time or overflowing initial deadline.
    /// All checks precede mutation; failures preserve owner, causes, values and counter.
    pub fn set_buffering(
        &mut self,
        enabled: bool,
        now: u64,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        if self.clock.config.class != ReportClass::Buffered {
            return Err(CallerMmsReportRuntimeError::Commands);
        }
        self.clock
            .validate_time(now)
            .map_err(CallerMmsReportRuntimeError::Report)?;
        self.changes.validate_time(now).map_err(|e| {
            CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Buffer(e))
        })?;
        let deadline = if enabled && !self.clock.is_sampling() {
            self.clock
                .integrity_deadline(now)
                .map_err(CallerMmsReportRuntimeError::Report)?
        } else if !enabled && !self.clock.enabled {
            None
        } else {
            self.clock.integrity_at
        };
        self.clock.buffering = enabled;
        self.clock.integrity_at = deadline;
        self.clock.last_now = Some(now);
        Ok(())
    }
    /// Validate local BR capture and both original clocks without observing time or fairness.
    /// # Errors
    /// Persistent buffering is absent, or original sample/change time regresses.
    pub fn validate_buffered_poll(&self, now: u64) -> Result<(), CallerMmsReportRuntimeError> {
        if !self.clock.buffering {
            return Err(CallerMmsReportRuntimeError::Report(
                CallerMmsReportSampleError::Disabled,
            ));
        }
        self.validate_sample_time(now)
    }
    fn validate_sample_time(&self, now: u64) -> Result<(), CallerMmsReportRuntimeError> {
        self.clock
            .validate_time(now)
            .map_err(CallerMmsReportRuntimeError::Report)?;
        self.changes.validate_time(now).map_err(|error| {
            CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Buffer(error))
        })
    }
    /// Prepare one local persistent history-capture turn without impersonating a peer.
    /// Requires explicit BR buffering. Original fair admission/counter rules apply, and
    /// disconnected clocks never synthesize GI. Delivery remains separately owner-gated.
    /// # Errors
    /// Local buffering is absent, or shared monotonic/deadline checks fail.
    pub fn prepare_buffered_history(
        &mut self,
        now: u64,
    ) -> Result<CallerMmsReportRuntimeWork<'_, 'slots, 'name, 'memory>, CallerMmsReportRuntimeError>
    {
        self.validate_buffered_poll(now)?;
        self.prepare_work(now)
    }
    /// Earliest enabled bound change/integrity/GI wake time.
    pub fn wake_at(&self) -> Option<u64> {
        self.clock.wake_at_with_changes(&self.changes)
    }
    /// Validate the original owner and both sampling/change-buffer clocks without observing time.
    /// Use before multi-producer arbitration; selected publication still uses `prepare_next`.
    /// # Errors
    /// Wrong association/generation or a regressing original clock.
    pub fn validate_poll(
        &self,
        association: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        self.require_owner(association)?;
        self.validate_sample_time(now)
    }

    fn require_owner(
        &self,
        association: CallerMmsReportAssociation,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        if self.owner == Some(association) {
            Ok(())
        } else {
            Err(CallerMmsReportRuntimeError::Owner)
        }
    }
    /// Reserve an unowned stream, or retain the same original reservation idempotently.
    /// # Errors
    /// The stream belongs to another association/generation; errors preserve all state.
    pub fn reserve(
        &mut self,
        association: CallerMmsReportAssociation,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        if self.owner.is_some_and(|owner| owner != association) {
            return Err(CallerMmsReportRuntimeError::Owner);
        }
        self.owner = Some(association);
        Ok(())
    }
    /// Enable the original reserved stream without postponing an already active interval.
    /// # Errors
    /// Wrong original owner or shared time/deadline refusal.
    pub fn enable(
        &mut self,
        association: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        self.require_owner(association)?;
        self.changes.validate_time(now).map_err(|e| {
            CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Buffer(e))
        })?;
        self.clock
            .enable(now)
            .map_err(CallerMmsReportRuntimeError::Report)
    }
    /// Disable the original owner; clear URCB pending changes, retain the buffered window.
    /// All clock checks precede mutation; no external outbox/history is changed.
    /// # Errors
    /// Wrong owner or regressing clock/buffer time; errors preserve all participants.
    pub fn disable(
        &mut self,
        association: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        self.require_owner(association)?;
        self.clock
            .validate_time(now)
            .map_err(CallerMmsReportRuntimeError::Report)?;
        self.changes.validate_time(now).map_err(|e| {
            CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Buffer(e))
        })?;
        if self.clock.config.class == ReportClass::Unbuffered {
            self.changes.clear(now).map_err(|e| {
                CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Buffer(e))
            })?;
        }
        self.clock
            .disable(now)
            .map_err(CallerMmsReportRuntimeError::Report)
    }
    /// Release the original reservation while disabled; buffered pending data remains retained.
    /// # Errors
    /// Wrong owner or enabled sampling; errors preserve all state.
    pub fn release(
        &mut self,
        association: CallerMmsReportAssociation,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        self.require_owner(association)?;
        if self.clock.enabled {
            return Err(CallerMmsReportRuntimeError::Enabled);
        }
        self.owner = None;
        Ok(())
    }
    /// Disable/release a lost original owner. Stale association callbacks are ignored without
    /// observing their time or touching the current owner's state.
    /// # Errors
    /// Matching-owner disconnect has a regressing clock; errors preserve all state.
    pub fn disconnect(
        &mut self,
        association: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<bool, CallerMmsReportRuntimeError> {
        if self.owner != Some(association) {
            return Ok(false);
        }
        self.disable(association, now)?;
        self.owner = None;
        Ok(true)
    }
    /// Request GI on the original enabled owner without changing pending BufTm values.
    /// # Errors
    /// Wrong owner, disabled/GI-disabled sampling or regressing clock.
    pub fn request_general_interrogation(
        &mut self,
        association: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        self.require_owner(association)?;
        self.changes.validate_time(now).map_err(|e| {
            CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Buffer(e))
        })?;
        self.clock
            .request_general_interrogation(now)
            .map_err(CallerMmsReportRuntimeError::Report)
    }
    /// Commit a local authorized process Write and optional history, accumulating detected
    /// changes while remote reporting or local BR buffering and change triggers are enabled.
    /// Process updates do not require
    /// an association-owner token. Disabled/no-trigger paths still admit optional journal/model
    /// without observing change storage or advancing a counter. Preflight wire replies first
    /// when used inside a service handler. Errors preserve retained model/history/events and
    /// counters; valid shared clock observations may advance.
    /// # Errors
    /// Shared clock, projection, buffer/window or optional journal admission refusal.
    /// # Panics
    /// Only if private immutable prepared/staging invariants are violated.
    pub fn stage_changes(
        &mut self,
        now: u64,
        prepared: CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
        staging: CallerMmsReportChangeStaging<'_, '_, '_>,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        let Some(turn) = self
            .clock
            .prepare_changes(now)
            .map_err(CallerMmsReportRuntimeError::Report)?
        else {
            if let Some((journal, record)) = journal {
                prepared.commit_logged(journal, record).map_err(|e| {
                    CallerMmsReportRuntimeError::Report(CallerMmsReportSampleError::Changes(
                        CallerMmsCandidateReportError::Publication(e),
                    ))
                })?;
            } else {
                prepared.commit();
            }
            return Ok(0);
        };
        turn.buffer_candidate_reports(prepared, &mut self.changes, staging, journal)
            .map_err(CallerMmsReportRuntimeError::Report)
    }
    /// Prepare one fair due turn for the original owner, binding change publication to this
    /// exact buffer. The exclusive runtime borrow prevents lifecycle mutation during the turn.
    /// Dropped/refused turns retain their cause/counter while fairness proceeds.
    /// # Errors
    /// Wrong original owner or shared monotonic/deadline refusal.
    pub fn prepare_next<'work>(
        &'work mut self,
        association: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<
        CallerMmsReportRuntimeWork<'work, 'slots, 'name, 'memory>,
        CallerMmsReportRuntimeError,
    > {
        self.require_owner(association)?;
        self.prepare_work(now)
    }
    fn prepare_work(
        &mut self,
        now: u64,
    ) -> Result<CallerMmsReportRuntimeWork<'_, 'slots, 'name, 'memory>, CallerMmsReportRuntimeError>
    {
        match self
            .clock
            .prepare_next(&self.changes, now)
            .map_err(CallerMmsReportRuntimeError::Report)?
        {
            CallerMmsReportWork::Idle { wake_at } => {
                Ok(CallerMmsReportRuntimeWork::Idle { wake_at })
            }
            CallerMmsReportWork::Snapshot(turn) => Ok(CallerMmsReportRuntimeWork::Snapshot(turn)),
            CallerMmsReportWork::Buffered(turn) => Ok(CallerMmsReportRuntimeWork::Buffered(
                CallerMmsPreparedBufferedReport {
                    turn,
                    changes: &mut self.changes,
                },
            )),
        }
    }
}
/// An original-owner due turn with exclusive runtime lifetime and bound change storage.
#[derive(Debug)]
pub enum CallerMmsReportRuntimeWork<'work, 'slots, 'name, 'memory> {
    /// No enabled due work.
    Idle {
        /// Earliest future wake, if any.
        wake_at: Option<u64>,
    },
    /// Original copied BufTm window.
    Buffered(CallerMmsPreparedBufferedReport<'work, 'slots, 'name, 'memory>),
    /// Original integrity/GI snapshot with the same logical counter.
    Snapshot(CallerMmsPreparedReportSample<'work>),
}
/// An exclusively bound buffered turn; callers cannot substitute a different accumulator.
#[must_use = "publish the original buffered turn or drop to retain its values and counter"]
#[derive(Debug)]
pub struct CallerMmsPreparedBufferedReport<'work, 'slots, 'name, 'memory> {
    turn: CallerMmsPreparedReportChange<'work>,
    changes: &'work mut CallerMmsReportChangeBuffer<'slots, 'name, 'memory>,
}
impl<'slots, 'name, 'memory> CallerMmsPreparedBufferedReport<'_, 'slots, 'name, 'memory> {
    /// Atomically retain the original complete BufTm event in caller-owned BRCB history,
    /// clear its original accumulator and consume one capture counter. N remains an explicit
    /// admission bound; no N-member stack array is constructed. A failed history append
    /// preserves values/reasons and counter.
    /// # Errors
    /// Insufficient member bound, invalid captured Data/time or original history admission.
    /// # Panics
    /// Only if the exclusively borrowed original accumulator violates its preflighted clock.
    pub fn capture_history<const N: usize>(
        self,
        history: &mut crate::server::CallerBrcbReportRuntime<'_, '_>,
        template: CallerIedReportHeader<'_>,
        time: &[u8; 6],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], crate::server::CallerBrcbHistoryError> {
        if self.changes.pending_count() > N {
            return Err(crate::server::CallerBrcbHistoryError::Members);
        }
        self.capture_history_bounded(history, template, time, inclusion)
    }
    /// Capture the original BufTm window through the sealed generated-member encoder with
    /// constant additional stack. Original engineered slots and explicit inclusion bytes bound
    /// work/memory. No heap, temporary per-member array, callback or I/O is used.
    /// # Errors
    /// Original clock, complete metadata/encoding quotas or history admission; dirty values,
    /// reasons and counter survive refusal. Inclusion scratch may change.
    /// # Panics
    /// Only if exclusive retained-window/clock invariants contradict complete preflight.
    pub fn capture_history_bounded(
        self,
        history: &mut crate::server::CallerBrcbReportRuntime<'_, '_>,
        template: CallerIedReportHeader<'_>,
        time: &[u8; 6],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], crate::server::CallerBrcbHistoryError> {
        self.changes
            .validate_time(self.turn.now())
            .map_err(|_| crate::server::CallerBrcbHistoryError::Clock)?;
        let entry =
            self.changes
                .capture_history(history, self.header(template), *time, inclusion)?;
        self.changes
            .clear(self.turn.now())
            .expect("original history turn clock preflighted");
        self.turn.clock.advance_sequence();
        Ok(entry)
    }
    /// Original prepared monotonic time.
    pub const fn now(&self) -> u64 {
        self.turn.now()
    }
    /// Apply the original class/counter to explicit segment metadata.
    pub fn header<'a>(&self, template: CallerIedReportHeader<'a>) -> CallerIedReportHeader<'a> {
        self.turn.header(template)
    }
    /// Inspect original dirty positions to choose bounded segment ranges.
    pub fn changes(&self) -> &CallerMmsReportChangeBuffer<'slots, 'name, 'memory> {
        self.changes
    }
    /// Atomically publish the bound buffer and advance the common counter once.
    /// # Errors
    /// Shared original-time/metadata/producer/queue refusal; retained participants are preserved.
    /// # Panics
    /// Only if private immutable producer/buffer invariants are violated.
    pub fn publish(
        self,
        publication: CallerMmsBufferedPublication<'_, '_, '_, '_, '_>,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsReportSampleError> {
        self.turn
            .publish_buffered_reports(self.changes, publication)
    }
}
