//! Staged control batches share the live runtime clock/owner and defer URCB clearing.
use super::{
    CallerMmsReportAssociation, CallerMmsReportRuntime, CallerMmsReportRuntimeError,
    CallerMmsReportSampleClock, ReportClass,
};
use crate::caller_ied::rcb::{ReportOptions, TriggerOptions};
/// One original-owner control command, applied in explicit batch order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsReportCommand {
    /// Reserve/release; release requires the candidate state to be disabled.
    Reserve(bool),
    /// Release a disabled same-owner or already unowned stream idempotently.
    ReleaseIfUnowned,
    /// Claim a disabled BR stream and discard its pending BufTm window.
    /// A history-capable endpoint admits the actual record purge with the same transaction.
    ClaimAndDiscardBufferedChanges,
    /// Enable/disable; requires the candidate original reservation.
    Enable(bool),
    /// Atomically claim an unowned/same-owner stream and enable it; used by the fixed BR endpoint.
    ClaimAndEnable,
    /// True queues GI; false is a checked-owner no-op, never a hidden cancellation.
    GeneralInterrogation(bool),
    /// Set BufTm in milliseconds while owned, disabled and locally quiescent.
    BufferTime(u32),
    /// Set IntgPd in milliseconds; zero disables periodic integrity.
    IntegrityPeriod(u32),
    /// Set validated shared trigger bits while locally quiescent.
    TriggerOptions(TriggerOptions),
    /// Persist validated shared OptFlds for subsequent prepared report headers.
    ReportOptions(ReportOptions),
    /// Explicit local engineering discard of the pending window while owned/disabled.
    /// This is not a BRCB history purge and is not mapped to wire PurgeBuf.
    DiscardChanges,
}
impl CallerMmsReportCommand {
    pub(crate) const fn is_configuration(self) -> bool {
        matches!(
            self,
            Self::BufferTime(_)
                | Self::IntegrityPeriod(_)
                | Self::TriggerOptions(_)
                | Self::ReportOptions(_)
        )
    }
}
impl<'slots, 'name, 'memory> CallerMmsReportRuntime<'slots, 'name, 'memory> {
    /// Prepare all original-owner commands in order, without changing retained state.
    /// Complete clock/buffer/count checks precede simulation. Later refusal discards earlier
    /// simulated commands, including enable/GI and class-specific clearing. Drop to abort;
    /// commit only after wire success/negative reply preflight and application authorization.
    /// No allocation, I/O or application callback runs during preparation/commit.
    /// # Errors
    /// Empty/excess batch, wrong owner, enabled configuration/release, nonquiescent changes,
    /// missing configured references, disabled GI or clock/deadline refusal. Low-level callers
    /// must hold external engineering quiescence when submitting configuration commands.
    pub fn prepare_control<'runtime>(
        &'runtime mut self,
        association: CallerMmsReportAssociation,
        commands: &[CallerMmsReportCommand],
        now: u64,
        maximum_commands: usize,
    ) -> Result<
        CallerMmsPreparedReportControl<'runtime, 'slots, 'name, 'memory>,
        CallerMmsReportRuntimeError,
    > {
        if commands.is_empty() || commands.len() > maximum_commands {
            return Err(CallerMmsReportRuntimeError::Commands);
        }
        let candidate = self.prepare_control_candidate(
            association,
            commands.iter().copied(),
            now,
            maximum_commands,
        )?;
        Ok(CallerMmsPreparedReportControl {
            runtime: self,
            candidate,
            now,
        })
    }
    pub(in crate::server) fn prepare_control_candidate(
        &self,
        association: CallerMmsReportAssociation,
        commands: impl IntoIterator<Item = CallerMmsReportCommand>,
        now: u64,
        maximum_commands: usize,
    ) -> Result<Candidate, CallerMmsReportRuntimeError> {
        let mut commands = commands.into_iter().peekable();
        if maximum_commands == 0 || commands.peek().is_none() {
            return Err(CallerMmsReportRuntimeError::Commands);
        }
        self.clock
            .validate_time(now)
            .map_err(CallerMmsReportRuntimeError::Report)?;
        self.changes.validate_time(now).map_err(|e| {
            CallerMmsReportRuntimeError::Report(super::super::CallerMmsReportSampleError::Buffer(e))
        })?;
        let mut candidate = Candidate {
            clock: self.clock.clone(),
            owner: self.owner,
            clear_changes: false,
            buffer_time: self.changes.buffer_time(),
        };
        let mut count = 0usize;
        for command in commands {
            count = count
                .checked_add(1)
                .filter(|n| *n <= maximum_commands)
                .ok_or(CallerMmsReportRuntimeError::Commands)?;
            candidate.apply(
                self,
                association,
                command,
                now,
                self.changes.valid_references(),
            )?;
        }
        candidate.clock.last_now = Some(now);
        Ok(candidate)
    }
}
pub(in crate::server) struct Candidate {
    clock: CallerMmsReportSampleClock,
    owner: Option<CallerMmsReportAssociation>,
    clear_changes: bool,
    buffer_time: u64,
}
impl Candidate {
    fn apply(
        &mut self,
        runtime: &CallerMmsReportRuntime<'_, '_, '_>,
        association: CallerMmsReportAssociation,
        command: CallerMmsReportCommand,
        now: u64,
        references_valid: bool,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        match command {
            CallerMmsReportCommand::ClaimAndDiscardBufferedChanges => {
                if self.clock.config().class != ReportClass::Buffered {
                    return Err(CallerMmsReportRuntimeError::Commands);
                }
                if self.owner.is_some_and(|owner| owner != association) {
                    return Err(CallerMmsReportRuntimeError::Owner);
                }
                if self.clock.is_enabled() {
                    return Err(CallerMmsReportRuntimeError::Enabled);
                }
                self.owner = Some(association);
                self.clear_changes = true;
            }
            CallerMmsReportCommand::ReleaseIfUnowned => {
                if self.owner.is_some_and(|owner| owner != association) {
                    return Err(CallerMmsReportRuntimeError::Owner);
                }
                if self.clock.is_enabled() {
                    return Err(CallerMmsReportRuntimeError::Enabled);
                }
                self.owner = None;
            }
            CallerMmsReportCommand::ClaimAndEnable => {
                if self.owner.is_some_and(|old| old != association) {
                    return Err(CallerMmsReportRuntimeError::Owner);
                }
                self.clock
                    .enable(now)
                    .map_err(CallerMmsReportRuntimeError::Report)?;
                self.owner = Some(association);
            }
            CallerMmsReportCommand::Reserve(true) => {
                if self.owner.is_some_and(|old| old != association) {
                    return Err(CallerMmsReportRuntimeError::Owner);
                }
                self.owner = Some(association);
            }
            CallerMmsReportCommand::Reserve(false) => {
                require(self.owner, association)?;
                if self.clock.is_enabled() {
                    return Err(CallerMmsReportRuntimeError::Enabled);
                }
                self.owner = None;
            }
            CallerMmsReportCommand::Enable(enabled) => {
                require(self.owner, association)?;
                if enabled {
                    self.clock
                        .enable(now)
                        .map_err(CallerMmsReportRuntimeError::Report)?;
                } else {
                    self.clock
                        .disable(now)
                        .map_err(CallerMmsReportRuntimeError::Report)?;
                    self.clear_changes |= self.clock.config().class == ReportClass::Unbuffered;
                }
            }
            CallerMmsReportCommand::GeneralInterrogation(request) => {
                require(self.owner, association)?;
                if request {
                    self.clock
                        .request_general_interrogation(now)
                        .map_err(CallerMmsReportRuntimeError::Report)?;
                }
            }
            CallerMmsReportCommand::DiscardChanges => {
                require(self.owner, association)?;
                if self.clock.is_enabled() {
                    return Err(CallerMmsReportRuntimeError::Enabled);
                }
                self.clear_changes = true;
            }
            configuration => {
                self.configure(runtime, association, configuration, references_valid)?;
            }
        }
        Ok(())
    }
    fn configure(
        &mut self,
        runtime: &CallerMmsReportRuntime<'_, '_, '_>,
        association: CallerMmsReportAssociation,
        command: CallerMmsReportCommand,
        references_valid: bool,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        require(self.owner, association)?;
        if self.clock.is_sampling() {
            return Err(CallerMmsReportRuntimeError::Enabled);
        }
        if !self.clear_changes && runtime.changes.pending_count() != 0 {
            return Err(CallerMmsReportRuntimeError::PendingChanges);
        }
        match command {
            CallerMmsReportCommand::BufferTime(value) => self.buffer_time = u64::from(value),
            CallerMmsReportCommand::IntegrityPeriod(value) => {
                self.clock.config.integrity_period = (value != 0).then_some(u64::from(value));
            }
            CallerMmsReportCommand::TriggerOptions(value) => self.clock.config.triggers = value,
            CallerMmsReportCommand::ReportOptions(value) => {
                if value.wire_bytes()[0] & 4 != 0 && !references_valid {
                    return Err(CallerMmsReportRuntimeError::References);
                }
                self.clock.options_override = Some(value);
            }
            CallerMmsReportCommand::Reserve(_)
            | CallerMmsReportCommand::ReleaseIfUnowned
            | CallerMmsReportCommand::ClaimAndDiscardBufferedChanges
            | CallerMmsReportCommand::Enable(_)
            | CallerMmsReportCommand::ClaimAndEnable
            | CallerMmsReportCommand::GeneralInterrogation(_)
            | CallerMmsReportCommand::DiscardChanges => {
                unreachable!("only configuration commands reach configure")
            }
        }
        Ok(())
    }
}
impl CallerMmsReportRuntime<'_, '_, '_> {
    pub(in crate::server) fn validate_replacement(
        &self,
        buffer: &super::CallerMmsReportChangeBuffer<'_, '_, '_>,
        now: u64,
    ) -> Result<(), CallerMmsReportRuntimeError> {
        self.clock
            .validate_time(now)
            .map_err(CallerMmsReportRuntimeError::Report)?;
        if buffer.pending_count() != 0 {
            return Err(CallerMmsReportRuntimeError::PendingChanges);
        }
        buffer.validate_time(now).map_err(|e| {
            CallerMmsReportRuntimeError::Report(super::super::CallerMmsReportSampleError::Buffer(e))
        })
    }
    pub(in crate::server) fn simulate_rebinding(
        &self,
        association: CallerMmsReportAssociation,
        now: u64,
        options: ReportOptions,
        references_valid: bool,
        commands: &[CallerMmsReportCommand],
        maximum: usize,
    ) -> Result<Candidate, CallerMmsReportRuntimeError> {
        require(self.owner, association)?;
        if self.clock.is_sampling() {
            return Err(CallerMmsReportRuntimeError::Enabled);
        }
        if self.changes.pending_count() != 0 {
            return Err(CallerMmsReportRuntimeError::PendingChanges);
        }
        self.clock
            .validate_time(now)
            .map_err(CallerMmsReportRuntimeError::Report)?;
        self.changes.validate_time(now).map_err(|e| {
            CallerMmsReportRuntimeError::Report(super::super::CallerMmsReportSampleError::Buffer(e))
        })?;
        if maximum == 0 || commands.len() > maximum {
            return Err(CallerMmsReportRuntimeError::Commands);
        }
        let mut candidate = Candidate {
            clock: self.clock.clone(),
            owner: self.owner,
            clear_changes: false,
            buffer_time: self.changes.buffer_time(),
        };
        candidate.configure(
            self,
            association,
            CallerMmsReportCommand::ReportOptions(options),
            references_valid,
        )?;
        for command in commands {
            candidate.apply(self, association, *command, now, references_valid)?;
        }
        candidate.clock.last_now = Some(now);
        Ok(candidate)
    }
}
impl Candidate {
    pub(in crate::server) fn commit(
        self,
        runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
        now: u64,
    ) {
        CallerMmsPreparedReportControl {
            runtime,
            candidate: self,
            now,
        }
        .commit();
    }
    pub(in crate::server) fn commit_rebinding<'slots, 'name, 'memory>(
        self,
        runtime: &mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
        now: u64,
        references: &[Option<&'name str>],
        replacement: Option<
            &mut Option<super::CallerMmsReportChangeBuffer<'slots, 'name, 'memory>>,
        >,
    ) {
        if let Some(slot) = replacement {
            let fresh = slot.take().expect("prepared replacement report buffer");
            *slot = Some(core::mem::replace(&mut runtime.changes, fresh));
        }
        runtime.changes.rebind_references(references);
        CallerMmsPreparedReportControl {
            runtime,
            candidate: self,
            now,
        }
        .commit();
    }
}
fn require(
    owner: Option<CallerMmsReportAssociation>,
    association: CallerMmsReportAssociation,
) -> Result<(), CallerMmsReportRuntimeError> {
    if owner == Some(association) {
        Ok(())
    } else {
        Err(CallerMmsReportRuntimeError::Owner)
    }
}
/// Exclusive completely validated original-runtime control transaction.
#[must_use = "commit after reply/policy preflight or drop to preserve original runtime state"]
pub struct CallerMmsPreparedReportControl<'runtime, 'slots, 'name, 'memory> {
    runtime: &'runtime mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
    candidate: Candidate,
    now: u64,
}
impl CallerMmsPreparedReportControl<'_, '_, '_, '_> {
    /// Publish only already validated state; no callback, allocation, I/O or possible refusal.
    /// # Panics
    /// Only if exclusive prepared-state monotonic invariants are violated.
    pub fn commit(self) {
        if self.candidate.clear_changes {
            self.runtime
                .changes
                .clear(self.now)
                .expect("validated original runtime clock");
        }
        self.runtime
            .changes
            .set_buffer_time(self.candidate.buffer_time);
        self.runtime.clock = self.candidate.clock;
        self.runtime.owner = self.candidate.owner;
    }
}
