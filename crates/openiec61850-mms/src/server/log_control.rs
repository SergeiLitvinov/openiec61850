//! Explicit change-driven LogControl admission alongside the original prepared report group.
use super::{
    CallerMmsCandidateReportError, CallerMmsEventTrigger, CallerMmsEventWorkspace,
    CallerMmsJournalRecord, CallerMmsPreparedWrite, CallerMmsReportEventStaging,
    CallerMmsReportEventTarget, CallerMmsReportRuntimeError, CallerMmsReportSampleError,
};
use crate::{caller_ied::rcb::TriggerOptions, journal::CallerJournalStore};
mod group;
pub use group::CallerMmsPreparedLogEvent;
mod routed;
mod shared;
pub use routed::*;
pub use shared::{
    CallerMmsPreparedLogControl, CallerMmsSharedLogEventTarget, CallerMmsSharedLogGroup,
};
mod sampling;
pub use sampling::{CallerMmsLogSampleError, CallerMmsLogSnapshot};
mod scheduler;
pub use scheduler::*;
mod service;
pub use service::*;
mod reconfiguration;
pub use reconfiguration::*;
pub(in crate::server) use reconfiguration::{commit_lcbs, prepare_lcbs};
/// Ordered local configuration command; use a single batch for disable/edit/enable.
#[derive(Clone, Copy, Debug)]
pub enum CallerMmsLogCommand {
    /// Set LogEna without resetting counters/history or an already armed deadline.
    Enable(bool),
    /// Change TrgOps while disabled.
    Triggers(TriggerOptions),
    /// Change IntgPd milliseconds while disabled; zero disables periodic snapshots.
    Period(u32),
}
/// Local LogControl refusal; no normative MMS error class is inferred.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsLogControlError {
    /// Regressing monotonic process time.
    Clock,
    /// Disable the original control before changing TrgOps, or invalid member position.
    Configuration,
    /// Triggered logging requires explicit original-Write entry metadata.
    MissingRecord,
    /// Local committed-entry counter must never wrap.
    Counter,
    /// Next integrity deadline cannot be represented.
    TimeOverflow,
}
impl core::fmt::Display for CallerMmsLogControlError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Clock => "log clock regression",
            Self::Configuration => "invalid or active log configuration",
            Self::MissingRecord => "triggered log requires entry metadata",
            Self::Counter => "log entry counter exhausted",
            Self::TimeOverflow => "log integrity deadline overflow",
        })
    }
}
impl core::error::Error for CallerMmsLogControlError {}
/// Caller-owned change-driven LogControl, separate from every RCB's triggers and counters.
/// This profile conditionally records final original-Write parents through the existing journal
/// engine. Periodic snapshots use the same journal; MMS LG attributes and full IEC LCB parity
/// remain separate.
#[derive(Clone, Debug)]
pub struct CallerMmsLogControl {
    pub(in crate::server) integrity_reason: bool,
    pub(in crate::server) change_reason: bool,
    enabled: bool,
    triggers: TriggerOptions,
    members: usize,
    entries: u64,
    last_now: Option<u64>,
    period: Option<u64>,
    integrity_at: Option<u64>,
}
impl CallerMmsLogControl {
    /// Construct a disabled control with reason encoding for changes and integrity entries.
    pub const fn new_with_reason_code(members: usize, triggers: TriggerOptions) -> Self {
        Self {
            integrity_reason: true,
            change_reason: true,
            ..Self::new(members, triggers)
        }
    }

    /// Atomically apply an ordered bounded command batch to this original control.
    /// A late failure preserves every field. Engineering/destination authorization is external.
    /// # Errors
    /// Empty/oversized batch, active configuration, clock or deadline overflow.
    pub fn configure_batch(
        &mut self,
        now: u64,
        commands: &[CallerMmsLogCommand],
        maximum: usize,
    ) -> Result<(), CallerMmsLogControlError> {
        if commands.is_empty() || commands.len() > maximum {
            return Err(CallerMmsLogControlError::Configuration);
        }
        let mut candidate = self.clone();
        for command in commands {
            match *command {
                CallerMmsLogCommand::Enable(enabled) => {
                    candidate.configure(now, enabled, candidate.triggers)?;
                }
                CallerMmsLogCommand::Triggers(triggers) => {
                    if candidate.enabled {
                        return Err(CallerMmsLogControlError::Configuration);
                    }
                    candidate.configure(now, false, triggers)?;
                }
                CallerMmsLogCommand::Period(period) => {
                    candidate.configure_period(now, (period != 0).then_some(u64::from(period)))?;
                }
            }
        }
        *self = candidate;
        Ok(())
    }
    /// Bind a disabled fixed data-set-size/declaration profile without allocation or I/O.
    pub const fn new(members: usize, triggers: TriggerOptions) -> Self {
        Self {
            integrity_reason: false,
            change_reason: false,
            enabled: false,
            triggers,
            members,
            entries: 0,
            last_now: None,
            period: None,
            integrity_at: None,
        }
    }
    /// Replace the engineered member bound while disabled and externally quiescent.
    /// Counters, trigger/interval configuration and external journal history survive. The caller
    /// must replace all data-set declarations/projections consistently before enabling again.
    /// # Errors
    /// Active control or regressing time; no field changes on refusal.
    pub fn rebind_members(
        &mut self,
        now: u64,
        members: usize,
    ) -> Result<(), CallerMmsLogControlError> {
        self.validate_time(now)?;
        if self.enabled {
            return Err(CallerMmsLogControlError::Configuration);
        }
        self.members = members;
        self.integrity_at = None;
        self.last_now = Some(now);
        Ok(())
    }
    /// Effective LogEna.
    pub const fn enabled(&self) -> bool {
        self.enabled
    }
    /// Effective shared wire TrgOps.
    pub const fn triggers(&self) -> TriggerOptions {
        self.triggers
    }
    /// Fixed engineering data-set member bound.
    pub const fn members(&self) -> usize {
        self.members
    }
    /// Successful entries committed by this original control instance; not a journal EntryID.
    pub const fn entries(&self) -> u64 {
        self.entries
    }
    /// Last successful configuration/process observation.
    pub const fn last_now(&self) -> Option<u64> {
        self.last_now
    }
    /// Atomically set local LogEna/TrgOps. Active TrgOps changes require prior disable.
    /// # Errors
    /// Regressing time or changing active TrgOps; errors preserve every field.
    pub fn configure(
        &mut self,
        now: u64,
        enabled: bool,
        triggers: TriggerOptions,
    ) -> Result<(), CallerMmsLogControlError> {
        self.validate_time(now)?;
        if self.enabled && triggers != self.triggers {
            return Err(CallerMmsLogControlError::Configuration);
        }
        let integrity_at = if enabled && !self.enabled && triggers.wire_byte() & 0x08 != 0 {
            self.period
                .map(|p| {
                    now.checked_add(p)
                        .ok_or(CallerMmsLogControlError::TimeOverflow)
                })
                .transpose()?
        } else if enabled {
            self.integrity_at
        } else {
            None
        };
        self.enabled = enabled;
        self.triggers = triggers;
        self.integrity_at = integrity_at;
        self.last_now = Some(now);
        Ok(())
    }
    /// Configure a positive integrity interval while disabled; None disables periodic sampling.
    /// Units are the injected monotonic time units. Errors preserve configuration and clocks.
    /// # Errors
    /// Active control, zero period or regressing time.
    pub fn configure_period(
        &mut self,
        now: u64,
        period: Option<u64>,
    ) -> Result<(), CallerMmsLogControlError> {
        self.validate_time(now)?;
        if self.enabled || period == Some(0) {
            return Err(CallerMmsLogControlError::Configuration);
        }
        self.period = period;
        self.integrity_at = None;
        self.last_now = Some(now);
        Ok(())
    }
    /// Explicit positive integrity interval, independent of report-stream scheduling.
    pub const fn integrity_period(&self) -> Option<u64> {
        self.period
    }
    /// Next pending integrity deadline; reading does not observe time or consume work.
    pub const fn integrity_at(&self) -> Option<u64> {
        self.integrity_at
    }
    pub(super) fn validate_time(&self, now: u64) -> Result<(), CallerMmsLogControlError> {
        if self.last_now.is_some_and(|last| now < last) {
            Err(CallerMmsLogControlError::Clock)
        } else {
            Ok(())
        }
    }
}
/// One explicit conditional history participant. No input descriptor survives the operation.
pub struct CallerMmsLogEventTarget<'work, 'slots, 'metadata, 'memory, 'binding, 'value, 'record> {
    /// Original local control and its monotonic observation/counter.
    pub control: &'work mut CallerMmsLogControl,
    /// Independent declarations/update footprint and original/final projection scratch.
    pub staging: CallerMmsReportEventStaging<'work, 'binding, 'value>,
    /// Original fixed retained journal; history is never cleared by disabling this control.
    pub journal: &'work mut CallerJournalStore<'slots, 'metadata, 'memory>,
    /// Required only when an enabled declared change/update fires.
    pub record: Option<CallerMmsJournalRecord<'record>>,
}
impl CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_> {
    /// Atomically admit all original RCB windows and an independently selected change-driven log.
    /// Every log projection is validated while disabled/equal. No selected log event means no
    /// journal admission, so a full journal cannot block unrelated RCB/model updates. A selected
    /// event admits one explicit original-Write parent snapshot, not one entry per RCB/member.
    /// Any late failure preserves model/history/all windows/control clocks/counters. Only scratch
    /// changes. Declared data-set provenance, labels and update footprint remain application inputs.
    /// # Errors
    /// Any original stream/log binding, projection, clock, missing record or history refusal.
    /// # Panics
    /// Only if private exclusive preflight/commit invariants are violated.
    pub fn stage_report_events_lcb(
        self,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        log: CallerMmsLogEventTarget<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<usize, CallerMmsReportRuntimeError> {
        self.stage_report_events_lcbs(now, targets, &mut [log], &mut [None])
    }
}
