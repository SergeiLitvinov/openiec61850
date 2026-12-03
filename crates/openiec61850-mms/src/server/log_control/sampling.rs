//! Commit-gated current-dataset history through the existing projection and journal engines.
use super::{CallerMmsJournalRecord, CallerMmsLogControl, CallerMmsLogControlError};
use crate::{
    journal::CallerJournalStore,
    server::{
        CallerMmsModel, CallerMmsModelError, CallerMmsReadLimits, CallerMmsSnapshotMember,
        CallerMmsWriteBuffer,
    },
    variable_access::VariableAccessError,
};
/// Explicit full ordered dataset and reusable value storage for one integrity entry.
pub struct CallerMmsLogSnapshot<'work, 'binding, 'memory, 'record> {
    /// Complete ordered positions 0..control.members; selected leaves are allowed.
    pub members: &'work [CallerMmsSnapshotMember<'binding>],
    /// Same bounded projection profile as a retained-model Read.
    pub projection: CallerMmsReadLimits,
    /// One complete encoded value slot per member, used only for this call.
    pub values: &'work mut [CallerMmsWriteBuffer<'memory>],
    /// Explicit ID, occurrence time/key and one distinct label per dataset position.
    pub record: CallerMmsJournalRecord<'record>,
}
/// Refusal leaves retained history, deadline and original control counters/time unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsLogSampleError {
    /// Original local control/clock refusal.
    Control(CallerMmsLogControlError),
    /// Incomplete/order/label/workspace profile.
    Plan,
    /// Original model projection failure at a dataset position.
    Projection {
        /// Dataset position.
        member: usize,
        /// Shared model failure.
        error: CallerMmsModelError,
    },
    /// Shared journal identity/time/order/quota/Data admission refusal.
    Journal(VariableAccessError),
}
impl core::fmt::Display for CallerMmsLogSampleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Control(e) => e.fmt(f),
            Self::Plan => f.write_str("incomplete log snapshot plan"),
            Self::Projection { member, error } => {
                write!(f, "log snapshot member {member}: {error}")
            }
            Self::Journal(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsLogSampleError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Control(e) => Some(e),
            Self::Projection { error, .. } => Some(error),
            Self::Journal(e) => Some(e),
            Self::Plan => None,
        }
    }
}
impl CallerMmsLogControl {
    /// Poll one pending integrity snapshot without a synthetic Write, report, callback or I/O.
    /// Enable arms now+period only when the integrity TrgOps bit is enabled. A late poll emits
    /// one complete current dataset and schedules now+period (no historical catch-up). A failed
    /// projection/append/overflow does not consume the deadline or observe the failed time.
    /// Idle polls validate ordered coverage/labels/workspace but do not project/read history;
    /// their successful monotonic observation advances last_now. Disable cancels only the timer.
    /// Data-set authorization, engineering provenance and external time mapping remain explicit.
    /// # Errors
    /// Invalid profile/clock, projection, next time/counter overflow or shared history refusal.
    /// # Panics
    /// Only if private deterministic value staging invariants are violated.
    pub fn poll_snapshot(
        &mut self,
        now: u64,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        journal: &mut CallerJournalStore<'_, '_, '_>,
        snapshot: CallerMmsLogSnapshot<'_, '_, '_, '_>,
    ) -> Result<bool, CallerMmsLogSampleError> {
        self.validate_time(now)
            .map_err(CallerMmsLogSampleError::Control)?;
        let CallerMmsLogSnapshot {
            members,
            projection,
            values,
            record,
        } = snapshot;
        if members.len() != self.members
            || record.tags.len() != self.members
            || values.len() < self.members
            || members.iter().enumerate().any(|(i, m)| m.index != i)
            || record
                .tags
                .iter()
                .enumerate()
                .any(|(i, t)| record.tags[..i].contains(t))
        {
            return Err(CallerMmsLogSampleError::Plan);
        }
        if self.integrity_at.is_none_or(|due| now < due) {
            self.last_now = Some(now);
            return Ok(false);
        }
        let next = now
            .checked_add(self.period.expect("armed positive period"))
            .ok_or(CallerMmsLogSampleError::Control(
                CallerMmsLogControlError::TimeOverflow,
            ))?;
        let entries = self
            .entries
            .checked_add(1)
            .ok_or(CallerMmsLogSampleError::Control(
                CallerMmsLogControlError::Counter,
            ))?;
        for (member, (binding, value)) in members.iter().zip(values.iter_mut()).enumerate() {
            value
                .stage(|bytes| {
                    model.encode_member_projection_into(binding.variable, projection, bytes)
                })
                .map_err(|error| CallerMmsLogSampleError::Projection { member, error })?;
        }
        let reason = self.integrity_reason.then_some(0x08);
        let data = record
            .tags
            .iter()
            .zip(values[..members.len()].iter())
            .map(|(tag, value)| {
                (
                    *tag,
                    value.prepared().expect("projected complete Data"),
                    reason,
                )
            });
        journal
            .prepare_values_with_reasons(record.entry_id, record.time, &data, record.time_key)
            .map_err(CallerMmsLogSampleError::Journal)?
            .commit();
        self.integrity_at = Some(next);
        self.entries = entries;
        self.last_now = Some(now);
        Ok(true)
    }
}
