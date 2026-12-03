//! Commit prepared final definitions and original disabled LCB engineering as one local unit.
use super::{CallerMmsLogCommand, CallerMmsLogControl, CallerMmsLogControlError};
use crate::{
    journal::CallerJournalStore,
    server::{
        CallerMmsLcbDestinationConfig, CallerMmsLcbServiceError, CallerNamedListBatchError,
        CallerNamedListBindingError, CallerNamedListIdentity, CallerNamedListPreparedBatch,
    },
};
mod preflight;

/// One original disabled control and its actual caller-owned destination/version, with explicit
/// proposed engineering and original journal owners. References may share immutable journals,
/// but mutable control/config/version owners must be distinct by normal Rust borrowing.
pub struct CallerMmsLcbReconfiguration<'owner, 'request, 'name, 'slots, 'memory> {
    /// Original control; already disabled and externally quiescent, not disabled by this call.
    pub control: &'owner mut CallerMmsLogControl,
    /// Original committed owned DatSet/LogRef/member/history profile.
    pub destination: &'owner mut CallerMmsLcbDestinationConfig,
    /// Original captured dataset version; atomically replaced after complete admission.
    pub identity: &'owner mut CallerNamedListIdentity,
    /// Actual old history owner, validated without mutation.
    pub original_journal: &'request CallerJournalStore<'name, 'slots, 'memory>,
    /// Explicit proposed DatSet/LogRef/member/history profile, copied on commit.
    pub proposed: &'request CallerMmsLcbDestinationConfig,
    /// Actual new history owner; may be the same original store.
    pub journal: &'request CallerJournalStore<'name, 'slots, 'memory>,
    /// Trusted visibility identity for both original/final definitions, not authentication.
    pub association: u64,
    /// Some update position selects its proposed identity; None keeps the original version.
    pub definition_update: Option<usize>,
    /// Optional original configuration commands after member rebinding; may enable last.
    pub commands: &'request [CallerMmsLogCommand],
}
struct Pending {
    control: CallerMmsLogControl,
    destination: CallerMmsLcbDestinationConfig,
    identity: CallerNamedListIdentity,
}
/// Fixed caller candidate storage; no original/history views retained between operations.
#[derive(Default)]
pub struct CallerMmsLcbReconfigurationSlot {
    pending: Option<Pending>,
}
impl CallerMmsLcbReconfigurationSlot {
    pub(in crate::server) fn clear(&mut self) {
        self.pending = None;
    }
}
pub(in crate::server) fn prepare_lcbs(
    definitions: &CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_>,
    now: u64,
    controls: &[CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
    maximum: usize,
    candidates: &mut [CallerMmsLcbReconfigurationSlot],
) -> Result<(), CallerMmsLcbReconfigurationError> {
    let count = controls.len();
    if maximum == 0 || count > maximum || candidates.len() < count {
        return Err(CallerMmsLcbReconfigurationError::Workspace {
            required: count.max(1),
        });
    }
    preflight::prepare(
        definitions,
        now,
        controls,
        maximum,
        &mut candidates[..count],
    )
}
pub(in crate::server) fn commit_lcbs(
    controls: &mut [CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
    candidates: &mut [CallerMmsLcbReconfigurationSlot],
) {
    for (target, candidate) in controls.iter_mut().zip(candidates.iter_mut()) {
        let prepared = candidate.pending.take().expect("prepared original LCB");
        *target.control = prepared.control;
        *target.destination = prepared.destination;
        *target.identity = prepared.identity;
    }
}
/// Coordinated local admission failure. No normative wire mapping is inferred.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsLcbReconfigurationError {
    /// Original definition staging/final/output failure.
    Definitions(CallerNamedListBatchError),
    /// Caller candidate count or explicit maximum cannot cover the whole control batch.
    Workspace {
        /// Complete required count.
        required: usize,
    },
    /// Original or proposed dataset version/reference/member bound refused.
    Binding {
        /// Control position.
        index: usize,
        /// Original typed cause.
        error: CallerNamedListBindingError,
    },
    /// Actual old/new journal or declared history configuration refused.
    Destination {
        /// Control position.
        index: usize,
        /// Original typed cause.
        error: CallerMmsLcbServiceError,
    },
    /// Active original control, clock regression or original command/deadline failure.
    Control {
        /// Control position.
        index: usize,
        /// Original typed cause.
        error: CallerMmsLogControlError,
    },
    /// One logical journal identifies different physical owners, or final shared schemas differ.
    JournalAlias,
}
impl core::fmt::Display for CallerMmsLcbReconfigurationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Definitions(error) => error.fmt(f),
            Self::Workspace { required } => {
                write!(f, "LCB reconfiguration requires {required} candidate slots")
            }
            Self::Binding { index, error } => write!(f, "LCB {index} dataset: {error}"),
            Self::Destination { index, error } => write!(f, "LCB {index} destination: {error}"),
            Self::Control { index, error } => write!(f, "LCB {index} configuration: {error}"),
            Self::JournalAlias => {
                f.write_str("inconsistent logical/physical journal ownership or shared schema")
            }
        }
    }
}
impl core::error::Error for CallerMmsLcbReconfigurationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Definitions(e) => Some(e),
            Self::Binding { error, .. } => Some(error),
            Self::Destination { error, .. } => Some(error),
            Self::Control { error, .. } => Some(error),
            _ => None,
        }
    }
}
impl From<CallerNamedListBatchError> for CallerMmsLcbReconfigurationError {
    fn from(error: CallerNamedListBatchError) -> Self {
        Self::Definitions(error)
    }
}
impl CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_> {
    /// Admit final definitions and all original disabled LCB destinations/versions/configuration
    /// together. Checks old/final versions, exact DatSet/member bounds, original journal names,
    /// retained history/schema, logical/physical owner uniqueness, clocks and all commands before
    /// the first live mutation. Actual histories and entry counters survive. Enabling via commands
    /// arms deadlines through the original control engine. Late refusal aborts all definitions and
    /// controls, preserving identity output. Used candidate metadata is cleared on every return.
    /// No codec/callback/fallible lookup runs during commit; no allocation or driver I/O.
    /// Administrative authorization, full engineering quiescence, other live consumers and their
    /// in-flight work remain external. This is not automatic RCB/transport queue migration.
    /// Positive maximum bounds both control count and each optional original command batch.
    /// # Errors
    /// Any old/final engineering/history/workspace/clock/command/output failure. Originals remain
    /// unchanged; external staging/candidate spare bytes may have changed during preparation.
    /// # Panics
    /// Only if private candidate metadata contradicts complete preflight; exclusive borrows and
    /// safe public operations prevent changing original owners between validation and commit.
    pub fn commit_with_lcbs(
        self,
        now: u64,
        controls: &mut [CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
        maximum: usize,
        candidates: &mut [CallerMmsLcbReconfigurationSlot],
        output: &mut [Option<CallerNamedListIdentity>],
    ) -> Result<usize, CallerMmsLcbReconfigurationError> {
        let count = controls.len();
        if maximum == 0 || count > maximum || candidates.len() < count {
            return Err(CallerMmsLcbReconfigurationError::Workspace {
                required: count.max(1),
            });
        }
        let result = (|| {
            if output.len() < self.len() {
                return Err(CallerNamedListBatchError::Workspace {
                    required: self.len(),
                }
                .into());
            }
            prepare_lcbs(&self, now, controls, maximum, candidates)?;
            let definitions = self.commit_into(output)?;
            commit_lcbs(controls, candidates);
            Ok(definitions)
        })();
        for candidate in &mut candidates[..count] {
            candidate.pending = None;
        }
        result
    }
}
