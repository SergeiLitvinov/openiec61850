//! Bounded fair polling over original controls and uniquely borrowed journal destinations.
use super::{
    CallerMmsLogControl, CallerMmsLogControlError, CallerMmsLogSampleError, CallerMmsLogSnapshot,
};
use crate::{
    journal::CallerJournalStore,
    server::{CallerMmsModel, publication_schedule::cursor},
};

/// One original periodic producer and its explicitly engineered destination and dataset.
pub struct CallerMmsLogSnapshotTarget<'work, 'binding, 'memory, 'record> {
    /// Original control, supplied once per polling group.
    pub control: &'work mut CallerMmsLogControl,
    /// Index in the unique journal slice; several producers may share it.
    pub destination: usize,
    /// Complete current dataset and per-attempt entry metadata.
    pub snapshot: CallerMmsLogSnapshot<'work, 'binding, 'memory, 'record>,
}

/// Scheduling or selected original snapshot refusal. Retained journal/control state is preserved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsLogScheduleError {
    /// Invalid configured bound, too many controls, or unknown destination.
    Configuration,
    /// Time predates the scheduler's last successful poll.
    Clock,
    /// A supplied original control rejects the observation before selection.
    Control {
        /// Stable position in the supplied group.
        index: usize,
        /// Original control error.
        error: CallerMmsLogControlError,
    },
    /// Selected snapshot failed; its turn has yielded to the next producer.
    Sample {
        /// Selected stable position.
        index: usize,
        /// Original snapshot error.
        error: CallerMmsLogSampleError,
    },
}
impl core::fmt::Display for CallerMmsLogScheduleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Configuration => f.write_str("invalid log scheduling group"),
            Self::Clock => f.write_str("log scheduler clock regression"),
            Self::Control { index, error } => write!(f, "log control {index}: {error}"),
            Self::Sample { index, error } => write!(f, "log snapshot {index}: {error}"),
        }
    }
}
impl core::error::Error for CallerMmsLogScheduleError {}

/// Fixed fair cursor; retains no journal, model, control, dataset or external pointer.
/// Preserve input ordering across calls, or create a fresh scheduler after quiescent regrouping.
#[derive(Clone, Debug)]
pub struct CallerMmsLogScheduler {
    cursor: cursor::Cursor,
}
/// One selected turn. Dropping yields fairness but consumes no control deadline/counter/time.
/// Only commit after successful original snapshot publication (or a successful idle poll).
pub struct CallerMmsPreparedLogTurn<'scheduler> {
    turn: cursor::Turn<'scheduler>,
}
impl CallerMmsPreparedLogTurn<'_> {
    /// Original input position, or None when no enabled integrity deadline is due.
    pub const fn index(&self) -> Option<usize> {
        self.turn.index()
    }
    /// Observe the successful poll time; publication itself belongs to the original control.
    pub fn commit(self) {
        self.turn.commit();
    }
}
fn error(error: cursor::Error<CallerMmsLogControlError>) -> CallerMmsLogScheduleError {
    match error {
        cursor::Error::Configuration => CallerMmsLogScheduleError::Configuration,
        cursor::Error::Clock => CallerMmsLogScheduleError::Clock,
        cursor::Error::Source { index, error } => {
            CallerMmsLogScheduleError::Control { index, error }
        }
    }
}
impl CallerMmsLogScheduler {
    /// Bound work to at most 64 original controls per call. No allocation.
    /// # Errors
    /// Zero or a bound above 64.
    pub fn new(maximum: usize) -> Result<Self, CallerMmsLogScheduleError> {
        Ok(Self {
            cursor: cursor::Cursor::new(maximum).ok_or(CallerMmsLogScheduleError::Configuration)?,
        })
    }
    /// Validate every supplied clock before changing fairness; select one due original producer.
    /// Capacity/clock refusals preserve the cursor. A valid selected turn advances it even when
    /// dropped/refused, so a full journal cannot starve another destination. No control is observed
    /// or mutated by selection. Failed publication permits retry below its refused timestamp.
    /// # Errors
    /// Bound exceeded or scheduler/original-control clock regression.
    pub fn prepare_next<'control>(
        &mut self,
        now: u64,
        controls: impl IntoIterator<Item = &'control CallerMmsLogControl>,
    ) -> Result<CallerMmsPreparedLogTurn<'_>, CallerMmsLogScheduleError> {
        let ready = controls.into_iter().map(|control| {
            control.validate_time(now)?;
            Ok(control.integrity_at())
        });
        let turn = self.cursor.prepare(now, ready).map_err(error)?;
        Ok(CallerMmsPreparedLogTurn { turn })
    }
    /// Earliest original pending deadline, without time observation or mutation.
    /// # Errors
    /// More controls than the configured bound.
    pub fn wake_at<'control>(
        &self,
        controls: impl IntoIterator<Item = &'control CallerMmsLogControl>,
    ) -> Result<Option<u64>, CallerMmsLogScheduleError> {
        self.cursor
            .wake_at(
                controls
                    .into_iter()
                    .map(|control| Ok(control.integrity_at())),
            )
            .map_err(error)
    }
    /// Poll at most one original current-dataset entry through the existing snapshot engine.
    /// Journals occur once; producer routes may share them. Unknown routes refuse before fairness
    /// changes. A selected projection/ID/time/capacity refusal yields its turn without consuming
    /// its due work; successful publication reschedules only that producer. No allocation or I/O.
    /// # Errors
    /// Group/clock refusal or selected original snapshot error, carrying its producer position.
    pub fn poll_next(
        &mut self,
        now: u64,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        journals: &mut [&mut CallerJournalStore<'_, '_, '_>],
        targets: &mut [CallerMmsLogSnapshotTarget<'_, '_, '_, '_>],
    ) -> Result<Option<usize>, CallerMmsLogScheduleError> {
        if targets
            .iter()
            .any(|target| target.destination >= journals.len())
        {
            return Err(CallerMmsLogScheduleError::Configuration);
        }
        let turn = self.prepare_next(now, targets.iter().map(|target| &*target.control))?;
        let index = turn.index();
        if let Some(index) = index {
            let target = &mut targets[index];
            let snapshot = &mut target.snapshot;
            target
                .control
                .poll_snapshot(
                    now,
                    model,
                    journals[target.destination],
                    CallerMmsLogSnapshot {
                        members: snapshot.members,
                        projection: snapshot.projection,
                        values: &mut *snapshot.values,
                        record: snapshot.record,
                    },
                )
                .map_err(|error| CallerMmsLogScheduleError::Sample { index, error })?;
        }
        turn.commit();
        Ok(index)
    }
}
