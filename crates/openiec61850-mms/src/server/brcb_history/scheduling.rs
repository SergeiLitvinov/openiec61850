//! Retained delivery uses the original shared fairness cursor; payload admission stays separate.
use super::{CallerBrcbHistoryError, CallerBrcbReportRuntime, CallerMmsReportAssociation};
use crate::server::publication_schedule::cursor;
/// Original immutable history and its explicit destination association/generation.
pub struct CallerBrcbDeliverySource<'source, 'slots, 'memory> {
    /// Original retained runtime; disabled/disconnected histories are skipped.
    pub runtime: &'source CallerBrcbReportRuntime<'slots, 'memory>,
    /// Exact connected owner, checked for each enabled runtime even when history is empty.
    pub association: CallerMmsReportAssociation,
}
/// Whole-group admission refusal before scheduler fairness or any original participant changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerBrcbDeliveryScheduleError {
    /// Maximum outside 1..=64, or too many original sources.
    Configuration,
    /// Time predates the last successfully committed scheduler observation.
    Clock,
    /// One original runtime is listed twice.
    Duplicate {
        /// Earlier source position.
        first: usize,
        /// Repeated source position.
        second: usize,
    },
    /// Original enabled owner/clock/cursor refused the complete group.
    Source {
        /// Stable source position.
        index: usize,
        /// Original refusal.
        error: CallerBrcbHistoryError,
    },
}
impl core::fmt::Display for CallerBrcbDeliveryScheduleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BRCB delivery scheduling: {self:?}")
    }
}
impl core::error::Error for CallerBrcbDeliveryScheduleError {}
/// Bounded round-robin selection among original retained histories/destinations. No references,
/// packets or route identities are retained; keep list positions and destination mapping stable.
#[derive(Clone, Debug)]
pub struct CallerBrcbDeliveryScheduler {
    cursor: cursor::Cursor,
}
/// Selected original source or idle; dropping a selected turn yields fairness without consuming
/// history. Commit only after original local segment admission, or an idle observation.
pub struct CallerBrcbDeliverySelection<'scheduler> {
    turn: cursor::Turn<'scheduler>,
}
impl CallerBrcbDeliverySelection<'_> {
    /// Stable original source index, or None when every history is disabled/disconnected/idle.
    pub fn index(&self) -> Option<usize> {
        self.turn.index()
    }
    /// Commit the scheduler observation after original delivery admission; no history is changed.
    pub fn commit(self) {
        self.turn.commit();
    }
}
impl CallerBrcbDeliveryScheduler {
    /// Bound one selection to 1..=64 sources, without allocation or I/O.
    /// # Errors
    /// Invalid maximum.
    pub fn new(maximum: usize) -> Result<Self, CallerBrcbDeliveryScheduleError> {
        Ok(Self {
            cursor: cursor::Cursor::new(maximum)
                .ok_or(CallerBrcbDeliveryScheduleError::Configuration)?,
        })
    }
    /// Check every enabled original owner/clock/cursor before selecting one pending segment.
    /// Shared fairness advances on selected refusal/drop, so a blocked destination cannot
    /// monopolize successive turns. Scheduler time advances only on explicit successful commit.
    /// No source clock, receipt, enable, history or reservation is mutated by selection.
    /// # Errors
    /// Bounds, duplicate source, scheduler time or any enabled original owner/clock/cursor.
    pub fn prepare_selection(
        &mut self,
        now: u64,
        sources: &[CallerBrcbDeliverySource<'_, '_, '_>],
    ) -> Result<CallerBrcbDeliverySelection<'_>, CallerBrcbDeliveryScheduleError> {
        if sources.len() > 64 {
            return Err(CallerBrcbDeliveryScheduleError::Configuration);
        }
        for (second, source) in sources.iter().enumerate() {
            if let Some(first) = sources[..second]
                .iter()
                .position(|p| core::ptr::eq(p.runtime, source.runtime))
            {
                return Err(CallerBrcbDeliveryScheduleError::Duplicate { first, second });
            }
        }
        let turn = self
            .cursor
            .prepare(
                now,
                sources.iter().map(|s| {
                    s.runtime
                        .delivery_ready(s.association, now)
                        .map(|ready| ready.then_some(0))
                }),
            )
            .map_err(|e| match e {
                cursor::Error::Configuration => CallerBrcbDeliveryScheduleError::Configuration,
                cursor::Error::Clock => CallerBrcbDeliveryScheduleError::Clock,
                cursor::Error::Source { index, error } => {
                    CallerBrcbDeliveryScheduleError::Source { index, error }
                }
            })?;
        Ok(CallerBrcbDeliverySelection { turn })
    }
}
