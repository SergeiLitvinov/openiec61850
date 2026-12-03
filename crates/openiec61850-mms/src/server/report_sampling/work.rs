//! Bounded round-robin selection among due change, integrity and GI causes.
use super::{
    CallerMmsEventTrigger, CallerMmsPreparedReportChange, CallerMmsPreparedReportSample,
    CallerMmsReportChangeBuffer, CallerMmsReportSampleClock, CallerMmsReportSampleError,
};
/// One bounded selection; retained causes and sequence are consumed only by successful publication.
#[derive(Debug)]
pub enum CallerMmsReportWork<'clock> {
    /// No enabled work is due.
    Idle {
        /// Earliest enabled sampling/buffer deadline, if any.
        wake_at: Option<u64>,
    },
    /// The original change window is due; publish it through `publish_buffered_reports`.
    Buffered(CallerMmsPreparedReportChange<'clock>),
    /// One due integrity or pending GI snapshot.
    Snapshot(CallerMmsPreparedReportSample<'clock>),
}
impl CallerMmsReportSampleClock {
    /// Earliest enabled periodic/GI/change wake time for the application's original bound buffer.
    /// No observation or mutation occurs. Remote-disabled persistent BR buffering still wakes.
    pub fn wake_at_with_changes(
        &self,
        changes: &CallerMmsReportChangeBuffer<'_, '_, '_>,
    ) -> Option<u64> {
        if !self.is_sampling() {
            return None;
        }
        let buffered = (self.config.triggers.wire_byte() & 0x70 != 0)
            .then(|| changes.ready_at())
            .flatten();
        match (self.wake_at(), buffered) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
    /// Select at most one of three ready causes in round-robin order without starvation by
    /// repeated GI/change requests or a refused/dropped turn. Selection advances fairness and
    /// a valid clock observation; publication alone consumes a cause/deadline/counter.
    /// Both clock and buffer monotonic profiles are checked before any state changes.
    /// An overflowing integrity reschedule yields to another valid due cause; when no valid
    /// work remains it returns TimeOverflow without changing state. No allocation or I/O.
    /// Supply this same buffer when publishing a selected change turn; the runtime wrapper
    /// binds that borrow and association ownership automatically.
    /// # Errors
    /// Regressing clock/buffer observation or a sole due unrepresentable integrity deadline.
    pub fn prepare_next<'clock>(
        &'clock mut self,
        changes: &CallerMmsReportChangeBuffer<'_, '_, '_>,
        now: u64,
    ) -> Result<CallerMmsReportWork<'clock>, CallerMmsReportSampleError> {
        self.validate_time(now)?;
        changes
            .validate_time(now)
            .map_err(CallerMmsReportSampleError::Buffer)?;
        let due = [
            self.is_sampling()
                && self.config.triggers.wire_byte() & 0x70 != 0
                && changes.ready_at().is_some_and(|at| now >= at),
            self.is_sampling() && self.integrity_at.is_some_and(|at| now >= at),
            self.enabled && self.gi_at.is_some(),
        ];
        let mut overflow = false;
        let mut selected = None;
        for offset in 0..3 {
            let index = (self.next_work + offset) % 3;
            if !due[index] {
                continue;
            }
            let next = if index == 1 {
                match self.integrity_deadline(now) {
                    Ok(next) => next,
                    Err(CallerMmsReportSampleError::TimeOverflow) => {
                        overflow = true;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            } else {
                None
            };
            selected = Some((index, next));
            break;
        }
        let Some((index, next_integrity)) = selected else {
            if overflow {
                return Err(CallerMmsReportSampleError::TimeOverflow);
            }
            self.last_now = Some(now);
            return Ok(CallerMmsReportWork::Idle {
                wake_at: self.wake_at_with_changes(changes),
            });
        };
        self.next_work = (index + 1) % 3;
        self.last_now = Some(now);
        if index == 0 {
            Ok(CallerMmsReportWork::Buffered(
                CallerMmsPreparedReportChange { clock: self, now },
            ))
        } else {
            Ok(CallerMmsReportWork::Snapshot(
                CallerMmsPreparedReportSample {
                    clock: self,
                    cause: if index == 1 {
                        CallerMmsEventTrigger::Integrity
                    } else {
                        CallerMmsEventTrigger::GeneralInterrogation
                    },
                    next_integrity,
                    now,
                },
            ))
        }
    }
}
