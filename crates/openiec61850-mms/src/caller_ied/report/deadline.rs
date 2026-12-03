//! Shared local partial-report timing; no I/O, allocation or wire-clock inference.
use super::ReportError;

#[derive(Default)]
pub(super) struct PartialDeadline {
    deadline: Option<u64>,
    last_time: Option<u64>,
}
impl PartialDeadline {
    pub const fn deadline(&self) -> Option<u64> {
        self.deadline
    }
    pub fn clear(&mut self) {
        self.deadline = None;
    }
    pub fn reset(&mut self) {
        *self = Self::default();
    }
    pub fn check_time(&self, now: u64) -> Result<(), ReportError> {
        if self.last_time.is_some_and(|previous| now < previous) {
            return Err(ReportError::Discontinuity);
        }
        Ok(())
    }
    pub fn observe_time(&mut self, now: u64) {
        self.last_time = Some(now);
    }
    pub fn expired(&self, now: u64) -> bool {
        self.deadline.is_some_and(|deadline| now >= deadline)
    }
    // True requests explicit partial disposal, without accepting the incoming packet.
    pub fn preflight(&self, now: u64, deadline: u64, partial: bool) -> Result<bool, ReportError> {
        self.check_time(now)?;
        if self.expired(now) {
            return Ok(true);
        }
        if now >= deadline
            || self.deadline.is_some_and(|old| old != deadline)
            || (partial && self.deadline.is_none())
        {
            return Err(ReportError::Discontinuity);
        }
        Ok(false)
    }
    pub fn finish(&mut self, now: u64, deadline: u64, partial: bool, accepted: bool) {
        if accepted {
            self.observe_time(now);
            self.deadline = partial.then_some(deadline);
        } else if !partial {
            self.clear();
        }
    }
}
