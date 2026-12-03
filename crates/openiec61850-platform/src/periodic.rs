//! Drift-free caller-clock deadlines; late turns coalesce rather than create catch-up bursts.

/// Invalid period, clock regression, premature completion or deadline exhaustion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeriodicError {
    /// A period must contain at least one clock unit.
    Period,
    /// The caller clock moved backwards.
    Clock,
    /// No scheduled turn is due.
    NotDue,
    /// The next deadline cannot be represented. State remains unchanged.
    Exhausted,
}
impl core::fmt::Display for PeriodicError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "periodic deadline: {self:?}")
    }
}
impl core::error::Error for PeriodicError {}

/// Observations for one accepted turn; skipped periods are never disguised as samples.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeriodicTick {
    /// Original oldest outstanding deadline, in caller clock units.
    pub deadline: u64,
    /// Accepted time minus the original deadline, including skipped periods.
    pub lateness: u64,
    /// Scheduled periods skipped before this accepted turn.
    pub missed: u64,
}

/// Allocation-free, OS-independent periodic schedule using one monotonic caller clock.
/// `due` does not consume work. Call `complete` only after local admission succeeds.
/// Completion anchors the next deadline to the original phase, skipping expired slots
/// in constant time without bursts or inventing samples. It makes no real-time guarantee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeriodicDeadline {
    period: u64,
    next: u64,
    last: Option<u64>,
}
impl PeriodicDeadline {
    /// Supply a nonzero period and first deadline in the same caller clock units.
    /// # Errors
    /// Zero period.
    pub const fn new(period: u64, first: u64) -> Result<Self, PeriodicError> {
        if period == 0 {
            return Err(PeriodicError::Period);
        }
        Ok(Self {
            period,
            next: first,
            last: None,
        })
    }
    /// Original next deadline, unchanged by polls or failed transport admission.
    pub const fn next(&self) -> u64 {
        self.next
    }
    fn check(&self, now: u64) -> Result<(), PeriodicError> {
        if self.last.is_some_and(|last| now < last) {
            return Err(PeriodicError::Clock);
        }
        Ok(())
    }
    /// Observe the monotonic clock without consuming a scheduled turn.
    /// # Errors
    /// Clock regression; schedule and last observation remain unchanged.
    pub fn due(&mut self, now: u64) -> Result<bool, PeriodicError> {
        self.check(now)?;
        self.last = Some(now);
        Ok(now >= self.next)
    }
    /// Record one locally admitted turn and choose the next strictly future phase deadline.
    /// # Errors
    /// Clock regression, not due, or overflow; all state remains unchanged on refusal.
    pub fn complete(&mut self, now: u64) -> Result<PeriodicTick, PeriodicError> {
        self.check(now)?;
        let lateness = now.checked_sub(self.next).ok_or(PeriodicError::NotDue)?;
        let missed = lateness / self.period;
        let next = now
            .checked_add(self.period - lateness % self.period)
            .ok_or(PeriodicError::Exhausted)?;
        let result = PeriodicTick {
            deadline: self.next,
            lateness,
            missed,
        };
        self.next = next;
        self.last = Some(now);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn phase_retries_regression_and_overrun_do_not_invent_turns() {
        let mut clock = PeriodicDeadline::new(10, 100).unwrap();
        assert!(!clock.due(99).unwrap());
        assert!(clock.due(100).unwrap());
        assert!(clock.due(103).unwrap()); // failed transport admission does not consume
        assert_eq!(
            clock.complete(103).unwrap(),
            PeriodicTick {
                deadline: 100,
                lateness: 3,
                missed: 0
            }
        );
        assert_eq!(clock.next(), 110); // no accumulated +3 drift
        assert!(!clock.due(109).unwrap());
        assert_eq!(
            clock.complete(141).unwrap(),
            PeriodicTick {
                deadline: 110,
                lateness: 31,
                missed: 3
            }
        );
        assert_eq!(clock.next(), 150);
        let before = clock;
        assert_eq!(clock.due(140), Err(PeriodicError::Clock));
        assert_eq!(clock.complete(149), Err(PeriodicError::NotDue));
        assert_eq!(clock, before);
        assert!(!clock.due(141).unwrap()); // no catch-up burst
    }
    #[test]
    fn boundaries_and_exhaustion_preserve_original_schedule() {
        assert_eq!(PeriodicDeadline::new(0, 0), Err(PeriodicError::Period));
        let mut clock = PeriodicDeadline::new(10, u64::MAX - 5).unwrap();
        let before = clock;
        assert_eq!(clock.complete(u64::MAX - 5), Err(PeriodicError::Exhausted));
        assert_eq!(clock, before);
        let mut clock = PeriodicDeadline::new(1, 0).unwrap();
        assert_eq!(clock.complete(u64::MAX - 1).unwrap().missed, u64::MAX - 1);
        assert_eq!(clock.next(), u64::MAX);
    }
}
