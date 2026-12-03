//! Caller-clock connection bounds without an artificial healthy-connection lifetime.

/// Local resource-reclamation reason; no remote delivery or reconnection is inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionExpiry {
    /// The absolute connection-establishment budget elapsed.
    Establishment,
    /// Pending work made no actual byte progress within the selected budget.
    Stalled,
}
/// Invalid budget or nonmonotonic/overflowing caller time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionClockError;
impl core::fmt::Display for ConnectionClockError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid connection budget or clock")
    }
}
impl core::error::Error for ConnectionClockError {}

/// Allocation-free watchdog for one original connection. Construct a fresh instance
/// for a new owner. TCP keepalive/liveness and orderly drain remain transport duties.
/// Idle established sessions never expire. Byte progress extends only stalled-work
/// time, never the absolute establishment bound. This is not a slow-trickle quota.
#[derive(Clone, Debug)]
pub struct ConnectionWatchdog {
    establishment: u64,
    stall_ms: u64,
    pending: Option<u64>,
    last: u64,
    established: bool,
    expired: Option<ConnectionExpiry>,
}
impl ConnectionWatchdog {
    /// Create budgets in the application's monotonic millisecond domain.
    /// # Errors
    /// Zero durations or establishment deadline overflow.
    pub fn new(
        now: u64,
        establishment_ms: u64,
        stall_ms: u64,
    ) -> Result<Self, ConnectionClockError> {
        if establishment_ms == 0 || stall_ms == 0 {
            return Err(ConnectionClockError);
        }
        Ok(Self {
            establishment: now
                .checked_add(establishment_ms)
                .ok_or(ConnectionClockError)?,
            stall_ms,
            pending: None,
            last: now,
            established: false,
            expired: None,
        })
    }
    /// Observe original protocol state and actual RX/TX byte progress. Repeated polls,
    /// queue admission and callbacks alone are not progress. Expiry wins at its exact
    /// boundary and is sticky; closing must retire this original owner's work.
    /// # Errors
    /// Clock regression/overflow, without changing the prior observation.
    pub fn observe(
        &mut self,
        now: u64,
        established: bool,
        pending: bool,
        progress: bool,
    ) -> Result<Option<ConnectionExpiry>, ConnectionClockError> {
        if now < self.last {
            return Err(ConnectionClockError);
        }
        let mut next = self.clone();
        next.last = now;
        if next.expired.is_none() {
            next.expired = if !next.established && now >= next.establishment {
                Some(ConnectionExpiry::Establishment)
            } else if next.pending.is_some_and(|deadline| now >= deadline) {
                Some(ConnectionExpiry::Stalled)
            } else {
                None
            };
        }
        if next.expired.is_none() {
            next.established |= established;
            next.pending = if pending {
                if progress || next.pending.is_none() {
                    Some(now.checked_add(next.stall_ms).ok_or(ConnectionClockError)?)
                } else {
                    next.pending
                }
            } else {
                None
            };
        }
        let result = next.expired;
        *self = next;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn healthy_idle_and_progress_have_no_connection_lifetime() {
        let mut guard = ConnectionWatchdog::new(0, 10, 5).unwrap();
        assert_eq!(guard.observe(1, true, false, false), Ok(None));
        assert_eq!(guard.observe(1_000_000, true, false, false), Ok(None));
        for now in 1_000_000..1_000_100 {
            assert_eq!(guard.observe(now, true, true, true), Ok(None));
        }
        assert_eq!(guard.observe(1_000_103, true, true, false), Ok(None));
        assert_eq!(
            guard.observe(1_000_104, true, true, true),
            Ok(Some(ConnectionExpiry::Stalled))
        );
        assert_eq!(
            guard.observe(1_000_105, true, false, true),
            Ok(Some(ConnectionExpiry::Stalled))
        );
    }
    #[test]
    fn establishment_is_absolute_and_clock_refusal_is_atomic() {
        let mut guard = ConnectionWatchdog::new(0, 10, 5).unwrap();
        for now in 0..10 {
            assert_eq!(guard.observe(now, false, true, true), Ok(None));
        }
        assert_eq!(
            guard.observe(10, true, false, true),
            Ok(Some(ConnectionExpiry::Establishment))
        );
        let mut guard = ConnectionWatchdog::new(u64::MAX - 20, 10, 5).unwrap();
        assert_eq!(guard.observe(u64::MAX - 19, true, false, false), Ok(None));
        assert_eq!(
            guard.observe(0, true, false, false),
            Err(ConnectionClockError)
        );
        assert_eq!(
            guard.observe(u64::MAX - 1, true, true, true),
            Err(ConnectionClockError)
        );
        assert_eq!(guard.observe(u64::MAX - 18, true, false, false), Ok(None));
        assert!(ConnectionWatchdog::new(0, 0, 1).is_err());
        assert!(ConnectionWatchdog::new(u64::MAX, 1, 1).is_err());
    }
}
