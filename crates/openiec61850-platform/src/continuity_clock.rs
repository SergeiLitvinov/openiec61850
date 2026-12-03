use crate::MonotonicClock;
use std::sync::Mutex;

/// One atomic reading from a trusted clock provider. The provider changes the
/// domain whenever its monotonic origin changes, including after a reset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockReading {
    /// Non-reused identity of the provider's time origin.
    pub domain: [u8; 16],
    /// Absolute monotonic milliseconds in that domain.
    pub milliseconds: u64,
}

/// Hosted clock for a client that can reconnect to the same external time
/// origin. A failed read, origin change or regression permanently retires the
/// instance. Persist its last reading alongside the original absolute deadline.
/// On failure `try_now_ms` returns None and the infallible `now_ms` reports
/// `u64::MAX` to expire outstanding deadlines. Use the fallible reading for
/// freshness comparisons and arithmetic.
pub struct ContinuityClock<F> {
    state: Mutex<(F, Option<ClockReading>)>,
}

impl<F: FnMut() -> Option<ClockReading>> ContinuityClock<F> {
    /// Start a clock or resume from a trusted saved reading. Samples the
    /// provider before returning. A restart consumes all elapsed downtime.
    pub fn connect(mut sample: F, saved: Option<ClockReading>) -> Option<Self> {
        let current = sample()?;
        if !valid(saved, current) {
            return None;
        }
        Some(Self {
            state: Mutex::new((sample, Some(current))),
        })
    }

    /// Take a fresh read for persistence or validation. A retired clock yields None.
    pub fn reading(&self) -> Option<ClockReading> {
        let mut state = self.state.lock().ok()?;
        let last = state.1?;
        state.1 = (state.0)().filter(|current| valid(Some(last), *current));
        state.1
    }
}

fn valid(saved: Option<ClockReading>, current: ClockReading) -> bool {
    current.domain != [0; 16]
        && current.milliseconds != u64::MAX
        && saved.is_none_or(|old| {
            old.domain == current.domain && old.milliseconds <= current.milliseconds
        })
}

impl<F: FnMut() -> Option<ClockReading>> MonotonicClock for ContinuityClock<F> {
    fn now_ms(&self) -> u64 {
        self.try_now_ms().unwrap_or(u64::MAX)
    }

    fn try_now_ms(&self) -> Option<u64> {
        self.reading().map(|reading| reading.milliseconds)
    }
}
