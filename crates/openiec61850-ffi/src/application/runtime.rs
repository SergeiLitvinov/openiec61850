//! Application-owned monotonic time. No scheduler or wait primitive is called.
use super::{MonotonicClock, OPENIEC61850_STATUS_INVALID_ARGUMENT, SystemMonotonicClock};
use std::{cell::Cell, ffi::c_void};

/// Milliseconds from an application-owned monotonic clock. Must return promptly,
/// never reenter/unwind, and extend hardware counter wraparound before returning.
pub type OpenIec61850NowCallback = Option<unsafe extern "C" fn(*mut c_void) -> u64>;
/// Borrowed clock/context retained until handle destruction; no destroy callback.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850Clock {
    /// Application-owned clock context.
    pub context: *mut c_void,
    /// Required monotonic millisecond source.
    pub now_ms: OpenIec61850NowCallback,
}
pub(super) enum ApplicationClock {
    System(SystemMonotonicClock),
    External {
        callback: unsafe extern "C" fn(*mut c_void) -> u64,
        context: *mut c_void,
        last: Cell<u64>,
        failed: Cell<bool>,
    },
}
impl ApplicationClock {
    pub(super) fn external(clock: OpenIec61850Clock) -> Result<Self, i32> {
        Ok(Self::External {
            callback: clock.now_ms.ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            context: clock.context,
            last: Cell::new(0),
            failed: Cell::new(false),
        })
    }
}
impl From<SystemMonotonicClock> for ApplicationClock {
    fn from(value: SystemMonotonicClock) -> Self {
        Self::System(value)
    }
}
impl MonotonicClock for ApplicationClock {
    fn now_ms(&self) -> u64 {
        match self {
            Self::System(clock) => clock.now_ms(),
            Self::External {
                callback,
                context,
                last,
                failed,
            } => {
                if failed.get() {
                    return u64::MAX;
                }
                // SAFETY: creation contract retains an externally serialized callback/context.
                let now = unsafe { callback(*context) };
                if now < last.get() {
                    failed.set(true);
                    return u64::MAX;
                }
                last.set(now);
                now
            }
        }
    }
}
