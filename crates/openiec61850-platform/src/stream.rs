//! Runtime-independent byte-stream, deadline, and cancellation contracts.

use core::error::Error;
use core::net::SocketAddr;
#[cfg(target_has_atomic = "8")]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "std")]
use std::time::Instant;

/// Monotonic millisecond clock injected by the application or runtime.
pub trait MonotonicClock {
    /// Returns milliseconds in an arbitrary monotonic clock domain.
    fn now_ms(&self) -> u64;
    /// Sample time when the provider can still establish its monotonic domain.
    fn try_now_ms(&self) -> Option<u64> {
        Some(self.now_ms())
    }
}

/// Process-local monotonic clock whose epoch is its construction time.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct SystemMonotonicClock {
    epoch: Instant,
}

#[cfg(feature = "std")]
impl SystemMonotonicClock {
    /// Starts a new monotonic clock domain.
    #[must_use]
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

#[cfg(feature = "std")]
impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "std")]
impl MonotonicClock for SystemMonotonicClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Cooperative cancellation observation boundary.
pub trait Cancellation {
    /// Returns whether the operation should stop.
    fn is_cancelled(&self) -> bool;
}

/// Cancellation source suitable for sharing between threads.
#[cfg(target_has_atomic = "8")]
#[derive(Debug, Default)]
pub struct CancellationToken {
    cancelled: AtomicBool,
}

#[cfg(target_has_atomic = "8")]
impl CancellationToken {
    /// Requests cancellation. The transition is permanent and idempotent.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

#[cfg(target_has_atomic = "8")]
impl Cancellation for CancellationToken {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// A cancellation source which never requests cancellation.
#[derive(Clone, Copy, Debug, Default)]
pub struct NeverCancel;

impl Cancellation for NeverCancel {
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Cooperative operation stop reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationStop {
    /// The caller requested cancellation.
    Cancelled,
    /// The absolute monotonic deadline was reached.
    DeadlineElapsed,
}

impl core::fmt::Display for OperationStop {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled => "operation cancelled",
            Self::DeadlineElapsed => "operation deadline elapsed",
        })
    }
}

impl Error for OperationStop {}

/// Absolute deadline and cancellation checkpoint.
#[derive(Clone, Copy)]
pub struct OperationContext<'a> {
    deadline_ms: u64,
    clock: &'a dyn MonotonicClock,
    cancellation: &'a dyn Cancellation,
}

impl<'a> OperationContext<'a> {
    /// Retain the original clock/cancellation and cap the absolute deadline.
    /// A nested service cannot extend its caller's admission lifetime.
    #[must_use]
    pub const fn capped_at(self, deadline_ms: u64) -> Self {
        Self {
            deadline_ms: if deadline_ms < self.deadline_ms {
                deadline_ms
            } else {
                self.deadline_ms
            },
            ..self
        }
    }
    /// Creates a context with an absolute deadline in the injected clock domain.
    #[must_use]
    pub const fn new(
        deadline_ms: u64,
        clock: &'a dyn MonotonicClock,
        cancellation: &'a dyn Cancellation,
    ) -> Self {
        Self {
            deadline_ms,
            clock,
            cancellation,
        }
    }

    /// Derive a context with a deadline that can only shorten the original one.
    /// Clock and cancellation identity are retained.
    #[must_use]
    pub const fn with_deadline(self, deadline_ms: u64) -> Self {
        Self {
            deadline_ms: if deadline_ms < self.deadline_ms {
                deadline_ms
            } else {
                self.deadline_ms
            },
            ..self
        }
    }

    /// Sample the same monotonic clock used by cancellation/deadline checkpoints.
    pub fn now_ms(self) -> u64 {
        self.clock.now_ms()
    }

    /// Returns the absolute deadline.
    #[must_use]
    pub const fn deadline_ms(self) -> u64 {
        self.deadline_ms
    }

    /// Returns whole milliseconds remaining before the deadline.
    ///
    /// # Errors
    ///
    /// Returns [`OperationStop::Cancelled`] or [`OperationStop::DeadlineElapsed`].
    pub fn remaining_ms(self) -> Result<u64, OperationStop> {
        if self.cancellation.is_cancelled() {
            return Err(OperationStop::Cancelled);
        }
        let now_ms = self
            .clock
            .try_now_ms()
            .ok_or(OperationStop::DeadlineElapsed)?;
        self.deadline_ms
            .checked_sub(now_ms)
            .filter(|remaining| *remaining != 0)
            .ok_or(OperationStop::DeadlineElapsed)
    }

    /// Checks cancellation first and then the deadline.
    ///
    /// Callers should invoke this before and after every potentially blocking adapter operation.
    ///
    /// # Errors
    ///
    /// Returns [`OperationStop::Cancelled`] or [`OperationStop::DeadlineElapsed`].
    pub fn checkpoint(self) -> Result<(), OperationStop> {
        self.remaining_ms().map(|_| ())
    }
}

/// Observable transport endpoint metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerMetadata {
    /// Local socket address, when the backend exposes it.
    pub local_address: Option<SocketAddr>,
    /// Remote socket address, when the backend exposes it.
    pub remote_address: Option<SocketAddr>,
}

/// Result of one non-blocking receive attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiveStatus {
    /// The number of bytes copied into caller-owned storage.
    Data(usize),
    /// No bytes are currently available.
    WouldBlock,
    /// The peer performed an orderly write-side shutdown.
    EndOfStream,
}

/// Result of one non-blocking transmit attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransmitStatus {
    /// The number of input bytes accepted, which can be smaller than the input.
    Data(usize),
    /// The stream cannot currently accept bytes.
    WouldBlock,
}

/// Result of one non-blocking accept attempt.
#[derive(Debug)]
pub enum AcceptStatus<S> {
    /// One established stream was accepted.
    Accepted(S),
    /// No connection is currently ready.
    WouldBlock,
}

/// Result of a non-blocking orderly write shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownStatus {
    /// All accepted bytes and transport close records were sent.
    Complete,
    /// The transport still has output to drain.
    Pending {
        /// Retained output bytes (may be zero while awaiting adapter readiness).
        pending_octets: usize,
    },
}

/// Non-blocking connected byte stream.
pub trait ByteStream {
    /// Backend-specific fatal I/O error.
    type Error: Error + Send + Sync + 'static;

    /// Returns the endpoint addresses captured by the adapter.
    fn peer_metadata(&self) -> PeerMetadata;

    /// Attempts one receive without waiting for readiness.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific fatal receive error.
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error>;

    /// Attempts one transmission without waiting for readiness.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific fatal transmission error.
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error>;

    /// Performs an orderly write-side shutdown. Repeated calls are idempotent.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific fatal shutdown error.
    fn shutdown_write(&mut self) -> Result<(), Self::Error>;

    /// Advances orderly shutdown without blocking, including adapter close records.
    /// Plain streams inherit immediate shutdown; buffered transports override this method.
    ///
    /// # Errors
    /// Returns a fatal backend error. Pending is an ordinary nonterminal outcome.
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, Self::Error> {
        self.shutdown_write()?;
        Ok(ShutdownStatus::Complete)
    }
}

/// Non-blocking listener boundary.
pub trait ByteListener {
    /// Accepted stream implementation.
    type Stream: ByteStream;
    /// Backend-specific fatal accept error.
    type Error: Error + Send + Sync + 'static;

    /// Returns the bound local address, when available.
    fn local_address(&self) -> Option<SocketAddr>;

    /// Attempts to accept at most one connection without waiting for readiness.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific fatal accept error.
    fn accept(&self) -> Result<AcceptStatus<Self::Stream>, Self::Error>;
}

#[cfg(all(test, target_has_atomic = "8"))]
mod tests {
    use super::*;
    use core::cell::Cell;
    use std::{boxed::Box, string::ToString};

    #[test]
    fn operation_stops_are_standard_errors_with_stable_messages() {
        for (stop, message) in [
            (OperationStop::Cancelled, "operation cancelled"),
            (OperationStop::DeadlineElapsed, "operation deadline elapsed"),
        ] {
            let error: Box<dyn Error> = Box::new(stop);
            assert_eq!(error.to_string(), message);
            assert!(error.source().is_none());
        }
    }

    struct Clock(Cell<u64>);

    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            self.0.get()
        }
    }

    #[test]
    fn context_observes_cancellation_before_deadline() {
        let clock = Clock(Cell::new(9));
        let token = CancellationToken::default();
        let context = OperationContext::new(10, &clock, &token);
        assert_eq!(context.checkpoint(), Ok(()));
        clock.0.set(10);
        assert_eq!(context.checkpoint(), Err(OperationStop::DeadlineElapsed));
        token.cancel();
        assert_eq!(context.checkpoint(), Err(OperationStop::Cancelled));
    }
}
