//! Runtime-independent connection and buffer admission quotas.

#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Arc;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
#[cfg(any(test, not(target_has_atomic = "ptr")))]
use core::cell::Cell;
#[cfg(target_has_atomic = "ptr")]
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{AdmissionError, AdmissionLimits, AdmissionSnapshot};

#[derive(Debug)]
struct Counters {
    connections: Counter,
    handshakes: Counter,
    buffered_octets: Counter,
}

/// Cloneable admission gate shared by runtime-specific listeners.
/// Pointer-atomic targets use Arc/atomic counters; threadless targets use Rc/Cell.
#[derive(Clone, Debug)]
pub struct AdmissionController {
    limits: AdmissionLimits,
    counters: Arc<Counters>,
}

impl AdmissionController {
    /// Creates an admission gate with validated limits.
    ///
    /// # Errors
    ///
    /// Returns [`AdmissionError::InvalidLimits`] for zero or inconsistent quotas.
    pub fn new(limits: AdmissionLimits) -> Result<Self, AdmissionError> {
        if !limits.is_valid() {
            return Err(AdmissionError::InvalidLimits);
        }
        Ok(Self {
            limits,
            counters: Arc::new(Counters {
                connections: Counter::new(),
                handshakes: Counter::new(),
                buffered_octets: Counter::new(),
            }),
        })
    }

    /// Reserves one handshake connection and its caller-owned I/O buffer budget.
    /// Pointer-atomic targets use atomics; other targets belong to one event loop.
    ///
    /// A rejection rolls back every quota acquired by this call. Dropping the returned permit
    /// releases all retained quotas.
    ///
    /// # Errors
    ///
    /// Returns the first exhausted quota without admitting the connection.
    pub fn try_admit_handshake(
        &self,
        buffered_octets: usize,
    ) -> Result<ConnectionPermit, AdmissionError> {
        reserve(&self.counters.connections, 1, self.limits.max_connections)
            .map_err(|()| AdmissionError::ConnectionLimit)?;

        if reserve(&self.counters.handshakes, 1, self.limits.max_handshakes).is_err() {
            self.counters.connections.release(1);
            return Err(AdmissionError::HandshakeLimit);
        }

        if reserve(
            &self.counters.buffered_octets,
            buffered_octets,
            self.limits.max_buffered_octets,
        )
        .is_err()
        {
            self.counters.handshakes.release(1);
            self.counters.connections.release(1);
            return Err(AdmissionError::BufferedOctetLimit);
        }

        Ok(ConnectionPermit {
            counters: Arc::clone(&self.counters),
            buffered_octets,
            handshaking: true,
        })
    }

    /// Returns current usage for metrics and diagnostics.
    #[must_use]
    pub fn snapshot(&self) -> AdmissionSnapshot {
        AdmissionSnapshot {
            connections: self.counters.connections.get(),
            handshakes: self.counters.handshakes.get(),
            buffered_octets: self.counters.buffered_octets.get(),
        }
    }
}

/// RAII ownership of one admitted connection's quotas.
#[derive(Debug)]
pub struct ConnectionPermit {
    counters: Arc<Counters>,
    buffered_octets: usize,
    handshaking: bool,
}

impl ConnectionPermit {
    /// Marks the connection established and releases its incomplete-handshake quota.
    ///
    /// Repeated calls are harmless and do not underflow accounting.
    pub fn mark_established(&mut self) {
        if self.handshaking {
            self.counters.handshakes.release(1);
            self.handshaking = false;
        }
    }

    /// Returns the buffer budget reserved by this connection.
    #[must_use]
    pub const fn buffered_octets(&self) -> usize {
        self.buffered_octets
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if self.handshaking {
            self.counters.handshakes.release(1);
        }
        self.counters.buffered_octets.release(self.buffered_octets);
        self.counters.connections.release(1);
    }
}

#[derive(Debug)]
struct Counter {
    #[cfg(target_has_atomic = "ptr")]
    value: AtomicUsize,
    #[cfg(not(target_has_atomic = "ptr"))]
    value: Cell<usize>,
}
impl Counter {
    fn new() -> Self {
        Self {
            #[cfg(target_has_atomic = "ptr")]
            value: AtomicUsize::new(0),
            #[cfg(not(target_has_atomic = "ptr"))]
            value: Cell::new(0),
        }
    }
    fn get(&self) -> usize {
        #[cfg(target_has_atomic = "ptr")]
        {
            self.value.load(Ordering::Acquire)
        }
        #[cfg(not(target_has_atomic = "ptr"))]
        {
            self.value.get()
        }
    }
    fn release(&self, amount: usize) {
        #[cfg(target_has_atomic = "ptr")]
        {
            self.value.fetch_sub(amount, Ordering::AcqRel);
        }
        #[cfg(not(target_has_atomic = "ptr"))]
        {
            self.value.set(self.value.get() - amount);
        }
    }
}
#[allow(
    deprecated,
    reason = "Retain the existing atomic API for the declared Rust 1.88 MSRV"
)]
fn reserve(counter: &Counter, amount: usize, maximum: usize) -> Result<(), ()> {
    #[cfg(target_has_atomic = "ptr")]
    {
        counter
            .value
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(amount).filter(|next| *next <= maximum)
            })
            .map(|_| ())
            .map_err(|_| ())
    }
    #[cfg(not(target_has_atomic = "ptr"))]
    {
        reserve_local(&counter.value, amount, maximum)
    }
}

#[cfg(any(test, not(target_has_atomic = "ptr")))]
fn reserve_local(counter: &Cell<usize>, amount: usize, maximum: usize) -> Result<(), ()> {
    let next = counter
        .get()
        .checked_add(amount)
        .filter(|next| *next <= maximum)
        .ok_or(())?;
    counter.set(next);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller() -> AdmissionController {
        AdmissionController::new(AdmissionLimits {
            max_connections: 2,
            max_handshakes: 1,
            max_buffered_octets: 12,
        })
        .expect("valid limits")
    }

    #[test]
    fn local_counter_rejects_overflow_and_capacity_without_mutation() {
        let counter = Cell::new(usize::MAX - 1);
        assert_eq!(reserve_local(&counter, 2, usize::MAX), Err(()));
        assert_eq!(counter.get(), usize::MAX - 1);
        assert_eq!(reserve_local(&counter, 1, usize::MAX - 1), Err(()));
        assert_eq!(counter.get(), usize::MAX - 1);
        assert_eq!(reserve_local(&counter, 1, usize::MAX), Ok(()));
        assert_eq!(counter.get(), usize::MAX);
    }

    #[test]
    fn overflow_rejection_preserves_shared_usage_after_controller_handoff() {
        let original = AdmissionController::new(AdmissionLimits {
            max_connections: 2,
            max_handshakes: 2,
            max_buffered_octets: usize::MAX,
        })
        .unwrap();
        let gate = original.clone();
        let mut permit = original.try_admit_handshake(usize::MAX).unwrap();
        drop(original);
        permit.mark_established();
        assert_eq!(
            gate.try_admit_handshake(1).unwrap_err(),
            AdmissionError::BufferedOctetLimit
        );
        assert_eq!(
            gate.snapshot(),
            AdmissionSnapshot {
                connections: 1,
                handshakes: 0,
                buffered_octets: usize::MAX,
            }
        );
        drop(permit);
        assert_eq!(
            gate.snapshot(),
            AdmissionSnapshot {
                connections: 0,
                handshakes: 0,
                buffered_octets: 0
            }
        );
    }

    #[test]
    fn rejects_each_exhausted_quota_and_rolls_back_atomically() {
        let controller = controller();
        let mut first = controller.try_admit_handshake(8).expect("first");
        assert_eq!(
            controller.try_admit_handshake(1).unwrap_err(),
            AdmissionError::HandshakeLimit
        );
        assert_eq!(
            controller.snapshot(),
            AdmissionSnapshot {
                connections: 1,
                handshakes: 1,
                buffered_octets: 8,
            }
        );

        first.mark_established();
        assert_eq!(
            controller.try_admit_handshake(5).unwrap_err(),
            AdmissionError::BufferedOctetLimit
        );
        let second = controller.try_admit_handshake(4).expect("second");
        assert_eq!(
            controller.try_admit_handshake(0).unwrap_err(),
            AdmissionError::ConnectionLimit
        );
        drop(second);
        drop(first);
        assert_eq!(
            controller.snapshot(),
            AdmissionSnapshot {
                connections: 0,
                handshakes: 0,
                buffered_octets: 0,
            }
        );
    }

    #[test]
    fn validates_limits_and_establishment_is_idempotent() {
        assert_eq!(
            AdmissionController::new(AdmissionLimits {
                max_connections: 1,
                max_handshakes: 2,
                max_buffered_octets: 1,
            })
            .unwrap_err(),
            AdmissionError::InvalidLimits
        );
        let controller = controller();
        let mut permit = controller.try_admit_handshake(1).expect("permit");
        permit.mark_established();
        permit.mark_established();
        assert_eq!(controller.snapshot().handshakes, 0);
    }
}
