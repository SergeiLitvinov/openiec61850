//! Association-lifetime invocation policies with explicit retained state.
use super::{CallerMmsInvokeHistory, TypedMmsClientError};
/// Fresh-ID allocator with constant memory; no wrapping or reuse on the same association.
/// The initial ID and any skipped lower IDs are reserved. Admission advances only after the
/// complete request is queued successfully. Preserve this object across live-stack detachment;
/// create a fresh sequence only on a new association. There are no global counters/atomics.
#[derive(Debug)]
pub struct CallerMmsInvokeSequence {
    next: Option<u32>,
    admitted: u64,
}
impl CallerMmsInvokeSequence {
    /// Reserve all IDs below first and start a new association's sequence there.
    pub const fn new(first: u32) -> Self {
        Self {
            next: Some(first),
            admitted: 0,
        }
    }
    /// Next usable ID, or None when u32::MAX has already been admitted. Never wraps to zero.
    pub const fn next_id(&self) -> Option<u32> {
        self.next
    }
    /// Successful admissions; skipped IDs are not counted.
    pub const fn admitted_count(&self) -> u64 {
        self.admitted
    }
}
/// Optional retained policy selected when attaching a caller client.
/// Raw/lower escape and replacing the policy on a live association remain explicit caller actions.
#[derive(Debug)]
pub enum CallerMmsInvokePolicy<'memory> {
    /// Allow unused arbitrary/out-of-order IDs within the caller history's total operation budget.
    History(CallerMmsInvokeHistory<'memory>),
    /// Require increasing IDs and fence every lower ID using constant memory.
    Sequence(CallerMmsInvokeSequence),
}
impl CallerMmsInvokePolicy<'_> {
    pub(super) fn preflight<E>(&self, id: u32) -> Result<(), TypedMmsClientError<E>> {
        match self {
            Self::History(history) => {
                if history.contains(id) {
                    return Err(TypedMmsClientError::ReusedInvokeId(id));
                }
                if history.len() >= history.capacity() {
                    return Err(TypedMmsClientError::InvokeHistoryLimit(history.capacity()));
                }
            }
            Self::Sequence(sequence) => {
                let next = sequence
                    .next
                    .ok_or(TypedMmsClientError::InvokeNamespaceExhausted)?;
                if id < next {
                    return Err(TypedMmsClientError::ReusedInvokeId(id));
                }
            }
        }
        Ok(())
    }
    pub(super) fn record(&mut self, id: u32) {
        match self {
            Self::History(history) => history.record(id),
            Self::Sequence(sequence) => {
                sequence.next = id.checked_add(1);
                sequence.admitted += 1;
            }
        }
    }
}
