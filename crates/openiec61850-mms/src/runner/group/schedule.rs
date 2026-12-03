//! Shared Rust/C selection, clock and admission policy; never owns a protocol connection.
use super::{AdmissionError, AdmissionLimits, AdmissionSnapshot, CallerMmsGroupStop};
use openiec61850_platform::OperationContext;
/// Allocation-free fixed-slot scheduler for original independently owned connections.
/// Slot/source metadata and physical ownership remain with the caller; snapshots/eligibility
/// must describe those exact owners coherently. This does not create or authorize a connection.
pub struct CallerMmsGroupSchedule {
    count: usize,
    next: usize,
    deadline_ms: u64,
    last_now: Option<u64>,
    stopped: Option<CallerMmsGroupStop>,
    limits: Option<AdmissionLimits>,
}
impl CallerMmsGroupSchedule {
    /// Fixed slot capacity and immutable group deadline, with explicit unbudgeted admission.
    pub const fn new(count: usize, deadline_ms: u64) -> Self {
        Self {
            count,
            next: 0,
            deadline_ms,
            last_now: None,
            stopped: None,
            limits: None,
        }
    }
    /// Adopt a fixed slot capacity after checking the initial coherent resident usage.
    /// # Errors
    /// Invalid limits/snapshot or exceeded budget; no caller owner is changed.
    pub fn with_limits(
        count: usize,
        deadline_ms: u64,
        limits: AdmissionLimits,
        usage: AdmissionSnapshot,
    ) -> Result<Self, AdmissionError> {
        if usage.connections > count {
            return Err(AdmissionError::InvalidLimits);
        }
        limits.check_usage(usage)?;
        let mut result = Self::new(count, deadline_ms);
        result.limits = Some(limits);
        Ok(result)
    }
    /// Original absolute group deadline; never renewed by slot admission or reuse.
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }
    /// First permanent stop, without reading connection resources or invoking adapters.
    pub const fn stopped(&self) -> Option<CallerMmsGroupStop> {
        self.stopped
    }
    /// Observe one caller-clock/cancellation checkpoint without advancing the fair cursor.
    /// # Errors
    /// Sticky context stop or clock regression, before caller I/O.
    pub fn checkpoint(&mut self, context: OperationContext<'_>) -> Result<(), CallerMmsGroupStop> {
        if let Some(stop) = self.stopped {
            return Err(stop);
        }
        let context = context.capped_at(self.deadline_ms);
        let now = context.now_ms();
        let refusal = context
            .checkpoint()
            .err()
            .map(CallerMmsGroupStop::Context)
            .or_else(|| {
                self.last_now
                    .filter(|last| now < *last)
                    .map(|_| CallerMmsGroupStop::Clock)
            });
        if let Some(stop) = refusal {
            self.stopped = Some(stop);
            return Err(stop);
        }
        self.last_now = Some(now);
        Ok(())
    }
    /// Select at most one eligible original slot, rotating before its bounded I/O turn.
    /// The resource callback is invoked once only for a budgeted, live scheduler. Resident
    /// stopped connections must remain charged until their owners are explicitly returned.
    /// # Errors
    /// Sticky checkpoint/admission stop. Selection never retries a protocol operation.
    pub fn select(
        &mut self,
        context: OperationContext<'_>,
        usage: impl FnOnce() -> Result<AdmissionSnapshot, AdmissionError>,
        eligible: impl Fn(usize) -> bool,
    ) -> Result<Option<usize>, CallerMmsGroupStop> {
        self.checkpoint(context)?;
        if let Some(limits) = self.limits {
            let admission = usage().and_then(|snapshot| {
                if snapshot.connections > self.count {
                    return Err(AdmissionError::InvalidLimits);
                }
                limits.check_usage(snapshot)
            });
            if let Err(error) = admission {
                let stop = CallerMmsGroupStop::Admission(error);
                self.stopped = Some(stop);
                return Err(stop);
            }
        }
        for _ in 0..self.count {
            let index = self.next;
            self.next = if index + 1 == self.count {
                0
            } else {
                index + 1
            };
            if eligible(index) {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }
}
