//! One caller-selected cooperative work budget shared across an engineering operation.
use super::{EngineeringError, SourceSpan, error};

/// Allocation-free operation control; errors allocate only their ordinary diagnostic string.
/// Units count parser checkpoints and explicitly charged byte/declaration/comparison work.
/// This bounds admitted work, not elapsed time or the duration of an individual allocation/scan.
pub struct EngineeringWork<'a> {
    limit: usize,
    remaining: usize,
    cancelled: &'a mut dyn FnMut() -> bool,
    stopped: Option<&'static str>,
}
impl<'a> EngineeringWork<'a> {
    /// Create an independent budget. A zero budget refuses the first operation.
    pub fn new(limit: usize, cancelled: &'a mut dyn FnMut() -> bool) -> Self {
        Self {
            limit,
            remaining: limit,
            cancelled,
            stopped: None,
        }
    }
    /// Already admitted units; a refused charge is not executed or counted.
    pub const fn used(&self) -> usize {
        self.limit - self.remaining
    }
    fn consume(&mut self, units: usize) -> bool {
        if self.stopped.is_some() {
            return true;
        }
        if (self.cancelled)() {
            self.stopped = Some("SCL_CANCELLED");
            return true;
        }
        let Some(remaining) = self.remaining.checked_sub(units.max(1)) else {
            self.stopped = Some("SCL_LIMIT");
            return true;
        };
        self.remaining = remaining;
        false
    }
    /// Adapt this same control to a cooperative parser callback, charging one unit.
    /// Once stopped, never polls the caller again. This method allocates nothing.
    pub fn poll(&mut self) -> bool {
        self.consume(1)
    }
    /// Charge a bounded operation before executing it; zero still charges one checkpoint.
    /// # Errors
    /// SCL_CANCELLED or SCL_LIMIT with the supplied original source span. Refusal is permanent.
    pub fn checkpoint(&mut self, span: SourceSpan, units: usize) -> Result<(), EngineeringError> {
        if self.consume(units) {
            Err(self.diagnostic(span))
        } else {
            Ok(())
        }
    }
    fn diagnostic(&self, span: SourceSpan) -> EngineeringError {
        let code = self.stopped.unwrap_or("SCL_LIMIT");
        error(
            span,
            code,
            if code == "SCL_CANCELLED" {
                "operation cancelled"
            } else {
                "engineering work quota"
            },
        )
    }
    /// Reclassify a delegated parser's Cancelled refusal using this original operation cause.
    /// None means no stop was requested by this control; normal parser errors remain normal.
    pub fn failure(&self, span: SourceSpan) -> Option<EngineeringError> {
        self.stopped.map(|_| self.diagnostic(span))
    }
}
