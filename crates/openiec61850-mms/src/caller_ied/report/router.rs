//! Per-association RptID routing into independent caller-owned queues.
use super::{CallerReportDelivery, CallerReportQueue, ReportError};
use crate::variable_access::{BorrowedVariableAccess, ObjectName};

/// Routed segment outcome; queue index belongs to the router's declared prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerReportRoute {
    /// Explicit configured stream slot, not inferred association/RCB identity.
    pub stream: usize,
    /// Shared partial/complete reception outcome.
    pub delivery: CallerReportDelivery,
}
/// One association's caller-owned queue table and round-robin consumer cursor.
/// Unique RptIDs are required; class width comes from the selected queue's configured
/// assembler. No allocator, implicit reconnect, metadata lookup, timer, GI or eviction.
pub struct CallerReportRouter<'table, 'binding, 'queue, 'slots, 'memory, 'indices, 'identity> {
    queues:
        &'table mut [CallerReportQueue<'binding, 'queue, 'slots, 'memory, 'indices, 'identity>],
    epoch: u64,
    cursor: usize,
    recovery_cursor: usize,
}
impl<'a, 'b, 'q, 's, 'm, 'i, 't> CallerReportRouter<'a, 'b, 'q, 's, 'm, 'i, 't> {
    /// Adopt exactly the declared prefix without resetting retained queues/baselines.
    /// # Errors
    /// Zero/insufficient streams, duplicate RptIDs, mixed epoch or MMS envelope profiles.
    pub fn new(
        queues: &'a mut [CallerReportQueue<'b, 'q, 's, 'm, 'i, 't>],
        max_streams: usize,
        epoch: u64,
    ) -> Result<Self, ReportError> {
        if max_streams == 0 || queues.len() < max_streams {
            return Err(ReportError::Limit);
        }
        let router = Self {
            queues: &mut queues[..max_streams],
            epoch,
            cursor: 0,
            recovery_cursor: 0,
        };
        router.validate_table()?;
        Ok(router)
    }
    fn validate_table(&self) -> Result<(), ReportError> {
        let profile = self.queues[0].envelope_limits();
        for (index, queue) in self.queues.iter().enumerate() {
            if queue.epoch() != self.epoch
                || queue.envelope_limits() != profile
                || self.queues[..index]
                    .iter()
                    .any(|previous| previous.binding().report_id == queue.binding().report_id)
            {
                return Err(ReportError::Discontinuity);
            }
        }
        Ok(())
    }
    /// Declared number of externally resolved report streams.
    pub const fn streams(&self) -> usize {
        self.queues.len()
    }
    /// Application-assigned association generation.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Replace the association generation for every queue, preserving bindings and
    /// clearing retained deliveries, partial tails and continuity baselines together.
    /// No reconnect, wire identity, GI or I/O is implied.
    /// # Errors
    /// Inconsistent routing table; preflight rejects before changing any queue.
    pub fn reset_epoch(&mut self, epoch: u64) -> Result<(), ReportError> {
        self.validate_table()?;
        for queue in &mut *self.queues {
            queue.reset_for(queue.binding(), epoch)?;
        }
        self.epoch = epoch;
        self.cursor = 0;
        self.recovery_cursor = 0;
        Ok(())
    }
    /// Inspect one queue and its independently retained deliveries.
    pub fn queue(&self, index: usize) -> Option<&CallerReportQueue<'b, 'q, 's, 'm, 'i, 't>> {
        self.queues.get(index)
    }
    /// Explicit application access for consumption, cancellation or metadata changes.
    /// Routing revalidates uniqueness/profile/epochs after any update. For reconnect,
    /// reclaim/reset every queue and construct a router with the new epoch.
    pub fn queue_mut(
        &mut self,
        index: usize,
    ) -> Option<&mut CallerReportQueue<'b, 'q, 's, 'm, 'i, 't>> {
        self.queues.get_mut(index)
    }
    /// Pick the next nonempty delivery stream fairly; no delivery is consumed.
    /// Repeated calls rotate over currently ready streams; consumers explicitly pop.
    pub fn next_ready(&mut self) -> Option<usize> {
        for offset in 0..self.queues.len() {
            let index = (self.cursor + offset) % self.queues.len();
            if !self.queues[index].is_empty() {
                self.cursor = (index + 1) % self.queues.len();
                return Some(index);
            }
        }
        None
    }
    /// Validate the MMS envelope/recursive Data, read RptID, then apply the selected
    /// queue's configured IEC class/binding and common assembly/continuity admission.
    /// Unknown IDs, invalid routing table/epoch or malformed routing envelope leave all
    /// queues unchanged. Selected IEC/segment errors affect only that queue's partial
    /// tail; full/byte pressure never evicts. Other streams remain available for admission.
    /// # Errors
    /// Envelope/quota failure or discontinuous routing/binding/epoch; selected queue error.
    pub fn push_for(
        &mut self,
        epoch: u64,
        encoded: &[u8],
    ) -> Result<CallerReportRoute, ReportError> {
        let stream = self.route_index(epoch, encoded)?;
        let delivery = self.queues[stream].push_for(epoch, encoded)?;
        Ok(CallerReportRoute { stream, delivery })
    }
    /// Route a timed segment without extending its original whole-report deadline.
    /// Only the selected stream observes this clock or expires; unrelated FIFO entries,
    /// partial tails and the round-robin cursor are preserved even on refusal.
    /// # Errors
    /// Envelope/routing/profile error or selected queue deadline/clock/admission failure.
    pub fn push_with_deadline(
        &mut self,
        epoch: u64,
        encoded: &[u8],
        now: u64,
        deadline: u64,
    ) -> Result<CallerReportRoute, ReportError> {
        let stream = self.route_index(epoch, encoded)?;
        let delivery = self.queues[stream].push_with_deadline(epoch, encoded, now, deadline)?;
        Ok(CallerReportRoute { stream, delivery })
    }
    /// Admit to an explicitly selected queue, validating its full original binding.
    /// Avoids another routing-envelope decode when a common dispatcher already selected it.
    /// Selected errors may discard only that queue's partial tail; other queues/cursor survive.
    /// # Errors
    /// Invalid table/index/epoch or selected queue envelope, binding, continuity or quota error.
    pub fn push_selected(
        &mut self,
        index: usize,
        epoch: u64,
        encoded: &[u8],
    ) -> Result<CallerReportRoute, ReportError> {
        if epoch != self.epoch {
            return Err(ReportError::Discontinuity);
        }
        self.validate_table()?;
        let queue = self
            .queues
            .get_mut(index)
            .ok_or(ReportError::Discontinuity)?;
        let delivery = queue.push_for(epoch, encoded)?;
        Ok(CallerReportRoute {
            stream: index,
            delivery,
        })
    }
    /// Explicit selected admission with the original queue's fixed whole-report deadline.
    /// # Errors
    /// Same selection/table checks as push_selected, plus original deadline/clock admission.
    pub fn push_selected_with_deadline(
        &mut self,
        index: usize,
        epoch: u64,
        encoded: &[u8],
        now: u64,
        deadline: u64,
    ) -> Result<CallerReportRoute, ReportError> {
        if epoch != self.epoch {
            return Err(ReportError::Discontinuity);
        }
        self.validate_table()?;
        let queue = self
            .queues
            .get_mut(index)
            .ok_or(ReportError::Discontinuity)?;
        let delivery = queue.push_with_deadline(epoch, encoded, now, deadline)?;
        Ok(CallerReportRoute {
            stream: index,
            delivery,
        })
    }
    /// Sweep every declared stream once, discarding only expired timed partial tails.
    /// Validate the table and every clock before mutation: regression in any stream
    /// refuses the entire sweep. Completed deliveries, baselines and fairness survive.
    /// # Errors
    /// Inconsistent table or clock regression; no queue is modified on rejection.
    pub fn expire_partials(&mut self, now: u64) -> Result<usize, ReportError> {
        self.check_clocks(now)?;
        let mut expired = 0;
        for queue in &mut *self.queues {
            expired += usize::from(queue.expire_partial(now)?);
        }
        Ok(expired)
    }
    /// Discard at most one expired partial and return its stream for caller-directed recovery.
    /// Round-robin selection is independent of completed delivery selection. Every queue
    /// observes the accepted time, including on idle; unselected tails retain their deadlines.
    /// # Errors
    /// Invalid routing table or any regressing clock leaves all queues and cursors unchanged.
    pub fn expire_next_partial(&mut self, now: u64) -> Result<Option<usize>, ReportError> {
        self.check_clocks(now)?;
        let len = self.queues.len();
        let selected = (self.recovery_cursor..len)
            .chain(0..self.recovery_cursor)
            .find(|&i| {
                self.queues[i]
                    .partial_deadline()
                    .is_some_and(|deadline| deadline <= now)
            });
        for queue in &mut *self.queues {
            queue.observe_time(now);
        }
        if let Some(i) = selected {
            self.queues[i].discard_partial();
            self.recovery_cursor = (i + 1) % len;
        }
        Ok(selected)
    }
    fn check_clocks(&self, now: u64) -> Result<(), ReportError> {
        self.validate_table()?;
        for queue in &*self.queues {
            queue.check_time(now)?;
        }
        Ok(())
    }
    fn route_index(&self, epoch: u64, encoded: &[u8]) -> Result<usize, ReportError> {
        if epoch != self.epoch {
            return Err(ReportError::Discontinuity);
        }
        self.validate_table()?;
        let report_id = report_routing_id(encoded, self.queues[0].envelope_limits())?;
        self.queues
            .iter()
            .position(|queue| queue.binding().report_id == report_id)
            .ok_or(ReportError::Discontinuity)
    }
    /// Reclaim the original queue table with all retained publications and baselines.
    pub fn into_queues(self) -> &'a mut [CallerReportQueue<'b, 'q, 's, 'm, 'i, 't>] {
        self.queues
    }
}

/// Validate the complete MMS InformationReport envelope/recursive Data, then borrow its RptID.
/// This performs no class interpretation, source authentication, queue mutation or allocation.
/// # Errors
/// Malformed/quota-exceeding envelope, wrong RPT variable or missing/wrong RptID alternative.
pub fn report_routing_id(
    encoded: &[u8],
    limits: crate::variable_access::information_report::InformationReportLimits,
) -> Result<&str, ReportError> {
    let envelope = super::assembly::decode_envelope(encoded, limits)?;
    if envelope.variables
        != BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT"))
    {
        return Err(ReportError::Malformed);
    }
    super::Fields(envelope.results.iter()).text()
}
