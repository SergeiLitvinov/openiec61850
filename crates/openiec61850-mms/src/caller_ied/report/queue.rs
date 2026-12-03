//! Caller-owned bounded whole-report FIFO for one explicitly routed stream.
use super::deadline::PartialDeadline;
use super::{
    CallerReportAssembler, CallerReportAssemblyState, CallerReportBinding, CallerReportDelivery,
    CallerReportSnapshot, CallerReportTracker, ReportContinuity, ReportError,
};

/// Independent assembler storage for one completed delivery or active partial report.
pub struct CallerReportQueueSlot<'slots, 'memory, 'indices> {
    assembler: CallerReportAssembler<'slots, 'memory, 'indices>,
    continuity: Option<ReportContinuity>,
}
impl<'s, 'm, 'i> CallerReportQueueSlot<'s, 'm, 'i> {
    /// Adopt an assembler; queue admission requires empty logical storage.
    pub fn new(assembler: CallerReportAssembler<'s, 'm, 'i>) -> Self {
        Self {
            assembler,
            continuity: None,
        }
    }
    /// Completed continuity decision, if this slot currently publishes a delivery.
    pub const fn continuity(&self) -> Option<ReportContinuity> {
        self.continuity
    }
    /// Reclaim the assembler, retaining its current publication and logical bytes.
    pub fn into_assembler(self) -> CallerReportAssembler<'s, 'm, 'i> {
        self.assembler
    }
}
/// One stream's retained FIFO; every slot has independent caller segment/member storage.
/// Full/global-byte pressure rejects before copying and never evicts an earlier delivery.
/// The shared tracker advances on successful complete reception, not consumption.
/// Application routing/epoch/RCB metadata and transport scheduling remain explicit.
pub struct CallerReportQueue<'binding, 'queue, 'slots, 'memory, 'indices, 'identity> {
    slots: &'queue mut [CallerReportQueueSlot<'slots, 'memory, 'indices>],
    tracker: CallerReportTracker<'identity>,
    binding: CallerReportBinding<'binding>,
    epoch: u64,
    head: usize,
    count: usize,
    bytes: usize,
    max_bytes: usize,
    timing: PartialDeadline,
}
impl<'b, 'q, 's, 'm, 'i, 't> CallerReportQueue<'b, 'q, 's, 'm, 'i, 't> {
    /// Adopt exactly the declared prefix of empty, identically configured assemblers.
    /// Byte budget covers at least one full declared assembly. No writes on admission.
    /// # Errors
    /// Zero/insufficient slots, inconsistent class/profile, nonempty state, active tracker,
    /// invalid binding or insufficient one-report/global byte budget.
    pub fn new(
        slots: &'q mut [CallerReportQueueSlot<'s, 'm, 'i>],
        max_reports: usize,
        tracker: CallerReportTracker<'t>,
        binding: CallerReportBinding<'b>,
        epoch: u64,
        max_bytes: usize,
    ) -> Result<Self, ReportError> {
        binding.validate()?;
        if max_reports == 0 || slots.len() < max_reports {
            return Err(ReportError::Limit);
        }
        let profile = slots[0].assembler.assembly_limits();
        let class = slots[0].assembler.class();
        if max_bytes < profile.max_total_bytes
            || binding
                .member_count
                .is_some_and(|members| members > profile.max_members)
        {
            return Err(ReportError::Limit);
        }
        if tracker.has_baseline()
            || slots[..max_reports].iter().any(|slot| {
                slot.assembler.state() != CallerReportAssemblyState::Empty
                    || slot.continuity.is_some()
                    || slot.assembler.assembly_limits() != profile
                    || slot.assembler.class() != class
            })
        {
            return Err(ReportError::Discontinuity);
        }
        Ok(Self {
            slots: &mut slots[..max_reports],
            tracker,
            binding,
            epoch,
            head: 0,
            count: 0,
            bytes: 0,
            max_bytes,
            timing: PartialDeadline::default(),
        })
    }
    /// Declared completed-delivery capacity; partial assembly consumes one free slot.
    pub const fn capacity(&self) -> usize {
        self.slots.len()
    }
    /// Published complete deliveries; partial reports are excluded.
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Whether no completed delivery is currently published.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Total retained whole-PDU bytes, including active partial assembly.
    pub const fn retained_bytes(&self) -> usize {
        self.bytes
    }
    /// Application-assigned association epoch.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Current application-established RCB metadata.
    pub const fn binding(&self) -> CallerReportBinding<'b> {
        self.binding
    }
    /// Shared MMS admission profile for every slot in this queue.
    pub const fn envelope_limits(
        &self,
    ) -> crate::variable_access::information_report::InformationReportLimits {
        self.slots[0].assembler.envelope_limits()
    }
    fn tail(&self) -> usize {
        (self.head + self.count) % self.slots.len()
    }
    /// Inspect oldest completed delivery. Its borrow prevents queue mutation/reuse.
    pub fn front(&self) -> Option<(ReportContinuity, CallerReportSnapshot<'_, 'm>)> {
        if self.count == 0 {
            return None;
        }
        let slot = &self.slots[self.head];
        Some((slot.continuity?, slot.assembler.complete()?))
    }
    /// Release only the oldest completed delivery; history baseline and partial tail survive.
    pub fn pop_front(&mut self) -> bool {
        if self.count == 0 {
            return false;
        }
        let slot = &mut self.slots[self.head];
        self.bytes -= slot.assembler.usage().bytes;
        slot.assembler.reset();
        slot.continuity = None;
        self.head = (self.head + 1) % self.slots.len();
        self.count -= 1;
        true
    }
    /// Admit one segment with explicit routing and full-PDU global budget preflight.
    /// Wrong epoch/full/byte pressure preserve every delivery, partial state and baseline.
    /// Wrong valid stream metadata preserves partial state; malformed/segment failure
    /// discards only the current unfinished report. No callbacks/I/O/outgoing operations.
    /// # Errors
    /// Routing, count/byte pressure, malformed/quota/binding/segment admission failure.
    pub fn push_for(
        &mut self,
        epoch: u64,
        encoded: &[u8],
    ) -> Result<CallerReportDelivery, ReportError> {
        if self.timing.deadline().is_some() {
            return Err(ReportError::Discontinuity);
        }
        self.admit(epoch, encoded)
    }
    /// Fixed deadline of the current timed partial tail, never extended by a continuation.
    pub const fn partial_deadline(&self) -> Option<u64> {
        self.timing.deadline()
    }
    pub(super) fn check_time(&self, now: u64) -> Result<(), ReportError> {
        self.timing.check_time(now)
    }
    pub(super) fn observe_time(&mut self, now: u64) {
        self.timing.observe_time(now);
    }
    /// Admit a timed report using an injected monotonic clock and fixed whole-report deadline.
    /// Every continuation must supply the original deadline. Untimed admission cannot bypass it.
    /// Expiry discards only the unfinished tail and refuses this packet; completed deliveries and
    /// continuity survive. Pressure/refused metadata do not install or refresh a deadline.
    /// # Errors
    /// Clock regression, expired/changed deadline, routing, pressure or segment admission failure.
    pub fn push_with_deadline(
        &mut self,
        epoch: u64,
        encoded: &[u8],
        now: u64,
        deadline: u64,
    ) -> Result<CallerReportDelivery, ReportError> {
        if epoch != self.epoch {
            return Err(ReportError::Discontinuity);
        }
        if self.timing.preflight(now, deadline, self.has_partial())? {
            self.discard_partial();
            self.timing.observe_time(now);
            return Err(ReportError::Discontinuity);
        }
        let result = self.admit(epoch, encoded);
        self.timing
            .finish(now, deadline, self.has_partial(), result.is_ok());
        result
    }
    fn has_partial(&self) -> bool {
        self.count < self.slots.len()
            && self.slots[self.tail()].assembler.state() == CallerReportAssemblyState::Partial
    }
    /// Explicit timeout sweep; no timer, callbacks or I/O. Completed FIFO entries survive.
    /// # Errors
    /// Clock regression; all state is preserved.
    pub fn expire_partial(&mut self, now: u64) -> Result<bool, ReportError> {
        self.check_time(now)?;
        self.timing.observe_time(now);
        Ok(self.timing.expired(now) && self.discard_partial())
    }
    fn admit(&mut self, epoch: u64, encoded: &[u8]) -> Result<CallerReportDelivery, ReportError> {
        if epoch != self.epoch {
            return Err(ReportError::Discontinuity);
        }
        if self.count == self.slots.len() {
            return Err(ReportError::Limit);
        }
        let bytes = self
            .bytes
            .checked_add(encoded.len())
            .filter(|bytes| *bytes <= self.max_bytes)
            .ok_or(ReportError::Limit)?;
        let tail = self.tail();
        let previous = self.slots[tail].assembler.usage().bytes;
        let state = match super::stream::admit_bound(
            &mut self.slots[tail].assembler,
            self.binding,
            encoded,
        ) {
            Ok(state) => state,
            Err(error) => {
                self.bytes -= previous - self.slots[tail].assembler.usage().bytes;
                return Err(error);
            }
        };
        self.bytes = bytes;
        if state == CallerReportAssemblyState::Complete {
            let snapshot = self.slots[tail]
                .assembler
                .complete()
                .ok_or(ReportError::Malformed)?;
            let continuity = self.tracker.observe(snapshot)?;
            self.slots[tail].continuity = Some(continuity);
            self.count += 1;
            Ok(CallerReportDelivery::Complete(continuity))
        } else {
            Ok(CallerReportDelivery::Partial)
        }
    }
    /// Explicitly cancel a partial tail without dropping completed deliveries/baseline.
    pub fn discard_partial(&mut self) -> bool {
        if self.count == self.slots.len() {
            return false;
        }
        let tail = self.tail();
        let slot = &mut self.slots[tail];
        if slot.assembler.state() != CallerReportAssemblyState::Partial {
            return false;
        }
        self.bytes -= slot.assembler.usage().bytes;
        slot.assembler.reset();
        self.timing.clear();
        true
    }
    /// Preflight and explicitly replace association/RCB metadata, clearing queue and tracker.
    /// # Errors
    /// Invalid binding/declared size; everything preserved on rejection.
    pub fn reset_for(
        &mut self,
        binding: CallerReportBinding<'b>,
        epoch: u64,
    ) -> Result<(), ReportError> {
        binding.validate()?;
        if binding
            .member_count
            .is_some_and(|members| members > self.slots[0].assembler.assembly_limits().max_members)
        {
            return Err(ReportError::Limit);
        }
        for slot in &mut *self.slots {
            slot.assembler.reset();
            slot.continuity = None;
        }
        self.tracker.reset();
        self.binding = binding;
        self.epoch = epoch;
        self.head = 0;
        self.count = 0;
        self.bytes = 0;
        self.timing.reset();
        Ok(())
    }
    /// Reclaim slot owners and identity tracker without silently clearing retained results.
    pub fn into_parts(
        self,
    ) -> (
        &'q mut [CallerReportQueueSlot<'s, 'm, 'i>],
        CallerReportTracker<'t>,
    ) {
        (self.slots, self.tracker)
    }
}
