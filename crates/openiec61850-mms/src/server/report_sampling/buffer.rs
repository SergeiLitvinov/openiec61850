//! Bounded latest-value/reason accumulation over one explicit first-event BufTm window.
use super::validate_segment_header;
use crate::{
    caller_ied::report::{
        CallerIedReportEncodeLimits, CallerIedReportHeader, CallerReportOutbox,
        CallerReportOutboxBatch, CallerReportOutboxEntry, CallerReportOutboxError,
        CallerReportOutboxPayload,
        encode::{GeneratedReportMembers, encode_generated_report_into},
        outbox::batch::ReportBatchSource,
    },
    data::{DataLimits, decode_data_borrowed_with_limits},
    server::CallerMmsWriteBuffer,
    variable_access::{BorrowedAccessResult, VariableAccessError},
};
/// One fixed data-set position with configured reference and caller value bytes.
#[derive(Debug)]
pub struct CallerMmsReportChangeSlot<'name, 'memory> {
    reference: Option<&'name str>,
    bytes: &'memory mut [u8],
    length: usize,
    reason: u8,
}
impl<'name, 'memory> CallerMmsReportChangeSlot<'name, 'memory> {
    /// Start empty; the array position is the data-set member index. Bytes are not cleared.
    pub const fn new(reference: Option<&'name str>, bytes: &'memory mut [u8]) -> Self {
        Self {
            reference,
            bytes,
            length: 0,
            reason: 0,
        }
    }
}
/// Refusal preserving retained accumulated values/reasons/window metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsReportChangeError {
    /// Provenanced and legacy/different-source updates cannot share one retained window.
    Provenance,
    /// Invalid slot/member/packet workspace capacity or already active attachment.
    Storage,
    /// Invalid ordered index, reference or nonzero change/update reason.
    Mapping,
    /// Supplied monotonic time precedes a committed buffer observation.
    ClockRegression,
    /// First-event BufTm deadline cannot be represented.
    TimeOverflow,
    /// Existing window is due: explicitly emit/discard it before accepting another update.
    WindowDue,
    /// Window has not reached its original BufTm deadline.
    NotReady,
    /// Incomplete partition/metadata/segmentation or an empty logical event segment.
    Plan,
    /// Shared MMS Data/IEC producer validation or packet capacity refusal.
    Codec(VariableAccessError),
    /// Existing atomic outbox batch refusal.
    Reports(CallerReportOutboxError),
}
impl core::fmt::Display for CallerMmsReportChangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => e.fmt(f),
            Self::Reports(e) => e.fmt(f),
            _ => write!(f, "caller report change buffer: {self:?}"),
        }
    }
}
impl core::error::Error for CallerMmsReportChangeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Reports(e) => Some(e),
            _ => None,
        }
    }
}
/// A segment includes dirty slots within one half-open data-set range.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsBufferedReportPlan<'a> {
    /// Explicit metadata; shared stream counter is supplied by the prepared change turn.
    pub header: CallerIedReportHeader<'a>,
    /// First covered data-set position, inclusive.
    pub first_member: usize,
    /// Last covered position, exclusive; all plans partition the whole configured data set.
    pub end_member: usize,
    /// Earliest local queue admission time.
    pub not_before: u64,
    /// Original absolute local queue admission deadline.
    pub deadline: u64,
}
/// Complete packet staging/outbox workspace for a single buffered logical change event.
pub struct CallerMmsBufferedPublication<'work, 'slots, 'queue, 'plan, 'packet> {
    /// Original bound destination's exclusive outbox.
    pub outbox: &'work mut CallerReportOutbox<'slots, 'queue>,
    /// Complete partition of the configured data set, with only nonempty event segments.
    pub plans: &'work [CallerMmsBufferedReportPlan<'plan>],
    /// Common IEC/MMS producer profile.
    pub encoding: CallerIedReportEncodeLimits,
    /// One complete packet buffer per segment.
    pub packets: &'work mut [CallerMmsWriteBuffer<'packet>],
    /// Complete configured data-set inclusion bitmap scratch.
    pub inclusion: &'work mut [u8],
    /// One measured packet length per segment.
    pub lengths: &'work mut [usize],
    /// Original prepared change observation.
    pub now: u64,
}
/// Caller-owned fixed data-set accumulator, without allocation or retained request pointers.
/// Repeated changes merge reason bits and keep the latest complete projected value. The first
/// event starts a fixed window; subsequent updates never postpone it. A due window must be
/// emitted or explicitly cleared before another model/update transaction is accepted.
/// This local latest-value policy is not a BRCB history store or normative BufTm acceptance.
#[derive(Debug)]
pub struct CallerMmsReportChangeBuffer<'slots, 'name, 'memory> {
    provenance: Option<super::CallerMmsReportProvenance>,
    slots: &'slots mut [CallerMmsReportChangeSlot<'name, 'memory>],
    buffer_time: u64,
    data: DataLimits,
    pending: usize,
    ready_at: Option<u64>,
    last_now: Option<u64>,
}
impl<'slots, 'name, 'memory> CallerMmsReportChangeBuffer<'slots, 'name, 'memory> {
    /// Validated source lineage of the pending window. None denotes empty or legacy/unproven.
    pub const fn provenance(&self) -> Option<super::CallerMmsReportProvenance> {
        self.provenance
    }
    pub(in crate::server) fn is_fresh(&self) -> bool {
        self.last_now.is_none() && self.pending == 0 && self.ready_at.is_none()
    }
    /// Immutable configured reference for one original data-set position, when present.
    /// Its engineering lifetime is independent of pending values and prepared turns.
    pub fn member_reference(&self, index: usize) -> Option<&'name str> {
        self.slots.get(index).and_then(|slot| slot.reference)
    }
    pub(super) fn rebind_references(&mut self, references: &[Option<&'name str>]) {
        for (slot, reference) in self.slots.iter_mut().zip(references) {
            slot.reference = *reference;
        }
    }
    /// Attach empty fixed positions with explicit BufTm, Data profile and member-count bound.
    /// References stay fixed between admitted engineering transactions; producer validation
    /// also applies when flushing.
    /// # Errors
    /// Zero member bound, excess slots or an already active slot.
    pub fn attach(
        slots: &'slots mut [CallerMmsReportChangeSlot<'name, 'memory>],
        buffer_time: u64,
        data: DataLimits,
        maximum_members: usize,
    ) -> Result<Self, CallerMmsReportChangeError> {
        if maximum_members == 0
            || slots.len() > maximum_members
            || slots.iter().any(|s| s.length != 0 || s.reason != 0)
        {
            return Err(CallerMmsReportChangeError::Storage);
        }
        Ok(Self {
            provenance: None,
            slots,
            buffer_time,
            data,
            pending: 0,
            ready_at: None,
            last_now: None,
        })
    }
    /// Complete configured data-set size.
    pub const fn member_count(&self) -> usize {
        self.slots.len()
    }
    /// Configured first-event window, in the caller's monotonic time units.
    pub const fn buffer_time(&self) -> u64 {
        self.buffer_time
    }
    pub(super) fn set_buffer_time(&mut self, value: u64) {
        self.buffer_time = value;
    }
    pub(super) fn valid_references(&self) -> bool {
        self.slots.iter().all(|slot| {
            slot.reference
                .is_some_and(|r| crate::caller_ied::report::valid_report_text(r.as_bytes()))
        })
    }
    /// Number of dirty positions, independent of repeated updates.
    pub const fn pending_count(&self) -> usize {
        self.pending
    }
    /// Original first-event deadline; None while empty.
    pub const fn ready_at(&self) -> Option<u64> {
        self.ready_at
    }
    /// Retained reason/value at one dirty position, borrowing only the original caller buffer.
    pub fn pending_member(&self, index: usize) -> Option<(u8, &[u8])> {
        let slot = self.slots.get(index)?;
        (slot.length != 0).then_some((slot.reason, &slot.bytes[..slot.length]))
    }
    /// Union of retained change/update reasons across dirty positions; zero while empty.
    pub fn reason_bits(&self) -> u8 {
        self.slots.iter().fold(0, |bits, s| bits | s.reason)
    }
    pub(super) fn validate_time(&self, now: u64) -> Result<(), CallerMmsReportChangeError> {
        if self.last_now.is_some_and(|at| now < at) {
            Err(CallerMmsReportChangeError::ClockRegression)
        } else {
            Ok(())
        }
    }
    /// Explicitly discard pending accumulation without scrubbing bytes or changing model/history.
    /// Call according to application disable/reconfigure/epoch policy; no wire command is sent.
    /// # Errors
    /// Regressing clock; errors preserve all state.
    pub fn clear(&mut self, now: u64) -> Result<(), CallerMmsReportChangeError> {
        self.validate_time(now)?;
        for slot in self.slots.iter_mut() {
            slot.length = 0;
            slot.reason = 0;
        }
        self.pending = 0;
        self.provenance = None;
        self.ready_at = None;
        self.last_now = Some(now);
        Ok(())
    }
    pub(super) fn prepare_source<'buffer, 'source>(
        &'buffer mut self,
        source: &'source dyn ChangeSource,
        now: u64,
    ) -> Result<PreparedChanges<'buffer, 'source, 'slots, 'name, 'memory>, CallerMmsReportChangeError>
    {
        self.prepare_source_provenanced(source, now, None)
    }
    pub(super) fn prepare_source_provenanced<'buffer, 'source>(
        &'buffer mut self,
        source: &'source dyn ChangeSource,
        now: u64,
        provenance: Option<super::CallerMmsReportProvenance>,
    ) -> Result<PreparedChanges<'buffer, 'source, 'slots, 'name, 'memory>, CallerMmsReportChangeError>
    {
        if source.count() != 0 && self.pending != 0 && self.provenance != provenance {
            return Err(CallerMmsReportChangeError::Provenance);
        }
        if source.count() != 0 {
            self.validate_time(now)?;
            if self.ready_at.is_some_and(|at| now >= at) {
                return Err(CallerMmsReportChangeError::WindowDue);
            }
        }
        let ready_at = if source.count() == 0 {
            self.ready_at
        } else {
            Some(self.ready_at.map_or_else(
                || {
                    now.checked_add(self.buffer_time)
                        .ok_or(CallerMmsReportChangeError::TimeOverflow)
                },
                Ok,
            )?)
        };
        let mut previous = None;
        for n in 0..source.count() {
            let update = source.update(n);
            let slot = self
                .slots
                .get(update.index)
                .ok_or(CallerMmsReportChangeError::Mapping)?;
            if previous.is_some_and(|old| update.index <= old)
                || update.reference != slot.reference
                || update.reason == 0
                || update.reason & !0x70 != 0
            {
                return Err(CallerMmsReportChangeError::Mapping);
            }
            if slot.bytes.len() < update.bytes.len() {
                return Err(CallerMmsReportChangeError::Storage);
            }
            decode_data_borrowed_with_limits(update.bytes, self.data)
                .map_err(|e| CallerMmsReportChangeError::Codec(e.into()))?;
            previous = Some(update.index);
        }
        Ok(PreparedChanges {
            provenance,
            buffer: self,
            source,
            ready_at,
            now,
        })
    }
    fn validate_plans(
        &self,
        plans: &[CallerMmsBufferedReportPlan<'_>],
    ) -> Result<(), CallerMmsReportChangeError> {
        let first = plans.first().ok_or(CallerMmsReportChangeError::Plan)?;
        let mut expected = 0;
        for (index, plan) in plans.iter().enumerate() {
            if plan.header.member_count != self.slots.len()
                || plan.first_member != expected
                || plan.end_member > self.slots.len()
                || plan.end_member <= expected
                || plan.not_before != first.not_before
                || plan.deadline != first.deadline
            {
                return Err(CallerMmsReportChangeError::Plan);
            }
            validate_segment_header(first.header, plan.header, index, plans.len())
                .map_err(|_| CallerMmsReportChangeError::Plan)?;
            if !self.slots[plan.first_member..plan.end_member]
                .iter()
                .any(|s| s.length != 0)
            {
                return Err(CallerMmsReportChangeError::Plan);
            }
            expected = plan.end_member;
        }
        if expected != self.slots.len() {
            return Err(CallerMmsReportChangeError::Plan);
        }
        Ok(())
    }
    pub(super) fn publish(
        &mut self,
        publication: CallerMmsBufferedPublication<'_, '_, '_, '_, '_>,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsReportChangeError> {
        let CallerMmsBufferedPublication {
            outbox,
            plans,
            encoding,
            packets,
            inclusion,
            lengths,
            now,
        } = publication;
        if self.pending == 0 {
            return Ok(None);
        }
        self.validate_time(now)?;
        if self.ready_at.is_none_or(|at| now < at) {
            return Err(CallerMmsReportChangeError::NotReady);
        }
        self.validate_plans(plans)?;
        if packets.len() < plans.len() {
            return Err(CallerMmsReportChangeError::Storage);
        }
        for (plan, packet) in plans.iter().zip(packets.iter_mut()) {
            packet
                .stage(|bytes| {
                    encode_generated_report_into(
                        plan.header,
                        &Members {
                            slots: &self.slots[plan.first_member..plan.end_member],
                            start: plan.first_member,
                            data: self.data,
                        },
                        inclusion,
                        encoding,
                        bytes,
                    )
                })
                .map_err(CallerMmsReportChangeError::Codec)?;
        }
        let receipt = outbox
            .enqueue_source(&Packets { plans, packets }, &mut [], lengths, now)
            .map_err(CallerMmsReportChangeError::Reports)?;
        self.clear(now).expect("validated monotonic buffer commit");
        Ok(Some(receipt))
    }
    pub(super) fn prepare_history<'turn, 'history_slots, 'history_memory, 'packet>(
        &self,
        history: &'turn mut crate::server::CallerBrcbReportRuntime<'history_slots, 'history_memory>,
        header: CallerIedReportHeader<'_>,
        time: [u8; 6],
        inclusion: &mut [u8],
        packet: &'packet mut [u8],
    ) -> Result<
        crate::server::brcb_history::PreparedAppend<
            'turn,
            'history_slots,
            'history_memory,
            'packet,
        >,
        crate::server::CallerBrcbHistoryError,
    > {
        history.prepare_append_generated(
            header,
            time,
            &Members {
                slots: self.slots,
                start: 0,
                data: self.data,
            },
            inclusion,
            self.provenance,
            packet,
        )
    }
    pub(super) fn capture_history(
        &self,
        history: &mut crate::server::CallerBrcbReportRuntime<'_, '_>,
        header: CallerIedReportHeader<'_>,
        time: [u8; 6],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], crate::server::CallerBrcbHistoryError> {
        history.append_generated_provenanced(
            header,
            time,
            &Members {
                slots: self.slots,
                start: 0,
                data: self.data,
            },
            inclusion,
            self.provenance,
        )
    }
}
pub(super) struct ChangeUpdate<'a> {
    pub index: usize,
    pub reference: Option<&'a str>,
    pub reason: u8,
    pub bytes: &'a [u8],
}
pub(super) trait ChangeSource {
    fn count(&self) -> usize;
    fn update(&self, n: usize) -> ChangeUpdate<'_>;
}
pub(super) struct PreparedChanges<'buffer, 'source, 'slots, 'name, 'memory> {
    provenance: Option<super::CallerMmsReportProvenance>,
    buffer: &'buffer mut CallerMmsReportChangeBuffer<'slots, 'name, 'memory>,
    source: &'source dyn ChangeSource,
    ready_at: Option<u64>,
    now: u64,
}
impl PreparedChanges<'_, '_, '_, '_, '_> {
    pub(super) fn commit(self) {
        if self.source.count() == 0 {
            return;
        }
        for n in 0..self.source.count() {
            let update = self.source.update(n);
            let slot = &mut self.buffer.slots[update.index];
            if slot.length == 0 {
                self.buffer.pending += 1;
            }
            slot.bytes[..update.bytes.len()].copy_from_slice(update.bytes);
            slot.length = update.bytes.len();
            slot.reason |= update.reason;
        }
        self.buffer.ready_at = self.ready_at;
        self.buffer.last_now = Some(self.now);
        self.buffer.provenance = self.provenance;
    }
}
#[derive(Debug)]
struct Members<'a, 'name, 'memory> {
    slots: &'a [CallerMmsReportChangeSlot<'name, 'memory>],
    start: usize,
    data: DataLimits,
}
impl<'name, 'memory> Members<'_, 'name, 'memory> {
    fn slot(&self, n: usize) -> (usize, &CallerMmsReportChangeSlot<'name, 'memory>) {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.length != 0)
            .nth(n)
            .expect("validated dirty member position")
    }
}
impl GeneratedReportMembers for Members<'_, '_, '_> {
    fn count(&self) -> usize {
        self.slots.iter().filter(|s| s.length != 0).count()
    }
    fn index(&self, n: usize) -> usize {
        self.start + self.slot(n).0
    }
    fn reference(&self, n: usize) -> Option<&str> {
        self.slot(n).1.reference
    }
    fn reason(&self, n: usize) -> Option<&u8> {
        Some(&self.slot(n).1.reason)
    }
    fn value(&self, n: usize) -> BorrowedAccessResult<'_> {
        let slot = self.slot(n).1;
        BorrowedAccessResult::Success(
            decode_data_borrowed_with_limits(&slot.bytes[..slot.length], self.data)
                .expect("validated retained change"),
        )
    }
}
struct Packets<'a, 'memory> {
    plans: &'a [CallerMmsBufferedReportPlan<'a>],
    packets: &'a [CallerMmsWriteBuffer<'memory>],
}
impl ReportBatchSource for Packets<'_, '_> {
    fn count(&self) -> usize {
        self.plans.len()
    }
    fn entry(&self, n: usize) -> CallerReportOutboxEntry<'_> {
        CallerReportOutboxEntry {
            payload: CallerReportOutboxPayload::Encoded {
                bytes: self.packets[n]
                    .prepared()
                    .expect("fully staged buffered report"),
                class: self.plans[n].header.class,
            },
            not_before: self.plans[n].not_before,
            deadline: self.plans[n].deadline,
        }
    }
}
