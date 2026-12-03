//! Fixed caller-owned logical BRCB records; delivery never rereads the process model.
use super::CallerMmsReportAssociation;
mod append;
pub(in crate::server) use append::PreparedAppend;
mod control;
mod relocation;
mod scheduling;
use crate::{
    caller_ied::report::{
        CallerIedReport, CallerIedReportEncodeLimits, CallerIedReportHeader, CallerReportMember,
        ReportClass,
        encode::{GeneratedReportMembers, encode_generated_report_into, generated_report_size},
        encode_ied_report_into, ied_report_size,
    },
    variable_access::{
        VariableAccessError, information_report::decode_information_report_borrowed,
    },
};
pub(crate) use control::{BufferedAccess, Control as BufferedControl};
pub use control::{CallerBrcbPrincipal, CallerBrcbReportRuntime};
pub use relocation::CallerBrcbHistoryRelocationError;
pub use scheduling::*;

/// One buffer for a complete logical report, independent of negotiated wire segmentation.
pub struct CallerBrcbHistorySlot<'a> {
    bytes: &'a mut [u8],
    length: usize,
    serial: u64,
    time: [u8; 6],
    provenance: Option<super::CallerMmsReportProvenance>,
}

impl core::fmt::Debug for CallerBrcbHistorySlot<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerBrcbHistorySlot")
            .field("length", &self.length)
            .field("capacity", &self.bytes.len())
            .finish_non_exhaustive()
    }
}
impl<'a> CallerBrcbHistorySlot<'a> {
    /// Attach empty caller bytes; their contents are not cleared.
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self {
            bytes,
            length: 0,
            serial: 0,
            time: [0; 6],
            provenance: None,
        }
    }
}
/// Copied original logical-record metadata; never a current-source authorization token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerBrcbHistoryRecordInfo {
    /// Original unique opaque entry identity.
    pub entry_id: [u8; 8],
    /// Original event time; replay never substitutes the current clock.
    pub time: [u8; 6],
    /// Complete retained logical report size, independent of wire segmentation.
    pub encoded_bytes: usize,
    /// Exact validated source at capture, or None for a legacy/unqualified append.
    pub provenance: Option<super::CallerMmsReportProvenance>,
}
/// Explicit bounded-history refusal; no allocation or I/O occurs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerBrcbHistoryError {
    /// Qualified and legacy/different-source logical records cannot share retained history.
    Provenance,
    /// Wrong stable principal, connection generation or control state.
    Owner,
    /// Regressing monotonic time or reservation deadline overflow.
    Clock,
    /// Empty storage, reused slots or invalid identity seed.
    Storage,
    /// Missing/evicted opaque resume identity.
    EntryId,
    /// Counter/identity exhaustion; identities never wrap or get reused.
    Exhausted,
    /// A receipt belongs to another cursor/generation or its record was evicted.
    Stale,
    /// Caller member scratch is insufficient, or a logical record is malformed.
    Members,
    /// No member fits the complete negotiated response budget.
    Capacity,
    /// Shared producer/codec refusal.
    Codec(VariableAccessError),
}
impl From<VariableAccessError> for CallerBrcbHistoryError {
    fn from(error: VariableAccessError) -> Self {
        Self::Codec(error)
    }
}
impl core::fmt::Display for CallerBrcbHistoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BRCB history: {self:?}")
    }
}
impl core::error::Error for CallerBrcbHistoryError {}

/// Connection-qualified next delivery, kept separately from retained device records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerBrcbHistoryCursor {
    association: CallerMmsReportAssociation,
    next: u64,
    member: usize,
    subsequence: u16,
    sequence: u16,
    overflow: bool,
}
/// Immutable local admission receipt. Commit only after the original transport accepts bytes.
#[derive(Clone, Copy, Debug)]
pub struct CallerBrcbHistoryDelivery {
    enable_generation: Option<u64>,
    before: CallerBrcbHistoryCursor,
    after: CallerBrcbHistoryCursor,
    serial: u64,
    /// Complete encoded MMS InformationReport size.
    pub length: usize,
    /// Original opaque logical entry identity; common to every segment.
    pub entry_id: [u8; 8],
    /// Original event time, never inferred from reconnection time.
    pub time: [u8; 6],
    /// True when another segment belongs to the same logical report.
    pub more_segments: bool,
}
/// Volatile device history with whole-record oldest eviction and monotonic opaque identities.
/// The application owns authorization/reservations and must retain this object across sockets.
/// Local delivery admission is not a remote ACK. An explicit EntryID enables replay after loss.
pub struct CallerBrcbHistory<'slots, 'memory> {
    slots: &'slots mut [CallerBrcbHistorySlot<'memory>],
    head: usize,
    count: usize,
    next: u64,
    epoch_start: u64,
    loss: u64,
    purged_loss: u64,
    limits: CallerIedReportEncodeLimits,
}

impl core::fmt::Debug for CallerBrcbHistory<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerBrcbHistory")
            .field("count", &self.count)
            .field("capacity", &self.slots.len())
            .field("loss", &self.loss)
            .finish_non_exhaustive()
    }
}
impl<'slots, 'memory> CallerBrcbHistory<'slots, 'memory> {
    /// Attach fresh slots. Persist the identity seed separately if history must survive reboot.
    /// # Errors
    /// No slots, nonempty slots or zero/exhausted seed. Refusal preserves caller storage.
    pub fn new(
        slots: &'slots mut [CallerBrcbHistorySlot<'memory>],
        seed: u64,
        limits: CallerIedReportEncodeLimits,
    ) -> Result<Self, CallerBrcbHistoryError> {
        if slots.is_empty() || seed == 0 || seed == u64::MAX || slots.iter().any(|s| s.length != 0)
        {
            return Err(CallerBrcbHistoryError::Storage);
        }
        Ok(Self {
            slots,
            head: 0,
            count: 0,
            next: seed,
            epoch_start: seed,
            loss: 0,
            purged_loss: 0,
            limits,
        })
    }
    /// Retained complete logical reports, including reports already locally sent.
    pub const fn len(&self) -> usize {
        self.count
    }
    /// Whether no logical report is retained.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Inspect an original retained record, oldest first, without decoding or model access.
    /// None denotes a missing/evicted chronological position. Source proof is captured once
    /// with the record and survives publication, replay and lossless storage relocation.
    pub fn retained_record_info(&self, index: usize) -> Option<CallerBrcbHistoryRecordInfo> {
        if index >= self.count {
            return None;
        }
        let record = self.at(index);
        Some(CallerBrcbHistoryRecordInfo {
            entry_id: record.serial.to_be_bytes(),
            time: record.time,
            encoded_bytes: record.length,
            provenance: record.provenance,
        })
    }
    pub(super) fn epoch_record(&self) -> Option<&CallerBrcbHistorySlot<'memory>> {
        if self.count == 0 {
            return None;
        }
        let last = self.at(self.count - 1);
        (last.serial >= self.epoch_start).then_some(last)
    }
    pub(super) fn begin_epoch(&mut self) {
        self.epoch_start = self.next;
    }
    /// Whole logical records evicted by capacity, excluding explicit administrative purge.
    pub const fn lost(&self) -> u64 {
        self.loss
    }
    /// Next unique identity, for shared producer headers before atomic publication.
    pub fn next_entry_id(&self) -> [u8; 8] {
        self.next.to_be_bytes()
    }
    fn at(&self, position: usize) -> &CallerBrcbHistorySlot<'memory> {
        &self.slots[(self.head + position) % self.slots.len()]
    }
    fn find(&self, serial: u64) -> Option<&CallerBrcbHistorySlot<'memory>> {
        (0..self.count)
            .map(|i| self.at(i))
            .find(|s| s.serial == serial)
    }
    /// Copy a complete snapshot/cause through the original report encoder. Reports may be
    /// captured while no association exists. Failed sizing/validation never evicts old data.
    /// Caller headers describe logical reports, without a preexisting segmentation contract.
    /// # Errors
    /// Wrong class/segmentation, invalid time/member/header, exhausted identities or short slot.
    pub fn append(
        &mut self,
        header: CallerIedReportHeader<'_>,
        time: &[u8; 6],
        members: &[CallerReportMember<'_>],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], CallerBrcbHistoryError> {
        self.append_generated(header, *time, &SliceMembers(members), inclusion)
    }
    pub(in crate::server) fn append_generated(
        &mut self,
        header: CallerIedReportHeader<'_>,
        time: [u8; 6],
        members: &dyn GeneratedReportMembers,
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], CallerBrcbHistoryError> {
        self.append_generated_provenanced(header, time, members, inclusion, None)
    }
    pub(in crate::server) fn append_generated_provenanced(
        &mut self,
        header: CallerIedReportHeader<'_>,
        time: [u8; 6],
        members: &dyn GeneratedReportMembers,
        inclusion: &mut [u8],
        provenance: Option<super::CallerMmsReportProvenance>,
    ) -> Result<[u8; 8], CallerBrcbHistoryError> {
        let plan = self.plan_append(header, time, members, inclusion)?;
        let length = append::encode_plan(
            plan,
            header,
            members,
            inclusion,
            self.limits,
            self.slots[plan.index].bytes,
        )?;
        self.finish_append(plan, length, provenance);
        Ok(plan.serial.to_be_bytes())
    }
    /// Begin delivery at oldest retained data (None/zero), or strictly after an exact retained
    /// EntryID. Reconnection gets a fresh sequence and association generation, never old receipts.
    /// # Errors
    /// Unknown/evicted nonzero EntryID. Refusal does not silently select a different position.
    pub fn cursor(
        &self,
        association: CallerMmsReportAssociation,
        after: Option<[u8; 8]>,
    ) -> Result<CallerBrcbHistoryCursor, CallerBrcbHistoryError> {
        let next = match after.map(u64::from_be_bytes).filter(|id| *id != 0) {
            Some(id) => {
                self.find(id).ok_or(CallerBrcbHistoryError::EntryId)?;
                id.checked_add(1).ok_or(CallerBrcbHistoryError::Exhausted)?
            }
            None => {
                if self.count == 0 {
                    self.next
                } else {
                    self.at(0).serial
                }
            }
        };
        Ok(CallerBrcbHistoryCursor {
            association,
            next,
            member: 0,
            subsequence: 0,
            sequence: 0,
            overflow: after.is_none_or(|id| id == [0; 8]) && self.loss != self.purged_loss,
        })
    }
    /// Encode one immutable next segment using copied history values. All members are checked
    /// against the negotiated budget before the first segment is emitted. Retrying a refused
    /// local admission keeps the cursor and original event unchanged.
    /// # Errors
    /// Bad member workspace, malformed record, unsendable member or insufficient output.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep complete logical preflight, segmentation and immutable admission receipt in one transaction"
    )]
    pub fn prepare_delivery<'a>(
        &'a self,
        cursor: &CallerBrcbHistoryCursor,
        options: [u8; 2],
        members: &mut [CallerReportMember<'a>],
        inclusion: &mut [u8],
        limits: CallerIedReportEncodeLimits,
        output: &mut [u8],
    ) -> Result<Option<CallerBrcbHistoryDelivery>, CallerBrcbHistoryError> {
        let first = if self.count == 0 {
            return Ok(None);
        } else {
            self.at(0).serial
        };
        let serial = cursor.next.max(first);
        let Some(slot) = self.find(serial) else {
            return Ok(None);
        };
        let envelope =
            decode_information_report_borrowed(&slot.bytes[..slot.length], self.limits.report)?;
        let report =
            CallerIedReport::decode(envelope, ReportClass::Buffered, self.limits.maximum_members)
                .map_err(|_| CallerBrcbHistoryError::Members)?;
        let count = report.members().len();
        if members.len() < count {
            return Err(CallerBrcbHistoryError::Members);
        }
        for (target, value) in members.iter_mut().zip(report.members()) {
            *target = value;
        }
        let members = &members[..count];
        let entry = serial.to_be_bytes();
        let mut header = CallerIedReportHeader {
            report_id: report.report_id,
            class: ReportClass::Buffered,
            options,
            sequence: Some(cursor.sequence),
            timestamp: Some(&slot.time),
            data_set: report.data_set,
            buffer_overflow: Some(cursor.overflow || cursor.next < serial),
            entry_id: Some(&entry),
            configuration_revision: report.configuration_revision,
            subsequence: (options[1] & 0x40 != 0).then_some(0),
            more_segments: false,
            member_count: report.member_count,
        };
        let capacity = output.len().min(limits.report.max_pdu_size);
        let start = if serial == cursor.next {
            cursor.member
        } else {
            0
        };
        if start >= count || count > usize::from(u16::MAX) {
            return Err(CallerBrcbHistoryError::Members);
        }
        let full = ied_report_size(header, members, inclusion, self.limits)?;
        let segmented = full > capacity || start != 0;
        let mut end = count;
        if segmented {
            header.options[1] |= 0x40;
            header.subsequence = Some(u16::MAX);
            header.more_segments = true;
            // Validate the whole logical report before emitting any first fragment.
            for value in members {
                if ied_report_size(header, core::slice::from_ref(value), inclusion, self.limits)?
                    > capacity
                {
                    return Err(CallerBrcbHistoryError::Capacity);
                }
            }
            header.subsequence = Some(if serial == cursor.next {
                cursor.subsequence
            } else {
                0
            });
            end = start + 1;
            while end < count
                && ied_report_size(header, &members[start..=end], inclusion, self.limits)?
                    <= capacity
            {
                end += 1;
            }
            header.more_segments = end < count;
        }
        let length =
            encode_ied_report_into(header, &members[start..end], inclusion, limits, output)?;
        let mut after = *cursor;
        if end < count {
            after.overflow = header.buffer_overflow.unwrap_or(false);
            after.next = serial;
            after.member = end;
            after.subsequence = header
                .subsequence
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(CallerBrcbHistoryError::Exhausted)?;
        } else {
            after.next = serial
                .checked_add(1)
                .ok_or(CallerBrcbHistoryError::Exhausted)?;
            after.member = 0;
            after.subsequence = 0;
            after.sequence = after.sequence.wrapping_add(1);
            after.overflow = false;
        }
        Ok(Some(CallerBrcbHistoryDelivery {
            enable_generation: None,
            before: *cursor,
            after,
            serial,
            length,
            entry_id: entry,
            time: slot.time,
            more_segments: header.more_segments,
        }))
    }
    /// Advance only this connection's cursor after successful local admission. New history
    /// appended meanwhile survives; eviction/purge or another delivery invalidates stale receipts.
    /// # Errors
    /// Receipt/cursor mismatch, changed loss generation or evicted original record.
    pub fn commit_delivery(
        &self,
        cursor: &mut CallerBrcbHistoryCursor,
        receipt: CallerBrcbHistoryDelivery,
    ) -> Result<(), CallerBrcbHistoryError> {
        self.commit_segment(cursor, receipt).map(|_| ())
    }
    fn commit_segment(
        &self,
        cursor: &mut CallerBrcbHistoryCursor,
        receipt: CallerBrcbHistoryDelivery,
    ) -> Result<Option<&CallerBrcbHistorySlot<'memory>>, CallerBrcbHistoryError> {
        if *cursor != receipt.before {
            return Err(CallerBrcbHistoryError::Stale);
        }
        let slot = self
            .find(receipt.serial)
            .ok_or(CallerBrcbHistoryError::Stale)?;
        *cursor = receipt.after;
        Ok((cursor.member == 0).then_some(slot))
    }
    /// Explicit authorized administrative purge; caller must gate enabled/in-flight delivery.
    /// Unique identities continue and all old receipts/resume IDs become invalid.
    pub fn purge(&mut self) {
        for slot in self.slots.iter_mut() {
            slot.length = 0;
            slot.provenance = None;
        }
        self.head = 0;
        self.count = 0;
        self.epoch_start = self.next;
        self.purged_loss = self.loss;
    }
}
#[derive(Debug)]
struct SliceMembers<'slice, 'value>(&'slice [CallerReportMember<'value>]);
impl GeneratedReportMembers for SliceMembers<'_, '_> {
    fn count(&self) -> usize {
        self.0.len()
    }
    fn index(&self, n: usize) -> usize {
        self.0[n].index
    }
    fn reference(&self, n: usize) -> Option<&str> {
        self.0[n].reference
    }
    fn value(&self, n: usize) -> crate::variable_access::BorrowedAccessResult<'_> {
        self.0[n].value
    }
    fn reason(&self, n: usize) -> Option<&u8> {
        self.0[n].reason.as_ref()
    }
}
