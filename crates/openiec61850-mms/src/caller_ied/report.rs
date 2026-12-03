//! Shared IEC report-segment interpretation without temporary member arrays.
//! The MMS envelope and recursive Data must first pass InformationReport codec quotas.
pub(crate) mod encode;
pub(crate) mod outbox;
use crate::{
    BitString,
    data::BorrowedData,
    variable_access::{
        BorrowedAccessResult, BorrowedAccessResultIter, BorrowedVariableAccess, ObjectName,
        information_report::BorrowedInformationReport,
    },
};
use core::{error::Error, fmt, iter::FusedIterator};
pub use encode::{
    CallerIedReportEncodeLimits, CallerIedReportHeader, encode_ied_report_into, ied_report_size,
};
pub use outbox::{
    CallerReportOutbox, CallerReportOutboxBatch, CallerReportOutboxDelivery,
    CallerReportOutboxEntry, CallerReportOutboxError, CallerReportOutboxHead,
    CallerReportOutboxLimits, CallerReportOutboxPayload, CallerReportOutboxSchedule,
    CallerReportOutboxScheduleError, CallerReportOutboxScheduler, CallerReportOutboxSendError,
    CallerReportOutboxSlot, CallerReportOutboxToken,
};
mod assembly;
mod deadline;
mod queue;
mod router;
pub use router::{CallerReportRoute, CallerReportRouter, report_routing_id};
mod stream;
pub use queue::{CallerReportQueue, CallerReportQueueSlot};
pub use stream::{CallerReportBinding, CallerReportDelivery, CallerReportStream};
pub(crate) mod continuity;
pub use assembly::{
    CallerReportAssembler, CallerReportAssemblyLimits, CallerReportAssemblyState,
    CallerReportAssemblyUsage, CallerReportMemberSlot, CallerReportSegmentSlot,
    CallerReportSnapshot, CallerReportSnapshotMembers,
};
pub use continuity::{CallerReportTracker, ReportContinuity};

/// Sequence width supplied by the configured RCB; never inferred from a received number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportClass {
    /// Eight-bit sequence.
    Unbuffered,
    /// Sixteen-bit sequence.
    Buffered,
}
/// Invalid IEC report mapping, resource bound or segment continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportError {
    /// Wrong envelope, field type, width, padding or count.
    Malformed,
    /// Configured resource bound exceeded.
    Limit,
    /// Segment metadata/order/member overlap requires explicit resynchronization.
    Discontinuity,
}
impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IEC report: {self:?}")
    }
}
impl Error for ReportError {}
struct Fields<'a>(BorrowedAccessResultIter<'a>);
pub(crate) fn valid_report_text(value: &[u8]) -> bool {
    value.len() <= 129 && value.iter().all(|c| (0x20..=0x7e).contains(c))
}
impl<'a> Fields<'a> {
    fn data(&mut self) -> Result<BorrowedData<'a>, ReportError> {
        match self.0.next() {
            Some(BorrowedAccessResult::Success(value)) => Ok(value),
            _ => Err(ReportError::Malformed),
        }
    }
    fn text(&mut self) -> Result<&'a str, ReportError> {
        match self.data()? {
            BorrowedData::VisibleString(value) if valid_report_text(value) => {
                core::str::from_utf8(value).map_err(|_| ReportError::Malformed)
            }
            _ => Err(ReportError::Malformed),
        }
    }
    fn unsigned(&mut self, max: u64) -> Result<u64, ReportError> {
        match self.data()? {
            BorrowedData::Unsigned(value) if value <= max => Ok(value),
            _ => Err(ReportError::Malformed),
        }
    }
    fn boolean(&mut self) -> Result<bool, ReportError> {
        match self.data()? {
            BorrowedData::Boolean(value) => Ok(value),
            _ => Err(ReportError::Malformed),
        }
    }
    fn bits(&mut self) -> Result<BitString<'a>, ReportError> {
        match self.data()? {
            BorrowedData::BitString(value) => Ok(value),
            _ => Err(ReportError::Malformed),
        }
    }
}
/// One included member borrowing original immutable report storage.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CallerReportMember<'a> {
    /// Exact data-set member position from the inclusion bitmap.
    pub index: usize,
    /// Optional wire reference; no model identity is inferred.
    pub reference: Option<&'a str>,
    /// Value or data-access failure.
    pub value: BorrowedAccessResult<'a>,
    /// Six MSB-first reason bits, with reserved/unused bits zero.
    pub reason: Option<u8>,
}

impl fmt::Debug for CallerReportMember<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerReportMember")
            .field("index", &self.index)
            .field("reason", &self.reason)
            .field(
                "access_error",
                &match self.value {
                    BorrowedAccessResult::Failure(code) => Some(code),
                    BorrowedAccessResult::Success(_) => None,
                },
            )
            .finish_non_exhaustive()
    }
}
/// One complete validated IEC report segment, borrowing the original MMS result storage.
/// This view does not reassemble segments or establish stream continuity by itself.
#[derive(Clone)]
pub struct CallerIedReport<'a> {
    /// RptID.
    pub report_id: &'a str,
    /// Configured RCB class.
    pub class: ReportClass,
    /// Optional configured-width sequence.
    pub sequence: Option<u16>,
    /// Optional six-octet binary entry timestamp.
    pub timestamp: Option<[u8; 6]>,
    /// Optional wire data-set reference.
    pub data_set: Option<&'a str>,
    /// Optional buffer overflow indication.
    pub buffer_overflow: Option<bool>,
    /// Optional eight-octet buffered entry ID.
    pub entry_id: Option<[u8; 8]>,
    /// Optional configuration revision.
    pub configuration_revision: Option<u32>,
    /// Optional segment number.
    pub subsequence: Option<u16>,
    /// Whether more segments are expected.
    pub more_segments: bool,
    /// Complete data-set size represented by inclusion bits, not just included members.
    pub member_count: usize,
    options: [u8; 2],
    members: CallerReportMembers<'a>,
}

impl fmt::Debug for CallerIedReport<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerIedReport")
            .field("class", &self.class)
            .field("sequence", &self.sequence)
            .field("buffer_overflow", &self.buffer_overflow)
            .field("configuration_revision", &self.configuration_revision)
            .field("subsequence", &self.subsequence)
            .field("more_segments", &self.more_segments)
            .field("member_count", &self.member_count)
            .field("included_count", &self.members.len())
            .finish_non_exhaustive()
    }
}
impl<'a> CallerIedReport<'a> {
    /// Interpret a validated MMS envelope using explicit RCB class and data-set-size bound.
    /// All fields/counts/reasons are checked before any view is returned. No caller output,
    /// operation registry or partial member array is modified. Caller-array input still needs
    /// the MMS codec's recursive Data validation before this semantic interpretation.
    /// # Errors
    /// Invalid RPT envelope, IEC field types/options/padding/counts or data-set-size quota.
    #[allow(
        clippy::too_many_lines,
        reason = "Check conditional IEC fields in their original wire order before publishing a complete segment"
    )]
    pub fn decode(
        report: BorrowedInformationReport<'a>,
        class: ReportClass,
        max_members: usize,
    ) -> Result<Self, ReportError> {
        if report.variables
            != BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT"))
        {
            return Err(ReportError::Malformed);
        }
        let mut fields = Fields(report.results.iter());
        let report_id = fields.text()?;
        let options = fields.bits()?;
        if options.unused_bits != 6
            || options.bytes.len() != 2
            || options.bytes[0] & 0x80 != 0
            || options.bytes[1] & 0x3f != 0
        {
            return Err(ReportError::Malformed);
        }
        let options = [options.bytes[0], options.bytes[1]];
        let enabled = |bit: usize| options[bit / 8] & (0x80 >> (bit % 8)) != 0;
        let sequence = if enabled(1) {
            Some(
                u16::try_from(fields.unsigned(if class == ReportClass::Buffered {
                    65535
                } else {
                    255
                })?)
                .map_err(|_| ReportError::Malformed)?,
            )
        } else {
            None
        };
        let timestamp = if enabled(2) {
            match fields.data()? {
                BorrowedData::BinaryTime(value) => {
                    Some(value.try_into().map_err(|_| ReportError::Malformed)?)
                }
                _ => return Err(ReportError::Malformed),
            }
        } else {
            None
        };
        let data_set = if enabled(4) {
            Some(fields.text()?)
        } else {
            None
        };
        let buffer_overflow = if enabled(6) {
            Some(fields.boolean()?)
        } else {
            None
        };
        let entry_id = if enabled(7) {
            match fields.data()? {
                BorrowedData::OctetString(value) => {
                    Some(value.try_into().map_err(|_| ReportError::Malformed)?)
                }
                _ => return Err(ReportError::Malformed),
            }
        } else {
            None
        };
        let configuration_revision = if enabled(8) {
            Some(
                u32::try_from(fields.unsigned(u64::from(u32::MAX))?)
                    .map_err(|_| ReportError::Malformed)?,
            )
        } else {
            None
        };
        let subsequence = if enabled(9) {
            Some(u16::try_from(fields.unsigned(65535)?).map_err(|_| ReportError::Malformed)?)
        } else {
            None
        };
        let more_segments = enabled(9) && fields.boolean()?;
        let inclusion = fields.bits()?;
        if inclusion.unused_bits > 7
            || (inclusion.bytes.is_empty() && inclusion.unused_bits != 0)
            || inclusion
                .bytes
                .last()
                .is_some_and(|byte| byte & ((1u8 << inclusion.unused_bits) - 1) != 0)
        {
            return Err(ReportError::Malformed);
        }
        let member_count = inclusion
            .bytes
            .len()
            .checked_mul(8)
            .and_then(|n| n.checked_sub(usize::from(inclusion.unused_bits)))
            .ok_or(ReportError::Malformed)?;
        if member_count > max_members {
            return Err(ReportError::Limit);
        }
        let count = inclusion
            .bytes
            .iter()
            .try_fold(0usize, |n, b| n.checked_add(b.count_ones() as usize))
            .ok_or(ReportError::Limit)?;
        let references = enabled(5).then(|| fields.0.clone());
        if enabled(5) {
            for _ in 0..count {
                fields.text()?;
            }
        }
        let values = fields.0.clone();
        for _ in 0..count {
            fields.0.next().ok_or(ReportError::Malformed)?;
        }
        let reasons = enabled(3).then(|| fields.0.clone());
        if enabled(3) {
            for _ in 0..count {
                let bits = fields.bits()?;
                if bits.unused_bits != 2 || bits.bytes.len() != 1 || bits.bytes[0] & 0x83 != 0 {
                    return Err(ReportError::Malformed);
                }
            }
        }
        if fields.0.next().is_some() {
            return Err(ReportError::Malformed);
        }
        Ok(Self {
            report_id,
            class,
            sequence,
            timestamp,
            data_set,
            buffer_overflow,
            entry_id,
            configuration_revision,
            subsequence,
            more_segments,
            member_count,
            options,
            members: CallerReportMembers {
                inclusion,
                references,
                values,
                reasons,
                index: 0,
                remaining: count,
                member_count,
            },
        })
    }
    /// Exact validated OptFlds octets, for explicit stream metadata checks.
    pub const fn options(&self) -> [u8; 2] {
        self.options
    }
    /// Repeatable exact-size iteration in data-set order; no member storage is allocated.
    pub fn members(&self) -> CallerReportMembers<'a> {
        self.members.clone()
    }
    /// True only when a reason explicitly marks GI; an RCB write acknowledgement is insufficient.
    pub fn contains_general_interrogation(&self) -> bool {
        self.members()
            .any(|m| m.reason.is_some_and(|r| r & 0x04 != 0))
    }
}
/// Cloneable, exact-size, fused iterator over a completely validated segment.
#[derive(Clone)]
pub struct CallerReportMembers<'a> {
    inclusion: BitString<'a>,
    references: Option<BorrowedAccessResultIter<'a>>,
    values: BorrowedAccessResultIter<'a>,
    reasons: Option<BorrowedAccessResultIter<'a>>,
    index: usize,
    remaining: usize,
    member_count: usize,
}

impl fmt::Debug for CallerReportMembers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerReportMembers")
            .field("remaining", &self.remaining)
            .field("member_count", &self.member_count)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for CallerReportMembers<'a> {
    type Item = CallerReportMember<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let index = (self.index..self.member_count)
            .find(|i| self.inclusion.bytes[i / 8] & (0x80 >> (i % 8)) != 0)?;
        self.index = index + 1;
        self.remaining -= 1;
        let reference = match self.references.as_mut().and_then(Iterator::next) {
            Some(BorrowedAccessResult::Success(BorrowedData::VisibleString(value))) => {
                core::str::from_utf8(value).ok()
            }
            _ => None,
        };
        let value = self.values.next()?;
        let reason = match self.reasons.as_mut().and_then(Iterator::next) {
            Some(BorrowedAccessResult::Success(BorrowedData::BitString(value))) => {
                value.bytes.first().copied()
            }
            _ => None,
        };
        Some(CallerReportMember {
            index,
            reference,
            value,
            reason,
        })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for CallerReportMembers<'_> {}
impl FusedIterator for CallerReportMembers<'_> {}
