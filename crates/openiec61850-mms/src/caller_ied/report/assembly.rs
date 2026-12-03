//! Independent retained segment buffers and whole-report publication.
use super::{CallerIedReport, CallerReportMember, ReportClass, ReportError};
use crate::variable_access::{
    VariableAccessError,
    information_report::{
        BorrowedInformationReport, InformationReportLimits, decode_information_report_borrowed,
    },
};
use core::iter::FusedIterator;

/// Independent storage for one complete validated MMS InformationReport PDU.
pub struct CallerReportSegmentSlot<'memory> {
    bytes: &'memory mut [u8],
    length: usize,
}
impl<'m> CallerReportSegmentSlot<'m> {
    /// Fresh logical storage; existing application bytes are not cleared.
    pub const fn new(bytes: &'m mut [u8]) -> Self {
        Self { bytes, length: 0 }
    }
    /// Whole-PDU capacity.
    pub const fn capacity(&self) -> usize {
        self.bytes.len()
    }
    /// Explicitly release the logical prefix for reuse after dropping an assembler; bytes remain.
    pub fn clear(&mut self) {
        self.length = 0;
    }
    /// Reclaim caller bytes and the last logically retained prefix.
    pub fn into_storage(self) -> (&'m mut [u8], usize) {
        (self.bytes, self.length)
    }
}
/// Opaque per-data-set-position ownership table; dirty constructor contents are ignored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerReportMemberSlot {
    segment: usize,
    ordinal: usize,
}
impl CallerReportMemberSlot {
    /// Unused contents; only a successfully admitted assembly's active prefix has meaning.
    pub const EMPTY: Self = Self {
        segment: usize::MAX,
        ordinal: 0,
    };
}
/// Declared complete storage and wire/semantic quotas for one explicitly selected stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerReportAssemblyLimits {
    /// MMS envelope and recursively validated Data profile for every retained PDU.
    pub envelope: InformationReportLimits,
    /// Maximum segments; every declared segment needs an independent complete buffer.
    pub max_segments: usize,
    /// Per-segment copy cap; must cover the declared envelope PDU cap.
    pub max_segment_bytes: usize,
    /// Aggregate accepted complete-PDU bytes.
    pub max_total_bytes: usize,
    /// Maximum entire data-set size; member slots must cover this, including absent positions.
    pub max_members: usize,
}
impl Default for CallerReportAssemblyLimits {
    fn default() -> Self {
        Self {
            envelope: InformationReportLimits::default(),
            max_segments: 64,
            max_segment_bytes: 65536,
            max_total_bytes: 16 * 1024 * 1024,
            max_members: 4096,
        }
    }
}
/// Publication state. Partial member values are never exposed as a whole report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerReportAssemblyState {
    /// Ready for an explicit new stream observation.
    Empty,
    /// Valid ordered segments retained, awaiting completion.
    Partial,
    /// Entire report available until explicit reset/release.
    Complete,
}
/// Accepted storage usage; not a CPU-time or transport deadline guarantee.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallerReportAssemblyUsage {
    /// Complete copied PDUs.
    pub segments: usize,
    /// Complete copied PDU bytes, including repeated metadata.
    pub bytes: usize,
    /// Unique included members across all accepted segments.
    pub members: usize,
}
/// One caller-owned report stream's assembly, independent of receive/client lifetime.
/// No self-references, encoded member copies, allocator, callbacks or delivery queue.
/// Bind the intended RCB/association externally and reset on replacement, timeout or cancellation.
pub struct CallerReportAssembler<'slots, 'memory, 'indices> {
    segments: &'slots mut [CallerReportSegmentSlot<'memory>],
    indices: &'indices mut [CallerReportMemberSlot],
    limits: CallerReportAssemblyLimits,
    class: ReportClass,
    state: CallerReportAssemblyState,
    usage: CallerReportAssemblyUsage,
    member_count: usize,
    next: u16,
}
impl<'s, 'm, 'i> CallerReportAssembler<'s, 'm, 'i> {
    /// Require all declared storage without writes, callbacks or silent quota reduction.
    /// Only the declared prefixes are adopted; extra slots remain untouched.
    /// # Errors
    /// Zero segment/byte budgets, inconsistent PDU bounds or insufficient declared buffers/indices.
    pub fn new(
        segments: &'s mut [CallerReportSegmentSlot<'m>],
        indices: &'i mut [CallerReportMemberSlot],
        class: ReportClass,
        limits: CallerReportAssemblyLimits,
    ) -> Result<Self, ReportError> {
        if limits.max_segments == 0
            || limits.max_segment_bytes == 0
            || limits.max_total_bytes == 0
            || limits.envelope.max_pdu_size == 0
            || limits.envelope.max_pdu_size > limits.max_segment_bytes
            || segments.len() < limits.max_segments
            || indices.len() < limits.max_members
            || segments[..limits.max_segments]
                .iter()
                .any(|slot| slot.length != 0 || slot.capacity() < limits.max_segment_bytes)
        {
            return Err(ReportError::Limit);
        }
        Ok(Self {
            segments: &mut segments[..limits.max_segments],
            indices: &mut indices[..limits.max_members],
            limits,
            class,
            state: CallerReportAssemblyState::Empty,
            usage: CallerReportAssemblyUsage::default(),
            member_count: 0,
            next: 0,
        })
    }
    /// Current logical publication state.
    pub const fn state(&self) -> CallerReportAssemblyState {
        self.state
    }
    /// Accepted logical storage usage.
    pub const fn usage(&self) -> CallerReportAssemblyUsage {
        self.usage
    }
    /// Configured sequence-width class; never inferred from received packets.
    pub const fn class(&self) -> ReportClass {
        self.class
    }
    pub(super) const fn assembly_limits(&self) -> CallerReportAssemblyLimits {
        self.limits
    }
    /// Original immutable envelope quotas for IED admission.
    pub const fn envelope_limits(&self) -> InformationReportLimits {
        self.limits.envelope
    }
    /// Discard partial/completed logical results for an explicit new observation; bytes are not scrubbed.
    pub fn reset(&mut self) {
        for slot in &mut *self.segments {
            slot.length = 0;
        }
        self.state = CallerReportAssemblyState::Empty;
        self.usage = CallerReportAssemblyUsage::default();
        self.member_count = 0;
        self.next = 0;
    }
    /// Validate and copy one complete PDU; never retain receive-buffer pointers.
    /// Preflight all capacities, sequence/metadata, overlap and aggregate budgets before writes.
    /// Failure resets unfinished logical assembly without changing retained byte contents.
    /// A completed result rejects further push without losing its publication; reset explicitly.
    /// # Errors
    /// Malformed envelope/segment, quota, changed metadata, skipped/repeated sequence or overlap.
    pub fn push(&mut self, encoded: &[u8]) -> Result<CallerReportAssemblyState, ReportError> {
        if self.state == CallerReportAssemblyState::Complete {
            return Err(ReportError::Discontinuity);
        }
        let result = self.push_inner(encoded);
        if result.is_err() {
            self.reset();
        }
        result
    }
    fn push_inner(&mut self, encoded: &[u8]) -> Result<CallerReportAssemblyState, ReportError> {
        let report = decode(encoded, self.limits, self.class)?;
        let segments = self
            .usage
            .segments
            .checked_add(1)
            .filter(|n| *n <= self.limits.max_segments)
            .ok_or(ReportError::Limit)?;
        let bytes = self
            .usage
            .bytes
            .checked_add(encoded.len())
            .filter(|n| *n <= self.limits.max_total_bytes)
            .ok_or(ReportError::Limit)?;
        let members = self
            .usage
            .members
            .checked_add(report.members().len())
            .filter(|n| *n <= report.member_count)
            .ok_or(ReportError::Discontinuity)?;
        if encoded.len() > self.limits.max_segment_bytes {
            return Err(ReportError::Limit);
        }
        if report.subsequence.unwrap_or(0) != self.next {
            return Err(ReportError::Discontinuity);
        }
        let next = if report.more_segments {
            if report.sequence.is_none() || report.subsequence.is_none() {
                return Err(ReportError::Discontinuity);
            }
            self.next.checked_add(1).ok_or(ReportError::Limit)?
        } else {
            self.next
        };
        if self.state == CallerReportAssemblyState::Partial {
            let first = decode(
                &self.segments[0].bytes[..self.segments[0].length],
                self.limits,
                self.class,
            )?;
            if !same_metadata(&first, &report) {
                return Err(ReportError::Discontinuity);
            }
            if report
                .members()
                .any(|member| self.indices[member.index].segment != usize::MAX)
            {
                return Err(ReportError::Discontinuity);
            }
        }
        // Everything that can fail is checked before copying or updating ownership metadata.
        let segment = self.usage.segments;
        self.segments[segment].bytes[..encoded.len()].copy_from_slice(encoded);
        self.segments[segment].length = encoded.len();
        if self.state == CallerReportAssemblyState::Empty {
            self.indices[..report.member_count].fill(CallerReportMemberSlot::EMPTY);
        }
        for (ordinal, member) in report.members().enumerate() {
            self.indices[member.index] = CallerReportMemberSlot { segment, ordinal };
        }
        self.member_count = report.member_count;
        self.next = next;
        self.usage = CallerReportAssemblyUsage {
            segments,
            bytes,
            members,
        };
        self.state = if report.more_segments {
            CallerReportAssemblyState::Partial
        } else {
            CallerReportAssemblyState::Complete
        };
        Ok(self.state)
    }
    /// Read-only complete publication; source/client destruction and receive reuse are harmless.
    /// A snapshot borrow prevents resetting or overwriting the retained buffers.
    /// ```compile_fail
    /// use openiec61850_mms::caller_ied::report::CallerReportAssembler;
    /// fn cannot_reset(assembler: &mut CallerReportAssembler<'_, '_, '_>) {
    ///     let report = assembler.complete().unwrap();
    ///     assembler.reset();
    ///     assert!(report.contains_general_interrogation());
    /// }
    /// ```
    pub fn complete(&self) -> Option<CallerReportSnapshot<'_, 'm>> {
        (self.state == CallerReportAssemblyState::Complete).then(|| CallerReportSnapshot {
            segments: &self.segments[..self.usage.segments],
            indices: &self.indices[..self.member_count],
            limits: self.limits,
            class: self.class,
            usage: self.usage,
        })
    }
}
pub(super) fn decode(
    bytes: &[u8],
    limits: CallerReportAssemblyLimits,
    class: ReportClass,
) -> Result<CallerIedReport<'_>, ReportError> {
    CallerIedReport::decode(
        decode_envelope(bytes, limits.envelope)?,
        class,
        limits.max_members,
    )
}
pub(super) fn decode_envelope(
    bytes: &[u8],
    limits: InformationReportLimits,
) -> Result<BorrowedInformationReport<'_>, ReportError> {
    decode_information_report_borrowed(bytes, limits).map_err(|error| match error {
        VariableAccessError::ResourceLimitExceeded { .. }
        | VariableAccessError::Data(crate::data::DataError::ResourceLimitExceeded { .. }) => {
            ReportError::Limit
        }
        _ => ReportError::Malformed,
    })
}

fn same_metadata(a: &CallerIedReport<'_>, b: &CallerIedReport<'_>) -> bool {
    a.report_id == b.report_id
        && a.class == b.class
        && a.sequence == b.sequence
        && a.timestamp == b.timestamp
        && a.data_set == b.data_set
        && a.buffer_overflow == b.buffer_overflow
        && a.entry_id == b.entry_id
        && a.configuration_revision == b.configuration_revision
        && a.member_count == b.member_count
        && a.options() == b.options()
}
/// Immutable whole-report snapshot over independent retained PDU and member-index regions.
#[derive(Clone, Copy)]
pub struct CallerReportSnapshot<'a, 'memory> {
    segments: &'a [CallerReportSegmentSlot<'memory>],
    indices: &'a [CallerReportMemberSlot],
    limits: CallerReportAssemblyLimits,
    class: ReportClass,
    usage: CallerReportAssemblyUsage,
}
impl<'a, 'm> CallerReportSnapshot<'a, 'm> {
    /// Complete data-set size, including absent positions.
    pub const fn member_count(self) -> usize {
        self.indices.len()
    }
    /// Accepted copied-byte/segment/member accounting.
    pub const fn usage(self) -> CallerReportAssemblyUsage {
        self.usage
    }
    /// Original segment in received order. Segmentation fields remain the original wire values.
    pub fn segment(self, index: usize) -> Option<CallerIedReport<'a>> {
        let slot = self.segments.get(index)?;
        decode(&slot.bytes[..slot.length], self.limits, self.class).ok()
    }
    /// Original exact complete PDU for one retained segment.
    pub fn segment_bytes(self, index: usize) -> Option<&'a [u8]> {
        let slot = self.segments.get(index)?;
        Some(&slot.bytes[..slot.length])
    }
    /// Included member at one data-set index; None denotes absent/out-of-range positions.
    pub fn member(self, index: usize) -> Option<CallerReportMember<'a>> {
        let slot = self.indices.get(index)?;
        if slot.segment == usize::MAX {
            return None;
        }
        self.segment(slot.segment)?.members().nth(slot.ordinal)
    }
    /// Sorted data-set-index iteration; no alternate encoded values or temporary arrays.
    /// Member lookup re-decodes its retained segment and advances to its local ordinal.
    /// Use segment iteration for sequential throughput; declared storage bounds are not CPU deadlines.
    pub fn members(self) -> CallerReportSnapshotMembers<'a, 'm> {
        CallerReportSnapshotMembers {
            snapshot: self,
            index: 0,
            remaining: self.usage.members,
        }
    }
    /// True only when a received reason explicitly marks GI.
    pub fn contains_general_interrogation(self) -> bool {
        self.members()
            .any(|m| m.reason.is_some_and(|r| r & 0x04 != 0))
    }
}
/// Exact-size/fused ordered iteration over a completed immutable snapshot.
pub struct CallerReportSnapshotMembers<'a, 'memory> {
    snapshot: CallerReportSnapshot<'a, 'memory>,
    index: usize,
    remaining: usize,
}
impl<'a> Iterator for CallerReportSnapshotMembers<'a, '_> {
    type Item = CallerReportMember<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.snapshot.member_count() {
            let index = self.index;
            self.index += 1;
            if let Some(member) = self.snapshot.member(index) {
                self.remaining -= 1;
                return Some(member);
            }
        }
        None
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for CallerReportSnapshotMembers<'_, '_> {}
impl FusedIterator for CallerReportSnapshotMembers<'_, '_> {}
