//! Bounded IEC report interpretation and per-report-stream continuity tracking.
//! IEC 61850-8-1 Ed.2.1 mapping; PROVISIONAL. No upstream implementation is used.
use crate::caller_ied::report::CallerIedReport;
use crate::caller_ied::report::continuity::{
    ContinuityMetadata, ContinuityStamp, compare_completed,
};
pub use crate::caller_ied::report::{ReportClass, ReportContinuity, ReportError};
use crate::{
    runner::{OwnedData, ReadResult},
    variable_access::information_report::{BorrowedInformationReport, OwnedInformationReport},
};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
/// One included member, detached from receive buffers.
#[derive(Clone, Eq, PartialEq)]
pub struct ReportMember {
    /// Original data-set member position.
    pub index: usize,
    /// Optional wire data reference.
    pub reference: Option<String>,
    /// Owned value or data-access failure.
    pub value: ReadResult,
    /// Six MSB-first reason bits, including the reserved zero bit.
    pub reason: Option<u8>,
}

impl core::fmt::Debug for ReportMember {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReportMember")
            .field("index", &self.index)
            .field("reason", &self.reason)
            .field(
                "access_error",
                &match self.value {
                    ReadResult::Failure(code) => Some(code),
                    ReadResult::Success(_) => None,
                },
            )
            .finish_non_exhaustive()
    }
}
/// One validated IEC report segment.
#[derive(Clone, Eq, PartialEq)]
pub struct IedReport {
    /// RptID.
    pub report_id: String,
    /// Configured buffered/unbuffered profile.
    pub class: ReportClass,
    /// Optional sequence number.
    pub sequence: Option<u16>,
    /// Optional six-octet binary entry timestamp.
    pub timestamp: Option<[u8; 6]>,
    /// Optional data-set wire reference.
    pub data_set: Option<String>,
    /// Optional buffer-overflow indication.
    pub buffer_overflow: Option<bool>,
    /// Optional eight-octet buffered entry ID.
    pub entry_id: Option<[u8; 8]>,
    /// Optional configuration revision.
    pub configuration_revision: Option<u32>,
    /// Optional segment number, starting at zero.
    pub subsequence: Option<u16>,
    /// Whether more segments are expected.
    pub more_segments: bool,
    /// Data-set size represented by the inclusion bit string.
    pub member_count: usize,
    /// Included ordered members.
    pub members: Vec<ReportMember>,
    options: [u8; 2],
    wire_bytes: usize,
}

impl core::fmt::Debug for IedReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IedReport")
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
impl IedReport {
    /// Interpret one bounded MMS InformationReport using the configured RCB class.
    /// # Errors
    /// Wrong RPT envelope, invalid field types/options or excessive data-set size.
    pub fn decode(
        report: &OwnedInformationReport,
        class: ReportClass,
        max_members: usize,
    ) -> Result<Self, ReportError> {
        Self::decode_core(report.as_core(), report.encoded_len(), class, max_members)
    }

    pub(super) fn decode_core(
        report: BorrowedInformationReport<'_>,
        wire_bytes: usize,
        class: ReportClass,
        max_members: usize,
    ) -> Result<Self, ReportError> {
        let view = CallerIedReport::decode(report, class, max_members)?;
        let members = view
            .members()
            .map(|member| ReportMember {
                index: member.index,
                reference: member.reference.map(String::from),
                value: match member.value {
                    crate::variable_access::BorrowedAccessResult::Failure(code) => {
                        ReadResult::Failure(code)
                    }
                    crate::variable_access::BorrowedAccessResult::Success(data) => {
                        ReadResult::Success(OwnedData::from_core(data))
                    }
                },
                reason: member.reason,
            })
            .collect();
        Ok(Self {
            report_id: view.report_id.into(),
            class: view.class,
            sequence: view.sequence,
            timestamp: view.timestamp,
            data_set: view.data_set.map(String::from),
            buffer_overflow: view.buffer_overflow,
            entry_id: view.entry_id,
            configuration_revision: view.configuration_revision,
            subsequence: view.subsequence,
            more_segments: view.more_segments,
            member_count: view.member_count,
            members,
            options: view.options(),
            wire_bytes,
        })
    }
    /// True only when a reason-for-inclusion explicitly marks GI; write acknowledgement alone is insufficient.
    pub fn contains_general_interrogation(&self) -> bool {
        self.members
            .iter()
            .any(|member| member.reason.is_some_and(|v| v & 0x04 != 0))
    }
}
/// Reassembles one explicitly selected report stream. Instantiate one per RptID/association.
/// No completed-report queue exists. Dropping/resetting discards an incomplete report.
pub struct ReportAssembler {
    pending: Option<IedReport>,
    included: BTreeSet<usize>,
    next: u16,
    segments: usize,
    max_segments: usize,
    max_bytes: usize,
    max_members: usize,
}
impl ReportAssembler {
    /// Configure aggregate limits; zero budgets reject all segments.
    pub fn new(max_segments: usize, max_bytes: usize, max_members: usize) -> Self {
        Self {
            pending: None,
            included: BTreeSet::new(),
            next: 0,
            segments: 0,
            max_segments,
            max_bytes,
            max_members,
        }
    }
    /// Discard partial state after reconnect, cancellation or application resynchronization.
    pub fn reset(&mut self) {
        self.pending = None;
        self.included.clear();
        self.next = 0;
        self.segments = 0;
    }
    /// Consume one segment; return an owned complete report or None while bounded assembly is pending.
    /// # Errors
    /// Gaps, reordered/overlapping segments, changed metadata or exceeded limits reset assembly.
    pub fn push(&mut self, report: IedReport) -> Result<Option<IedReport>, ReportError> {
        let result = self.push_inner(report);
        if result.is_err() {
            self.reset();
        }
        result
    }
    pub(super) fn admitted_wire_bytes(&self, bytes: usize) -> Result<usize, ReportError> {
        if self.segments >= self.max_segments {
            return Err(ReportError::Limit);
        }
        self.pending
            .as_ref()
            .map_or(0, |pending| pending.wire_bytes)
            .checked_add(bytes)
            .filter(|total| *total <= self.max_bytes)
            .ok_or(ReportError::Limit)
    }
    fn push_inner(&mut self, mut report: IedReport) -> Result<Option<IedReport>, ReportError> {
        let wire_bytes = self.admitted_wire_bytes(report.wire_bytes)?;
        self.segments += 1;
        if report.member_count > self.max_members {
            return Err(ReportError::Limit);
        }
        if report.members.iter().any(|member| {
            member.index >= report.member_count || !self.included.insert(member.index)
        }) {
            return Err(ReportError::Discontinuity);
        }
        if report.subsequence.unwrap_or(0) != self.next {
            return Err(ReportError::Discontinuity);
        }
        if let Some(mut pending) = self.pending.take() {
            if pending.report_id != report.report_id
                || pending.class != report.class
                || pending.sequence != report.sequence
                || pending.configuration_revision != report.configuration_revision
                || pending.data_set != report.data_set
                || pending.entry_id != report.entry_id
                || pending.timestamp != report.timestamp
                || pending.options != report.options
                || pending.member_count != report.member_count
                || pending.buffer_overflow != report.buffer_overflow
            {
                return Err(ReportError::Discontinuity);
            }
            pending.wire_bytes = wire_bytes;
            pending.members.append(&mut report.members);
            pending.more_segments = report.more_segments;
            report = pending;
        }
        if report.more_segments {
            if report.sequence.is_none() || report.subsequence.is_none() {
                return Err(ReportError::Discontinuity);
            }
            self.next = self.next.checked_add(1).ok_or(ReportError::Limit)?;
            self.pending = Some(report);
            Ok(None)
        } else {
            report.members.sort_by_key(|m| m.index);
            self.reset();
            Ok(Some(report))
        }
    }
}
type ReportBaseline = (String, Option<String>, ContinuityStamp);
/// One report stream's continuity, reset on every association replacement.
#[derive(Default)]
pub struct ReportTracker {
    last: Option<ReportBaseline>,
}
impl ReportTracker {
    /// Reset after reconnect; old sequence/entry IDs must not imply continuity on a new association.
    pub fn reset(&mut self) {
        self.last = None;
    }
    /// Observe a completed report without treating a GI acknowledgement as data delivery.
    pub fn observe(&mut self, report: &IedReport) -> ReportContinuity {
        if report.more_segments {
            // A partial report must never advance the completed sequence baseline.
            return ReportContinuity::Resynchronize;
        }
        let current = ContinuityMetadata {
            report_id: &report.report_id,
            data_set: report.data_set.as_deref(),
            stamp: ContinuityStamp {
                class: report.class,
                sequence: report.sequence,
                revision: report.configuration_revision,
                members: report.member_count,
                options: report.options,
            },
        };
        let previous = self
            .last
            .as_ref()
            .map(|(report_id, data_set, stamp)| ContinuityMetadata {
                report_id,
                data_set: data_set.as_deref(),
                stamp: *stamp,
            });
        let result = compare_completed(previous, current, report.buffer_overflow == Some(true));
        self.last = Some((
            report.report_id.clone(),
            report.data_set.clone(),
            current.stamp,
        ));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn report() -> IedReport {
        // Independent fixed envelope also used by the InformationReport codec fixtures.
        let wire = b"\xa3\x29\xa0\x27\xa1\x05\x80\x03RPT\xa0\x1e\x8a\x07Events2\x84\x03\x06\x00\x00\x84\x02\x04\xf0\x83\x01\x00\x83\x01\x00\x83\x01\x00\x83\x01\x00";
        let owned = OwnedInformationReport::decode(
            wire,
            crate::variable_access::information_report::InformationReportLimits::default(),
        )
        .unwrap();
        let report = owned.as_core();
        let borrowed = CallerIedReport::decode(report, ReportClass::Unbuffered, 4).unwrap();
        let debug = std::format!(
            "{report:?} {borrowed:#?} {:?} {:?}",
            borrowed.members(),
            borrowed.members().next().unwrap()
        );
        assert!(debug.contains("included_count: 4"));
        for field in ["Events2", "Boolean", "results:", "value:", "values:"] {
            assert!(!debug.contains(field), "{debug}");
        }
        IedReport::decode(&owned, ReportClass::Unbuffered, 4).unwrap()
    }
    #[test]
    fn independent_report_vector_and_member_limit() {
        let report = report();
        assert_eq!(report.report_id, "Events2");
        let debug = std::format!("{report:#?} {:?}", report.members[0]);
        assert!(debug.contains("included_count: 4"));
        assert!(!debug.contains("Events2"));
        assert!(!debug.contains("Boolean"));
        assert_eq!(report.member_count, 4);
        assert_eq!(report.members.len(), 4);
        assert!(
            report
                .members
                .iter()
                .all(|m| m.value == ReadResult::Success(crate::runner::OwnedData::Boolean(false)))
        );
        let mut assembler = ReportAssembler::new(2, 1024, 3);
        assert_eq!(assembler.push(report), Err(ReportError::Limit));
    }
    #[test]
    fn overlap_resets_assembly_and_partial_does_not_advance_tracker() {
        let mut first = report();
        first.sequence = Some(255);
        let mut tracker = ReportTracker::default();
        assert_eq!(tracker.observe(&first), ReportContinuity::Initial);
        let mut partial = first.clone();
        partial.sequence = Some(0);
        partial.subsequence = Some(0);
        partial.more_segments = true;
        partial.members.truncate(2);
        assert_eq!(tracker.observe(&partial), ReportContinuity::Resynchronize);
        let mut assembler = ReportAssembler::new(2, 1024, 4);
        assert_eq!(assembler.push(partial.clone()), Ok(None));
        let mut tail = partial.clone();
        tail.subsequence = Some(1);
        tail.more_segments = false;
        assert_eq!(assembler.push(tail), Err(ReportError::Discontinuity));
        assert_eq!(assembler.push(partial), Ok(None));
        let mut tail = first;
        tail.sequence = Some(0);
        tail.subsequence = Some(1);
        tail.members.drain(..2);
        let complete = assembler.push(tail).unwrap().unwrap();
        assert_eq!(complete.members.len(), 4);
        assert_eq!(tracker.observe(&complete), ReportContinuity::Continuous);
    }
    #[test]
    fn forged_duplicate_member_is_rejected_in_first_segment() {
        let mut value = report();
        value.members[1].index = value.members[0].index;
        assert_eq!(
            ReportAssembler::new(1, 1024, 4).push(value),
            Err(ReportError::Discontinuity)
        );
    }
    #[test]
    fn tracker_requires_resynchronization_when_size_or_options_change_without_revision() {
        let mut report = report();
        report.sequence = Some(0);
        let mut tracker = ReportTracker::default();
        assert_eq!(tracker.observe(&report), ReportContinuity::Initial);
        report.sequence = Some(1);
        report.member_count += 1;
        assert_eq!(tracker.observe(&report), ReportContinuity::Resynchronize);
        report.sequence = Some(2);
        assert_eq!(tracker.observe(&report), ReportContinuity::Continuous);
        report.sequence = Some(3);
        report.options[0] ^= 0x40;
        assert_eq!(tracker.observe(&report), ReportContinuity::Resynchronize);
        report.sequence = Some(4);
        assert_eq!(tracker.observe(&report), ReportContinuity::Continuous);
    }
}
