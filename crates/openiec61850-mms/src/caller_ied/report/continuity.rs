//! Shared completed-report continuity rules and caller-owned identity retention.
use super::{CallerReportSnapshot, ReportClass, ReportError};

/// Continuity decision for completed reports; first/unknown sequence is not continuous.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportContinuity {
    /// Initial observation; establish a snapshot using GI if needed.
    Initial,
    /// Consecutive sequence with stable identity/configuration and data-set size/options.
    Continuous,
    /// Gap, duplicate, overflow, missing sequence or changed metadata needs resynchronization.
    Resynchronize,
}
#[derive(Clone, Copy)]
pub(crate) struct ContinuityStamp {
    pub class: ReportClass,
    pub sequence: Option<u16>,
    pub revision: Option<u32>,
    pub members: usize,
    pub options: [u8; 2],
}
#[derive(Clone, Copy)]
pub(crate) struct ContinuityMetadata<'a> {
    pub report_id: &'a str,
    pub data_set: Option<&'a str>,
    pub stamp: ContinuityStamp,
}
pub(crate) fn compare_completed(
    previous: Option<ContinuityMetadata<'_>>,
    current: ContinuityMetadata<'_>,
    overflow: bool,
) -> ReportContinuity {
    if overflow {
        return ReportContinuity::Resynchronize;
    }
    let Some(previous) = previous else {
        return ReportContinuity::Initial;
    };
    let next = previous
        .stamp
        .sequence
        .map(|sequence| match previous.stamp.class {
            ReportClass::Unbuffered => sequence.wrapping_add(1) & 0xff,
            ReportClass::Buffered => sequence.wrapping_add(1),
        });
    if previous.report_id == current.report_id
        && previous.data_set == current.data_set
        && previous.stamp.class == current.stamp.class
        && previous.stamp.revision == current.stamp.revision
        && previous.stamp.members == current.stamp.members
        && previous.stamp.options == current.stamp.options
        && next.is_some()
        && next == current.stamp.sequence
    {
        ReportContinuity::Continuous
    } else {
        ReportContinuity::Resynchronize
    }
}

/// One externally routed RCB/association stream, retaining identities in caller bytes.
/// Consumes complete assembler snapshots only; no allocator, queue, callbacks or I/O.
/// Reset explicitly on association replacement, RCB rebinding or snapshot invalidation.
/// A resynchronization decision records the new completed baseline but does not establish
/// an application snapshot or trigger GI. Timestamp/EntryID are not treated as counters.
pub struct CallerReportTracker<'memory> {
    report_id: &'memory mut [u8],
    data_set: &'memory mut [u8],
    report_id_length: usize,
    data_set_length: Option<usize>,
    last: Option<ContinuityStamp>,
}
impl<'m> CallerReportTracker<'m> {
    /// Require two independent identity regions covering the IEC parser's 129-byte cap.
    /// Extra storage is retained; constructors do not write or inspect dirty bytes.
    /// # Errors
    /// Either region shorter than 129 bytes. No storage is modified.
    pub fn new(report_id: &'m mut [u8], data_set: &'m mut [u8]) -> Result<Self, ReportError> {
        if report_id.len() < 129 || data_set.len() < 129 {
            return Err(ReportError::Limit);
        }
        Ok(Self {
            report_id,
            data_set,
            report_id_length: 0,
            data_set_length: None,
            last: None,
        })
    }
    /// Release the logical baseline; caller bytes are not scrubbed.
    pub fn reset(&mut self) {
        self.report_id_length = 0;
        self.data_set_length = None;
        self.last = None;
    }
    /// True after at least one successfully observed completed report.
    pub const fn has_baseline(&self) -> bool {
        self.last.is_some()
    }
    /// Compare and copy a completed snapshot's stream metadata atomically.
    /// Sequences wrap at the configured class width; gaps/duplicates, overflow, changed
    /// identity/revision/member count/options and unavailable sequence need resynchronization.
    /// A completed report with missing sequence may establish Initial, never Continuous.
    /// # Errors
    /// Missing/invalid snapshot metadata or identity capacity; previous baseline remains.
    pub fn observe(
        &mut self,
        report: CallerReportSnapshot<'_, '_>,
    ) -> Result<ReportContinuity, ReportError> {
        let first = report.segment(0).ok_or(ReportError::Malformed)?;
        let current = ContinuityMetadata {
            report_id: first.report_id,
            data_set: first.data_set,
            stamp: ContinuityStamp {
                class: first.class,
                sequence: first.sequence,
                revision: first.configuration_revision,
                members: first.member_count,
                options: first.options(),
            },
        };
        if current.report_id.len() > self.report_id.len()
            || current
                .data_set
                .is_some_and(|value| value.len() > self.data_set.len())
        {
            return Err(ReportError::Limit);
        }
        let previous = self
            .last
            .map(|stamp| {
                Ok::<_, ReportError>(ContinuityMetadata {
                    report_id: core::str::from_utf8(&self.report_id[..self.report_id_length])
                        .map_err(|_| ReportError::Malformed)?,
                    data_set: self
                        .data_set_length
                        .map(|length| core::str::from_utf8(&self.data_set[..length]))
                        .transpose()
                        .map_err(|_| ReportError::Malformed)?,
                    stamp,
                })
            })
            .transpose()?;
        let decision = compare_completed(previous, current, first.buffer_overflow == Some(true));
        self.report_id[..current.report_id.len()].copy_from_slice(current.report_id.as_bytes());
        self.report_id_length = current.report_id.len();
        if let Some(value) = current.data_set {
            self.data_set[..value.len()].copy_from_slice(value.as_bytes());
        }
        self.data_set_length = current.data_set.map(str::len);
        self.last = Some(current.stamp);
        Ok(decision)
    }
    /// Reclaim identity storage without erasing the last logical bytes.
    pub fn into_storage(self) -> (&'m mut [u8], &'m mut [u8]) {
        (self.report_id, self.data_set)
    }
}
