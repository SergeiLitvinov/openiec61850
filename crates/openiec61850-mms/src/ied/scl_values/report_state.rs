//! Typed full-column state for one admitted report stream and association.
use super::InputValueProjection;
use crate::{
    data::BorrowedData,
    ied::{
        report_data::{IedReport, ReportClass, ReportContinuity, ReportTracker},
        report_monitor::ReportUpdate,
    },
    runner::{OwnedData, ReadResult},
};
use alloc::{string::String, vec::Vec};

/// Bounded report cache with explicit identity and a mandatory complete GI baseline.
/// Route only assembled reports from the admitted association/RCB. This object does not
/// authenticate a source, request GI or detect silent loss: reset on reconnect, monitor
/// overflow, expiry or rebinding. Schema/revision changes require a newly admitted plan.
pub struct InputReportState {
    projection: InputValueProjection,
    report_id: String,
    data_set: String,
    revision: u32,
    class: ReportClass,
    tracker: ReportTracker,
    values: Vec<OwnedData>,
}
impl InputReportState {
    /// Bind a compiled projection to explicit report metadata, without I/O.
    /// # Errors
    /// Empty or excessive identity; no wildcard/missing-identity profile is admitted.
    pub fn new(
        projection: InputValueProjection,
        report_id: &str,
        data_set: &str,
        revision: u32,
        class: ReportClass,
    ) -> Result<Self, &'static str> {
        if report_id.is_empty()
            || data_set.is_empty()
            || report_id.len() > 129
            || data_set.len() > 129
        {
            return Err("input report identity limits");
        }
        Ok(Self {
            projection,
            report_id: report_id.into(),
            data_set: data_set.into(),
            revision,
            class,
            tracker: ReportTracker::default(),
            values: Vec::new(),
        })
    }
    /// Invalidate freshness and release cached values; a complete GI is required again.
    pub fn reset(&mut self) {
        self.values.clear();
        self.tracker.reset();
    }
    /// Whether a validated full snapshot and all subsequent accepted deltas are retained.
    pub fn is_ready(&self) -> bool {
        !self.values.is_empty()
    }
    /// Borrow selected values only while the cache is fresh.
    /// # Errors
    /// No accepted baseline or failed complete-state projection.
    pub fn project(&self) -> Result<Vec<BorrowedData<'_>>, &'static str> {
        self.projection.project_owned(&self.values)
    }
    /// Atomically apply an assembled monitor update. A resynchronized update must include
    /// every column in order with GI reasons. Deltas require consecutive class-width sequence
    /// numbers and stable metadata/options. Validate the entire candidate before copying any
    /// incoming value tree. Any rejection invalidates freshness; no partially changed state
    /// is observable. The caller must obtain a new GI, not replay a rejected delta.
    /// # Errors
    /// Identity/revision/sequence, incomplete GI, malformed inclusion/access, schema or quota.
    pub fn apply(&mut self, update: &ReportUpdate) -> Result<(), &'static str> {
        self.apply_report(&update.report, update.resynchronized)
    }
    /// Apply a borrowed assembled report with the original monitor's resynchronization decision.
    /// Same validation, atomicity and invalidation rules as apply(); no report tree clone is
    /// required to pass through a binding. The flag is admitted monitor evidence, not a GI
    /// acknowledgement or an instruction to treat an arbitrary full report as a snapshot.
    /// # Errors
    /// Same identity, continuity, GI, schema and resource failures as apply().
    pub fn apply_report(
        &mut self,
        report: &IedReport,
        resynchronized: bool,
    ) -> Result<(), &'static str> {
        let result = self.apply_checked(report, resynchronized);
        if result.is_err() {
            self.reset();
        }
        result
    }
    fn apply_checked(
        &mut self,
        report: &IedReport,
        resynchronized: bool,
    ) -> Result<(), &'static str> {
        let count = self.projection.members();
        if report.report_id != self.report_id
            || report.data_set.as_deref() != Some(self.data_set.as_str())
            || report.configuration_revision != Some(self.revision)
            || report.class != self.class
            || report.member_count != count
            || report.more_segments
            || report.buffer_overflow == Some(true)
            || report.sequence.is_none()
            || (self.class == ReportClass::Unbuffered && report.sequence > Some(255))
        {
            return Err("input report metadata mismatch");
        }
        if resynchronized {
            if report.members.len() != count
                || report
                    .members
                    .iter()
                    .any(|member| member.reason.is_none_or(|reason| reason & 4 == 0))
            {
                return Err("input report requires complete GI");
            }
        } else if !self.is_ready() {
            return Err("input report requires GI baseline");
        }
        let mut candidate: Vec<_> = if resynchronized {
            Vec::with_capacity(count)
        } else {
            self.values.iter().map(OwnedData::borrow_data).collect()
        };
        let mut previous = None;
        for member in &report.members {
            if member.index >= count || previous.is_some_and(|index| member.index <= index) {
                return Err("input report inclusion order");
            }
            let ReadResult::Success(value) = &member.value else {
                return Err("input report access failure");
            };
            if resynchronized {
                if member.index != candidate.len() {
                    return Err("input report incomplete GI");
                }
                candidate.push(value.borrow_data());
            } else {
                candidate[member.index] = value.borrow_data();
            }
            previous = Some(member.index);
        }
        self.projection.project(&candidate)?;
        if resynchronized {
            self.tracker.reset();
        }
        if self.tracker.observe(report) != ReportContinuity::Continuous && !resynchronized {
            return Err("input report discontinuity");
        }
        // Only bounded validated trees reach Clone. Drop temporary borrows before committing.
        drop(candidate);
        if resynchronized {
            self.values = report
                .members
                .iter()
                .map(|member| match &member.value {
                    ReadResult::Success(value) => value.clone(),
                    ReadResult::Failure(_) => unreachable!(),
                })
                .collect();
        } else {
            for member in &report.members {
                if let ReadResult::Success(value) = &member.value {
                    self.values[member.index] = value.clone();
                }
            }
        }
        Ok(())
    }
}
