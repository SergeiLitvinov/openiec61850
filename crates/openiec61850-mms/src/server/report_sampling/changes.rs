//! One logical counter shared by candidate changes, BufTm emission and snapshots.
use super::{
    CallerMmsBufferedPublication, CallerMmsReportSampleClock, CallerMmsReportSampleError,
    buffer::{CallerMmsReportChangeBuffer, ChangeSource, ChangeUpdate},
    validate_segment_header,
};
use crate::{
    caller_ied::{
        rcb::TriggerOptions,
        report::{CallerIedReportHeader, CallerReportOutboxBatch},
    },
    journal::CallerJournalStore,
    server::{
        CallerMmsCandidatePublication, CallerMmsCandidateReportError, CallerMmsCandidateReportPlan,
        CallerMmsJournalRecord, CallerMmsPreparedWrite, CallerMmsReadLimits,
        CallerMmsReportMemberMapping, CallerMmsWriteBuffer,
    },
};

/// Temporary final-candidate projection workspace for BufTm accumulation.
pub struct CallerMmsReportChangeStaging<'work, 'mapping, 'value> {
    /// Detected sparse mappings with explicit declaration/enable-filtered change reasons.
    pub members: &'work [CallerMmsReportMemberMapping<'mapping>],
    /// Shared per-value Read projection limits.
    pub projection: CallerMmsReadLimits,
    /// One projected-value scratch slot per mapping; no source pointer is retained.
    pub values: &'work mut [CallerMmsWriteBuffer<'value>],
}
/// Exclusive change turn using the original clock's class/counter/trigger mask.
#[must_use = "publish/stage the change, or drop to preserve the logical sequence"]
#[derive(Debug)]
pub struct CallerMmsPreparedReportChange<'a> {
    pub(super) clock: &'a mut CallerMmsReportSampleClock,
    pub(super) now: u64,
}
impl CallerMmsPreparedReportChange<'_> {
    /// Original validated monotonic observation.
    pub const fn now(&self) -> u64 {
        self.now
    }
    /// Original RCB trigger mask for the common candidate event detector.
    pub const fn triggers(&self) -> TriggerOptions {
        self.clock.config.triggers
    }
    /// Apply this stream's class/current logical sequence to explicit report metadata.
    pub fn header<'a>(&self, mut template: CallerIedReportHeader<'a>) -> CallerIedReportHeader<'a> {
        template.class = self.clock.config.class;
        template.sequence = Some(self.clock.sequence);
        if let Some(options) = self.clock.options_override {
            template.options = options.wire_bytes();
        }
        template
    }
    /// Atomically publish a prepared model, optional final-parent journal and one logical
    /// candidate-derived change report. Sparse segments must be ordered, disjoint and share
    /// metadata/counter/timing. Reasons must be nonzero enabled change/update bits. Empty
    /// plans commit model/optional history without consuming a report sequence or queue clock.
    /// GI and integrity state remain unchanged. No callback, allocation or I/O at commit.
    /// # Errors
    /// Wrong time/class/counter/segmentation/reasons or shared candidate publication refusal.
    /// # Panics
    /// Only if private immutable prepared/producer invariants are violated.
    pub fn publish_candidate_reports(
        self,
        prepared: CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
        reports: CallerMmsCandidatePublication<'_, '_, '_, '_, '_, '_>,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsReportSampleError> {
        if reports.now != self.now {
            return Err(CallerMmsReportSampleError::Plan("original change time"));
        }
        self.validate_plans(reports.plans)?;
        let receipt = prepared
            .publish_candidate_reports(reports, journal)
            .map_err(CallerMmsReportSampleError::Changes)?;
        if receipt.is_some() {
            self.clock.advance_sequence();
        }
        Ok(receipt)
    }
    fn validate_reason(&self, reason: Option<u8>) -> Result<(), CallerMmsReportSampleError> {
        match reason {
            Some(bits) if bits != 0 && bits & !(self.triggers().wire_byte() & 0x70) == 0 => Ok(()),
            _ => Err(CallerMmsReportSampleError::Plan(
                "disabled/non-change inclusion reason",
            )),
        }
    }
    fn validate_plans(
        &self,
        plans: &[CallerMmsCandidateReportPlan<'_>],
    ) -> Result<(), CallerMmsReportSampleError> {
        let Some(first) = plans.first() else {
            return Ok(());
        };
        let mut previous = None;
        for (index, plan) in plans.iter().enumerate() {
            self.clock.validate_options(plan.header)?;
            if plan.header.class != self.clock.config.class
                || plan.header.sequence != Some(self.clock.sequence)
                || plan.not_before != first.not_before
                || plan.deadline != first.deadline
                || plan.members.is_empty()
            {
                return Err(CallerMmsReportSampleError::Plan(
                    "original change metadata/counter/timing",
                ));
            }
            validate_segment_header(first.header, plan.header, index, plans.len())?;
            for member in plan.members {
                self.validate_reason(member.reason)?;
                if previous.is_some_and(|old| member.index <= old)
                    || member.index >= first.header.member_count
                {
                    return Err(CallerMmsReportSampleError::Plan(
                        "overlapping/out-of-range change members",
                    ));
                }
                previous = Some(member.index);
            }
        }
        Ok(())
    }
    /// Stage candidate projections, admit the complete change buffer update, then commit
    /// optional history/model and copied BufTm values together. First-event deadline is not
    /// extended by later changes; reasons merge and latest complete values replace prior ones.
    /// This does not advance a report counter or consume GI/integrity. Empty mappings commit
    /// model/optional history without observing the buffer clock. Errors preserve all retained
    /// participants; temporary/spare bytes may change. No callbacks, allocation or I/O at commit.
    /// # Errors
    /// Mapping/reason/time/buffer/projection or optional journal admission refusal.
    /// # Panics
    /// Only if private immutable staging invariants are violated.
    pub fn buffer_candidate_reports(
        self,
        prepared: CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
        buffer: &mut CallerMmsReportChangeBuffer<'_, '_, '_>,
        staging: CallerMmsReportChangeStaging<'_, '_, '_>,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsReportSampleError> {
        let CallerMmsReportChangeStaging {
            members,
            projection,
            values,
        } = staging;
        if values.len() < members.len() {
            return Err(CallerMmsReportSampleError::Changes(
                CallerMmsCandidateReportError::Workspace {
                    required: members.len(),
                },
            ));
        }
        for (member, (mapping, value)) in members.iter().zip(values.iter_mut()).enumerate() {
            self.validate_reason(mapping.reason)?;
            value
                .stage(|bytes| {
                    prepared.encode_candidate_projection_into(
                        mapping.source,
                        mapping.selection,
                        projection,
                        bytes,
                    )
                })
                .map_err(|error| {
                    CallerMmsReportSampleError::Changes(CallerMmsCandidateReportError::Projection {
                        member,
                        error,
                    })
                })?;
        }
        let source = ProjectedChanges { members, values };
        let pending = buffer
            .prepare_source(&source, self.now)
            .map_err(CallerMmsReportSampleError::Buffer)?;
        if let Some((journal, record)) = journal {
            prepared.commit_logged(journal, record).map_err(|e| {
                CallerMmsReportSampleError::Changes(CallerMmsCandidateReportError::Publication(e))
            })?;
        } else {
            prepared.commit();
        }
        pending.commit();
        Ok(members.len())
    }
    /// Emit one complete accumulated BufTm event through the common producer/outbox and
    /// advance this same logical counter once. Refusal preserves buffer values/reasons/deadline
    /// and sequence. Sparse ranges must partition the whole configured data set exactly once.
    /// # Errors
    /// Wrong time/class/counter/ranges, not-yet-due or shared producer/outbox refusal.
    /// # Panics
    /// Only if private immutable buffer/producer invariants are violated.
    pub fn publish_buffered_reports(
        self,
        buffer: &mut CallerMmsReportChangeBuffer<'_, '_, '_>,
        publication: CallerMmsBufferedPublication<'_, '_, '_, '_, '_>,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsReportSampleError> {
        if publication.now != self.now {
            return Err(CallerMmsReportSampleError::Plan("original change time"));
        }
        for plan in publication.plans {
            self.clock.validate_options(plan.header)?;
        }
        if buffer.reason_bits() & !(self.triggers().wire_byte() & 0x70) != 0 {
            return Err(CallerMmsReportSampleError::Plan(
                "buffer contains disabled change reasons",
            ));
        }
        if publication.plans.first().is_some_and(|first| {
            first.header.class != self.clock.config.class
                || first.header.sequence != Some(self.clock.sequence)
        }) {
            return Err(CallerMmsReportSampleError::Plan(
                "original buffered class/counter",
            ));
        }
        let receipt = buffer
            .publish(publication)
            .map_err(CallerMmsReportSampleError::Buffer)?;
        if receipt.is_some() {
            self.clock.advance_sequence();
        }
        Ok(receipt)
    }
}
pub(super) struct ProjectedChanges<'a, 'memory> {
    pub(super) members: &'a [CallerMmsReportMemberMapping<'a>],
    pub(super) values: &'a [CallerMmsWriteBuffer<'memory>],
}
impl ChangeSource for ProjectedChanges<'_, '_> {
    fn count(&self) -> usize {
        self.members.len()
    }
    fn update(&self, n: usize) -> ChangeUpdate<'_> {
        let m = self.members[n];
        ChangeUpdate {
            index: m.index,
            reference: m.reference,
            reason: m.reason.expect("validated change reason"),
            bytes: self.values[n].prepared().expect("fully projected change"),
        }
    }
}
