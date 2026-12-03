//! Explicit stream routing, complete publication and caller-owned continuity.
use super::deadline::PartialDeadline;
use super::{
    CallerIedReport, CallerReportAssembler, CallerReportAssemblyState, CallerReportAssemblyUsage,
    CallerReportSnapshot, CallerReportTracker, ReportContinuity, ReportError,
};

/// Application-established RCB metadata; not inferred from an unsolicited packet.
#[derive(Clone, Copy, Debug)]
pub struct CallerReportBinding<'a> {
    /// Expected RptID, nonempty visible ASCII, at most 129 bytes.
    pub report_id: &'a str,
    /// If supplied, require this exact on-wire data-set reference (including presence).
    pub data_set: Option<&'a str>,
    /// If supplied, require this exact on-wire ConfRev (including presence).
    pub configuration_revision: Option<u32>,
    /// If supplied, require this complete inclusion-bitmap data-set size.
    pub member_count: Option<usize>,
}
impl CallerReportBinding<'_> {
    pub(super) fn validate(self) -> Result<(), ReportError> {
        for value in [Some(self.report_id), self.data_set].into_iter().flatten() {
            if value.is_empty()
                || value.len() > 129
                || !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            {
                return Err(ReportError::Malformed);
            }
        }
        Ok(())
    }
    fn matches(self, report: &CallerIedReport<'_>) -> bool {
        self.report_id == report.report_id
            && self
                .data_set
                .is_none_or(|value| report.data_set == Some(value))
            && self
                .configuration_revision
                .is_none_or(|value| report.configuration_revision == Some(value))
            && self
                .member_count
                .is_none_or(|value| report.member_count == value)
    }
}
/// Admission outcome; partial data never carries a completed continuity decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerReportDelivery {
    /// Ordered segments retained; no whole result or continuity update yet.
    Partial,
    /// Whole snapshot retained until explicit reset; continuity baseline copied once.
    Complete(ReportContinuity),
}
/// One externally selected RCB/association epoch, using the common assembler/tracker.
/// The application assigns epochs and resolves RCB metadata; this tag is not a wire
/// association identity or authentication claim. No allocator, reconnect, GI request,
/// timer, delivery queue, callback or I/O. Independent streams need independent storage.
pub struct CallerReportStream<'binding, 'slots, 'memory, 'indices, 'identity> {
    assembler: CallerReportAssembler<'slots, 'memory, 'indices>,
    tracker: CallerReportTracker<'identity>,
    binding: CallerReportBinding<'binding>,
    epoch: u64,
    timing: PartialDeadline,
}
impl<'b, 's, 'm, 'i, 't> CallerReportStream<'b, 's, 'm, 'i, 't> {
    /// Adopt empty assembler and tracker storage without resetting or writing caller bytes.
    /// # Errors
    /// Invalid binding, nonempty assembly or pre-existing continuity baseline.
    pub fn new(
        assembler: CallerReportAssembler<'s, 'm, 'i>,
        tracker: CallerReportTracker<'t>,
        binding: CallerReportBinding<'b>,
        epoch: u64,
    ) -> Result<Self, ReportError> {
        binding.validate()?;
        if binding
            .member_count
            .is_some_and(|members| members > assembler.assembly_limits().max_members)
        {
            return Err(ReportError::Limit);
        }
        if assembler.state() != CallerReportAssemblyState::Empty || tracker.has_baseline() {
            return Err(ReportError::Discontinuity);
        }
        Ok(Self {
            assembler,
            tracker,
            binding,
            epoch,
            timing: PartialDeadline::default(),
        })
    }
    /// Application-assigned active association generation.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Current externally configured stream identity/expected metadata.
    pub const fn binding(&self) -> CallerReportBinding<'b> {
        self.binding
    }
    /// Logical assembly publication state.
    pub const fn state(&self) -> CallerReportAssemblyState {
        self.assembler.state()
    }
    /// Retained complete PDU/member accounting.
    pub const fn usage(&self) -> CallerReportAssemblyUsage {
        self.assembler.usage()
    }
    /// Retained whole snapshot; lifetime prevents overwriting/resetting its regions.
    pub fn complete(&self) -> Option<CallerReportSnapshot<'_, 'm>> {
        self.assembler.complete()
    }
    /// Admit one retained PDU for the explicitly identified original association.
    /// Wrong epoch/valid other-stream metadata or a busy completed publication leaves
    /// all state unchanged. Malformed/over-limit wire input clears only partial assembly.
    /// Segment continuity failure follows the assembler's partial reset rules. Completed
    /// delivery advances the tracker once, preserving outgoing client operations.
    /// # Errors
    /// Wrong epoch/binding, busy publication, malformed/quota/segment admission failure.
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
    /// Fixed whole-report deadline of a timed partial, never extended by continuations.
    pub const fn partial_deadline(&self) -> Option<u64> {
        self.timing.deadline()
    }
    /// Admit with injected monotonic time and the same fixed deadline on every segment.
    /// Expiry removes only partial assembly and refuses the incoming packet. Busy complete
    /// output and wrong epochs are preserved; untimed bypass and late timer attachment fail.
    /// # Errors
    /// Clock/deadline, epoch/binding, busy output, wire quota or assembly failure.
    pub fn push_with_deadline(
        &mut self,
        epoch: u64,
        encoded: &[u8],
        now: u64,
        deadline: u64,
    ) -> Result<CallerReportDelivery, ReportError> {
        if epoch != self.epoch || self.state() == CallerReportAssemblyState::Complete {
            return Err(ReportError::Discontinuity);
        }
        if self.timing.preflight(
            now,
            deadline,
            self.state() == CallerReportAssemblyState::Partial,
        )? {
            self.discard_partial();
            self.timing.observe_time(now);
            return Err(ReportError::Discontinuity);
        }
        let result = self.admit(epoch, encoded);
        self.timing.finish(
            now,
            deadline,
            self.state() == CallerReportAssemblyState::Partial,
            result.is_ok(),
        );
        result
    }
    /// Explicit local timeout check, preserving complete output and continuity history.
    /// # Errors
    /// Clock regression; all state remains unchanged.
    pub fn expire_partial(&mut self, now: u64) -> Result<bool, ReportError> {
        self.timing.check_time(now)?;
        self.timing.observe_time(now);
        Ok(self.timing.expired(now) && self.discard_partial())
    }
    fn admit(&mut self, epoch: u64, encoded: &[u8]) -> Result<CallerReportDelivery, ReportError> {
        if epoch != self.epoch || self.assembler.state() == CallerReportAssemblyState::Complete {
            return Err(ReportError::Discontinuity);
        }
        match admit_bound(&mut self.assembler, self.binding, encoded)? {
            CallerReportAssemblyState::Partial => Ok(CallerReportDelivery::Partial),
            CallerReportAssemblyState::Complete => {
                let snapshot = self.assembler.complete().ok_or(ReportError::Malformed)?;
                Ok(CallerReportDelivery::Complete(
                    self.tracker.observe(snapshot)?,
                ))
            }
            CallerReportAssemblyState::Empty => Err(ReportError::Malformed),
        }
    }
    /// Release completed/partial publication for another report on the same stream.
    /// Continuity baseline is preserved; logical lengths reset without scrubbing bytes.
    pub fn release(&mut self) {
        self.assembler.reset();
        self.timing.clear();
    }
    /// Cancel timed-out/invalid unfinished assembly, retaining the completed baseline.
    /// Completed publication is preserved. No automatic timer or deadline is installed.
    pub fn discard_partial(&mut self) -> bool {
        if self.assembler.state() == CallerReportAssemblyState::Partial {
            self.assembler.reset();
            self.timing.clear();
            true
        } else {
            false
        }
    }
    /// Explicit reconnect/rebind/reset after preflighting new application metadata.
    /// Success releases publication and continuity; failure preserves everything.
    /// Assign a fresh epoch for a replacement association to reject stale routed packets.
    /// # Errors
    /// Invalid expected identity; no state/storage writes on failure.
    pub fn reset_for(
        &mut self,
        binding: CallerReportBinding<'b>,
        epoch: u64,
    ) -> Result<(), ReportError> {
        binding.validate()?;
        if binding
            .member_count
            .is_some_and(|members| members > self.assembler.assembly_limits().max_members)
        {
            return Err(ReportError::Limit);
        }
        self.assembler.reset();
        self.tracker.reset();
        self.binding = binding;
        self.epoch = epoch;
        self.timing.reset();
        Ok(())
    }
    /// Return independent assembler/tracker owners with their current logical state.
    pub fn into_parts(self) -> (CallerReportAssembler<'s, 'm, 'i>, CallerReportTracker<'t>) {
        (self.assembler, self.tracker)
    }
}

// Queue and single-publication stream share binding/partial-reset admission.
pub(super) fn admit_bound(
    assembler: &mut CallerReportAssembler<'_, '_, '_>,
    binding: CallerReportBinding<'_>,
    encoded: &[u8],
) -> Result<CallerReportAssemblyState, ReportError> {
    let report =
        match super::assembly::decode(encoded, assembler.assembly_limits(), assembler.class()) {
            Ok(report) => report,
            Err(error) => {
                if assembler.state() == CallerReportAssemblyState::Partial {
                    assembler.reset();
                }
                return Err(error);
            }
        };
    if !binding.matches(&report) {
        return Err(ReportError::Discontinuity);
    }
    assembler.push(encoded)
}
