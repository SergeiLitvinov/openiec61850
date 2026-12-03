//! Current retained-definition provenance gates original due capture, including frozen windows.
use crate::caller_ied::report::{CallerIedReportHeader, ReportClass};
use crate::server::{
    CallerBrcbHistoryError, CallerBrcbReportRuntime, CallerMmsBoundDataSet, CallerMmsModel,
    CallerMmsRcbBinding, CallerMmsReadLimits, CallerMmsReportAssociation,
    CallerMmsReportProvenanceError, CallerMmsReportRuntime, CallerMmsReportRuntimeError,
    CallerMmsReportRuntimeWork, CallerMmsReportSampleError, CallerMmsSnapshotMember,
    CallerMmsSnapshotReportPlan, CallerMmsWriteBuffer,
};
/// Explicit ordered original-definition projection and caller value/inclusion scratch.
pub struct CallerMmsNamedHistoryWorkspace<'work, 'members, 'value> {
    /// Complete original retained member order/selections with original runtime reference labels.
    pub members: &'work [CallerMmsSnapshotMember<'members>],
    /// Per-projection work/Data quotas; complete membership validation is also bounded by work.
    pub projection: CallerMmsReadLimits,
    /// One independent encoded value slot per GI/integrity member.
    pub values: &'work mut [CallerMmsWriteBuffer<'value>],
    /// Complete dataset inclusion bitmap.
    pub inclusion: &'work mut [u8],
    /// Explicit six-byte original event time, independent of the monotonic scheduler clock.
    pub time: [u8; 6],
}
/// The original fair cause captured, if any.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsHistoryCaptureKind {
    /// No due original work; no record/counter/cause is consumed.
    Idle,
    /// Original GI or integrity cause, projected under one immutable model borrow.
    Snapshot,
    /// Original copied BufTm values/reasons with validated source provenance.
    Buffered,
}
/// Copied logical capture receipt; not a delivery/peer acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsHistoryCapture {
    /// Original selected cause class.
    pub kind: CallerMmsHistoryCaptureKind,
    /// Original reason: 4 GI, 8 integrity, union of changes, or zero for idle.
    pub reason: u8,
    /// Original new EntryID, all-zero for idle.
    pub entry_id: [u8; 8],
}
/// Refusal preserving original model/history/window/counter; scratch/valid polling may change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsNamedHistoryError {
    /// Current model/definition/revision or original member mapping refused.
    Provenance(CallerMmsReportProvenanceError),
    /// Original owner/clock/fair turn refused.
    Runtime(CallerMmsReportRuntimeError),
    /// Original record/history admission refused.
    History(CallerBrcbHistoryError),
    /// Current immutable model projection or snapshot admission refused.
    Snapshot(CallerMmsReportSampleError),
}
impl core::fmt::Display for CallerMmsNamedHistoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "named report capture: {self:?}")
    }
}
impl core::error::Error for CallerMmsNamedHistoryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Provenance(e) => e,
            Self::Runtime(e) => e,
            Self::History(e) => e,
            Self::Snapshot(e) => e,
        })
    }
}
fn validate_members(
    dataset: &CallerMmsBoundDataSet<'_>,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    runtime: &CallerMmsReportRuntime<'_, '_, '_>,
    members: &[CallerMmsSnapshotMember<'_>],
    projection: CallerMmsReadLimits,
) -> Result<usize, CallerMmsReportProvenanceError> {
    let count = dataset.list().definition.variables.len();
    if members.len() != count {
        return Err(CallerMmsReportProvenanceError::Member {
            member: members.len(),
        });
    }
    if count > projection.max_projection_work {
        return Err(CallerMmsReportProvenanceError::Work);
    }
    for (member, (supplied, original)) in members
        .iter()
        .zip(dataset.list().definition.variables.iter())
        .enumerate()
    {
        if supplied.index != member
            || supplied.variable != original
            || supplied.reference != runtime.changes().member_reference(member)
        {
            return Err(CallerMmsReportProvenanceError::Member { member });
        }
        model
            .measure_read_response(
                0,
                crate::variable_access::BorrowedVariables::from_slice(&[original]),
                projection,
            )
            .map_err(|error| CallerMmsReportProvenanceError::Projection { member, error })?;
    }
    Ok(count)
}
impl CallerMmsBoundDataSet<'_> {
    /// Capture one original BR cause using this pinned current definition. Source model version,
    /// definition identity, explicit revision, every ordered member/reference and any frozen-window
    /// proof are checked before polling. Nonempty history must have that same source proof.
    /// GI/integrity and BufTm share existing original clocks/projection/generated report/history
    /// engines; only successful admission consumes a cause/window/counter. No heap, I/O, callbacks,
    /// implicit purge, counter reset or authority/remote ConfRev inference occurs.
    /// # Errors
    /// Version/reference/membership/work/source/history provenance, original owner/time or capture.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep every original producer/model/history owner and explicit workspace independently borrowed"
    )]
    pub fn capture_report_history(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
        history: &mut CallerBrcbReportRuntime<'_, '_>,
        owner: CallerMmsReportAssociation,
        now: u64,
        binding: CallerMmsRcbBinding<'_>,
        workspace: CallerMmsNamedHistoryWorkspace<'_, '_, '_>,
    ) -> Result<CallerMmsHistoryCapture, CallerMmsNamedHistoryError> {
        self.capture_history_selected(
            model,
            runtime,
            history,
            Some(owner),
            now,
            binding,
            workspace,
        )
    }
    /// Read-only complete source preflight for a group of local BR captures. Checks current
    /// model/definition/revision, every ordered member/reference, existing history/window proof,
    /// association-independent source and both sample clocks. Does not observe time or fairness.
    /// Projection/value encoding capacity remains selected-turn admission, so a full history or
    /// short value buffer can yield without starving a healthy source. No output is published.
    /// # Errors
    /// Source visibility/provenance/member/work, absent buffering or clock refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original independent source owners and projection bounds explicit"
    )]
    pub fn validate_buffered_report_history(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        runtime: &CallerMmsReportRuntime<'_, '_, '_>,
        history: &CallerBrcbReportRuntime<'_, '_>,
        now: u64,
        binding: CallerMmsRcbBinding<'_>,
        members: &[CallerMmsSnapshotMember<'_>],
        projection: CallerMmsReadLimits,
    ) -> Result<(), CallerMmsNamedHistoryError> {
        if self.list().owner.is_some() {
            return Err(CallerMmsNamedHistoryError::Runtime(
                CallerMmsReportRuntimeError::Owner,
            ));
        }
        self.validate_history_source(model, runtime, history, binding, members, projection)?;
        runtime
            .validate_buffered_poll(now)
            .map_err(CallerMmsNamedHistoryError::Runtime)
    }
    fn validate_history_source(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        runtime: &CallerMmsReportRuntime<'_, '_, '_>,
        history: &CallerBrcbReportRuntime<'_, '_>,
        binding: CallerMmsRcbBinding<'_>,
        members: &[CallerMmsSnapshotMember<'_>],
        projection: CallerMmsReadLimits,
    ) -> Result<(super::CallerMmsReportProvenance, usize), CallerMmsNamedHistoryError> {
        use CallerMmsNamedHistoryError as Error;
        let proof = self
            .validate_rcb_provenance(model, binding, runtime)
            .map_err(Error::Provenance)?;
        if runtime.clock().config().class != ReportClass::Buffered
            || binding.reference.class() != ReportClass::Buffered
        {
            return Err(Error::History(CallerBrcbHistoryError::Members));
        }
        let count = validate_members(self, model, runtime, members, projection)
            .map_err(Error::Provenance)?;
        history
            .validate_provenance(Some(proof))
            .map_err(Error::History)?;
        Ok((proof, count))
    }
    /// Capture one persistent local BR cause, including while disconnected. Uses the same
    /// version-qualified definition/model/window/history gates as owner-driven capture.
    /// Requires explicit local buffering and an association-independent retained dataset.
    /// Local invocation grants no remote delivery, reservation or GI authority.
    /// # Errors
    /// Association-owned source, absent buffering, provenance, clock, projection or admission.
    #[allow(
        clippy::too_many_arguments,
        reason = "Original independent owners and caller workspace remain explicit"
    )]
    pub fn capture_buffered_report_history(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
        history: &mut CallerBrcbReportRuntime<'_, '_>,
        now: u64,
        binding: CallerMmsRcbBinding<'_>,
        workspace: CallerMmsNamedHistoryWorkspace<'_, '_, '_>,
    ) -> Result<CallerMmsHistoryCapture, CallerMmsNamedHistoryError> {
        if self.list().owner.is_some() {
            return Err(CallerMmsNamedHistoryError::Runtime(
                CallerMmsReportRuntimeError::Owner,
            ));
        }
        self.capture_history_selected(model, runtime, history, None, now, binding, workspace)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "One shared capture engine keeps local and remote provenance identical"
    )]
    fn capture_history_selected(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        runtime: &mut CallerMmsReportRuntime<'_, '_, '_>,
        history: &mut CallerBrcbReportRuntime<'_, '_>,
        owner: Option<CallerMmsReportAssociation>,
        now: u64,
        binding: CallerMmsRcbBinding<'_>,
        workspace: CallerMmsNamedHistoryWorkspace<'_, '_, '_>,
    ) -> Result<CallerMmsHistoryCapture, CallerMmsNamedHistoryError> {
        use CallerMmsNamedHistoryError as Error;
        let CallerMmsNamedHistoryWorkspace {
            members,
            projection,
            values,
            inclusion,
            time,
        } = workspace;
        let (proof, count) =
            self.validate_history_source(model, runtime, history, binding, members, projection)?;
        let header = history_header(runtime, binding, &time, count);
        let work = match owner {
            Some(owner) => runtime.prepare_next(owner, now),
            None => runtime.prepare_buffered_history(now),
        }
        .map_err(Error::Runtime)?;
        let (kind, reason, entry_id) = match work {
            CallerMmsReportRuntimeWork::Idle { .. } => {
                return Ok(CallerMmsHistoryCapture {
                    kind: CallerMmsHistoryCaptureKind::Idle,
                    reason: 0,
                    entry_id: [0; 8],
                });
            }
            CallerMmsReportRuntimeWork::Buffered(turn) => {
                let reason = turn.changes().reason_bits();
                let id = turn
                    .capture_history_bounded(history, header, &time, inclusion)
                    .map_err(Error::History)?;
                (CallerMmsHistoryCaptureKind::Buffered, reason, id)
            }
            CallerMmsReportRuntimeWork::Snapshot(turn) => {
                let reason = turn.reason();
                let plan = CallerMmsSnapshotReportPlan {
                    header,
                    members,
                    reason,
                    not_before: 0,
                    deadline: 0,
                };
                let id = turn
                    .capture_model_history_provenanced(
                        model,
                        history,
                        plan,
                        time,
                        projection,
                        values,
                        inclusion,
                        Some(proof),
                    )
                    .map_err(Error::Snapshot)?;
                (CallerMmsHistoryCaptureKind::Snapshot, reason, id)
            }
        };
        Ok(CallerMmsHistoryCapture {
            kind,
            reason,
            entry_id,
        })
    }
}

pub(super) fn history_header<'a>(
    runtime: &CallerMmsReportRuntime<'_, '_, '_>,
    binding: CallerMmsRcbBinding<'a>,
    time: &'a [u8; 6],
    count: usize,
) -> CallerIedReportHeader<'a> {
    CallerIedReportHeader {
        report_id: binding.report_id,
        class: ReportClass::Buffered,
        options: runtime
            .clock()
            .report_options()
            .unwrap_or(binding.options)
            .wire_bytes(),
        sequence: Some(runtime.clock().sequence()),
        timestamp: Some(time),
        data_set: Some(binding.data_set),
        buffer_overflow: Some(false),
        entry_id: None,
        configuration_revision: Some(binding.configuration_revision),
        subsequence: None,
        more_segments: false,
        member_count: count,
    }
}
