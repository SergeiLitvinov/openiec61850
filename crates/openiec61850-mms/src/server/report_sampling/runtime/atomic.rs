//! Exclusive staged record permits for coordinated all-history commit.
use super::{CallerMmsReportRuntime, CallerMmsReportSampleClock};
use crate::server::{
    CallerBrcbReportRuntime, CallerMmsBoundDataSet, CallerMmsHistoryCapture,
    CallerMmsHistoryCaptureKind, CallerMmsModel, CallerMmsNamedHistoryError,
    CallerMmsNamedHistoryWorkspace, CallerMmsRcbBinding, CallerMmsReportWork,
    CallerMmsSnapshotReportPlan, brcb_history::PreparedAppend,
};

/// An exclusively bound local BR capture. All fallible encoding, history capacity, source
/// proof and clock work has completed in independent caller scratch. Original history,
/// eviction, source clock/fairness, window, sequence and ownership remain unchanged until
/// commit. Drop aborts; no callback, allocation or I/O occurs. No model or scratch-member
/// pointer is retained. Prepare all peers before committing a coordinated group.
#[must_use = "commit the complete prepared group, or drop to preserve every original owner"]
pub struct CallerMmsPreparedBufferedHistory<'turn, 'slots, 'name, 'memory, 'hs, 'hm, 'packet> {
    runtime: &'turn mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
    append: Option<PreparedAppend<'turn, 'hs, 'hm, 'packet>>,
    clock: CallerMmsReportSampleClock,
    clear: bool,
    now: u64,
    receipt: CallerMmsHistoryCapture,
}
impl CallerMmsPreparedBufferedHistory<'_, '_, '_, '_, '_, '_, '_> {
    /// Copied eventual logical capture receipt; no commit or delivery is implied.
    pub const fn receipt(&self) -> CallerMmsHistoryCapture {
        self.receipt
    }
    /// Publish the preflighted copied record and original source effects without refusal.
    /// # Panics
    /// Only if original exclusive clock/window invariants contradict completed preflight.
    pub fn commit(self) -> CallerMmsHistoryCapture {
        if let Some(append) = self.append {
            append.commit();
        }
        if self.clear {
            self.runtime
                .changes
                .clear(self.now)
                .expect("exclusive original window clock preflighted");
        }
        self.runtime.clock = self.clock;
        self.receipt
    }
}

impl CallerMmsBoundDataSet<'_> {
    /// Prepare one local BR capture with the original complete source/projection/encoder and
    /// history admission engines. The packet scratch must hold the complete normalized retained
    /// record, independently of snapshot-value scratch. It remains immutably borrowed until
    /// commit/drop; member/model/source views do not escape. Original source clocks/fairness,
    /// old history and pending causes/windows/counters are untouched, including on success.
    /// Idle creates an observation-only permit. Due integrity and frozen BufTm events share
    /// original cause arbitration; GI remains possible only for an already enabled peer.
    /// # Errors
    /// Complete named-source/clock validation, projection, encoding, staging or history quota.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original independent owners and caller staging lifetimes explicit"
    )]
    pub fn prepare_buffered_report_history<'turn, 'slots, 'name, 'memory, 'hs, 'hm, 'packet>(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        runtime: &'turn mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
        history: &'turn mut CallerBrcbReportRuntime<'hs, 'hm>,
        now: u64,
        binding: CallerMmsRcbBinding<'_>,
        workspace: CallerMmsNamedHistoryWorkspace<'_, '_, '_>,
        packet: &'packet mut [u8],
    ) -> Result<
        CallerMmsPreparedBufferedHistory<'turn, 'slots, 'name, 'memory, 'hs, 'hm, 'packet>,
        CallerMmsNamedHistoryError,
    > {
        use CallerMmsNamedHistoryError as Error;
        self.validate_buffered_report_history(
            model,
            runtime,
            history,
            now,
            binding,
            workspace.members,
            workspace.projection,
        )?;
        let proof = self
            .validate_rcb_provenance(model, binding, runtime)
            .map_err(Error::Provenance)?;
        let CallerMmsNamedHistoryWorkspace {
            members,
            projection,
            values,
            inclusion,
            time,
        } = workspace;
        let mut clock = runtime.clock.clone();
        let header =
            super::super::named_history::history_header(runtime, binding, &time, members.len());
        let (append, kind, reason, clear) = match clock
            .prepare_next(&runtime.changes, now)
            .map_err(|e| Error::Runtime(super::CallerMmsReportRuntimeError::Report(e)))?
        {
            CallerMmsReportWork::Idle { .. } => (None, CallerMmsHistoryCaptureKind::Idle, 0, false),
            CallerMmsReportWork::Buffered(turn) => {
                let reason = runtime.changes.reason_bits();
                let append = runtime
                    .changes
                    .prepare_history(history, turn.header(header), time, inclusion, packet)
                    .map_err(Error::History)?;
                turn.clock.advance_sequence();
                (
                    Some(append),
                    CallerMmsHistoryCaptureKind::Buffered,
                    reason,
                    true,
                )
            }
            CallerMmsReportWork::Snapshot(turn) => {
                let reason = turn.reason();
                let plan = CallerMmsSnapshotReportPlan {
                    header: turn.header(header),
                    members,
                    reason,
                    not_before: 0,
                    deadline: 0,
                };
                let append = model
                    .prepare_snapshot_history(
                        history,
                        plan,
                        time,
                        projection,
                        values,
                        inclusion,
                        Some(proof),
                        packet,
                    )
                    .map_err(|e| Error::Snapshot(super::CallerMmsReportSampleError::Snapshot(e)))?;
                if reason == 8 {
                    turn.clock.integrity_at = turn.next_integrity;
                } else {
                    turn.clock.gi_at = None;
                }
                turn.clock.advance_sequence();
                (
                    Some(append),
                    CallerMmsHistoryCaptureKind::Snapshot,
                    reason,
                    false,
                )
            }
        };
        let receipt = CallerMmsHistoryCapture {
            kind,
            reason,
            entry_id: append.as_ref().map_or([0; 8], PreparedAppend::entry_id),
        };
        Ok(CallerMmsPreparedBufferedHistory {
            runtime,
            append,
            clock,
            clear,
            now,
            receipt,
        })
    }
}

/// Group shape refusal before any prepared record, output or source effect is committed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsHistoryGroupError {
    /// More than 64 permits, or output count differs from the permit count.
    Bounds,
    /// One expected permit is absent; drop remaining permits to abort or complete preparation.
    Incomplete {
        /// Original missing position.
        index: usize,
    },
}
impl core::fmt::Display for CallerMmsHistoryGroupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "history group: {self:?}")
    }
}
impl core::error::Error for CallerMmsHistoryGroupError {}

/// Commit a complete caller-owned permit array, atomically with respect to all fallible work.
/// Safe exclusive borrows prevent duplicate runtime/history/packet owners. Shape checks precede
/// every mutation; failure preserves permits and output. Success consumes all permits and
/// returns the number of non-idle events. Empty groups succeed. No allocation or callbacks.
/// # Errors
/// Excess permits, output count mismatch or any missing permit.
/// # Panics
/// Only if exclusive prepared source/window invariants contradict complete group preflight.
pub fn commit_caller_buffered_history_group(
    permits: &mut [Option<CallerMmsPreparedBufferedHistory<'_, '_, '_, '_, '_, '_, '_>>],
    output: &mut [CallerMmsHistoryCapture],
) -> Result<usize, CallerMmsHistoryGroupError> {
    if permits.len() > 64 || permits.len() != output.len() {
        return Err(CallerMmsHistoryGroupError::Bounds);
    }
    if let Some(index) = permits.iter().position(Option::is_none) {
        return Err(CallerMmsHistoryGroupError::Incomplete { index });
    }
    let mut count = 0;
    for (permit, output) in permits.iter_mut().zip(output) {
        *output = permit
            .take()
            .expect("complete exclusively borrowed permit group")
            .commit();
        count += usize::from(output.kind != CallerMmsHistoryCaptureKind::Idle);
    }
    Ok(count)
}
