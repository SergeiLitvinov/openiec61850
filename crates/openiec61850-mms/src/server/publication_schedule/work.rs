//! Original-owner publication gates; each successful original engine commits its fair observation.
use super::{
    CallerMmsPublicationScheduleError, CallerMmsPublicationScheduler, CallerMmsPublicationTarget,
    cursor,
};
use crate::{
    caller_ied::report::CallerReportOutboxBatch,
    journal::CallerJournalStore,
    server::{
        CallerMmsBufferedPublication, CallerMmsLogControl, CallerMmsLogSampleError,
        CallerMmsLogSnapshot, CallerMmsModel, CallerMmsPreparedBufferedReport,
        CallerMmsPreparedReportSample, CallerMmsReportRuntimeWork, CallerMmsReportSampleError,
        CallerMmsSnapshotPublication,
    },
};

/// Selected original publication work and the exclusive scheduler gate. Read-only inspection
/// exposes the original header/reason/dirty range; no mutable ownership bypass escapes.
pub struct CallerMmsScheduled<'scheduler, Work> {
    turn: cursor::Turn<'scheduler>,
    index: usize,
    work: Work,
}
impl<Work> CallerMmsScheduled<'_, Work> {
    /// Stable original position in the supplied group.
    pub const fn index(&self) -> usize {
        self.index
    }
    /// Original polling time.
    pub fn now(&self) -> u64 {
        self.turn.now()
    }
    /// Read-only original turn/control for header/reason/window inspection.
    pub const fn work(&self) -> &Work {
        &self.work
    }
}
/// At most one due original producer. Dropping a selected gate retains work and yields fairness.
pub enum CallerMmsPublicationWork<'scheduler, 'work, 'slots, 'name, 'memory> {
    /// No due source; successful scheduler observation is already committed.
    Idle {
        /// Earliest original pending deadline.
        wake_at: Option<u64>,
    },
    /// One periodic original log control.
    Log(CallerMmsScheduled<'scheduler, &'work mut CallerMmsLogControl>),
    /// One original copied change window, bound to its original runtime.
    Buffered(
        CallerMmsScheduled<
            'scheduler,
            CallerMmsPreparedBufferedReport<'work, 'slots, 'name, 'memory>,
        >,
    ),
    /// One original integrity/GI snapshot with its original shared logical counter.
    Snapshot(CallerMmsScheduled<'scheduler, CallerMmsPreparedReportSample<'work>>),
}
impl CallerMmsPublicationScheduler {
    /// Select and exclusively bind one original producer. Every report owner and all clocks are
    /// preflighted before fairness changes. The report runtime performs its own fair cause
    /// selection among changes/integrity/GI. Publication uses only the existing original engines;
    /// successful publication commits scheduler time, while dropped/refused work yields its turn.
    /// # Errors
    /// Bounds, ownership/clock preflight, or selected original report preparation refusal.
    pub fn prepare_next<'scheduler, 'work, 'slots, 'name, 'memory>(
        &'scheduler mut self,
        now: u64,
        targets: &'work mut [CallerMmsPublicationTarget<'_, 'slots, 'name, 'memory>],
    ) -> Result<
        CallerMmsPublicationWork<'scheduler, 'work, 'slots, 'name, 'memory>,
        CallerMmsPublicationScheduleError,
    > {
        let selection =
            self.prepare_selection(now, targets.iter().map(CallerMmsPublicationTarget::source))?;
        let Some(index) = selection.index() else {
            // Selection retains only the cursor, so original deadlines can still be inspected.
            let wake_at = targets
                .iter()
                .filter_map(|target| match target.source() {
                    super::CallerMmsPublicationSource::Log(control) => control.integrity_at(),
                    super::CallerMmsPublicationSource::Report { runtime, .. }
                    | super::CallerMmsPublicationSource::BufferedHistory(runtime) => {
                        runtime.wake_at()
                    }
                })
                .min();
            selection.commit();
            return Ok(CallerMmsPublicationWork::Idle { wake_at });
        };
        let turn = selection.turn;
        match &mut targets[index] {
            CallerMmsPublicationTarget::Log(control) => {
                Ok(CallerMmsPublicationWork::Log(CallerMmsScheduled {
                    turn,
                    index,
                    work: &mut **control,
                }))
            }
            report => {
                let work = match report {
                    CallerMmsPublicationTarget::BufferedHistory(runtime) => {
                        runtime.prepare_buffered_history(now)
                    }
                    CallerMmsPublicationTarget::Report {
                        association,
                        runtime,
                    } => runtime.prepare_next(*association, now),
                    CallerMmsPublicationTarget::Log(_) => unreachable!("log selected above"),
                }
                .map_err(|error| CallerMmsPublicationScheduleError::Report { index, error })?;
                match work {
                    CallerMmsReportRuntimeWork::Idle { wake_at } => {
                        turn.commit();
                        Ok(CallerMmsPublicationWork::Idle { wake_at })
                    }
                    CallerMmsReportRuntimeWork::Buffered(work) => {
                        Ok(CallerMmsPublicationWork::Buffered(CallerMmsScheduled {
                            turn,
                            index,
                            work,
                        }))
                    }
                    CallerMmsReportRuntimeWork::Snapshot(work) => {
                        Ok(CallerMmsPublicationWork::Snapshot(CallerMmsScheduled {
                            turn,
                            index,
                            work,
                        }))
                    }
                }
            }
        }
    }
}
impl CallerMmsScheduled<'_, &mut CallerMmsLogControl> {
    /// Publish the selected complete original dataset to its explicitly engineered journal.
    /// No allocation/I/O. Failed projection/admission preserves original time/history/counter.
    /// # Errors
    /// Original snapshot projection, ID/time, profile or storage refusal.
    pub fn poll_snapshot(
        self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        journal: &mut CallerJournalStore<'_, '_, '_>,
        snapshot: CallerMmsLogSnapshot<'_, '_, '_, '_>,
    ) -> Result<bool, CallerMmsLogSampleError> {
        let committed = self
            .work
            .poll_snapshot(self.turn.now(), model, journal, snapshot)?;
        self.turn.commit();
        Ok(committed)
    }
}
impl CallerMmsScheduled<'_, CallerMmsPreparedReportSample<'_>> {
    /// Capture the selected complete model snapshot through the original history engine.
    /// Scheduler time commits only on success. This low-level path has explicit engineering;
    /// use selection plus bound-dataset capture for version-qualified source history.
    /// # Errors
    /// Original projection, complete metadata, encoding or retained-history admission.
    #[allow(
        clippy::too_many_arguments,
        reason = "Original history/model owners and caller scratch remain independently borrowed"
    )]
    pub fn capture_model_history(
        self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        history: &mut crate::server::CallerBrcbReportRuntime<'_, '_>,
        plan: crate::server::CallerMmsSnapshotReportPlan<'_>,
        time: &[u8; 6],
        projection: crate::server::CallerMmsReadLimits,
        values: &mut [crate::server::CallerMmsWriteBuffer<'_>],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], CallerMmsReportSampleError> {
        let receipt = self
            .work
            .capture_model_history(model, history, plan, time, projection, values, inclusion)?;
        self.turn.commit();
        Ok(receipt)
    }

    /// Publish one complete original integrity/GI snapshot, advancing its counter once.
    /// Refusal retains original cause/sequence/queue; report time/fairness may advance as usual.
    /// # Errors
    /// Original plan, model, projection, encoding or atomic outbox refusal.
    pub fn publish_snapshot_reports(
        self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        publication: CallerMmsSnapshotPublication<'_, '_, '_, '_, '_, '_>,
    ) -> Result<CallerReportOutboxBatch, CallerMmsReportSampleError> {
        let receipt = self.work.publish_snapshot_reports(model, publication)?;
        self.turn.commit();
        Ok(receipt)
    }
}
impl CallerMmsScheduled<'_, CallerMmsPreparedBufferedReport<'_, '_, '_, '_>> {
    /// Retain the selected original frozen BufTm event and commit scheduler time only after
    /// whole-record admission. Refusal preserves the event/counter and yields group fairness.
    /// # Errors
    /// Original history clock, metadata, encoding or capacity admission.
    pub fn capture_history_bounded(
        self,
        history: &mut crate::server::CallerBrcbReportRuntime<'_, '_>,
        header: crate::caller_ied::report::CallerIedReportHeader<'_>,
        time: &[u8; 6],
        inclusion: &mut [u8],
    ) -> Result<[u8; 8], crate::server::CallerBrcbHistoryError> {
        let receipt = self
            .work
            .capture_history_bounded(history, header, time, inclusion)?;
        self.turn.commit();
        Ok(receipt)
    }

    /// Publish the selected original dirty window without rereading live model values.
    /// # Errors
    /// Original metadata/segmentation/encoding or atomic outbox refusal.
    pub fn publish(
        self,
        publication: CallerMmsBufferedPublication<'_, '_, '_, '_, '_>,
    ) -> Result<Option<CallerReportOutboxBatch>, CallerMmsReportSampleError> {
        let receipt = self.work.publish(publication)?;
        self.turn.commit();
        Ok(receipt)
    }
}
