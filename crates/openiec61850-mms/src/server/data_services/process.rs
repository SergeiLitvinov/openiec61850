//! Trusted physical/process event publication through the original retained service owner.
use super::{CallerMmsDataServiceError, CallerMmsLocalDataServices};
use crate::{
    data::BorrowedDataValues,
    journal::CallerJournalStore,
    server::{CallerMmsJournalRecord, CallerMmsReportEventTarget, CallerMmsRoutedLogGroup},
    variable_access::BorrowedVariables,
};
impl<P> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P> {
    /// Stage physical inputs and atomically admit their detected changes into original RCBs
    /// and optional application-selected history. Uses retained service candidate buffers/limits.
    /// Peer permissions/policies remain unchanged; no peer callback or transport I/O runs.
    /// All bindings must explicitly describe the original source/update footprint and destination.
    /// Disabled reports still validate bindings and commit process values; history is explicit.
    /// # Errors
    /// Candidate, event, clock, window or journal refusal preserves all retained participants.
    /// Scratch and admission observations may change. Retry the complete uncommitted sample.
    pub fn stage_process_events(
        &mut self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsDataServiceError> {
        let prepared = self.model.prepare_process_update(
            variables,
            values,
            self.limits.write,
            self.buffers.write_scratch,
        )?;
        prepared
            .stage_report_events(now, targets, journal)
            .map_err(CallerMmsDataServiceError::ReportRuntime)
    }
    /// Atomically publish trusted process inputs to original RCB windows and routed LCB logs.
    /// Any number of LCBs may share each original journal; all distinct histories are admitted
    /// before model, producer clocks and report windows change. Uses the existing group engine.
    /// Local inputs are not subject to peer Write policy and do not generate MMS replies.
    /// No destination/source mapping, control authorization, time conversion or I/O is inferred.
    /// # Errors
    /// Model, route, LCB, projection, clock, aggregate history or report refusal preserves all
    /// retained participants. Scratch, permission callbacks for logs and observations may change.
    pub fn stage_process_events_routed_logs(
        &mut self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        now: u64,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        group: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<usize, CallerMmsDataServiceError> {
        let CallerMmsRoutedLogGroup {
            destinations,
            logs,
            pending,
        } = group;
        let prepared = self.model.prepare_process_update(
            variables,
            values,
            self.limits.write,
            self.buffers.write_scratch,
        )?;
        prepared
            .stage_report_events_routed_logs(now, targets, destinations, logs, pending)
            .map_err(CallerMmsDataServiceError::ReportRuntime)
    }
}
