//! One protected Write transaction for qualified report sources and original log destinations.
use super::{
    BorrowedServerRequest, CallerMmsAccessPolicy, CallerMmsDataServiceError,
    CallerMmsLocalDataServices, CallerNamedListManagementPolicy,
};
use crate::server::{
    CallerMmsLogEventTarget, CallerMmsPreparedLogEvent, CallerMmsRcbBinding,
    CallerMmsReportEventTarget, CallerNamedListIdentity,
};

impl<P: CallerMmsAccessPolicy + CallerNamedListManagementPolicy>
    CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Protected explicit/named Write with distinct original LCB/journal destinations and
    /// unqualified report windows. Reply and authorization precede all shared admissions.
    /// Pending slots must start empty and are released on success/refusal. Non-Write requests
    /// retain normal dispatch without observing source clocks. Saved ACKs drain without replay.
    /// # Errors
    /// Reply/model/policy, workspace, report/log projection, clock or journal refusal.
    pub fn handle_service_buffered_group_lcbs<'work, 'name, 'slots, 'memory>(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        logs: &'work mut [CallerMmsLogEventTarget<'_, 'name, 'slots, 'memory, '_, '_, '_>],
        pending: &mut [Option<CallerMmsPreparedLogEvent<'work, 'name, 'slots, 'memory>>],
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        self.handle_service_buffered_logs(request, output, targets, now, None, logs, pending)
    }

    /// Protected explicit/named Write with qualified original report sources and one original
    /// LCB/journal. Resolves retained identities under the same registry borrow before staging;
    /// source, model, report and log reservations all precede one atomic publication.
    /// Non-Write retains normal dispatch. Drain saved ACKs without redispatching a mutation.
    /// # Errors
    /// Reply/model/policy, stale/private/mismatched sources, window/log/history or clock refusal.
    pub fn handle_service_buffered_named_group_lcb(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        sources: &[(CallerNamedListIdentity, CallerMmsRcbBinding<'_>)],
        log: CallerMmsLogEventTarget<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        self.handle_service_buffered_named_group_lcbs(
            request,
            output,
            targets,
            now,
            sources,
            &mut [log],
            &mut [None],
        )
    }

    /// One protected Write for multiple qualified report windows and distinct original
    /// LCB/journal destinations. Exact source order/count, membership, current model/definition
    /// versions and RCB configuration revisions are validated by the original transaction.
    /// Late log refusal preserves every model/window/journal/proof/counter for retry; transient
    /// source stamps and prepared-log slots are released on every return. No heap or I/O.
    /// Non-Write uses normal dispatch; no alternate authorization/encoder is introduced.
    /// # Errors
    /// Reply/authorization, source resolution/projection, staging or any report/log admission.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep protected Write, qualified sources, original report/log owners and explicit scratch together"
    )]
    pub fn handle_service_buffered_named_group_lcbs<'work, 'name, 'slots, 'memory>(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        sources: &[(CallerNamedListIdentity, CallerMmsRcbBinding<'_>)],
        logs: &'work mut [CallerMmsLogEventTarget<'_, 'name, 'slots, 'memory, '_, '_, '_>],
        pending: &mut [Option<CallerMmsPreparedLogEvent<'work, 'name, 'slots, 'memory>>],
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        self.handle_service_buffered_logs(
            request,
            output,
            targets,
            now,
            Some(sources),
            logs,
            pending,
        )
    }
}
