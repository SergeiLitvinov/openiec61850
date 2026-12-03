//! Ready discovery/model/list/journal composition with paired typed quotas.
use super::{
    BorrowedMmsRequest, BorrowedServerRequest, CallerMmsAccessPolicy,
    CallerMmsDirectoryDataServiceError, CallerMmsDirectoryDataServices, CallerMmsDirectoryLimits,
    CallerMmsLocalDataServices, CallerMmsModelDirectoryPolicy, CallerMmsServiceHandler,
    CallerNamedListDirectoryPolicy, CallerNamedListManagementPolicy,
};
use crate::{
    journal::{CallerJournalAccessPolicy, CallerJournalStore},
    server::{CallerMmsJournalRecord, CallerMmsReportPublication},
};
impl<
    P: CallerMmsAccessPolicy
        + CallerNamedListManagementPolicy
        + CallerNamedListDirectoryPolicy
        + CallerMmsModelDirectoryPolicy,
> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Compose protected discovery/journal services with candidate-derived atomic Write reports.
    /// Reply/record/policy admission and saved-response recovery match the explicit-packet variant.
    /// No application report value is accepted; mappings, RCB metadata and triggers stay explicit.
    /// Non-Write services enqueue no report. Caller workspaces remain independently owned.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent discovery/journal/candidate/outbox regions retain explicit owners"
    )]
    pub fn with_discovery_journal_candidates<
        'a,
        'record: 'a,
        'slots: 'a,
        'queue: 'a,
        'plan: 'a,
        'value: 'a,
        'packet: 'a,
        J,
        F,
        M,
    >(
        &'a mut self,
        workspace: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        journal: &'a mut CallerJournalStore<'_, '_, '_>,
        read_policy: &'a mut J,
        mut time_key: F,
        mut records: M,
        reports: crate::server::CallerMmsCandidatePublication<
            'a,
            'slots,
            'queue,
            'plan,
            'value,
            'packet,
        >,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsDirectoryDataServiceError> + 'a,
    >
    where
        J: CallerJournalAccessPolicy + 'a,
        F: FnMut(&[u8]) -> Option<u64> + 'a,
        M: FnMut(BorrowedServerRequest<'_>) -> Option<CallerMmsJournalRecord<'record>> + 'a,
    {
        let (directory_limits, limits) = self.directory_profile(directory_limits);
        let crate::server::CallerMmsCandidatePublication {
            outbox,
            plans,
            projection,
            encoding,
            values,
            packets,
            inclusion,
            lengths,
            now,
        } = reports;
        let handler = move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            if let Some(result) =
                self.dispatch_discovery(request, workspace, directory_limits, output)
            {
                return result;
            }
            if let BorrowedMmsRequest::Write(write) = request.value {
                self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())
                    .map_err(CallerMmsDirectoryDataServiceError::Data)?;
                let record = records(request).ok_or(CallerMmsDirectoryDataServiceError::Data(
                    crate::server::CallerMmsDataServiceError::MissingJournalRecord,
                ))?;
                self.handle_service_candidate_published(
                    request,
                    output,
                    journal,
                    record,
                    crate::server::CallerMmsCandidatePublication {
                        outbox: &mut *outbox,
                        plans,
                        projection,
                        encoding,
                        values: &mut *values,
                        packets: &mut *packets,
                        inclusion: &mut *inclusion,
                        lengths: &mut *lengths,
                        now,
                    },
                )
                .map(|(n, _)| n)
                .map_err(CallerMmsDirectoryDataServiceError::Data)
            } else {
                self.handle_service_with_journal(
                    request,
                    output,
                    journal,
                    None,
                    read_policy,
                    &mut time_key,
                )
                .map_err(CallerMmsDirectoryDataServiceError::Data)
            }
        };
        CallerMmsDirectoryDataServices { handler, limits }
    }
    /// Bind discovery, model/list management, logged Write and protected ReadJournal in one handler.
    /// The view borrows every store/policy/workspace and allocates no memory. It pairs directory,
    /// journal, variable/Data and complete response limits with its typed adapter.
    /// Record metadata is requested only for typed Write, after positive reply size/result-slot
    /// preflight; refusal preserves the stores. Later model/permission/journal failures do not
    /// roll back metadata-factory effects. Returned record views must outlive this binding and
    /// cannot borrow transient receive bytes. Read time conversion runs only for time selectors.
    /// Use the existing negative responder and request-Reject adapter for explicit wire mappings.
    /// Saved replies must be retried without redispatch. Dropping the view releases all borrows.
    pub fn with_discovery_journal<'a, 'record: 'a, J, F, M>(
        &'a mut self,
        workspace: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        journal: &'a mut CallerJournalStore<'_, '_, '_>,
        read_policy: &'a mut J,
        mut time_key: F,
        mut records: M,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsDirectoryDataServiceError> + 'a,
    >
    where
        J: CallerJournalAccessPolicy + 'a,
        F: FnMut(&[u8]) -> Option<u64> + 'a,
        M: FnMut(BorrowedServerRequest<'_>) -> Option<CallerMmsJournalRecord<'record>> + 'a,
    {
        let (directory_limits, limits) = self.directory_profile(directory_limits);
        let handler = move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            if let Some(result) =
                self.dispatch_discovery(request, workspace, directory_limits, output)
            {
                return result;
            }
            let record = if let BorrowedMmsRequest::Write(write) = request.value {
                self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())
                    .map_err(CallerMmsDirectoryDataServiceError::Data)?;
                records(request)
            } else {
                None
            };
            self.handle_service_with_journal(
                request,
                output,
                journal,
                record,
                read_policy,
                &mut time_key,
            )
            .map_err(CallerMmsDirectoryDataServiceError::Data)
        };
        CallerMmsDirectoryDataServices { handler, limits }
    }
    /// Add explicit atomic report publication to the protected discovery/journal composition.
    /// Non-Write discovery/list/model/ReadJournal behavior is unchanged. Each successful Write
    /// commits model, one explicit journal record and the entire configured report batch together.
    /// Empty report entries mean no report trigger. Factory/policy effects are not rolled back;
    /// report metadata, candidate/data-set mapping and RCB lifecycle remain application-owned.
    /// Records are requested only after complete positive reply/result-slot preflight; paired
    /// negative responders preflight their own declared replies before entering this handler.
    /// Use saved-response retry without redispatch on lower queue pressure. No allocation/I/O occurs.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit independent discovery, journal, report and policy workspaces retain their original owners"
    )]
    pub fn with_discovery_journal_publication<
        'a,
        'record: 'a,
        'slots: 'a,
        'memory: 'a,
        'entry: 'a,
        J,
        F,
        M,
    >(
        &'a mut self,
        workspace: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        journal: &'a mut CallerJournalStore<'_, '_, '_>,
        read_policy: &'a mut J,
        mut time_key: F,
        mut records: M,
        reports: CallerMmsReportPublication<'a, 'slots, 'memory, 'entry>,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsDirectoryDataServiceError> + 'a,
    >
    where
        J: CallerJournalAccessPolicy + 'a,
        F: FnMut(&[u8]) -> Option<u64> + 'a,
        M: FnMut(BorrowedServerRequest<'_>) -> Option<CallerMmsJournalRecord<'record>> + 'a,
    {
        let (directory_limits, limits) = self.directory_profile(directory_limits);
        let CallerMmsReportPublication {
            outbox,
            entries,
            inclusion,
            lengths,
            now,
        } = reports;
        let handler = move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            if let Some(result) =
                self.dispatch_discovery(request, workspace, directory_limits, output)
            {
                return result;
            }
            if let BorrowedMmsRequest::Write(write) = request.value {
                self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())
                    .map_err(CallerMmsDirectoryDataServiceError::Data)?;
                let record = records(request).ok_or(CallerMmsDirectoryDataServiceError::Data(
                    crate::server::CallerMmsDataServiceError::MissingJournalRecord,
                ))?;
                self.handle_service_published(
                    request,
                    output,
                    journal,
                    record,
                    CallerMmsReportPublication {
                        outbox: &mut *outbox,
                        entries,
                        inclusion: &mut *inclusion,
                        lengths: &mut *lengths,
                        now,
                    },
                )
                .map(|(n, _)| n)
                .map_err(CallerMmsDirectoryDataServiceError::Data)
            } else {
                self.handle_service_with_journal(
                    request,
                    output,
                    journal,
                    None,
                    read_policy,
                    &mut time_key,
                )
                .map_err(CallerMmsDirectoryDataServiceError::Data)
            }
        };
        CallerMmsDirectoryDataServices { handler, limits }
    }
}
