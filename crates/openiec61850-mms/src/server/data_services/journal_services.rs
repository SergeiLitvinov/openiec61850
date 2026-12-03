//! Protected ReadJournal and logged Write share one caller model/list service profile.
use super::{
    BorrowedMmsRequest, BorrowedServerRequest, CallerMmsAccessPolicy, CallerMmsDataServiceError,
    CallerMmsLocalDataServices, CallerNamedListManagementPolicy,
};
use crate::server::CallerMmsServiceHandler;
use crate::{
    journal::{CallerJournalAccessPolicy, CallerJournalStore},
    server::CallerMmsJournalRecord,
};
impl<P: CallerMmsAccessPolicy + CallerNamedListManagementPolicy>
    CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Dispatch protected ReadJournal and atomically logged Write alongside normal data services.
    /// ReadJournal uses this runtime's fixed journal profile and the exact retained journal name;
    /// aggregate and every emitted entry must permit. Time conversion is explicit and follows
    /// the store's existing once-per-selector contract. The page fits the output capacity
    /// supplied by the caller, which the borrowed runner caps at the negotiated transmit budget.
    /// No names or authenticated context are guessed.
    /// Write requires an explicit record, even if no entries have been logged yet. Other services
    /// use normal dispatch. Read failure preserves the full output and both stores; policy/time
    /// callback effects are not rolled back. Wrap with `service_limits()` to keep codec quotas paired.
    /// # Errors
    /// Missing Write metadata, existing data-service errors or protected journal preflight/denial.
    pub fn handle_service_with_journal(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: Option<CallerMmsJournalRecord<'_>>,
        policy: &mut impl CallerJournalAccessPolicy,
        time_key: impl FnMut(&[u8]) -> Option<u64>,
    ) -> Result<usize, CallerMmsDataServiceError> {
        match request.value {
            BorrowedMmsRequest::ReadJournal { query, .. } => {
                let capacity = output.len().min(self.limits.read.max_response_bytes);
                let mut limits = self.limits.journal;
                limits.max_pdu_size = limits.max_pdu_size.min(capacity);
                journal
                    .encode_read_response_authorized_into(
                        request.invoke_id,
                        query,
                        time_key,
                        limits,
                        policy,
                        &mut output[..capacity],
                    )
                    .map_err(CallerMmsDataServiceError::Journal)
            }
            BorrowedMmsRequest::Write(_) => {
                let record = record.ok_or(CallerMmsDataServiceError::MissingJournalRecord)?;
                self.handle_service_logged(request, output, journal, record)
            }
            _ => self.handle_service(request, output),
        }
    }
}
