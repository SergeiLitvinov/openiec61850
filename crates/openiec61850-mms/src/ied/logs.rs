//! Whole-query log traversal with bounded exclusive continuation and owned results.
#[cfg(feature = "std")]
use super::{DataSetReference, blocking::IedError};
#[cfg(feature = "std")]
use crate::ied::blocking::BlockingIedClient;
use crate::journal::JournalLimits;
#[cfg(feature = "std")]
use crate::journal::{JournalCursor, JournalEntry, JournalQuery, JournalStart, JournalStop};
#[cfg(feature = "std")]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use openiec61850_platform::{ByteStream, OperationContext};
mod history;
mod polling;
#[doc(inline)]
pub use crate::journal::{
    LogHistoryAssessment, LogHistoryProfile, LogHistoryReason, LogHistoryStatus,
};
pub use history::{
    LogHistoryAnchor, LogHistoryCaptureError, LogHistoryObservation, LogHistorySnapshot,
};
pub use polling::{
    LogQueryCheckpoint, LogQueryContinuation, LogQueryEvent, LogQueryHistoryEvidence,
    LogQueryHistoryStage, LogQueryOutcome, LogQueryRecovery, LogQueryRecoveryState,
    LogQueryResumeError, LogRecoveredQuery,
};

/// Aggregate log query limits; peer pages never silently reset these budgets.
#[derive(Clone, Copy, Debug)]
pub struct LogQueryLimits {
    /// Maximum page requests.
    pub max_pages: usize,
    /// Maximum retained entries.
    pub max_entries: usize,
    /// Maximum cumulative response bytes.
    pub max_bytes: usize,
    /// Per-page field limits and explicit variable tagging.
    pub page: JournalLimits,
}
impl Default for LogQueryLimits {
    fn default() -> Self {
        Self {
            max_pages: 256,
            max_entries: 4096,
            max_bytes: 16 * 1024 * 1024,
            page: JournalLimits::default(),
        }
    }
}
#[cfg(feature = "std")]
impl<S: ByteStream> BlockingIedClient<'_, S> {
    /// Query all bounded pages with one fixed range/deadline and exclusive time/entry cursor.
    /// Returns no partial success on failure; does not claim an atomic changing-log snapshot.
    /// # Errors
    /// Duplicate/cycling cursor, total limit, malformed page, cancellation or peer failure.
    pub fn query_log(
        &mut self,
        query: JournalQuery<'_>,
        limits: LogQueryLimits,
        context: OperationContext<'_>,
    ) -> Result<Vec<JournalEntry>, IedError<S::Error>> {
        let mut traversal = self
            .client
            .begin_query_log(query, limits, context.deadline_ms())?;
        loop {
            match traversal.poll(self.client, context, context.now_ms())? {
                LogQueryEvent::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                LogQueryEvent::Progress => {}
                LogQueryEvent::InformationReport(report) => {
                    let Some(handler) = &mut self.reports else {
                        traversal.abandon(self.client).map_err(IedError::Invalid)?;
                        return Err(IedError::Invalid("report handler required"));
                    };
                    handler(report);
                }
                LogQueryEvent::Complete(entries) => return Ok(entries),
            }
        }
    }

    /// IEC QueryLogByTime convenience; log name uses LD/LN.log mapping.
    /// # Errors
    /// Invalid interval/time, quota, continuation, service or transport error.
    pub fn query_log_by_time(
        &mut self,
        log: &DataSetReference,
        start: &[u8; 6],
        end: &[u8; 6],
        limits: LogQueryLimits,
        context: OperationContext<'_>,
    ) -> Result<Vec<JournalEntry>, IedError<S::Error>> {
        let order = |time: &[u8; 6]| {
            (
                u16::from_be_bytes([time[4], time[5]]),
                u32::from_be_bytes([time[0], time[1], time[2], time[3]]),
            )
        };
        if order(start) > order(end) {
            return Err(IedError::Invalid("reversed log time range"));
        }
        self.query_log(
            JournalQuery {
                name: log.object_name(),
                start: Some(JournalStart::Time(start)),
                stop: Some(JournalStop::Time(end)),
                variables: &[],
                after: None,
            },
            limits,
            context,
        )
    }
    /// IEC QueryLogAfterEntry convenience; entry ID remains opaque.
    /// # Errors
    /// Invalid cursor, exceeded limits, service, cancellation or transport error.
    pub fn query_log_after_entry(
        &mut self,
        log: &DataSetReference,
        after: &JournalCursor,
        limits: LogQueryLimits,
        context: OperationContext<'_>,
    ) -> Result<Vec<JournalEntry>, IedError<S::Error>> {
        self.query_log(
            JournalQuery {
                name: log.object_name(),
                start: None,
                stop: None,
                variables: &[],
                after: Some(after),
            },
            limits,
            context,
        )
    }
}
