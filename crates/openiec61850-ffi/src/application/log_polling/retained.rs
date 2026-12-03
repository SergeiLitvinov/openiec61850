//! Owned retained traversal; delegates all journal/recovery decisions to the MMS implementation.
use super::{
    DataSetReference, JournalCursor, JournalQuery, LogQueryOutcome,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, OpenIec61850LogLimits, PendingLog, boundary, bytes, deadline, handle,
    mem, output, ranges_overlap, text, valid_time,
};
use crate::application::transport::OwnedTransport;
use crate::application::{MonotonicClock, OPENIEC61850_STATUS_OPERATION_FAILED, OperationContext};
use openiec61850_mms::ied::IedClient;
use openiec61850_mms::ied::{
    blocking::IedError,
    logs::{
        LogHistoryObservation, LogHistoryProfile, LogHistoryReason, LogHistoryStatus,
        LogQueryCheckpoint, LogQueryContinuation, LogQueryEvent, LogQueryRecovery,
        LogQueryRecoveryState, LogQueryResumeError, LogRecoveredQuery,
    },
};
use std::io;
mod source;
pub use source::*;
mod query;
pub use query::*;
mod transfer;
pub use transfer::*;
#[cfg(test)]
pub(in crate::application) mod tests;

#[allow(
    clippy::large_enum_variant,
    reason = "Keep the existing ordinary traversal inline without another allocation"
)]
pub(in crate::application) enum Traversal {
    Initial(LogQueryContinuation<io::Error>),
    Resumed(Box<LogRecoveredQuery<io::Error>>),
}
impl PendingLog {
    pub(in crate::application) fn new(
        operation: LogQueryContinuation<io::Error>,
        maximum: usize,
        recoverable: bool,
    ) -> Self {
        Self {
            traversal: Some(Traversal::Initial(operation)),
            maximum,
            recoverable,
            evidence: None,
            assessment: None,
            cursor_view: None,
        }
    }
    pub(in crate::application) fn recovery(&self) -> Result<LogQueryRecovery, i32> {
        match self.traversal.as_ref() {
            Some(Traversal::Initial(q)) => Ok(q.recovery()),
            Some(Traversal::Resumed(q)) => Ok(q.recovery()),
            None => Err(OPENIEC61850_STATUS_INVALID_STATE),
        }
    }
    pub(in crate::application) fn poll(
        &mut self,
        client: &mut IedClient<OwnedTransport>,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<LogQueryEvent, IedError<io::Error>> {
        self.cursor_view = None;
        match self.traversal.as_mut() {
            Some(Traversal::Initial(q)) => q.poll(client, context, now_ms),
            Some(Traversal::Resumed(q)) => {
                match q.poll(client, context, now_ms, self.evidence.take().as_ref()) {
                    Ok(value) => Ok(value),
                    Err(LogQueryResumeError::Operation(error)) => Err(error),
                    Err(LogQueryResumeError::History(value)) => {
                        self.assessment = Some(value);
                        Err(IedError::Invalid("journal source history refused"))
                    }
                    Err(LogQueryResumeError::Invalid(_)) => {
                        Err(IedError::Invalid("journal recovery state refused"))
                    }
                }
            }
            None => Err(IedError::Invalid("missing journal traversal")),
        }
    }
    pub(in crate::application) fn abandon(
        &mut self,
        client: &mut IedClient<OwnedTransport>,
    ) -> Result<(), &'static str> {
        match self.traversal.as_mut() {
            Some(Traversal::Initial(q)) => q.abandon(client),
            Some(Traversal::Resumed(q)) => q.abandon(client),
            None => Err("missing journal traversal"),
        }
    }
    fn journal(&self, maximum: usize) -> Result<&openiec61850_mms::journal::JournalName, i32> {
        source::context_bound(maximum)?;
        match self.traversal.as_ref() {
            Some(Traversal::Initial(q)) => Ok(q
                .checkpoint_identity(maximum)
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?
                .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?
                .0),
            Some(Traversal::Resumed(q)) => {
                let name = q.checkpoint().journal();
                let size = match name {
                    openiec61850_mms::journal::JournalName::Vmd(v)
                    | openiec61850_mms::journal::JournalName::Association(v) => Some(v.len()),
                    openiec61850_mms::journal::JournalName::Domain(a, b) => {
                        a.len().checked_add(b.len())
                    }
                };
                if size.is_none_or(|n| n > maximum) {
                    return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
                }
                Ok(name)
            }
            None => Err(OPENIEC61850_STATUS_INVALID_STATE),
        }
    }
    fn failure(
        &mut self,
        error: LogQueryResumeError<io::Error>,
        failure: &mut crate::application::errors::ClientFailure,
    ) -> i32 {
        match error {
            LogQueryResumeError::Operation(error) => failure.record(error),
            LogQueryResumeError::History(value) => {
                self.assessment = Some(value);
                OPENIEC61850_STATUS_OPERATION_FAILED
            }
            LogQueryResumeError::Invalid(_) => OPENIEC61850_STATUS_INVALID_STATE,
        }
    }
}
fn check_out<T, U>(owner: *mut T, out: *mut U) -> Result<(), i32> {
    if out.is_null()
        || !out.is_aligned()
        || ranges_overlap(
            owner.cast(),
            mem::size_of::<T>(),
            out.cast(),
            mem::size_of::<U>(),
        )
    {
        Err(OPENIEC61850_STATUS_INVALID_ARGUMENT)
    } else {
        Ok(())
    }
}
/// Begin opt-in retained forward traversal of a domain journal (LD/LN.log), without transport I/O.
/// The source-history APIs must qualify accepted pages before later recovery. Whole-query
/// bounds and original deadline apply across all handoffs. Ordinary begin APIs are unchanged.
/// Uses an external application clock: recovery requires the same callback/context clock domain.
/// # Safety
/// Exclusive live client; readable name span. Clock callback/context must outlive its clients.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_recoverable_log(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 259)? };
        let name =
            DataSetReference::parse(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        if !matches!(
            name.object_name(),
            openiec61850_mms::variable_access::ObjectName::DomainSpecific { .. }
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        unsafe {
            query::begin(
                client,
                JournalQuery {
                    name: name.object_name(),
                    start: None,
                    stop: None,
                    variables: &[],
                    after: None,
                },
                bounds,
                timeout_ms,
            )
        }
    })
}
/// Discard the current owned journal query, including privately retained transport-failed data.
/// No retry/cleanup write occurs; unfinished ownership disposes its association. Other operations
/// are untouched. Ends pending execution synchronously, without another completion event.
/// All borrowed journal cursor views expire.
/// # Safety
/// Exclusive live client, without concurrent poll/callback reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_abandon_log(
    client: *mut OpenIec61850IedClient,
) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        let mut query = client
            .log_query
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        query
            .abandon(&mut client.client)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_STATE)?;
        client.log_recovery = Some(query.recovery()?);
        client.pending = None;
        Ok(())
    })
}
