//! Queue owned journal traversals and detach completed snapshots without I/O.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, boundary, bytes, deadline, handle,
    logs::{OpenIec61850Log, OpenIec61850LogLimits},
    mem, output, ranges_overlap, text,
};
use openiec61850_mms::{
    iec_values::MmsBinaryTime,
    ied::DataSetReference,
    ied::logs::LogQueryOutcome,
    journal::{JournalCursor, JournalQuery, JournalStart, JournalStop},
};

pub(super) struct PendingLog {
    pub traversal: Option<retained::Traversal>,
    pub maximum: usize,
    pub recoverable: bool,
    pub evidence: Option<openiec61850_mms::ied::logs::LogQueryHistoryEvidence>,
    pub assessment: Option<openiec61850_mms::ied::logs::LogHistoryAssessment>,
    pub cursor_view: Option<JournalCursor>,
}
pub(super) mod retained;
pub use retained::*;
fn valid_time(value: &[u8]) -> Result<(), i32> {
    MmsBinaryTime::from_octets(value)
        .map(|_| ())
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
}
fn begin(
    client: &mut OpenIec61850IedClient,
    query: JournalQuery<'_>,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> Result<(), i32> {
    let limits = super::logs::limits(bounds)?;
    super::polling::require_idle(client)?;
    let end = deadline(&client.clock, timeout_ms)?;
    super::polling::checkpoint(client, end)?;
    let traversal = client
        .client
        .begin_query_log(query, limits, end)
        .map_err(|error| client.failure.record(error))?;
    super::polling::register(client, 10, traversal.initial_invoke_id(), end);
    client.log_recovery = Some(traversal.recovery());
    client.log_query = Some(PendingLog::new(traversal, bounds.bytes, false));
    Ok(())
}
/// Queue a complete journal query by inclusive six-octet MMS time range, without I/O.
/// Operation=10 keeps the original invoke ID. poll_event publishes completion once;
/// take_log detaches its complete snapshot. No partial entries or raw client_result.
/// Inputs are copied; accepted polling begins invalidate an untaken previous snapshot.
/// Default explicit untagged journal profile; no peer-format detection or fallback.
/// # Safety
/// Exclusive live client; readable name and time spans. No output pointer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_log_by_time(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    start: OpenIec61850Bytes,
    end: OpenIec61850Bytes,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 259)? };
        let log =
            DataSetReference::parse(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let start: [u8; 6] = unsafe { bytes(start, 6)? }
            .try_into()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let end: [u8; 6] = unsafe { bytes(end, 6)? }
            .try_into()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        valid_time(&start)?;
        valid_time(&end)?;
        let order = |v: &[u8; 6]| {
            (
                u16::from_be_bytes([v[4], v[5]]),
                u32::from_be_bytes([v[0], v[1], v[2], v[3]]),
            )
        };
        if order(&start) > order(&end) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        begin(
            client,
            JournalQuery {
                name: log.object_name(),
                start: Some(JournalStart::Time(&start)),
                stop: Some(JournalStop::Time(&end)),
                variables: &[],
                after: None,
            },
            bounds,
            timeout_ms,
        )
    })
}
/// Queue journal traversal after an exclusive four/six-octet time and opaque entry ID.
/// Same operation/result contract as begin_log_by_time; no I/O or borrowed retention.
/// Ordinary completed peer/quota failures preserve the association; stop, malformed
/// wire or transport failure discards it. No request is replayed.
/// # Safety
/// Exclusive live client; readable name/time/ID spans. Entry ID must contain 1..64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_log_after(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    time: OpenIec61850Bytes,
    entry_id: OpenIec61850Bytes,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 259)? };
        let log =
            DataSetReference::parse(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let time = unsafe { bytes(time, 6)? };
        let entry_id = unsafe { bytes(entry_id, 64)? };
        valid_time(&time)?;
        if entry_id.is_empty() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let cursor = JournalCursor { time, entry_id };
        let client = unsafe { handle(client)? };
        begin(
            client,
            JournalQuery {
                name: log.object_name(),
                start: None,
                stop: None,
                variables: &[],
                after: Some(&cursor),
            },
            bounds,
            timeout_ms,
        )
    })
}
/// Move a successful polling result into a detached owned snapshot, exactly once.
/// No I/O. Pending/failed/already-taken results are invalid state and leave out untouched.
/// Snapshot and its views survive client destruction; destroy it with log_destroy.
/// # Safety
/// Exclusive live client, aligned writable out disjoint from the client handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_log(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850Log,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                mem::size_of::<*mut OpenIec61850Log>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let log = client
            .log_result
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe { output(out, log) }
    })
}

/// Scalar progress of the last accepted polling ReadJournal operation.
/// No partial entries are exposed; counts describe fully admitted pages.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850LogRecovery {
    /// Original operation ID used by completion events.
    pub initial_invoke_id: u32,
    /// Last admitted page request ID.
    pub invoke_id: u32,
    /// 1=in progress, 2=complete result, 3=failed, 4=abandoned.
    pub outcome: u32,
    /// Initialize to zero; always returned as zero.
    pub reserved: u32,
    /// Original absolute deadline.
    pub deadline_ms: u64,
    /// Admitted request count; not confirmed page count.
    pub requested_pages: u64,
    /// Fully admitted response pages, including an empty final page.
    pub accepted_pages: u64,
    /// Entries in fully admitted pages; not a partial result view.
    pub accepted_entries: u64,
    /// Complete encoded bytes from fully admitted pages.
    pub accepted_bytes: u64,
}
/// Copy last polling journal metadata without I/O, retry or error mutation.
/// Available during traversal and after completion/failure/snapshot transfer until
/// the next accepted polling begin. Invalid begin/getter calls preserve metadata.
/// No-query returns INVALID_STATE without modifying output.
/// # Safety
/// Exclusive live client; aligned writable out disjoint from the client allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_log_recovery(
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850LogRecovery,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                mem::size_of::<OpenIec61850LogRecovery>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        let saved = client
            .log_recovery
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let out = unsafe { handle(out)? };
        *out = recovery_info(*saved);
        Ok(())
    })
}
fn recovery_info(saved: openiec61850_mms::ied::logs::LogQueryRecovery) -> OpenIec61850LogRecovery {
    OpenIec61850LogRecovery {
        initial_invoke_id: saved.initial_invoke_id,
        invoke_id: saved.invoke_id,
        outcome: match saved.outcome {
            LogQueryOutcome::InProgress => 1,
            LogQueryOutcome::Confirmed => 2,
            LogQueryOutcome::Failed => 3,
            LogQueryOutcome::Abandoned => 4,
        },
        reserved: 0,
        deadline_ms: saved.deadline_ms,
        requested_pages: saved.requested_pages as u64,
        accepted_pages: saved.accepted_pages as u64,
        accepted_entries: saved.accepted_entries as u64,
        accepted_bytes: saved.accepted_bytes as u64,
    }
}
