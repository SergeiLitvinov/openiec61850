//! Detached bounded journal snapshots; result access never repeats a query.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OPERATION_FAILED, OpenIec61850Bytes,
    OpenIec61850IedClient, OperationContext, blocking, boundary, bytes, deadline, encode_data,
    handle, mem, output, ranges_overlap, text,
};
use openiec61850_mms::{
    ied::{DataSetReference, logs::LogQueryLimits},
    journal::{JournalCursor, JournalEntry, JournalName},
};
/// Owns complete query entries and pre-encoded variable Data values.
pub struct OpenIec61850Log {
    entries: Vec<JournalEntry>,
    values: Vec<Vec<Vec<u8>>>,
}
/// Complete-query quotas (zero is invalid).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogLimits {
    /// 1..256 requests.
    pub pages: usize,
    /// 1..4096 entries.
    pub entries: usize,
    /// 1..16777216 cumulative wire bytes and separately encoded value bytes.
    pub bytes: usize,
}
/// Borrowed entry metadata. All spans remain valid until log destruction.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogEntry {
    /// Opaque entry identifier.
    pub entry_id: OpenIec61850Bytes,
    /// Exact four/six-octet MMS TimeOfDay.
    pub time: OpenIec61850Bytes,
    /// BER ApplicationReference, without additional semantic inference.
    pub originating_application: OpenIec61850Bytes,
    /// 0=absent, 1=VMD, 2=domain-specific, 3=association-specific.
    pub event_scope: u32,
    /// Domain when event_scope=2; empty otherwise.
    pub event_domain: OpenIec61850Bytes,
    /// Exact event condition item/name.
    pub event_name: OpenIec61850Bytes,
    /// Event state when event_scope is nonzero.
    pub event_state: i64,
    /// 1 when annotation is present, including present-but-empty.
    pub has_annotation: u8,
    /// Exact annotation octets.
    pub annotation: OpenIec61850Bytes,
    /// Number of variable-tag/value pairs.
    pub variable_count: usize,
}
/// Borrowed variable data with complete MMS Data BER.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogVariable {
    /// Exact variable tag.
    pub tag: OpenIec61850Bytes,
    /// Complete BER Data value.
    pub value: OpenIec61850Bytes,
}
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
pub(super) fn limits(input: OpenIec61850LogLimits) -> Result<LogQueryLimits, i32> {
    if !(1..=256).contains(&input.pages)
        || !(1..=4096).contains(&input.entries)
        || !(1..=16 * 1024 * 1024).contains(&input.bytes)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(LogQueryLimits {
        max_pages: input.pages,
        max_entries: input.entries,
        max_bytes: input.bytes,
        ..Default::default()
    })
}
pub(super) fn snapshot(
    entries: Vec<JournalEntry>,
    maximum: usize,
    context: OperationContext<'_>,
) -> Result<OpenIec61850Log, i32> {
    let mut values = Vec::with_capacity(entries.len());
    let mut total = 0usize;
    for entry in &entries {
        context
            .checkpoint()
            .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
        let mut items = Vec::with_capacity(entry.variables.len());
        for variable in &entry.variables {
            let mut encoded = Vec::new();
            encode_data(&variable.value.as_borrowed(), &mut encoded)
                .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
            total = total
                .checked_add(encoded.len())
                .filter(|n| *n <= maximum)
                .ok_or(OPENIEC61850_STATUS_OPERATION_FAILED)?;
            items.push(encoded);
        }
        values.push(items);
    }
    Ok(OpenIec61850Log { entries, values })
}
/// Query a complete bounded log by inclusive six-octet MMS time range. Failure leaves out untouched.
/// The snapshot is detached from the connection; this is not an atomic peer-log snapshot.
/// # Safety
/// Exclusive live client; readable name/time spans; aligned writable out disjoint from all inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_log_by_time(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    start: OpenIec61850Bytes,
    end: OpenIec61850Bytes,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
    out: *mut *mut OpenIec61850Log,
) -> i32 {
    boundary(|| {
        if out.is_null() || !out.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let name = unsafe { text(name, 259)? };
        let log =
            DataSetReference::parse(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let start: [u8; 6] = unsafe { bytes(start, 6)? }
            .try_into()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let end: [u8; 6] = unsafe { bytes(end, 6)? }
            .try_into()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let limits = limits(bounds)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let deadline = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        let context = OperationContext::new(deadline, &client.clock, client.cancellation.as_ref());
        let entries = blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .query_log_by_time(&log, &start, &end, limits, context)
        .map_err(|error| client.failure.record(error))?;
        let result = snapshot(entries, bounds.bytes, context)?;
        unsafe { output(out, result) }
    })
}
/// Query after an exclusive time/entry cursor; keeps opaque entry identity unchanged.
/// # Safety
/// Same contracts as log_by_time. Time must contain 4 or 6 octets; entry ID 1..1024 octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_log_after(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    time: OpenIec61850Bytes,
    entry_id: OpenIec61850Bytes,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
    out: *mut *mut OpenIec61850Log,
) -> i32 {
    boundary(|| {
        if out.is_null() || !out.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let name = unsafe { text(name, 259)? };
        let log =
            DataSetReference::parse(&name).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let time = unsafe { bytes(time, 6)? };
        let entry_id = unsafe { bytes(entry_id, 1024)? };
        if !matches!(time.len(), 4 | 6) || entry_id.is_empty() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let cursor = JournalCursor { time, entry_id };
        let limits = limits(bounds)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let deadline = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        let context = OperationContext::new(deadline, &client.clock, client.cancellation.as_ref());
        let entries = blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .query_log_after_entry(&log, &cursor, limits, context)
        .map_err(|error| client.failure.record(error))?;
        let result = snapshot(entries, bounds.bytes, context)?;
        unsafe { output(out, result) }
    })
}
unsafe fn writable<T>(owner: *mut OpenIec61850Log, out: *mut T) -> Result<(), i32> {
    if out.is_null()
        || !out.is_aligned()
        || ranges_overlap(
            owner.cast(),
            mem::size_of::<OpenIec61850Log>(),
            out.cast(),
            mem::size_of::<T>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
/// Read snapshot size without I/O.
/// # Safety
/// Live exclusive log and disjoint aligned writable count.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_count(
    log: *mut OpenIec61850Log,
    count: *mut usize,
) -> i32 {
    boundary(|| {
        unsafe { writable(log, count)? };
        let log = unsafe { handle(log)? };
        unsafe { count.write(log.entries.len()) };
        Ok(())
    })
}
/// Borrow one entry; indices are zero based. No pointer may outlive the log.
/// # Safety
/// Live exclusive log and disjoint aligned writable out; do not modify borrowed bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_entry(
    log: *mut OpenIec61850Log,
    index: usize,
    out: *mut OpenIec61850LogEntry,
) -> i32 {
    boundary(|| {
        unsafe { writable(log, out)? };
        let log = unsafe { handle(log)? };
        let entry = log
            .entries
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let (scope, domain, name, state) = match &entry.event {
            None => (0, &[][..], &[][..], 0),
            Some((JournalName::Vmd(name), state)) => (1, &[][..], name.as_slice(), *state),
            Some((JournalName::Domain(domain, name), state)) => {
                (2, domain.as_slice(), name.as_slice(), *state)
            }
            Some((JournalName::Association(name), state)) => (3, &[][..], name.as_slice(), *state),
        };
        unsafe {
            out.write(OpenIec61850LogEntry {
                entry_id: span(&entry.cursor.entry_id),
                time: span(&entry.cursor.time),
                originating_application: span(&entry.originating_application),
                event_scope: scope,
                event_domain: span(domain),
                event_name: span(name),
                event_state: state,
                has_annotation: u8::from(entry.annotation.is_some()),
                annotation: span(entry.annotation.as_deref().unwrap_or(&[])),
                variable_count: entry.variables.len(),
            });
        };
        Ok(())
    })
}
/// Borrow a tag and complete BER value from an entry; valid until log destruction.
/// # Safety
/// Live exclusive log, disjoint aligned writable out; borrowed storage is read-only.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_variable(
    log: *mut OpenIec61850Log,
    entry: usize,
    index: usize,
    out: *mut OpenIec61850LogVariable,
) -> i32 {
    boundary(|| {
        unsafe { writable(log, out)? };
        let log = unsafe { handle(log)? };
        let variable = log
            .entries
            .get(entry)
            .and_then(|e| e.variables.get(index))
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let value = log
            .values
            .get(entry)
            .and_then(|e| e.get(index))
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe {
            out.write(OpenIec61850LogVariable {
                tag: span(&variable.tag),
                value: span(value),
            });
        };
        Ok(())
    })
}
/// Destroy snapshot; all borrowed entry/variable pointers become invalid. Null allowed.
/// # Safety
/// Unique live log; no concurrent calls or outstanding uses of borrowed pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_log_destroy(log: *mut OpenIec61850Log) {
    if !log.is_null() {
        drop(unsafe { Box::from_raw(log) });
    }
}
