//! Explicit scoped journal selectors; the retained traversal owns the original whole query.
use super::{
    JournalCursor, JournalQuery, OPENIEC61850_STATUS_INVALID_ARGUMENT, OpenIec61850Bytes,
    OpenIec61850IedClient, OpenIec61850LogLimits, PendingLog, boundary, bytes, deadline, handle,
    ranges_overlap, transfer, valid_time,
};
use openiec61850_mms::{
    iec_values::MmsBinaryTime,
    journal::{JournalLimits, JournalStart, JournalStop},
    variable_access::ObjectName,
};

/// Unfiltered forward retained journal query. Names are exact MMS identifier octets, not an
/// IEC reference requiring rewriting. Optional lower cursor and count apply to the whole query.
/// Input spans are copied before return; detached-query getter spans are immutable borrowed views.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogQueryInput {
    /// 1=VMD-specific,2=domain-specific. Association-scoped recovery is unsupported.
    pub scope: u32,
    /// Must be zero; returned as zero.
    pub reserved: u32,
    /// Exact domain identifier, 1..256 bytes for scope=2; empty for scope=1.
    pub domain: OpenIec61850Bytes,
    /// Exact MMS item identifier, 1..256 bytes, including any intended dollar separators.
    pub item: OpenIec61850Bytes,
    /// Original exclusive lower cursor time, four/six octets; empty if after_entry_id is empty.
    pub after_time: OpenIec61850Bytes,
    /// Opaque original lower entry ID, 1..64 octets; empty together with after_time for none.
    pub after_entry_id: OpenIec61850Bytes,
    /// 0=no entry-count selector; positive values cap the complete query, not each association.
    /// Negative counts are accepted only by the extended selector API. Resource bounds apply.
    pub entry_count: i32,
    /// Must be zero; returned as zero.
    pub reserved_tail: u32,
}

/// Forward retained query with optional time selectors and an ordered variable filter.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogQuerySelectors {
    /// Original scope, lower cursor and optional count.
    pub base: OpenIec61850LogQueryInput,
    /// Inclusive BinaryTime start, four or six octets, or empty.
    pub start_time: OpenIec61850Bytes,
    /// Inclusive dated BinaryTime end, or empty. Requires a dated start and zero entry count.
    pub stop_time: OpenIec61850Bytes,
    /// Readable array of variable tag spans, each 1..256 bytes.
    pub filters: *const OpenIec61850Bytes,
    /// Number of variable tags, at most 256. Zero means unfiltered.
    pub filter_count: usize,
}

/// Unfiltered forward retained query starting at an inclusive opaque EntryID.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850LogEntryQuery {
    /// Original scope/name and optional positive count. Both after spans must be empty.
    pub base: OpenIec61850LogQueryInput,
    /// Required starting EntryID, 1..64 octets. Copied on admission.
    pub start_entry_id: OpenIec61850Bytes,
}

const EMPTY_SPAN: OpenIec61850Bytes = OpenIec61850Bytes {
    data: core::ptr::null(),
    length: 0,
};
pub(super) unsafe fn begin(
    client: *mut OpenIec61850IedClient,
    query: JournalQuery<'_>,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> Result<(), i32> {
    let limits = crate::application::logs::limits(bounds)?;
    let client = unsafe { handle(client)? };
    transfer::clock_key(&client.clock)?;
    crate::application::polling::require_idle(client)?;
    let end = deadline(&client.clock, timeout_ms)?;
    crate::application::polling::checkpoint(client, end)?;
    let traversal = client
        .client
        .begin_recoverable_query_log(query, limits, end)
        .map_err(|error| client.failure.record(error))?;
    crate::application::polling::register(client, 10, traversal.initial_invoke_id(), end);
    client.log_recovery = Some(traversal.recovery());
    client.log_query = Some(PendingLog::new(traversal, bounds.bytes, true));
    Ok(())
}
/// Begin explicitly scoped VMD/domain retained traversal without I/O. Inputs are copied, including
/// original exclusive cursor and positive whole-query count. No start/time/filter/reverse profile
/// is guessed. Uses the same external-clock, source-evidence and recovery lifecycle as the named
/// convenience begin; source/caller quotas and deadline are not refreshed by reconnection.
/// # Safety
/// Exclusive live client; all spans readable for their stated length and disjoint from its
/// allocation. The external clock/context must remain live and monotonic across handoffs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_recoverable_log_query(
    client: *mut OpenIec61850IedClient,
    input: OpenIec61850LogQueryInput,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> i32 {
    if input.entry_count < 0 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    unsafe {
        openiec61850_ied_client_begin_recoverable_log_selectors(
            client,
            OpenIec61850LogQuerySelectors {
                base: input,
                start_time: EMPTY_SPAN,
                stop_time: EMPTY_SPAN,
                filters: core::ptr::null(),
                filter_count: 0,
            },
            bounds,
            timeout_ms,
        )
    }
}

/// Begin a retained VMD/domain query with copied time selectors and variable tags, without I/O.
/// A filtered or time-bound query requires ordinary retained-anchor evidence for recovery.
/// A negative count requires no time selectors or filters and reverse retained-anchor evidence.
/// # Safety
/// Exclusive live client. The filter array and all spans are readable and disjoint from the
/// client allocation. The external clock/context must remain live and monotonic across handoffs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_recoverable_log_selectors(
    client: *mut OpenIec61850IedClient,
    selectors: OpenIec61850LogQuerySelectors,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> i32 {
    unsafe { begin_selectors(client, selectors, None, bounds, timeout_ms) }
}

/// Begin an unfiltered forward VMD/domain query with a copied inclusive EntryID.
/// Recovery requires ordinary retained-anchor evidence. The first nonempty page
/// must begin with this EntryID. Later requests continue from their exclusive cursor.
/// # Safety
/// Exclusive live client. Input spans are readable and disjoint from its allocation.
/// The external clock/context must remain live and monotonic across handoffs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_recoverable_log_entry(
    client: *mut OpenIec61850IedClient,
    input: OpenIec61850LogEntryQuery,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> i32 {
    unsafe {
        openiec61850_ied_client_begin_recoverable_log_entry_filtered(
            client,
            input,
            core::ptr::null(),
            0,
            bounds,
            timeout_ms,
        )
    }
}

/// Begin a forward VMD/domain query from an inclusive EntryID with copied variable tags.
/// The first nonempty page must include the starting entry as its first matching record.
/// Recovery requires ordinary retained-anchor evidence and preserves the original filter.
/// # Safety
/// Exclusive live client. All spans and the filter table must be readable and disjoint
/// from its allocation. The external clock/context must remain live across handoffs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_recoverable_log_entry_filtered(
    client: *mut OpenIec61850IedClient,
    input: OpenIec61850LogEntryQuery,
    filters: *const OpenIec61850Bytes,
    filter_count: usize,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> i32 {
    let selectors = OpenIec61850LogQuerySelectors {
        base: input.base,
        start_time: EMPTY_SPAN,
        stop_time: EMPTY_SPAN,
        filters,
        filter_count,
    };
    unsafe {
        begin_selectors(
            client,
            selectors,
            Some(input.start_entry_id),
            bounds,
            timeout_ms,
        )
    }
}

unsafe fn begin_selectors(
    client: *mut OpenIec61850IedClient,
    selectors: OpenIec61850LogQuerySelectors,
    entry_start: Option<OpenIec61850Bytes>,
    bounds: OpenIec61850LogLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let input = selectors.base;
        let overlaps_client = |data, length| {
            ranges_overlap(
                client.cast(),
                core::mem::size_of::<OpenIec61850IedClient>(),
                data,
                length,
            )
        };
        for span in [
            input.domain,
            input.item,
            input.after_time,
            input.after_entry_id,
            selectors.start_time,
            selectors.stop_time,
            entry_start.unwrap_or(EMPTY_SPAN),
        ] {
            if overlaps_client(span.data, span.length) {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
        }
        if !matches!(input.scope, 1 | 2)
            || input.reserved != 0
            || input.reserved_tail != 0
            || (input.entry_count < 0
                && (selectors.start_time.length != 0
                    || selectors.stop_time.length != 0
                    || selectors.filter_count != 0))
            || input.item.length == 0
            || (input.scope == 1 && input.domain.length != 0)
            || (input.scope == 2 && input.domain.length == 0)
            || (input.after_time.length == 0) != (input.after_entry_id.length == 0)
            || entry_start.is_some_and(|start| {
                start.length == 0 || input.after_time.length != 0 || input.entry_count < 0
            })
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let domain = unsafe { bytes(input.domain, 256)? };
        let item = unsafe { bytes(input.item, 256)? };
        let time = unsafe { bytes(input.after_time, 6)? };
        let entry_id = unsafe { bytes(input.after_entry_id, 64)? };
        let start = unsafe { bytes(selectors.start_time, 6)? };
        let entry_start = entry_start
            .map(|span| unsafe { bytes(span, 64) })
            .transpose()?;
        let stop = unsafe { bytes(selectors.stop_time, 6)? };
        if !start.is_empty() {
            valid_time(&start)?;
        }
        let stop = if stop.is_empty() {
            (input.entry_count != 0).then_some(JournalStop::Entries(input.entry_count))
        } else {
            let absolute = |value| {
                MmsBinaryTime::from_octets(value).and_then(MmsBinaryTime::unix_milliseconds_utc)
            };
            if input.entry_count != 0
                || !matches!((absolute(&start), absolute(&stop)), (Ok(start), Ok(stop)) if start <= stop)
            {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            Some(JournalStop::Time(&stop))
        };
        let filters =
            unsafe { copy_filters(selectors.filters, selectors.filter_count, overlaps_client)? };
        let filters: Vec<&[u8]> = filters.iter().map(Vec::as_slice).collect();
        if !time.is_empty() {
            valid_time(&time)?;
        }
        let cursor = (!time.is_empty()).then_some(JournalCursor { time, entry_id });
        let name = if input.scope == 1 {
            ObjectName::VmdSpecific(&item)
        } else {
            ObjectName::DomainSpecific {
                domain_id: &domain,
                item_id: &item,
            }
        };
        unsafe {
            begin(
                client,
                JournalQuery {
                    name,
                    start: entry_start
                        .as_deref()
                        .map(JournalStart::Entry)
                        .or_else(|| (!start.is_empty()).then_some(JournalStart::Time(&start))),
                    stop,
                    variables: &filters,
                    after: cursor.as_ref(),
                },
                bounds,
                timeout_ms,
            )
        }
    })
}

unsafe fn copy_filters(
    table: *const OpenIec61850Bytes,
    count: usize,
    overlaps_client: impl Fn(*const u8, usize) -> bool,
) -> Result<Vec<Vec<u8>>, i32> {
    let limits = JournalLimits::default();
    if count > limits.max_variables {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let mut filters = Vec::with_capacity(count);
    if count != 0 {
        let table_ptr = table.cast();
        let size = count * core::mem::size_of::<OpenIec61850Bytes>();
        if !table.is_aligned()
            || !crate::valid_byte_range(table_ptr, size)
            || overlaps_client(table_ptr, size)
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        for filter in unsafe { core::slice::from_raw_parts(table, count) } {
            if filter.length == 0 || overlaps_client(filter.data, filter.length) {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            filters.push(unsafe { bytes(*filter, limits.max_text)? });
        }
    }
    Ok(filters)
}
