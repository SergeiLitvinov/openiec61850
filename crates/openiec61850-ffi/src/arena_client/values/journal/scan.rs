//! Complete-only C collection reusing the original Rust traversal and typed admission.
use super::{
    BorrowedMmsRequest, FAILED, FILTERS, Infallible, MmsOperation,
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaJournalConfig,
    OpenIec61850ArenaJournalEntry, OpenIec61850ArenaJournalPage, OpenIec61850ArenaJournalQuery,
    OpenIec61850ArenaJournalVariable, c_void, decode_read_journal_borrowed,
    encode_read_journal_into, extent, limits, mem, output, ptr, publish_at, query, ranges_overlap,
    requirements, slice, state,
};
use crate::arena_client::{
    ArenaState, MmsPhase, OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, checkpoint,
    layout,
};
use openiec61850_mms::journal::{
    CallerJournalCursorSlot, CallerJournalTraversal, CallerJournalTraversalLimits,
    CallerJournalTraversalState, JournalLimits, decode_read_journal_request_borrowed,
};

/// Fixed storage and whole-query bounds; all limits are explicit, with no clamping.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalScanConfig {
    /// Per-page decoder profile and quotas; entry ID/text bounds must fit client PDU size.
    pub page: OpenIec61850ArenaJournalConfig,
    /// Accepted pages, including an empty terminal page; 1..64.
    pub maximum_pages: usize,
    /// Accepted entries across the query; 1..4096. One extra history slot retains initial after.
    pub maximum_entries: usize,
    /// Total retained complete response PDU octets; 1..67108864.
    pub maximum_pdu_bytes: usize,
    /// Logical comparisons charged by accepted pages; nonzero. Not a measured time budget.
    pub maximum_comparisons: usize,
    /// Storage for the immutable complete request PDU; 1..client maximum_pdu.
    pub maximum_query_bytes: usize,
}
/// Accounting and original ownership; no partial values or arena pointers are exposed.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaJournalScanProgress {
    /// 1 active, 2 complete (peer end or requested count), 3 failed/discarded.
    pub phase: u32,
    /// Original outstanding request is present, 0/1.
    pub has_pending: u32,
    /// Original pending ID, otherwise zero.
    pub invoke_id: u32,
    /// At least one request was admitted, 0/1.
    pub has_requests: u32,
    /// First admitted ID, otherwise zero.
    pub first_id: u32,
    /// Last admitted ID, otherwise zero.
    pub last_id: u32,
    /// Accepted complete pages.
    pub pages: usize,
    /// Accepted entries.
    pub entries: usize,
    /// Retained complete response octets.
    pub pdu_bytes: usize,
    /// Accepted logical cursor comparisons; preflight/commit may repeat this bounded work.
    pub comparisons: usize,
    /// Retained cursor count, including initial after when supplied.
    pub cursors: usize,
    /// Original absolute deadline, never refreshed.
    pub deadline_ms: u64,
}
pub(crate) struct JournalScan {
    pub(crate) traversal: CallerJournalTraversal<'static, 'static, 'static>,
    pub(crate) pending: Option<u32>,
    first: Option<u32>,
    last: Option<u32>,
    wire: JournalLimits,
    pages: &'static mut [u8],
    lengths: &'static mut [usize],
}
struct Storage {
    slots: usize,
    cursors: usize,
    lengths: usize,
    query: usize,
    pages: usize,
    end: usize,
}
fn storage(base: usize, c: OpenIec61850ArenaJournalScanConfig, pdu: usize) -> Option<Storage> {
    if !(1..=64).contains(&c.maximum_pages)
        || !(1..=4096).contains(&c.maximum_entries)
        || !(1..=67_108_864).contains(&c.maximum_pdu_bytes)
        || c.maximum_comparisons == 0
        || c.maximum_query_bytes == 0
        || c.maximum_query_bytes > pdu
        || c.page.encoding > 1
        || c.page.maximum_entries == 0
        || c.page.maximum_variables == 0
        || c.page.maximum_entry_id == 0
        || c.page.maximum_entry_id > pdu
        || c.page.maximum_text == 0
        || c.page.maximum_text > pdu
    {
        return None;
    }
    let align = |n: usize, a: usize| n.checked_add(a - 1).map(|n| n / a * a);
    let slots = align(base, mem::align_of::<CallerJournalCursorSlot<'_>>())?;
    let count = c.maximum_entries.checked_add(1)?;
    let cursors =
        slots.checked_add(count.checked_mul(mem::size_of::<CallerJournalCursorSlot<'_>>())?)?;
    let lengths = align(
        cursors.checked_add(count.checked_mul(c.page.maximum_entry_id.checked_add(6)?)?)?,
        mem::align_of::<usize>(),
    )?;
    let query = lengths.checked_add(c.maximum_pages.checked_mul(mem::size_of::<usize>())?)?;
    let pages = query.checked_add(c.maximum_query_bytes)?;
    let end = pages.checked_add(c.maximum_pdu_bytes)?;
    Some(Storage {
        slots,
        cursors,
        lengths,
        query,
        pages,
        end,
    })
}
fn progress(s: &JournalScan) -> OpenIec61850ArenaJournalScanProgress {
    let usage = s.traversal.usage();
    OpenIec61850ArenaJournalScanProgress {
        phase: match s.traversal.state() {
            CallerJournalTraversalState::Active => 1,
            CallerJournalTraversalState::Complete => 2,
            CallerJournalTraversalState::Cancelled => 3,
        },
        has_pending: u32::from(s.pending.is_some()),
        invoke_id: s.pending.unwrap_or(0),
        has_requests: u32::from(s.first.is_some()),
        first_id: s.first.unwrap_or(0),
        last_id: s.last.unwrap_or(0),
        pages: usage.pages,
        entries: usage.entries,
        pdu_bytes: usage.bytes,
        comparisons: usage.cursor_comparisons,
        cursors: s.traversal.history_len(),
        deadline_ms: s.traversal.deadline_ms(),
    }
}
pub(in crate::arena_client) fn journal_current(owner: &mut ArenaState, now: u64) -> bool {
    let Some(scan) = &mut owner.journal else {
        return true;
    };
    if now >= scan.traversal.deadline_ms()
        && scan.traversal.state() == CallerJournalTraversalState::Active
    {
        scan.traversal.cancel();
    }
    scan.traversal.state() != CallerJournalTraversalState::Cancelled
}
fn tick(owner: &mut ArenaState, now: u64) -> i32 {
    if checkpoint(owner, now, 0) != 0 {
        return owner.terminal;
    }
    if owner.journal.is_none() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if !journal_current(owner, now) {
        return FAILED;
    }
    0
}
/// Query complete client storage for immutable query, cursor history and retained response bank.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_journal_scan_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaJournalScanConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut l) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(required) = storage(l.bytes, config, client.maximum_pdu) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    l.bytes = required.end;
    l.alignment = l
        .alignment
        .max(mem::align_of::<CallerJournalCursorSlot<'_>>())
        .max(mem::align_of::<usize>());
    unsafe {
        out.write(l);
    }
    0
}
/// Bind an idle associated original client to one immutable query/deadline, with copied inputs.
/// No I/O, request ID or heap allocation. Other request/retention APIs remain fenced until end.
/// # Safety
/// Exclusive initialized enlarged stable/private region with layout alignment. Readable query
/// descriptors and extents are disjoint from the entire region and valid for this call.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep tail pointer preflight and disjoint storage initialization together"
)]
pub unsafe extern "C" fn openiec61850_arena_client_journal_scan_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaJournalScanConfig,
    request: OpenIec61850ArenaJournalQuery,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
        || s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
        || s.awaiting_data
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let framing = s
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    if framing.is_ended() || framing.pending_transmit_len() != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(required) = storage(s.storage_end, config, s.maximum_pdu) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.end
        || deadline_ms > s.deadline
        || now_ms >= deadline_ms
        || !arena.addr().is_multiple_of(
            mem::align_of::<CallerJournalCursorSlot<'_>>().max(mem::align_of::<usize>()),
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(wire) = config.page.limits(s) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let mut tags = [&[][..]; FILTERS];
    let Some(query) = (unsafe { query(arena, length, request, wire, &mut tags) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(n) = encode_read_journal_into(0, query, wire, s.item) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if n > config.maximum_query_bytes {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let query_pointer = unsafe { arena.cast::<u8>().add(required.query) };
    unsafe {
        ptr::copy_nonoverlapping(s.item.as_ptr(), query_pointer, n);
    }
    let Ok((_, query)) = decode_read_journal_request_borrowed(
        unsafe { slice::from_raw_parts(query_pointer, n) },
        wire,
    ) else {
        return FAILED;
    };
    let slots = unsafe {
        arena
            .byte_add(required.slots)
            .cast::<CallerJournalCursorSlot<'static>>()
    };
    let width = config.page.maximum_entry_id + 6;
    for i in 0..=config.maximum_entries {
        unsafe {
            slots
                .add(i)
                .write(CallerJournalCursorSlot::new(slice::from_raw_parts_mut(
                    arena.cast::<u8>().add(required.cursors + i * width),
                    width,
                )));
        }
    }
    let Ok(traversal) = CallerJournalTraversal::new(
        query,
        CallerJournalTraversalLimits {
            page: wire,
            max_pages: config.maximum_pages,
            max_entries: config.maximum_entries,
            max_bytes: config.maximum_pdu_bytes,
            max_cursor_comparisons: config.maximum_comparisons,
        },
        deadline_ms,
        unsafe { slice::from_raw_parts_mut(slots, config.maximum_entries + 1) },
    ) else {
        return FAILED;
    };
    let lengths = unsafe {
        slice::from_raw_parts_mut(
            arena.byte_add(required.lengths).cast::<usize>(),
            config.maximum_pages,
        )
    };
    lengths.fill(0);
    let pages = unsafe {
        slice::from_raw_parts_mut(
            arena.cast::<u8>().add(required.pages),
            config.maximum_pdu_bytes,
        )
    };
    s.journal = Some(JournalScan {
        traversal,
        pending: None,
        first: None,
        last: None,
        wire,
        pages,
        lengths,
    });
    0
}
/// Queue the next retained query using the original deadline and explicit original ID.
/// Refused admission changes no cursor, accounting or IDs. No I/O or replay.
/// # Safety
/// Exclusive live client/session; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_journal_scan_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaJournalScanProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        if let Some(scan) = &s.journal {
            unsafe {
                out.write(progress(scan));
            }
        }
        return status;
    }
    let bounds = limits(s);
    let Some(scan) = &mut s.journal else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if scan.pending.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(query) = scan.traversal.query(now_ms) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.runner
        .queue::<Infallible>(
            id,
            scan.traversal.deadline_ms(),
            BorrowedMmsRequest::ReadJournal {
                query,
                limits: scan.wire,
            },
            bounds,
        )
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    scan.pending = Some(id);
    scan.first.get_or_insert(id);
    scan.last = Some(id);
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Whole-page quota/cycle/native-copy preflight, then shared typed admission before ID retirement.
/// Refusal preserves DATA, original pending ID, previous pages and cursor/accounting state.
/// Confirmed errors/Reject use take_negative, which fails the session and hides retained values.
/// # Safety
/// Exclusive live client/session; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_journal_scan_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaJournalScanProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        if let Some(scan) = &s.journal {
            unsafe {
                out.write(progress(scan));
            }
        }
        return status;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(scan) = &mut s.journal else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(id) = scan.pending else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.runner.pending_operation(id) != Some(MmsOperation::ReadJournal) {
        return FAILED;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((wire_id, page)) = decode_read_journal_borrowed(payload, scan.wire) else {
        return FAILED;
    };
    // The typed runner below performs aggregate admission before retiring the invocation.
    if wire_id != id || requirements(id, page, scan.wire).is_none() {
        return FAILED;
    }
    let prior = scan.traversal.usage();
    let n = payload.len();
    if s.runner
        .accept_journal_response::<Infallible>(id, now_ms, &mut scan.traversal)
        .is_err()
    {
        return FAILED;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        s.terminal = FAILED;
        return FAILED;
    };
    scan.pages[prior.bytes..prior.bytes + n].copy_from_slice(payload);
    scan.lengths[prior.pages] = n;
    scan.pending = None;
    s.awaiting_data = false;
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Inspect accounting and recovery without exposing partial values. Deadline failure is latched.
/// # Safety
/// Exclusive live client/session; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_journal_scan_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaJournalScanProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    journal_current(s, s.last_now);
    let Some(scan) = &s.journal else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Copy only a complete observation, in peer order. No sorting or snapshot-isolation claim.
/// Returned ID and moreFollows are zero; encoded_size is the sum of accepted complete PDUs.
/// Capacity refusal changes only required totals and preserves the observation for repeated take.
/// # Safety
/// Exclusive live client/session; aligned writable arrays/metadata and byte bank mutually disjoint
/// and disjoint from the entire region. NULL arrays/bank only with zero capacity.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "C ABI uses independent explicit output banks"
)]
pub unsafe extern "C" fn openiec61850_arena_client_journal_scan_take(
    arena: *mut c_void,
    length: usize,
    entries: *mut OpenIec61850ArenaJournalEntry,
    entry_capacity: usize,
    variables: *mut OpenIec61850ArenaJournalVariable,
    variable_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaJournalPage,
) -> i32 {
    let Some(e) = extent(arena, length, entries, entry_capacity) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(v) = extent(arena, length, variables, variable_capacity) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(b) = extent(arena, length, bytes, byte_capacity) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let extents = [
        e,
        v,
        b,
        (out.cast(), mem::size_of::<OpenIec61850ArenaJournalPage>()),
    ];
    for (i, a) in extents.iter().enumerate() {
        for z in &extents[i + 1..] {
            if ranges_overlap(a.0, a.1, z.0, z.1) {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            }
        }
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(scan) = &s.journal else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if scan.traversal.state() != CallerJournalTraversalState::Complete || scan.pending.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let usage = scan.traversal.usage();
    let mut meta = OpenIec61850ArenaJournalPage {
        encoded_size: usage.bytes,
        ..Default::default()
    };
    let mut offset = 0;
    for n in &scan.lengths[..usage.pages] {
        let Ok((id, page)) =
            decode_read_journal_borrowed(&scan.pages[offset..offset + n], scan.wire)
        else {
            return FAILED;
        };
        let Some(required) = requirements(id, page, scan.wire) else {
            return FAILED;
        };
        let Some(variables) = meta.variables.checked_add(required.variables) else {
            return FAILED;
        };
        let Some(bytes) = meta.bytes.checked_add(required.bytes) else {
            return FAILED;
        };
        meta.entries += required.entries;
        meta.variables = variables;
        meta.bytes = bytes;
        offset += n;
    }
    if meta.entries > entry_capacity
        || meta.variables > variable_capacity
        || meta.bytes > byte_capacity
    {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let mut source = 0;
    let mut entry = 0;
    let mut cursor = (0, 0);
    for n in &scan.lengths[..usage.pages] {
        let Ok((_, page)) =
            decode_read_journal_borrowed(&scan.pages[source..source + n], scan.wire)
        else {
            return FAILED;
        };
        if !page.entries.is_empty() {
            unsafe {
                publish_at(
                    page,
                    scan.wire,
                    entries.add(entry),
                    variables,
                    bytes,
                    &mut cursor,
                );
            }
        }
        entry += page.entries.len();
        source += n;
    }
    unsafe {
        out.write(meta);
    }
    0
}
/// Release retained storage, optionally abandoning only the original pending ID locally.
/// cancel=0 refuses a pending operation; cancel=1 cancels that ID without wire Cancel, reconnect
/// or peer acknowledgement. Held DATA remains for explicit discard. No storage scrubbing.
/// # Safety
/// Exclusive live client/session; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_journal_scan_end(
    arena: *mut c_void,
    length: usize,
    cancel: u32,
    out: *mut OpenIec61850ArenaJournalScanProgress,
) -> i32 {
    if cancel > 1 || !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(scan) = &mut s.journal else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if let Some(id) = scan.pending {
        if cancel == 0 {
            unsafe {
                out.write(progress(scan));
            }
            return OPENIEC61850_STATUS_INVALID_STATE;
        }
        if s.runner.pending_operation(id).is_some() && s.runner.cancel::<Infallible>(id).is_err() {
            return FAILED;
        }
        scan.pending = None;
    }
    scan.traversal.cancel();
    unsafe {
        out.write(progress(scan));
    }
    s.journal = None;
    0
}
