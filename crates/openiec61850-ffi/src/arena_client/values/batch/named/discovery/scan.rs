//! Whole-name traversal bound to the original C arena and shared scan/client engines.
use super::{
    FAILED, Infallible, OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaIdentifier, OpenIec61850ArenaNamePage,
    OpenIec61850ArenaNameQuery, c_void, checkpoint, mem, output, ptr, query, state, valid_outputs,
};
use crate::arena_client::{
    BorrowedMmsRequest, MmsPhase, NameScan, OpenIec61850ArenaClientConfig,
    OpenIec61850ArenaClientLayout, layout, slice,
};
use openiec61850_mms::{
    services::{
        CallerNameListScan, CallerNameListScanLimits, CallerNameListScanState, CallerNameListSlot,
        NameListLimits, ObjectScope, encode_get_name_list_request_into,
    },
    variable_access::VariableAccessLimits,
};
/// Explicit whole-query storage/work/page budgets; all limits are nonzero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaNameScanConfig {
    /// Accepted pages, 1..=1048576; a continuing last permitted page is rejected.
    pub maximum_pages: usize,
    /// Stored identifiers, 1..=1048576.
    pub maximum_identifiers: usize,
    /// Total copied name bytes, 1..=67108864.
    pub maximum_name_bytes: usize,
    /// Cumulative exact comparisons on accepted pages; retries consume no accounting.
    pub maximum_comparisons: usize,
    /// Per-page identifier count, 1..=1024.
    pub maximum_page_identifiers: usize,
    /// Per-identifier octets, 1..=256.
    pub maximum_identifier_length: usize,
}
/// Whole-query progress, without exposing partial names or receive pointers.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaNameScanProgress {
    /// 1 active, 2 complete, 3 cancelled by a correlated negative.
    pub state: u32,
    /// 0 absent, 1 one owned page request is pending.
    pub has_pending: u32,
    /// Original owned page ID when has_pending is one.
    pub invoke_id: u32,
    /// Accepted pages only.
    pub pages: usize,
    /// Stored identifiers; available for copying only after completion.
    pub identifiers: usize,
    /// Stored name bytes.
    pub name_bytes: usize,
    /// Comparisons on accepted pages.
    pub comparisons: usize,
    /// Original absolute query deadline; no renewal across pages.
    pub deadline_ms: u64,
}
pub(crate) fn bounds(c: OpenIec61850ArenaNameScanConfig) -> Option<CallerNameListScanLimits> {
    if !(1..=1_048_576).contains(&c.maximum_pages)
        || !(1..=1_048_576).contains(&c.maximum_identifiers)
        || !(1..=67_108_864).contains(&c.maximum_name_bytes)
        || c.maximum_comparisons == 0
        || !(1..=1024).contains(&c.maximum_page_identifiers)
        || !(1..=256).contains(&c.maximum_identifier_length)
    {
        return None;
    }
    Some(CallerNameListScanLimits {
        max_pages: c.maximum_pages,
        max_identifiers: c.maximum_identifiers,
        max_name_bytes: c.maximum_name_bytes,
        max_name_comparisons: c.maximum_comparisons,
        page: NameListLimits {
            max_identifiers: c.maximum_page_identifiers,
            max_identifier_length: c.maximum_identifier_length,
        },
    })
}
fn storage(end: usize, c: OpenIec61850ArenaNameScanConfig) -> Option<(usize, usize, usize)> {
    bounds(c)?;
    let alignment = mem::align_of::<CallerNameListSlot>();
    let slots = end.checked_add(alignment - 1)? / alignment * alignment;
    let domain = slots
        .checked_add(mem::size_of::<CallerNameListSlot>().checked_mul(c.maximum_identifiers)?)?;
    let bytes = domain.checked_add(256)?;
    let required = bytes.checked_add(c.maximum_name_bytes)?;
    Some((slots, domain, required))
}
fn progress(scan: &NameScan) -> OpenIec61850ArenaNameScanProgress {
    let u = scan.scan.usage();
    OpenIec61850ArenaNameScanProgress {
        state: match scan.scan.state() {
            CallerNameListScanState::Active => 1,
            CallerNameListScanState::Complete => 2,
            CallerNameListScanState::Cancelled => 3,
        },
        has_pending: u32::from(scan.pending.is_some()),
        invoke_id: scan.pending.unwrap_or(0),
        pages: u.pages,
        identifiers: u.identifiers,
        name_bytes: u.name_bytes,
        comparisons: u.name_comparisons,
        deadline_ms: scan.scan.deadline_ms(),
    }
}
/// Query client-plus-name-history layout; use ordinary client init with this enlarged region.
/// Per-build layout is not frozen. Invalid input preserves the output.
/// # Safety
/// Writable aligned layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_name_scan_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaNameScanConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut l) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some((_, _, required)) = storage(l.bytes, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    l.bytes = required;
    l.alignment = l.alignment.max(mem::align_of::<CallerNameListSlot>());
    unsafe {
        out.write(l);
    }
    0
}
/// Bind a fresh scoped traversal to an idle associated original client, copying domain text.
/// Query must have no initial marker. No request/I/O is performed; history lives entirely
/// in the trailing private client region reserved by name_scan_layout.
/// # Safety
/// Exclusive initialized stable enlarged arena; query text readable and disjoint from
/// the entire region. Serialize access and keep all arena bytes private until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_name_scan_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaNameScanConfig,
    q: OpenIec61850ArenaNameQuery,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(limits) = bounds(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some((slots, domain, required)) = storage(s.storage_end, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required
        || !arena
            .addr()
            .is_multiple_of(mem::align_of::<CallerNameListSlot>())
        || deadline_ms > s.deadline
        || now_ms >= deadline_ms
        || q.has_continue_after != 0
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(request) = (unsafe { query(arena, length, q, 256) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if encode_get_name_list_request_into(0, request, s.item).is_err() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    // SAFETY: checked layout lies entirely beyond all live client buffers/state.
    let slots = unsafe { arena.byte_add(slots).cast::<CallerNameListSlot>() };
    for i in 0..config.maximum_identifiers {
        unsafe {
            slots.add(i).write(CallerNameListSlot::EMPTY);
        }
    }
    let domain_bytes = unsafe { slice::from_raw_parts_mut(arena.cast::<u8>().add(domain), 256) };
    let scope = match request.object_scope {
        ObjectScope::DomainSpecific(value) => {
            domain_bytes[..value.len()].copy_from_slice(value);
            ObjectScope::DomainSpecific(&domain_bytes[..value.len()])
        }
        value => value,
    };
    let Ok(scan) = CallerNameListScan::new(
        request.object_class,
        scope,
        limits,
        deadline_ms,
        unsafe { slice::from_raw_parts_mut(slots, config.maximum_identifiers) },
        unsafe {
            slice::from_raw_parts_mut(
                arena.cast::<u8>().add(domain + 256),
                config.maximum_name_bytes,
            )
        },
    ) else {
        return FAILED;
    };
    s.names = Some(NameScan {
        scan,
        pending: None,
    });
    0
}
/// Queue exactly the retained continuation using a supplied ID and original absolute deadline.
/// Duplicate/pending/admission failure consumes no history and performs no I/O.
/// # Safety
/// Exclusive live client with a bound name scan; writable progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_name_scan_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    invoke_id: u32,
    out: *mut OpenIec61850ArenaNameScanProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let Some(scan) = &mut s.names else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if scan.pending.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(request) = scan.scan.request(now_ms) else {
        return FAILED;
    };
    if s.runner
        .queue::<Infallible>(
            invoke_id,
            scan.scan.deadline_ms(),
            BorrowedMmsRequest::GetNameList(request),
            VariableAccessLimits::default(),
        )
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    scan.pending = Some(invoke_id);
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Accept only the owned page through the shared typed whole-scan admission. Duplicate,
/// cycling, malformed, quota or correlation failure preserves history, ID and held DATA.
/// Correlated Error/Reject uses take_negative, which cancels this scan's partial names.
/// # Safety
/// Exclusive live client/scan; writable aligned progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_name_scan_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaNameScanProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(scan) = &mut s.names else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(id) = scan.pending else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.runner
        .accept_name_list_response::<Infallible>(id, now_ms, &mut scan.scan)
        .is_err()
    {
        return FAILED;
    }
    scan.pending = None;
    s.awaiting_data = false;
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Inspect accepted accounting and owned page ID, never partial names.
/// # Safety
/// Exclusive live client/scan; writable aligned progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_name_scan_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaNameScanProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(scan) = &s.names else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Copy the completed whole observation; invoke_id/more_follows are zero. Partial names
/// never publish. Capacity refusal changes only totals; success retains the complete scan.
/// This is a multi-page observation, not an atomic remote directory snapshot.
/// # Safety
/// Exclusive live client and mutually disjoint aligned output extents disjoint from entire
/// region; NULL only for zero-capacity arrays/bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_name_scan_take(
    arena: *mut c_void,
    length: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    count_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaNamePage,
) -> i32 {
    if !valid_outputs(
        arena,
        length,
        names,
        count_capacity,
        bytes,
        byte_capacity,
        out,
    ) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(scan) = &s.names else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if scan.scan.state() != CallerNameListScanState::Complete {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let u = scan.scan.usage();
    let meta = OpenIec61850ArenaNamePage {
        invoke_id: 0,
        more_follows: 0,
        count: u.identifiers,
        bytes: u.name_bytes,
    };
    if meta.count > count_capacity || meta.bytes > byte_capacity {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let mut offset = 0;
    for i in 0..meta.count {
        let Ok(name) = scan.scan.identifier(i) else {
            return FAILED;
        };
        let dest = unsafe { bytes.add(offset) };
        unsafe {
            ptr::copy_nonoverlapping(name.as_ptr(), dest, name.len());
            names.add(i).write(OpenIec61850ArenaIdentifier {
                bytes: dest,
                length: name.len(),
            });
        }
        offset += name.len();
    }
    unsafe {
        out.write(meta);
    }
    0
}
/// Release the scan lease, locally cancelling its owned pending ID first; no wire Cancel,
/// replay, transport shutdown or scrubbing. Independent operations remain pending. If
/// protocol cancellation is unavailable, deinit abandons all work and releases storage.
/// # Safety
/// Exclusive live client; all returned copied results are application-owned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_name_scan_end(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(scan) = &s.names else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if let Some(id) = scan.pending
        && s.runner.pending_operation(id).is_some()
        && s.runner.cancel::<Infallible>(id).is_err()
    {
        return FAILED;
    }
    s.names = None;
    0
}
