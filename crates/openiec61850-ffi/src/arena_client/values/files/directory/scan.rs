//! Original-client retained directory continuations; shared Rust retention and copied page walker.
use super::{
    BorrowedFileName, BorrowedFileRequest, BorrowedMmsRequest, COMPONENTS, FAILED, FileOperation,
    Infallible, MmsOperation, MmsResponseLimits, OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaDirectoryEntry, OpenIec61850ArenaDirectoryPage,
    OpenIec61850ArenaDirectoryQuery, OpenIec61850ArenaIdentifier, c_void, components, copy_page,
    file_admission_status, file_limits, mem, output, plan, ptr, state, valid_outputs,
};
use crate::arena_client::{
    ArenaState, MmsPhase, OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, checkpoint,
    layout, slice,
};
use openiec61850_mms::{
    caller_ied::files::{
        CallerDirectoryLimits, CallerDirectoryPhase, CallerDirectoryRetention, CallerDirectorySlot,
    },
    file_service::FileLimits,
};
/// Explicit retained whole-directory policy; no silent clamping.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaDirectoryScanConfig {
    /// Retained pages, 1..=64.
    pub maximum_pages: usize,
    /// Complete response storage per page, 256..=1048576, at most client maximum_pdu.
    pub maximum_page_bytes: usize,
    /// Total entries, 1..=4096.
    pub maximum_entries: usize,
    /// Per-page decoded entries, 1..=1024.
    pub maximum_page_entries: usize,
    /// Aggregate filename octets, 1..=67108864; timestamps count in PDU storage instead.
    pub maximum_name_bytes: usize,
    /// Aggregate complete PDU octets, positive and at most reserved page storage.
    pub maximum_pdu_bytes: usize,
    /// Whole-scan filename pair comparisons; zero allows no pair comparisons.
    pub maximum_comparisons: usize,
    /// Sum of both complete name lengths for each comparison, even early mismatches.
    /// Zero permits no nonempty-name comparisons; not a wall-clock/decoding time budget.
    pub maximum_comparison_bytes: usize,
}
/// Whole-scan progress; no partial entry/name results are exposed.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDirectoryScanProgress {
    /// 1 scanning, 2 complete, 3 discarded/failed.
    pub phase: u32,
    /// 0 absent, 1 owned operation pending.
    pub has_pending: u32,
    /// Original owned ID, otherwise zero.
    pub invoke_id: u32,
    /// Accepted pages including an empty final page.
    pub pages: usize,
    /// Accepted entries.
    pub entries: usize,
    /// Accepted filename octets.
    pub name_bytes: usize,
    /// Retained complete response octets.
    pub pdu_bytes: usize,
    /// Accepted filename pair comparisons.
    pub comparisons: usize,
    /// Conservative accepted full-name byte charge.
    pub comparison_bytes: usize,
    /// Original absolute deadline, never renewed.
    pub deadline_ms: u64,
}
pub(crate) struct DirectoryScan {
    pub(crate) pending: Option<u32>,
    pub(crate) retained: CallerDirectoryRetention<'static, 'static>,
    deadline: u64,
    specification: Option<BorrowedFileName<'static>>,
    wire: FileLimits,
}
struct Storage {
    slots: usize,
    references: usize,
    specification: usize,
    pages: usize,
    end: usize,
}
fn storage(base: usize, c: OpenIec61850ArenaDirectoryScanConfig) -> Option<Storage> {
    if !(1..=64).contains(&c.maximum_pages)
        || !(256..=1_048_576).contains(&c.maximum_page_bytes)
        || !(1..=4096).contains(&c.maximum_entries)
        || !(1..=1024).contains(&c.maximum_page_entries)
        || !(1..=67_108_864).contains(&c.maximum_name_bytes)
        || c.maximum_pdu_bytes == 0
        || c.maximum_pdu_bytes > c.maximum_pages.checked_mul(c.maximum_page_bytes)?
    {
        return None;
    }
    let align = |n: usize, a: usize| n.checked_add(a - 1).map(|n| n / a * a);
    let slots = align(base, mem::align_of::<CallerDirectorySlot<'_>>())?;
    let references = align(
        slots.checked_add(
            c.maximum_pages
                .checked_mul(mem::size_of::<CallerDirectorySlot<'_>>())?,
        )?,
        mem::align_of::<&[u8]>(),
    )?;
    let specification = references.checked_add(COMPONENTS * mem::size_of::<&[u8]>())?;
    let pages = specification.checked_add(COMPONENTS * 256)?;
    let end = pages.checked_add(c.maximum_pages.checked_mul(c.maximum_page_bytes)?)?;
    Some(Storage {
        slots,
        references,
        specification,
        pages,
        end,
    })
}
fn progress(s: &DirectoryScan) -> OpenIec61850ArenaDirectoryScanProgress {
    let (pages, entries, name_bytes, pdu_bytes) = s.retained.progress();
    let (comparisons, comparison_bytes) = s.retained.comparison_work();
    OpenIec61850ArenaDirectoryScanProgress {
        phase: match s.retained.phase() {
            CallerDirectoryPhase::Scanning => 1,
            CallerDirectoryPhase::Complete => 2,
            CallerDirectoryPhase::Failed => 3,
        },
        has_pending: u32::from(s.pending.is_some()),
        invoke_id: s.pending.unwrap_or(0),
        pages,
        entries,
        name_bytes,
        pdu_bytes,
        comparisons,
        comparison_bytes,
        deadline_ms: s.deadline,
    }
}
fn tick(s: &mut ArenaState, now: u64) -> i32 {
    if checkpoint(s, now, 0) != 0 {
        return s.terminal;
    }
    let Some(scan) = &mut s.directory else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if now >= scan.deadline && scan.retained.phase() == CallerDirectoryPhase::Scanning {
        scan.retained.discard();
        return FAILED;
    }
    0
}
/// Query enlarged client storage for copied specification and retained whole-directory pages.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_directory_scan_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaDirectoryScanConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut l) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(required) = storage(l.bytes, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if config.maximum_page_bytes > client.maximum_pdu || !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    l.bytes = required.end;
    l.alignment = l
        .alignment
        .max(mem::align_of::<CallerDirectorySlot<'_>>())
        .max(mem::align_of::<&[u8]>());
    unsafe {
        out.write(l);
    }
    0
}
/// Bind an idle associated original client to a whole scan. Initial after must be NULL/zero.
/// Specification is copied; pages stay private until final admission. No I/O or allocation.
/// # Safety
/// Exclusive initialized enlarged region, correctly aligned; readable query arrays/components
/// disjoint from the entire region. Keep all region bytes private/stable until client deinit.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep complete pointer/storage preflight and private lease initialization together"
)]
pub unsafe extern "C" fn openiec61850_arena_client_directory_scan_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDirectoryScanConfig,
    query: OpenIec61850ArenaDirectoryQuery,
) -> i32 {
    if !query.after.is_null() || query.after_count != 0 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut spec = [&[][..]; COMPONENTS];
    if (query.specification_count == 0 && !query.specification.is_null())
        || (query.specification_count != 0
            && !unsafe {
                components(
                    arena,
                    length,
                    query.specification,
                    query.specification_count,
                    &mut spec,
                )
            })
    {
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
    if s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.names.is_some()
        || s.models.is_some()
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(required) = storage(s.storage_end, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.end
        || config.maximum_page_bytes > s.maximum_pdu
        || !arena.addr().is_multiple_of(
            mem::align_of::<CallerDirectorySlot<'_>>().max(mem::align_of::<&[u8]>()),
        )
        || deadline_ms > s.deadline
        || now_ms >= deadline_ms
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut wire = file_limits(s.maximum_pdu);
    wire.max_directory_entries = config.maximum_page_entries;
    let name = (query.specification_count != 0)
        .then(|| BorrowedFileName::from_slice(&spec[..query.specification_count]));
    if name.is_some_and(|n| n.validate(wire).is_err()) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let records = unsafe { arena.byte_add(required.references).cast::<&'static [u8]>() };
    let mut offset = 0;
    for (i, source) in spec[..query.specification_count].iter().enumerate() {
        let dest = unsafe { arena.cast::<u8>().add(required.specification + offset) };
        unsafe {
            ptr::copy_nonoverlapping(source.as_ptr(), dest, source.len());
            records
                .add(i)
                .write(slice::from_raw_parts(dest, source.len()));
        }
        offset += source.len();
    }
    let specification = (query.specification_count != 0).then(|| {
        BorrowedFileName::from_slice(unsafe {
            slice::from_raw_parts(records, query.specification_count)
        })
    });
    let slots = unsafe {
        arena
            .byte_add(required.slots)
            .cast::<CallerDirectorySlot<'static>>()
    };
    for i in 0..config.maximum_pages {
        unsafe {
            slots
                .add(i)
                .write(CallerDirectorySlot::new(slice::from_raw_parts_mut(
                    arena
                        .cast::<u8>()
                        .add(required.pages + i * config.maximum_page_bytes),
                    config.maximum_page_bytes,
                )));
        }
    }
    let Ok(retained) = CallerDirectoryRetention::new(
        unsafe { slice::from_raw_parts_mut(slots, config.maximum_pages) },
        CallerDirectoryLimits {
            max_pages: config.maximum_pages,
            max_entries: config.maximum_entries,
            max_name_bytes: config.maximum_name_bytes,
            max_pdu_bytes: config.maximum_pdu_bytes,
            max_comparisons: config.maximum_comparisons,
            max_comparison_bytes: config.maximum_comparison_bytes,
            wire,
        },
    ) else {
        return FAILED;
    };
    s.directory = Some(DirectoryScan {
        pending: None,
        retained,
        deadline: deadline_ms,
        specification,
        wire,
    });
    0
}
/// Queue the exact retained marker with an explicit ID and original deadline; no replay/I/O.
/// RESOURCE_LIMIT reports a request exceeding the negotiated or empty framed queue budget.
/// # Safety
/// Exclusive original live client/scan lease; aligned writable progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_directory_scan_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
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
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let bounds = super::limits(s);
    let Some(scan) = &mut s.directory else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if scan.pending.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(after) = scan.retained.next_marker() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if let Err(error) = s.runner.queue::<Infallible>(
        id,
        scan.deadline,
        BorrowedMmsRequest::File {
            request: BorrowedFileRequest::Directory {
                specification: scan.specification,
                after,
            },
            limits: scan.wire,
        },
        bounds,
    ) {
        return file_admission_status(&error);
    }
    scan.pending = Some(id);
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Preflight the owned complete page before retiring its ID. Quota/duplicate/cycle/malformed
/// refusals preserve pending ID, prior pages and DATA. Negatives are handled by take_negative.
/// # Safety
/// Exclusive original live client/scan lease; aligned writable progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_directory_scan_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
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
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(scan) = &mut s.directory else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if matches!(payload.first(), Some(0xa2 | 0xa4)) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(id) = scan.retained.preflight(payload) else {
        return FAILED;
    };
    if scan.pending != Some(id)
        || s.runner.pending_operation(id) != Some(MmsOperation::File(FileOperation::Directory))
    {
        return FAILED;
    }
    if s.runner
        .accept_response::<Infallible>(
            now_ms,
            MmsResponseLimits {
                files: scan.wire,
                ..MmsResponseLimits::default()
            },
        )
        .is_err()
    {
        return FAILED;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        s.terminal = FAILED;
        return FAILED;
    };
    if scan.retained.accept_page(payload).is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    scan.pending = None;
    s.awaiting_data = false;
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Inspect accounting without publishing partial entries.
/// # Safety
/// Exclusive live original client/scan lease; aligned writable progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_directory_scan_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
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
    let Some(scan) = &s.directory else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(scan));
    }
    0
}
/// Copy only a whole completed directory, with invoke_id/more_follows zero. Capacity refusal
/// changes only required totals; the retained observation remains readable for retry.
/// # Safety
/// Exclusive live client/scan lease; aligned writable entry/component/page and blob extents
/// are mutually disjoint and disjoint from the entire region. NULL only with zero capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_directory_scan_take(
    arena: *mut c_void,
    length: usize,
    entries: *mut OpenIec61850ArenaDirectoryEntry,
    entry_capacity: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    name_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaDirectoryPage,
) -> i32 {
    if !valid_outputs(
        arena,
        length,
        entries,
        entry_capacity,
        names,
        name_capacity,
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
    let Some(scan) = &s.directory else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(snapshot) = scan.retained.complete() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut meta = OpenIec61850ArenaDirectoryPage::default();
    for i in 0..snapshot.pages() {
        let Some(page) = snapshot.page(i) else {
            return FAILED;
        };
        let Some(page_meta) = plan(0, page) else {
            return FAILED;
        };
        let Some(entry_total) = meta.entries.checked_add(page_meta.entries) else {
            return FAILED;
        };
        let Some(name_total) = meta.components.checked_add(page_meta.components) else {
            return FAILED;
        };
        let Some(byte_total) = meta.bytes.checked_add(page_meta.bytes) else {
            return FAILED;
        };
        meta.entries = entry_total;
        meta.components = name_total;
        meta.bytes = byte_total;
    }
    if meta.entries > entry_capacity
        || meta.components > name_capacity
        || meta.bytes > byte_capacity
    {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let mut entry = 0;
    let mut cursor = (0, 0);
    for i in 0..snapshot.pages() {
        let Some(page) = snapshot.page(i) else {
            return FAILED;
        };
        if !page.entries.is_empty() {
            cursor = unsafe { copy_page(page, entries.add(entry), names, bytes, cursor) };
            entry += page.entries.len();
        }
    }
    unsafe {
        out.write(meta);
    }
    0
}
/// Cancel only the owned pending ID, then release retained storage; no wire Cancel or scrubbing.
/// Unavailable local cancellation retains the lease; client deinit abandons all work.
/// # Safety
/// Exclusive live original client/scan lease; copied application results remain independent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_directory_scan_end(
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
    let Some(scan) = &s.directory else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if let Some(id) = scan.pending
        && s.runner.pending_operation(id).is_some()
        && s.runner.cancel::<Infallible>(id).is_err()
    {
        return FAILED;
    }
    s.directory = None;
    0
}
