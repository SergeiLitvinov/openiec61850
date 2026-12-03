//! Original-client buffered/external download with shared admission and cleanup.
mod stream;
use super::{
    BorrowedFileName, BorrowedMmsRequest, BorrowedMmsResponseValue, COMPONENTS, FAILED, Infallible,
    MmsOperation, MmsResponseLimits, OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaIdentifier, c_void, checkpoint, components, decode_file_response_borrowed,
    file_admission_status, file_limits, limits, mem, output, ptr, ranges_overlap, slice, state,
    valid_byte_range,
};
use crate::arena_client::{
    ArenaState, MmsPhase, OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, layout,
};
use openiec61850_mms::caller_ied::files::{
    CallerDownloadLimits, CallerDownloadPhase, CallerDownloadRetention,
};
pub use stream::*;

/// Explicit complete-file staging budgets; no silent clamping.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaDownloadConfig {
    /// Whole-file byte budget, 0..=67108864; reserved storage only in buffered mode.
    pub maximum_bytes: usize,
    /// Admitted FileRead requests, 1..=1048576, including empty-file EOF.
    pub maximum_chunks: usize,
    /// One Read payload, 1..=1048576 and at most client maximum_pdu.
    pub maximum_chunk_bytes: usize,
}
/// Download acknowledgement/resource state; whole-file results require Complete.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDownloadProgress {
    /// 1 Open, 2 Read, 3 Close, 4 Complete, 5 Failed, 6 Cleanup, 7 Aborted.
    pub phase: u32,
    /// Original owned request pending, 0/1.
    pub has_pending: u32,
    /// Original pending ID, otherwise zero.
    pub invoke_id: u32,
    /// Known peer handle present, 0/1; zero is itself a valid handle.
    pub has_handle: u32,
    /// Signed peer handle requiring Close or external transport closure.
    pub handle: i32,
    /// Admitted Open without definitive outcome, 0/1; local cancel does not resolve it.
    pub open_uncertain: u32,
    /// Advertised size present, 0/1.
    pub has_size: u32,
    /// Advertised file bytes, otherwise zero.
    pub size: usize,
    /// Fully acknowledged bytes; staged in buffered mode, not destination publication.
    pub accepted_bytes: usize,
    /// Admitted Read count, including failed or empty EOF requests.
    pub chunks: usize,
    /// Original absolute transfer deadline, or explicitly selected cleanup deadline.
    pub deadline_ms: u64,
    /// External streaming destination, 0/1; Complete means protocol Close, not publication.
    pub streaming: u32,
    /// Current held Read has been copied; explicit destination commit remains, 0/1.
    pub chunk_ready: u32,
    /// At least one streaming chunk was copied; destination recovery remains external, 0/1.
    pub destination_started: u32,
}
/// Complete copied file; pointer belongs to application storage only.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDownloadResult {
    /// NULL on capacity refusal or empty file.
    pub bytes: *const u8,
    /// Required/copied complete length.
    pub length: usize,
}
pub(crate) struct Download {
    pub(crate) pending: Option<u32>,
    pub(crate) retained: CallerDownloadRetention<'static>,
    name: BorrowedFileName<'static>,
    deadline: u64,
    wire: openiec61850_mms::file_service::FileLimits,
    pub(crate) stream_delivered: bool,
    destination_started: bool,
}
struct Storage {
    references: usize,
    name: usize,
    bytes: usize,
    end: usize,
}
fn storage(base: usize, c: OpenIec61850ArenaDownloadConfig) -> Option<Storage> {
    if c.maximum_bytes > 67_108_864
        || !(1..=1_048_576).contains(&c.maximum_chunks)
        || !(1..=1_048_576).contains(&c.maximum_chunk_bytes)
    {
        return None;
    }
    let alignment = mem::align_of::<&[u8]>();
    let references = base.checked_add(alignment - 1)? / alignment * alignment;
    let name = references.checked_add(COMPONENTS * mem::size_of::<&[u8]>())?;
    let bytes = name.checked_add(COMPONENTS * 256)?;
    let end = bytes.checked_add(c.maximum_bytes)?;
    Some(Storage {
        references,
        name,
        bytes,
        end,
    })
}
fn progress(download: &Download) -> OpenIec61850ArenaDownloadProgress {
    let (accepted_bytes, size, chunks) = download.retained.progress();
    let handle = download.retained.handle();
    OpenIec61850ArenaDownloadProgress {
        phase: match download.retained.phase() {
            CallerDownloadPhase::Open => 1,
            CallerDownloadPhase::Read => 2,
            CallerDownloadPhase::Close => 3,
            CallerDownloadPhase::Complete => 4,
            CallerDownloadPhase::Failed => 5,
            CallerDownloadPhase::Cleanup => 6,
            CallerDownloadPhase::Aborted => 7,
        },
        has_pending: u32::from(download.pending.is_some()),
        invoke_id: download.pending.unwrap_or(0),
        has_handle: u32::from(handle.is_some()),
        handle: handle.unwrap_or(0),
        open_uncertain: u32::from(download.retained.open_uncertain()),
        has_size: u32::from(size.is_some()),
        size: size.unwrap_or(0),
        accepted_bytes,
        chunks,
        deadline_ms: download.deadline,
        streaming: u32::from(download.retained.is_streaming()),
        chunk_ready: u32::from(download.stream_delivered),
        destination_started: u32::from(download.destination_started),
    }
}
fn tick(s: &mut ArenaState, now: u64) -> i32 {
    if checkpoint(s, now, 0) != 0 {
        return s.terminal;
    }
    let Some(download) = &mut s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if now >= download.deadline
        && !matches!(
            download.retained.phase(),
            CallerDownloadPhase::Complete
                | CallerDownloadPhase::Aborted
                | CallerDownloadPhase::Failed
        )
    {
        download.retained.discard();
        download.stream_delivered = false;
        return FAILED;
    }
    0
}
/// Query enlarged client region for copied filename and complete-file staging.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaDownloadConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut l) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(required) = storage(l.bytes, config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if config.maximum_chunk_bytes > client.maximum_pdu || !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    l.bytes = required.end;
    l.alignment = l.alignment.max(mem::align_of::<&[u8]>());
    unsafe {
        out.write(l);
    }
    0
}
/// Bind idle original association to Open-at-zero/Read/Close; copy filename before returning.
/// # Safety
/// Exclusive initialized enlarged stable region; readable aligned filename records/components
/// disjoint from the entire region. Keep private until client deinit; no I/O or allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDownloadConfig,
    name: *const OpenIec61850ArenaIdentifier,
    name_count: usize,
) -> i32 {
    unsafe {
        begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            name,
            name_count,
            false,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Shared buffered/streaming native preflight preserves explicit inputs."
)]
unsafe fn begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDownloadConfig,
    name: *const OpenIec61850ArenaIdentifier,
    name_count: usize,
    streaming: bool,
) -> i32 {
    let mut parts = [&[][..]; COMPONENTS];
    if !unsafe { components(arena, length, name, name_count, &mut parts) } {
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
    if s.download.is_some()
        || s.upload.is_some()
        || s.directory.is_some()
        || s.names.is_some()
        || s.models.is_some()
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if storage(s.storage_end, config).is_none() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let reserved = if streaming {
        OpenIec61850ArenaDownloadConfig {
            maximum_bytes: 0,
            ..config
        }
    } else {
        config
    };
    let Some(required) = storage(s.storage_end, reserved) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.end
        || config.maximum_chunk_bytes > s.maximum_pdu
        || !arena.addr().is_multiple_of(mem::align_of::<&[u8]>())
        || deadline_ms > s.deadline
        || now_ms >= deadline_ms
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut wire = file_limits(s.maximum_pdu);
    wire.max_read_size = config.maximum_chunk_bytes;
    if BorrowedFileName::from_slice(&parts[..name_count])
        .validate(wire)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let records = unsafe { arena.byte_add(required.references).cast::<&'static [u8]>() };
    let mut offset = 0;
    for (index, source) in parts[..name_count].iter().enumerate() {
        let destination = unsafe { arena.cast::<u8>().add(required.name + offset) };
        unsafe {
            ptr::copy_nonoverlapping(source.as_ptr(), destination, source.len());
            records
                .add(index)
                .write(slice::from_raw_parts(destination, source.len()));
        }
        offset += source.len();
    }
    let name = BorrowedFileName::from_slice(unsafe { slice::from_raw_parts(records, name_count) });
    let buffer = unsafe {
        slice::from_raw_parts_mut(
            arena.cast::<u8>().add(required.bytes),
            reserved.maximum_bytes,
        )
    };
    let policy = CallerDownloadLimits {
        max_bytes: config.maximum_bytes,
        max_chunks: config.maximum_chunks,
        wire,
    };
    let retained = if streaming {
        CallerDownloadRetention::new_streaming(policy)
    } else {
        CallerDownloadRetention::new(buffer, policy)
    };
    let Ok(retained) = retained else {
        return FAILED;
    };
    s.download = Some(Download {
        pending: None,
        retained,
        name,
        deadline: deadline_ms,
        wire,
        stream_delivered: false,
        destination_started: false,
    });
    0
}
/// Queue one next request with explicit ID and unchanged transfer/cleanup deadline.
/// Admission refusal preserves phase; admitted Reads are never replayed.
/// RESOURCE_LIMIT reports a request exceeding the negotiated or empty framed queue budget.
/// # Safety
/// Exclusive original download lease; aligned progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaDownloadProgress,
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
    let bounds = limits(s);
    let Some(download) = &mut s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if download.pending.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(request) = download.retained.next_request(download.name) else {
        return FAILED;
    };
    if let Err(error) = s.runner.queue::<Infallible>(
        id,
        download.deadline,
        BorrowedMmsRequest::File {
            request,
            limits: download.wire,
        },
        bounds,
    ) {
        return file_admission_status(&error);
    }
    download.pending = Some(id);
    if download.retained.admitted().is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    unsafe {
        out.write(progress(download));
    }
    0
}
/// Admit held correlated File response and stage a fully validated chunk before receive reuse.
/// Shape/chunk refusals preserve DATA/ID for repair. Oversized Open retires its definitive
/// response, records the known handle and returns failure with progress for explicit cleanup.
/// Confirmed errors/Reject use take_negative. No retry, cursor rewind or automatic Close.
/// # Safety
/// Exclusive original lease; aligned writable progress disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    unsafe { accept(arena, length, now_ms, out, false) }
}
unsafe fn accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
    stream_commit: bool,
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
    let Some(download) = &mut s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if matches!(payload.first(), Some(0xa2 | 0xa4)) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok((id, response)) = decode_file_response_borrowed(payload, download.wire) else {
        return FAILED;
    };
    let streamed_read = download.retained.is_streaming()
        && matches!(response, super::BorrowedFileResponse::Read(_));
    if stream_commit && (!streamed_read || !download.stream_delivered)
        || !stream_commit && streamed_read
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if download.pending != Some(id)
        || s.runner.pending_operation(id) != Some(MmsOperation::File(response.operation()))
        || download.retained.preflight(response).is_err()
    {
        return FAILED;
    }
    let Ok(response) = s.runner.accept_response::<Infallible>(
        now_ms,
        MmsResponseLimits {
            files: download.wire,
            ..MmsResponseLimits::default()
        },
    ) else {
        return FAILED;
    };
    let BorrowedMmsResponseValue::File(value) = response.value else {
        s.terminal = FAILED;
        return FAILED;
    };
    let accepted = if streamed_read {
        download.retained.accept_streamed_read(value)
    } else {
        download.retained.accept(value)
    };
    download.stream_delivered = false;
    download.pending = None;
    s.awaiting_data = false;
    unsafe {
        out.write(progress(download));
    }
    if accepted.is_ok() { 0 } else { FAILED }
}
/// Inspect accounting/handle/uncertainty without exposing partial bytes or performing I/O.
/// # Safety
/// Exclusive original lease; aligned progress output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaDownloadProgress,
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
    let Some(download) = &s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(download));
    }
    0
}
/// Copy a Complete file after exact EOF and acknowledged Close. Capacity refusal changes
/// only required length; result remains available for repeat copies. Empty output accepts NULL.
/// # Safety
/// Exclusive original lease; metadata/blob writable and mutually disjoint, and disjoint from
/// the entire region. NULL blob only with zero capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_take(
    arena: *mut c_void,
    length: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaDownloadResult,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaDownloadResult>(),
            bytes,
            capacity,
        )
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
    let Some(download) = &s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(file) = download.retained.complete() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut result = OpenIec61850ArenaDownloadResult {
        bytes: ptr::null(),
        length: file.len(),
    };
    if file.len() > capacity {
        unsafe {
            out.write(result);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !file.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(file.as_ptr(), bytes, file.len());
        }
        result.bytes = bytes;
    }
    unsafe {
        out.write(result);
    }
    0
}
/// Locally cancel only the owned request and hide staging; preserve handle/Open uncertainty.
/// No remote rollback or transport closure is inferred.
/// # Safety
/// Exclusive original lease; aligned progress output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_cancel(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaDownloadProgress,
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
    let Some(download) = &mut s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    download.retained.discard();
    if let Some(id) = download.pending {
        if s.runner.pending_operation(id).is_some() && s.runner.cancel::<Infallible>(id).is_err() {
            return FAILED;
        }
        download.pending = None;
    }
    download.retained.cancelled();
    download.stream_delivered = false;
    unsafe {
        out.write(progress(download));
    }
    0
}
/// Begin explicit known-handle Close cleanup with a new supplied deadline. Unresolved Open
/// requires external transport closure; cleanup never publishes a partial file.
/// # Safety
/// Exclusive original lease; aligned progress output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_cleanup(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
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
    if deadline_ms > s.deadline || now_ms >= deadline_ms {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if s.runner.phase() != MmsPhase::Associated {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(download) = &mut s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if download.pending.is_some() || download.retained.begin_cleanup().is_err() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    download.deadline = deadline_ms;
    unsafe {
        out.write(progress(download));
    }
    0
}
/// Release storage when no request/handle/unknown Open remains. abandon=1 explicitly permits
/// unresolved remote resources: caller owns transport closure/reconciliation. It cancels only
/// the owned local request, returns last recovery metadata, and never scrubs or sends I/O.
/// # Safety
/// Exclusive original lease; abandon is 0/1; aligned progress output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_end(
    arena: *mut c_void,
    length: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    if abandon > 1 || !output(arena, length, out) {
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
    let Some(download) = &mut s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if abandon == 0
        && (download.pending.is_some()
            || download.retained.handle().is_some()
            || download.retained.open_uncertain())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if let Some(id) = download.pending {
        if s.runner.pending_operation(id).is_some() && s.runner.cancel::<Infallible>(id).is_err() {
            return FAILED;
        }
        download.pending = None;
        download.retained.cancelled();
    }
    unsafe {
        out.write(progress(download));
    }
    s.download = None;
    0
}
