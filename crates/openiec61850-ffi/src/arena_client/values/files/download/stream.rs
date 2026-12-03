//! External polling destinations using the original download lease and admission engine.
use super::super::BorrowedFileResponse;
use super::{
    FAILED, MmsOperation, OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, OpenIec61850ArenaDownloadConfig,
    OpenIec61850ArenaDownloadProgress, OpenIec61850ArenaIdentifier, accept, begin, c_void,
    decode_file_response_borrowed, mem, openiec61850_arena_client_download_layout, output, ptr,
    ranges_overlap, state, storage, tick, valid_byte_range,
};

/// One complete copied Read response. Application owns bytes; no whole-file publication.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDownloadChunk {
    /// Original FileRead invocation.
    pub invoke_id: u32,
    /// Absolute destination offset before this block.
    pub offset: usize,
    /// Application byte pointer; NULL on capacity refusal or empty EOF.
    pub bytes: *const u8,
    /// Required/copied chunk length.
    pub length: usize,
    /// Peer continuation, 0/1. Zero still requires local commit and remote Close.
    pub more_follows: u32,
}
/// Query copied-name storage without reserving the whole-file byte budget.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_stream_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaDownloadConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    if storage(0, config).is_none() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    unsafe {
        openiec61850_arena_client_download_layout(
            client,
            OpenIec61850ArenaDownloadConfig {
                maximum_bytes: 0,
                ..config
            },
            out,
        )
    }
}
/// Bind an external destination to the existing Open/Read/Close and cleanup workflow.
/// Each Read must be copied and explicitly committed after destination completion.
/// No callback, transport ownership, full-file staging or automatic destination publication.
/// # Safety
/// Same stable-region/name contract as download_begin, using stream_layout storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_stream_begin(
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
            true,
        )
    }
}
/// Copy the complete held, validated Read into an application chunk buffer without
/// retiring its ID/packet or advancing accepted bytes. Capacity retry/repeated copies are
/// safe; commit once after the destination operation finishes. Pending destination work
/// keeps original DATA backpressure, blocking further receive and subsequent Reads.
/// # Safety
/// Exclusive streaming download; writable output/blob mutually disjoint and disjoint from
/// entire region. NULL blob only with zero capacity. No borrowed protocol pointer escapes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_stream_read(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaDownloadChunk,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaDownloadChunk>(),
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
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(d) = &mut s.download else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !d.retained.is_streaming() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((id, response)) = decode_file_response_borrowed(payload, d.wire) else {
        return FAILED;
    };
    if d.pending != Some(id)
        || s.runner.pending_operation(id) != Some(MmsOperation::File(response.operation()))
        || d.retained.preflight(response).is_err()
    {
        return FAILED;
    }
    let BorrowedFileResponse::Read(read) = response else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut chunk = OpenIec61850ArenaDownloadChunk {
        invoke_id: id,
        offset: d.retained.progress().0,
        bytes: ptr::null(),
        length: read.data.len(),
        more_follows: u32::from(read.more_follows),
    };
    if read.data.len() > capacity {
        unsafe {
            out.write(chunk);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !read.data.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(read.data.as_ptr(), bytes, read.data.len());
        }
        chunk.bytes = bytes;
    }
    d.stream_delivered = true;
    d.destination_started = true;
    unsafe {
        out.write(chunk);
    }
    0
}
/// Acknowledge successful application consumption of the copied current Read exactly once.
/// No sink callback or byte replay occurs. Next may then queue Read/Close; accept handles
/// Open/Close. Complete means remote Close acknowledged: publish destination explicitly.
/// Packet discard invalidates copied-chunk admission. On sink failure, cancel then explicitly
/// clean up the known handle/abandon; destination rollback belongs to the application.
/// # Safety
/// Exclusive original streaming lease, current chunk consumed, aligned writable progress
/// disjoint from entire region. Never acknowledge a pending or failed destination operation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_download_stream_commit(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    unsafe { accept(arena, length, now_ms, out, true) }
}
