//! Bounded file primitives using the shared original-client contracts.
mod directory;
mod download;
mod upload;
use super::{
    BorrowedMmsRequest, BorrowedMmsResponseValue, FAILED, Infallible, MmsOperation,
    MmsResponseLimits, OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaIdentifier, c_void, checkpoint, input,
    limits, mem, output, ptr, ranges_overlap, slice, state, valid_byte_range,
};
pub use directory::*;
pub use download::*;
use openiec61850_mms::file_service::{
    BorrowedFileName, BorrowedFileRequest, BorrowedFileResponse, FileLimits,
    decode_file_response_borrowed,
};
use openiec61850_mms::runner::{BorrowedMmsRunnerError, TypedMmsClientError};
pub use upload::*;
const COMPONENTS: usize = 16;
/// Explicit file request; names are MMS GraphicString components, never local paths.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaFileQuery {
    /// 1 Open, 2 Read, 3 Close, 4 Rename, 5 Delete.
    pub operation: u32,
    /// Signed peer handle for Read/Close; zero otherwise.
    pub handle: i32,
    /// Initial octet offset for Open; zero otherwise.
    pub position: u32,
    /// Components for Open/Rename/Delete; NULL otherwise.
    pub name: *const OpenIec61850ArenaIdentifier,
    /// 1..=16 components when required, otherwise zero; each component is 1..=256 bytes.
    pub name_count: usize,
    /// New name for Rename; NULL otherwise.
    pub new_name: *const OpenIec61850ArenaIdentifier,
    /// 1..=16 for Rename; zero otherwise.
    pub new_name_count: usize,
}
/// Copied file result; pointers refer only to application output storage.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaFileResult {
    /// Original response ID.
    pub invoke_id: u32,
    /// Same numbers as FileQuery.
    pub operation: u32,
    /// Signed Open handle; zero otherwise. Application owns its lifecycle.
    pub handle: i32,
    /// Open file size; zero otherwise.
    pub size: u32,
    /// Read moreFollows, 0/1.
    pub more_follows: u32,
    /// Open lastModified is present, 0/1.
    pub has_modified: u32,
    /// Open raw GeneralizedTime or Read octets; NULL on capacity refusal/empty contents.
    pub bytes: *const u8,
    /// Required/copied byte count, without terminator.
    pub length: usize,
}
unsafe fn components(
    arena: *mut c_void,
    length: usize,
    array: *const OpenIec61850ArenaIdentifier,
    count: usize,
    out: &mut [&[u8]; COMPONENTS],
) -> bool {
    if count == 0 || count > COMPONENTS {
        return false;
    }
    let extent = count * mem::size_of::<OpenIec61850ArenaIdentifier>();
    if !valid_byte_range(array.cast(), extent)
        || !array
            .addr()
            .is_multiple_of(mem::align_of::<OpenIec61850ArenaIdentifier>())
        || ranges_overlap(arena.cast(), length, array.cast(), extent)
    {
        return false;
    }
    for (dest, source) in out
        .iter_mut()
        .zip(unsafe { slice::from_raw_parts(array, count) })
    {
        if source.length == 0 || source.length > 256 {
            return false;
        }
        let Some(bytes) = (unsafe { input(arena, length, source.bytes, source.length) }) else {
            return false;
        };
        *dest = bytes;
    }
    true
}
fn file_limits(pdu: usize) -> FileLimits {
    FileLimits {
        max_name_components: COMPONENTS,
        max_component_length: 256,
        max_directory_entries: 0,
        max_read_size: pdu,
    }
}

fn file_admission_status(error: &TypedMmsClientError<Infallible>) -> i32 {
    match error {
        TypedMmsClientError::Runner(BorrowedMmsRunnerError::PduLimit(_)) => {
            crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
        }
        _ => OPENIEC61850_STATUS_INVALID_STATE,
    }
}

/// Queue Open/Read/Close/Rename/Delete with explicit ID/deadline on the original client.
/// No path splitting, filesystem I/O, auto-close or retry; operations are non-replayable.
/// Unused query fields must be zero/NULL. Names have at most 16 components of 256 bytes.
/// RESOURCE_LIMIT reports a request exceeding the negotiated or empty framed queue budget.
/// # Safety
/// Exclusive live client; readable aligned arrays/components disjoint from the entire region.
/// Inputs are borrowed only during queueing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_file_request(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline_ms: u64,
    query: OpenIec61850ArenaFileQuery,
) -> i32 {
    let q = query;
    let mut name = [&[][..]; COMPONENTS];
    let mut new_name = [&[][..]; COMPONENTS];
    let named = matches!(q.operation, 1 | 4 | 5);
    if !(1..=5).contains(&q.operation)
        || (q.operation != 1 && q.position != 0)
        || (named && q.handle != 0)
        || (!named && (!q.name.is_null() || q.name_count != 0))
        || (q.operation != 4 && (!q.new_name.is_null() || q.new_name_count != 0))
        || (named && !unsafe { components(arena, length, q.name, q.name_count, &mut name) })
        || (q.operation == 4
            && !unsafe { components(arena, length, q.new_name, q.new_name_count, &mut new_name) })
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
    if s.terminal != 0 {
        return s.terminal;
    }
    if s.download.is_some() || s.upload.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let request = match q.operation {
        1 => BorrowedFileRequest::Open {
            name: BorrowedFileName::from_slice(&name[..q.name_count]),
            position: q.position,
        },
        2 => BorrowedFileRequest::Read(q.handle),
        3 => BorrowedFileRequest::Close(q.handle),
        4 => BorrowedFileRequest::Rename {
            current: BorrowedFileName::from_slice(&name[..q.name_count]),
            new: BorrowedFileName::from_slice(&new_name[..q.new_name_count]),
        },
        5 => BorrowedFileRequest::Delete(BorrowedFileName::from_slice(&name[..q.name_count])),
        _ => return OPENIEC61850_STATUS_INVALID_ARGUMENT,
    };
    let files = file_limits(s.maximum_pdu);
    if openiec61850_mms::file_service::encode_file_request_into(id, request, files, s.item).is_err()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    s.runner
        .queue::<Infallible>(
            id,
            deadline_ms,
            BorrowedMmsRequest::File {
                request,
                limits: files,
            },
            limits(s),
        )
        .map_or_else(|error| file_admission_status(&error), |()| 0)
}
fn result(
    id: u32,
    response: BorrowedFileResponse<'_>,
) -> Option<(OpenIec61850ArenaFileResult, &[u8])> {
    let mut r = OpenIec61850ArenaFileResult {
        invoke_id: id,
        ..Default::default()
    };
    let bytes = match response {
        BorrowedFileResponse::Open(v) => {
            r.operation = 1;
            r.handle = v.frsm_id;
            r.size = v.attributes.size;
            r.has_modified = u32::from(v.attributes.last_modified.is_some());
            v.attributes.last_modified.unwrap_or(&[])
        }
        BorrowedFileResponse::Read(v) => {
            r.operation = 2;
            r.more_follows = u32::from(v.more_follows);
            v.data
        }
        BorrowedFileResponse::Closed => {
            r.operation = 3;
            &[][..]
        }
        BorrowedFileResponse::Renamed => {
            r.operation = 4;
            &[][..]
        }
        BorrowedFileResponse::Deleted => {
            r.operation = 5;
            &[][..]
        }
        _ => return None,
    };
    r.length = bytes.len();
    Some((r, bytes))
}
/// Copy one correlated result before retiring its original request. Capacity refusal changes
/// only metadata, preserving bytes/DATA/ID for retry. Wrong IDs/services/malformed responses
/// preserve the pending request. Confirmed errors/Reject use take_negative.
/// No implicit handle cleanup; local timeout/cancel/deinit leaves peer-side uncertainty.
/// # Safety
/// Exclusive live client; aligned writable result and blob mutually disjoint and disjoint
/// from the entire client region. NULL blob only with zero capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_file(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaFileResult,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaFileResult>(),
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
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.download.is_some() || s.upload.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let files = file_limits(s.maximum_pdu);
    let Ok((id, response)) = decode_file_response_borrowed(payload, files) else {
        return FAILED;
    };
    if s.runner.pending_operation(id) != Some(MmsOperation::File(response.operation())) {
        return FAILED;
    }
    let Some((mut meta, _)) = result(id, response) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if meta.length > capacity {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let Ok(response) = s.runner.accept_response::<Infallible>(
        now_ms,
        MmsResponseLimits {
            files,
            ..MmsResponseLimits::default()
        },
    ) else {
        return FAILED;
    };
    let BorrowedMmsResponseValue::File(value) = response.value else {
        s.terminal = FAILED;
        return FAILED;
    };
    let Some((_, value)) = result(id, value) else {
        s.terminal = FAILED;
        return FAILED;
    };
    if !value.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(value.as_ptr(), bytes, value.len());
        }
        meta.bytes = bytes;
    }
    s.awaiting_data = false;
    unsafe {
        out.write(meta);
    }
    0
}
