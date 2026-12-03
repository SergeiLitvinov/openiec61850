//! Caller-memory destination for an authorized MMS ObtainFile.
use super::{checkpoint, output, state};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, ranges_overlap, valid_byte_range,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::{
    error_pdu::ErrorPduSliceError,
    file_service::{BorrowedFileRequest, FileError, FileLimits, decode_file_request_borrowed},
    runner::BorrowedMmsRunnerError,
    server::obtain_file::{CallerObtainFile, CallerObtainFileError},
};

pub(super) struct Transfer {
    destination: CallerObtainFile<'static, 'static>,
    deadline: u64,
    workspace: *mut u8,
    length: usize,
}

impl Transfer {
    fn overlaps(&self, pointer: *const u8, length: usize) -> bool {
        ranges_overlap(self.workspace, self.length, pointer, length)
    }
    fn expire(&mut self, now_ms: u64) {
        self.destination.expire(now_ms, self.deadline);
    }
}

/// Atomic destination callback, returning zero on commit. The context selects the destination
/// authorized at begin. The bytes are transient, read-only and valid only during the callback.
/// On refusal leave storage unchanged. Do not reenter the arena or access the workspace directly.
pub type OpenIec61850ArenaObtainFilePublish =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32>;

fn status(error: &CallerObtainFileError) -> i32 {
    match error {
        CallerObtainFileError::State
        | CallerObtainFileError::Runner(BorrowedMmsRunnerError::UnexpectedState) => {
            OPENIEC61850_STATUS_INVALID_STATE
        }
        CallerObtainFileError::File(FileError::BerSlice(SliceEncodeError::BufferTooSmall {
            ..
        }))
        | CallerObtainFileError::Negative(ErrorPduSliceError::Output(
            SliceEncodeError::BufferTooSmall { .. },
        )) => OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
        CallerObtainFileError::File(
            FileError::BerSlice(SliceEncodeError::SizeOverflow)
            | FileError::ResourceLimitExceeded { .. },
        ) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        CallerObtainFileError::File(_)
        | CallerObtainFileError::Cancel
        | CallerObtainFileError::Runner(
            BorrowedMmsRunnerError::Negative(_) | BorrowedMmsRunnerError::InvalidResponse,
        ) => OPENIEC61850_STATUS_MALFORMED_INPUT,
        CallerObtainFileError::Negative(_) | CallerObtainFileError::Runner(_) => {
            OPENIEC61850_STATUS_RESOURCE_LIMIT
        }
    }
}

/// Reserve the retained DATA as an authorized ObtainFile. Inspect the same retained PDU
/// with server_copy_pending before calling. There is one transfer per server association.
/// The workspace must hold the complete retained PDU plus the maximum file bytes to stage.
/// Request and invocation checks precede workspace initialization.
/// The transfer deadline must be after now and before the connection deadline to permit cleanup.
/// # Safety
/// Live exclusive arena. Workspace is exclusive, writable and disjoint from the arena.
/// Keep its address stable and do not access it, including through any other arena API or
/// callback, until successful obtain_file_finish or server_deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_obtain_file_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    workspace: *mut u8,
    workspace_length: usize,
    maximum_chunks: usize,
) -> i32 {
    if workspace_length == 0
        || maximum_chunks == 0
        || !valid_byte_range(workspace, workspace_length)
        || ranges_overlap(arena.cast(), length, workspace, workspace_length)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.waiting != 2 || s.obtain_file.is_some() || s.runner.prepared_response().is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if deadline_ms <= now_ms || deadline_ms >= s.deadline {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let Some(packet) = s.runner.received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if workspace_length < packet.len() {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let limits = FileLimits::default();
    if let Err(error) = CallerObtainFile::preflight_begin(&s.runner, limits) {
        return status(&error);
    }
    // No callback or runner mutation occurs between preflight and begin.
    let workspace_bytes = unsafe {
        ptr::copy_nonoverlapping(packet.as_ptr(), workspace, packet.len());
        workspace
            .add(packet.len())
            .write_bytes(0, workspace_length - packet.len());
        slice::from_raw_parts_mut(workspace, workspace_length)
    };
    let (original, staged) = workspace_bytes.split_at_mut(packet.len());
    let Ok((
        _,
        BorrowedFileRequest::Obtain {
            source,
            destination,
        },
    )) = decode_file_request_borrowed(original, limits)
    else {
        return OPENIEC61850_STATUS_MALFORMED_INPUT;
    };
    let transfer = match CallerObtainFile::begin(
        &mut s.runner,
        source,
        destination,
        staged,
        limits,
        maximum_chunks,
    ) {
        Ok(transfer) => transfer,
        Err(error) => return status(&error),
    };
    s.obtain_file = Some(Transfer {
        destination: transfer,
        deadline: deadline_ms,
        workspace,
        length: workspace_length,
    });
    s.waiting = 0;
    0
}

/// Admit the next reverse request using a fresh outgoing invocation ID. Retry a resource
/// refusal with the same ID after polling to drain output. Invalid state means there is
/// no reverse request ready. After expiry continue accepting replies and queuing source Close.
/// # Safety
/// Live exclusive arena with its original stable workspace.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_obtain_file_queue(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    invoke_id: u32,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let Some(transfer) = s.obtain_file.as_mut() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    transfer.expire(now_ms);
    transfer
        .destination
        .queue_next(&mut s.runner, invoke_id, s.scratch)
        .map_or_else(|error| status(&error), |()| 0)
}

/// Consume a correlated retained reverse reply (peer_cancel=0), or acknowledge the original
/// peer Cancel (peer_cancel=1). A failed call preserves the retained DATA. For Cancel admission
/// refusal retry the same call, polling only to drain output. Unrelated DATA may be dispatched
/// separately by the application.
/// # Safety
/// Live exclusive arena with its original stable workspace.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_obtain_file_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    peer_cancel: u32,
) -> i32 {
    if peer_cancel > 1 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.waiting != 2 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let Some(transfer) = s.obtain_file.as_mut() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    transfer.expire(now_ms);
    let result = if peer_cancel == 0 {
        transfer.destination.accept_reply(&mut s.runner)
    } else {
        transfer.destination.accept_cancel(&mut s.runner, s.scratch)
    };
    match result {
        Ok(()) => {
            s.waiting = 0;
            0
        }
        Err(error) => status(&error),
    }
}

/// Publish at most once and admit the final reply. On return zero, the workspace is released
/// and obtained receives 1 for success or 0 for refusal/expiry/acknowledged peer Cancel.
/// A resource refusal can be retried after polling; a previously entered callback is not repeated.
/// # Safety
/// Live exclusive arena and workspace. Output and callback context must be disjoint from each
/// other, the arena and the workspace. The callback may run synchronously during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_obtain_file_finish(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    publish: OpenIec61850ArenaObtainFilePublish,
    context: *mut c_void,
    obtained: *mut u32,
) -> i32 {
    let Some(publish) = publish else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !output(arena, length, obtained)
        || ranges_overlap(arena.cast(), length, context.cast(), 1)
        || ranges_overlap(obtained.cast(), mem::size_of::<u32>(), context.cast(), 1)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let Some(transfer) = s.obtain_file.as_mut() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if transfer.overlaps(obtained.cast(), mem::size_of::<u32>())
        || transfer.overlaps(context.cast(), 1)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    transfer.expire(now_ms);
    match transfer
        .destination
        .finish(&mut s.runner, s.scratch, |_, bytes| unsafe {
            publish(context, bytes.as_ptr(), bytes.len()) == 0
        }) {
        Ok(success) => {
            s.obtain_file = None;
            unsafe { obtained.write(u32::from(success)) };
            0
        }
        Err(error) => status(&error),
    }
}
