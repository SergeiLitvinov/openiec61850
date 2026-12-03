//! Managed files operations over the original caller-memory service engine.
use super::{OpenIec61850Client, parts};
use crate::OPENIEC61850_STATUS_INVALID_STATE;
use crate::arena_client::{
    OpenIec61850ArenaDirectoryEntry, OpenIec61850ArenaDirectoryPage,
    OpenIec61850ArenaDirectoryQuery, OpenIec61850ArenaDirectoryScanConfig,
    OpenIec61850ArenaDirectoryScanProgress, OpenIec61850ArenaDownloadChunk,
    OpenIec61850ArenaDownloadConfig, OpenIec61850ArenaDownloadProgress,
    OpenIec61850ArenaDownloadResult, OpenIec61850ArenaFileQuery, OpenIec61850ArenaFileResult,
    OpenIec61850ArenaIdentifier, OpenIec61850ArenaUploadConfig, OpenIec61850ArenaUploadProgress,
    OpenIec61850ArenaUploadQuery, openiec61850_arena_client_directory_scan_accept,
    openiec61850_arena_client_directory_scan_begin, openiec61850_arena_client_directory_scan_end,
    openiec61850_arena_client_directory_scan_inspect,
    openiec61850_arena_client_directory_scan_next, openiec61850_arena_client_directory_scan_take,
    openiec61850_arena_client_download_accept, openiec61850_arena_client_download_begin,
    openiec61850_arena_client_download_cancel, openiec61850_arena_client_download_cleanup,
    openiec61850_arena_client_download_end, openiec61850_arena_client_download_inspect,
    openiec61850_arena_client_download_next, openiec61850_arena_client_download_stream_begin,
    openiec61850_arena_client_download_stream_commit,
    openiec61850_arena_client_download_stream_read, openiec61850_arena_client_download_take,
    openiec61850_arena_client_file_directory, openiec61850_arena_client_file_request,
    openiec61850_arena_client_take_file, openiec61850_arena_client_take_file_directory,
    openiec61850_arena_client_upload_accept, openiec61850_arena_client_upload_begin,
    openiec61850_arena_client_upload_cancel, openiec61850_arena_client_upload_end,
    openiec61850_arena_client_upload_inspect, openiec61850_arena_client_upload_serve,
    openiec61850_arena_client_upload_start,
};

/// Managed equivalent of [`openiec61850_arena_client_directory_scan_begin`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_directory_scan_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDirectoryScanConfig,
    query: OpenIec61850ArenaDirectoryQuery,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_directory_scan_begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            query,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_directory_scan_next`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_directory_scan_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_directory_scan_next(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_directory_scan_accept`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_directory_scan_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_directory_scan_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_directory_scan_inspect`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_directory_scan_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaDirectoryScanProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_directory_scan_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_directory_scan_take`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_directory_scan_take(
    client: *mut OpenIec61850Client,
    entries: *mut OpenIec61850ArenaDirectoryEntry,
    entry_capacity: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    name_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaDirectoryPage,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_directory_scan_take(
            arena,
            length,
            entries,
            entry_capacity,
            names,
            name_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_directory_scan_end`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_directory_scan_end(
    client: *mut OpenIec61850Client,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_directory_scan_end(arena, length) }
}

/// Managed equivalent of [`openiec61850_arena_client_file_directory`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_file_directory(
    client: *mut OpenIec61850Client,
    id: u32,
    deadline_ms: u64,
    query: OpenIec61850ArenaDirectoryQuery,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_file_directory(arena, length, id, deadline_ms, query) }
}

/// Managed equivalent of [`openiec61850_arena_client_take_file_directory`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_file_directory(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    maximum_entries: usize,
    entries: *mut OpenIec61850ArenaDirectoryEntry,
    entry_capacity: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    name_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaDirectoryPage,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_file_directory(
            arena,
            length,
            now_ms,
            maximum_entries,
            entries,
            entry_capacity,
            names,
            name_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_download_stream_begin`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_stream_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDownloadConfig,
    name: *const OpenIec61850ArenaIdentifier,
    name_count: usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_download_stream_begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            name,
            name_count,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_download_stream_read`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_stream_read(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaDownloadChunk,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_download_stream_read(arena, length, now_ms, bytes, capacity, out)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_download_stream_commit`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_stream_commit(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_download_stream_commit(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_download_begin`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDownloadConfig,
    name: *const OpenIec61850ArenaIdentifier,
    name_count: usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_download_begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            name,
            name_count,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_download_next`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_download_next(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_download_accept`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_download_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_download_inspect`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_download_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_download_take`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_take(
    client: *mut OpenIec61850Client,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaDownloadResult,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_download_take(arena, length, bytes, capacity, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_download_cancel`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_cancel(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_download_cancel(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_download_cleanup`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_cleanup(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_download_cleanup(arena, length, now_ms, deadline_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_download_end`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_download_end(
    client: *mut OpenIec61850Client,
    abandon: u32,
    out: *mut OpenIec61850ArenaDownloadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_download_end(arena, length, abandon, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_upload_begin`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_upload_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaUploadConfig,
    query: OpenIec61850ArenaUploadQuery,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_upload_begin(arena, length, now_ms, deadline_ms, config, query)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_upload_start`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_upload_start(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_upload_start(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_upload_serve`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_upload_serve(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    read_budget: usize,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_upload_serve(arena, length, now_ms, read_budget, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_upload_accept`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_upload_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_upload_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_upload_inspect`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_upload_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_upload_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_upload_cancel`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_upload_cancel(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_upload_cancel(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_upload_end`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_upload_end(
    client: *mut OpenIec61850Client,
    abandon: u32,
    out: *mut OpenIec61850ArenaUploadProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_upload_end(arena, length, abandon, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_file_request`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_file_request(
    client: *mut OpenIec61850Client,
    id: u32,
    deadline_ms: u64,
    query: OpenIec61850ArenaFileQuery,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_file_request(arena, length, id, deadline_ms, query) }
}

/// Managed equivalent of [`openiec61850_arena_client_take_file`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_file(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaFileResult,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_take_file(arena, length, now_ms, bytes, capacity, out) }
}
