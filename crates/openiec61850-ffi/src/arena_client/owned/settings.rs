//! Managed settings operations use the original arena implementation and fixed workspace.
use super::{OpenIec61850Client, parts};
use crate::OPENIEC61850_STATUS_INVALID_STATE;
use crate::arena_client::{
    OpenIec61850ArenaAccessResult, OpenIec61850ArenaMember, OpenIec61850ArenaSettingEngineering,
    OpenIec61850ArenaSettingGroupStatus, OpenIec61850ArenaSettingSessionConfig,
    OpenIec61850ArenaSettingSessionProgress, OpenIec61850ArenaSettingSnapshotProgress,
    OpenIec61850ArenaValue, openiec61850_arena_client_command_setting_group,
    openiec61850_arena_client_read_setting_group, openiec61850_arena_client_setting_session_accept,
    openiec61850_arena_client_setting_session_begin,
    openiec61850_arena_client_setting_session_bind,
    openiec61850_arena_client_setting_session_cancel,
    openiec61850_arena_client_setting_session_command,
    openiec61850_arena_client_setting_session_end,
    openiec61850_arena_client_setting_session_engineering,
    openiec61850_arena_client_setting_session_inspect,
    openiec61850_arena_client_setting_session_next,
    openiec61850_arena_client_setting_session_take_value,
    openiec61850_arena_client_setting_session_value,
    openiec61850_arena_client_setting_snapshot_begin,
    openiec61850_arena_client_setting_snapshot_inspect,
    openiec61850_arena_client_setting_snapshot_next,
    openiec61850_arena_client_setting_snapshot_select,
    openiec61850_arena_client_take_setting_group,
};

/// Managed equivalent of [`openiec61850_arena_client_read_setting_group`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_read_setting_group(
    client: *mut OpenIec61850Client,
    id: u32,
    deadline_ms: u64,
    name: *const u8,
    name_length: usize,
    reservation: u32,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_read_setting_group(
            arena,
            length,
            id,
            deadline_ms,
            name,
            name_length,
            reservation,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_command_setting_group`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_command_setting_group(
    client: *mut OpenIec61850Client,
    id: u32,
    deadline_ms: u64,
    name: *const u8,
    name_length: usize,
    command: u32,
    group: u32,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_command_setting_group(
            arena,
            length,
            id,
            deadline_ms,
            name,
            name_length,
            command,
            group,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_take_setting_group`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_setting_group(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaSettingGroupStatus,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_take_setting_group(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_begin`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaSettingSessionConfig,
    name: *const u8,
    name_length: usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_setting_session_begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            name,
            name_length,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_next`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_session_next(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_bind`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_bind(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    member: OpenIec61850ArenaMember,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_setting_session_bind(arena, length, now_ms, id, member, out)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_value`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_value(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    operation: u32,
    member: OpenIec61850ArenaMember,
    data: OpenIec61850ArenaValue,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_setting_session_value(
            arena, length, now_ms, id, operation, member, data, out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_command`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_command(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    command: u32,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_setting_session_command(
            arena,
            length,
            now_ms,
            id,
            command,
            deadline_ms,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_accept`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_session_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_take_value`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_take_value(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaAccessResult,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_setting_session_take_value(
            arena, length, now_ms, bytes, capacity, out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_inspect`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_session_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_cancel`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_cancel(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_session_cancel(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_end`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_end(
    client: *mut OpenIec61850Client,
    abandon: u32,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_session_end(arena, length, abandon, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_session_engineering`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_session_engineering(
    client: *mut OpenIec61850Client,
    binding: OpenIec61850ArenaSettingEngineering,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_session_engineering(arena, length, binding) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_snapshot_begin`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_snapshot_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    roots: *const OpenIec61850ArenaMember,
    count: usize,
    generation: u64,
    out: *mut OpenIec61850ArenaSettingSnapshotProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_setting_snapshot_begin(
            arena, length, now_ms, roots, count, generation, out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_snapshot_next`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_snapshot_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_snapshot_next(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_snapshot_select`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_snapshot_select(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    index: usize,
    out: *mut OpenIec61850ArenaSettingSnapshotProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_snapshot_select(arena, length, now_ms, index, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_setting_snapshot_inspect`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_setting_snapshot_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaSettingSnapshotProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_setting_snapshot_inspect(arena, length, out) }
}
