//! Managed control operations use the original arena implementation and fixed workspace.
use super::{OpenIec61850Client, parts};
use crate::OPENIEC61850_STATUS_INVALID_STATE;
use crate::arena_client::{
    OpenIec61850ArenaControlCommand, OpenIec61850ArenaControlConfig,
    OpenIec61850ArenaControlDiscoveryConfig, OpenIec61850ArenaControlDiscoveryProgress,
    OpenIec61850ArenaControlEngineering, OpenIec61850ArenaControlProfile,
    OpenIec61850ArenaControlProgress, openiec61850_arena_client_control_abandon,
    openiec61850_arena_client_control_accept, openiec61850_arena_client_control_begin,
    openiec61850_arena_client_control_command, openiec61850_arena_client_control_discovery_accept,
    openiec61850_arena_client_control_discovery_begin,
    openiec61850_arena_client_control_discovery_end,
    openiec61850_arena_client_control_discovery_inspect,
    openiec61850_arena_client_control_discovery_into_control,
    openiec61850_arena_client_control_discovery_next, openiec61850_arena_client_control_end,
    openiec61850_arena_client_control_engineering, openiec61850_arena_client_control_inspect,
    openiec61850_arena_client_control_scheduled_complete,
    openiec61850_arena_client_control_termination,
};

/// Managed equivalent of [`openiec61850_arena_client_control_begin`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "C ABI retains explicit independent banks"
)]
pub unsafe extern "C" fn openiec61850_client_control_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaControlConfig,
    reference: *const u8,
    reference_length: usize,
    profile: OpenIec61850ArenaControlProfile,
    command: OpenIec61850ArenaControlCommand,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_control_begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            reference,
            reference_length,
            profile,
            command,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_control_command`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_command(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    command: u32,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_control_command(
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

/// Managed equivalent of [`openiec61850_arena_client_control_accept`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_termination`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_termination(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_termination(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_inspect`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_scheduled_complete`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_scheduled_complete(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_scheduled_complete(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_abandon`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_abandon(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_abandon(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_end`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_end(
    client: *mut OpenIec61850Client,
    abandon_requested: u32,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_end(arena, length, abandon_requested, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_engineering`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_engineering(
    client: *mut OpenIec61850Client,
    binding: OpenIec61850ArenaControlEngineering,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_engineering(arena, length, binding) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_discovery_begin`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_discovery_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaControlDiscoveryConfig,
    name: *const u8,
    name_length: usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_control_discovery_begin(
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

/// Managed equivalent of [`openiec61850_arena_client_control_discovery_next`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_discovery_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaControlDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_discovery_next(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_discovery_accept`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_discovery_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaControlDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_discovery_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_discovery_into_control`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_discovery_into_control(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    command: OpenIec61850ArenaControlCommand,
    token: *const u8,
    token_length: usize,
    out: *mut OpenIec61850ArenaControlProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_control_discovery_into_control(
            arena,
            length,
            now_ms,
            deadline_ms,
            command,
            token,
            token_length,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_control_discovery_inspect`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_discovery_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaControlDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_discovery_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_control_discovery_end`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_control_discovery_end(
    client: *mut OpenIec61850Client,
    cancel: u32,
    out: *mut OpenIec61850ArenaControlDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_control_discovery_end(arena, length, cancel, out) }
}
