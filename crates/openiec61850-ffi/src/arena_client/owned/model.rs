//! Managed model operations over the original caller-memory service engine.
use super::{OpenIec61850Client, parts};
use crate::OPENIEC61850_STATUS_INVALID_STATE;
use crate::arena_client::{
    OpenIec61850ArenaAccessResult, OpenIec61850ArenaBatchResult, OpenIec61850ArenaDiscoveryConfig,
    OpenIec61850ArenaDiscoveryProgress, OpenIec61850ArenaIdentifier,
    OpenIec61850ArenaListAttributes, OpenIec61850ArenaListDeleteQuery, OpenIec61850ArenaListName,
    OpenIec61850ArenaListStatus, OpenIec61850ArenaListVariable, OpenIec61850ArenaMember,
    OpenIec61850ArenaNamePage, OpenIec61850ArenaNameQuery, OpenIec61850ArenaNameScanConfig,
    OpenIec61850ArenaNameScanProgress, OpenIec61850ArenaObjectName, OpenIec61850ArenaStatus,
    OpenIec61850ArenaTypeInfo, OpenIec61850ArenaTypeNode, OpenIec61850ArenaValue,
    openiec61850_arena_client_define_named, openiec61850_arena_client_delete_lists,
    openiec61850_arena_client_delete_named, openiec61850_arena_client_discovery_accept,
    openiec61850_arena_client_discovery_begin, openiec61850_arena_client_discovery_cancel,
    openiec61850_arena_client_discovery_domains_begin, openiec61850_arena_client_discovery_end,
    openiec61850_arena_client_discovery_generation, openiec61850_arena_client_discovery_inspect,
    openiec61850_arena_client_discovery_name, openiec61850_arena_client_discovery_next,
    openiec61850_arena_client_discovery_restart, openiec61850_arena_client_discovery_scope,
    openiec61850_arena_client_discovery_type, openiec61850_arena_client_discovery_variable_count,
    openiec61850_arena_client_get_named_attributes, openiec61850_arena_client_get_names,
    openiec61850_arena_client_get_reference_type,
    openiec61850_arena_client_get_variable_attributes, openiec61850_arena_client_name_scan_accept,
    openiec61850_arena_client_name_scan_begin, openiec61850_arena_client_name_scan_end,
    openiec61850_arena_client_name_scan_inspect, openiec61850_arena_client_name_scan_next,
    openiec61850_arena_client_name_scan_take, openiec61850_arena_client_read_batch,
    openiec61850_arena_client_read_named, openiec61850_arena_client_status,
    openiec61850_arena_client_take_batch, openiec61850_arena_client_take_list_status,
    openiec61850_arena_client_take_named_attributes, openiec61850_arena_client_take_names,
    openiec61850_arena_client_take_status, openiec61850_arena_client_take_variable_type,
    openiec61850_arena_client_write_batch, openiec61850_arena_client_write_named,
};

/// Managed equivalent of [`openiec61850_arena_client_discovery_generation`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_generation(
    client: *mut OpenIec61850Client,
    out: *mut u64,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_generation(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_restart`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_restart(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_restart(arena, length, now_ms, deadline_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_cancel`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_cancel(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_cancel(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_domains_begin`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_domains_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDiscoveryConfig,
    domains: OpenIec61850ArenaNameScanConfig,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_discovery_domains_begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            domains,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_begin`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaDiscoveryConfig,
    scopes: *const OpenIec61850ArenaNameQuery,
    count: usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_discovery_begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            scopes,
            count,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_next`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_next(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_accept`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_inspect`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_variable_count`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_variable_count(
    client: *mut OpenIec61850Client,
    scope: usize,
    out: *mut usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_variable_count(arena, length, scope, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_name`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_name(
    client: *mut OpenIec61850Client,
    scope: usize,
    index: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaListName,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_discovery_name(arena, length, scope, index, bytes, capacity, out)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_scope`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_scope(
    client: *mut OpenIec61850Client,
    index: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaListName,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_scope(arena, length, index, bytes, capacity, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_type`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_type(
    client: *mut OpenIec61850Client,
    scope: usize,
    index: usize,
    nodes: *mut OpenIec61850ArenaTypeNode,
    node_capacity: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaTypeInfo,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_discovery_type(
            arena,
            length,
            scope,
            index,
            nodes,
            node_capacity,
            bytes,
            capacity,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_discovery_end`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discovery_end(client: *mut OpenIec61850Client) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discovery_end(arena, length) }
}

/// Managed equivalent of [`openiec61850_arena_client_status`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_status(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    extended_derivation: u32,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_status(arena, length, invoke_id, deadline_ms, extended_derivation)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_get_variable_attributes`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_get_variable_attributes(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    object: OpenIec61850ArenaObjectName,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_get_variable_attributes(
            arena,
            length,
            invoke_id,
            deadline_ms,
            object,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_get_reference_type`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_get_reference_type(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    member: OpenIec61850ArenaMember,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_get_reference_type(arena, length, invoke_id, deadline_ms, member)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_take_status`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_status(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaStatus,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_take_status(arena, length, now_ms, bytes, capacity, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_take_variable_type`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_variable_type(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    nodes: *mut OpenIec61850ArenaTypeNode,
    node_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaTypeInfo,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_variable_type(
            arena,
            length,
            now_ms,
            nodes,
            node_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_name_scan_begin`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_name_scan_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaNameScanConfig,
    q: OpenIec61850ArenaNameQuery,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_name_scan_begin(arena, length, now_ms, deadline_ms, config, q)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_name_scan_next`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_name_scan_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    invoke_id: u32,
    out: *mut OpenIec61850ArenaNameScanProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_name_scan_next(arena, length, now_ms, invoke_id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_name_scan_accept`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_name_scan_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaNameScanProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_name_scan_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_name_scan_inspect`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_name_scan_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaNameScanProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_name_scan_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_name_scan_take`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_name_scan_take(
    client: *mut OpenIec61850Client,
    names: *mut OpenIec61850ArenaIdentifier,
    count_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaNamePage,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_name_scan_take(
            arena,
            length,
            names,
            count_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_name_scan_end`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_name_scan_end(client: *mut OpenIec61850Client) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_name_scan_end(arena, length) }
}

/// Managed equivalent of [`openiec61850_arena_client_get_names`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_get_names(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    q: OpenIec61850ArenaNameQuery,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_get_names(arena, length, invoke_id, deadline_ms, q) }
}

/// Managed equivalent of [`openiec61850_arena_client_take_names`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_names(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    names: *mut OpenIec61850ArenaIdentifier,
    count_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaNamePage,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_names(
            arena,
            length,
            now_ms,
            names,
            count_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_delete_lists`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_delete_lists(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    q: OpenIec61850ArenaListDeleteQuery,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_delete_lists(arena, length, invoke_id, deadline_ms, q) }
}

/// Managed equivalent of [`openiec61850_arena_client_define_named`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_define_named(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    list: OpenIec61850ArenaListName,
    members: *const OpenIec61850ArenaMember,
    count: usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_define_named(
            arena,
            length,
            invoke_id,
            deadline_ms,
            list,
            members,
            count,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_get_named_attributes`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_get_named_attributes(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    list: OpenIec61850ArenaListName,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_get_named_attributes(arena, length, invoke_id, deadline_ms, list)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_delete_named`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_delete_named(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    list: OpenIec61850ArenaListName,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_delete_named(arena, length, invoke_id, deadline_ms, list) }
}

/// Managed equivalent of [`openiec61850_arena_client_take_list_status`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_list_status(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaListStatus,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_take_list_status(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_take_named_attributes`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_named_attributes(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    vars: *mut OpenIec61850ArenaListVariable,
    count_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaListAttributes,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_named_attributes(
            arena,
            length,
            now_ms,
            vars,
            count_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_read_named`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_read_named(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    name: OpenIec61850ArenaListName,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_read_named(arena, length, invoke_id, deadline_ms, name) }
}

/// Managed equivalent of [`openiec61850_arena_client_write_named`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_write_named(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    name: OpenIec61850ArenaListName,
    values: *const OpenIec61850ArenaValue,
    count: usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_write_named(
            arena,
            length,
            invoke_id,
            deadline_ms,
            name,
            values,
            count,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_read_batch`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_read_batch(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    members: *const OpenIec61850ArenaMember,
    count: usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_read_batch(arena, length, invoke_id, deadline_ms, members, count)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_write_batch`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_write_batch(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    members: *const OpenIec61850ArenaMember,
    count: usize,
    values: *const OpenIec61850ArenaValue,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_write_batch(
            arena,
            length,
            invoke_id,
            deadline_ms,
            members,
            count,
            values,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_take_batch`].
/// Uses the same original association, request registry, fixed workspace and recovery rules.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, output alias rules and retained callback lifetimes of the arena
/// operation apply. Banks must be application-owned, outside all managed allocations.
/// Serialize related owners; callbacks must not reenter or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_batch(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    results: *mut OpenIec61850ArenaAccessResult,
    result_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaBatchResult,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_batch(
            arena,
            length,
            now_ms,
            results,
            result_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}
