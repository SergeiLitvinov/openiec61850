//! Managed reports operations use the original arena implementation and fixed workspace.
use super::{OpenIec61850Client, parts};
use crate::OPENIEC61850_STATUS_INVALID_STATE;
use crate::arena_client::{
    OpenIec61850ArenaInformationInfo, OpenIec61850ArenaInformationMember,
    OpenIec61850ArenaRcbAddress, OpenIec61850ArenaRcbConfig, OpenIec61850ArenaRcbMetadataConfig,
    OpenIec61850ArenaRcbMetadataProgress, OpenIec61850ArenaRcbProgress,
    OpenIec61850ArenaReportInfo, OpenIec61850ArenaReportMember,
    OpenIec61850ArenaSettingEngineering, openiec61850_arena_client_rcb_accept,
    openiec61850_arena_client_rcb_begin, openiec61850_arena_client_rcb_command,
    openiec61850_arena_client_rcb_end, openiec61850_arena_client_rcb_engineering,
    openiec61850_arena_client_rcb_inspect, openiec61850_arena_client_rcb_metadata_accept,
    openiec61850_arena_client_rcb_metadata_begin, openiec61850_arena_client_rcb_metadata_inspect,
    openiec61850_arena_client_rcb_metadata_next, openiec61850_arena_client_rcb_next,
    openiec61850_arena_client_read_rcb, openiec61850_arena_client_take_ied_report,
    openiec61850_arena_client_take_information_report,
};

/// Managed class-qualified passive RCB Read; see arena_client_read_rcb for attribute IDs.
/// Use client_take_access for the exact correlated bounded MMS scalar. No reservation,
/// mutation, workflow attachment or automatic value interpretation is performed.
/// # Safety
/// Live exclusive managed client. Readable identifiers are outside the private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_read_rcb(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    address: OpenIec61850ArenaRcbAddress,
    attribute_id: u32,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_read_rcb(
            arena,
            length,
            invoke_id,
            deadline_ms,
            address,
            attribute_id,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_begin`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaRcbConfig,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_begin(arena, length, now_ms, deadline_ms, config, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_next`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_next(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_accept`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_command`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_command(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    command: u32,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_rcb_command(arena, length, now_ms, command, deadline_ms, out)
    }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_inspect`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_end`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_end(
    client: *mut OpenIec61850Client,
    abandon: u32,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_end(arena, length, abandon, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_engineering`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_engineering(
    client: *mut OpenIec61850Client,
    binding: OpenIec61850ArenaSettingEngineering,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_engineering(arena, length, binding) }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_metadata_begin`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_metadata_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaRcbMetadataConfig,
    out: *mut OpenIec61850ArenaRcbMetadataProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_rcb_metadata_begin(
            arena,
            length,
            now_ms,
            deadline_ms,
            config,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_metadata_next`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_metadata_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaRcbMetadataProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_metadata_next(arena, length, now_ms, id, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_metadata_accept`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_metadata_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaRcbMetadataProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_metadata_accept(arena, length, now_ms, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_rcb_metadata_inspect`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_metadata_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaRcbMetadataProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_rcb_metadata_inspect(arena, length, out) }
}

/// Managed equivalent of [`openiec61850_arena_client_take_information_report`].
/// Same original association, IDs, fixed deadline, source and recovery semantics.
/// # Safety
/// Live exclusive client_create handle with the corresponding queried service workspace.
/// All pointer extents, callback lifetimes and output alias rules of the arena operation
/// apply outside the entire private allocation. No callback reentry or unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_information_report(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    members: *mut OpenIec61850ArenaInformationMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaInformationInfo,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_information_report(
            arena,
            length,
            now_ms,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

/// Managed equivalent of [`openiec61850_arena_client_take_ied_report`].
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
pub unsafe extern "C" fn openiec61850_client_take_ied_report(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    class: u32,
    max_members: usize,
    members: *mut OpenIec61850ArenaReportMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaReportInfo,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_ied_report(
            arena,
            length,
            now_ms,
            class,
            max_members,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}
