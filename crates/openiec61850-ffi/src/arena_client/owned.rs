//! Allocating C convenience owner for the original caller-memory client engine.
//! No socket, protocol, lifecycle or response decoder is duplicated.
mod control;
mod files;
mod model;
mod rcb_pool;
mod report_group;
mod report_queue;
mod report_stream;
mod reports;
mod settings;
use super::{
    ArenaState, MAGIC, OpenIec61850ArenaAccessResult, OpenIec61850ArenaClientConfig,
    OpenIec61850ArenaClientEvent, OpenIec61850ArenaClientIo, OpenIec61850ArenaClientLayout,
    OpenIec61850ArenaIdentity, OpenIec61850ArenaJournalConfig, OpenIec61850ArenaJournalEntry,
    OpenIec61850ArenaJournalPage, OpenIec61850ArenaJournalQuery, OpenIec61850ArenaJournalVariable,
    OpenIec61850ArenaLcbConfig, OpenIec61850ArenaLcbObservation, OpenIec61850ArenaLcbProgress,
    OpenIec61850ArenaNegative, OpenIec61850ArenaSettingEngineering, OpenIec61850ArenaValue, layout,
    openiec61850_arena_client_close, openiec61850_arena_client_deinit,
    openiec61850_arena_client_discard_data, openiec61850_arena_client_framed_transmit_limit,
    openiec61850_arena_client_identify, openiec61850_arena_client_init,
    openiec61850_arena_client_journal_request, openiec61850_arena_client_lcb_accept,
    openiec61850_arena_client_lcb_begin, openiec61850_arena_client_lcb_command,
    openiec61850_arena_client_lcb_end, openiec61850_arena_client_lcb_inspect,
    openiec61850_arena_client_lcb_next, openiec61850_arena_client_lcb_read_value,
    openiec61850_arena_client_poll, openiec61850_arena_client_read,
    openiec61850_arena_client_take_access, openiec61850_arena_client_take_identify,
    openiec61850_arena_client_take_journal, openiec61850_arena_client_take_negative,
    openiec61850_arena_client_transmit_limit, openiec61850_arena_client_write,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, valid_byte_range,
};
pub use control::*;
use core::{ffi::c_void, mem, ptr};
pub use files::*;
pub use model::*;
pub use rcb_pool::*;
pub use report_group::*;
pub use report_queue::*;
pub use report_stream::*;
pub use reports::*;
pub use settings::*;
use std::alloc::{Layout, alloc_zeroed, dealloc};

/// Opaque library-owned client memory. Obtain from client_create; destroy exactly once.
/// The backend connection remains application-owned. Calls require exclusive external
/// synchronization; callbacks must not reenter, unwind or access the private handle memory.
/// Retained engineering callbacks/context remain alive until end or destruction.
pub struct OpenIec61850Client {
    _private: (),
}

// SAFETY: the caller supplies a live handle allocation. Copy header fields using raw
// reads, with no reference held while the original arena checks aliases and mutates state.
unsafe fn parts(client: *mut OpenIec61850Client) -> Option<(*mut c_void, usize)> {
    let raw = client.cast::<ArenaState>();
    if client.is_null()
        || !raw.is_aligned()
        || !valid_byte_range(raw.cast(), mem::size_of::<ArenaState>())
        || unsafe { ptr::addr_of!((*raw).magic).read() } != MAGIC
        || !unsafe { ptr::addr_of!((*raw).allocation_owned).read() }
    {
        return None;
    }
    Some((raw.cast(), unsafe { ptr::addr_of!((*raw).length).read() }))
}

/// Allocate stable aligned zeroed client memory and queue initial association setup.
/// No transport I/O occurs. Poll using caller-owned promptly returning IO callbacks.
/// Limits/deadline and every subsequent operation use the original arena engine.
/// Allocation failure returns RESOURCE_LIMIT; every failure leaves out unchanged.
/// # Safety
/// out is valid, aligned and writable for one pointer, outside all live client allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_create(
    config: OpenIec61850ArenaClientConfig,
    out: *mut *mut OpenIec61850Client,
) -> i32 {
    unsafe { create(config, None, out) }
}

/// Allocate the exact service layout queried with the existing arena *_layout functions.
/// It must cover at least the base layout, with a valid alignment at least as strict.
/// Extra workspace remains private/fixed and is reused by mutually exclusive services;
/// never resize or move it. No I/O occurs. Failure leaves out unchanged.
/// # Safety
/// Same output ownership and exclusivity obligations as client_create.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_create_with_layout(
    config: OpenIec61850ArenaClientConfig,
    memory: OpenIec61850ArenaClientLayout,
    out: *mut *mut OpenIec61850Client,
) -> i32 {
    unsafe { create(config, Some(memory), out) }
}

unsafe fn create(
    config: OpenIec61850ArenaClientConfig,
    memory: Option<OpenIec61850ArenaClientLayout>,
    out: *mut *mut OpenIec61850Client,
) -> i32 {
    if out.is_null() || !out.is_aligned() || !valid_byte_range(out.cast(), mem::size_of_val(&out)) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(required) = layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let chosen = memory.unwrap_or(required);
    if chosen.bytes < required.bytes || chosen.alignment < required.alignment {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Ok(allocation) = Layout::from_size_align(chosen.bytes, chosen.alignment) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    // SAFETY: nonzero validated layout; ownership remains local until initialization succeeds.
    let arena = unsafe { alloc_zeroed(allocation) }.cast::<c_void>();
    if arena.is_null() {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    let status = unsafe { openiec61850_arena_client_init(arena.cast(), chosen.bytes, config) };
    if status != 0 {
        if unsafe { arena.cast::<u64>().read() } == MAGIC {
            let _ = unsafe { openiec61850_arena_client_deinit(arena.cast(), chosen.bytes) };
        }
        unsafe { dealloc(arena.cast(), allocation) };
        return status;
    }
    unsafe {
        ptr::addr_of_mut!((*arena.cast::<ArenaState>()).allocation_owned).write(true);
        ptr::addr_of_mut!((*arena.cast::<ArenaState>()).allocation_alignment)
            .write(chosen.alignment);
        out.write(arena.cast());
    }
    0
}

/// Release local client memory exactly once; NULL is a no-op. Performs no I/O, remote
/// disable, rollback, socket close or replay. Copy required recovery progress before calling.
/// The application must explicitly close its own backend and preserve callback lifetimes.
/// Live managed report handles return INVALID_STATE and keep this client unchanged;
/// destroy all such report handles first, including revoked/empty ones.
/// # Safety
/// NULL or a live exclusive handle returned by client_create. No later access through any
/// alias; never pass caller-owned arenas or mix raw arena deinit with this handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_destroy(client: *mut OpenIec61850Client) -> i32 {
    if client.is_null() {
        return 0;
    }
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let actual_alignment =
        unsafe { ptr::addr_of!((*arena.cast::<ArenaState>()).allocation_alignment).read() };
    let Ok(allocation) = Layout::from_size_align(length, actual_alignment) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = unsafe { openiec61850_arena_client_deinit(arena, length) };
    if status == 0 {
        // SAFETY: this exact layout was allocated by create, and deinit retired local borrows.
        unsafe { dealloc(arena.cast(), allocation) };
    }
    status
}

/// Library-owned equivalent of [`openiec61850_arena_client_discard_data`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_discard_data(client: *mut OpenIec61850Client) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_discard_data(arena, length) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_transmit_limit`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_transmit_limit(
    client: *mut OpenIec61850Client,
    out: *mut usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_transmit_limit(arena, length, out) }
}

/// Read the maximum MMS PDU fitting the encoding buffers and an empty framed queue.
/// This query performs no I/O or allocation and preserves the output on failure.
/// # Safety
/// Live exclusive client_create handle and a writable aligned output outside its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_framed_transmit_limit(
    client: *mut OpenIec61850Client,
    out: *mut usize,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_framed_transmit_limit(arena, length, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_poll`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_poll(
    client: *mut OpenIec61850Client,
    io: OpenIec61850ArenaClientIo,
    now_ms: u64,
    cancelled: u32,
    out: *mut OpenIec61850ArenaClientEvent,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_poll(arena, length, io, now_ms, cancelled, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_identify`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_identify(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_identify(arena, length, invoke_id, deadline_ms) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_take_identify`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_identify(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    required: *mut OpenIec61850ArenaIdentity,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_identify(arena, length, now_ms, bytes, capacity, required)
    }
}

/// Library-owned equivalent of [`openiec61850_arena_client_close`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_close(
    client: *mut OpenIec61850Client,
    release: u32,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_close(arena, length, release) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_take_negative`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_negative(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaNegative,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_take_negative(arena, length, now_ms, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_read`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_read(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    reference: *const u8,
    reference_length: usize,
    fc: *const u8,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_read(
            arena,
            length,
            invoke_id,
            deadline_ms,
            reference,
            reference_length,
            fc,
        )
    }
}

/// Library-owned equivalent of [`openiec61850_arena_client_write`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_write(
    client: *mut OpenIec61850Client,
    invoke_id: u32,
    deadline_ms: u64,
    reference: *const u8,
    reference_length: usize,
    fc: *const u8,
    data: OpenIec61850ArenaValue,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_write(
            arena,
            length,
            invoke_id,
            deadline_ms,
            reference,
            reference_length,
            fc,
            data,
        )
    }
}

/// Library-owned equivalent of [`openiec61850_arena_client_take_access`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_take_access(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaAccessResult,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_take_access(arena, length, now_ms, bytes, capacity, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_lcb_begin`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_lcb_begin(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaLcbConfig,
    source: OpenIec61850ArenaSettingEngineering,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_lcb_begin(arena, length, now_ms, deadline_ms, config, source, out)
    }
}

/// Library-owned equivalent of [`openiec61850_arena_client_lcb_next`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_lcb_next(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    invoke_id: u32,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_lcb_next(arena, length, now_ms, invoke_id, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_lcb_read_value`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_lcb_read_value(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    attribute: u32,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaLcbObservation,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_lcb_read_value(
            arena, length, now_ms, attribute, bytes, capacity, out,
        )
    }
}

/// Library-owned equivalent of [`openiec61850_arena_client_lcb_accept`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_lcb_accept(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_lcb_accept(arena, length, now_ms, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_lcb_command`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_lcb_command(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    command: u32,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_lcb_command(arena, length, now_ms, command, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_lcb_inspect`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_lcb_inspect(
    client: *mut OpenIec61850Client,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_lcb_inspect(arena, length, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_lcb_end`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_lcb_end(
    client: *mut OpenIec61850Client,
    abandon: u32,
    out: *mut OpenIec61850ArenaLcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe { openiec61850_arena_client_lcb_end(arena, length, abandon, out) }
}

/// Library-owned equivalent of [`openiec61850_arena_client_journal_request`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_journal_request(
    client: *mut OpenIec61850Client,
    id: u32,
    deadline_ms: u64,
    config: OpenIec61850ArenaJournalConfig,
    request: OpenIec61850ArenaJournalQuery,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_journal_request(arena, length, id, deadline_ms, config, request)
    }
}

/// Library-owned equivalent of [`openiec61850_arena_client_take_journal`].
/// Same original IDs, bounds, deadlines, response retention and source/stop semantics.
/// # Safety
/// Live exclusive client_create handle. All pointer extents and callback obligations of
/// the corresponding arena operation apply, outside the entire private allocation.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "C ABI retains explicit original output banks"
)]
pub unsafe extern "C" fn openiec61850_client_take_journal(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    config: OpenIec61850ArenaJournalConfig,
    entries: *mut OpenIec61850ArenaJournalEntry,
    entry_capacity: usize,
    variables: *mut OpenIec61850ArenaJournalVariable,
    variable_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaJournalPage,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        openiec61850_arena_client_take_journal(
            arena,
            length,
            now_ms,
            config,
            entries,
            entry_capacity,
            variables,
            variable_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}
