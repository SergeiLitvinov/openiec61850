//! Managed memory for the original caller-owned RCB bank, with a parent lifetime lease.
use super::{OpenIec61850Client, parts};
use crate::arena_client::{
    ArenaState, OpenIec61850ArenaClientLayout, OpenIec61850ArenaRcbProgress,
    managed_rcb_pool_parts, mark_managed_rcb_pool, openiec61850_arena_client_rcb_activate,
    openiec61850_arena_client_rcb_park, openiec61850_arena_client_rcb_pool_attach,
    openiec61850_arena_client_rcb_pool_detach, openiec61850_arena_client_rcb_swap,
    openiec61850_arena_rcb_pool_deinit, openiec61850_arena_rcb_pool_discard,
    openiec61850_arena_rcb_pool_init, openiec61850_arena_rcb_pool_inspect,
    openiec61850_arena_rcb_pool_layout, output, state,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE,
};
use core::ffi::c_void;
use std::alloc::{Layout, alloc_zeroed, dealloc};

/// Opaque fixed bank of parked original RCB owners. One bank per original client;
/// keep all source contexts alive through owner/derived report cleanup. Serialize bank,
/// parent and derived owners; no callback reentry/unwind. Banks are application storage
/// outside all managed allocations; never cast handles to arenas or mix allocation APIs.
pub struct OpenIec61850RcbPool {
    _private: (),
}

/// Allocate/attach 1..64 parked slots, in addition to the original active command slot.
/// One allocation, no I/O. Failure leaves out and the parent's memory lease unchanged.
/// # Safety
/// Live exclusive managed client; aligned writable out outside all private allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_pool_create(
    client: *mut OpenIec61850Client,
    count: usize,
    out: *mut *mut OpenIec61850RcbPool,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    if !output(arena, length, out) {
        return ARG;
    }
    let Some(c) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if c.rcb_pool.is_some() {
        return STATE;
    }
    let Some(next) = c.managed_reports.checked_add(1) else {
        return RESOURCE;
    };
    let mut required = OpenIec61850ArenaClientLayout::default();
    let status = unsafe { openiec61850_arena_rcb_pool_layout(count, &raw mut required) };
    if status != 0 {
        return status;
    }
    let Ok(allocation) = Layout::from_size_align(required.bytes, required.alignment) else {
        return ARG;
    };
    let bank = unsafe { alloc_zeroed(allocation) }.cast::<c_void>();
    if bank.is_null() {
        return RESOURCE;
    }
    let status = unsafe { openiec61850_arena_rcb_pool_init(bank, required.bytes, count) };
    if status != 0 {
        unsafe { dealloc(bank.cast(), allocation) };
        return status;
    }
    let status =
        unsafe { openiec61850_arena_client_rcb_pool_attach(arena, length, bank, required.bytes) };
    if status != 0 {
        let _ = unsafe { openiec61850_arena_rcb_pool_deinit(bank, required.bytes) };
        unsafe { dealloc(bank.cast(), allocation) };
        return status;
    }
    unsafe {
        mark_managed_rcb_pool(bank, required.bytes, required.alignment);
        (*arena.cast::<ArenaState>()).managed_reports = next;
        out.write(bank.cast());
    }
    0
}
/// Detach/free only an empty bank and release its parent memory lease. NULL succeeds.
/// Occupied slots refuse unchanged: activate and unsubscribe/end, or explicitly discard
/// with abandon=1. An owner already moved back to the client stays active. No I/O occurs.
/// # Safety
/// NULL or a live exclusive managed pool, destroyed once; serialize all related owners.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_rcb_pool_destroy(pool: *mut OpenIec61850RcbPool) -> i32 {
    if pool.is_null() {
        return 0;
    }
    let Some(p) = (unsafe { managed_rcb_pool_parts(pool.cast()) }) else {
        return STATE;
    };
    if unsafe { state(p.client, p.client_length) }
        .is_none_or(|c| !c.allocation_owned || c.managed_reports == 0)
    {
        return STATE;
    }
    let Ok(allocation) = Layout::from_size_align(p.length, p.alignment) else {
        return STATE;
    };
    let status = unsafe { openiec61850_arena_client_rcb_pool_detach(p.client, p.client_length) };
    if status != 0 {
        return status;
    }
    let status = unsafe { openiec61850_arena_rcb_pool_deinit(p.arena, p.length) };
    if status == 0 {
        unsafe {
            (*p.client.cast::<ArenaState>()).managed_reports -= 1;
            dealloc(p.arena.cast(), allocation);
        };
    }
    status
}
/// Move one active/ready original RCB into a free parked slot. Reports retain their source.
/// # Safety
/// Live serialized managed parent/bank and writable progress outside private allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_park(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    index: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_client_rcb_park(arena, length, now_ms, index, out) }
}
/// Resume a parked original owner in the idle command slot, without replay or metadata reads.
/// # Safety
/// Same original owner, bank, progress and serialization requirements as rcb_park.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_activate(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    index: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_client_rcb_activate(arena, length, now_ms, index, out) }
}
/// Swap the active ready owner with an occupied parked slot, even at full capacity.
/// Original source generations and queues survive; no metadata requery, replay or I/O.
/// # Safety
/// Same original parent/bank, output, source lifetime and serialization rules as rcb_park.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_rcb_swap(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    index: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_client_rcb_swap(arena, length, now_ms, index, out) }
}
/// Inspect one original parked owner's recovery/evidence state; no I/O occurs.
/// # Safety
/// Live serialized managed pool/parent and aligned output outside every private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_rcb_pool_inspect(
    pool: *mut OpenIec61850RcbPool,
    index: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some(p) = (unsafe { managed_rcb_pool_parts(pool.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_rcb_pool_inspect(p.arena, p.length, index, out) }
}
/// Explicitly abandon only the selected parked owner. Remote uncertainty remains;
/// no disable/release, reconnect, rollback, replay or I/O occurs. abandon must be one.
/// # Safety
/// Same pool, parent, output, lifetime and serialization requirements as pool_inspect.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_rcb_pool_discard(
    pool: *mut OpenIec61850RcbPool,
    index: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some(p) = (unsafe { managed_rcb_pool_parts(pool.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_rcb_pool_discard(p.arena, p.length, index, abandon, out) }
}
