//! Managed reference table; all admission, FIFO and source checks use original arenas.
use super::{OpenIec61850Client, OpenIec61850ReportQueue, parts};
use crate::arena_client::{
    OpenIec61850ArenaClientLayout, OpenIec61850ArenaReportGroupDeadline,
    OpenIec61850ArenaReportInfo, OpenIec61850ArenaReportMember, OpenIec61850ArenaReportQueueRef,
    OpenIec61850ArenaReportRouteEvent, managed_queue_parts, managed_report_group_parts,
    mark_managed_report_group, openiec61850_arena_client_report_group_init,
    openiec61850_arena_report_group_deinit, openiec61850_arena_report_group_detach,
    openiec61850_arena_report_group_expire_partial, openiec61850_arena_report_group_inspect,
    openiec61850_arena_report_group_layout, openiec61850_arena_report_group_next,
    openiec61850_arena_report_group_next_deadline, openiec61850_arena_report_group_release,
    openiec61850_arena_report_group_replace, openiec61850_arena_report_group_route,
    openiec61850_arena_report_group_route_with_deadline, openiec61850_arena_report_group_take,
    output,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, ranges_overlap, valid_byte_range,
};
use core::{ffi::c_void, mem, ptr, slice};
use std::alloc::{Layout, alloc_zeroed, dealloc};
/// Opaque fixed group borrowing independent report queues on one original association.
/// Serialize group, parent, all attached queues and callbacks. Queue destruction is fenced
/// until detach/replacement/group destruction. Source contexts remain application-owned.
/// No handles may be cast, mixed with raw arenas, freed twice or accessed after destruction.
pub struct OpenIec61850ReportGroup {
    _private: (),
}
/// Allocate one reference table over 1..64 distinct ready managed queues. One allocation,
/// no I/O; queues retain their original storage/continuity and are never implicitly popped.
/// Failure preserves out; every attached queue and the original parent remain borrowed.
/// # Safety
/// Live serialized original managed owners; readable aligned pointer array and writable
/// aligned out, disjoint from one another and every private client/queue allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_report_group_create(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    queues: *const *mut OpenIec61850ReportQueue,
    count: usize,
    out: *mut *mut OpenIec61850ReportGroup,
) -> i32 {
    let Some((parent, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    if !(1..=64).contains(&count)
        || queues.is_null()
        || !queues.is_aligned()
        || !valid_byte_range(
            queues.cast(),
            count * mem::size_of::<*mut OpenIec61850ReportQueue>(),
        )
        || !output(parent, length, out)
    {
        return ARG;
    }
    let input_bytes = count * mem::size_of::<*mut OpenIec61850ReportQueue>();
    if ranges_overlap(parent.cast(), length, queues.cast(), input_bytes)
        || ranges_overlap(
            out.cast(),
            mem::size_of_val(&out),
            queues.cast(),
            input_bytes,
        )
    {
        return ARG;
    }
    let mut refs = [OpenIec61850ArenaReportQueueRef {
        arena: ptr::null_mut(),
        length: 0,
    }; 64];
    for (i, q) in unsafe { slice::from_raw_parts(queues, count) }
        .iter()
        .enumerate()
    {
        let Some(p) = (unsafe { managed_queue_parts(q.cast()) }) else {
            return STATE;
        };
        if p.client != parent
            || p.client_length != length
            || !output(p.arena, p.length, out)
            || ranges_overlap(p.arena.cast(), p.length, queues.cast(), input_bytes)
        {
            return ARG;
        }
        refs[i] = OpenIec61850ArenaReportQueueRef {
            arena: p.arena,
            length: p.length,
        };
    }
    let mut required = OpenIec61850ArenaClientLayout::default();
    let status = unsafe { openiec61850_arena_report_group_layout(count, &raw mut required) };
    if status != 0 {
        return status;
    }
    let Ok(allocation) = Layout::from_size_align(required.bytes, required.alignment) else {
        return ARG;
    };
    let arena = unsafe { alloc_zeroed(allocation) }.cast::<c_void>();
    if arena.is_null() {
        return RESOURCE;
    }
    let status = unsafe {
        openiec61850_arena_client_report_group_init(
            parent,
            length,
            now_ms,
            arena,
            required.bytes,
            refs.as_ptr(),
            count,
        )
    };
    if status != 0 {
        unsafe { dealloc(arena.cast(), allocation) };
        return status;
    }
    unsafe {
        mark_managed_report_group(arena, required.bytes, required.alignment);
        out.write(arena.cast());
    }
    0
}
/// Free only the reference table and release borrowed owners, even after source/transport
/// loss. NULL succeeds. No queue destruction, data consumption, remote cleanup or I/O.
/// # Safety
/// NULL or live exclusive original managed group; serialize all related owners.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_destroy(
    group: *mut OpenIec61850ReportGroup,
) -> i32 {
    if group.is_null() {
        return 0;
    }
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    let Ok(allocation) = Layout::from_size_align(p.length, p.alignment) else {
        return STATE;
    };
    let status = unsafe { openiec61850_arena_report_group_deinit(p.arena, p.length) };
    if status == 0 {
        unsafe { dealloc(p.arena.cast(), allocation) };
    }
    status
}
/// Route original held DATA by RptID; selected refusal retains DATA for explicit retry.
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_route(
    group: *mut OpenIec61850ReportGroup,
    now_ms: u64,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_group_route(p.arena, p.length, now_ms, out) }
}
/// Route with the selected original queue whole-report deadline.
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_route_with_deadline(
    group: *mut OpenIec61850ReportGroup,
    now_ms: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe {
        openiec61850_arena_report_group_route_with_deadline(
            p.arena,
            p.length,
            now_ms,
            deadline_ms,
            out,
        )
    }
}
/// Fairly select a valid complete queue without popping; revoked sources are skipped.
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_next(
    group: *mut OpenIec61850ReportGroup,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_group_next(p.arena, p.length, out) }
}
/// Inspect one fixed slot without consuming data.
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_inspect(
    group: *mut OpenIec61850ReportGroup,
    index: usize,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_group_inspect(p.arena, p.length, index, out) }
}
/// Pop complete report (0) or discard only partial tail (1).
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_release(
    group: *mut OpenIec61850ReportGroup,
    index: usize,
    action: u32,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_group_release(p.arena, p.length, index, action, out) }
}
/// Copy selected oldest report; short banks allow retry without popping.
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_take(
    group: *mut OpenIec61850ReportGroup,
    index: usize,
    members: *mut OpenIec61850ArenaReportMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaReportInfo,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe {
        openiec61850_arena_report_group_take(
            p.arena,
            p.length,
            index,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}
/// Find earliest valid timed partial; SIZE_MAX/zero means none.
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_next_deadline(
    group: *mut OpenIec61850ReportGroup,
    out: *mut OpenIec61850ArenaReportGroupDeadline,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_group_next_deadline(p.arena, p.length, out) }
}
/// Expire only one selected partial; complete reports survive.
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_expire_partial(
    group: *mut OpenIec61850ReportGroup,
    index: usize,
    now_ms: u64,
    out: *mut usize,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_group_expire_partial(p.arena, p.length, index, now_ms, out) }
}
/// Detach one queue reference after any source/transport state; indices never shift.
/// # Safety
/// Live serialized original group, parent, attached queues and source contexts. All writable
/// banks must be aligned, mutually disjoint and outside every entire private allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_detach(
    group: *mut OpenIec61850ReportGroup,
    index: usize,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_group_detach(p.arena, p.length, index) }
}
/// Replace/reattach one fixed slot with a ready original-source queue. Old data stays
/// with its original queue; no allocation, I/O or implicit queue destruction occurs.
/// # Safety
/// Stable serialized managed group and queue, same parent, disjoint private allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_group_replace(
    group: *mut OpenIec61850ReportGroup,
    index: usize,
    queue: *mut OpenIec61850ReportQueue,
) -> i32 {
    let Some(p) = (unsafe { managed_report_group_parts(group.cast()) }) else {
        return STATE;
    };
    let Some(q) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    unsafe {
        openiec61850_arena_report_group_replace(
            p.arena,
            p.length,
            index,
            OpenIec61850ArenaReportQueueRef {
                arena: q.arena,
                length: q.length,
            },
        )
    }
}
