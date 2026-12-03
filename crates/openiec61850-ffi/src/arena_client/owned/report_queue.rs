//! Managed FIFO storage over the original source-bound caller-memory router engine.
use super::{OpenIec61850Client, parts};
use crate::arena_client::{
    ArenaState, OpenIec61850ArenaClientLayout, OpenIec61850ArenaReportInfo,
    OpenIec61850ArenaReportMember, OpenIec61850ArenaReportRouteEvent,
    OpenIec61850ArenaReportRouterConfig, managed_queue_parts, mark_managed_queue,
    openiec61850_arena_client_rcb_report_router_init,
    openiec61850_arena_client_route_report_router,
    openiec61850_arena_client_route_report_router_with_deadline,
    openiec61850_arena_report_router_deinit, openiec61850_arena_report_router_expire_partials,
    openiec61850_arena_report_router_inspect, openiec61850_arena_report_router_layout,
    openiec61850_arena_report_router_partial_deadline, openiec61850_arena_report_router_release,
    openiec61850_arena_report_router_reset_epoch, openiec61850_arena_report_router_take, output,
    state,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE,
};
use core::ffi::c_void;
use std::alloc::{Layout, alloc_zeroed, dealloc};

/// Opaque bounded FIFO bound to one original active RCB and its captured generation.
/// Serialize the queue, parent client and all derived owners. Keep source callbacks/context
/// alive until queue destruction. Application banks must lie outside all managed allocations.
/// Never cast to arenas, mix allocation APIs, reenter callbacks or access freed handles.
pub struct OpenIec61850ReportQueue {
    _private: (),
}

/// Allocate one fixed queue from ready original RCB metadata. maximum_streams must be one;
/// maximum_reports/queue bytes bound retained deliveries including the partial tail.
/// One allocation on success, no I/O. Failure preserves out and parent lease count.
/// # Safety
/// Live exclusive managed parent; aligned writable out outside every private allocation.
/// Source lifetime, application-bank and serialization requirements of ReportQueue apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_report_queue_create(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    config: OpenIec61850ArenaReportRouterConfig,
    out: *mut *mut OpenIec61850ReportQueue,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    if !output(arena, length, out) || config.maximum_streams != 1 {
        return ARG;
    }
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    let Some(count) = owner.managed_reports.checked_add(1) else {
        return RESOURCE;
    };
    let mut required = OpenIec61850ArenaClientLayout::default();
    let status = unsafe { openiec61850_arena_report_router_layout(config, &raw mut required) };
    if status != 0 {
        return status;
    }
    let Ok(allocation) = Layout::from_size_align(required.bytes, required.alignment) else {
        return ARG;
    };
    let queue = unsafe { alloc_zeroed(allocation) }.cast::<c_void>();
    if queue.is_null() {
        return RESOURCE;
    }
    let status = unsafe {
        openiec61850_arena_client_rcb_report_router_init(
            arena,
            length,
            now_ms,
            queue,
            required.bytes,
            config,
        )
    };
    if status != 0 {
        unsafe { dealloc(queue.cast(), allocation) };
        return status;
    }
    unsafe {
        mark_managed_queue(queue, required.bytes, required.alignment);
        (*arena.cast::<ArenaState>()).managed_reports = count;
        out.write(queue.cast());
    }
    0
}
/// Free one queue and release its parent memory lease, including after revocation/close.
/// NULL succeeds; no I/O, unsubscribe, continuity repair or remote cleanup occurs.
/// # Safety
/// NULL or a live exclusive managed queue; destroy once, serialize all related owners.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_queue_destroy(
    queue: *mut OpenIec61850ReportQueue,
) -> i32 {
    if queue.is_null() {
        return 0;
    }
    let Some(p) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    let Some(owner) = (unsafe { state(p.client, p.client_length) }) else {
        return STATE;
    };
    if !owner.allocation_owned || owner.managed_reports == 0 {
        return STATE;
    }
    let Ok(allocation) = Layout::from_size_align(p.length, p.alignment) else {
        return STATE;
    };
    let status = unsafe { openiec61850_arena_report_router_deinit(p.arena, p.length) };
    if status == 0 {
        owner.managed_reports -= 1;
        unsafe { dealloc(p.arena.cast(), allocation) };
    }
    status
}
unsafe fn route(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    queue: *mut OpenIec61850ReportQueue,
    deadline: Option<u64>,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    let Some(p) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    if p.client != arena || p.client_length != length {
        return STATE;
    }
    if let Some(deadline) = deadline {
        unsafe {
            openiec61850_arena_client_route_report_router_with_deadline(
                arena, length, now_ms, p.arena, p.length, p.epoch, deadline, out,
            )
        }
    } else {
        unsafe {
            openiec61850_arena_client_route_report_router(
                arena, length, now_ms, p.arena, p.length, p.epoch, out,
            )
        }
    }
}
/// Route held DATA into the matching original-source FIFO. Full/invalid admission retains
/// DATA and pending request identity; there is no eviction, polling, replay or I/O.
/// # Safety
/// Live exclusive matching managed owners; aligned event in application storage outside both.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_route_report_queue(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    queue: *mut OpenIec61850ReportQueue,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    unsafe { route(client, now_ms, queue, None, out) }
}
/// Route using one fixed whole-report deadline; continuations cannot extend/bypass it.
/// # Safety
/// Same source, alias, serialization and lifetime requirements as route_report_queue.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_route_report_queue_with_deadline(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    queue: *mut OpenIec61850ReportQueue,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    unsafe { route(client, now_ms, queue, Some(deadline_ms), out) }
}

/// Inspect the oldest complete delivery and retained queue counts without popping.
/// # Safety
/// Live exclusive managed queue, serialized with its original parent and derived owners.
/// All output banks are aligned, mutually disjoint application storage outside all private
/// allocations. The original arena operation's extents and lifetime requirements apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_queue_inspect(
    queue: *mut OpenIec61850ReportQueue,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(p) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_router_inspect(p.arena, p.length, 0, out) }
}

/// Copy the oldest completed report without popping. Short banks publish required sizes only; retry is safe.
/// # Safety
/// Live exclusive managed queue, serialized with its original parent and derived owners.
/// All output banks are aligned, mutually disjoint application storage outside all private
/// allocations. The original arena operation's extents and lifetime requirements apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_queue_take(
    queue: *mut OpenIec61850ReportQueue,
    members: *mut OpenIec61850ArenaReportMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaReportInfo,
) -> i32 {
    let Some(p) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    unsafe {
        openiec61850_arena_report_router_take(
            p.arena,
            p.length,
            0,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}

/// Action 0 pops the oldest complete report; 1 discards only the partial tail. Neither resets continuity.
/// # Safety
/// Live exclusive managed queue, serialized with its original parent and derived owners.
/// All output banks are aligned, mutually disjoint application storage outside all private
/// allocations. The original arena operation's extents and lifetime requirements apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_queue_release(
    queue: *mut OpenIec61850ReportQueue,
    action: u32,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(p) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_router_release(p.arena, p.length, 0, action, out) }
}

/// Read the fixed partial deadline, or zero when no timed partial exists.
/// # Safety
/// Live exclusive managed queue, serialized with its original parent and derived owners.
/// All output banks are aligned, mutually disjoint application storage outside all private
/// allocations. The original arena operation's extents and lifetime requirements apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_queue_partial_deadline(
    queue: *mut OpenIec61850ReportQueue,
    out: *mut u64,
) -> i32 {
    let Some(p) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_router_partial_deadline(p.arena, p.length, 0, out) }
}

/// Expire only an unfinished timed tail; completed deliveries and baselines remain.
/// # Safety
/// Live exclusive managed queue, serialized with its original parent and derived owners.
/// All output banks are aligned, mutually disjoint application storage outside all private
/// allocations. The original arena operation's extents and lifetime requirements apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_queue_expire_partial(
    queue: *mut OpenIec61850ReportQueue,
    now_ms: u64,
    out: *mut usize,
) -> i32 {
    let Some(p) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_router_expire_partials(p.arena, p.length, now_ms, out) }
}

/// Explicitly clear all completed/partial/baseline state within the captured epoch; source revocation cannot be reset.
/// # Safety
/// Live exclusive managed queue, serialized with its original parent and derived owners.
/// All output banks are aligned, mutually disjoint application storage outside all private
/// allocations. The original arena operation's extents and lifetime requirements apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_queue_reset(
    queue: *mut OpenIec61850ReportQueue,
) -> i32 {
    let Some(p) = (unsafe { managed_queue_parts(queue.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_router_reset_epoch(p.arena, p.length, p.epoch) }
}
