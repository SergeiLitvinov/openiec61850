//! Managed source-bound report storage over the original arena assembler/tracker.
use super::{OpenIec61850Client, parts};
use crate::arena_client::values::{managed_report_parts, mark_managed_report};
use crate::arena_client::{
    ArenaState, OpenIec61850ArenaClientLayout, OpenIec61850ArenaReportConfig,
    OpenIec61850ArenaReportEvent, OpenIec61850ArenaReportInfo, OpenIec61850ArenaReportMember,
    openiec61850_arena_client_rcb_report_init, openiec61850_arena_client_route_report,
    openiec61850_arena_client_route_report_with_deadline, openiec61850_arena_report_deinit,
    openiec61850_arena_report_expire_partial, openiec61850_arena_report_layout,
    openiec61850_arena_report_partial_deadline, openiec61850_arena_report_reset,
    openiec61850_arena_report_take, output, state,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE,
};
use core::ffi::c_void;
use std::alloc::{Layout, alloc_zeroed, dealloc};

/// Opaque original-source report owner. Serialized with its parent client and all reports.
/// It holds a client-memory lease even when empty or revoked. Destroy exactly once before
/// destroying the client; never cast to an arena, mix allocation APIs or access freed handles.
/// All input/output banks must be application-owned storage, never any managed allocation.
pub struct OpenIec61850Report {
    _private: (),
}

/// Allocate one fixed report stream from ready metadata on the original active RCB.
/// Class, RptID, DatSet, ConfRev, member count, epoch and private RCB generation are bound
/// by the original engine; no detached profile or second connection is created.
/// One aligned allocation on success, no I/O. Failure leaves out and client lease count unchanged.
/// # Safety
/// Live exclusive managed client; out is aligned/writable and outside all private allocations.
/// Keep engineering callback/context alive until every derived report is destroyed. Serialize
/// all related handles and prohibit callback reentry/unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_report_create(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    config: OpenIec61850ArenaReportConfig,
    out: *mut *mut OpenIec61850Report,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    if !output(arena, length, out) {
        return ARG;
    }
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    let Some(next) = owner.managed_reports.checked_add(1) else {
        return RESOURCE;
    };
    let mut required = OpenIec61850ArenaClientLayout::default();
    let status = unsafe { openiec61850_arena_report_layout(config, &raw mut required) };
    if status != 0 {
        return status;
    }
    let Ok(allocation) = Layout::from_size_align(required.bytes, required.alignment) else {
        return ARG;
    };
    let report = unsafe { alloc_zeroed(allocation) }.cast::<c_void>();
    if report.is_null() {
        return RESOURCE;
    }
    let status = unsafe {
        openiec61850_arena_client_rcb_report_init(
            arena,
            length,
            now_ms,
            report,
            required.bytes,
            config,
        )
    };
    if status != 0 {
        // The original initializer publishes a live stream only on success.
        unsafe { dealloc(report.cast(), allocation) };
        return status;
    }
    if !unsafe { mark_managed_report(report, required.bytes, required.alignment, arena, length) } {
        let _ = unsafe { openiec61850_arena_report_deinit(report, required.bytes) };
        unsafe { dealloc(report.cast(), allocation) };
        return STATE;
    }
    // No owner borrow crosses the original initializer or callback/source checks.
    let owner = unsafe { &mut *arena.cast::<ArenaState>() };
    owner.managed_reports = next;
    unsafe { out.write(report.cast()) };
    0
}

/// Drop report storage and release its client-memory lease; NULL is harmless. No I/O,
/// remote unsubscribe, source revival or continuity inference. Works after source revocation.
/// # Safety
/// NULL or a live exclusive managed report. Parent client memory stays live until this
/// succeeds; never use this pointer again or destroy it twice. Serialize related owners.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_destroy(report: *mut OpenIec61850Report) -> i32 {
    if report.is_null() {
        return 0;
    }
    let Some(p) = (unsafe { managed_report_parts(report.cast()) }) else {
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
    let status = unsafe { openiec61850_arena_report_deinit(p.arena, p.length) };
    if status == 0 {
        owner.managed_reports -= 1;
        unsafe { dealloc(p.arena.cast(), allocation) };
    }
    status
}

unsafe fn route(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    report: *mut OpenIec61850Report,
    deadline: Option<u64>,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    let Some((arena, length)) = (unsafe { parts(client) }) else {
        return STATE;
    };
    let Some(p) = (unsafe { managed_report_parts(report.cast()) }) else {
        return STATE;
    };
    if p.client != arena || p.client_length != length {
        return STATE;
    }
    if let Some(deadline) = deadline {
        unsafe {
            openiec61850_arena_client_route_report_with_deadline(
                arena, length, now_ms, p.arena, p.length, p.epoch, deadline, out,
            )
        }
    } else {
        unsafe {
            openiec61850_arena_client_route_report(
                arena, length, now_ms, p.arena, p.length, p.epoch, out,
            )
        }
    }
}
/// Route held original-client DATA into its source-bound report; epoch is captured at create.
/// Capacity/source/admission failures preserve DATA for explicit handling. No polling or I/O.
/// # Safety
/// Live exclusive matching managed owners; aligned event outside both private allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_route_report(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    report: *mut OpenIec61850Report,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    unsafe { route(client, now_ms, report, None, out) }
}
/// Route using the original assembler's fixed whole-report deadline. It cannot be extended
/// or bypassed by untimed routing while partial assembly exists; failures preserve DATA.
/// # Safety
/// Same owner/alias/lifetime/exclusivity obligations as client_route_report.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_client_route_report_with_deadline(
    client: *mut OpenIec61850Client,
    now_ms: u64,
    report: *mut OpenIec61850Report,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    unsafe { route(client, now_ms, report, Some(deadline_ms), out) }
}
/// Copy a complete retained report without consuming it. Short output changes only required
/// extents. The original source/generation is checked before publishing, including after reuse.
/// # Safety
/// Live exclusive report and parent client; all writable banks outside both private allocations,
/// aligned/mutually disjoint and valid for the stated capacities. No callbacks may reenter.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "C output banks have independent explicit capacities"
)]
pub unsafe extern "C" fn openiec61850_report_take(
    report: *mut OpenIec61850Report,
    members: *mut OpenIec61850ArenaReportMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaReportInfo,
) -> i32 {
    let Some(p) = (unsafe { managed_report_parts(report.cast()) }) else {
        return STATE;
    };
    unsafe {
        openiec61850_arena_report_take(
            p.arena,
            p.length,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}
/// Original stream action: 0 release completed publication, 1 discard partial, 2 reset baseline
/// within the captured epoch. Cannot change source, RCB generation or revive a revoked stream.
/// # Safety
/// Live exclusive report/client; writable aligned event outside both private allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_reset(
    report: *mut OpenIec61850Report,
    action: u32,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    let Some(p) = (unsafe { managed_report_parts(report.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_reset(p.arena, p.length, action, p.epoch, out) }
}
/// Copy the original timed-partial deadline, zero if absent; source loss hides output.
/// # Safety
/// Live exclusive report/client; aligned writable u64 outside both private allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_partial_deadline(
    report: *mut OpenIec61850Report,
    out: *mut u64,
) -> i32 {
    let Some(p) = (unsafe { managed_report_parts(report.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_partial_deadline(p.arena, p.length, out) }
}
/// Expire only unfinished timed assembly at injected now; complete publication survives.
/// Source revocation and clock regression keep the original engine's behavior.
/// # Safety
/// Live exclusive report/client; aligned writable u32 outside both private allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_report_expire_partial(
    report: *mut OpenIec61850Report,
    now_ms: u64,
    out: *mut u32,
) -> i32 {
    let Some(p) = (unsafe { managed_report_parts(report.cast()) }) else {
        return STATE;
    };
    unsafe { openiec61850_arena_report_expire_partial(p.arena, p.length, now_ms, out) }
}
