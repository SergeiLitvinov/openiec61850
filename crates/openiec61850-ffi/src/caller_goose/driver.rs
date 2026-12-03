//! One complete driver attempt for a pinned GOOSE ticket.
use super::{
    ARGUMENT, FAILED, OK, RESOURCE, STATE, frame, frame_binding, retained, valid_byte_range, view,
};
use core::{ffi::c_void, slice};

/// Nonblocking Ethernet send. Return the exact frame length after accepting the complete frame,
/// -1 for would-block, or another value on failure. The frame excludes FCS and padding.
/// Read or copy the frame synchronously. Do not retain its pointer, send a partial frame,
/// reenter the publisher, block or unwind.
pub type OpenIec61850GooseTransmit =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> isize>;

/// Encode a matching due ticket from its pinned frame and sample, then attempt one driver send.
/// Exact acceptance commits both scheduler and sample and writes sent=1. Would-block writes
/// sent=0 and retains the ticket. Driver failure preserves the ticket and sent output. The
/// caller can retry or explicitly discard. Scratch may change after preflight.
/// # Safety
/// Live exclusive frame-bound retained arena and writable scratch of at least
/// OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS bytes. Arena, whole scratch, sent output and
/// callback context must be disjoint. The callback obeys its documented contract and does not
/// access the publisher, scratch or sent output except for the supplied read-only frame span.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_flush_bound_frame(
    arena: *mut c_void,
    length: usize,
    ticket: u64,
    workspace: *mut u8,
    workspace_capacity: usize,
    transmit: OpenIec61850GooseTransmit,
    context: *mut c_void,
    sent: *mut u8,
) -> i32 {
    let Some(transmit) = transmit else {
        return ARGUMENT;
    };
    let regions = [
        (arena.cast_const().cast(), length),
        (workspace.cast_const(), workspace_capacity),
        (sent.cast_const(), 1),
        (context.cast_const().cast(), usize::from(!context.is_null())),
    ];
    if !frame::separate(&regions) || regions.iter().any(|&(p, n)| !valid_byte_range(p, n)) {
        return ARGUMENT;
    }
    if workspace_capacity < frame::OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS {
        return RESOURCE;
    }
    let state = match unsafe { view(arena, length) } {
        Ok(state) if state.magic == retained::MAGIC => state,
        Ok(_) => return STATE,
        Err(status) => return status,
    };
    if state.pending.is_none() || state.result.ticket != ticket || state.result.due != 1 {
        return STATE;
    }
    let retained = unsafe { retained::payloads(arena) };
    if !retained.frame_bound {
        return STATE;
    }
    let mut descriptor = unsafe { frame_binding::descriptor(arena) };
    let payload = retained.pending();
    descriptor.timestamp = payload.timestamp;
    descriptor.data_entry_count = payload.count;
    let vlan = match frame::validate_link(&descriptor) {
        Ok(vlan) => vlan,
        Err(status) => return status,
    };
    let scratch = unsafe {
        slice::from_raw_parts_mut(workspace, frame::OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS)
    };
    let count =
        match unsafe { frame::encode(&descriptor, state.result, vlan, payload.data(), scratch) } {
            Ok(count) => count,
            Err(status) => return status,
        };
    let result = unsafe { transmit(context, scratch.as_ptr(), count) };
    if result == -1 {
        unsafe { sent.write(0) };
        return OK;
    }
    if usize::try_from(result) != Ok(count) {
        return FAILED;
    }
    // All checks precede driver acceptance. No fallible operation follows it.
    unsafe {
        state.finish(arena, true);
        sent.write(1);
    }
    OK
}
