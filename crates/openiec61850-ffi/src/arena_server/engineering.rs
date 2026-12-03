//! Local source diagnostics and transmit-only pumping over original caller-owned runners.
use super::{
    Clock, FAILED, MAGIC, NeverCancel, OpenIec61850ArenaClientIo, OpenIec61850ArenaServerEvent,
    OpenIec61850ArenaServerIo, OperationContext, State, Stream, TpktTransmitStatus, c_void,
    checkpoint, mem, output, phase, ranges_overlap, state, valid_byte_range,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as INVALID,
};
use openiec61850_mms::runner::CallerMmsEngineeringLease;
unsafe fn source<'a>(arena: *mut c_void, length: usize) -> Option<&'a State> {
    if length < mem::size_of::<State>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<State>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &*arena.cast::<State>() };
    (s.length == length).then_some(s)
}
pub(in crate::arena_server) unsafe fn lease<'a>(
    arena: *mut c_void,
    length: usize,
    now: u64,
) -> Result<CallerMmsEngineeringLease<'a, 'static, 'static>, i32> {
    let s = unsafe { source(arena, length) }.ok_or(INVALID)?;
    if s.terminal != 0
        || s.finished
        || s.waiting != 0
        || now >= s.deadline
        || (s.have_clock && now < s.last_now)
    {
        return Err(INVALID);
    }
    s.runner.engineering_lease().map_err(|_| INVALID)
}
/// Copied original local source state; a detached snapshot is not an engineering lease.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerEngineeringState {
    /// All observed local work is drained and the original actor is healthy, connected and idle.
    pub ready: u32,
    /// Zero/one active MMS association.
    pub associated: u32,
    /// Zero/one empty original lower queues/reassembly without retained lower input.
    pub lower_drained: u32,
    /// Retained upper MMS input.
    pub pending_input: u32,
    /// Saved original callback reply waiting for admission.
    pub prepared_reply: u32,
    /// Original application decision is still pending.
    pub server_decision: u32,
    /// Outstanding original incoming server operations.
    pub incoming: usize,
    /// Outstanding original server-initiated operations.
    pub outgoing: usize,
    /// Original permanent stop status, zero when healthy.
    pub terminal: i32,
}
/// Inspect local drain state without I/O, clock observation, allocation or mutation.
/// Driver/kernel/peer work is outside this observation; callers cannot use it as a detached proof.
/// # Safety
/// Live original serialized source arena and writable aligned output outside its complete extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_engineering_state(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaServerEngineeringState,
) -> i32 {
    if !output(arena, length, out) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { source(arena, length) }) else {
        return INVALID;
    };
    let d = s.runner.drain_state();
    unsafe {
        out.write(OpenIec61850ArenaServerEngineeringState {
            ready: u32::from(d.is_drained() && s.terminal == 0 && !s.finished && s.waiting == 0),
            associated: u32::from(d.associated),
            lower_drained: u32::from(d.lower_drained),
            pending_input: u32::from(d.pending_input),
            prepared_reply: u32::from(d.prepared_reply),
            server_decision: u32::from(d.server_decision || s.waiting != 0),
            incoming: d.incoming,
            outgoing: d.outgoing,
            terminal: s.terminal,
        });
    }
    0
}
/// Pump one original TX chunk without reading, processing input or retrying saved replies.
/// Uses the original deadline/clock/cancellation policy; backend failure permanently stops IO.
/// Idle makes no backend call. Driver/kernel/peer completion is not inferred from local drain.
/// # Safety
/// Original exclusive initialized source, valid output and prompt non-reentrant transmit callback.
/// Context must be outside source/output. Receive callback is unused and may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_drain_transmit(
    arena: *mut c_void,
    length: usize,
    io: OpenIec61850ArenaServerIo,
    now_ms: u64,
    cancelled: u32,
    out: *mut OpenIec61850ArenaServerEvent,
) -> i32 {
    if io.transmit.is_none()
        || !output(arena, length, out)
        || ranges_overlap(arena.cast(), length, io.context.cast(), 1)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaServerEvent>(),
            io.context.cast(),
            1,
        )
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return INVALID;
    };
    let mut result = OpenIec61850ArenaServerEvent::default();
    if s.finished && s.terminal == 0 {
        result.phase = phase(s.runner.phase());
        result.transmit_idle = 1;
        unsafe {
            out.write(result);
        }
        return 0;
    }
    if checkpoint(s, now_ms, cancelled) == 0 {
        let clock = Clock(now_ms);
        let context = OperationContext::new(s.deadline, &clock, &NeverCancel);
        let stream = OpenIec61850ArenaClientIo {
            context: io.context,
            receive: None,
            transmit: io.transmit,
        };
        if let Ok(status) = s.runner.drain_transmit(&mut Stream(stream, true), context) {
            result.transmit_idle = u32::from(status == TpktTransmitStatus::Idle);
        } else {
            s.terminal = FAILED;
            s.failure_kind = 4;
        }
    }
    result.kind = s.waiting;
    result.phase = phase(s.runner.phase());
    result.terminal = s.terminal;
    result.failure_kind = s.failure_kind;
    result.handler_status = s.handler_status;
    result.saved_reply = u32::from(s.runner.prepared_response().is_some());
    unsafe {
        out.write(result);
    }
    s.terminal
}

/// One actual original MMS server connection affected by the engineering transaction.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaEngineeringSource {
    /// Original initialized live source arena; distinct from all producers/workspaces/outputs.
    pub arena: *mut c_void,
    /// Exact original extent.
    pub length: usize,
}
