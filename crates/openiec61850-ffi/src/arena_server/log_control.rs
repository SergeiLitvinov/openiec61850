//! Fixed native change-driven LogControl; no second event or journal engine.
use super::reports::outbox::snapshots;
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OpenIec61850ArenaEventStaging, OpenIec61850ArenaReportOutboxLayout, valid_byte_range,
};
use core::{ffi::c_void, mem, ptr};
use openiec61850_mms::{caller_ied::rcb::TriggerOptions, server::CallerMmsLogControl};
const MAGIC: u64 = 0x6185_0a00_1cb0_0001;
#[repr(C)]
pub(in crate::arena_server) struct StateData {
    magic: u64,
    length: usize,
    control: CallerMmsLogControl,
    pub(in crate::arena_server) source_namespace: u64,
}
/// One original change-driven LCB plus independent transient event declarations.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLogBinding {
    /// Stable initialized original LCB region.
    pub arena: *mut c_void,
    /// Exact initialized extent.
    pub length: usize,
    /// Independent fixed event workspace and declarations; cannot alias an RCB workspace.
    pub events: OpenIec61850ArenaEventStaging,
}
/// Copied local LCB state, independent of retained journal identities/history.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaLogState {
    /// Effective LogEna, zero/one.
    pub enabled: u32,
    /// Shared wire TrgOps octet; change/update bits govern this profile.
    pub triggers: u32,
    /// Original fixed data-set member bound.
    pub members: usize,
    /// Successful entries by this original instance; not a wire EntryID.
    pub entries: u64,
    /// Zero/one; state inspection itself never observes time.
    pub has_time: u32,
    /// Last successful configuration/process time, zero when absent.
    pub last_now: u64,
}
/// Copied periodic scheduling profile; inspection does not observe time.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaLogSchedule {
    /// Positive monotonic interval; zero means periodic sampling disabled.
    pub period: u64,
    /// Zero/one; pending integrity deadline exists.
    pub armed: u32,
    /// Next integrity deadline, zero when unarmed.
    pub due: u64,
}
/// Configure a positive periodic interval while disabled; zero disables periodic sampling.
/// # Safety
/// Original exclusive initialized region, serialized with dispatch/sampling/configuration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_period(
    arena: *mut c_void,
    length: usize,
    now: u64,
    period: u64,
) -> i32 {
    let Ok(c) = (unsafe { control(arena, length) }) else {
        return STATE;
    };
    if c.configure_period(now, (period != 0).then_some(period))
        .is_err()
    {
        return STATE;
    }
    0
}
/// Inspect copied periodic configuration and pending deadline; refusal preserves output.
/// # Safety
/// Original exclusive region and aligned writable output outside its entire supplied extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_schedule(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaLogSchedule,
) -> i32 {
    if !snapshots::array(&[(arena, length)], out, 1) {
        return ARGUMENT;
    }
    let Ok(c) = (unsafe { control(arena, length) }) else {
        return STATE;
    };
    unsafe {
        out.write(OpenIec61850ArenaLogSchedule {
            period: c.integrity_period().unwrap_or(0),
            armed: u32::from(c.integrity_at().is_some()),
            due: c.integrity_at().unwrap_or(0),
        });
    }
    0
}
pub(in crate::arena_server) unsafe fn read_control<'a>(
    arena: *mut c_void,
    length: usize,
) -> Result<&'a CallerMmsLogControl, i32> {
    if length < mem::size_of::<StateData>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return Err(STATE);
    }
    let s = unsafe { &*arena.cast::<StateData>() };
    if s.length != length {
        return Err(STATE);
    }
    Ok(&s.control)
}
pub(in crate::arena_server) unsafe fn control<'a>(
    arena: *mut c_void,
    length: usize,
) -> Result<&'a mut CallerMmsLogControl, i32> {
    unsafe { read_control(arena, length) }?;
    Ok(unsafe { &mut (*arena.cast::<StateData>()).control })
}
/// Query build-specific original LCB region size/alignment.
/// # Safety
/// Writable aligned output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_layout(
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    unsafe {
        out.write(OpenIec61850ArenaReportOutboxLayout {
            bytes: mem::size_of::<StateData>(),
            alignment: mem::align_of::<StateData>(),
        });
    }
    0
}
/// Initialize a disabled change-driven LCB. No periodic/LCB wire attributes are inferred.
/// # Safety
/// Aligned exclusive queried extent with zero eight-byte header, stable until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_init(
    arena: *mut c_void,
    length: usize,
    members: usize,
    triggers: u32,
) -> i32 {
    let Some(triggers) = u8::try_from(triggers)
        .ok()
        .and_then(|t| TriggerOptions::from_wire(t).ok())
    else {
        return ARGUMENT;
    };
    if members > 1024
        || length < mem::size_of::<StateData>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
    {
        return ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    unsafe {
        arena.cast::<StateData>().write(StateData {
            magic: MAGIC,
            length,
            control: CallerMmsLogControl::new(members, triggers),
            source_namespace: 0,
        });
    }
    0
}
/// Atomically set trusted local LogEna/TrgOps; disable before changing an active mask.
/// # Safety
/// Original exclusive initialized region, serialized with dispatch and configuration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_configure(
    arena: *mut c_void,
    length: usize,
    now: u64,
    enabled: u32,
    triggers: u32,
) -> i32 {
    let Some(triggers) = u8::try_from(triggers)
        .ok()
        .and_then(|t| TriggerOptions::from_wire(t).ok())
    else {
        return ARGUMENT;
    };
    if enabled > 1 {
        return ARGUMENT;
    }
    let Ok(control) = (unsafe { control(arena, length) }) else {
        return STATE;
    };
    if control.configure(now, enabled != 0, triggers).is_err() {
        return STATE;
    }
    0
}
/// Inspect copied state; refusal preserves output, no time/I/O observation.
/// # Safety
/// Original exclusive region and aligned writable output outside its complete supplied extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_state(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaLogState,
) -> i32 {
    if !snapshots::array(&[(arena, length)], out, 1) {
        return ARGUMENT;
    }
    let Ok(c) = (unsafe { control(arena, length) }) else {
        return STATE;
    };
    unsafe {
        out.write(OpenIec61850ArenaLogState {
            enabled: u32::from(c.enabled()),
            triggers: u32::from(c.triggers().wire_byte()),
            members: c.members(),
            entries: c.entries(),
            has_time: u32::from(c.last_now().is_some()),
            last_now: c.last_now().unwrap_or(0),
        });
    }
    0
}
/// End local LCB state without removing or scrubbing retained journal history.
/// # Safety
/// Original exclusive initialized region, no active group/context/view.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    if unsafe { control(arena, length) }.is_err() {
        return STATE;
    }
    unsafe {
        arena.cast::<u64>().write(0);
        ptr::drop_in_place(arena.cast::<StateData>());
    }
    0
}
