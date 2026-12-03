//! Original-association local control and copied scalar inspection, with no I/O.
use super::{
    ARGUMENT, CallerMmsReportAssociation, CallerMmsReportCommand, ReportOptions, STATE,
    TriggerOptions, c_void, external, slice, state,
};
use openiec61850_mms::server::CallerMmsReportRuntimeError;
/// Explicit original connection identity/generation. Both zero values are permitted.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerRcbAssociation {
    /// Application association identity.
    pub id: u64,
    /// Original transport generation; change when reusing an id.
    pub generation: u64,
}
impl From<OpenIec61850ArenaServerRcbAssociation> for CallerMmsReportAssociation {
    fn from(a: OpenIec61850ArenaServerRcbAssociation) -> Self {
        Self {
            id: a.id,
            generation: a.generation,
        }
    }
}
/// One explicit local command. Every element is validated before any retained commit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerRcbCommand {
    /// 1 reserve/release, 2 enable/disable, 3 GI, 4 BufTm ms, 5 IntgPd ms,
    /// 6 TrgOps octet, 7 OptFlds (first octet in bits 8..15), 8 local discard,
    /// 9 atomically claim-and-enable. Discard is not wire BRCB history PurgeBuf.
    pub kind: u32,
    /// Kinds 1..3 require zero/one; 8..9 require zero; other ranges follow scalar profiles.
    pub value: u32,
}
/// Read-only copied scalar state, not an opaque runtime snapshot or pointer-bearing handle.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerRcbState {
    /// Zero/one reservation presence; distinguishes a real zero-valued owner key.
    pub owner_present: u32,
    /// Current owner's application id, zero when absent.
    pub owner_id: u64,
    /// Current owner's original generation, zero when absent.
    pub owner_generation: u64,
    /// Zero/one remote RptEna, independent of local persistent BR buffering.
    pub enabled: u32,
    /// 1 URCB, 2 BRCB counter-width profile.
    pub class_: u32,
    /// Next logical report counter; control/config commands never increment it.
    pub sequence: u32,
    /// Current shared TrgOps wire octet.
    pub trigger_options: u32,
    /// Current effective OptFlds, including persisted configuration overrides.
    pub options: [u8; 2],
    /// Current first-event window in milliseconds.
    pub buffer_time_ms: u32,
    /// Current integrity period in milliseconds; zero disabled.
    pub integrity_period_ms: u32,
    /// Original configured data-set positions.
    pub members: usize,
    /// Dirty copied BufTm positions; publication/staging bindings remain separate work.
    pub pending_members: usize,
    /// Zero/one sampling wake presence, including local persistent BR buffering.
    pub has_wake: u32,
    /// Original earliest sampling deadline/request time, zero when absent.
    pub wake_at: u64,
}
pub(in crate::arena_server) fn decode(
    c: OpenIec61850ArenaServerRcbCommand,
) -> Option<CallerMmsReportCommand> {
    Some(match (c.kind, c.value) {
        (1, 0..=1) => CallerMmsReportCommand::Reserve(c.value != 0),
        (2, 0..=1) => CallerMmsReportCommand::Enable(c.value != 0),
        (3, 0..=1) => CallerMmsReportCommand::GeneralInterrogation(c.value != 0),
        (4, value) => CallerMmsReportCommand::BufferTime(value),
        (5, value) => CallerMmsReportCommand::IntegrityPeriod(value),
        (6, value) => CallerMmsReportCommand::TriggerOptions(
            TriggerOptions::from_wire(u8::try_from(value).ok()?).ok()?,
        ),
        (7, value) => CallerMmsReportCommand::ReportOptions(
            ReportOptions::from_wire(u16::try_from(value).ok()?.to_be_bytes()).ok()?,
        ),
        (8, 0) => CallerMmsReportCommand::DiscardChanges,
        (9, 0) => CallerMmsReportCommand::ClaimAndEnable,
        _ => return None,
    })
}
fn status(_: &CallerMmsReportRuntimeError) -> i32 {
    STATE
}
/// Admit a complete ordered local control/configuration batch, then commit once.
/// Status 1 is invalid command/array/workspace; 6 is owner/lifecycle/quiescence/time refusal.
/// All failures preserve retained owner/configuration/window/counter state. Local callers
/// hold external engineering quiescence for configuration; no authentication is inferred.
/// # Safety
/// Exclusive original stable region; immutable aligned commands outside its full extent;
/// serialized calls without reentry. No source pointer, allocator, callback or I/O is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_control(
    arena: *mut c_void,
    length: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
    now_ms: u64,
    commands: *const OpenIec61850ArenaServerRcbCommand,
    count: usize,
) -> i32 {
    if count == 0 || count > 64 || !external(arena, length, commands, count) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if count > s.commands.len() {
        return ARGUMENT;
    }
    let input = unsafe { slice::from_raw_parts(commands, count) };
    for (target, source) in s.commands.iter_mut().zip(input) {
        let Some(value) = decode(*source) else {
            return ARGUMENT;
        };
        *target = value;
    }
    match s.runtime.prepare_control(
        association.into(),
        &s.commands[..count],
        now_ms,
        s.config.maximum_attributes,
    ) {
        Ok(prepared) => {
            prepared.commit();
            0
        }
        Err(error) => status(&error),
    }
}
/// Copy current scalar state without observing a clock, advancing fairness or consuming work.
/// Failure preserves output. No raw internal string/member/packet pointers are exposed.
/// # Safety
/// Exclusive original region; writable aligned output outside its complete extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_state(
    arena: *mut c_void,
    length: usize,
    output: *mut OpenIec61850ArenaServerRcbState,
) -> i32 {
    if !external(arena, length, output, 1) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    let owner = s.runtime.owner();
    let c = s.runtime.clock().config();
    let wake = s.runtime.wake_at();
    let (Ok(buffer_time_ms), Ok(integrity_period_ms)) = (
        u32::try_from(s.runtime.changes().buffer_time()),
        u32::try_from(c.integrity_period.unwrap_or(0)),
    ) else {
        return STATE;
    };
    let result = OpenIec61850ArenaServerRcbState {
        owner_present: u32::from(owner.is_some()),
        owner_id: owner.map_or(0, |a| a.id),
        owner_generation: owner.map_or(0, |a| a.generation),
        enabled: u32::from(s.runtime.clock().is_enabled()),
        class_: s.config.class_,
        sequence: u32::from(s.runtime.clock().sequence()),
        trigger_options: u32::from(c.triggers.wire_byte()),
        options: s
            .runtime
            .clock()
            .report_options()
            .unwrap_or(s.binding.options)
            .wire_bytes(),
        buffer_time_ms,
        integrity_period_ms,
        members: s.runtime.changes().member_count(),
        pending_members: s.runtime.changes().pending_count(),
        has_wake: u32::from(wake.is_some()),
        wake_at: wake.unwrap_or(0),
    };
    unsafe {
        output.write(result);
    }
    0
}
/// Handle loss of only the exact original owner; a stale id/generation is an ignored success.
/// Matching-owner clock failure preserves owner/window/configuration; queued/lower data is untouched.
/// # Safety
/// Exclusive original region; serialized calls, no outstanding views or callback reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_disconnect(
    arena: *mut c_void,
    length: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
    now_ms: u64,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    match s.runtime.disconnect(association.into(), now_ms) {
        Ok(_) => 0,
        Err(error) => status(&error),
    }
}

/// Start/stop local persistent BRCB capture independently of remote RptEna/ownership.
/// Enabled is exactly zero/one. Uses the original clock, copied window, counter and
/// configuration; survives disconnect. Stop before configuration/rebinding. No allocation,
/// worker, I/O, delivery authorization or implicit drain/purge is installed.
/// # Safety
/// Exclusive original live stable RCB region; serialize all accesses without reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_set_buffering(
    arena: *mut c_void,
    length: usize,
    enabled: u32,
    now_ms: u64,
) -> i32 {
    if enabled > 1 {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    match s.runtime.set_buffering(enabled != 0, now_ms) {
        Ok(()) => 0,
        Err(_) => STATE,
    }
}
