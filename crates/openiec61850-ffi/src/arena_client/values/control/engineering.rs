//! Shared continuous application model/association lease for discovery and control.
use super::{
    ArenaState, Control, Engineering, OPENIEC61850_STATUS_INVALID_STATE, P, c_void, state,
};
/// Continuous original-peer association/model evidence; same layout and callback contract as
/// setting-group engineering. No identifier sample alone proves remote quiescence or ownership.
pub type OpenIec61850ArenaControlEngineering = super::super::OpenIec61850ArenaSettingEngineering;
pub(super) fn check(control: &mut Control) -> bool {
    if control.expired {
        return false;
    }
    if control
        .engineering
        .as_ref()
        .is_none_or(Engineering::current)
    {
        return true;
    }
    control.lifecycle.fail();
    control.expired = true;
    control.schema_length = 0;
    false
}
/// Bind immutable continuous evidence before any discovery request, or on an Idle unclaimed
/// explicit-profile control. Discovery transfers the same lease into its original control.
/// Invalid initial evidence changes nothing; observed later loss is latched and stops I/O,
/// preserving pending IDs and possible effects until explicit recovery. No callback refresh.
/// # Safety
/// Exclusive initialized region; stable callback/context outside region and all inputs/outputs
/// until discovery/control end/deinit, including recovery. No reentry, unwind or arena mutation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_control_engineering(
    arena: *mut c_void,
    length: usize,
    binding: OpenIec61850ArenaControlEngineering,
) -> i32 {
    let Some(owner) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let allowed = if let Some(discovery) = &owner.control_discovery {
        discovery.phase == 1 && discovery.pending.is_none() && discovery.engineering.is_none()
    } else if let Some(control) = &owner.control {
        let recovery = control.lifecycle.recovery();
        recovery.phase == P::Idle
            && recovery.pending.is_none()
            && recovery.command_number.is_none()
            && control.engineering.is_none()
            && !control.expired
    } else {
        false
    };
    if !allowed {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let engineering = match Engineering::new(binding, arena, length) {
        Ok(value) => value,
        Err(status) => return status,
    };
    if let Some(discovery) = &mut owner.control_discovery {
        discovery.engineering = Some(engineering);
    } else if let Some(control) = &mut owner.control {
        control.engineering = Some(engineering);
    }
    0
}
pub(in crate::arena_client) fn control_discovery_current(owner: &mut ArenaState, now: u64) -> bool {
    owner
        .control_discovery
        .as_mut()
        .is_none_or(|d| d.check(now))
}
