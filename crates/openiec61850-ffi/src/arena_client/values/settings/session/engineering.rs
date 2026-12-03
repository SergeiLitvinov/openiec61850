//! C callback adapter for the shared continuous engineering-lease contract.
use super::{
    ArenaState, FAILED, OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, P,
    SettingSession, c_void, state,
};
use openiec61850_mms::caller_ied::settings::{
    CallerSettingEngineeringBinding, CallerSettingEngineeringEvidence,
    CallerSettingEngineeringGuard,
};

/// Application identifiers for the exact peer/association and engineered model.
/// Never reuse identifiers across association replacement or model ABA changes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaSettingEvidence {
    /// Application-owned original association epoch; not an IEC version field.
    pub association_epoch: u64,
    /// Authoritative engineering model version; not a local snapshot label.
    pub model_version: u64,
}
/// Return zero and initialize evidence only while a continuous engineering lease holds.
/// Nonzero means unavailable. No unwind, reentry or mutation of the arena is permitted.
pub type OpenIec61850ArenaSettingEvidenceCallback = Option<
    unsafe extern "C" fn(context: *mut c_void, out: *mut OpenIec61850ArenaSettingEvidence) -> i32,
>;
/// Retained callback and immutable expected evidence for one complete edit session.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSettingEngineering {
    /// Stable application-owned context, outside the arena and all operation outputs.
    pub context: *mut c_void,
    /// Required continuous-lease callback; a counter sample alone is insufficient.
    pub evidence: OpenIec61850ArenaSettingEvidenceCallback,
    /// Immutable expected evidence; cannot be refreshed or replaced on this session.
    pub expected: OpenIec61850ArenaSettingEvidence,
}
pub(in crate::arena_client) struct Engineering(OpenIec61850ArenaSettingEngineering);
impl CallerSettingEngineeringGuard for Engineering {
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence> {
        let mut observed = OpenIec61850ArenaSettingEvidence::default();
        let callback = self.0.evidence?;
        if unsafe { callback(self.0.context, &raw mut observed) } != 0 {
            return None;
        }
        Some(CallerSettingEngineeringEvidence {
            association_epoch: observed.association_epoch,
            model_version: observed.model_version,
        })
    }
}
impl Engineering {
    pub(in crate::arena_client) fn current(&self) -> bool {
        CallerSettingEngineeringBinding::new(
            self,
            CallerSettingEngineeringEvidence {
                association_epoch: self.0.expected.association_epoch,
                model_version: self.0.expected.model_version,
            },
        )
        .is_current()
    }
    pub(in crate::arena_client) fn new(
        binding: OpenIec61850ArenaSettingEngineering,
        arena: *const c_void,
        length: usize,
    ) -> Result<Self, i32> {
        if binding.evidence.is_none()
            || (binding.context.addr() >= arena.addr()
                && binding.context.addr() < arena.addr().saturating_add(length))
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let engineering = Self(binding);
        if engineering.current() {
            Ok(engineering)
        } else {
            Err(FAILED)
        }
    }
}
pub(super) fn check(session: &mut SettingSession) -> bool {
    if session.engineering_failed {
        return false;
    }
    if session
        .engineering
        .as_ref()
        .is_none_or(Engineering::current)
    {
        return true;
    }
    session.lifecycle.fail();
    session.engineering_failed = true;
    session.schema_length = 0;
    if let Some(snapshot) = &mut session.snapshot {
        snapshot.published = false;
    }
    false
}
/// Check a guarded edit before root transport I/O; unguarded clients remain unchanged.
pub(in crate::arena_client) fn setting_engineering_current(state: &mut ArenaState) -> bool {
    state.settings.as_mut().is_none_or(check)
}
/// Attach one immutable continuous engineering lease before metadata capture. The binding
/// survives snapshots and Confirm/Release until explicit end/deinit. Invalid initial
/// evidence changes nothing; later invalidation hides schemas and retains pending ownership.
/// # Safety
/// Exclusive session. Callback/context must remain valid until end/deinit, including recovery,
/// and must not alias the arena or operation outputs. Callback must uphold its lease contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_engineering(
    arena: *mut c_void,
    length: usize,
    binding: OpenIec61850ArenaSettingEngineering,
) -> i32 {
    if binding.evidence.is_none()
        || (binding.context.addr() >= arena.addr()
            && binding.context.addr() < arena.addr().saturating_add(length))
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(session) = &mut state.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let recovery = session.lifecycle.recovery();
    if session.engineering.is_some()
        || session.snapshot.is_some()
        || session.schema_length != 0
        || session.bound_length != 0
        || recovery.pending.is_some()
        || !matches!(recovery.phase, P::Checking | P::Editing)
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let engineering = match Engineering::new(binding, arena, length) {
        Ok(value) => value,
        Err(status) => return status,
    };
    session.engineering = Some(engineering);
    0
}
