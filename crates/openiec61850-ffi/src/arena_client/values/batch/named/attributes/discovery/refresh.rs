//! Terminal observation reuse over the same original client and caller arenas.
use super::{
    FAILED, Infallible, MmsPhase, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaDiscoveryProgress, c_void, checkpoint,
    output, progress, state,
};

/// Read the local observation generation without I/O or allocation. Starts at one and
/// increases on successful restart. Unique only for this discovery lease, not across begin/end
/// or different clients; it asserts neither a remote version nor an atomic peer snapshot.
/// Failure preserves output.
/// # Safety
/// Exclusive live client/model lease; aligned writable output outside the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_generation(
    arena: *mut c_void,
    length: usize,
    out: *mut u64,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(m) = &s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(m.batch.generation());
    }
    0
}

/// Restart a complete/cancelled observation in the same arenas with unchanged scopes/quotas.
/// Automatic-domain discovery starts again at the VMD Domain catalog. All prior logical
/// results are discarded only after shared whole-batch preflight; raw memory is not zeroized.
/// Requires an idle associated client, no retained DATA and a future deadline no later than
/// the original client deadline. Each new step must use an ID greater than every discovery
/// ID admitted before this restart. ID exhaustion refuses restart without discarding results.
/// Other services still require application-managed fresh IDs on the original association.
/// No I/O, allocator, reconnect, replay or automatic cancellation. Failure preserves output
/// and results; the original terminal clock/cancellation policy still applies.
/// # Safety
/// Exclusive original client/model lease, aligned writable progress outside the whole region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_restart(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if deadline_ms <= now_ms || deadline_ms > s.deadline {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.runner.phase() != MmsPhase::Associated || s.runner.pending_count() != 0 || s.awaiting_data
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let Some(m) = &mut s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if m.model_revision.is_some()
        || m.pending.is_some()
        || m.highest_invoke == Some(u32::MAX)
        || m.batch.restart(now_ms, deadline_ms).is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    m.invoke_floor = m.highest_invoke;
    unsafe {
        out.write(progress(m));
    }
    0
}

/// Cancel only the owned discovery request and unfinished logical results, retaining arenas
/// and quotas for explicit restart. Completed results stay readable. Independent requests and
/// retained receive DATA are not discarded; accept/discard DATA before restarting. No wire
/// Cancel, reconnect or I/O is performed. Failure preserves progress output.
/// # Safety
/// Exclusive live original client/model lease; aligned writable progress outside the region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_cancel(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaDiscoveryProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(m) = &mut s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if m.batch
        .cancel_step::<Infallible>(&mut s.runner, &mut m.pending)
        .is_err()
    {
        return FAILED;
    }
    unsafe {
        out.write(progress(m));
    }
    0
}

/// Notify discovery of an application-observed monotonic model revision. Reauthorize before
/// restarting the complete scan on the original association. A veto invalidates all results.
/// Supply a new revision for a changed model or permissions. A denied or delayed revision
/// can be retried. Drain retained DATA and independent requests before retrying busy admission.
/// # Safety
/// Exclusive original client and lease. The synchronous callback must not reenter the arena.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_discovery_model_changed(
    arena: *mut c_void,
    length: usize,
    revision: u64,
    now_ms: u64,
    deadline_ms: u64,
    authorize: Option<unsafe extern "C" fn(*mut c_void, u64) -> i32>,
    context: *mut c_void,
) -> i32 {
    let Some(authorize) = authorize else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(m) = &mut s.models else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if m.model_revision.is_some_and(|old| old > revision) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if m.model_revision == Some(revision)
        && m.refresh_allowed
        && m.batch.state() != super::CallerMmsDiscoveryState::Cancelled
    {
        return 0;
    }
    m.refresh_allowed = false;
    m.model_revision = Some(revision);
    if m.batch
        .cancel_step::<Infallible>(&mut s.runner, &mut m.pending)
        .is_err()
    {
        return FAILED;
    }
    m.batch.invalidate();
    if unsafe { authorize(context, revision) } != 1 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if deadline_ms <= now_ms || deadline_ms > s.deadline {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
        || s.awaiting_data
        || m.highest_invoke == Some(u32::MAX)
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let Some(m) = s.models.as_mut() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if m.batch.restart(now_ms, deadline_ms).is_err() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    m.invoke_floor = m.highest_invoke;
    m.refresh_allowed = true;
    0
}
