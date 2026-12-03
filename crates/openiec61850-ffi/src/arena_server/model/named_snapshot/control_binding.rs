//! Check current original LG engineering before the existing versioned snapshot operation.
use super::{ARGUMENT, STATE};
use crate::{
    OpenIec61850ArenaLcbEndpoint, OpenIec61850ArenaNamedLogSnapshot,
    arena_server::{
        log_control,
        model::{journal, lcb, model_state},
        rcb,
        reports::outbox::snapshots,
    },
};
use core::ffi::c_void;
unsafe fn validate(
    model: (*mut c_void, usize),
    endpoint: OpenIec61850ArenaLcbEndpoint,
    input: OpenIec61850ArenaNamedLogSnapshot,
    out: *mut u32,
) -> Result<(), i32> {
    let snapshot = input.snapshot;
    let j = snapshot.journal;
    let regions = [
        model,
        (endpoint.arena, endpoint.length),
        (endpoint.log.arena, endpoint.log.length),
        (snapshot.arena, snapshot.length),
        (j.arena, j.length),
    ];
    if !snapshots::regions_valid(&regions)
        || !snapshots::array(&regions, out, 1)
        || !rcb::valid_policy(endpoint.policy)
        || endpoint.policy.association.id != input.association
    {
        return Err(ARGUMENT);
    }
    let binding = lcb::binding(&regions, endpoint).ok_or(ARGUMENT)?;
    unsafe { validate_bound(&regions, model, endpoint, input, binding) }
}
/// Complete owner/span validation precedes borrowing any model/control/history here.
pub(in crate::arena_server::model) unsafe fn validate_bound(
    regions: &[(*mut c_void, usize)],
    model: (*mut c_void, usize),
    endpoint: OpenIec61850ArenaLcbEndpoint,
    input: OpenIec61850ArenaNamedLogSnapshot,
    binding: openiec61850_mms::server::CallerMmsLcbBinding<'_>,
) -> Result<(), i32> {
    let j = input.snapshot.journal;
    let model = unsafe { model_state(model.0, model.1) }.ok_or(STATE)?;
    let dataset = model
        .lists
        .bind(input.identity.into(), input.association)
        .map_err(|_| STATE)?;
    let control = unsafe { log_control::read_control(endpoint.log.arena, endpoint.log.length) }?;
    let store = unsafe { journal::read_state(j.arena, j.length) }.ok_or(STATE)?;
    dataset
        .validate_lcb(binding, control, &store.store)
        .map_err(|_| STATE)?;
    if !journal::valid_record(regions, store.config, j.record) {
        return Err(ARGUMENT);
    }
    let workspace = unsafe { lcb::state(endpoint.arena, endpoint.length) }.ok_or(STATE)?;
    openiec61850_mms::server::CallerMmsLcbDestinationConfig::new(
        binding.data_set,
        binding.log_reference,
        control.members(),
        workspace.metadata,
    )
    .and_then(|config| config.resolve(&store.store))
    .map_err(|_| STATE)?;
    if let Some(profile) = workspace.metadata
        && j.record.present != 0
        && (j.record.entry_id.length
            > usize::try_from(profile.maximum_entry_id).map_err(|_| ARGUMENT)?
            || j.record.time.length != if profile.includes_date { 6 } else { 4 })
    {
        return Err(ARGUMENT);
    }
    Ok(())
}
/// Poll a versioned named snapshot only when current LG DatSet/member bound and LogRef identify
/// that exact retained definition and original journal. Validates the complete LG/control/model/
/// snapshot/journal regions before the existing original snapshot entry point. Base event inputs
/// are unused; local process authorization remains external. No allocation or driver I/O.
/// In catalog applications supply the actual committed binding, not a stale base descriptor.
/// # Safety
/// Original live exclusive serialized complete regions, all distinct. Immutable binding/record
/// spans and aligned output outside every complete region. No application views or reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_poll_named_snapshot(
    model: *mut c_void,
    model_length: usize,
    endpoint: OpenIec61850ArenaLcbEndpoint,
    now: u64,
    input: OpenIec61850ArenaNamedLogSnapshot,
    out: *mut u32,
) -> i32 {
    if let Err(error) = unsafe { validate((model, model_length), endpoint, input, out) } {
        return error;
    }
    // Validation retains no owner/reference views; the original engine rechecks the version.
    unsafe {
        super::openiec61850_arena_log_control_poll_named_snapshot(
            model,
            model_length,
            endpoint.log.arena,
            endpoint.log.length,
            now,
            input,
            out,
        )
    }
}
