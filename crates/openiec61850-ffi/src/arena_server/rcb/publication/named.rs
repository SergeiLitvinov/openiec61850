//! Version-checked original DatSet projections for current-model RCB snapshots.
use super::{ARGUMENT, STATE, configure, sample, state};
use crate::{
    OpenIec61850ArenaNamedListIdentity, OpenIec61850ArenaServerRcbAssociation,
    OpenIec61850ArenaServerRcbSample, OpenIec61850ArenaSnapshotPublication,
    arena_server::{model, reports::outbox::snapshots},
};
use core::ffi::c_void;
/// Exact retained definition plus explicit segment counts/header/time/queue metadata.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaNamedSnapshotPublication {
    /// Captured expected definition namespace/slot/generation, checked against original DatSet.
    pub identity: OpenIec61850ArenaNamedListIdentity,
    /// Original workspace/outbox/plans. Plan member pointers are ignored; counts partition the
    /// retained dataset in order and must cover it completely. Copied RCB engineering wins.
    pub publication: OpenIec61850ArenaSnapshotPublication,
}
/// Admit one current-model integrity/GI snapshot from the original versioned DatSet definition.
/// Checks exact owner/generation, list visibility, mapped DatSet scope/name and fixed member bound
/// before original time/cause/sequence observation. Automatic members preserve retained order and
/// AlternateAccess; explicit counts partition segments, copied original RCB references/metadata
/// remain authoritative. Legacy frozen BufTm windows carry no dataset identity and refuse here:
/// drain/discard them through their original path before a named snapshot. Failure preserves output,
/// retained causes/counters/queue; scratch may change. No allocation, driver I/O or inferred ConfRev.
/// # Safety
/// Original exclusive live stable RCB/model/workspace/outbox regions, pairwise disjoint. Header
/// arrays/spans and aligned output are external to every full region. Serialized calls without
/// application views/reentry. Bind process authorization and engineering quiescence externally;
/// do not replace expected dataset identities/ConfRev while old queued work remains live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_sample_named_snapshot(
    arena: *mut c_void,
    length: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    model_arena: *mut c_void,
    model_length: usize,
    input: OpenIec61850ArenaNamedSnapshotPublication,
    out: *mut OpenIec61850ArenaServerRcbSample,
) -> i32 {
    let p = input.publication;
    let regions = [
        (arena, length),
        (model_arena, model_length),
        (p.arena, p.length),
        (p.outbox.arena, p.outbox.length),
    ];
    if !snapshots::regions_valid(&regions)
        || !snapshots::array(&regions, out, 1)
        || !unsafe { snapshots::validate_named(&regions, p) }
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if s.runtime.owner() != Some(owner.into()) {
        return STATE;
    }
    let result = unsafe {
        model::with_named_model(
            model_arena,
            model_length,
            input.identity.into(),
            owner.id,
            |model, dataset| {
                dataset
                    .validate_rcb(s.binding, &s.runtime)
                    .map_err(|_| STATE)?;
                snapshots::with_named_plans_context(
                    &regions,
                    p,
                    now,
                    dataset,
                    s,
                    configure,
                    |s, plans, buffers| sample(s, owner, now, model, plans, buffers),
                )?
            },
        )
    };
    match result {
        Ok(Ok(value)) => {
            unsafe {
                out.write(value);
            }
            0
        }
        Err(error) | Ok(Err(error)) => error,
    }
}
