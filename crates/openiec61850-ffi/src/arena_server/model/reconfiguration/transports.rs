//! Original connected source leases remain held throughout native producer admission.
use super::{ARGUMENT, RESOURCE, STATE, Slots, c_void, mem, reports, snapshots, storage};
use crate::OpenIec61850ArenaEngineeringSource;
use core::{mem::MaybeUninit, ptr, slice};
use openiec61850_mms::runner::CallerMmsEngineeringLease;
/// Full native transaction plus original connections whose local work must already be drained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaDrainedReconfiguration {
    /// Complete original definition/LCB/RCB request.
    pub transaction: super::OpenIec61850ArenaProducerReconfiguration,
    /// One final count per LCB, or null to retain counts.
    pub catalog_counts: *const usize,
    /// Immutable complete original source array, external to every owner and used input.
    pub sources: *const OpenIec61850ArenaEngineeringSource,
    /// 1..maximum_controls actual affected connections; duplicates are refused.
    pub source_count: usize,
}
/// Commit with original healthy connected sources held locally drained for the full call.
/// Refuses queued/partial RX/TX, unfinished lower assemblies, retained upper input/replies,
/// pending decisions or confirmed operations. No automatic discard, pump, callback or I/O.
/// Every source is rechecked here; a prior copied diagnostic is not accepted as proof.
/// Driver/kernel/device queues, source-to-producer mapping and complete affected-source coverage
/// remain application responsibilities. Original producer/outbox/quiescence rules still apply.
/// # Safety
/// Complete original live serialized owner arenas, valid immutable input arrays/plans and
/// disjoint writable identity outputs. Source array is external to all owners and other used
/// spans; all sources are distinct and belong to the affected producer paths. No reentry/views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_commit_drained(
    workspace: *mut c_void,
    workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: OpenIec61850ArenaDrainedReconfiguration,
) -> i32 {
    let Some(config) = (unsafe { storage::read(workspace, workspace_length) }).map(|s| s.config)
    else {
        return STATE;
    };
    if request.source_count == 0 || request.source_count > config.maximum_controls {
        return RESOURCE;
    }
    let initial = [(workspace, workspace_length), (model, model_length)];
    if !snapshots::array(&initial, request.sources, request.source_count) {
        return ARGUMENT;
    }
    let descriptors = unsafe { slice::from_raw_parts(request.sources, request.source_count) };
    let mut regions = [(ptr::null_mut(), 0); 65];
    regions[0] = (
        request.sources.cast_mut().cast(),
        request.source_count * mem::size_of::<OpenIec61850ArenaEngineeringSource>(),
    );
    for (slot, source) in regions[1..].iter_mut().zip(descriptors) {
        if !snapshots::array(&initial, source.arena.cast::<u8>(), source.length) {
            return ARGUMENT;
        }
        *slot = (source.arena, source.length);
    }
    let regions = &regions[..=request.source_count];
    if !snapshots::regions_valid(regions) {
        return ARGUMENT;
    }
    let mut storage: [MaybeUninit<CallerMmsEngineeringLease<'_, 'static, 'static>>; 64] =
        [const { MaybeUninit::uninit() }; 64];
    let mut leases = Slots::new(&mut storage);
    for source in descriptors {
        match unsafe { crate::arena_server::engineering::lease(source.arena, source.length, now) } {
            Ok(lease) => leases.push(lease),
            Err(e) => return e,
        }
    }
    let result = unsafe {
        reports::commit_from_sources(
            (workspace, workspace_length),
            (model, model_length),
            now,
            request.transaction,
            request.catalog_counts,
            regions,
        )
    };
    drop(leases);
    result
}
