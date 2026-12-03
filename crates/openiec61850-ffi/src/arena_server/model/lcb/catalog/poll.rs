//! Periodic snapshots follow committed catalog engineering, never a stale endpoint copy.
use super::{ARGUMENT, OpenIec61850ArenaLcbCatalog, Region, STATE, Stored, group, storage};
use crate::{
    OpenIec61850ArenaLcbDestinationInput, OpenIec61850ArenaLcbEndpoint,
    OpenIec61850ArenaModelPolicy, OpenIec61850ArenaNamedLogSnapshot,
    arena_server::{
        model::{journal, lcb, named_snapshot},
        rcb,
        reports::outbox::{candidates, snapshots},
    },
};
use core::{ffi::c_void, ptr, slice};
use openiec61850_mms::server::CallerMmsLcbBinding;

unsafe fn binding<'a>(
    regions: &[Region],
    endpoint: OpenIec61850ArenaLcbEndpoint,
    entry: &'a Stored,
) -> Result<CallerMmsLcbBinding<'a>, i32> {
    let workspace = unsafe { lcb::state(endpoint.arena, endpoint.length) }.ok_or(STATE)?;
    if workspace.metadata != entry.config.profile()
        || workspace.metadata_permissions != entry.permissions
    {
        return Err(STATE);
    }
    let (data_set, log_reference) = entry.config.references().map_err(|_| STATE)?;
    let binding = CallerMmsLcbBinding {
        domain: candidates::text(regions, endpoint.domain).ok_or(ARGUMENT)?,
        logical_node: candidates::text(regions, endpoint.logical_node).ok_or(ARGUMENT)?,
        name: candidates::text(regions, endpoint.name).ok_or(ARGUMENT)?,
        data_set,
        log_reference,
    };
    binding
        .attribute_into(
            openiec61850_mms::server::CallerMmsLcbAttribute::Enabled,
            64,
            &mut [0; 64],
        )
        .map_err(|_| ARGUMENT)?;
    Ok(binding)
}

unsafe fn validate_inputs(
    entries: &[Option<Stored>],
    inputs: &[OpenIec61850ArenaLcbDestinationInput],
    regions: &[Region],
    association: u64,
) -> Result<(), i32> {
    group::compatible_entries(entries, inputs)?;
    for (entry, input) in entries.iter().zip(inputs) {
        let j = input.journal;
        if !journal::valid_dispatch_regions(
            regions,
            OpenIec61850ArenaModelPolicy {
                association,
                ..Default::default()
            },
            j.read,
        ) {
            return Err(ARGUMENT);
        }
        let store = unsafe { journal::read_state(j.arena, j.length) }.ok_or(STATE)?;
        if store.owner.is_some_and(|owner| owner != association) {
            return Err(STATE);
        }
        if !journal::valid_record(regions, store.config, j.record) {
            return Err(ARGUMENT);
        }
        let config = &entry.as_ref().ok_or(STATE)?.config;
        config.resolve(&store.store).map_err(|_| STATE)?;
        if let Some(profile) = config.profile()
            && j.record.present != 0
            && (j.record.entry_id.length
                > usize::try_from(profile.maximum_entry_id).map_err(|_| ARGUMENT)?
                || j.record.time.length != if profile.includes_date { 6 } else { 4 })
        {
            return Err(ARGUMENT);
        }
    }
    Ok(())
}

/// Poll the original LCB with the committed catalog's DatSet, LogRef, member bound, history
/// profile and original journal/record. The retained named definition supplies member order and
/// AlternateAccess. A stale definition or inconsistent catalog/history refuses before time or
/// counters change. All catalog journals, including inactive aliases, are validated first.
/// Endpoint DatSet/LogRef/events, input snapshot journal/members/count and catalog event plans
/// are unused. Snapshot workspace, identity and association are used. No allocation or driver I/O.
/// Trusted local process authorization and quiescent reconfiguration remain caller obligations.
/// # Safety
/// Live exclusive serialized complete model/LG/control/catalog/snapshot/journal regions; distinct
/// owners are disjoint, identical journal aliases allowed. Input arrays, used name/record/policy
/// spans and aligned output are external to every complete region. No reentry or retained views.
/// Catalog input positions retain their initialized engineering meaning. Unique model namespace.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_poll_named_snapshot(
    model: *mut c_void,
    model_length: usize,
    endpoint: OpenIec61850ArenaLcbEndpoint,
    catalog: OpenIec61850ArenaLcbCatalog,
    now: u64,
    mut input: OpenIec61850ArenaNamedLogSnapshot,
    out: *mut u32,
) -> i32 {
    let base = [
        (model, model_length),
        (endpoint.arena, endpoint.length),
        (endpoint.log.arena, endpoint.log.length),
        (catalog.arena, catalog.length),
        (input.snapshot.arena, input.snapshot.length),
    ];
    if !snapshots::regions_valid(&base)
        || !rcb::valid_policy(endpoint.policy)
        || endpoint.policy.association.id != input.association
        || !snapshots::array(&base, catalog.inputs, catalog.count)
    {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { storage::read_state(catalog.arena, catalog.length) }) else {
        return STATE;
    };
    if state.count != catalog.count {
        return ARGUMENT;
    }
    let inputs = unsafe { slice::from_raw_parts(catalog.inputs, catalog.count) };
    // Five fixed owners plus at most 64 unique journals. Event workspaces are never accessed.
    let mut regions = [(ptr::null_mut(), 0); 69];
    regions[..5].copy_from_slice(&base);
    let mut count = 5;
    for item in inputs {
        let region = (item.journal.arena, item.journal.length);
        if base.contains(&region) {
            return ARGUMENT;
        }
        if !regions[5..count].contains(&region) {
            regions[count] = region;
            count += 1;
        }
    }
    let regions = &regions[..count];
    let result = (|| {
        if !snapshots::regions_valid(regions)
            || !snapshots::array(regions, catalog.inputs, catalog.count)
            || !snapshots::array(regions, out, 1)
        {
            return Err(ARGUMENT);
        }
        unsafe { validate_inputs(state.entries, inputs, regions, input.association) }?;
        let entry = state.entries[state.selected].as_ref().ok_or(STATE)?;
        let binding = unsafe { binding(regions, endpoint, entry) }?;
        input.snapshot.journal = inputs[state.selected].journal;
        unsafe {
            named_snapshot::control_binding::validate_bound(
                regions,
                (model, model_length),
                endpoint,
                input,
                binding,
            )
        }
    })();
    if let Err(error) = result {
        return error;
    }
    // No catalog/LG/history/model views are retained across the original mutating operation.
    unsafe {
        named_snapshot::openiec61850_arena_log_control_poll_named_snapshot(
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
