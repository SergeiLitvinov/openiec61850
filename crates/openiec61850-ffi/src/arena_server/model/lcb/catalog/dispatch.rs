//! Validate every complete owner/descriptor before routing through the committed selection.
use super::{ARGUMENT, OpenIec61850ArenaLcbCatalog, Region, Runtime, STATE, storage};
use crate::{
    OpenIec61850ArenaLcbEndpoint, OpenIec61850ArenaModelPolicy,
    arena_server::{
        model::{journal, policy},
        rcb,
        reports::outbox::snapshots,
    },
};
use core::{ffi::c_void, ptr, slice};

/// Dispatch catalog-resolved LG configuration and actual selected process events/history.
/// DatSet/LogRef Write uses the original Rust atomic configuration engine, including retained
/// named lists/component selections. The committed index persists across reconnects. Every
/// subsequent process Write uses that entry's supplied event projection and original journal;
/// the base endpoint's event/DatSet/LogRef descriptors do not override the selected catalog.
/// Input array positions must keep their original engineering meaning. No allocation or I/O.
/// # Safety
/// All complete server/model/LG/control/catalog/event/journal regions are live, stable and
/// exclusive; distinct regions are disjoint. Repeated identical event/journal regions are allowed
/// for alternative choices, never concurrent writers. All descriptor/text/record/event spans and
/// callback contexts are readable, aligned and external to every complete region. No concurrency,
/// reentry or retained application views. Supplied event plans implement their entry's dataset.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_lcb_catalog_model(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    endpoint: OpenIec61850ArenaLcbEndpoint,
    catalog: OpenIec61850ArenaLcbCatalog,
) -> i32 {
    let base = [
        (server, server_length),
        (model, model_length),
        (endpoint.arena, endpoint.length),
        (endpoint.log.arena, endpoint.log.length),
        (catalog.arena, catalog.length),
    ];
    if !snapshots::regions_valid(&base)
        || !policy::valid_policy(policy)
        || !rcb::valid_policy(endpoint.policy)
        || endpoint.policy.association.id != policy.association
        || !snapshots::array(&base, catalog.inputs, catalog.count)
    {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { storage::state(catalog.arena, catalog.length) }) else {
        return STATE;
    };
    if catalog.count != state.count {
        return ARGUMENT;
    }
    let inputs = unsafe { slice::from_raw_parts(catalog.inputs, catalog.count) };
    let result = (|| {
        state.regions[..5].copy_from_slice(&base);
        let mut count = 5;
        for input in inputs {
            for region in [
                (input.events.arena, input.events.length),
                (input.journal.arena, input.journal.length),
            ] {
                append(state.regions, &mut count, region)?;
            }
        }
        let regions = &state.regions[..count];
        if !snapshots::regions_valid(regions)
            || !snapshots::array(regions, catalog.inputs, catalog.count)
        {
            return Err(ARGUMENT);
        }
        super::group::compatible_entries(state.entries, inputs)?;
        for (entry, input) in state.entries.iter().zip(inputs) {
            if !unsafe { rcb::events::validate(regions, input.events) }
                || !journal::valid_dispatch_regions(regions, policy, input.journal.read)
            {
                return Err(ARGUMENT);
            }
            let store = unsafe { journal::read_state(input.journal.arena, input.journal.length) }
                .ok_or(STATE)?;
            if store.owner.is_some_and(|owner| owner != policy.association) {
                return Err(STATE);
            }
            if !journal::valid_record(regions, store.config, input.journal.record) {
                return Err(ARGUMENT);
            }
            let entry = entry.as_ref().ok_or(STATE)?;
            entry.config.resolve(&store.store).map_err(|_| STATE)?;
            if let (Some(profile), true) =
                (entry.config.profile(), input.journal.record.present != 0)
                && (input.journal.record.entry_id.length
                    > usize::try_from(profile.maximum_entry_id).map_err(|_| ARGUMENT)?
                    || input.journal.record.time.length
                        != if profile.includes_date { 6 } else { 4 })
            {
                return Err(ARGUMENT);
            }
        }
        let selected = inputs[state.selected];
        let mut endpoint = endpoint;
        endpoint.log.events = selected.events;
        let runtime = Runtime {
            entries: state.entries,
            selected: &mut state.selected,
            slots: state.destinations,
            regions,
            inputs,
        };
        Ok(unsafe {
            super::super::dispatch::run(
                (server, server_length),
                (model, model_length),
                now,
                policy,
                endpoint,
                selected.journal,
                Some(runtime),
            )
        })
    })();
    state.regions.fill((ptr::null_mut(), 0));
    result.unwrap_or_else(|error| error)
}
fn append(regions: &mut [Region], count: &mut usize, region: Region) -> Result<(), i32> {
    if regions[..5].contains(&region) {
        return Err(ARGUMENT);
    }
    if !regions[5..*count].contains(&region) {
        *regions.get_mut(*count).ok_or(ARGUMENT)? = region;
        *count += 1;
    }
    Ok(())
}
