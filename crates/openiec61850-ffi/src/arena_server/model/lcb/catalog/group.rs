//! Scoped catalog inspection/resolution shared by native multi-control dispatch.
use super::{
    ARGUMENT, OpenIec61850ArenaLcbCatalog, OpenIec61850ArenaLcbDestinationInput, Region, Runtime,
    STATE, storage,
};
use crate::{
    OpenIec61850ArenaModelPolicy,
    arena_server::{model::journal, rcb, reports::outbox::snapshots},
};
use core::slice;
/// One logical journal identifies one physical owner with one history schema/read policy.
/// Validate all choices before acquiring mutable pool owners, including inactive aliases.
pub(in crate::arena_server::model) unsafe fn compatible(
    catalogs: &[OpenIec61850ArenaLcbCatalog],
    regions: &[Region],
) -> Result<(), i32> {
    for (index, catalog) in catalogs.iter().enumerate() {
        let (_, inputs) = unsafe { inspect(*catalog, regions) }?;
        let state = unsafe { storage::read_state(catalog.arena, catalog.length) }.ok_or(STATE)?;
        compatible_entries(state.entries, inputs)?;
        for other in &catalogs[..index] {
            let (_, prior) = unsafe { inspect(*other, regions) }?;
            let previous =
                unsafe { storage::read_state(other.arena, other.length) }.ok_or(STATE)?;
            for (entry, input) in state.entries.iter().zip(inputs) {
                for (old, previous) in previous.entries.iter().zip(prior) {
                    compatible_pair(entry.as_ref(), input, old.as_ref(), previous)?;
                }
            }
        }
    }
    Ok(())
}
pub(super) fn compatible_entries(
    entries: &[Option<super::Stored>],
    inputs: &[OpenIec61850ArenaLcbDestinationInput],
) -> Result<(), i32> {
    for (index, (entry, input)) in entries.iter().zip(inputs).enumerate() {
        for (previous, old) in entries[..index].iter().zip(&inputs[..index]) {
            compatible_pair(entry.as_ref(), input, previous.as_ref(), old)?;
        }
    }
    Ok(())
}
pub(in crate::arena_server::model) fn compatible_pair(
    entry: Option<&super::Stored>,
    input: &OpenIec61850ArenaLcbDestinationInput,
    previous: Option<&super::Stored>,
    old: &OpenIec61850ArenaLcbDestinationInput,
) -> Result<(), i32> {
    let entry = &entry.ok_or(STATE)?.config;
    let previous = &previous.ok_or(STATE)?.config;
    let same_owner =
        (input.journal.arena, input.journal.length) == (old.journal.arena, old.journal.length);
    let same_name =
        entry.references().map_err(|_| STATE)?.1 == previous.references().map_err(|_| STATE)?.1;
    if same_owner != same_name
        || (same_owner
            && (entry.profile() != previous.profile()
                || !journal::same_read_policy(input.journal.read, old.journal.read)))
    {
        return Err(ARGUMENT);
    }
    Ok(())
}

/// Call only after all catalog header regions have been proved disjoint. No owner refs escape.
pub(in crate::arena_server::model) unsafe fn inspect<'a>(
    catalog: OpenIec61850ArenaLcbCatalog,
    regions: &[Region],
) -> Result<(usize, &'a [OpenIec61850ArenaLcbDestinationInput]), i32> {
    if !snapshots::array(regions, catalog.inputs, catalog.count) {
        return Err(ARGUMENT);
    }
    let state = unsafe { storage::read_state(catalog.arena, catalog.length) }.ok_or(STATE)?;
    if state.count != catalog.count {
        return Err(ARGUMENT);
    }
    Ok((state.selected, unsafe {
        slice::from_raw_parts(catalog.inputs, catalog.count)
    }))
}
/// Caller has validated every complete region and kept different producers' catalogs disjoint.
/// Returned views must be dropped and their slots reset before leaving that native frame.
pub(in crate::arena_server::model) unsafe fn resolve(
    catalog: OpenIec61850ArenaLcbCatalog,
    regions: &[Region],
    policy: OpenIec61850ArenaModelPolicy,
) -> Result<Runtime<'_>, i32> {
    let (_, inputs) = unsafe { inspect(catalog, regions) }?;
    let state = unsafe { storage::state(catalog.arena, catalog.length) }.ok_or(STATE)?;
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
        if let Some(profile) = entry.config.profile()
            && input.journal.record.present != 0
            && (input.journal.record.entry_id.length
                > usize::try_from(profile.maximum_entry_id).map_err(|_| ARGUMENT)?
                || input.journal.record.time.length != if profile.includes_date { 6 } else { 4 })
        {
            return Err(ARGUMENT);
        }
    }
    Ok(Runtime {
        entries: state.entries,
        selected: &mut state.selected,
        slots: state.destinations,
        regions,
        inputs,
    })
}
