//! Whole current/final catalog admission, including inactive histories and retained routes.
use super::{
    ARGUMENT, CallerMmsLogCommand, OpenIec61850ArenaLcbDestinationInput as Input,
    OpenIec61850ArenaLcbReconfiguration as Control, Region, STATE, StateData, TriggerOptions,
    journal, lcb, log_control, regions,
};
use crate::{OpenIec61850ArenaModelPolicy, arena_server::reports::outbox::candidates};
use openiec61850_mms::server::CallerMmsLcbBinding;

unsafe fn input(
    regions: &[Region],
    entry: &lcb::catalog::Stored,
    input: Input,
    association: u64,
) -> Result<(), i32> {
    if !journal::valid_dispatch_regions(
        regions,
        OpenIec61850ArenaModelPolicy {
            association,
            ..Default::default()
        },
        input.journal.read,
    ) {
        return Err(ARGUMENT);
    }
    let store =
        unsafe { journal::read_state(input.journal.arena, input.journal.length) }.ok_or(STATE)?;
    if store.owner.is_some_and(|owner| owner != association) {
        return Err(STATE);
    }
    entry.config.resolve(&store.store).map_err(|_| STATE)?;
    Ok(())
}
fn identity<'a>(
    r: &[Region],
    item: &Control,
    entry: &'a lcb::catalog::Stored,
) -> Result<CallerMmsLcbBinding<'a>, i32> {
    let (data_set, log_reference) = entry.config.references().map_err(|_| STATE)?;
    let binding = CallerMmsLcbBinding {
        domain: candidates::text(r, item.endpoint.domain).ok_or(ARGUMENT)?,
        logical_node: candidates::text(r, item.endpoint.logical_node).ok_or(ARGUMENT)?,
        name: candidates::text(r, item.endpoint.name).ok_or(ARGUMENT)?,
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
pub(super) unsafe fn prepare(
    s: &mut StateData,
    count: usize,
    controls: &[Control],
    counts: &[usize],
) -> Result<(), i32> {
    let r = &s.regions[..count];
    let mut start = 0;
    for (index, item) in controls.iter().copied().enumerate() {
        let catalog =
            unsafe { lcb::catalog::storage::read_state(item.catalog.arena, item.catalog.length) }
                .ok_or(STATE)?;
        let current = catalog.entries[catalog.selected].as_ref().ok_or(STATE)?;
        let lg = unsafe { lcb::state(item.endpoint.arena, item.endpoint.length) }.ok_or(STATE)?;
        let control = unsafe {
            log_control::read_control(item.endpoint.log.arena, item.endpoint.log.length)
        }?;
        if control.enabled()
            || control.members() != current.config.members()
            || lg.metadata != current.config.profile()
            || lg.metadata_permissions != current.permissions
        {
            return Err(STATE);
        }
        let binding = identity(r, &item, current)?;
        for old in &controls[..index] {
            let c =
                unsafe { lcb::catalog::storage::read_state(old.catalog.arena, old.catalog.length) }
                    .ok_or(STATE)?;
            let old_binding = identity(r, old, c.entries[c.selected].as_ref().ok_or(STATE)?)?;
            if (binding.domain, binding.logical_node, binding.name)
                == (
                    old_binding.domain,
                    old_binding.logical_node,
                    old_binding.name,
                )
            {
                return Err(ARGUMENT);
            }
        }
        s.old[index] = Some(current.config.clone());
        s.identities[index] = item.expected.into();
        let old_inputs = unsafe { regions::list(item.catalog.inputs, catalog.count) };
        for (entry, input_descriptor) in catalog.entries.iter().zip(old_inputs) {
            unsafe {
                input(
                    r,
                    entry.as_ref().ok_or(STATE)?,
                    *input_descriptor,
                    item.endpoint.policy.association.id,
                )
            }?;
        }
        let count = regions::final_count(counts, index, &item);
        let final_inputs = unsafe { regions::list(item.inputs, count) };
        for (position, config) in unsafe { regions::list(item.entries, count) }
            .iter()
            .enumerate()
        {
            let entry = lcb::catalog::storage::convert(r, *config).ok_or(ARGUMENT)?;
            unsafe {
                input(
                    r,
                    &entry,
                    final_inputs[position],
                    item.endpoint.policy.association.id,
                )
            }?;
            let refs = entry.config.references().map_err(|_| STATE)?;
            if s.entries[start..start + position]
                .iter()
                .flatten()
                .any(|old| old.config.references().ok() == Some(refs))
            {
                return Err(ARGUMENT);
            }
            s.entries[start + position] = Some(entry);
        }
        s.proposed[index] = Some(
            s.entries[start + item.selected]
                .as_ref()
                .ok_or(STATE)?
                .config
                .clone(),
        );
        for (position, command) in unsafe { regions::list(item.commands, item.command_count) }
            .iter()
            .enumerate()
        {
            s.commands[index * s.config.maximum_commands + position] = match command.kind {
                1 if command.value <= 1 => CallerMmsLogCommand::Enable(command.value != 0),
                2 => CallerMmsLogCommand::Triggers(
                    TriggerOptions::from_wire(u8::try_from(command.value).map_err(|_| ARGUMENT)?)
                        .map_err(|_| ARGUMENT)?,
                ),
                3 => CallerMmsLogCommand::Period(command.value),
                _ => return Err(ARGUMENT),
            };
        }
        start += count;
    }
    unsafe { compatibility(s, controls, counts) }
}
struct View<'a> {
    entries: &'a [Option<lcb::catalog::Stored>],
    inputs: &'a [Input],
}
unsafe fn views<'a>(
    s: &'a StateData,
    item: &Control,
    count: usize,
    start: usize,
) -> Result<(View<'a>, View<'a>), i32> {
    let original =
        unsafe { lcb::catalog::storage::read_state(item.catalog.arena, item.catalog.length) }
            .ok_or(STATE)?;
    Ok((
        View {
            entries: &original.entries[..original.count],
            inputs: unsafe { regions::list(item.catalog.inputs, original.count) },
        },
        View {
            entries: &s.entries[start..start + count],
            inputs: unsafe { regions::list(item.inputs, count) },
        },
    ))
}
fn pairs(first: &View<'_>, second: &View<'_>, same_phase: bool) -> Result<(), i32> {
    for (entry, input) in first.entries.iter().zip(first.inputs) {
        for (other, descriptor) in second.entries.iter().zip(second.inputs) {
            if same_phase {
                lcb::catalog::group::compatible_pair(
                    entry.as_ref(),
                    input,
                    other.as_ref(),
                    descriptor,
                )?;
            } else {
                cross(
                    entry.as_ref().ok_or(STATE)?,
                    *input,
                    other.as_ref().ok_or(STATE)?,
                    *descriptor,
                )?;
            }
        }
    }
    Ok(())
}
unsafe fn compatibility(s: &StateData, controls: &[Control], counts: &[usize]) -> Result<(), i32> {
    let mut base = 0;
    for (index, item) in controls.iter().enumerate() {
        let count = regions::final_count(counts, index, item);
        let (before, after) = unsafe { views(s, item, count, base) }?;
        for input in before.inputs {
            let store = unsafe { journal::read_state(input.journal.arena, input.journal.length) }
                .ok_or(STATE)?;
            if !store.store.is_empty()
                && !after.inputs.iter().any(|next| {
                    (next.journal.arena, next.journal.length)
                        == (input.journal.arena, input.journal.length)
                })
            {
                return Err(STATE);
            }
        }
        pairs(&before, &before, true)?;
        pairs(&after, &after, true)?;
        pairs(&before, &after, false)?;
        let mut previous_base = 0;
        for (previous, old) in controls[..index].iter().enumerate() {
            let previous_count = regions::final_count(counts, previous, old);
            let (old_before, old_after) = unsafe { views(s, old, previous_count, previous_base) }?;
            pairs(&before, &old_before, true)?;
            pairs(&after, &old_after, true)?;
            pairs(&before, &old_after, false)?;
            pairs(&old_before, &after, false)?;
            previous_base += previous_count;
        }
        base += count;
    }
    Ok(())
}
fn cross(
    old: &lcb::catalog::Stored,
    before: Input,
    new: &lcb::catalog::Stored,
    after: Input,
) -> Result<(), i32> {
    let same_name = old.config.references().map_err(|_| STATE)?.1
        == new.config.references().map_err(|_| STATE)?.1;
    let same_owner = (before.journal.arena, before.journal.length)
        == (after.journal.arena, after.journal.length);
    if same_name != same_owner {
        return Err(ARGUMENT);
    }
    Ok(())
}
