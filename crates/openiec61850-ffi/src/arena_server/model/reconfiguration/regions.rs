//! Validate all owner extents before typed mutable borrows; immutable journals/plans may alias exactly.
use super::{
    ARGUMENT, OpenIec61850ArenaLcbReconfiguration as Control,
    OpenIec61850ArenaNamedListUpdate as Update, OpenIec61850ArenaReconfiguration as Request,
    OpenIec61850ArenaReconfigurationConfig as Config, RESOURCE, Region, STATE, StateData, journal,
    lcb, mem, rcb, slice, snapshots,
};
use crate::{ranges_overlap, source_identity};
pub(super) unsafe fn list<'a, T>(pointer: *const T, count: usize) -> &'a [T] {
    if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(pointer, count) }
    }
}
fn output_regions(r: Request) -> [(*const u8, usize); 2] {
    [
        (
            r.definition_identities.cast(),
            r.update_count * mem::size_of::<super::OpenIec61850ArenaNamedListIdentity>(),
        ),
        (
            r.control_identities.cast(),
            r.control_count * mem::size_of::<super::OpenIec61850ArenaNamedListIdentity>(),
        ),
    ]
}
pub(super) unsafe fn external<T>(
    owners: &[Region],
    request: Request,
    updates: &[Update],
    pointer: *const T,
    count: usize,
) -> bool {
    if !snapshots::array(owners, pointer, count) {
        return false;
    }
    let bytes = count * mem::size_of::<T>();
    if output_regions(request)
        .iter()
        .any(|&(p, n)| ranges_overlap(pointer.cast(), bytes, p, n))
    {
        return false;
    }
    for update in updates {
        if !update.plan.is_null()
            && unsafe { source_identity::data_set_overlaps(update.plan, pointer.cast(), bytes) }
                .unwrap_or(true)
        {
            return false;
        }
    }
    true
}
type Inputs<'a> = (&'a [Update], &'a [Control], &'a [usize]);
pub(super) unsafe fn initial<'a>(
    base: &[Region],
    c: Config,
    r: Request,
    final_counts: *const usize,
) -> Result<Inputs<'a>, i32> {
    if r.update_count > c.maximum_updates || r.control_count > c.maximum_controls {
        return Err(RESOURCE);
    }
    if !snapshots::regions_valid(base)
        || !snapshots::array(base, r.definition_identities, r.update_count)
        || !snapshots::array(base, r.control_identities, r.control_count)
    {
        return Err(ARGUMENT);
    }
    let outputs = output_regions(r);
    if ranges_overlap(outputs[0].0, outputs[0].1, outputs[1].0, outputs[1].1)
        || !unsafe { external(base, r, &[], r.updates, r.update_count) }
        || !unsafe { external(base, r, &[], r.controls, r.control_count) }
    {
        return Err(ARGUMENT);
    }
    let updates = unsafe { list(r.updates, r.update_count) };
    let controls = unsafe { list(r.controls, r.control_count) };
    for u in updates {
        if !(1..=3).contains(&u.kind)
            || u.has_owner > 1
            || u.deletable > 1
            || (u.has_owner == 0 && u.owner != 0)
            || (u.kind == 1
                && (u.expected.namespace != 0
                    || u.expected.slot != 0
                    || u.expected.generation != 0))
            || (u.kind == 3
                && (!u.plan.is_null()
                    || u.definition.length != 0
                    || !u.definition.data.is_null()
                    || u.has_owner != 0
                    || u.owner != 0
                    || u.deletable != 0))
        {
            return Err(ARGUMENT);
        }
        if !u.plan.is_null() {
            if u.has_owner != 0
                || u.deletable != 0
                || u.definition.length != 0
                || !u.definition.data.is_null()
                || !snapshots::array(base, u.plan, 1)
            {
                return Err(ARGUMENT);
            }
            if base.iter().any(|&(p, n)| {
                unsafe { source_identity::data_set_overlaps(u.plan, p.cast(), n) }.unwrap_or(true)
            }) || outputs.iter().any(|&(p, n)| {
                unsafe { source_identity::data_set_overlaps(u.plan, p, n) }.unwrap_or(true)
            }) {
                return Err(ARGUMENT);
            }
        }
    }
    let counts = if final_counts.is_null() {
        &[]
    } else {
        if !unsafe { external(base, r, updates, final_counts, r.control_count) } {
            return Err(ARGUMENT);
        }
        unsafe { list(final_counts, r.control_count) }
    };
    unsafe { inputs(base, r, updates, controls, c, counts) }?;
    Ok((updates, controls, counts))
}
pub(super) fn final_count(counts: &[usize], index: usize, item: &Control) -> usize {
    counts.get(index).copied().unwrap_or(item.catalog.count)
}
pub(super) unsafe fn inputs(
    owners: &[Region],
    r: Request,
    updates: &[Update],
    controls: &[Control],
    c: Config,
    counts: &[usize],
) -> Result<(), i32> {
    if !unsafe { external(owners, r, updates, r.updates, r.update_count) }
        || !unsafe { external(owners, r, updates, r.controls, r.control_count) }
    {
        return Err(ARGUMENT);
    }
    for output in output_regions(r) {
        if owners
            .iter()
            .any(|&(p, n)| ranges_overlap(output.0, output.1, p.cast(), n))
        {
            return Err(ARGUMENT);
        }
    }
    for u in updates {
        if u.kind != 3
            && u.plan.is_null()
            && (u.definition.length == 0
                || u.definition.length > 1_048_576
                || !unsafe { external(owners, r, updates, u.definition.data, u.definition.length) })
        {
            return Err(ARGUMENT);
        }
    }
    if !counts.is_empty() && !unsafe { external(owners, r, updates, counts.as_ptr(), counts.len()) }
    {
        return Err(ARGUMENT);
    }
    let mut entries = 0usize;
    let mut proposed_entries = 0usize;
    for (index, item) in controls.iter().enumerate() {
        let count = final_count(counts, index, item);
        entries = entries.checked_add(item.catalog.count).ok_or(RESOURCE)?;
        proposed_entries = proposed_entries.checked_add(count).ok_or(RESOURCE)?;
        if entries > c.maximum_catalog_entries
            || proposed_entries > c.maximum_catalog_entries
            || item.command_count > c.maximum_commands
        {
            return Err(RESOURCE);
        }
        if !(1..=64).contains(&item.catalog.count)
            || !(1..=64).contains(&count)
            || item.selected >= count
            || !rcb::valid_policy(item.endpoint.policy)
            || !unsafe { external(owners, r, updates, item.catalog.inputs, item.catalog.count) }
            || !unsafe { external(owners, r, updates, item.inputs, count) }
            || !unsafe { external(owners, r, updates, item.entries, count) }
            || !unsafe { external(owners, r, updates, item.commands, item.command_count) }
        {
            return Err(ARGUMENT);
        }
        for text in [
            item.endpoint.domain,
            item.endpoint.logical_node,
            item.endpoint.name,
        ] {
            if !unsafe { external(owners, r, updates, text.data, text.length) } {
                return Err(ARGUMENT);
            }
        }
        for entry in unsafe { list(item.entries, count) } {
            for text in [entry.data_set, entry.log_reference] {
                if !unsafe { external(owners, r, updates, text.data, text.length) } {
                    return Err(ARGUMENT);
                }
            }
        }
    }
    Ok(())
}
pub(super) fn append(
    s: &mut StateData,
    used: &mut usize,
    region: Region,
    kind: u8,
    updates: &[Update],
) -> Result<(), i32> {
    for update in updates {
        let own_header = kind == 4
            && region
                .0
                .cast_const()
                .cast::<super::OpenIec61850SclDataSetPlan>()
                == update.plan;
        if !(update.plan.is_null() || own_header)
            && unsafe {
                source_identity::data_set_overlaps(update.plan, region.0.cast(), region.1)?
            }
        {
            return Err(ARGUMENT);
        }
    }
    let previous = *used;
    super::super::schedule_regions::append(s.regions, s.kinds, used, region, kind)?;
    // Previous admissions already proved the prefix. Rechecking every old pair for each
    // insertion would make large catalog admission cubic rather than quadratic in owners.
    if *used != previous
        && (!crate::valid_byte_range(region.0.cast(), region.1)
            || s.regions[..previous]
                .iter()
                .any(|&(p, n)| ranges_overlap(p.cast(), n, region.0.cast(), region.1)))
    {
        return Err(ARGUMENT);
    }
    Ok(())
}
pub(super) unsafe fn collect(
    s: &mut StateData,
    base: &[Region],
    r: Request,
    updates: &[Update],
    controls: &[Control],
    counts: &[usize],
) -> Result<usize, i32> {
    let mut used = 0;
    for &region in base {
        append(s, &mut used, region, 0, updates)?;
    }
    for update in updates {
        if !update.plan.is_null() {
            append(
                s,
                &mut used,
                (
                    update.plan.cast_mut().cast(),
                    mem::size_of::<super::OpenIec61850SclDataSetPlan>(),
                ),
                4,
                updates,
            )?;
        }
    }
    for (index, item) in controls.iter().enumerate() {
        for region in [
            (item.catalog.arena, item.catalog.length),
            (item.endpoint.arena, item.endpoint.length),
            (item.endpoint.log.arena, item.endpoint.log.length),
        ] {
            append(s, &mut used, region, 1, updates)?;
        }
        let catalog =
            unsafe { lcb::catalog::storage::read_state(item.catalog.arena, item.catalog.length) }
                .ok_or(STATE)?;
        if catalog.count != item.catalog.count {
            return Err(ARGUMENT);
        }
        let count = final_count(counts, index, item);
        if count > catalog.entries.len() {
            return Err(RESOURCE);
        }
        for input in unsafe { list(item.catalog.inputs, catalog.count) }
            .iter()
            .chain(unsafe { list(item.inputs, count) })
        {
            append(
                s,
                &mut used,
                (input.journal.arena, input.journal.length),
                3,
                updates,
            )?;
            unsafe { journal::read_state(input.journal.arena, input.journal.length) }
                .ok_or(STATE)?;
        }
    }
    unsafe { inputs(&s.regions[..used], r, updates, controls, s.config, counts) }?;
    Ok(used)
}
