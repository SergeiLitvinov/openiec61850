//! Explicit extra capacity and descriptor validation for independent native catalog producers.
use super::{
    ARGUMENT, OpenIec61850ArenaLcbGroup, OpenIec61850ArenaLcbGroupConfig,
    OpenIec61850ArenaReportOutboxLayout, Region, STATE, StateData, build, frame, lcb, ptr, slice,
    snapshots, valid_byte_range,
};
use crate::{OpenIec61850ArenaLcbCatalog, OpenIec61850ArenaModelPolicy};
use core::ffi::c_void;

/// Query group scratch including scoped catalog views and all inactive destination regions.
/// `maximum_destinations` bounds the sum of catalog counts, at least maximum_controls, <=4096.
/// Original plain group layout/init keep their original destination-free capacity profile.
/// # Safety
/// Aligned writable output, preserved on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_group_layout(
    config: OpenIec61850ArenaLcbGroupConfig,
    maximum_destinations: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if maximum_destinations == 0 || !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    let Some((layout, _)) =
        (unsafe { build(ptr::null_mut(), 0, config, false, maximum_destinations) })
    else {
        return ARGUMENT;
    };
    unsafe {
        out.write(layout);
    }
    0
}
/// Initialize extra caller-owned scratch, without creating or modifying any control/catalog/history.
/// Teardown uses the original `openiec61850_arena_lcb_group_deinit`.
/// # Safety
/// Queried aligned exclusive stable extent with zero eight-byte header and no concurrent views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_group_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaLcbGroupConfig,
    maximum_destinations: usize,
) -> i32 {
    if maximum_destinations == 0 {
        return ARGUMENT;
    }
    let Some((layout, _)) =
        (unsafe { build(ptr::null_mut(), 0, config, false, maximum_destinations) })
    else {
        return ARGUMENT;
    };
    if length < layout.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(layout.alignment)
    {
        return ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let Some((_, Some(state))) =
        (unsafe { build(arena, length, config, true, maximum_destinations) })
    else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<StateData>().write(state);
    }
    0
}
/// Dispatch several catalog-backed LCBs with the original group/model and optional RCB producers.
/// Interleaved scalar/component/retained-list configuration commits all selections atomically.
/// Subsequent process Writes route through each selected actual event plan and original journal.
/// Catalog/endpoint counts agree. Shared journals have one physical owner and identical declared
/// history/ReadJournal profiles across producer choices, including inactive alternatives. Each
/// producer owns distinct event workspace; its alternatives may reuse that same event extent.
/// # Safety
/// Every complete owner region is live, stable and exclusive. Identical journal extents may be
/// shared; event extents may repeat only within one producer's alternatives. All other extents are
/// disjoint. Descriptor arrays/spans/callback contexts are aligned, readable and
/// outside every complete region. Serialized calls, no reentry, concurrency or retained views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_lcb_catalog_group_model(
    server: *mut c_void,
    server_length: usize,
    now: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
    group: OpenIec61850ArenaLcbGroup,
    catalogs: *const OpenIec61850ArenaLcbCatalog,
    count: usize,
) -> i32 {
    let base = [
        (server, server_length),
        (model, model_length),
        (group.arena, group.length),
    ];
    if count != group.count || !snapshots::array(&base, catalogs, count) {
        return ARGUMENT;
    }
    let catalogs = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(catalogs, count) }
    };
    unsafe {
        frame::run(
            (server, server_length),
            (model, model_length),
            now,
            policy,
            group,
            Some(catalogs),
        )
    }
}
pub(super) fn append(
    regions: &mut [Region],
    kinds: &mut [u8],
    count: &mut usize,
    start: usize,
    region: Region,
    kind: u8,
) -> Result<(), i32> {
    if let Some(index) = regions[..*count]
        .iter()
        .position(|existing| *existing == region)
    {
        if kind == 2 && kinds[index] == 2 || kind == 1 && kinds[index] == 1 && index >= start {
            return Ok(());
        }
        return Err(ARGUMENT);
    }
    *regions.get_mut(*count).ok_or(ARGUMENT)? = region;
    *kinds.get_mut(*count).ok_or(ARGUMENT)? = kind;
    *count += 1;
    Ok(())
}
/// Validate headers first, then every inactive region/span before creating any mutable owner view.
pub(super) unsafe fn regions(
    frame: &mut frame::Frame<'_>,
    group: OpenIec61850ArenaLcbGroup,
    catalogs: &[OpenIec61850ArenaLcbCatalog],
) -> Result<usize, i32> {
    let s = &mut *frame.state;
    if s.maximum_destinations == 0 {
        return Err(STATE);
    }
    let mut count = 3;
    s.region_kinds.fill(0);
    for (input, catalog) in frame.inputs.iter().zip(catalogs) {
        s.regions[count..count + 3].copy_from_slice(&[
            (input.endpoint.arena, input.endpoint.length),
            (input.endpoint.log.arena, input.endpoint.log.length),
            (catalog.arena, catalog.length),
        ]);
        count += 3;
    }
    for stream in frame.streams {
        s.regions[count..count + 2].copy_from_slice(&[
            (stream.arena, stream.length),
            (stream.events.arena, stream.events.length),
        ]);
        count += 2;
    }
    let base = &s.regions[..count];
    if !snapshots::regions_valid(base) || !snapshots::array(base, catalogs.as_ptr(), catalogs.len())
    {
        return Err(ARGUMENT);
    }
    let mut total = 0usize;
    for (i, catalog) in catalogs.iter().enumerate() {
        let (selected, inputs) = unsafe { lcb::catalog::inspect(*catalog, &s.regions[..count]) }?;
        total = total.checked_add(inputs.len()).ok_or(ARGUMENT)?;
        if total > s.maximum_destinations {
            return Err(crate::OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        let start = count;
        for input in inputs {
            append(
                s.regions,
                s.region_kinds,
                &mut count,
                start,
                (input.events.arena, input.events.length),
                1,
            )?;
            append(
                s.regions,
                s.region_kinds,
                &mut count,
                start,
                (input.journal.arena, input.journal.length),
                2,
            )?;
        }
        let mut input = frame.inputs[i];
        input.endpoint.log.events = inputs[selected].events;
        input.journal = inputs[selected].journal;
        s.selected[i].write(input);
    }
    if !snapshots::regions_valid(&s.regions[..count])
        || !snapshots::array(&s.regions[..count], group.endpoints, group.count)
        || !snapshots::array(&s.regions[..count], group.streams, group.stream_count)
        || !snapshots::array(&s.regions[..count], catalogs.as_ptr(), catalogs.len())
    {
        return Err(ARGUMENT);
    }
    unsafe { lcb::catalog::compatible(catalogs, &s.regions[..count]) }?;
    Ok(count)
}
