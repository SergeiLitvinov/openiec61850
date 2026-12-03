//! One reservation sequence serves layout and initialization; no external pointers are retained.
use super::{
    ARGUMENT, Destination, OpenIec61850ArenaLcbDestinationConfig, Region, STATE, StateData, Stored,
};
use crate::{
    OpenIec61850ArenaReportOutboxLayout,
    arena_server::reports::outbox::{Regions, candidates, snapshots},
    valid_byte_range,
};
use core::{
    ffi::c_void,
    mem::{self, MaybeUninit},
    ptr, slice,
};
use openiec61850_mms::server::{CallerMmsLcbDestinationConfig, CallerMmsLcbMetadata};
const MAGIC: u64 = 0x6185_0a00_16cc_0002;
pub(in crate::arena_server::model) unsafe fn read_state<'a>(
    arena: *mut c_void,
    length: usize,
) -> Option<&'a StateData> {
    if length < mem::size_of::<StateData>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &*arena.cast::<StateData>() };
    (s.length == length).then_some(s)
}
pub(in crate::arena_server::model) unsafe fn state<'a>(
    arena: *mut c_void,
    length: usize,
) -> Option<&'a mut StateData> {
    unsafe { read_state(arena, length) }?;
    Some(unsafe { &mut *arena.cast::<StateData>() })
}
unsafe fn build(
    arena: *mut c_void,
    length: usize,
    count: usize,
    initialize: bool,
) -> Option<(OpenIec61850ArenaReportOutboxLayout, Option<StateData>)> {
    if !(1..=64).contains(&count) {
        return None;
    }
    let mut r = Regions::new::<StateData>();
    let entries = r.reserve::<Option<Stored>>(count)?;
    let destinations = r.reserve::<MaybeUninit<Destination<'static>>>(count)?;
    let regions = r.reserve::<Region>(5 + 2 * count)?;
    let layout = r.layout();
    if !initialize {
        return Some((layout, None));
    }
    let entries = unsafe { arena.byte_add(entries).cast::<Option<Stored>>() };
    let destinations = unsafe {
        arena
            .byte_add(destinations)
            .cast::<MaybeUninit<Destination<'static>>>()
    };
    let regions = unsafe { arena.byte_add(regions).cast::<Region>() };
    for i in 0..count {
        unsafe {
            entries.add(i).write(None);
            destinations.add(i).write(MaybeUninit::uninit());
        }
    }
    for i in 0..5 + 2 * count {
        unsafe {
            regions.add(i).write((ptr::null_mut(), 0));
        }
    }
    Some((
        layout,
        Some(StateData {
            magic: MAGIC,
            length,
            count,
            selected: 0,
            source_namespace: 0,
            entries: unsafe { slice::from_raw_parts_mut(entries, count) },
            destinations: unsafe { slice::from_raw_parts_mut(destinations, count) },
            regions: unsafe { slice::from_raw_parts_mut(regions, 5 + 2 * count) },
        }),
    ))
}
/// Query fixed catalog storage for 1..=64 owned configurations and transient resolution slots.
/// # Safety
/// Aligned writable output, preserved on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_layout(
    count: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    let Some((layout, _)) = (unsafe { build(ptr::null_mut(), 0, count, false) }) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(layout);
    }
    0
}
/// Copy engineering text and initial selection; duplicate pairs and invalid profiles refuse.
/// Actual history/store/projection matching is checked again for every catalog dispatch.
/// # Safety
/// Queried aligned exclusive stable region with zero eight-byte header; readable aligned inputs
/// and their text spans are external to the complete region. No concurrent views or reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_init(
    arena: *mut c_void,
    length: usize,
    entries: *const OpenIec61850ArenaLcbDestinationConfig,
    count: usize,
    selected: usize,
) -> i32 {
    unsafe { initialize(arena, length, entries, count, selected, count) }
}
unsafe fn initialize(
    arena: *mut c_void,
    length: usize,
    entries: *const OpenIec61850ArenaLcbDestinationConfig,
    count: usize,
    selected: usize,
    capacity: usize,
) -> i32 {
    let Some((layout, _)) = (unsafe { build(ptr::null_mut(), 0, capacity, false) }) else {
        return ARGUMENT;
    };
    let regions = [(arena, length)];
    if length < layout.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(layout.alignment)
        || count == 0
        || count > capacity
        || selected >= count
        || !snapshots::array(&regions, entries, count)
    {
        return ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let entries = unsafe { slice::from_raw_parts(entries, count) };
    let Some((_, Some(mut value))) = (unsafe { build(arena, length, capacity, true) }) else {
        return ARGUMENT;
    };
    for (i, input) in entries.iter().enumerate() {
        let Some(stored) = convert(&regions, *input) else {
            return ARGUMENT;
        };
        let Ok(current) = stored.config.references() else {
            return ARGUMENT;
        };
        if value.entries[..i]
            .iter()
            .flatten()
            .any(|other| other.config.references().ok() == Some(current))
        {
            return ARGUMENT;
        }
        value.entries[i] = Some(stored);
    }
    value.selected = selected;
    value.count = count;
    unsafe {
        arena.cast::<StateData>().write(value);
    }
    0
}
/// Query original catalog storage with reserved future capacity, 1..64.
/// # Safety
/// Writable aligned output, preserved on refusal.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_capacity_layout(
    capacity: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    unsafe { openiec61850_arena_lcb_catalog_layout(capacity, out) }
}
/// Copy an initial nonempty catalog into original storage with explicit future capacity.
/// Both active count and capacity are at most 64; selected must address an active entry.
/// # Safety
/// Queried aligned exclusive stable zero-header arena and valid complete external inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_capacity_init(
    arena: *mut c_void,
    length: usize,
    capacity: usize,
    entries: *const OpenIec61850ArenaLcbDestinationConfig,
    count: usize,
    selected: usize,
) -> i32 {
    unsafe { initialize(arena, length, entries, count, selected, capacity) }
}
/// Copied current catalog dimensions and selection; no borrowed pointers or serialized state.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaLcbCatalogState {
    /// Current nonempty active entry count.
    pub count: usize,
    /// Original reserved entry capacity; never changes in place.
    pub capacity: usize,
    /// Current selected active position.
    pub selected: usize,
}
/// Read original catalog dimensions without changing engineering or histories.
/// # Safety
/// Original initialized live arena and writable aligned output outside the complete owner.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_state(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaLcbCatalogState,
) -> i32 {
    if !snapshots::array(&[(arena, length)], out, 1) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { read_state(arena, length) }) else {
        return STATE;
    };
    unsafe {
        out.write(OpenIec61850ArenaLcbCatalogState {
            count: s.count,
            capacity: s.entries.len(),
            selected: s.selected,
        });
    }
    0
}
pub(in crate::arena_server::model) fn convert(
    regions: &[Region],
    input: OpenIec61850ArenaLcbDestinationConfig,
) -> Option<Stored> {
    let c = input.metadata;
    if input.members > 1024
        || c.includes_date > 1
        || c.permissions & !3 != 0
        || (c.maximum_entry_id == 0 && (c.includes_date != 0 || c.permissions != 0))
    {
        return None;
    }
    let profile = (c.maximum_entry_id != 0).then_some(CallerMmsLcbMetadata {
        maximum_entry_id: c.maximum_entry_id,
        includes_date: c.includes_date != 0,
    });
    Some(Stored {
        config: CallerMmsLcbDestinationConfig::new(
            candidates::text(regions, input.data_set)?,
            candidates::text(regions, input.log_reference)?,
            input.members,
            profile,
        )
        .ok()?,
        permissions: c.permissions,
    })
}
/// Read the committed producer/catalog position; failure preserves output.
/// # Safety
/// Original idle exclusive region; writable aligned output outside the complete extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_selected(
    arena: *mut c_void,
    length: usize,
    out: *mut usize,
) -> i32 {
    if !snapshots::array(&[(arena, length)], out, 1) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    unsafe {
        out.write(s.selected);
    }
    0
}
/// End idle catalog storage without changing the original control or any history.
/// # Safety
/// Original exclusive initialized region with no active dispatch or borrowed views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_catalog_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    s.magic = 0;
    for entry in s.entries.iter_mut() {
        *entry = None;
    }
    s.regions.fill((ptr::null_mut(), 0));
    unsafe {
        ptr::drop_in_place(s);
    }
    0
}
