//! Bounded caller-region arrays of original LCB, journal and RCB owners.
use super::{buffered, journal, lcb};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OpenIec61850ArenaEventStream, OpenIec61850ArenaJournalBinding, OpenIec61850ArenaLcbEndpoint,
    OpenIec61850ArenaReportOutboxLayout,
    arena_server::reports::outbox::{Regions, snapshots},
    valid_byte_range,
};
use core::{
    ffi::c_void,
    mem::{self, MaybeUninit},
    ptr, slice,
};
use openiec61850_mms::{
    journal::{CallerJournalAppendState, CallerJournalPreparedBatch},
    server::{
        CallerMmsLcbGroupTarget, CallerMmsLcbReadTarget, CallerMmsLcbService, CallerMmsLogControl,
        CallerMmsLogJournalDestination, CallerMmsPreparedLogControl, CallerMmsRoutedLogEventTarget,
        CallerMmsWriteBuffer,
    },
    variable_access::{ObjectName, WriteResult},
};
mod catalogs;
mod frame;
mod ied;
pub use ied::*;
pub(in crate::arena_server) use ied::{check_ied_logs, check_setting_logs, with_ied_logs};
mod routing;
pub use catalogs::*;
pub use frame::openiec61850_arena_server_dispatch_lcb_group_model;
pub(in crate::arena_server::model) use frame::{with_frame, with_publication};
type Region = (*mut c_void, usize);
pub(in crate::arena_server) type Endpoint<'a> =
    CallerMmsLcbService<'a, 'static, 'static, 'static, 'a, 'a, lcb::dispatch::Permissions>;
type Log<'a> = CallerMmsRoutedLogEventTarget<'a, 'static, 'static, 'static>;
type Destination<'a> = CallerMmsLogJournalDestination<'a, 'static, 'static, 'static>;
type Batch<'a> = CallerJournalPreparedBatch<'a, 'a, 'static, 'static, 'static>;
const MAGIC: u64 = 0x6185_0a00_16c6_0004;

/// Explicit independent capacities for the native multi-LCB frame.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbGroupConfig {
    /// Distinct controls/journals, 1..=64.
    pub maximum_controls: usize,
    /// Distinct report streams, 0..=64.
    pub maximum_streams: usize,
    /// Original Read/Write/definition members, 1..=64; also bounds endpoint count.
    pub maximum_batch: usize,
    /// Model rows for merged directory scratch, 0..=1024.
    pub maximum_model_rows: usize,
    /// Complete Data/type scratch bytes per result/control, 256..=1048576.
    pub maximum_value_bytes: usize,
}
/// One original LCB and journal descriptor. Catalog groups deduplicate shared physical journals.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbJournal {
    /// Original LG workspace, control/event descriptors and independent permissions.
    pub endpoint: OpenIec61850ArenaLcbEndpoint,
    /// Exact LogRef destination with explicit record input and ReadJournal permission.
    pub journal: OpenIec61850ArenaJournalBinding,
}
/// Transient array inputs for one synchronous dispatch. No external pointer survives return.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbGroup {
    /// Initialized exclusive group workspace.
    pub arena: *mut c_void,
    /// Exact original group extent.
    pub length: usize,
    /// Immutable aligned endpoint/journal descriptors outside every complete owner region.
    pub endpoints: *const OpenIec61850ArenaLcbJournal,
    /// Nonzero distinct endpoint count, bounded by configuration.
    pub count: usize,
    /// Immutable aligned original RCB/event descriptors outside all complete regions.
    pub streams: *const OpenIec61850ArenaEventStream,
    /// Zero through maximum_streams; zero supports log-only process writes.
    pub stream_count: usize,
}
#[repr(C)]
struct StateData {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaLcbGroupConfig,
    maximum_destinations: usize,
    maximum_foreign_regions: usize,
    catalogs: &'static mut [MaybeUninit<lcb::catalog::Runtime<'static>>],
    prepared: &'static mut [MaybeUninit<lcb::catalog::Prepared<'static>>],
    selected: &'static mut [MaybeUninit<OpenIec61850ArenaLcbJournal>],
    owners: &'static mut [MaybeUninit<frame::Owner>],
    pools: &'static mut [MaybeUninit<frame::JournalPool>],
    destinations: &'static mut [MaybeUninit<Destination<'static>>],
    batches: &'static mut [Option<Batch<'static>>],
    journal_pending: &'static mut [Option<CallerJournalAppendState>],
    tags: &'static mut [&'static [u8]],
    reports: &'static mut [MaybeUninit<buffered::Target<'static, 'static>>],
    services: &'static mut [MaybeUninit<Endpoint<'static>>],
    logs: &'static mut [MaybeUninit<Log<'static>>],
    pending: &'static mut [Option<CallerMmsPreparedLogControl<'static>>],
    regions: &'static mut [Region],
    region_kinds: &'static mut [u8],
    names: &'static mut [[[u8; 64]; 11]],
    name_refs: &'static mut [MaybeUninit<ObjectName<'static>>],
    directory: &'static mut [usize],
    visibility: &'static mut [bool],
    targets: &'static mut [CallerMmsLcbGroupTarget],
    candidates: &'static mut [CallerMmsLogControl],
    results: &'static mut [WriteResult],
    values: &'static mut [CallerMmsWriteBuffer<'static>],
}
fn valid(c: OpenIec61850ArenaLcbGroupConfig) -> bool {
    (1..=64).contains(&c.maximum_controls)
        && c.maximum_streams <= 64
        && (1..=64).contains(&c.maximum_batch)
        && c.maximum_controls <= c.maximum_batch
        && c.maximum_model_rows <= 1024
        && (256..=1_048_576).contains(&c.maximum_value_bytes)
}
// Layout and initialization use exactly the same ordered reservations.
#[allow(
    clippy::too_many_lines,
    reason = "One ordered reservation sequence serves both layout and initialization without divergent capacities"
)]
unsafe fn build(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaLcbGroupConfig,
    initialize: bool,
    maximum_destinations: usize,
) -> Option<(OpenIec61850ArenaReportOutboxLayout, Option<StateData>)> {
    unsafe { build_extended(arena, length, c, initialize, maximum_destinations, 1) }
}
#[allow(
    clippy::too_many_lines,
    reason = "One queried reservation sequence for plain/catalog/IED frames"
)]
unsafe fn build_extended(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaLcbGroupConfig,
    initialize: bool,
    maximum_destinations: usize,
    maximum_foreign_regions: usize,
) -> Option<(OpenIec61850ArenaReportOutboxLayout, Option<StateData>)> {
    if !valid(c)
        || !(1..=512).contains(&maximum_foreign_regions)
        || (maximum_destinations != 0
            && !(c.maximum_controls..=4096).contains(&maximum_destinations))
    {
        return None;
    }
    let mut r = Regions::new::<StateData>();
    macro_rules! reserve {
        ($ty:ty, $count:expr) => {{
            let count = $count;
            let offset = r.reserve::<$ty>(count)?;
            if initialize {
                unsafe { arena.byte_add(offset).cast::<$ty>() }
            } else {
                ptr::null_mut::<$ty>()
            }
        }};
    }
    let controls = c.maximum_controls;
    let catalog_controls = if maximum_destinations == 0 {
        0
    } else {
        controls
    };
    let catalogs = reserve!(
        MaybeUninit<lcb::catalog::Runtime<'static>>,
        catalog_controls
    );
    let prepared = reserve!(
        MaybeUninit<lcb::catalog::Prepared<'static>>,
        catalog_controls
    );
    let selected = reserve!(MaybeUninit<OpenIec61850ArenaLcbJournal>, catalog_controls);
    let owners = reserve!(MaybeUninit<frame::Owner>, controls);
    let pools = reserve!(MaybeUninit<frame::JournalPool>, controls);
    let destinations = reserve!(MaybeUninit<Destination<'static>>, controls);
    let batches = reserve!(Option<Batch<'static>>, controls);
    let journal_pending = reserve!(Option<CallerJournalAppendState>, controls);
    let tags = reserve!(&'static [u8], controls.checked_mul(c.maximum_batch)?);
    let reports = reserve!(
        MaybeUninit<buffered::Target<'static, 'static>>,
        c.maximum_streams
    );
    let services = reserve!(MaybeUninit<Endpoint<'static>>, controls);
    let logs = reserve!(MaybeUninit<Log<'static>>, controls);
    let pending = reserve!(Option<CallerMmsPreparedLogControl<'static>>, controls);
    // One extra protected callback context for local coordinated activation.
    let region_count = 3
        + maximum_foreign_regions
        + c.maximum_streams * 2
        + if maximum_destinations == 0 {
            controls * 4
        } else {
            controls * 3 + maximum_destinations * 2
        };
    let regions = reserve!(Region, region_count);
    let region_kinds = reserve!(u8, region_count);
    let names = reserve!([[u8; 64]; 11], controls);
    let name_refs = reserve!(MaybeUninit<ObjectName<'static>>, controls * 11);
    let directory = reserve!(usize, c.maximum_model_rows + controls * 11);
    let visibility = reserve!(bool, controls);
    let targets = reserve!(CallerMmsLcbGroupTarget, c.maximum_batch);
    let candidates = reserve!(CallerMmsLogControl, controls);
    let results = reserve!(WriteResult, c.maximum_batch);
    let value_count = c.maximum_batch.max(controls);
    let values = reserve!(CallerMmsWriteBuffer<'static>, value_count);
    let value_bytes = reserve!(u8, value_count.checked_mul(c.maximum_value_bytes)?);
    let layout = r.layout();
    if !initialize {
        return Some((layout, None));
    }
    if length < layout.bytes {
        return None;
    }
    // SAFETY: all reservations fit the checked stable extent and are mutually disjoint.
    unsafe {
        for i in 0..catalog_controls {
            catalogs.add(i).write(MaybeUninit::uninit());
            prepared.add(i).write(MaybeUninit::uninit());
            selected.add(i).write(MaybeUninit::uninit());
        }
        for i in 0..controls {
            owners.add(i).write(MaybeUninit::uninit());
            pools.add(i).write(MaybeUninit::uninit());
            destinations.add(i).write(MaybeUninit::uninit());
            batches.add(i).write(None);
            journal_pending.add(i).write(None);
            services.add(i).write(MaybeUninit::uninit());
            logs.add(i).write(MaybeUninit::uninit());
            pending.add(i).write(None);
            names.add(i).write([[0; 64]; 11]);
            visibility.add(i).write(false);
            candidates.add(i).write(CallerMmsLogControl::new(
                0,
                openiec61850_mms::caller_ied::rcb::TriggerOptions::default(),
            ));
        }
        for i in 0..c.maximum_streams {
            reports.add(i).write(MaybeUninit::uninit());
        }
        for i in 0..controls * 11 {
            name_refs.add(i).write(MaybeUninit::uninit());
        }
        for i in 0..region_count {
            regions.add(i).write((ptr::null_mut(), 0));
            region_kinds.add(i).write(0);
        }
        for i in 0..controls * c.maximum_batch {
            tags.add(i).write(&[]);
        }
        for i in 0..c.maximum_model_rows + controls * 11 {
            directory.add(i).write(0);
        }
        for i in 0..c.maximum_batch {
            targets.add(i).write(CallerMmsLcbGroupTarget {
                endpoint: 0,
                target: CallerMmsLcbReadTarget::Control,
            });
            results.add(i).write(WriteResult::Success);
        }
        for i in 0..value_count {
            values
                .add(i)
                .write(CallerMmsWriteBuffer::new(slice::from_raw_parts_mut(
                    value_bytes.add(i * c.maximum_value_bytes),
                    c.maximum_value_bytes,
                )));
        }
        Some((
            layout,
            Some(StateData {
                magic: MAGIC,
                length,
                config: c,
                maximum_destinations,
                maximum_foreign_regions,
                catalogs: slice::from_raw_parts_mut(catalogs, catalog_controls),
                prepared: slice::from_raw_parts_mut(prepared, catalog_controls),
                selected: slice::from_raw_parts_mut(selected, catalog_controls),
                owners: slice::from_raw_parts_mut(owners, controls),
                pools: slice::from_raw_parts_mut(pools, controls),
                destinations: slice::from_raw_parts_mut(destinations, controls),
                batches: slice::from_raw_parts_mut(batches, controls),
                journal_pending: slice::from_raw_parts_mut(journal_pending, controls),
                tags: slice::from_raw_parts_mut(tags, controls * c.maximum_batch),
                reports: slice::from_raw_parts_mut(reports, c.maximum_streams),
                services: slice::from_raw_parts_mut(services, controls),
                logs: slice::from_raw_parts_mut(logs, controls),
                pending: slice::from_raw_parts_mut(pending, controls),
                regions: slice::from_raw_parts_mut(regions, region_count),
                region_kinds: slice::from_raw_parts_mut(region_kinds, region_count),
                names: slice::from_raw_parts_mut(names, controls),
                name_refs: slice::from_raw_parts_mut(name_refs, controls * 11),
                directory: slice::from_raw_parts_mut(
                    directory,
                    c.maximum_model_rows + controls * 11,
                ),
                targets: slice::from_raw_parts_mut(targets, c.maximum_batch),
                visibility: slice::from_raw_parts_mut(visibility, controls),
                candidates: slice::from_raw_parts_mut(candidates, controls),
                results: slice::from_raw_parts_mut(results, c.maximum_batch),
                values: slice::from_raw_parts_mut(values, value_count),
            }),
        ))
    }
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut StateData> {
    if length < mem::size_of::<StateData>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *arena.cast::<StateData>() };
    (s.length == length).then_some(s)
}
/// Query build-specific group storage. No allocation, I/O or output mutation on refusal.
/// # Safety
/// Writable aligned output layout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_group_layout(
    c: OpenIec61850ArenaLcbGroupConfig,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    let Some((layout, _)) = (unsafe { build(ptr::null_mut(), 0, c, false, 0) }) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(layout);
    }
    0
}
/// Initialize reusable group scratch. Query for the exact binary; private layouts are not persistent.
/// # Safety
/// Queried aligned exclusive stable region with zero eight-byte header, no concurrent views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_group_init(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaLcbGroupConfig,
) -> i32 {
    let Some((layout, _)) = (unsafe { build(ptr::null_mut(), 0, c, false, 0) }) else {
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
    let Some((_, Some(value))) = (unsafe { build(arena, length, c, true, 0) }) else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<StateData>().write(value);
    }
    0
}
/// End idle group scratch without freeing bytes or modifying original model/RCB/LCB/history owners.
/// # Safety
/// Original initialized exclusive region, no active dispatch, callback or retained views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_group_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(s);
    }
    0
}
/// A scoped initialized prefix over reusable arena slots. Drop releases all borrowed owners.
pub(super) struct Slots<'a, T> {
    slots: &'a mut [MaybeUninit<T>],
    count: usize,
}
impl<'a, T> Slots<'a, T> {
    pub(super) fn new(slots: &'a mut [MaybeUninit<T>]) -> Self {
        Self { slots, count: 0 }
    }
    pub(super) fn push(&mut self, value: T) {
        self.slots[self.count].write(value);
        self.count += 1;
    }
    pub(super) fn as_mut(&mut self) -> &mut [T] {
        unsafe { slice::from_raw_parts_mut(self.slots.as_mut_ptr().cast(), self.count) }
    }
    /// # Safety
    /// Initialize only the yielded disjoint slots, increasing the prefix after each successful
    /// write. All views must end before this guard drops; no uninitialized slot may be counted.
    pub(super) unsafe fn initializing(&mut self) -> (&mut [MaybeUninit<T>], &mut usize) {
        (self.slots, &mut self.count)
    }
}
impl<T> Drop for Slots<'_, T> {
    fn drop(&mut self) {
        for slot in &mut self.slots[..self.count] {
            unsafe {
                slot.assume_init_drop();
            }
            *slot = MaybeUninit::uninit();
        }
    }
}
