//! One checked reservation order for native layout/init; no external owners retained idle.
use super::{
    ARGUMENT, CallerMmsLcbDestinationConfig, CallerMmsLcbReconfigurationSlot, CallerMmsLogCommand,
    CallerNamedListIdentity, CallerNamedListUpdate, CallerNamedListUpdateSlot, MaybeUninit, Native,
    OpenIec61850ArenaReconfigurationConfig as Config, OpenIec61850ArenaReportOutboxLayout, Region,
    Regions, STATE, StateData, Target, c_void, lcb, mem, ptr, slice, snapshots,
};
const MAGIC: u64 = 0x6185_0a00_3ecf_0003;
pub(super) const EMPTY_ID: CallerNamedListIdentity = CallerNamedListIdentity {
    namespace: 0,
    slot: 0,
    generation: 0,
};
fn valid(c: Config) -> bool {
    (1..=64).contains(&c.maximum_updates)
        && (1..=64).contains(&c.maximum_controls)
        && (1..=4096).contains(&c.maximum_catalog_entries)
        && (1..=1_048_576).contains(&c.maximum_definition_bytes)
        && (1..=64).contains(&c.maximum_commands)
}
#[allow(
    clippy::too_many_lines,
    reason = "One ordered reservation sequence defines layout and initialization for every fixed staging array"
)]
unsafe fn build(
    arena: *mut c_void,
    length: usize,
    c: Config,
    init: bool,
) -> Option<(OpenIec61850ArenaReportOutboxLayout, Option<StateData>)> {
    if !valid(c) {
        return None;
    }
    let mut r = Regions::new::<StateData>();
    let (update_count, control_count, entry_count) = (
        c.maximum_updates,
        c.maximum_controls,
        c.maximum_catalog_entries,
    );
    // Base: model/workspace/report outputs plus four source-family regions, or the
    // legacy maximum transport/source table. Mutable owners: 3 LCB + 2 RCB per slot.
    let regions_count =
        (4 + control_count).max(7) + 5 * control_count + 2 * entry_count + update_count;
    macro_rules! place {
        ($ty:ty, $count:expr, $make:expr) => {{
            let count = $count;
            let offset = r.reserve::<$ty>(count)?;
            let pointer = if init {
                unsafe { arena.byte_add(offset).cast::<$ty>() }
            } else {
                ptr::null_mut()
            };
            if init {
                for index in 0..count {
                    let value = ($make)(index);
                    unsafe {
                        pointer.add(index).write(value);
                    }
                }
            }
            if init {
                unsafe { slice::from_raw_parts_mut(pointer, count) }
            } else {
                &mut []
            }
        }};
    }
    let regions = place!(Region, regions_count, |_| (ptr::null_mut(), 0));
    let kinds = place!(u8, regions_count, |_| 0);
    let updates = place!(
        MaybeUninit<CallerNamedListUpdate<'static>>,
        update_count,
        |_| { MaybeUninit::uninit() }
    );
    let bytes = place!(u8, update_count * c.maximum_definition_bytes, |_| 0);
    let raw = bytes.as_mut_ptr();
    let staging = place!(CallerNamedListUpdateSlot<'static>, update_count, |index| {
        CallerNamedListUpdateSlot::new(unsafe {
            slice::from_raw_parts_mut(
                raw.add(index * c.maximum_definition_bytes),
                c.maximum_definition_bytes,
            )
        })
    });
    let definitions = place!(Option<CallerNamedListIdentity>, update_count, |_| None);
    let targets = place!(MaybeUninit<Target<'static>>, control_count, |_| {
        MaybeUninit::uninit()
    });
    let native = place!(MaybeUninit<Native<'static>>, control_count, |_| {
        MaybeUninit::uninit()
    });
    let candidates = place!(CallerMmsLcbReconfigurationSlot, control_count, |_| {
        CallerMmsLcbReconfigurationSlot::default()
    });
    let old = place!(Option<CallerMmsLcbDestinationConfig>, control_count, |_| {
        None
    });
    let proposed = place!(Option<CallerMmsLcbDestinationConfig>, control_count, |_| {
        None
    });
    let identities = place!(CallerNamedListIdentity, control_count, |_| EMPTY_ID);
    let commands = place!(
        CallerMmsLogCommand,
        control_count * c.maximum_commands,
        |_| { CallerMmsLogCommand::Enable(false) }
    );
    let entries = place!(Option<lcb::catalog::Stored>, entry_count, |_| None);
    let report_targets = place!(
        MaybeUninit<super::reports::Target<'static>>,
        control_count,
        |_| MaybeUninit::uninit()
    );
    let report_owners = place!(
        MaybeUninit<super::reports::Owner<'static>>,
        control_count,
        |_| MaybeUninit::uninit()
    );
    let report_candidates = place!(
        openiec61850_mms::server::CallerMmsRcbReconfigurationSlot,
        control_count,
        |_| openiec61850_mms::server::CallerMmsRcbReconfigurationSlot::default()
    );
    let report_replacements = place!(
        Option<openiec61850_mms::server::CallerMmsReportChangeBuffer<'static, 'static, 'static>>,
        control_count,
        |_| None
    );
    let report_references = place!(Option<&'static str>, entry_count, |_| None);
    let report_identities = place!(CallerNamedListIdentity, control_count, |_| EMPTY_ID);
    let report_commands = place!(
        openiec61850_mms::server::CallerMmsReportCommand,
        control_count * c.maximum_commands,
        |_| openiec61850_mms::server::CallerMmsReportCommand::Enable(false)
    );
    let layout = r.layout();
    Some((
        layout,
        init.then_some(StateData {
            magic: MAGIC,
            length,
            config: c,
            regions,
            kinds,
            updates,
            staging,
            definitions,
            targets,
            native,
            candidates,
            old,
            proposed,
            identities,
            commands,
            entries,
            reports: super::reports::Memory {
                targets: report_targets,
                owners: report_owners,
                candidates: report_candidates,
                replacements: report_replacements,
                references: report_references,
                identities: report_identities,
                commands: report_commands,
            },
        }),
    ))
}
pub(super) unsafe fn read<'a>(arena: *mut c_void, length: usize) -> Option<&'a StateData> {
    if length < mem::size_of::<StateData>()
        || !crate::valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let state = unsafe { &*arena.cast::<StateData>() };
    (state.length == length).then_some(state)
}
pub(super) unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut StateData> {
    unsafe { read(arena, length) }?;
    Some(unsafe { &mut *arena.cast::<StateData>() })
}
impl StateData {
    pub(super) fn clear(&mut self) {
        self.regions.fill((ptr::null_mut(), 0));
        self.kinds.fill(0);
        self.old.fill(None);
        self.proposed.fill(None);
        self.entries.fill(None);
        self.definitions.fill(None);
        self.identities.fill(EMPTY_ID);
        self.commands.fill(CallerMmsLogCommand::Enable(false));
        self.reports.clear();
    }
}
/// Query complete fixed staging capacity for administrative definition/catalog/LCB admission.
/// # Safety
/// Writable aligned output, preserved on refusal.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_layout(
    config: super::OpenIec61850ArenaReconfigurationConfig,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    let Some((layout, _)) = (unsafe { build(ptr::null_mut(), 0, config, false) }) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(layout);
    }
    0
}
/// Initialize one zero-header queried exclusive workspace; no allocator, I/O or owner changes.
/// # Safety
/// Aligned writable complete queried extent, stable until deinit. No alias/live views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_init(
    arena: *mut c_void,
    length: usize,
    config: super::OpenIec61850ArenaReconfigurationConfig,
) -> i32 {
    let Some((layout, _)) = (unsafe { build(ptr::null_mut(), 0, config, false) }) else {
        return ARGUMENT;
    };
    if length < layout.bytes
        || !crate::valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(layout.alignment)
    {
        return ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let Some((_, Some(value))) = (unsafe { build(arena, length, config, true) }) else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<StateData>().write(value);
    }
    0
}
/// End idle staging without freeing caller bytes or changing any model/control/history.
/// # Safety
/// Exact original exclusive initialized extent, no active calls/views; serialize with commit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    s.clear();
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(s);
    }
    0
}
