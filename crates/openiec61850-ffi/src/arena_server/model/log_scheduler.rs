//! Caller-owned bounded fair polling; delegates publication to the original single LCB engine.
use super::{OpenIec61850ArenaLogSnapshot, journal, schedule_regions::append};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OpenIec61850ArenaReportOutboxLayout,
    arena_server::{log_control, reports::outbox::snapshots},
    valid_byte_range,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::server::CallerMmsLogScheduler;
type Region = (*mut c_void, usize);
const MAGIC: u64 = 0x6185_0a00_1c5c_0001;
const REGIONS: usize = 2 + 3 * 64;
#[repr(C)]
struct StateData {
    magic: u64,
    length: usize,
    maximum: usize,
    scheduler: CallerMmsLogScheduler,
    regions: [Region; REGIONS],
    kinds: [u8; REGIONS],
}
/// One original periodic LCB and transient complete dataset/journal inputs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLogSnapshotTarget {
    /// Original initialized control region, occurring once per group.
    pub control: *mut c_void,
    /// Exact original extent.
    pub control_length: usize,
    /// Original snapshot workspace, destination and per-attempt metadata.
    pub snapshot: OpenIec61850ArenaLogSnapshot,
}
/// One fair poll result; idle uses selected=0,index=0.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaLogPollResult {
    /// Zero for idle, one after one successful original snapshot publication.
    pub selected: u32,
    /// Position in the supplied target array, valid when selected is one.
    pub index: usize,
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut StateData> {
    if length < mem::size_of::<StateData>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let state = unsafe { &mut *arena.cast::<StateData>() };
    (state.length == length).then_some(state)
}
/// Query fixed storage for at most 64 controls; no external pointer is retained between polls.
/// # Safety
/// Aligned writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_scheduler_layout(
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    unsafe {
        out.write(OpenIec61850ArenaReportOutboxLayout {
            bytes: mem::size_of::<StateData>(),
            alignment: mem::align_of::<StateData>(),
        });
    }
    0
}
/// Initialize a fair cursor with a 1..=64 producer bound. Regroup only while quiescent, then
/// reinitialize a deinitialized scheduler; input positions keep their meaning across live polls.
/// # Safety
/// Exclusive writable aligned region, no live initialization or retained views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_scheduler_init(
    arena: *mut c_void,
    length: usize,
    maximum_controls: usize,
) -> i32 {
    let Ok(scheduler) = CallerMmsLogScheduler::new(maximum_controls) else {
        return ARGUMENT;
    };
    if length < mem::size_of::<StateData>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
    {
        return ARGUMENT;
    }
    unsafe {
        arena.cast::<StateData>().write(StateData {
            magic: MAGIC,
            length,
            maximum: maximum_controls,
            scheduler,
            regions: [(ptr::null_mut(), 0); REGIONS],
            kinds: [0; REGIONS],
        });
    }
    0
}
/// Invalidate the cursor without touching any original model/control/workspace/journal.
/// # Safety
/// Original exclusive live scheduler region; no concurrent polling.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_scheduler_deinit(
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
unsafe fn validate(
    regions: &[Region],
    targets: &[OpenIec61850ArenaLogSnapshotTarget],
) -> Result<(), i32> {
    for target in targets {
        unsafe { log_control::read_control(target.control, target.control_length) }?;
        let input = target.snapshot;
        let j = input.journal;
        let store = unsafe { journal::read_state(j.arena, j.length) }.ok_or(STATE)?;
        if j.record.present != 1 || !journal::valid_record(regions, store.config, j.record) {
            return Err(ARGUMENT);
        }
        // Validate external spans against every complete region, including unselected owners.
        unsafe {
            snapshots::with_log_members(
                regions,
                input.arena,
                input.length,
                input.members,
                input.count,
                |_, _, _| (),
            )
        }?;
    }
    Ok(())
}
/// Publish at most one due periodic snapshot through the original model/LCB/journal engine.
/// Shared journals and snapshot workspaces occur once physically; controls remain distinct.
/// All complete regions and descriptor spans are checked before selecting work. Unknown/overlap/
/// clock/header inputs preserve fairness. A selected publication refusal preserves output and
/// original history/control time/counter/deadline but yields its fair turn. Failed timestamps
/// are not consumed. Success observes scheduler time even when idle. No allocation or driver I/O.
/// This trusted local API requires external process authorization and dataset provenance.
/// # Safety
/// Every supplied complete region is live, exclusive, stable and disjoint, except identical
/// journal/workspace extents of the same kind. All arrays/spans and writable output are aligned,
/// external to every complete region and stable. Serialized calls; no concurrent application
/// views, reentry or live regrouping. Keep target positions stable while the scheduler is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_scheduler_poll(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    targets: *const OpenIec61850ArenaLogSnapshotTarget,
    count: usize,
    out: *mut OpenIec61850ArenaLogPollResult,
) -> i32 {
    let base = [(arena, length), (model, model_length)];
    if !snapshots::regions_valid(&base) || !snapshots::array(&base, targets, count) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if count > s.maximum {
        return ARGUMENT;
    }
    let targets = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(targets, count) }
    };
    s.regions[..2].copy_from_slice(&base);
    let result = (|| {
        let mut used = 2;
        for t in targets {
            append(
                &mut s.regions,
                &mut s.kinds,
                &mut used,
                (t.control, t.control_length),
                1,
            )?;
            append(
                &mut s.regions,
                &mut s.kinds,
                &mut used,
                (t.snapshot.arena, t.snapshot.length),
                2,
            )?;
            append(
                &mut s.regions,
                &mut s.kinds,
                &mut used,
                (t.snapshot.journal.arena, t.snapshot.journal.length),
                3,
            )?;
        }
        let regions = &s.regions[..used];
        if !snapshots::regions_valid(regions)
            || !snapshots::array(regions, targets.as_ptr(), count)
            || !snapshots::array(regions, out, 1)
        {
            return Err(ARGUMENT);
        }
        if (unsafe { super::model_state(model, model_length) }).is_none() {
            return Err(STATE);
        }
        unsafe { validate(regions, targets) }?;
        let mut controls = [None; 64];
        for (index, target) in targets.iter().enumerate() {
            controls[index] =
                Some(unsafe { log_control::read_control(target.control, target.control_length) }?);
        }
        let turn = s
            .scheduler
            .prepare_next(now, controls[..count].iter().flatten().copied())
            .map_err(|_| STATE)?;
        // Release every shared original-control view before the selected exclusive publication.
        controls.fill(None);
        let index = turn.index();
        if let Some(index) = index {
            let target = targets[index];
            let mut committed = 0;
            let status = unsafe {
                super::log_snapshot::openiec61850_arena_log_control_poll_snapshot(
                    model,
                    model_length,
                    target.control,
                    target.control_length,
                    now,
                    target.snapshot,
                    &raw mut committed,
                )
            };
            if status != 0 {
                return Err(status);
            }
            debug_assert_eq!(committed, 1);
        }
        turn.commit();
        Ok(OpenIec61850ArenaLogPollResult {
            selected: u32::from(index.is_some()),
            index: index.unwrap_or(0),
        })
    })();
    s.regions.fill((ptr::null_mut(), 0));
    s.kinds.fill(0);
    match result {
        Ok(value) => {
            unsafe {
                out.write(value);
            }
            0
        }
        Err(status) => status,
    }
}
