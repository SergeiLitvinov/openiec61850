//! Bounded native grouped history delivery using the same Rust fairness and admission engines.
use super::{
    ARGUMENT, OpenIec61850ArenaBrcbHistoryRef, STATE, c_void, mem, output, ptr, ranges_overlap,
    slice, state as history_state, valid_byte_range,
};
use crate::arena_server::reports::outbox::Regions;
use crate::{
    OpenIec61850ArenaBrcbDelivery, OpenIec61850ArenaBrcbHistoryLayout,
    OpenIec61850ArenaServerRcbAssociation, openiec61850_arena_server_queue_brcb_history,
};
use core::mem::MaybeUninit;
use openiec61850_mms::{
    caller_ied::rcb::ReportOptions,
    server::{CallerBrcbDeliveryScheduler, CallerBrcbDeliverySource},
};
const MAGIC: u64 = 0x6185_0a00_b2c5_0001;
type Source = CallerBrcbDeliverySource<'static, 'static, 'static>;
/// Explicit original retained history, destination server and trusted association/configuration.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbDestination {
    /// Original history; disabled/disconnected/empty histories are skipped.
    pub history: OpenIec61850ArenaBrcbHistoryRef,
    /// Original live destination server; may be shared exactly by several different histories.
    pub server: *mut c_void,
    /// Exact initialized server extent.
    pub server_length: usize,
    /// Exact enabled history owner/generation; never inferred from server pointer.
    pub association: OpenIec61850ArenaServerRcbAssociation,
    /// Effective OptFlds, high octet first; use original RCB readback.
    pub options: u16,
}
/// One fair attempt; only kind=1 consumes an original delivery receipt.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBrcbSchedule {
    /// 0 idle, 1 segment admitted, 2 selected destination refused and retains its work.
    pub kind: u32,
    /// Original stable destination index; zero for idle.
    pub stream: usize,
    /// Selected lower admission status for kind=2; zero otherwise.
    pub status: i32,
    /// Copied original admitted segment observation for kind=1; zero otherwise.
    pub delivery: OpenIec61850ArenaBrcbDelivery,
}
#[repr(C)]
struct SchedulerState {
    magic: u64,
    length: usize,
    maximum: usize,
    scheduler: CallerBrcbDeliveryScheduler,
    workspace: *mut MaybeUninit<Source>,
}
fn layout(maximum: usize) -> Option<(OpenIec61850ArenaBrcbHistoryLayout, usize)> {
    if !(1..=64).contains(&maximum) {
        return None;
    }
    let mut r = Regions::new::<SchedulerState>();
    let offset = r.reserve::<MaybeUninit<Source>>(maximum)?;
    let result = r.layout();
    Some((
        OpenIec61850ArenaBrcbHistoryLayout {
            bytes: result.bytes,
            alignment: result.alignment,
        },
        offset,
    ))
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut SchedulerState> {
    if length < mem::size_of::<SchedulerState>()
        || !valid_byte_range(arena.cast(), length)
        || !arena
            .addr()
            .is_multiple_of(mem::align_of::<SchedulerState>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *arena.cast::<SchedulerState>() };
    (s.length == length).then_some(s)
}
struct Sources {
    pointer: *mut MaybeUninit<Source>,
    initialized: usize,
}
impl Sources {
    fn clear(&mut self) {
        for index in 0..self.initialized {
            unsafe {
                self.pointer.add(index).write(MaybeUninit::uninit());
            }
        }
        self.initialized = 0;
    }
}
impl Drop for Sources {
    fn drop(&mut self) {
        self.clear();
    }
}
/// Query fixed scheduling/workspace storage for 1..=64 stable destinations.
/// # Safety
/// Writable aligned output; failure preserves it. No allocation or I/O.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_scheduler_layout(
    maximum: usize,
    out: *mut OpenIec61850ArenaBrcbHistoryLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) {
        return ARGUMENT;
    }
    let Some((required, _)) = layout(maximum) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(required);
    }
    0
}
/// Initialize one fresh zero-header fixed scheduler; no destination pointer survives a turn.
/// # Safety
/// Exclusive aligned writable region with queried extent, stable until deinit; serialized calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_scheduler_init(
    arena: *mut c_void,
    length: usize,
    maximum: usize,
) -> i32 {
    let Some((required, offset)) = layout(maximum) else {
        return ARGUMENT;
    };
    if length < required.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(required.alignment)
    {
        return ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let Ok(scheduler) = CallerBrcbDeliveryScheduler::new(maximum) else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<SchedulerState>().write(SchedulerState {
            magic: MAGIC,
            length,
            maximum,
            scheduler,
            workspace: arena.byte_add(offset).cast(),
        });
    }
    0
}
/// Select/admit at most one original retained segment across stable destinations. All complete
/// regions, aliases, options and live owners/clocks are checked before fairness changes. Disabled
/// or disconnected histories are skipped. Selected lower refusal preserves its cursor but yields
/// fairness to the next destination; it writes kind=2/status and returns that same nonzero status.
/// Other failures preserve output. Success/idle commits scheduler time. No I/O, callbacks, heap,
/// implicit purge, reconnect, authorization or source/destination inference occurs.
/// # Safety
/// Original exclusive stable scheduler/history/server regions. Histories are pairwise disjoint;
/// servers may coincide exactly but never partially overlap, and no server overlaps any history.
/// Readable aligned list and writable output outside every full region and each other. Keep list
/// ordering/routes stable; replace relocated history references explicitly, serialize all calls.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep complete region admission and transient alias cleanup in one synchronous scheduling boundary"
)]
pub unsafe extern "C" fn openiec61850_arena_brcb_scheduler_step(
    arena: *mut c_void,
    length: usize,
    now: u64,
    destinations: *const OpenIec61850ArenaBrcbDestination,
    count: usize,
    out: *mut OpenIec61850ArenaBrcbSchedule,
) -> i32 {
    if count > 64 || !output(arena, length, out) {
        return ARGUMENT;
    }
    let extent = count * mem::size_of::<OpenIec61850ArenaBrcbDestination>();
    if (count != 0
        && (!destinations.is_aligned() || !valid_byte_range(destinations.cast(), extent)))
        || ranges_overlap(arena.cast(), length, destinations.cast(), extent)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaBrcbSchedule>(),
            destinations.cast(),
            extent,
        )
    {
        return ARGUMENT;
    }
    let list = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(destinations, count) }
    };
    for (index, target) in list.iter().enumerate() {
        let h = target.history;
        if ReportOptions::from_wire(target.options.to_be_bytes()).is_err() {
            return ARGUMENT;
        }
        for (base, size) in [(h.arena, h.length), (target.server, target.server_length)] {
            if !valid_byte_range(base.cast(), size)
                || !output(base, size, out)
                || ranges_overlap(base.cast(), size, arena.cast(), length)
                || ranges_overlap(base.cast(), size, destinations.cast(), extent)
            {
                return ARGUMENT;
            }
        }
        for (other_index, other) in list.iter().enumerate() {
            if ranges_overlap(
                h.arena.cast(),
                h.length,
                other.server.cast(),
                other.server_length,
            ) || (other_index < index
                && ranges_overlap(
                    h.arena.cast(),
                    h.length,
                    other.history.arena.cast(),
                    other.history.length,
                ))
                || (other_index < index
                    && (target.server != other.server
                        || target.server_length != other.server_length)
                    && ranges_overlap(
                        target.server.cast(),
                        target.server_length,
                        other.server.cast(),
                        other.server_length,
                    ))
            {
                return ARGUMENT;
            }
        }
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if count > s.maximum {
        return ARGUMENT;
    }
    let mut sources = Sources {
        pointer: s.workspace,
        initialized: 0,
    };
    for target in list {
        if unsafe { super::super::state(target.server, target.server_length) }.is_none() {
            return STATE;
        }
        let Some(h) = (unsafe { history_state(target.history) }) else {
            return STATE;
        };
        unsafe {
            sources
                .pointer
                .add(sources.initialized)
                .write(MaybeUninit::new(CallerBrcbDeliverySource {
                    runtime: &h.runtime,
                    association: target.association.into(),
                }));
        }
        sources.initialized += 1;
    }
    let borrowed = unsafe { slice::from_raw_parts(sources.pointer.cast::<Source>(), count) };
    let Ok(selection) = s.scheduler.prepare_selection(now, borrowed) else {
        return STATE;
    };
    let index = selection.index();
    sources.clear(); // End every immutable source alias before original mutable delivery admission.
    let Some(index) = index else {
        selection.commit();
        unsafe {
            out.write(OpenIec61850ArenaBrcbSchedule::default());
        }
        return 0;
    };
    let target = list[index];
    let mut delivery = OpenIec61850ArenaBrcbDelivery::default();
    let status = unsafe {
        openiec61850_arena_server_queue_brcb_history(
            target.server,
            target.server_length,
            now,
            target.history,
            target.association,
            target.options,
            &raw mut delivery,
        )
    };
    let kind = if status == 0 {
        selection.commit();
        1
    } else {
        2
    };
    unsafe {
        out.write(OpenIec61850ArenaBrcbSchedule {
            kind,
            stream: index,
            status,
            delivery,
        });
    }
    status
}
/// Invalidate the original scheduler; no destination runtime or payload is changed.
/// # Safety
/// Original exclusive scheduler, no concurrent turn or callback reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_scheduler_deinit(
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
