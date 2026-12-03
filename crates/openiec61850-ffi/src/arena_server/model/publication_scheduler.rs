//! Native mixed original LCB/RCB polling over the common Rust fairness cursor.
use super::schedule_regions::Region;
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OpenIec61850ArenaLogSnapshot, OpenIec61850ArenaReportOutboxLayout,
    OpenIec61850ArenaServerRcbAssociation, OpenIec61850ArenaServerRcbSample,
    OpenIec61850ArenaSnapshotPublication, arena_server::reports::outbox::snapshots,
    valid_byte_range,
};
use core::{ffi::c_void, mem, ptr};
use openiec61850_mms::server::CallerMmsPublicationScheduler;
mod capture;
pub use capture::*;
mod dispatch;
pub use dispatch::*;
const MAGIC: u64 = 0x6185_0a00_9b5c_0002;
const REGIONS: usize = 2 + 4 * 64;
#[repr(C)]
struct StateData {
    magic: u64,
    length: usize,
    maximum: usize,
    scheduler: CallerMmsPublicationScheduler,
    regions: [Region; REGIONS],
    kinds: [u8; REGIONS],
}
/// One original native producer. Only the selected kind's publication descriptor is read.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaPublicationTarget {
    /// 1 periodic LCB, 2 original RCB BufTm/integrity/GI; other kinds refuse.
    pub kind: u32,
    /// Original initialized LCB or RCB control region, occurring once in the group.
    pub control: *mut c_void,
    /// Exact original complete extent.
    pub control_length: usize,
    /// Required exact association/generation for kind=2; ignored for local LCB work.
    pub owner: OpenIec61850ArenaServerRcbAssociation,
    /// Kind=1 original complete dataset/journal metadata, including per-attempt EntryID/time.
    pub log: OpenIec61850ArenaLogSnapshot,
    /// Kind=2 original projection workspace/outbox/plans; copied RCB engineering is authoritative.
    pub report: OpenIec61850ArenaSnapshotPublication,
}
/// One atomic local publication receipt; never a wire delivery acknowledgement.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaPublicationPollResult {
    /// 0 idle, 1 LCB entry, 2 RCB report batch.
    pub kind: u32,
    /// Stable input position when kind is nonzero; idle uses zero.
    pub index: usize,
    /// Kind=2 original sample cause/batch; zero for idle/LCB.
    pub report: OpenIec61850ArenaServerRcbSample,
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
/// Query fixed caller-owned mixed scheduling storage, bounded to at most 64 producers.
/// # Safety
/// Aligned writable output, preserved on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_publication_scheduler_layout(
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
/// Initialize bounded fair arbitration for 1..=64 original producers. No source pointers retained.
/// # Safety
/// Exclusive writable aligned region with no live initialization or application views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_publication_scheduler_init(
    arena: *mut c_void,
    length: usize,
    maximum_producers: usize,
) -> i32 {
    let Ok(scheduler) = CallerMmsPublicationScheduler::new(maximum_producers) else {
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
            maximum: maximum_producers,
            scheduler,
            regions: [(ptr::null_mut(), 0); REGIONS],
            kinds: [0; REGIONS],
        });
    }
    0
}
/// Invalidate only the scheduler; model, controls, histories, queued bytes and transport survive.
/// # Safety
/// Original exclusive live region, serialized with every publication/lifecycle call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_publication_scheduler_deinit(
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
