//! All-stream copied record preparation and coordinated commit in explicit caller storage.
use super::{ARGUMENT, RESOURCE, STATE, c_void, mem, ptr, slice, valid_byte_range};
use crate::{
    OpenIec61850ArenaBrcbCapture, OpenIec61850ArenaBrcbCaptureTarget,
    OpenIec61850ArenaReportOutboxLayout,
    arena_server::{
        model::schedule_regions::append,
        rcb,
        reports::outbox::{Regions, snapshots},
    },
};
use openiec61850_mms::server::{
    CallerMmsHistoryCapture, CallerMmsHistoryCaptureKind, CallerMmsPreparedBufferedHistory,
    commit_caller_buffered_history_group,
};
const MAGIC: u64 = 0x6185_0a00_b2a7_0001;
const REGION_COUNT: usize = 3 + 4 * 64;
type Permit =
    CallerMmsPreparedBufferedHistory<'static, 'static, 'static, 'static, 'static, 'static, 'static>;
type Region = (*mut c_void, usize);
const IDLE: CallerMmsHistoryCapture = CallerMmsHistoryCapture {
    kind: CallerMmsHistoryCaptureKind::Idle,
    reason: 0,
    entry_id: [0; 8],
};

/// Explicit caller-owned transaction capacity; no original source/history lives in this region.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbCaptureGroupConfig {
    /// 1..=64 simultaneous original streams, including idle streams.
    pub maximum_streams: usize,
    /// 64..=1048576 bytes per complete copied event; aggregate staging <=16 MiB.
    pub maximum_record_bytes: usize,
}
#[repr(C)]
struct StateData {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaBrcbCaptureGroupConfig,
    permits: usize,
    receipts: usize,
    packets: usize,
    regions: [Region; REGION_COUNT],
    kinds: [u8; REGION_COUNT],
}
fn layout(
    config: OpenIec61850ArenaBrcbCaptureGroupConfig,
) -> Option<(OpenIec61850ArenaReportOutboxLayout, usize, usize, usize)> {
    let bytes = config
        .maximum_streams
        .checked_mul(config.maximum_record_bytes)?;
    if !(1..=64).contains(&config.maximum_streams)
        || !(64..=1_048_576).contains(&config.maximum_record_bytes)
        || bytes > 16 * 1_048_576
    {
        return None;
    }
    let mut region = Regions::new::<StateData>();
    let permits = region.reserve::<Option<Permit>>(config.maximum_streams)?;
    let receipts = region.reserve::<CallerMmsHistoryCapture>(config.maximum_streams)?;
    let packets = region.reserve::<u8>(bytes)?;
    let result = region.layout();
    Some((
        OpenIec61850ArenaReportOutboxLayout {
            bytes: result.bytes,
            alignment: result.alignment,
        },
        permits,
        receipts,
        packets,
    ))
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut StateData> {
    if length < mem::size_of::<StateData>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<StateData>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let value = unsafe { &mut *arena.cast::<StateData>() };
    (value.length == length).then_some(value)
}
struct Permits {
    pointer: *mut Option<Permit>,
    count: usize,
}
impl Drop for Permits {
    fn drop(&mut self) {
        for i in 0..self.count {
            unsafe {
                *self.pointer.add(i) = None;
            }
        }
    }
}
/// Query explicit staging storage for an all-stream BR transaction. Original histories/RCBs and
/// model/snapshot scratch are separate owners. Failure preserves output.
/// # Safety
/// Writable aligned output; no allocation, callback or I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_capture_group_layout(
    config: OpenIec61850ArenaBrcbCaptureGroupConfig,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    let Some((layout, _, _, _)) = layout(config) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(layout);
    }
    0
}
/// Initialize fresh zero-header transaction storage. No source pointers survive a call.
/// # Safety
/// Exclusive aligned writable region with queried minimum size, stable until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_capture_group_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaBrcbCaptureGroupConfig,
) -> i32 {
    let Some((required, permits, receipts, packets)) = layout(config) else {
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
    unsafe {
        arena.cast::<StateData>().write(StateData {
            magic: MAGIC,
            length,
            config,
            permits,
            receipts,
            packets,
            regions: [(ptr::null_mut(), 0); REGION_COUNT],
            kinds: [0; REGION_COUNT],
        });
        for i in 0..config.maximum_streams {
            arena
                .byte_add(permits)
                .cast::<Option<Permit>>()
                .add(i)
                .write(None);
            arena
                .byte_add(receipts)
                .cast::<CallerMmsHistoryCapture>()
                .add(i)
                .write(IDLE);
        }
    }
    0
}
fn regions(
    s: &mut StateData,
    targets: &[OpenIec61850ArenaBrcbCaptureTarget],
    initial: usize,
) -> Result<usize, i32> {
    let mut count = initial;
    for target in targets {
        for (region, kind) in [
            ((target.rcb, target.rcb_length), 1),
            ((target.history.arena, target.history.length), 1),
            ((target.plan.model, target.plan.model_length), 2),
            ((target.plan.workspace, target.plan.workspace_length), 3),
        ] {
            append(&mut s.regions, &mut s.kinds, &mut count, region, kind)?;
        }
    }
    Ok(count)
}
/// Atomically capture at most one due cause from every original local BR stream. Every original
/// source/clock, complete staged record, history quota, EntryID and eviction is prepared before
/// any retained mutation. Late refusal/drop preserves every history/window/source counter, clock,
/// fairness, reservation and output. Caller staging/snapshot scratch may change. Commit cannot
/// refuse, allocate, call application code or perform I/O. Idle streams commit observations only.
/// Exactly shared models and serial snapshot workspaces are allowed; duplicate RCB/history owners,
/// partial/cross-kind overlap and external descriptor/output aliases refuse. No peer is invented.
/// This is one synchronous transaction, distinct from fair single-source polling. Empty succeeds.
/// # Safety
/// Original live exclusive stable group/RCB/history regions, immutable models and exclusive serial
/// scratch, correctly paired and serialized without reentry/concurrent mutation. Readable aligned
/// target array and equally sized writable output array are disjoint from each other and all
/// complete regions. Exact same-kind models/scratch may be shared. Trusted source engineering,
/// authorization and both explicit monotonic/event times remain caller responsibilities.
/// # Panics
/// Only if exclusive validated source/region/permit invariants contradict completed preflight.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_capture_group(
    arena: *mut c_void,
    length: usize,
    now: u64,
    targets: *const OpenIec61850ArenaBrcbCaptureTarget,
    count: usize,
    out: *mut OpenIec61850ArenaBrcbCapture,
) -> i32 {
    if !valid_arrays(arena, length, targets, count, out) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if count > s.config.maximum_streams {
        return ARGUMENT;
    }
    let targets = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(targets, count) }
    };
    let initial = if count == 0 { 1 } else { 3 };
    s.regions[0] = (arena, length);
    if count != 0 {
        s.regions[1] = (
            targets.as_ptr().cast_mut().cast(),
            count * mem::size_of::<OpenIec61850ArenaBrcbCaptureTarget>(),
        );
        s.regions[2] = (
            out.cast(),
            count * mem::size_of::<OpenIec61850ArenaBrcbCapture>(),
        );
    }
    let result = (|| {
        let used = regions(s, targets, initial)?;
        if !snapshots::regions_valid(&s.regions[..used]) {
            return Err(ARGUMENT);
        }
        for target in targets {
            let status = unsafe {
                rcb::validate_buffered_named_history(
                    target.rcb,
                    target.rcb_length,
                    now,
                    target.history,
                    target.plan,
                    target.identity,
                )
            };
            if status != 0 {
                return Err(status);
            }
        }
        let permits = unsafe { arena.byte_add(s.permits).cast::<Option<Permit>>() };
        let _cleanup = Permits {
            pointer: permits,
            count,
        };
        let slots = unsafe { slice::from_raw_parts_mut(permits, count) };
        for (i, target) in targets.iter().enumerate() {
            let packet = unsafe {
                slice::from_raw_parts_mut(
                    arena
                        .byte_add(s.packets + i * s.config.maximum_record_bytes)
                        .cast::<u8>(),
                    s.config.maximum_record_bytes,
                )
            };
            slots[i] = Some(unsafe {
                rcb::prepare_buffered_named_history(
                    target.rcb,
                    target.rcb_length,
                    now,
                    target.history,
                    target.plan,
                    target.identity,
                    packet,
                )
            }?);
        }
        let receipts = unsafe {
            slice::from_raw_parts_mut(
                arena.byte_add(s.receipts).cast::<CallerMmsHistoryCapture>(),
                count,
            )
        };
        commit_caller_buffered_history_group(slots, receipts).map_err(|_| RESOURCE)?;
        for (i, receipt) in receipts.iter().enumerate() {
            unsafe {
                out.add(i).write(rcb::capture_receipt(*receipt));
            }
        }
        Ok(())
    })();
    s.regions.fill((ptr::null_mut(), 0));
    s.kinds.fill(0);
    match result {
        Ok(()) => 0,
        Err(status) => status,
    }
}
/// Invalidate only transaction storage; every original producer/history/model survives.
/// # Safety
/// Original exclusive live region, serialized with all preparation/lifecycle calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_capture_group_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    s.magic = 0;
    0
}

fn valid_arrays(
    arena: *mut c_void,
    length: usize,
    targets: *const OpenIec61850ArenaBrcbCaptureTarget,
    count: usize,
    out: *mut OpenIec61850ArenaBrcbCapture,
) -> bool {
    count <= 64
        && snapshots::array(&[(arena, length)], targets, count)
        && snapshots::array(&[(arena, length)], out, count)
        && !crate::ranges_overlap(
            targets.cast(),
            count * mem::size_of::<OpenIec61850ArenaBrcbCaptureTarget>(),
            out.cast(),
            count * mem::size_of::<OpenIec61850ArenaBrcbCapture>(),
        )
}
