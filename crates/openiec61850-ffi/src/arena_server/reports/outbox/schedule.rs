//! Native multi-outbox scheduling over the original server runner, without driver calls.
use super::super::super::{MmsPhase, checkpoint, state};
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, OpenIec61850ArenaReportOutboxLayout,
    OpenIec61850ArenaReportToken, Queue, Regions, c_void, mem, outbox_state, output, ptr,
    ranges_overlap, slice, status, valid_byte_range,
};
use core::mem::MaybeUninit;
use openiec61850_mms::caller_ied::report::{
    CallerReportOutboxSchedule, CallerReportOutboxScheduleError, CallerReportOutboxScheduler,
};
use openiec61850_mms::runner::BorrowedMmsRunnerError;
const MAGIC: u64 = 0x6185_0a00_0b5c_0001;
type QueueRef = &'static mut Queue;

/// One stable original outbox region; the list itself is borrowed for one call only.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportOutboxRef {
    /// Live fixed exclusive outbox base.
    pub arena: *mut c_void,
    /// Exact extent originally passed at outbox initialization.
    pub length: usize,
}
/// One local scheduling result. Neither admission nor retirement implies remote delivery.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaReportSchedule {
    /// 0 idle, 1 accepted, 2 retained expired head, 3 retained lower refusal (status 4).
    pub kind: u32,
    /// Original position in the stable supplied list; zero for idle.
    pub stream: usize,
    /// Exact original packet identity for kinds 1..=3.
    pub token: OpenIec61850ArenaReportToken,
    /// Complete PDU bytes admitted for kind 1; zero otherwise.
    pub bytes: usize,
    /// Original retained deadline for kind 2; zero otherwise.
    pub deadline: u64,
    /// One only when idle with a future head; wake_at is then meaningful.
    pub has_wake: u32,
    /// Earliest future head send time when has_wake=1.
    pub wake_at: u64,
}
#[repr(C)]
struct SchedulerState {
    magic: u64,
    length: usize,
    maximum_streams: usize,
    scheduler: CallerReportOutboxScheduler,
    // Uninitialized between calls. Never retain an external queue reference after a turn.
    workspace: *mut MaybeUninit<QueueRef>,
}
fn layout(maximum_streams: usize) -> Option<OpenIec61850ArenaReportOutboxLayout> {
    if !(1..=1024).contains(&maximum_streams) {
        return None;
    }
    let mut r = Regions::new::<SchedulerState>();
    r.reserve::<MaybeUninit<QueueRef>>(maximum_streams)?;
    Some(r.layout())
}
unsafe fn scheduler_state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut SchedulerState> {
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
/// Query caller-region bytes/alignment for bounded round-robin scheduling.
/// # Safety
/// Writable aligned output; failure preserves it. No allocation, I/O or callback occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_scheduler_layout(
    maximum_streams: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(value) = layout(maximum_streams) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Initialize one bounded fair admission cursor and clock in caller memory.
/// # Safety
/// Initially zeroed, exclusive queried aligned region, stable until deinit. Do not copy live
/// state. No queue pointer, allocator, driver or callback is installed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_scheduler_init(
    arena: *mut c_void,
    length: usize,
    maximum_streams: usize,
) -> i32 {
    let Some(required) = layout(maximum_streams) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(required.alignment)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let mut r = Regions::new::<SchedulerState>();
    let Some(offset) = r.reserve::<MaybeUninit<QueueRef>>(maximum_streams) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(scheduler) = CallerReportOutboxScheduler::new(maximum_streams) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        arena.cast::<SchedulerState>().write(SchedulerState {
            magic: MAGIC,
            length,
            maximum_streams,
            scheduler,
            workspace: arena.byte_add(offset).cast(),
        });
    }
    0
}
fn overlaps(a: OpenIec61850ArenaReportOutboxRef, b: OpenIec61850ArenaReportOutboxRef) -> bool {
    ranges_overlap(a.arena.cast(), a.length, b.arena.cast(), b.length)
}
unsafe fn clear(workspace: *mut MaybeUninit<QueueRef>, count: usize) {
    for n in 0..count {
        unsafe {
            workspace.add(n).write(MaybeUninit::uninit());
        }
    }
}
/// Schedule at most one original packet across a stable list on the same original server.
/// Shared Rust scheduling skips future heads and advances after admission, retained expiry
/// and lower refusal. Status 0 publishes kind 0/1/2. Lower refusal publishes kind 3 for the
/// original stream/token: RESOURCE_LIMIT for size, INVALID_STATE for temporary backpressure.
/// Other failures preserve output. Expiry never drops a packet.
///
/// An associated server without a saved confirmed reply is required; that reply takes priority.
/// Original pending request bytes/IDs are preserved. Accepted server/queue clock observations
/// can advance on lower refusal; terminal server failure/deadline/regression remains terminal.
/// This call performs no I/O or callbacks. Poll the server separately to drain accepted bytes.
/// Destination authorization/provenance, reconnect/replay/list replacement and RCB/model/
/// event/history transactions remain application responsibilities. All references are transient.
/// # Safety
/// Live exclusive fixed scheduler/server/outbox regions, pairwise disjoint. Readable aligned
/// list (null/zero allowed) and writable aligned output disjoint from all complete regions and
/// each other. Keep the list order/route binding stable for fairness; serialize all related calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_scheduler_step(
    arena: *mut c_void,
    length: usize,
    server_arena: *mut c_void,
    server_length: usize,
    now_ms: u64,
    queues: *const OpenIec61850ArenaReportOutboxRef,
    count: usize,
    out: *mut OpenIec61850ArenaReportSchedule,
) -> i32 {
    let Some(extent) = count.checked_mul(mem::size_of::<OpenIec61850ArenaReportOutboxRef>()) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let scheduler_region = OpenIec61850ArenaReportOutboxRef { arena, length };
    let server_region = OpenIec61850ArenaReportOutboxRef {
        arena: server_arena,
        length: server_length,
    };
    if count > 1024
        || (count != 0 && (!queues.is_aligned() || !valid_byte_range(queues.cast(), extent)))
        || !output(arena.cast(), length, out)
        || !output(server_arena.cast(), server_length, out)
        || overlaps(scheduler_region, server_region)
        || ranges_overlap(arena.cast(), length, queues.cast(), extent)
        || ranges_overlap(server_arena.cast(), server_length, queues.cast(), extent)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaReportSchedule>(),
            queues.cast(),
            extent,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let queues = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(queues, count) }
    };
    for (index, &q) in queues.iter().enumerate() {
        if !valid_byte_range(q.arena.cast(), q.length)
            || !output(q.arena.cast(), q.length, out)
            || overlaps(q, scheduler_region)
            || overlaps(q, server_region)
            || queues[..index].iter().any(|&other| overlaps(q, other))
            || ranges_overlap(q.arena.cast(), q.length, queues.as_ptr().cast(), extent)
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
    }
    let Some(s) = (unsafe { scheduler_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if count > s.maximum_streams {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    // Validate every state before constructing simultaneous exclusive queue references.
    for q in queues {
        if unsafe { outbox_state(q.arena, q.length) }.is_none() {
            return OPENIEC61850_STATUS_INVALID_STATE;
        }
    }
    let Some(server) = (unsafe { state(server_arena, server_length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if server.terminal != 0 {
        return server.terminal;
    }
    if server.runner.phase() != MmsPhase::Associated || server.runner.prepared_response().is_some()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(server, now_ms, 0) != 0 {
        return server.terminal;
    }
    for (index, q) in queues.iter().enumerate() {
        let Some(queue) = (unsafe { outbox_state(q.arena, q.length) }) else {
            unsafe {
                clear(s.workspace, index);
            }
            return OPENIEC61850_STATUS_INVALID_STATE;
        };
        unsafe {
            s.workspace
                .add(index)
                .write(MaybeUninit::new(&mut queue.queue));
        }
    }
    let result = {
        let refs = if count == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(s.workspace.cast::<QueueRef>(), count) }
        };
        s.scheduler.try_send(refs, &mut server.runner, now_ms)
    };
    // No external mutable queue reference survives this synchronous scheduling turn.
    unsafe {
        clear(s.workspace, count);
    }
    match native_result(result) {
        Ok((status, event)) => {
            unsafe {
                out.write(event);
            }
            status
        }
        Err(status) => status,
    }
}
fn native_result(
    result: Result<CallerReportOutboxSchedule, CallerReportOutboxScheduleError>,
) -> Result<(i32, OpenIec61850ArenaReportSchedule), i32> {
    let mut event = OpenIec61850ArenaReportSchedule::default();
    let code = match result {
        Ok(CallerReportOutboxSchedule::Idle { wake_at }) => {
            event.has_wake = u32::from(wake_at.is_some());
            event.wake_at = wake_at.unwrap_or(0);
            0
        }
        Ok(CallerReportOutboxSchedule::Accepted {
            stream,
            token,
            bytes,
        }) => {
            event.kind = 1;
            event.stream = stream;
            event.token = token.into();
            event.bytes = bytes;
            0
        }
        Ok(CallerReportOutboxSchedule::Expired {
            stream,
            token,
            deadline,
        }) => {
            event.kind = 2;
            event.stream = stream;
            event.token = token.into();
            event.deadline = deadline;
            0
        }
        Err(CallerReportOutboxScheduleError::Runner {
            stream,
            token,
            error,
        }) => {
            event.kind = 3;
            event.stream = stream;
            event.token = token.into();
            if matches!(error, BorrowedMmsRunnerError::PduLimit(_)) {
                OPENIEC61850_STATUS_RESOURCE_LIMIT
            } else {
                OPENIEC61850_STATUS_INVALID_STATE
            }
        }
        Err(CallerReportOutboxScheduleError::Queue { error, .. }) => return Err(status(&error)),
        Err(CallerReportOutboxScheduleError::ClockRegression) => {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        Err(CallerReportOutboxScheduleError::Storage) => {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
    };
    Ok((code, event))
}
/// End one scheduler without freeing/scrubbing caller bytes or changing any queue/server.
/// # Safety
/// Exclusive original fixed scheduler region, with no concurrent scheduling call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_scheduler_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    if unsafe { scheduler_state(arena, length) }.is_none() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    unsafe {
        ptr::drop_in_place(arena.cast::<SchedulerState>());
        arena.cast::<u64>().write(0);
    }
    0
}
