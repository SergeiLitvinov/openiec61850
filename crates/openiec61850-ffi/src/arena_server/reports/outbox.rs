//! Stable caller-region report storage; packets and batching use the shared no-alloc queue.
pub(in crate::arena_server) mod candidates;
mod schedule;
pub(in crate::arena_server) mod snapshots;
use super::super::{input, output};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, OpenIec61850Bytes, ranges_overlap, valid_byte_range,
};
pub use candidates::*;
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::{
    caller_ied::report::{
        CallerIedReportEncodeLimits, CallerReportOutbox, CallerReportOutboxEntry,
        CallerReportOutboxError, CallerReportOutboxLimits, CallerReportOutboxPayload,
        CallerReportOutboxSlot, CallerReportOutboxToken, ReportClass,
    },
    data::DataLimits,
    variable_access::{VariableAccessLimits, information_report::InformationReportLimits},
};
pub use schedule::*;
pub use snapshots::*;
type Queue = CallerReportOutbox<'static, 'static>;
pub(in crate::arena_server) unsafe fn read_queue<'a>(
    arena: *mut c_void,
    length: usize,
) -> Option<&'a CallerReportOutbox<'static, 'static>> {
    if length < mem::size_of::<OutboxState>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<OutboxState>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let state = unsafe { &*arena.cast::<OutboxState>() };
    (state.length == length).then_some(&state.queue)
}
const MAGIC: u64 = 0x6185_0a00_0b0c_0001;
const EMPTY_ENTRY: CallerReportOutboxEntry<'static> = CallerReportOutboxEntry {
    payload: CallerReportOutboxPayload::Encoded {
        bytes: &[],
        class: ReportClass::Unbuffered,
    },
    not_before: 0,
    deadline: 0,
};

/// Exact native caller-region capacities; no allocator or driver is installed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportOutboxConfig {
    /// Independent retained packet slots, 1..=1024.
    pub maximum_reports: usize,
    /// Complete PDU bytes per slot, 1..=1048576.
    pub maximum_report_bytes: usize,
    /// Aggregate active bytes, 1..=maximum_reports*maximum_report_bytes.
    pub maximum_total_bytes: usize,
    /// Configured data-set size bound, 0..=65536.
    pub maximum_members: usize,
    /// Total MMS result fields, 1..=65536.
    pub maximum_fields: usize,
    /// Nested Data depth, 1..=32.
    pub maximum_depth: usize,
    /// Data nodes per result, 1..=65536.
    pub maximum_nodes: usize,
    /// Data/leaf-content byte bound, 1..=1048576.
    pub maximum_value_bytes: usize,
}
/// Build-specific region requirements; opaque Rust layout must never be serialized/copied.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaReportOutboxLayout {
    /// Minimum writable byte extent.
    pub bytes: usize,
    /// Required fixed base alignment until deinit.
    pub alignment: usize,
}
/// Local packet identity, independent of wire SqNum/EntryID or remote acknowledgement.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct OpenIec61850ArenaReportToken {
    /// Application instance/route epoch; use a fresh epoch/range after replacement.
    pub epoch: u64,
    /// Nonzero never-wrapping local serial.
    pub serial: u64,
}
impl From<CallerReportOutboxToken> for OpenIec61850ArenaReportToken {
    fn from(t: CallerReportOutboxToken) -> Self {
        Self {
            epoch: t.epoch,
            serial: t.serial,
        }
    }
}
/// One original complete report to copy in a local atomic batch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportOutboxInput {
    /// Complete packet; class/grammar are validated, source pointer is not retained.
    pub encoded: OpenIec61850Bytes,
    /// 1 URCB, 2 BRCB; no sequence-width guessing.
    pub class_: u32,
    /// Earliest application monotonic send time.
    pub not_before: u64,
    /// Original absolute admission deadline, strictly after now and not_before.
    pub deadline: u64,
}
/// Receipt for an entirely committed local queue batch.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaReportOutboxBatch {
    /// First committed local identity.
    pub first: OpenIec61850ArenaReportToken,
    /// Last committed local identity, inclusive.
    pub last: OpenIec61850ArenaReportToken,
    /// Complete packets committed together.
    pub reports: usize,
    /// Total complete PDU bytes committed together.
    pub bytes: usize,
}
/// Copied inspection metadata; no arena pointer escapes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaReportOutboxHead {
    /// 0 empty, 1 original head present.
    pub present: u32,
    /// 1 URCB, 2 BRCB; zero when empty.
    pub class_: u32,
    /// Exact head identity, zero when empty.
    pub token: OpenIec61850ArenaReportToken,
    /// Original earliest send time.
    pub not_before: u64,
    /// Original absolute admission deadline.
    pub deadline: u64,
    /// Complete head bytes required by copy_head; zero when empty.
    pub required: usize,
    /// Current retained packet count.
    pub reports: usize,
    /// Current aggregate retained PDU bytes.
    pub bytes: usize,
}

#[repr(C)]
struct OutboxState {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaReportOutboxConfig,
    queue: Queue,
    entries: &'static mut [CallerReportOutboxEntry<'static>],
    lengths: &'static mut [usize],
}
pub(in crate::arena_server) struct Regions {
    offset: usize,
    alignment: usize,
}
impl Regions {
    pub(in crate::arena_server) fn new<T>() -> Self {
        Self {
            offset: mem::size_of::<T>(),
            alignment: mem::align_of::<T>(),
        }
    }
    pub(in crate::arena_server) fn reserve<T>(&mut self, count: usize) -> Option<usize> {
        let alignment = mem::align_of::<T>();
        self.alignment = self.alignment.max(alignment);
        let start = self.offset.checked_add(alignment - 1)? / alignment * alignment;
        self.offset = start.checked_add(mem::size_of::<T>().checked_mul(count)?)?;
        isize::try_from(self.offset).ok()?;
        Some(start)
    }
    pub(in crate::arena_server) fn layout(&self) -> OpenIec61850ArenaReportOutboxLayout {
        OpenIec61850ArenaReportOutboxLayout {
            bytes: self.offset,
            alignment: self.alignment,
        }
    }
}
fn queue_limits(c: OpenIec61850ArenaReportOutboxConfig) -> Option<CallerReportOutboxLimits> {
    let physical = c.maximum_reports.checked_mul(c.maximum_report_bytes)?;
    if !(1..=1024).contains(&c.maximum_reports)
        || !(1..=1_048_576).contains(&c.maximum_report_bytes)
        || c.maximum_total_bytes == 0
        || c.maximum_total_bytes > physical
        || c.maximum_members > 65536
        || !(1..=65536).contains(&c.maximum_fields)
        || !(1..=32).contains(&c.maximum_depth)
        || !(1..=65536).contains(&c.maximum_nodes)
        || !(1..=1_048_576).contains(&c.maximum_value_bytes)
    {
        return None;
    }
    Some(CallerReportOutboxLimits {
        maximum_reports: c.maximum_reports,
        maximum_report_bytes: c.maximum_report_bytes,
        maximum_total_bytes: c.maximum_total_bytes,
        encoding: CallerIedReportEncodeLimits {
            maximum_members: c.maximum_members,
            report: InformationReportLimits {
                max_pdu_size: 1_048_576,
                variables: VariableAccessLimits {
                    max_items: c.maximum_fields,
                    data: DataLimits {
                        max_encoded_size: c.maximum_value_bytes,
                        max_value_octets: c.maximum_value_bytes,
                        max_depth: c.maximum_depth,
                        max_values: c.maximum_nodes,
                    },
                    ..Default::default()
                },
            },
        },
    })
}
fn layout(c: OpenIec61850ArenaReportOutboxConfig) -> Option<OpenIec61850ArenaReportOutboxLayout> {
    queue_limits(c)?;
    let mut r = Regions::new::<OutboxState>();
    r.reserve::<CallerReportOutboxSlot<'static>>(c.maximum_reports)?;
    r.reserve::<CallerReportOutboxEntry<'static>>(c.maximum_reports)?;
    r.reserve::<usize>(c.maximum_reports)?;
    r.reserve::<u8>(c.maximum_reports.checked_mul(c.maximum_report_bytes)?)?;
    Some(r.layout())
}
unsafe fn outbox_state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut OutboxState> {
    if length < mem::size_of::<OutboxState>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<OutboxState>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *arena.cast::<OutboxState>() };
    (s.length == length).then_some(s)
}
fn status(error: &CallerReportOutboxError) -> i32 {
    match error {
        CallerReportOutboxError::Codec(_) | CallerReportOutboxError::Report(_) => {
            OPENIEC61850_STATUS_MALFORMED_INPUT
        }
        CallerReportOutboxError::Capacity | CallerReportOutboxError::TokenExhausted => {
            OPENIEC61850_STATUS_RESOURCE_LIMIT
        }
        CallerReportOutboxError::EmptyBatch | CallerReportOutboxError::Storage => {
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        }
        _ => OPENIEC61850_STATUS_INVALID_STATE,
    }
}
pub(in crate::arena_server) unsafe fn with_queue<R>(
    region: OpenIec61850ArenaReportOutboxRef,
    call: impl FnOnce(&mut Queue) -> R,
) -> Result<R, i32> {
    let Some(s) = (unsafe { outbox_state(region.arena, region.length) }) else {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    };
    Ok(call(&mut s.queue))
}
/// Borrow validated native packet descriptors only for this synchronous library operation.
/// Every input array/span has already been checked disjoint from all participating regions.
pub(in crate::arena_server) unsafe fn with_publication<R>(
    region: OpenIec61850ArenaReportOutboxRef,
    packets: &[OpenIec61850ArenaReportOutboxInput],
    now: u64,
    call: impl FnOnce(
        openiec61850_mms::server::CallerMmsReportPublication<'_, 'static, 'static, 'static>,
    ) -> R,
) -> Result<R, i32> {
    let Some(s) = (unsafe { outbox_state(region.arena, region.length) }) else {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    };
    if packets.len() > s.config.maximum_reports {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    for (entry, packet) in s.entries.iter_mut().zip(packets) {
        *entry = CallerReportOutboxEntry {
            payload: CallerReportOutboxPayload::Encoded {
                bytes: if packet.encoded.length == 0 {
                    &[]
                } else {
                    unsafe { slice::from_raw_parts(packet.encoded.data, packet.encoded.length) }
                },
                class: if packet.class_ == 1 {
                    ReportClass::Unbuffered
                } else {
                    ReportClass::Buffered
                },
            },
            not_before: packet.not_before,
            deadline: packet.deadline,
        };
    }
    let result = call(openiec61850_mms::server::CallerMmsReportPublication {
        outbox: &mut s.queue,
        entries: &s.entries[..packets.len()],
        inclusion: &mut [],
        lengths: s.lengths,
        now,
    });
    s.entries[..packets.len()].fill(EMPTY_ENTRY);
    Ok(result)
}
/// Query exact outbox region requirements for this build. Failure preserves output.
/// # Safety
/// Writable aligned output; no allocation, I/O or callback occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_outbox_layout(
    config: OpenIec61850ArenaReportOutboxConfig,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(value) = layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Initialize logically empty storage; packet buffers are not scrubbed. No pointer escapes.
/// Use a fresh epoch/serial range before replacing a queue; first_serial must be nonzero.
/// # Safety
/// Initially zeroed, aligned exclusive queried region; keep its address/extent fixed until
/// deinit, serialize calls and do not copy live Rust state. No allocator/I/O/callback is used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_outbox_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaReportOutboxConfig,
    epoch: u64,
    first_serial: u64,
) -> i32 {
    let Some(required) = layout(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < required.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(required.alignment)
        || first_serial == 0
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(value) = (unsafe { build(arena, length, config, epoch, first_serial) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        arena.cast::<OutboxState>().write(value);
    }
    0
}
unsafe fn build(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaReportOutboxConfig,
    epoch: u64,
    serial: u64,
) -> Option<OutboxState> {
    let mut r = Regions::new::<OutboxState>();
    let slots = unsafe {
        arena
            .byte_add(r.reserve::<CallerReportOutboxSlot<'static>>(c.maximum_reports)?)
            .cast::<CallerReportOutboxSlot<'static>>()
    };
    let entries = unsafe {
        arena
            .byte_add(r.reserve::<CallerReportOutboxEntry<'static>>(c.maximum_reports)?)
            .cast::<CallerReportOutboxEntry<'static>>()
    };
    let lengths = unsafe {
        arena
            .byte_add(r.reserve::<usize>(c.maximum_reports)?)
            .cast::<usize>()
    };
    let bytes = unsafe {
        arena
            .byte_add(r.reserve::<u8>(c.maximum_reports.checked_mul(c.maximum_report_bytes)?)?)
            .cast::<u8>()
    };
    for n in 0..c.maximum_reports {
        unsafe {
            slots
                .add(n)
                .write(CallerReportOutboxSlot::new(slice::from_raw_parts_mut(
                    bytes.add(n * c.maximum_report_bytes),
                    c.maximum_report_bytes,
                )));
            entries.add(n).write(EMPTY_ENTRY);
            lengths.add(n).write(0);
        }
    }
    Some(OutboxState {
        magic: MAGIC,
        length,
        config: c,
        queue: CallerReportOutbox::new(
            unsafe { slice::from_raw_parts_mut(slots, c.maximum_reports) },
            queue_limits(c)?,
            epoch,
            serial,
        )
        .ok()?,
        entries: unsafe { slice::from_raw_parts_mut(entries, c.maximum_reports) },
        lengths: unsafe { slice::from_raw_parts_mut(lengths, c.maximum_reports) },
    })
}
/// Copy one or more complete original packets in a single atomic local publication.
/// All inputs are validated before publication; no partial batch/serial consumption on failure.
/// Status 3 is malformed/profile refusal, 4 capacity/serial exhaustion, 6 clock/deadline refusal.
/// Failure preserves receipt and active packet bytes/identity/deadlines; accepted clock
/// observations and private temporary workspace can change. No model/event/history update,
/// segmentation, automatic eviction, I/O or callback occurs; success is not remote delivery.
/// # Safety
/// Live exclusive fixed outbox region. Readable aligned nonempty input array and each packet
/// outside the entire region; writable aligned receipt outside region, inputs and all packets.
/// Calls are serialized; no source/receipt pointer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_outbox_enqueue(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    packets: *const OpenIec61850ArenaReportOutboxInput,
    count: usize,
    out: *mut OpenIec61850ArenaReportOutboxBatch,
) -> i32 {
    let Some(extent) = count.checked_mul(mem::size_of::<OpenIec61850ArenaReportOutboxInput>())
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if count == 0
        || count > 1024
        || !packets.is_aligned()
        || !valid_byte_range(packets.cast(), extent)
        || !output(arena.cast(), length, out)
        || ranges_overlap(arena.cast(), length, packets.cast(), extent)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaReportOutboxBatch>(),
            packets.cast(),
            extent,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let packets = unsafe { slice::from_raw_parts(packets, count) };
    // Validate pointer/alias relationships before constructing the region's exclusive state view.
    for packet in packets {
        if !matches!(packet.class_, 1 | 2)
            || input(arena, length, packet.encoded, 1_048_576).is_none()
            || ranges_overlap(
                out.cast(),
                mem::size_of::<OpenIec61850ArenaReportOutboxBatch>(),
                packet.encoded.data,
                packet.encoded.length,
            )
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
    }
    let Some(s) = (unsafe { outbox_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if count > s.config.maximum_reports {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    for (entry, packet) in s.entries.iter_mut().zip(packets) {
        *entry = CallerReportOutboxEntry {
            payload: CallerReportOutboxPayload::Encoded {
                bytes: if packet.encoded.length == 0 {
                    &[]
                } else {
                    unsafe { slice::from_raw_parts(packet.encoded.data, packet.encoded.length) }
                },
                class: if packet.class_ == 1 {
                    ReportClass::Unbuffered
                } else {
                    ReportClass::Buffered
                },
            },
            not_before: packet.not_before,
            deadline: packet.deadline,
        };
    }
    let result = s
        .queue
        .enqueue_batch(&s.entries[..count], &mut [], s.lengths, now_ms);
    // Remove every transient external reference before returning, including codec failure.
    s.entries[..count].fill(EMPTY_ENTRY);
    match result {
        Ok(receipt) => {
            unsafe {
                out.write(OpenIec61850ArenaReportOutboxBatch {
                    first: receipt.first.into(),
                    last: receipt.last.into(),
                    reports: receipt.reports,
                    bytes: receipt.bytes,
                });
            }
            0
        }
        Err(error) => status(&error),
    }
}
/// Copy the immutable original head and usage. Empty queues succeed with present=0.
/// Status 5 publishes required metadata but leaves a short byte buffer unchanged.
/// Other failures preserve both outputs; successful copies preserve unused buffer tails.
/// # Safety
/// Live exclusive region; writable byte buffer and aligned metadata disjoint from the whole
/// region and each other. Null/zero byte buffer is permitted for metadata/capacity queries.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_outbox_copy_head(
    arena: *mut c_void,
    length: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaReportOutboxHead,
) -> i32 {
    if !output(arena.cast(), length, out)
        || (capacity != 0 && !valid_byte_range(bytes.cast(), capacity))
        || ranges_overlap(arena.cast(), length, bytes.cast(), capacity)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaReportOutboxHead>(),
            bytes.cast(),
            capacity,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { outbox_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut result = OpenIec61850ArenaReportOutboxHead {
        reports: s.queue.len(),
        bytes: s.queue.retained_bytes(),
        ..Default::default()
    };
    if let Some(head) = s.queue.front() {
        result.present = 1;
        result.token = head.token.into();
        result.not_before = head.not_before;
        result.deadline = head.deadline;
        result.required = head.encoded.len();
        result.class_ = if head.class == ReportClass::Unbuffered {
            1
        } else {
            2
        };
        unsafe {
            out.write(result);
        }
        if capacity < head.encoded.len() {
            return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
        }
        unsafe {
            ptr::copy_nonoverlapping(head.encoded.as_ptr(), bytes, head.encoded.len());
        }
    } else {
        unsafe {
            out.write(result);
        }
    }
    0
}
/// Explicit exact-head retirement after application admission or administrative discard.
/// No remote ACK/history/overflow semantics are inferred; stale/non-head identity returns 6.
/// # Safety
/// Live stable exclusive region, serialized calls; no I/O, callback or free occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_outbox_retire(
    arena: *mut c_void,
    length: usize,
    token: OpenIec61850ArenaReportToken,
) -> i32 {
    let Some(s) = (unsafe { outbox_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    s.queue
        .retire(CallerReportOutboxToken {
            epoch: token.epoch,
            serial: token.serial,
        })
        .map_or_else(|e| status(&e), |()| 0)
}
/// End one live outbox without I/O, remote cleanup, freeing or scrubbing caller bytes.
/// # Safety
/// Exclusive original fixed region; no live scheduling call/reference may coexist.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_outbox_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    if unsafe { outbox_state(arena, length) }.is_none() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    unsafe {
        ptr::drop_in_place(arena.cast::<OutboxState>());
        arena.cast::<u64>().write(0);
    }
    0
}
