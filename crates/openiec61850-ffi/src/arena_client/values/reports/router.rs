//! Bounded C FIFOs/RptID routing over the shared caller-memory report engine.
//! Source-bound queues check original RCB engineering evidence; keep parent memory/context
//! live and serialize related owners until deinit. Unbound routing keeps external provenance.
mod group;
mod source;
use super::super::super::OpenIec61850ArenaClientLayout;
use super::stream::{assembly_limits, copy_snapshot, text};
use super::{
    FAILED, OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaReportBinding, OpenIec61850ArenaReportConfig, OpenIec61850ArenaReportInfo,
    OpenIec61850ArenaReportMember, VariableAccessLimits, c_void, checkpoint, mem, output, ptr,
    ranges_overlap, slice, state, valid_byte_range, valid_outputs,
};
pub use group::*;
use openiec61850_mms::caller_ied::report::{
    CallerReportAssembler, CallerReportBinding, CallerReportDelivery, CallerReportMemberSlot,
    CallerReportQueue, CallerReportQueueSlot, CallerReportRouter, CallerReportSegmentSlot,
    CallerReportTracker, ReportClass, ReportContinuity, ReportError,
};
pub(in crate::arena_client) use source::bind_router_source;
#[cfg(feature = "hosted")]
pub(in crate::arena_client) use source::{managed_queue_parts, mark_managed_queue};
use source::{retained_source_current, source_current, source_output};
type Queue = CallerReportQueue<'static, 'static, 'static, 'static, 'static, 'static>;
type Slot = CallerReportQueueSlot<'static, 'static, 'static>;
const ROUTER_MAGIC: u64 = 0x6185_0a00_c11e_0003;
const IDENTITY_BYTES: usize = 129;
/// Uniform storage budgets for independent RCB FIFOs; one stream is a standalone queue.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportRouterConfig {
    /// Complete MMS PDU cap, 256..=1048576; common envelope profile.
    pub maximum_pdu: usize,
    /// Segments per report, 1..=64.
    pub maximum_segments: usize,
    /// Entire data-set positions per report, 1..=4096.
    pub maximum_members: usize,
    /// Nonzero accepted PDU bytes per report, at most segment storage.
    pub maximum_report_bytes: usize,
    /// Completed reports per stream, 1..=64; partial tail occupies a free slot.
    pub maximum_reports: usize,
    /// Unique RptIDs, 1..=64.
    pub maximum_streams: usize,
    /// Retained bytes per queue including partial tail; between one report budget
    /// and maximum_report_bytes times maximum_reports.
    pub maximum_queue_bytes: usize,
}
/// Explicit per-stream class/identity; all bindings share the supplied association epoch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportRouteBinding {
    /// 1 URCB, 2 BRCB; mixed classes are supported.
    pub class: u32,
    /// Copied on init; rebind through deinit/reinitialization.
    pub binding: OpenIec61850ArenaReportBinding,
}
/// Admission or oldest completed delivery metadata, without borrowed pointers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportRouteEvent {
    /// Configured stream index; SIZE_MAX when no route/delivery was selected.
    pub stream: usize,
    /// 0 none, 1 partial, 2 complete. Push describes admission; inspect/next describe front.
    pub delivery: u32,
    /// 0 unavailable, 1 initial, 2 continuous, 3 resynchronization required.
    pub continuity: u32,
    /// Completed deliveries in the selected queue.
    pub reports: usize,
    /// Complete PDU bytes retained by selected queue, including partial tail.
    pub retained_bytes: usize,
    /// Application-assigned association generation.
    pub epoch: u64,
}
#[repr(C)]
struct RouterState {
    magic: u64,
    length: usize,
    bounds: VariableAccessLimits,
    allocation_alignment: usize,
    references: usize,
    source: Option<super::stream::ReportSource>,
    source_failed: bool,
    router: CallerReportRouter<'static, 'static, 'static, 'static, 'static, 'static, 'static>,
}
struct Offsets {
    layout: OpenIec61850ArenaClientLayout,
    queues: usize,
    slots: usize,
    segments: usize,
    indices: usize,
    bytes: usize,
    identities: usize,
}
fn profile(c: OpenIec61850ArenaReportRouterConfig, class: u32) -> OpenIec61850ArenaReportConfig {
    OpenIec61850ArenaReportConfig {
        class,
        maximum_pdu: c.maximum_pdu,
        maximum_segments: c.maximum_segments,
        maximum_members: c.maximum_members,
        maximum_total_bytes: c.maximum_report_bytes,
    }
}
fn offsets(c: OpenIec61850ArenaReportRouterConfig) -> Option<Offsets> {
    if !(256..=1_048_576).contains(&c.maximum_pdu)
        || !(1..=64).contains(&c.maximum_segments)
        || !(1..=4096).contains(&c.maximum_members)
        || !(1..=64).contains(&c.maximum_reports)
        || !(1..=64).contains(&c.maximum_streams)
        || c.maximum_report_bytes == 0
        || c.maximum_report_bytes > c.maximum_pdu.checked_mul(c.maximum_segments)?
        || c.maximum_queue_bytes < c.maximum_report_bytes
        || c.maximum_queue_bytes > c.maximum_report_bytes.checked_mul(c.maximum_reports)?
    {
        return None;
    }
    let alignment = mem::align_of::<RouterState>()
        .max(mem::align_of::<Queue>())
        .max(mem::align_of::<Slot>())
        .max(mem::align_of::<CallerReportSegmentSlot<'_>>())
        .max(mem::align_of::<CallerReportMemberSlot>());
    let align = |n: usize| {
        n.checked_add(alignment - 1)
            .map(|n| n / alignment * alignment)
    };
    let reports = c.maximum_streams.checked_mul(c.maximum_reports)?;
    let queues = align(mem::size_of::<RouterState>())?;
    let slots =
        align(queues.checked_add(mem::size_of::<Queue>().checked_mul(c.maximum_streams)?)?)?;
    let segments = align(slots.checked_add(mem::size_of::<Slot>().checked_mul(reports)?)?)?;
    let indices = align(
        segments.checked_add(
            mem::size_of::<CallerReportSegmentSlot<'_>>()
                .checked_mul(reports.checked_mul(c.maximum_segments)?)?,
        )?,
    )?;
    let bytes = indices.checked_add(
        mem::size_of::<CallerReportMemberSlot>()
            .checked_mul(reports.checked_mul(c.maximum_members)?)?,
    )?;
    let identities = bytes.checked_add(
        reports
            .checked_mul(c.maximum_segments)?
            .checked_mul(c.maximum_pdu)?,
    )?;
    Some(Offsets {
        layout: OpenIec61850ArenaClientLayout {
            bytes: identities.checked_add(c.maximum_streams.checked_mul(IDENTITY_BYTES * 4)?)?,
            alignment,
        },
        queues,
        slots,
        segments,
        indices,
        bytes,
        identities,
    })
}
// SAFETY: check header before forming Rust references with private borrowed owners.
unsafe fn owner<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut RouterState> {
    if !valid_byte_range(arena.cast(), length)
        || length < mem::size_of::<RouterState>()
        || !arena.addr().is_multiple_of(mem::align_of::<RouterState>())
        || unsafe { arena.cast::<u64>().read() } != ROUTER_MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *arena.cast::<RouterState>() };
    (s.length == length).then_some(s)
}
fn continuity(c: ReportContinuity) -> u32 {
    match c {
        ReportContinuity::Initial => 1,
        ReportContinuity::Continuous => 2,
        ReportContinuity::Resynchronize => 3,
    }
}
fn empty(epoch: u64) -> OpenIec61850ArenaReportRouteEvent {
    OpenIec61850ArenaReportRouteEvent {
        stream: usize::MAX,
        delivery: 0,
        continuity: 0,
        reports: 0,
        retained_bytes: 0,
        epoch,
    }
}
fn event(s: &RouterState, index: usize) -> Option<OpenIec61850ArenaReportRouteEvent> {
    let q = s.router.queue(index)?;
    let front = q.front();
    Some(OpenIec61850ArenaReportRouteEvent {
        stream: index,
        delivery: if front.is_some() { 2 } else { 0 },
        continuity: front.map_or(0, |(c, _)| continuity(c)),
        reports: q.len(),
        retained_bytes: q.retained_bytes(),
        epoch: q.epoch(),
    })
}
fn push(
    s: &mut RouterState,
    epoch: u64,
    encoded: &[u8],
    timing: Option<(u64, u64)>,
) -> Result<OpenIec61850ArenaReportRouteEvent, i32> {
    let result = match timing {
        Some((now, deadline)) => s.router.push_with_deadline(epoch, encoded, now, deadline),
        None => s.router.push_for(epoch, encoded),
    };
    route_event(s, result)
}
fn push_selected(
    s: &mut RouterState,
    epoch: u64,
    encoded: &[u8],
    timing: Option<(u64, u64)>,
) -> Result<OpenIec61850ArenaReportRouteEvent, i32> {
    let result = match timing {
        Some((now, deadline)) => s
            .router
            .push_selected_with_deadline(0, epoch, encoded, now, deadline),
        None => s.router.push_selected(0, epoch, encoded),
    };
    route_event(s, result)
}
fn route_event(
    s: &RouterState,
    result: Result<openiec61850_mms::caller_ied::report::CallerReportRoute, ReportError>,
) -> Result<OpenIec61850ArenaReportRouteEvent, i32> {
    let r = result.map_err(|e| match e {
        ReportError::Discontinuity => OPENIEC61850_STATUS_INVALID_STATE,
        _ => FAILED,
    })?;
    let mut e = event(s, r.stream).ok_or(FAILED)?;
    (e.delivery, e.continuity) = match r.delivery {
        CallerReportDelivery::Partial => (1, 0),
        CallerReportDelivery::Complete(c) => (2, continuity(c)),
    };
    Ok(e)
}
// SAFETY: checked layout reserves aligned disjoint slots and complete PDU/member regions.
unsafe fn assembler(
    arena: *mut c_void,
    c: OpenIec61850ArenaReportRouterConfig,
    o: &Offsets,
    ordinal: usize,
    class: u32,
) -> Result<CallerReportAssembler<'static, 'static, 'static>, i32> {
    let segments = unsafe {
        arena
            .byte_add(o.segments)
            .cast::<CallerReportSegmentSlot<'static>>()
            .add(ordinal * c.maximum_segments)
    };
    for i in 0..c.maximum_segments {
        let bytes = unsafe {
            slice::from_raw_parts_mut(
                arena
                    .cast::<u8>()
                    .add(o.bytes + (ordinal * c.maximum_segments + i) * c.maximum_pdu),
                c.maximum_pdu,
            )
        };
        unsafe {
            segments.add(i).write(CallerReportSegmentSlot::new(bytes));
        }
    }
    let indices = unsafe {
        arena
            .byte_add(o.indices)
            .cast::<CallerReportMemberSlot>()
            .add(ordinal * c.maximum_members)
    };
    for i in 0..c.maximum_members {
        unsafe {
            indices.add(i).write(CallerReportMemberSlot::EMPTY);
        }
    }
    CallerReportAssembler::new(
        unsafe { slice::from_raw_parts_mut(segments, c.maximum_segments) },
        unsafe { slice::from_raw_parts_mut(indices, c.maximum_members) },
        if class == 1 {
            ReportClass::Unbuffered
        } else {
            ReportClass::Buffered
        },
        assembly_limits(profile(c, class)),
    )
    .map_err(|_| FAILED)
}
// SAFETY: all descriptor/text extents were validated outside region before storage writes.
unsafe fn queue(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaReportRouterConfig,
    o: &Offsets,
    index: usize,
    b: OpenIec61850ArenaReportRouteBinding,
) -> Result<Queue, i32> {
    let id = unsafe {
        text(
            arena,
            length,
            b.binding.report_id,
            b.binding.report_id_length,
        )
    }
    .ok_or(FAILED)?;
    let set = if b.binding.data_set_length == 0 {
        None
    } else {
        Some(
            unsafe { text(arena, length, b.binding.data_set, b.binding.data_set_length) }
                .ok_or(FAILED)?,
        )
    };
    let ids = unsafe {
        slice::from_raw_parts_mut(
            arena
                .cast::<u8>()
                .add(o.identities + index * IDENTITY_BYTES * 4),
            IDENTITY_BYTES * 4,
        )
    };
    let (id_mem, tail) = ids.split_at_mut(IDENTITY_BYTES);
    let (set_mem, tail) = tail.split_at_mut(IDENTITY_BYTES);
    let (last_id, last_set) = tail.split_at_mut(IDENTITY_BYTES);
    id_mem[..id.len()].copy_from_slice(id.as_bytes());
    if let Some(set) = set {
        set_mem[..set.len()].copy_from_slice(set.as_bytes());
    }
    let binding = CallerReportBinding {
        report_id: core::str::from_utf8(&id_mem[..id.len()]).map_err(|_| FAILED)?,
        data_set: set
            .map(|s| core::str::from_utf8(&set_mem[..s.len()]))
            .transpose()
            .map_err(|_| FAILED)?,
        configuration_revision: (b.binding.has_configuration_revision == 1)
            .then_some(b.binding.configuration_revision),
        member_count: (b.binding.member_count != 0).then_some(b.binding.member_count),
    };
    let slots = unsafe {
        arena
            .byte_add(o.slots)
            .cast::<Slot>()
            .add(index * c.maximum_reports)
    };
    for i in 0..c.maximum_reports {
        let a = unsafe { assembler(arena, c, o, index * c.maximum_reports + i, b.class) }?;
        unsafe {
            slots.add(i).write(Slot::new(a));
        }
    }
    let tracker = CallerReportTracker::new(last_id, last_set).map_err(|_| FAILED)?;
    CallerReportQueue::new(
        unsafe { slice::from_raw_parts_mut(slots, c.maximum_reports) },
        c.maximum_reports,
        tracker,
        binding,
        b.binding.epoch,
        c.maximum_queue_bytes,
    )
    .map_err(|_| FAILED)
}
unsafe fn bindings<'a>(
    arena: *const c_void,
    length: usize,
    c: OpenIec61850ArenaReportRouterConfig,
    input: *const OpenIec61850ArenaReportRouteBinding,
    count: usize,
    epoch: u64,
) -> Option<&'a [OpenIec61850ArenaReportRouteBinding]> {
    let n = count.checked_mul(mem::size_of::<OpenIec61850ArenaReportRouteBinding>())?;
    if count != c.maximum_streams
        || !valid_byte_range(input.cast(), n)
        || !input
            .addr()
            .is_multiple_of(mem::align_of::<OpenIec61850ArenaReportRouteBinding>())
        || ranges_overlap(arena.cast(), length, input.cast(), n)
    {
        return None;
    }
    let values = unsafe { slice::from_raw_parts(input, count) };
    for (i, value) in values.iter().enumerate() {
        let b = value.binding;
        if !matches!(value.class, 1 | 2)
            || b.epoch != epoch
            || b.has_configuration_revision > 1
            || b.member_count > c.maximum_members
        {
            return None;
        }
        let id = unsafe { text(arena, length, b.report_id, b.report_id_length) }?;
        if b.data_set_length == 0 {
            if !b.data_set.is_null() {
                return None;
            }
        } else {
            unsafe { text(arena, length, b.data_set, b.data_set_length) }?;
        }
        for previous in &values[..i] {
            if unsafe {
                text(
                    arena,
                    length,
                    previous.binding.report_id,
                    previous.binding.report_id_length,
                )
            }? == id
            {
                return None;
            }
        }
    }
    Some(values)
}
/// Query exact private storage layout for this build.
/// # Safety
/// Writable aligned layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_layout(
    config: OpenIec61850ArenaReportRouterConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(o) = offsets(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    unsafe {
        out.write(o.layout);
    }
    0
}
/// Initialize independent bounded FIFOs and RptID routing, copying all binding identities.
/// Full descriptor/text validation precedes writes; no I/O or allocation occurs.
/// # Safety
/// Initially zeroed exclusive region at queried size/alignment, fixed/private until deinit.
/// Readable aligned descriptors/text disjoint from region. Never initialize a live owner;
/// serialize all access. Construction failure may dirty scratch but publishes no owner.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaReportRouterConfig,
    input: *const OpenIec61850ArenaReportRouteBinding,
    count: usize,
    epoch: u64,
) -> i32 {
    let Some(o) = offsets(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < o.layout.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(o.layout.alignment)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(values) = (unsafe { bindings(arena, length, config, input, count, epoch) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let queues = unsafe { arena.byte_add(o.queues).cast::<Queue>() };
    for (i, b) in values.iter().enumerate() {
        let q = match unsafe { queue(arena, length, config, &o, i, *b) } {
            Ok(q) => q,
            Err(e) => return e,
        };
        unsafe {
            queues.add(i).write(q);
        }
    }
    let Ok(router) = CallerReportRouter::new(
        unsafe { slice::from_raw_parts_mut(queues, count) },
        count,
        epoch,
    ) else {
        return FAILED;
    };
    unsafe {
        arena.cast::<RouterState>().write(RouterState {
            magic: ROUTER_MAGIC,
            length,
            bounds: assembly_limits(profile(config, 1)).envelope.variables,
            allocation_alignment: 0,
            references: 0,
            source: None,
            source_failed: false,
            router,
        });
    }
    0
}
/// Route/copy one MMS PDU. Failure writes an empty event (SIZE_MAX); inspect queues
/// explicitly. Count/byte pressure never evicts or advances continuity.
/// # Safety
/// Live exclusive region, readable PDU and aligned writable event mutually disjoint
/// and disjoint from entire owner region; no input pointer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_push(
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    encoded: *const u8,
    encoded_length: usize,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    // SAFETY: common implementation checks all extents before borrowing either owner.
    unsafe { push_input(arena, length, epoch, encoded, encoded_length, out, None) }
}
/// Route a report with injected monotonic time and a fixed whole-report deadline.
/// Continuations require the original deadline; expiry discards only the partial tail.
/// Failed admission retains client DATA when applicable and writes an empty event.
/// No allocator, timer or I/O. Unbound provenance stays external; bound queues check original evidence.
/// # Safety
/// Same region, pointer, extent, alignment, disjointness and serialization contracts
/// as the untimed entry point. All owners remain fixed/private until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_push_with_deadline(
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    encoded: *const u8,
    encoded_length: usize,
    now_ms: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    // SAFETY: common implementation validates all extents and original DATA ownership.
    unsafe {
        push_input(
            arena,
            length,
            epoch,
            encoded,
            encoded_length,
            out,
            Some((now_ms, deadline_ms)),
        )
    }
}

// SAFETY: private entry checks all foreign ranges before creating exclusive references.
#[allow(
    clippy::too_many_arguments,
    reason = "Share complete C boundary validation between timed and untimed admission"
)]
unsafe fn push_input(
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    encoded: *const u8,
    encoded_length: usize,
    out: *mut OpenIec61850ArenaReportRouteEvent,
    timing: Option<(u64, u64)>,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(encoded, encoded_length)
        || ranges_overlap(arena.cast(), length, encoded, encoded_length)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaReportRouteEvent>(),
            encoded,
            encoded_length,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !source_output(s, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.source.as_ref().is_some_and(|source| {
        ranges_overlap(source.client.cast(), source.length, encoded, encoded_length)
    }) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }

    let encoded = if encoded_length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(encoded, encoded_length) }
    };
    match push(s, epoch, encoded, timing) {
        Ok(e) => {
            unsafe {
                out.write(e);
            }
            0
        }
        Err(e) => {
            unsafe {
                out.write(empty(s.router.epoch()));
            }
            e
        }
    }
}
/// Route held client DATA into independent queues by RptID. Success releases DATA;
/// pressure/failure retains it for retry/explicit handling. Confirmed requests stay pending.
/// # Safety
/// Two live exclusive mutually disjoint entire regions and aligned writable event
/// disjoint from both; serialize both. Source-bound queues may call original engineering evidence; no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_route_report_router(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    // SAFETY: common implementation checks all extents before borrowing either owner.
    unsafe {
        route_client(
            client,
            client_length,
            now_ms,
            arena,
            length,
            epoch,
            out,
            None,
            false,
        )
    }
}
/// Route a report with injected monotonic time and a fixed whole-report deadline.
/// Continuations require the original deadline; expiry discards only the partial tail.
/// Failed admission retains client DATA when applicable and writes an empty event.
/// No allocator, timer or I/O. Unbound provenance stays external; bound queues check original evidence.
/// # Safety
/// Same region, pointer, extent, alignment, disjointness and serialization contracts
/// as the untimed entry point. All owners remain fixed/private until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_route_report_router_with_deadline(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    // SAFETY: common implementation validates all extents and original DATA ownership.
    unsafe {
        route_client(
            client,
            client_length,
            now_ms,
            arena,
            length,
            epoch,
            out,
            Some((now_ms, deadline_ms)),
            false,
        )
    }
}

// SAFETY: private entry checks all foreign ranges before creating exclusive references.
#[allow(
    clippy::too_many_arguments,
    reason = "Share complete C boundary validation between timed and untimed admission"
)]
unsafe fn route_client(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    out: *mut OpenIec61850ArenaReportRouteEvent,
    timing: Option<(u64, u64)>,
    selected: bool,
) -> i32 {
    if ranges_overlap(client.cast(), client_length, arena.cast(), length)
        || !output(client, client_length, out)
        || !output(arena, length, out)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(c) = (unsafe { state(client, client_length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.source.as_ref().is_some_and(|source| {
        source.client != client
            || source.length != client_length
            || source.evidence.association_epoch != epoch
    }) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(c, now_ms, 0) != 0 {
        return c.terminal;
    }
    if !unsafe { source_current(s, c) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if !c.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(pdu) = c.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let result = if selected {
        push_selected(s, epoch, pdu, timing)
    } else {
        push(s, epoch, pdu, timing)
    };
    match result {
        Ok(e) => {
            c.awaiting_data = false;
            unsafe {
                out.write(e);
            }
            0
        }
        Err(e) => {
            unsafe {
                out.write(empty(s.router.epoch()));
            }
            e
        }
    }
}
/// Inspect one queue's fixed partial deadline; zero means no timed partial tail.
/// Valid admitted deadlines are positive. No output or queue mutation on failure.
/// # Safety
/// Live exclusive region and aligned writable u64 disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_partial_deadline(
    arena: *mut c_void,
    length: usize,
    index: usize,
    out: *mut u64,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !source_output(s, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }

    let Some(queue) = s.router.queue(index) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    // SAFETY: output extent/alignment/disjointness checked before owner borrow.
    unsafe { out.write(queue.partial_deadline().unwrap_or(0)) };
    0
}
/// Sweep timed partial tails once, writing the number discarded only on success.
/// Table/clock preflight is atomic; regression leaves every queue and output unchanged.
/// Completed deliveries, baselines and fairness survive; no allocation, timer or I/O.
/// # Safety
/// Live exclusive region and aligned writable size_t disjoint from the entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_expire_partials(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut usize,
) -> i32 {
    unsafe { expire_router(arena, length, now_ms, out, false) }
}
/// Discard one expired partial in round-robin order. Writes its stream index or SIZE_MAX
/// when idle. Preserves completed deliveries and the delivery cursor. On error writes nothing.
/// # Safety
/// Live exclusive region and aligned writable size_t disjoint from the arena and source.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_expire_next_partial(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut usize,
) -> i32 {
    unsafe { expire_router(arena, length, now_ms, out, true) }
}
unsafe fn expire_router(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut usize,
    single: bool,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !source_output(s, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }

    let result = if single {
        s.router
            .expire_next_partial(now_ms)
            .map(|stream| stream.unwrap_or(usize::MAX))
    } else {
        s.router.expire_partials(now_ms)
    };
    match result {
        Ok(count) => {
            // SAFETY: output extent/alignment/disjointness checked before owner borrow.
            unsafe { out.write(count) };
            0
        }
        Err(_) => OPENIEC61850_STATUS_INVALID_STATE,
    }
}
/// Inspect oldest completed delivery and total bytes of one queue without mutation.
/// # Safety
/// Live exclusive owner and aligned writable event disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_inspect(
    arena: *mut c_void,
    length: usize,
    index: usize,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !source_output(s, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }

    let Some(e) = event(s, index) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        out.write(e);
    }
    0
}
/// Round-robin ready selection without consumption. Empty success writes SIZE_MAX and
/// delivery zero; repeated calls rotate fairly among ready queues.
/// # Safety
/// Live exclusive owner and aligned writable event disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_next(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !source_output(s, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }

    let e = s
        .router
        .next_ready()
        .and_then(|i| event(s, i))
        .unwrap_or_else(|| empty(s.router.epoch()));
    unsafe {
        out.write(e);
    }
    0
}
/// Copy oldest complete report of one queue in data-set index order without popping.
/// Capacity refusal changes only required metadata; publication/continuity remain.
/// # Safety
/// Live exclusive owner and aligned mutually disjoint writable extents disjoint from
/// entire region; NULL only for zero-capacity arrays/bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_take(
    arena: *mut c_void,
    length: usize,
    index: usize,
    members: *mut OpenIec61850ArenaReportMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaReportInfo,
) -> i32 {
    if !valid_outputs(
        arena,
        length,
        members,
        member_capacity,
        bytes,
        byte_capacity,
        out,
    ) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.source.as_ref().is_some_and(|source| {
        !valid_outputs(
            source.client,
            source.length,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }

    let Some(q) = s.router.queue(index) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some((_, snapshot)) = q.front() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        copy_snapshot(
            snapshot,
            s.bounds.data,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            out,
        )
    }
}
/// Action 0 pops only oldest completed delivery; 1 discards only partial tail. Neither
/// resets continuity; empty actions succeed without changing state.
/// # Safety
/// Live exclusive owner and aligned writable event disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_release(
    arena: *mut c_void,
    length: usize,
    index: usize,
    action: u32,
    out: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    if action > 1 || !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !source_output(s, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }

    let Some(q) = s.router.queue_mut(index) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if action == 0 {
        q.pop_front();
    } else {
        q.discard_partial();
    }
    let Some(e) = event(s, index) else {
        return FAILED;
    };
    unsafe {
        out.write(e);
    }
    0
}
/// Clear every queue/partial/baseline and assign replacement epoch with immutable bindings.
/// # Safety
/// Live exclusive fixed owner. Bound-source evidence callbacks may run; no reconnect, allocation or I/O.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_reset_epoch(
    arena: *mut c_void,
    length: usize,
    epoch: u64,
) -> i32 {
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.source
        .as_ref()
        .is_some_and(|source| source.evidence.association_epoch != epoch)
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }

    s.router.reset_epoch(epoch).map_or_else(|_| FAILED, |()| 0)
}
/// Drop borrowed state without freeing/scrubbing/closing application objects.
/// # Safety
/// Live exclusive fixed region, no outstanding access; reclaim only after return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_router_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { owner(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.references != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(arena.cast::<RouterState>());
    }
    0
}
