//! Single retained C report stream over the shared caller-memory assembler and tracker.
use super::{
    DataLimits, FAILED, OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaReportInfo, OpenIec61850ArenaReportMember,
    ReportClass, VariableAccessLimits, c_void, checkpoint, copy_part, copy_result, mem, output,
    plan_ied, planned_result, ptr, ranges_overlap, report_limits, slice, state, valid_byte_range,
    valid_outputs,
};
use openiec61850_mms::caller_ied::report::{
    CallerReportAssembler, CallerReportAssemblyLimits, CallerReportAssemblyState,
    CallerReportBinding, CallerReportDelivery, CallerReportMemberSlot, CallerReportSegmentSlot,
    CallerReportSnapshot, CallerReportStream, CallerReportTracker, ReportContinuity, ReportError,
};

const STREAM_MAGIC: u64 = 0x6185_0a00_c11e_0002;
const IDENTITY_BYTES: usize = 129;

/// Fixed caller-owned report storage budgets; experimental ABI, no allocator or I/O.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportConfig {
    /// 1 URCB, 2 BRCB; sequence width is never inferred from wire values.
    pub class: u32,
    /// Complete MMS PDU bound, 256..=1048576.
    pub maximum_pdu: usize,
    /// Independent retained PDU slots, 1..=64.
    pub maximum_segments: usize,
    /// Entire data-set size bound (including absent positions), 1..=4096.
    pub maximum_members: usize,
    /// Aggregate accepted PDU bytes, nonzero and at most allocated PDU capacity.
    pub maximum_total_bytes: usize,
}
/// Application-established stream identity. Input text is copied during initialization.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportBinding {
    /// Nonempty visible ASCII RptID, at most 129 bytes.
    pub report_id: *const u8,
    /// Exact RptID bytes, without a terminator.
    pub report_id_length: usize,
    /// Optional exact data-set identity; NULL/0 means unconstrained.
    pub data_set: *const u8,
    /// Exact data-set bytes, without a terminator; zero when unconstrained.
    pub data_set_length: usize,
    /// 0 unconstrained, 1 require exact on-wire ConfRev.
    pub has_configuration_revision: u32,
    /// Required ConfRev when has_configuration_revision is one.
    pub configuration_revision: u32,
    /// 0 unconstrained; otherwise require exact full data-set size.
    pub member_count: usize,
    /// Application-assigned association generation; not a wire identity or authentication.
    pub epoch: u64,
}
/// Logical publication/retention state; failed admission can clear a partial assembly.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaReportEvent {
    /// 0 empty, 1 partial, 2 complete.
    pub state: u32,
    /// 0 unavailable, 1 initial, 2 continuous, 3 resynchronization required.
    pub continuity: u32,
    /// Accepted complete PDU segments.
    pub segments: usize,
    /// Sum of retained complete PDU bytes.
    pub retained_bytes: usize,
    /// Unique included data-set positions.
    pub members: usize,
    /// Current application-assigned association generation.
    pub epoch: u64,
}
#[repr(C)]
struct ReportState {
    magic: u64,
    length: usize,
    allocation_alignment: usize,
    bounds: VariableAccessLimits,
    continuity: u32,
    source: Option<ReportSource>,
    source_failed: bool,
    stream: CallerReportStream<'static, 'static, 'static, 'static, 'static>,
}
#[derive(Clone, Copy)]
pub(in crate::arena_client) struct ReportSource {
    pub(in crate::arena_client) client: *mut c_void,
    pub(in crate::arena_client) length: usize,
    pub(in crate::arena_client) evidence: super::super::OpenIec61850ArenaSettingEvidence,
    pub(in crate::arena_client) generation: u64,
}
/// Copied private allocation/source metadata; never contains a Rust reference.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) struct ManagedReportParts {
    pub arena: *mut c_void,
    pub length: usize,
    pub alignment: usize,
    pub client: *mut c_void,
    pub client_length: usize,
    pub epoch: u64,
}
// SAFETY: a live exclusive managed handle or an initialized caller report is supplied.
// No borrow survives this copy; source revocation does not prevent destruction.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) unsafe fn managed_report_parts(
    arena: *mut c_void,
) -> Option<ManagedReportParts> {
    if arena.is_null()
        || !arena.addr().is_multiple_of(mem::align_of::<ReportState>())
        || !valid_byte_range(arena.cast(), mem::size_of::<ReportState>())
        || unsafe { arena.cast::<u64>().read() } != STREAM_MAGIC
    {
        return None;
    }
    let raw = arena.cast::<ReportState>();
    let length = unsafe { ptr::addr_of!((*raw).length).read() };
    let s = unsafe { report_state(arena, length) }?;
    if s.allocation_alignment == 0 {
        return None;
    }
    let source = s.source.as_ref()?;
    Some(ManagedReportParts {
        arena,
        length,
        alignment: s.allocation_alignment,
        client: source.client,
        client_length: source.length,
        epoch: source.evidence.association_epoch,
    })
}
// SAFETY: freshly initialized disjoint report/client regions and exact allocation alignment.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) unsafe fn mark_managed_report(
    arena: *mut c_void,
    length: usize,
    alignment: usize,
    client: *mut c_void,
    client_length: usize,
) -> bool {
    let Some(s) = (unsafe { report_state(arena, length) }) else {
        return false;
    };
    if s.allocation_alignment != 0
        || !s
            .source
            .as_ref()
            .is_some_and(|source| source.client == client && source.length == client_length)
    {
        return false;
    }
    s.allocation_alignment = alignment;
    true
}
// SAFETY: only called after successful stream init on mutually disjoint live regions.
pub(in crate::arena_client) unsafe fn bind_source(
    report: *mut c_void,
    length: usize,
    client: *mut c_void,
    client_length: usize,
    evidence: super::super::OpenIec61850ArenaSettingEvidence,
    generation: u64,
) {
    let s = unsafe { report_state(report, length) }.expect("newly initialized report region");
    s.source = Some(ReportSource {
        client,
        length: client_length,
        evidence,
        generation,
    });
}
fn source_check(s: &mut ReportState, client: &mut super::super::ArenaState) -> bool {
    let Some(source) = &s.source else {
        return true;
    };
    if !s.source_failed
        && super::super::source_current(
            client,
            source.evidence.association_epoch,
            source.evidence.model_version,
            source.generation,
        )
    {
        return true;
    }
    s.source_failed = true;
    s.stream.release();
    s.stream.discard_partial();
    s.continuity = 0;
    false
}
// SAFETY: bound-source contract keeps the original client allocation live until report deinit.
unsafe fn retained_source_current(s: &mut ReportState) -> bool {
    if s.source_failed {
        return false;
    }
    let Some(source) = &s.source else {
        return true;
    };
    let Some(client) = (unsafe { state(source.client, source.length) }) else {
        s.source_failed = true;
        s.stream.release();
        s.stream.discard_partial();
        s.continuity = 0;
        return false;
    };
    source_check(s, client)
}
struct Offsets {
    layout: super::super::super::OpenIec61850ArenaClientLayout,
    slots: usize,
    indices: usize,
    bytes: usize,
    identities: usize,
}
fn offsets(c: OpenIec61850ArenaReportConfig) -> Option<Offsets> {
    if !matches!(c.class, 1 | 2)
        || !(256..=1_048_576).contains(&c.maximum_pdu)
        || !(1..=64).contains(&c.maximum_segments)
        || !(1..=4096).contains(&c.maximum_members)
        || c.maximum_total_bytes == 0
        || c.maximum_total_bytes > c.maximum_segments.checked_mul(c.maximum_pdu)?
    {
        return None;
    }
    let alignment = mem::align_of::<ReportState>()
        .max(mem::align_of::<CallerReportSegmentSlot<'_>>())
        .max(mem::align_of::<CallerReportMemberSlot>());
    let align = |n: usize| {
        n.checked_add(alignment - 1)
            .map(|v| v / alignment * alignment)
    };
    let slots = align(mem::size_of::<ReportState>())?;
    let indices = align(slots.checked_add(
        mem::size_of::<CallerReportSegmentSlot<'_>>().checked_mul(c.maximum_segments)?,
    )?)?;
    let bytes = indices
        .checked_add(mem::size_of::<CallerReportMemberSlot>().checked_mul(c.maximum_members)?)?;
    let identities = bytes.checked_add(c.maximum_pdu.checked_mul(c.maximum_segments)?)?;
    Some(Offsets {
        layout: super::super::super::OpenIec61850ArenaClientLayout {
            bytes: identities.checked_add(IDENTITY_BYTES * 4)?,
            alignment,
        },
        slots,
        indices,
        bytes,
        identities,
    })
}
// SAFETY: validate initialized magic before forming a reference containing Rust-owned borrows.
unsafe fn report_state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut ReportState> {
    if !valid_byte_range(arena.cast(), length)
        || length < mem::size_of::<ReportState>()
        || !arena.addr().is_multiple_of(mem::align_of::<ReportState>())
        || unsafe { arena.cast::<u64>().read() } != STREAM_MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *arena.cast::<ReportState>() };
    (s.length == length).then_some(s)
}
fn event(s: &ReportState) -> OpenIec61850ArenaReportEvent {
    let u = s.stream.usage();
    OpenIec61850ArenaReportEvent {
        state: match s.stream.state() {
            CallerReportAssemblyState::Empty => 0,
            CallerReportAssemblyState::Partial => 1,
            CallerReportAssemblyState::Complete => 2,
        },
        continuity: s.continuity,
        segments: u.segments,
        retained_bytes: u.bytes,
        members: u.members,
        epoch: s.stream.epoch(),
    }
}
fn error(e: ReportError) -> i32 {
    match e {
        ReportError::Discontinuity => OPENIEC61850_STATUS_INVALID_STATE,
        ReportError::Limit | ReportError::Malformed => FAILED,
    }
}
pub(super) unsafe fn text<'a>(
    arena: *const c_void,
    length: usize,
    p: *const u8,
    n: usize,
) -> Option<&'a str> {
    if n == 0
        || n > IDENTITY_BYTES
        || !valid_byte_range(p, n)
        || ranges_overlap(arena.cast(), length, p, n)
    {
        return None;
    }
    let v = unsafe { slice::from_raw_parts(p, n) };
    if !v.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return None;
    }
    core::str::from_utf8(v).ok()
}
/// Query exact report-region layout for this build. Invalid arguments preserve output.
/// # Safety
/// Writable aligned layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_layout(
    config: OpenIec61850ArenaReportConfig,
    out: *mut super::super::super::OpenIec61850ArenaClientLayout,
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
/// Initialize one explicitly bound stream using copied identities and independent PDU slots.
/// No transport, heap, timer, GI operation or queue is installed.
/// # Safety
/// Zeroed exclusive region at queried size/alignment, fixed and private until deinit.
/// Readable binding extents must be disjoint from the region. Serialize all calls; never
/// initialize a live object. Construction failure may change scratch bytes but publishes no state.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Full fixed-region preflight and initialization before publishing borrowed state"
)]
pub unsafe extern "C" fn openiec61850_arena_report_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaReportConfig,
    binding: OpenIec61850ArenaReportBinding,
) -> i32 {
    let Some(o) = offsets(config) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if length < o.layout.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(o.layout.alignment)
        || binding.has_configuration_revision > 1
        || binding.member_count > config.maximum_members
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(id) = (unsafe { text(arena, length, binding.report_id, binding.report_id_length) })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let set = if binding.data_set_length == 0 {
        if !binding.data_set.is_null() {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        None
    } else {
        let Some(s) = (unsafe { text(arena, length, binding.data_set, binding.data_set_length) })
        else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        Some(s)
    };
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    // SAFETY: checked disjoint aligned subregions, all slots initialized before references.
    let slots = unsafe {
        arena
            .byte_add(o.slots)
            .cast::<CallerReportSegmentSlot<'static>>()
    };
    unsafe {
        initialize_segments(arena, &o, config, slots);
    }
    let indices = unsafe { arena.byte_add(o.indices).cast::<CallerReportMemberSlot>() };
    for i in 0..config.maximum_members {
        unsafe {
            indices.add(i).write(CallerReportMemberSlot::EMPTY);
        }
    }
    let identities = unsafe {
        slice::from_raw_parts_mut(arena.cast::<u8>().add(o.identities), IDENTITY_BYTES * 4)
    };
    let (id_memory, tail) = identities.split_at_mut(IDENTITY_BYTES);
    let (set_memory, tail) = tail.split_at_mut(IDENTITY_BYTES);
    let (last_id, last_set) = tail.split_at_mut(IDENTITY_BYTES);
    id_memory[..id.len()].copy_from_slice(id.as_bytes());
    if let Some(set) = set {
        set_memory[..set.len()].copy_from_slice(set.as_bytes());
    }
    let Ok(report_id) = core::str::from_utf8(&id_memory[..id.len()]) else {
        return FAILED;
    };
    let Ok(data_set) = set
        .map(|s| core::str::from_utf8(&set_memory[..s.len()]))
        .transpose()
    else {
        return FAILED;
    };
    let bound = CallerReportBinding {
        report_id,
        data_set,
        configuration_revision: (binding.has_configuration_revision == 1)
            .then_some(binding.configuration_revision),
        member_count: (binding.member_count != 0).then_some(binding.member_count),
    };
    let limits = assembly_limits(config);
    let bounds = limits.envelope.variables;
    let Ok(assembler) = CallerReportAssembler::new(
        unsafe { slice::from_raw_parts_mut(slots, config.maximum_segments) },
        unsafe { slice::from_raw_parts_mut(indices, config.maximum_members) },
        if config.class == 1 {
            ReportClass::Unbuffered
        } else {
            ReportClass::Buffered
        },
        limits,
    ) else {
        return FAILED;
    };
    let Ok(tracker) = CallerReportTracker::new(last_id, last_set) else {
        return FAILED;
    };
    let Ok(stream) = CallerReportStream::new(assembler, tracker, bound, binding.epoch) else {
        return FAILED;
    };
    unsafe {
        arena.cast::<ReportState>().write(ReportState {
            magic: STREAM_MAGIC,
            length,
            allocation_alignment: 0,
            bounds,
            continuity: 0,
            source: None,
            source_failed: false,
            stream,
        });
    }
    0
}
// SAFETY: caller has checked complete layout/alignment and reserved all disjoint regions.
unsafe fn initialize_segments(
    arena: *mut c_void,
    offsets: &Offsets,
    config: OpenIec61850ArenaReportConfig,
    slots: *mut CallerReportSegmentSlot<'static>,
) {
    for i in 0..config.maximum_segments {
        let bytes = unsafe {
            slice::from_raw_parts_mut(
                arena
                    .cast::<u8>()
                    .add(offsets.bytes + i * config.maximum_pdu),
                config.maximum_pdu,
            )
        };
        unsafe {
            slots.add(i).write(CallerReportSegmentSlot::new(bytes));
        }
    }
}
pub(super) fn assembly_limits(config: OpenIec61850ArenaReportConfig) -> CallerReportAssemblyLimits {
    let bounds = VariableAccessLimits {
        data: DataLimits {
            max_encoded_size: config.maximum_pdu,
            max_value_octets: config.maximum_pdu,
            ..DataLimits::default()
        },
        ..VariableAccessLimits::default()
    };
    CallerReportAssemblyLimits {
        envelope: report_limits(config.maximum_pdu, bounds),
        max_segments: config.maximum_segments,
        max_segment_bytes: config.maximum_pdu,
        max_total_bytes: config.maximum_total_bytes,
        max_members: config.maximum_members,
    }
}
fn push(s: &mut ReportState, epoch: u64, encoded: &[u8], timing: Option<(u64, u64)>) -> i32 {
    let result = match timing {
        Some((now, deadline)) => s.stream.push_with_deadline(epoch, encoded, now, deadline),
        None => s.stream.push_for(epoch, encoded),
    };
    match result {
        Ok(CallerReportDelivery::Partial) => {
            s.continuity = 0;
            0
        }
        Ok(CallerReportDelivery::Complete(c)) => {
            s.continuity = match c {
                ReportContinuity::Initial => 1,
                ReportContinuity::Continuous => 2,
                ReportContinuity::Resynchronize => 3,
            };
            0
        }
        Err(e) => {
            if s.stream.state() != CallerReportAssemblyState::Complete {
                s.continuity = 0;
            }
            error(e)
        }
    }
}
/// Admit a complete MMS PDU for the configured association epoch; copies accepted bytes.
/// Event reflects state after admission even when semantic admission fails. Wrong epoch,
/// binding or busy complete publication is preserved; malformed input clears partial state.
/// # Safety
/// Initialized exclusive report region, readable PDU and writable event mutually disjoint
/// and disjoint from the entire region. No input pointer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_push(
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    encoded: *const u8,
    encoded_length: usize,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    // SAFETY: shared implementation validates owner/foreign extents before borrowing.
    unsafe { push_input(arena, length, epoch, encoded, encoded_length, out, None) }
}
/// Admit with injected monotonic time and a fixed whole-report deadline.
/// Expiry discards only partial assembly; complete publication and request IDs survive.
/// Timed partials reject untimed bypass/changed deadlines. Original-client routing
/// retains held DATA on admission failure; source-bound streams reject detached input.
/// Semantic admission writes the current event; invalid extents or pre-admission source
/// failure leave it untouched.
/// # Safety
/// Same fixed/private region, pointer/extent/alignment/disjointness and serialized
/// access contracts as the untimed entry point. Keep bound original client allocation
/// and engineering callback/context live until report deinit; no callback reentry/unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_push_with_deadline(
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    encoded: *const u8,
    encoded_length: usize,
    now_ms: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    // SAFETY: common implementation validates extents and original source ownership.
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

// SAFETY: foreign extents/source are checked before exclusive owner borrowing or copy.
#[allow(
    clippy::too_many_arguments,
    reason = "Keep timed and untimed C admission boundary checks shared"
)]
unsafe fn push_input(
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    encoded: *const u8,
    encoded_length: usize,
    out: *mut OpenIec61850ArenaReportEvent,
    timing: Option<(u64, u64)>,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(encoded, encoded_length)
        || ranges_overlap(arena.cast(), length, encoded, encoded_length)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaReportEvent>(),
            encoded,
            encoded_length,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { report_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    // Source-bound streams admit only held DATA from their original client via route_report.
    if s.source.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let input = if encoded_length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(encoded, encoded_length) }
    };
    let status = push(s, epoch, input, timing);
    unsafe {
        out.write(event(s));
    }
    status
}
/// Route held client DATA into an independent report region. Success releases DATA;
/// failure retains DATA and pending confirmed operations for explicit application handling.
/// Neither operation retires or renews confirmed requests. No I/O occurs.
/// # Safety
/// Two exclusive initialized mutually disjoint regions and an aligned event disjoint from
/// both entire regions. Serialize access to both; epoch is application-assigned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_route_report(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    // SAFETY: shared implementation validates owner/foreign extents before borrowing.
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
        )
    }
}
/// Admit with injected monotonic time and a fixed whole-report deadline.
/// Expiry discards only partial assembly; complete publication and request IDs survive.
/// Timed partials reject untimed bypass/changed deadlines. Original-client routing
/// retains held DATA on admission failure; source-bound streams reject detached input.
/// Semantic admission writes the current event; invalid extents or pre-admission source
/// failure leave it untouched.
/// # Safety
/// Same fixed/private region, pointer/extent/alignment/disjointness and serialized
/// access contracts as the untimed entry point. Keep bound original client allocation
/// and engineering callback/context live until report deinit; no callback reentry/unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_route_report_with_deadline(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    // SAFETY: common implementation validates extents and original source ownership.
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
        )
    }
}

// SAFETY: foreign extents/source are checked before exclusive owner borrowing or copy.
#[allow(
    clippy::too_many_arguments,
    reason = "Keep timed and untimed C admission boundary checks shared"
)]
unsafe fn route_client(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    arena: *mut c_void,
    length: usize,
    epoch: u64,
    out: *mut OpenIec61850ArenaReportEvent,
    timing: Option<(u64, u64)>,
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
    let Some(s) = (unsafe { report_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.source
        .as_ref()
        .is_some_and(|source| source.client != client || source.length != client_length)
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(c, now_ms, 0) != 0 {
        return c.terminal;
    }
    if !source_check(s, c) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if !c.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(pdu) = c.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut status = push(s, epoch, pdu, timing);
    if status == 0 && !source_check(s, c) {
        status = OPENIEC61850_STATUS_INVALID_STATE;
    }
    if status == 0 {
        c.awaiting_data = false;
    }
    unsafe {
        out.write(event(s));
    }
    status
}
/// Query fixed original-source partial deadline; zero means no timed partial.
/// Guard/source loss revokes report output and returns INVALID_STATE without writing out.
/// # Safety
/// Exclusive fixed report region and aligned writable u64 disjoint from both report and
/// bound original client allocations. Keep original client/callback/context live until
/// report deinit; serialize all owners and forbid callback reentry/unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_partial_deadline(
    arena: *mut c_void,
    length: usize,
    out: *mut u64,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { report_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.source
        .as_ref()
        .is_some_and(|source| !output(source.client, source.length, out))
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    // SAFETY: checked aligned output disjoint from both owners before source borrow.
    unsafe { out.write(s.stream.partial_deadline().unwrap_or(0)) };
    0
}
/// Explicitly expire only a timed unfinished report; writes 0 unchanged or 1 discarded.
/// Complete publication/continuity and pending client requests survive. Regression/source
/// failure leaves out unchanged; source loss separately revokes all report output.
/// # Safety
/// Exclusive fixed report region and aligned writable u32 disjoint from both report and
/// bound original client allocations. Original client/callback/context remain live until
/// report deinit; serialize all owners and forbid callback reentry/unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_expire_partial(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut u32,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { report_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.source
        .as_ref()
        .is_some_and(|source| !output(source.client, source.length, out))
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let expired = match s.stream.expire_partial(now_ms) {
        Ok(expired) => expired,
        Err(e) => return error(e),
    };
    if expired {
        s.continuity = 0;
    }
    if !unsafe { retained_source_current(s) } {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    // SAFETY: checked aligned output disjoint from both owners before source borrow.
    unsafe { out.write(u32::from(expired)) };
    0
}
/// Copy all included members of a completed report in increasing data-set index order.
/// Metadata uses the first segment's fields with more_segments zero; no partial result is
/// published. Capacity refusal changes only requirements; success preserves publication
/// until explicit release, so repeated copies do not advance continuity.
/// # Safety
/// Exclusive initialized region and aligned mutually disjoint output extents disjoint
/// from the entire region. NULL is permitted only for zero-capacity arrays/bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_take(
    arena: *mut c_void,
    length: usize,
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
    let Some(s) = (unsafe { report_state(arena, length) }) else {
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
    let Some(snapshot) = s.stream.complete() else {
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
// SAFETY: caller checked output extents against the complete owner region.
pub(super) unsafe fn copy_snapshot(
    snapshot: CallerReportSnapshot<'_, '_>,
    bounds: DataLimits,
    members: *mut OpenIec61850ArenaReportMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaReportInfo,
) -> i32 {
    let Some(first) = snapshot.segment(0) else {
        return FAILED;
    };
    let Ok(mut info) = plan_ied(&first, bounds) else {
        return FAILED;
    };
    info.members = snapshot.usage().members;
    info.more_segments = 0;
    info.bytes = info.report_id_length + info.data_set_length;
    for m in snapshot.members() {
        let Ok(v) = planned_result(m.value, bounds) else {
            return FAILED;
        };
        let Some(n) = info
            .bytes
            .checked_add(m.reference.map_or(0, str::len))
            .and_then(|n| n.checked_add(v.value.length))
        else {
            return FAILED;
        };
        info.bytes = n;
    }
    if info.members > member_capacity || info.bytes > byte_capacity {
        unsafe {
            out.write(info);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let mut offset = 0;
    info.report_id = unsafe { copy_part(first.report_id.as_bytes(), bytes, &mut offset) };
    if let Some(set) = first.data_set {
        info.data_set = unsafe { copy_part(set.as_bytes(), bytes, &mut offset) };
    }
    for (i, m) in snapshot.members().enumerate() {
        let reference = m.reference.map_or(ptr::null(), |r| unsafe {
            copy_part(r.as_bytes(), bytes, &mut offset)
        });
        let Ok(result) = (unsafe { copy_result(m.value, bounds, bytes, &mut offset) }) else {
            return FAILED;
        };
        unsafe {
            members.add(i).write(OpenIec61850ArenaReportMember {
                index: m.index,
                reference,
                reference_length: m.reference.map_or(0, str::len),
                has_reason: u32::from(m.reason.is_some()),
                reason: u32::from(m.reason.unwrap_or(0)),
                result,
            });
        }
    }
    unsafe {
        out.write(info);
    }
    0
}
/// Apply an explicit lifecycle action: 0 release publication preserving continuity,
/// 1 discard unfinished assembly preserving complete publication/baseline, 2 reset
/// assembly/baseline to the supplied epoch with the same immutable copied binding.
/// Rebinding identity/class/budgets requires deinit then fresh initialization.
/// # Safety
/// Exclusive initialized region and writable aligned event disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_reset(
    arena: *mut c_void,
    length: usize,
    action: u32,
    epoch: u64,
    out: *mut OpenIec61850ArenaReportEvent,
) -> i32 {
    if action > 2 || !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { report_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if let Some(source) = &s.source {
        if !output(source.client, source.length, out) {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        if action == 2 && epoch != source.evidence.association_epoch {
            return OPENIEC61850_STATUS_INVALID_STATE;
        }
        if !unsafe { retained_source_current(s) } {
            return OPENIEC61850_STATUS_INVALID_STATE;
        }
    }
    match action {
        0 => {
            s.stream.release();
            s.continuity = 0;
        }
        1 => {
            if s.stream.discard_partial() {
                s.continuity = 0;
            }
        }
        _ => {
            let binding = s.stream.binding();
            if let Err(e) = s.stream.reset_for(binding, epoch) {
                return error(e);
            }
            s.continuity = 0;
        }
    }
    unsafe {
        out.write(event(s));
    }
    0
}
/// Drop borrowed report state without freeing/scrubbing caller storage or doing I/O.
/// # Safety
/// Exclusive live fixed region, no outstanding access; reclaim only after this returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(s) = (unsafe { report_state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    s.magic = 0;
    unsafe {
        ptr::drop_in_place(arena.cast::<ReportState>());
    }
    0
}
