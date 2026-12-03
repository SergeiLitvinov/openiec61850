//! Scoped native descriptors over the original immutable model snapshot producer.
use super::{
    OpenIec61850ArenaReportOutboxBatch, OpenIec61850ArenaReportOutboxLayout,
    OpenIec61850ArenaReportOutboxRef, Regions, candidates, output, with_queue,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaCandidateReportConfig,
    OpenIec61850ArenaCandidateReportHeader, OpenIec61850Bytes, ranges_overlap, valid_byte_range,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::{
    caller_ied::report::{CallerIedReportHeader, CallerReportOutboxBatch, ReportClass},
    server::{
        CallerMmsBufferedPublication, CallerMmsBufferedReportPlan, CallerMmsReadLimits,
        CallerMmsSnapshotMember, CallerMmsSnapshotPublication, CallerMmsSnapshotReportPlan,
        CallerMmsWriteBuffer,
    },
    variable_access::{
        BorrowedAlternateAccess, BorrowedVariableSpecification, ObjectName, VariableAccessLimits,
    },
};
const MAGIC: u64 = 0x6185_0a00_5aaf_0001;
const EMPTY_MEMBER: CallerMmsSnapshotMember<'static> = CallerMmsSnapshotMember {
    index: 0,
    variable: BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b""),
        alternate_access: None,
    },
    reference: None,
};
const EMPTY_PLAN: CallerMmsSnapshotReportPlan<'static> = CallerMmsSnapshotReportPlan {
    header: CallerIedReportHeader {
        report_id: "",
        class: ReportClass::Unbuffered,
        options: [0; 2],
        sequence: None,
        timestamp: None,
        data_set: None,
        buffer_overflow: None,
        entry_id: None,
        configuration_revision: None,
        subsequence: None,
        more_segments: false,
        member_count: 0,
    },
    members: &[],
    reason: 0,
    not_before: 0,
    deadline: 0,
};
const EMPTY_BUFFERED: CallerMmsBufferedReportPlan<'static> = CallerMmsBufferedReportPlan {
    header: EMPTY_PLAN.header,
    first_member: 0,
    end_member: 0,
    not_before: 0,
    deadline: 0,
};
/// One transient projection from an existing model; no synthetic Write or input value.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSnapshotMember {
    /// Original sparse data-set index; complete ordered coverage is required by RCB sampling.
    pub index: usize,
    /// ObjectName: 0 VMD, 1 domain, 2 association-specific.
    pub scope: u32,
    /// Original domain, empty outside scope 1.
    pub domain: OpenIec61850Bytes,
    /// Original MMS item name, not an RCB reference.
    pub item: OpenIec61850Bytes,
    /// Complete AlternateAccess `[5]` TLV, or empty for the whole retained value.
    pub alternate_access: OpenIec61850Bytes,
    /// Zero/one; absent reference requires zero length. Sampling uses copied RCB references.
    pub has_reference: u32,
    /// Explicit reference for direct snapshots, <=129 printable ASCII bytes when emitted.
    pub reference: OpenIec61850Bytes,
}
/// One complete current-model segment, with shared producer metadata and local timing.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSnapshotPlan {
    /// Explicit metadata. RCB sampling replaces identity/configuration/counter fields.
    pub header: OpenIec61850ArenaCandidateReportHeader,
    /// Immutable readable aligned transient member descriptors outside all live regions.
    pub members: *const OpenIec61850ArenaSnapshotMember,
    /// Included members; zero allowed for a single empty data-set snapshot.
    pub count: usize,
    /// Explicit common reason octet for direct snapshots; sampling supplies integrity/GI.
    pub reason: u32,
    /// Earliest local send time, no remote delivery assertion.
    pub not_before: u64,
    /// Absolute local queue deadline, strictly after admission time.
    pub deadline: u64,
}
/// Independent workspace and original destination for one synchronous snapshot publication.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSnapshotPublication {
    /// Live snapshot workspace; it is distinct from a candidate-report workspace.
    pub arena: *mut c_void,
    /// Exact initialized workspace extent.
    pub length: usize,
    /// Original destination outbox; caller maintains its association/generation binding.
    pub outbox: OpenIec61850ArenaReportOutboxRef,
    /// Complete immutable segment array outside every participating region.
    pub plans: *const OpenIec61850ArenaSnapshotPlan,
    /// Complete segment count; zero is a direct-publication no-op.
    pub count: usize,
}
#[repr(C)]
struct StateData {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaCandidateReportConfig,
    plans: &'static mut [CallerMmsSnapshotReportPlan<'static>],
    buffered: &'static mut [CallerMmsBufferedReportPlan<'static>],
    members: &'static mut [CallerMmsSnapshotMember<'static>],
    values: &'static mut [CallerMmsWriteBuffer<'static>],
    packets: &'static mut [CallerMmsWriteBuffer<'static>],
    lengths: &'static mut [usize],
    inclusion: &'static mut [u8],
}
fn offsets(r: &mut Regions, c: OpenIec61850ArenaCandidateReportConfig) -> Option<[usize; 9]> {
    Some([
        r.reserve::<CallerMmsSnapshotReportPlan<'static>>(c.maximum_reports)?,
        r.reserve::<CallerMmsSnapshotMember<'static>>(
            c.maximum_reports.checked_mul(c.maximum_members)?,
        )?,
        r.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_members)?,
        r.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_reports)?,
        r.reserve::<usize>(c.maximum_reports)?,
        r.reserve::<u8>(c.maximum_data_set_members.div_ceil(8))?,
        r.reserve::<u8>(c.maximum_members.checked_mul(c.maximum_value_bytes)?)?,
        r.reserve::<u8>(c.maximum_reports.checked_mul(c.maximum_packet_bytes)?)?,
        r.reserve::<CallerMmsBufferedReportPlan<'static>>(c.maximum_reports)?,
    ])
}
fn layout(
    c: OpenIec61850ArenaCandidateReportConfig,
) -> Option<OpenIec61850ArenaReportOutboxLayout> {
    candidates::limits(c)?;
    let mut r = Regions::new::<StateData>();
    offsets(&mut r, c)?;
    Some(r.layout())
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
/// Query snapshot workspace using the shared candidate projection/producer capacity profile.
/// # Safety
/// Writable aligned output, preserved on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_snapshot_reports_layout(
    config: OpenIec61850ArenaCandidateReportConfig,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !output(ptr::null(), 0, out) {
        return ARGUMENT;
    }
    let Some(value) = layout(config) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Initialize fixed snapshot descriptors/value/packet scratch without allocation or I/O.
/// # Safety
/// Queried aligned exclusive region with zero eight-byte header; keep stationary until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_snapshot_reports_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaCandidateReportConfig,
) -> i32 {
    let Some(required) = layout(config) else {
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
    let Some(value) = (unsafe { build(arena, length, config) }) else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<StateData>().write(value);
    }
    0
}
unsafe fn build(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaCandidateReportConfig,
) -> Option<StateData> {
    let mut r = Regions::new::<StateData>();
    let o = offsets(&mut r, c)?;
    let plans = unsafe {
        arena
            .byte_add(o[0])
            .cast::<CallerMmsSnapshotReportPlan<'static>>()
    };
    let members = unsafe {
        arena
            .byte_add(o[1])
            .cast::<CallerMmsSnapshotMember<'static>>()
    };
    let values = unsafe { arena.byte_add(o[2]).cast::<CallerMmsWriteBuffer<'static>>() };
    let packets = unsafe { arena.byte_add(o[3]).cast::<CallerMmsWriteBuffer<'static>>() };
    let lengths = unsafe { arena.byte_add(o[4]).cast::<usize>() };
    let buffered = unsafe {
        arena
            .byte_add(o[8])
            .cast::<CallerMmsBufferedReportPlan<'static>>()
    };
    let vbytes = unsafe { arena.byte_add(o[6]).cast::<u8>() };
    let pbytes = unsafe { arena.byte_add(o[7]).cast::<u8>() };
    for n in 0..c.maximum_reports * c.maximum_members {
        unsafe {
            members.add(n).write(EMPTY_MEMBER);
        }
    }
    for n in 0..c.maximum_members {
        unsafe {
            values
                .add(n)
                .write(CallerMmsWriteBuffer::new(slice::from_raw_parts_mut(
                    vbytes.add(n * c.maximum_value_bytes),
                    c.maximum_value_bytes,
                )));
        }
    }
    for n in 0..c.maximum_reports {
        unsafe {
            plans.add(n).write(EMPTY_PLAN);
            buffered.add(n).write(EMPTY_BUFFERED);
            lengths.add(n).write(0);
            packets
                .add(n)
                .write(CallerMmsWriteBuffer::new(slice::from_raw_parts_mut(
                    pbytes.add(n * c.maximum_packet_bytes),
                    c.maximum_packet_bytes,
                )));
        }
    }
    Some(StateData {
        magic: MAGIC,
        length,
        config: c,
        plans: unsafe { slice::from_raw_parts_mut(plans, c.maximum_reports) },
        buffered: unsafe { slice::from_raw_parts_mut(buffered, c.maximum_reports) },
        members: unsafe {
            slice::from_raw_parts_mut(members, c.maximum_reports * c.maximum_members)
        },
        values: unsafe { slice::from_raw_parts_mut(values, c.maximum_members) },
        packets: unsafe { slice::from_raw_parts_mut(packets, c.maximum_reports) },
        lengths: unsafe { slice::from_raw_parts_mut(lengths, c.maximum_reports) },
        inclusion: unsafe {
            slice::from_raw_parts_mut(
                arena.byte_add(o[5]).cast::<u8>(),
                c.maximum_data_set_members.div_ceil(8),
            )
        },
    })
}
/// Invalidate live workspace without freeing, scrubbing or touching model/outbox/RCB.
/// # Safety
/// Original exclusive region, no active publication or concurrent access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_snapshot_reports_deinit(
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
pub(in crate::arena_server) fn array<T>(
    regions: &[(*mut c_void, usize)],
    p: *const T,
    count: usize,
) -> bool {
    count == 0
        || (p.is_aligned()
            && mem::size_of::<T>()
                .checked_mul(count)
                .is_some_and(|n| candidates::outside(regions, p.cast(), n)))
}
fn member(
    regions: &[(*mut c_void, usize)],
    m: OpenIec61850ArenaSnapshotMember,
) -> Option<CallerMmsSnapshotMember<'static>> {
    let domain = candidates::span(regions, m.domain, 1024)?;
    let item = candidates::span(regions, m.item, 1024)?;
    if item.is_empty() || m.has_reference > 1 || (m.has_reference == 0 && m.reference.length != 0) {
        return None;
    }
    let name = match m.scope {
        0 if domain.is_empty() => ObjectName::VmdSpecific(item),
        1 if !domain.is_empty() => ObjectName::DomainSpecific {
            domain_id: domain,
            item_id: item,
        },
        2 if domain.is_empty() => ObjectName::AssociationSpecific(item),
        _ => return None,
    };
    Some(CallerMmsSnapshotMember {
        index: m.index,
        variable: BorrowedVariableSpecification {
            name,
            alternate_access: None,
        },
        reference: if m.has_reference == 0 {
            None
        } else {
            Some(candidates::text(regions, m.reference)?)
        },
    })
}
/// Scoped dataset/value workspace shared by LCB snapshots; no report/outbox is constructed.
pub(in crate::arena_server) unsafe fn with_log_members<R>(
    regions: &[(*mut c_void, usize)],
    arena: *mut c_void,
    length: usize,
    inputs: *const OpenIec61850ArenaSnapshotMember,
    count: usize,
    call: impl FnOnce(
        &[CallerMmsSnapshotMember<'static>],
        CallerMmsReadLimits,
        &mut [CallerMmsWriteBuffer<'static>],
    ) -> R,
) -> Result<R, i32> {
    unsafe {
        with_log_members_configured(
            regions,
            arena,
            length,
            inputs,
            count,
            &mut (),
            |(), _| Ok(()),
            |(), members, limits, values| call(members, limits, values),
        )
    }
}
/// Shared scoped decoder with original-owner reference/coverage configuration before the call.
#[allow(
    clippy::too_many_arguments,
    reason = "Keep original region/context and scoped configuration/publication closures explicit"
)]
pub(in crate::arena_server) unsafe fn with_log_members_configured<T, R>(
    regions: &[(*mut c_void, usize)],
    arena: *mut c_void,
    length: usize,
    inputs: *const OpenIec61850ArenaSnapshotMember,
    count: usize,
    context: &mut T,
    configure: impl FnOnce(&mut T, &mut [CallerMmsSnapshotMember<'static>]) -> Result<(), i32>,
    call: impl FnOnce(
        &mut T,
        &[CallerMmsSnapshotMember<'static>],
        CallerMmsReadLimits,
        &mut [CallerMmsWriteBuffer<'static>],
    ) -> R,
) -> Result<R, i32> {
    if count > 1024 || !array(regions, inputs, count) {
        return Err(ARGUMENT);
    }
    let inputs = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(inputs, count) }
    };
    if inputs.iter().any(|m| {
        member(regions, *m).is_none()
            || candidates::span(regions, m.alternate_access, 1_048_576).is_none()
    }) {
        return Err(ARGUMENT);
    }
    let s = unsafe { state(arena, length) }.ok_or(STATE)?;
    if count > s.config.maximum_members {
        return Err(RESOURCE);
    }
    let result = (|| {
        for (i, m) in inputs.iter().enumerate() {
            let mut binding = member(regions, *m).ok_or(ARGUMENT)?;
            let encoded =
                candidates::span(regions, m.alternate_access, 1_048_576).ok_or(ARGUMENT)?;
            if !encoded.is_empty() {
                binding.variable.alternate_access = Some(
                    BorrowedAlternateAccess::decode_field(
                        encoded,
                        VariableAccessLimits {
                            max_items: s.config.maximum_fields.min(1024),
                            max_alternate_access_depth: s.config.maximum_depth,
                            ..Default::default()
                        },
                    )
                    .map_err(|_| MALFORMED)?,
                );
            }
            s.members[i] = binding;
        }
        let (limits, _) = candidates::limits(s.config).ok_or(ARGUMENT)?;
        configure(context, &mut s.members[..count])?;
        Ok(call(context, &s.members[..count], limits, s.values))
    })();
    s.members.fill(EMPTY_MEMBER);
    result
}
/// Borrow original named-list members only within this workspace gate, clearing every view.
pub(in crate::arena_server) unsafe fn with_named_log_members<'registry, R>(
    arena: *mut c_void,
    length: usize,
    dataset: openiec61850_mms::server::CallerMmsBoundDataSet<'registry>,
    call: impl FnOnce(
        &[CallerMmsSnapshotMember<'registry>],
        CallerMmsReadLimits,
        &mut [CallerMmsWriteBuffer<'static>],
    ) -> R,
) -> Result<R, i32> {
    unsafe {
        with_named_log_members_configured(
            arena,
            length,
            dataset,
            &mut (),
            |(), _| Ok(()),
            |(), members, limits, values| call(members, limits, values),
        )
    }
}
/// Original-definition workspace with scoped original-owner reference configuration.
pub(in crate::arena_server) unsafe fn with_named_log_members_configured<'registry, T, R>(
    arena: *mut c_void,
    length: usize,
    dataset: openiec61850_mms::server::CallerMmsBoundDataSet<'registry>,
    context: &mut T,
    configure: impl FnOnce(&mut T, &mut [CallerMmsSnapshotMember<'registry>]) -> Result<(), i32>,
    call: impl FnOnce(
        &mut T,
        &[CallerMmsSnapshotMember<'registry>],
        CallerMmsReadLimits,
        &mut [CallerMmsWriteBuffer<'static>],
    ) -> R,
) -> Result<R, i32> {
    let s = unsafe { state(arena, length) }.ok_or(STATE)?;
    let result = (|| {
        let members: &mut [CallerMmsSnapshotMember<'registry>] = unsafe {
            slice::from_raw_parts_mut(s.members.as_mut_ptr().cast(), s.config.maximum_members)
        };
        let count = dataset
            .snapshot_members_into(members)
            .map_err(|_| RESOURCE)?;
        let (limits, _) = candidates::limits(s.config).ok_or(ARGUMENT)?;
        configure(context, &mut members[..count])?;
        Ok(call(context, &members[..count], limits, s.values))
    })();
    s.members.fill(EMPTY_MEMBER);
    result
}
pub(in crate::arena_server) fn regions_valid(regions: &[(*mut c_void, usize)]) -> bool {
    regions.iter().enumerate().all(|(i, &(p, n))| {
        valid_byte_range(p.cast(), n)
            && regions[..i]
                .iter()
                .all(|&(q, m)| !ranges_overlap(p.cast(), n, q.cast(), m))
    })
}
/// Validate every external descriptor before borrowing owners. Inactive descriptors are still inputs.
pub(in crate::arena_server) unsafe fn validate(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaSnapshotPublication,
) -> bool {
    unsafe { validate_source(regions, p, false) }
}
pub(in crate::arena_server) unsafe fn validate_named(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaSnapshotPublication,
) -> bool {
    unsafe { validate_source(regions, p, true) }
}
unsafe fn validate_source(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaSnapshotPublication,
    named: bool,
) -> bool {
    if p.count > 1024 || !array(regions, p.plans, p.count) {
        return false;
    }
    let plans = if p.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(p.plans, p.count) }
    };
    plans.iter().all(|plan| {
        if plan.count > 1024
            || plan.reason > 255
            || candidates::header(regions, plan.header).is_none()
            || (!named && !array(regions, plan.members, plan.count))
        {
            return false;
        }
        if named {
            return true;
        }
        let members = if plan.count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(plan.members, plan.count) }
        };
        members.iter().all(|m| {
            member(regions, *m).is_some()
                && candidates::span(regions, m.alternate_access, 1_048_576).is_some()
        })
    })
}
/// All transient references are cleared on success/refusal before caller storage can be reused.
pub(in crate::arena_server) unsafe fn with_plans<R>(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaSnapshotPublication,
    now: u64,
    call: impl FnOnce(
        CallerMmsSnapshotPublication<'_, 'static, 'static, 'static, 'static, 'static>,
    ) -> R,
) -> Result<R, i32> {
    unsafe {
        with_plans_context(
            regions,
            p,
            now,
            &mut (),
            |(), _, _| Ok(()),
            |(), plans, buffers| call(buffers.bind(plans)),
        )
    }
}
pub(in crate::arena_server) struct SnapshotBuffers<'work> {
    buffered: &'work mut [CallerMmsBufferedReportPlan<'static>],
    outbox: &'work mut super::Queue,
    projection: CallerMmsReadLimits,
    encoding: openiec61850_mms::caller_ied::report::CallerIedReportEncodeLimits,
    values: &'work mut [CallerMmsWriteBuffer<'static>],
    packets: &'work mut [CallerMmsWriteBuffer<'static>],
    inclusion: &'work mut [u8],
    lengths: &'work mut [usize],
    now: u64,
}
impl<'work> SnapshotBuffers<'work> {
    pub(in crate::arena_server) fn bind_buffered(
        self,
        plans: &[CallerMmsSnapshotReportPlan<'static>],
    ) -> Result<CallerMmsBufferedPublication<'work, 'static, 'static, 'static, 'static>, i32> {
        if plans.len() > self.buffered.len() {
            return Err(RESOURCE);
        }
        let mut expected = 0usize;
        for (n, plan) in plans.iter().enumerate() {
            let first_member = expected;
            for member in plan.members {
                if member.index != expected {
                    return Err(ARGUMENT);
                }
                expected = expected.checked_add(1).ok_or(ARGUMENT)?;
            }
            self.buffered[n] = CallerMmsBufferedReportPlan {
                header: plan.header,
                first_member,
                end_member: expected,
                not_before: plan.not_before,
                deadline: plan.deadline,
            };
        }
        if plans
            .first()
            .is_some_and(|p| expected != p.header.member_count)
        {
            return Err(ARGUMENT);
        }
        Ok(CallerMmsBufferedPublication {
            outbox: self.outbox,
            plans: &self.buffered[..plans.len()],
            encoding: self.encoding,
            packets: self.packets,
            inclusion: self.inclusion,
            lengths: self.lengths,
            now: self.now,
        })
    }
    pub(in crate::arena_server) fn bind(
        self,
        plans: &'work [CallerMmsSnapshotReportPlan<'static>],
    ) -> CallerMmsSnapshotPublication<'work, 'static, 'static, 'static, 'static, 'static> {
        CallerMmsSnapshotPublication {
            outbox: self.outbox,
            plans,
            projection: self.projection,
            encoding: self.encoding,
            values: self.values,
            packets: self.packets,
            inclusion: self.inclusion,
            lengths: self.lengths,
            now: self.now,
        }
    }
}
pub(in crate::arena_server) unsafe fn with_plans_context<T, R>(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaSnapshotPublication,
    now: u64,
    context: &mut T,
    configure: impl FnMut(
        &mut T,
        &mut CallerMmsSnapshotReportPlan<'static>,
        &mut [CallerMmsSnapshotMember<'static>],
    ) -> Result<(), i32>,
    call: impl FnOnce(&mut T, &mut [CallerMmsSnapshotReportPlan<'static>], SnapshotBuffers<'_>) -> R,
) -> Result<R, i32> {
    unsafe { with_plan_source(regions, p, now, None, context, configure, call) }
}
/// Exact named definition supplies members; external plans supply only segment counts/metadata.
pub(in crate::arena_server) unsafe fn with_named_plans_context<T, R>(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaSnapshotPublication,
    now: u64,
    dataset: openiec61850_mms::server::CallerMmsBoundDataSet<'_>,
    context: &mut T,
    configure: impl FnMut(
        &mut T,
        &mut CallerMmsSnapshotReportPlan<'static>,
        &mut [CallerMmsSnapshotMember<'static>],
    ) -> Result<(), i32>,
    call: impl FnOnce(&mut T, &mut [CallerMmsSnapshotReportPlan<'static>], SnapshotBuffers<'_>) -> R,
) -> Result<R, i32> {
    unsafe { with_plan_source(regions, p, now, Some(dataset), context, configure, call) }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Shared explicit/named source with the original scoped publication context"
)]
unsafe fn with_plan_source<T, R>(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaSnapshotPublication,
    now: u64,
    dataset: Option<openiec61850_mms::server::CallerMmsBoundDataSet<'_>>,
    context: &mut T,
    mut configure: impl FnMut(
        &mut T,
        &mut CallerMmsSnapshotReportPlan<'static>,
        &mut [CallerMmsSnapshotMember<'static>],
    ) -> Result<(), i32>,
    call: impl FnOnce(&mut T, &mut [CallerMmsSnapshotReportPlan<'static>], SnapshotBuffers<'_>) -> R,
) -> Result<R, i32> {
    let s = unsafe { state(p.arena, p.length) }.ok_or(STATE)?;
    if p.count > s.config.maximum_reports {
        return Err(RESOURCE);
    }
    let plans = if p.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(p.plans, p.count) }
    };
    let result = (|| {
        let mut named_offset: usize = 0;
        // Each plan retains a view into its own slot until the batch is published.
        let mut remaining_members = &mut *s.members;
        for (n, plan) in plans.iter().enumerate() {
            if plan.count > s.config.maximum_members {
                return Err(RESOURCE);
            }
            let (slot, remaining) = remaining_members.split_at_mut(s.config.maximum_members);
            remaining_members = remaining;
            let members = &mut slot[..plan.count];
            if let Some(dataset) = dataset {
                let end = named_offset.checked_add(plan.count).ok_or(ARGUMENT)?;
                if end > dataset.list().definition.variables.len() {
                    return Err(ARGUMENT);
                }
                // These temporary model-owned names/selections are live for this synchronous
                // source scope. Clear ALL member/plan views below on every Result return.
                unsafe {
                    fill_named(members, dataset, named_offset);
                }
                named_offset = end;
            } else {
                unsafe { fill_explicit(regions, plan, s.config, members) }?;
            }
            let mut configured = CallerMmsSnapshotReportPlan {
                header: candidates::header(regions, plan.header).ok_or(ARGUMENT)?,
                members: &[],
                reason: u8::try_from(plan.reason).map_err(|_| ARGUMENT)?,
                not_before: plan.not_before,
                deadline: plan.deadline,
            };
            configure(context, &mut configured, members)?;
            // The plan is cleared before this workspace can be borrowed again.
            configured.members = unsafe { &*core::ptr::from_ref(&*members) };
            s.plans[n] = configured;
        }
        if let Some(dataset) = dataset
            && (plans.is_empty() || named_offset != dataset.list().definition.variables.len())
        {
            return Err(ARGUMENT);
        }
        let (projection, encoding) = candidates::limits(s.config).ok_or(ARGUMENT)?;
        unsafe {
            with_queue(p.outbox, |outbox| {
                call(
                    context,
                    &mut s.plans[..p.count],
                    SnapshotBuffers {
                        buffered: s.buffered,
                        outbox,
                        projection,
                        encoding,
                        values: s.values,
                        packets: s.packets,
                        inclusion: s.inclusion,
                        lengths: s.lengths,
                        now,
                    },
                )
            })
        }
    })();
    s.plans.fill(EMPTY_PLAN);
    s.buffered.fill(EMPTY_BUFFERED);
    s.members.fill(EMPTY_MEMBER);
    result
}

unsafe fn fill_named<'registry>(
    output: &mut [CallerMmsSnapshotMember<'static>],
    dataset: openiec61850_mms::server::CallerMmsBoundDataSet<'registry>,
    offset: usize,
) {
    let output: &mut [CallerMmsSnapshotMember<'registry>] =
        unsafe { slice::from_raw_parts_mut(output.as_mut_ptr().cast(), output.len()) };
    for (index, (target, variable)) in output
        .iter_mut()
        .zip(dataset.list().definition.variables.iter().skip(offset))
        .enumerate()
    {
        *target = CallerMmsSnapshotMember {
            index: offset + index,
            variable,
            reference: None,
        };
    }
}
unsafe fn fill_explicit(
    regions: &[(*mut c_void, usize)],
    plan: &OpenIec61850ArenaSnapshotPlan,
    config: OpenIec61850ArenaCandidateReportConfig,
    output: &mut [CallerMmsSnapshotMember<'static>],
) -> Result<(), i32> {
    let members = if plan.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(plan.members, plan.count) }
    };
    for (target, m) in output.iter_mut().zip(members) {
        let mut binding = member(regions, *m).ok_or(ARGUMENT)?;
        let encoded = candidates::span(regions, m.alternate_access, 1_048_576).ok_or(ARGUMENT)?;
        if !encoded.is_empty() {
            binding.variable.alternate_access = Some(
                BorrowedAlternateAccess::decode_field(
                    encoded,
                    VariableAccessLimits {
                        max_items: config.maximum_fields.min(1024),
                        max_alternate_access_depth: config.maximum_depth,
                        ..Default::default()
                    },
                )
                .map_err(|_| MALFORMED)?,
            );
        }
        *target = binding;
    }
    Ok(())
}
pub(in crate::arena_server) fn receipt(
    batch: CallerReportOutboxBatch,
) -> OpenIec61850ArenaReportOutboxBatch {
    OpenIec61850ArenaReportOutboxBatch {
        first: batch.first.into(),
        last: batch.last.into(),
        reports: batch.reports,
        bytes: batch.bytes,
    }
}
/// Publish a complete immutable model snapshot batch through the shared projection/producer.
/// Failure preserves model, queue metadata/serials and output; scratch may change. No I/O.
/// This trusted local API bypasses remote Read authorization; bind it only to engineered data sets.
/// # Safety
/// Original serialized stable exclusive regions, pairwise disjoint; every readable input and
/// writable aligned output outside all complete regions. No concurrent mutation of input arrays.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_publish_snapshots(
    model: *mut c_void,
    model_length: usize,
    now: u64,
    publication: OpenIec61850ArenaSnapshotPublication,
    out: *mut OpenIec61850ArenaReportOutboxBatch,
) -> i32 {
    let regions = [
        (model, model_length),
        (publication.arena, publication.length),
        (publication.outbox.arena, publication.outbox.length),
    ];
    if !regions_valid(&regions)
        || !array(&regions, out, 1)
        || !unsafe { validate(&regions, publication) }
    {
        return ARGUMENT;
    }
    let result = unsafe {
        crate::arena_server::model::with_model(model, model_length, |model| {
            with_plans(&regions, publication, now, |p| {
                model.publish_snapshot_reports(p).map_err(|_| RESOURCE)
            })
        })
    };
    let value = match result {
        Ok(Ok(Ok(Some(batch)))) => receipt(batch),
        Ok(Ok(Ok(None))) => OpenIec61850ArenaReportOutboxBatch::default(),
        Err(e) | Ok(Err(e) | Ok(Err(e))) => return e,
    };
    unsafe {
        out.write(value);
    }
    0
}
