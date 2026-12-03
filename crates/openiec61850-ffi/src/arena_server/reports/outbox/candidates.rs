//! Native candidate-plan workspace; all wire/projection/publication work stays in shared Rust.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, OpenIec61850ArenaReportOutboxLayout,
    OpenIec61850ArenaReportOutboxRef, OpenIec61850Bytes, Regions, c_void, mem, output, ptr,
    ranges_overlap, slice, valid_byte_range,
};
use openiec61850_mms::{
    caller_ied::report::{CallerIedReportEncodeLimits, CallerIedReportHeader, ReportClass},
    data::DataLimits,
    server::{
        CallerMmsCandidatePublication, CallerMmsCandidateReportPlan, CallerMmsReadLimits,
        CallerMmsReportMemberMapping, CallerMmsWriteBuffer,
    },
    variable_access::{
        BorrowedAlternateAccess, VariableAccessLimits, information_report::InformationReportLimits,
    },
};
const MAGIC: u64 = 0x6185_0a00_ca0d_0001;
const EMPTY_MAPPING: CallerMmsReportMemberMapping<'static> = CallerMmsReportMemberMapping {
    index: 0,
    source: 0,
    selection: None,
    reference: None,
    reason: None,
};
const EMPTY_PLAN: CallerMmsCandidateReportPlan<'static> = CallerMmsCandidateReportPlan {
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
    not_before: 0,
    deadline: 0,
};
/// Explicit native candidate derivation workspace and grammar budgets.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaCandidateReportConfig {
    /// Complete segments, 1..=1024.
    pub maximum_reports: usize,
    /// Included mappings per segment/reusable projected slots, 0..=1024.
    pub maximum_members: usize,
    /// Projected Data bytes per reusable value slot, 1..=1048576.
    pub maximum_value_bytes: usize,
    /// Complete packet bytes per segment, 1..=1048576.
    pub maximum_packet_bytes: usize,
    /// Complete data-set size/bitmap bound, 0..=65536.
    pub maximum_data_set_members: usize,
    /// MMS result fields, 1..=65536; AlternateAccess branch cap is min(this,1024).
    pub maximum_fields: usize,
    /// Data/selection depth, 1..=32.
    pub maximum_depth: usize,
    /// Data nodes per projected member, 1..=65536.
    pub maximum_nodes: usize,
    /// Work per mapped projection, 1..=1000000; not a wall-clock budget.
    pub maximum_work: usize,
    /// Explicit provisional ordered-Structure branch opt-in, 0 or 1.
    pub allow_branch_structure: u32,
}
/// Explicit metadata; enabled OptFlds determine which scalar fields are emitted.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaCandidateReportHeader {
    /// Printable report ID, at most 129 octets.
    pub report_id: OpenIec61850Bytes,
    /// 1 URCB, 2 BRCB.
    pub class_: u32,
    /// Original two OptFlds octets, including reserved-bit checks in the common producer.
    pub options: [u8; 2],
    /// Explicit sequence, 0..=65535; enabled URCB sequence must fit 255.
    pub sequence: u32,
    /// Zero or six octets; enabled timestamp requires six.
    pub timestamp: OpenIec61850Bytes,
    /// Explicit data-set text when enabled, at most 129 octets.
    pub data_set: OpenIec61850Bytes,
    /// Explicit overflow boolean, 0 or 1.
    pub buffer_overflow: u32,
    /// Zero or eight octets; enabled EntryID requires eight.
    pub entry_id: OpenIec61850Bytes,
    /// Explicit ConfRev.
    pub configuration_revision: u32,
    /// Explicit SubSqNum, 0..=65535.
    pub subsequence: u32,
    /// Explicit segmentation boolean, 0 or 1.
    pub more_segments: u32,
    /// Complete configured data-set size.
    pub member_count: usize,
}
/// One explicit mapping; values are derived from final prepared candidates, never supplied here.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaCandidateReportMember {
    /// Sparse data-set index.
    pub index: usize,
    /// Original Write position, including repeated-parent positions.
    pub source: usize,
    /// Complete validated AlternateAccess `[5]` TLV, or null/zero for the whole final parent.
    pub alternate_access: OpenIec61850Bytes,
    /// 0 absent reference, 1 supplied reference (including an empty string).
    pub has_reference: u32,
    /// Reference text, at most 129 octets; absent requires zero length.
    pub reference: OpenIec61850Bytes,
    /// 0 absent reason, 1 supplied reason.
    pub has_reason: u32,
    /// Explicit one-octet reason, reserved bits checked by the common producer.
    pub reason: u32,
}
/// One complete segment plan and its original local admission timing.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaCandidateReportPlan {
    /// Original explicit RCB metadata.
    pub header: OpenIec61850ArenaCandidateReportHeader,
    /// Readable aligned immutable mapping array, null for zero count.
    pub members: *const OpenIec61850ArenaCandidateReportMember,
    /// Included mapping count.
    pub count: usize,
    /// Earliest local send time.
    pub not_before: u64,
    /// Original absolute admission deadline.
    pub deadline: u64,
}
/// Independent workspace/outbox binding for one synchronous native dispatch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaCandidateReportPublication {
    /// Live stable candidate workspace base.
    pub arena: *mut c_void,
    /// Exact initialized extent.
    pub length: usize,
    /// Original destination's independent report outbox.
    pub outbox: OpenIec61850ArenaReportOutboxRef,
    /// Readable aligned immutable plans outside all participating regions.
    pub plans: *const OpenIec61850ArenaCandidateReportPlan,
    /// Segment count; zero means no report trigger.
    pub count: usize,
}
#[repr(C)]
struct State {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaCandidateReportConfig,
    plans: &'static mut [CallerMmsCandidateReportPlan<'static>],
    mapping: &'static mut [CallerMmsReportMemberMapping<'static>],
    values: &'static mut [CallerMmsWriteBuffer<'static>],
    packets: &'static mut [CallerMmsWriteBuffer<'static>],
    inclusion: &'static mut [u8],
    lengths: &'static mut [usize],
}
pub(in crate::arena_server) fn limits(
    c: OpenIec61850ArenaCandidateReportConfig,
) -> Option<(CallerMmsReadLimits, CallerIedReportEncodeLimits)> {
    if !(1..=1024).contains(&c.maximum_reports)
        || c.maximum_members > 1024
        || !(1..=1_048_576).contains(&c.maximum_value_bytes)
        || !(1..=1_048_576).contains(&c.maximum_packet_bytes)
        || c.maximum_data_set_members > 65536
        || !(1..=65536).contains(&c.maximum_fields)
        || !(1..=32).contains(&c.maximum_depth)
        || !(1..=65536).contains(&c.maximum_nodes)
        || !(1..=1_000_000).contains(&c.maximum_work)
        || c.allow_branch_structure > 1
    {
        return None;
    }
    let data = DataLimits {
        max_encoded_size: c.maximum_value_bytes,
        max_value_octets: c.maximum_value_bytes,
        max_depth: c.maximum_depth,
        max_values: c.maximum_nodes,
    };
    Some((
        CallerMmsReadLimits {
            data,
            max_response_bytes: c.maximum_value_bytes,
            max_projection_work: c.maximum_work,
            allow_branch_structure: c.allow_branch_structure == 1,
        },
        CallerIedReportEncodeLimits {
            maximum_members: c.maximum_data_set_members,
            report: InformationReportLimits {
                max_pdu_size: c.maximum_packet_bytes,
                variables: VariableAccessLimits {
                    max_items: c.maximum_fields,
                    data,
                    ..Default::default()
                },
            },
        },
    ))
}
fn layout(
    c: OpenIec61850ArenaCandidateReportConfig,
) -> Option<OpenIec61850ArenaReportOutboxLayout> {
    limits(c)?;
    let mut r = Regions::new::<State>();
    r.reserve::<CallerMmsCandidateReportPlan<'static>>(c.maximum_reports)?;
    r.reserve::<CallerMmsReportMemberMapping<'static>>(
        c.maximum_reports.checked_mul(c.maximum_members)?,
    )?;
    r.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_members)?;
    r.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_reports)?;
    r.reserve::<usize>(c.maximum_reports)?;
    r.reserve::<u8>(c.maximum_data_set_members.div_ceil(8))?;
    r.reserve::<u8>(c.maximum_members.checked_mul(c.maximum_value_bytes)?)?;
    r.reserve::<u8>(c.maximum_reports.checked_mul(c.maximum_packet_bytes)?)?;
    Some(r.layout())
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut State> {
    if length < mem::size_of::<State>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<State>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *arena.cast::<State>() };
    (s.length == length).then_some(s)
}
/// Query build-specific candidate workspace size/alignment without allocation or I/O.
/// # Safety
/// Writable aligned output; failure preserves it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_candidate_reports_layout(
    config: OpenIec61850ArenaCandidateReportConfig,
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
/// Initialize fixed caller-owned descriptor/value/packet workspace, without allocator or I/O.
/// # Safety
/// Initially zeroed queried aligned exclusive region, stable until deinit. Never copy live state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_candidate_reports_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaCandidateReportConfig,
) -> i32 {
    let Some(required) = layout(config) else {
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
    let Some(value) = (unsafe { build(arena, length, config) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        arena.cast::<State>().write(value);
    }
    0
}
unsafe fn build(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaCandidateReportConfig,
) -> Option<State> {
    let mut r = Regions::new::<State>();
    let count = c.maximum_reports.checked_mul(c.maximum_members)?;
    let plans = unsafe {
        arena
            .byte_add(r.reserve::<CallerMmsCandidateReportPlan<'static>>(c.maximum_reports)?)
            .cast::<CallerMmsCandidateReportPlan<'static>>()
    };
    let mapping = unsafe {
        arena
            .byte_add(r.reserve::<CallerMmsReportMemberMapping<'static>>(count)?)
            .cast::<CallerMmsReportMemberMapping<'static>>()
    };
    let values = unsafe {
        arena
            .byte_add(r.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_members)?)
            .cast::<CallerMmsWriteBuffer<'static>>()
    };
    let packets = unsafe {
        arena
            .byte_add(r.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_reports)?)
            .cast::<CallerMmsWriteBuffer<'static>>()
    };
    let lengths = unsafe {
        arena
            .byte_add(r.reserve::<usize>(c.maximum_reports)?)
            .cast::<usize>()
    };
    let inclusion = unsafe {
        arena
            .byte_add(r.reserve::<u8>(c.maximum_data_set_members.div_ceil(8))?)
            .cast::<u8>()
    };
    let vbytes = unsafe {
        arena
            .byte_add(r.reserve::<u8>(c.maximum_members.checked_mul(c.maximum_value_bytes)?)?)
            .cast::<u8>()
    };
    let pbytes = unsafe {
        arena
            .byte_add(r.reserve::<u8>(c.maximum_reports.checked_mul(c.maximum_packet_bytes)?)?)
            .cast::<u8>()
    };
    for n in 0..count {
        unsafe {
            mapping.add(n).write(EMPTY_MAPPING);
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
            lengths.add(n).write(0);
            packets
                .add(n)
                .write(CallerMmsWriteBuffer::new(slice::from_raw_parts_mut(
                    pbytes.add(n * c.maximum_packet_bytes),
                    c.maximum_packet_bytes,
                )));
        }
    }
    Some(State {
        magic: MAGIC,
        length,
        config: c,
        plans: unsafe { slice::from_raw_parts_mut(plans, c.maximum_reports) },
        mapping: unsafe { slice::from_raw_parts_mut(mapping, count) },
        values: unsafe { slice::from_raw_parts_mut(values, c.maximum_members) },
        packets: unsafe { slice::from_raw_parts_mut(packets, c.maximum_reports) },
        lengths: unsafe { slice::from_raw_parts_mut(lengths, c.maximum_reports) },
        inclusion: unsafe {
            slice::from_raw_parts_mut(inclusion, c.maximum_data_set_members.div_ceil(8))
        },
    })
}
/// End one workspace without freeing/scrubbing bytes or changing any model/journal/outbox.
/// # Safety
/// Exclusive original stable region, no live dispatch/references; serialized calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_candidate_reports_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    if unsafe { state(arena, length) }.is_none() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    unsafe {
        ptr::drop_in_place(arena.cast::<State>());
        arena.cast::<u64>().write(0);
    }
    0
}
pub(super) fn outside(regions: &[(*mut c_void, usize)], p: *const u8, n: usize) -> bool {
    valid_byte_range(p, n)
        && regions
            .iter()
            .all(|&(q, m)| !ranges_overlap(q.cast(), m, p, n))
}
pub(super) fn span<'a>(
    regions: &[(*mut c_void, usize)],
    value: OpenIec61850Bytes,
    maximum: usize,
) -> Option<&'a [u8]> {
    if value.length > maximum || !outside(regions, value.data, value.length) {
        return None;
    }
    Some(if value.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(value.data, value.length) }
    })
}
pub(in crate::arena_server) fn text<'a>(
    regions: &[(*mut c_void, usize)],
    value: OpenIec61850Bytes,
) -> Option<&'a str> {
    core::str::from_utf8(span(regions, value, 129)?).ok()
}
pub(super) fn header(
    regions: &[(*mut c_void, usize)],
    h: OpenIec61850ArenaCandidateReportHeader,
) -> Option<CallerIedReportHeader<'static>> {
    let class = match h.class_ {
        1 => ReportClass::Unbuffered,
        2 => ReportClass::Buffered,
        _ => return None,
    };
    if h.sequence > 65535 || h.subsequence > 65535 || h.buffer_overflow > 1 || h.more_segments > 1 {
        return None;
    }
    let time = span(regions, h.timestamp, 6)?;
    let id = span(regions, h.entry_id, 8)?;
    if !matches!(time.len(), 0 | 6) || !matches!(id.len(), 0 | 8) {
        return None;
    }
    let data_set = text(regions, h.data_set)?;
    Some(CallerIedReportHeader {
        report_id: text(regions, h.report_id)?,
        class,
        options: h.options,
        sequence: u16::try_from(h.sequence).ok(),
        timestamp: if time.is_empty() {
            None
        } else {
            time.try_into().ok()
        },
        data_set: (h.options[0] & 0x08 != 0).then_some(data_set),
        buffer_overflow: Some(h.buffer_overflow == 1),
        entry_id: if id.is_empty() {
            None
        } else {
            id.try_into().ok()
        },
        configuration_revision: Some(h.configuration_revision),
        subsequence: u16::try_from(h.subsequence).ok(),
        more_segments: h.more_segments == 1,
        member_count: h.member_count,
    })
}
/// Validate every array/span before any simultaneous owner borrow or private descriptor write.
pub(in crate::arena_server) unsafe fn validate(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaCandidateReportPublication,
) -> bool {
    let Some(extent) = p
        .count
        .checked_mul(mem::size_of::<OpenIec61850ArenaCandidateReportPlan>())
    else {
        return false;
    };
    if p.count > 1024
        || (p.count != 0 && (!p.plans.is_aligned() || !outside(regions, p.plans.cast(), extent)))
    {
        return false;
    }
    let plans = if p.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(p.plans, p.count) }
    };
    for plan in plans {
        if header(regions, plan.header).is_none() {
            return false;
        }
        let Some(extent) = plan
            .count
            .checked_mul(mem::size_of::<OpenIec61850ArenaCandidateReportMember>())
        else {
            return false;
        };
        if plan.count > 1024
            || (plan.count != 0
                && (!plan.members.is_aligned() || !outside(regions, plan.members.cast(), extent)))
        {
            return false;
        }
        let members = if plan.count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(plan.members, plan.count) }
        };
        for m in members {
            if !valid_member(regions, *m) {
                return false;
            }
        }
    }
    true
}
pub(in crate::arena_server) unsafe fn with_plans<R>(
    regions: &[(*mut c_void, usize)],
    p: OpenIec61850ArenaCandidateReportPublication,
    now: u64,
    call: impl FnOnce(
        CallerMmsCandidatePublication<'_, 'static, 'static, 'static, 'static, 'static>,
    ) -> R,
) -> Result<R, i32> {
    let Some(s) = (unsafe { state(p.arena, p.length) }) else {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    };
    if p.count > s.config.maximum_reports {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let plans = if p.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(p.plans, p.count) }
    };
    let result = (|| {
        for (n, plan) in plans.iter().enumerate() {
            if plan.count > s.config.maximum_members {
                return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
            }
            let members = if plan.count == 0 {
                &[]
            } else {
                unsafe { slice::from_raw_parts(plan.members, plan.count) }
            };
            let start = n * s.config.maximum_members;
            for (offset, m) in members.iter().enumerate() {
                s.mapping[start + offset] =
                    parse_member(regions, *m, s.config.maximum_fields, s.config.maximum_depth)?;
            }
        }
        for (n, plan) in plans.iter().enumerate() {
            let start = n * s.config.maximum_members;
            let mapping =
                unsafe { slice::from_raw_parts(s.mapping.as_ptr().add(start), plan.count) };
            s.plans[n] = CallerMmsCandidateReportPlan {
                header: header(regions, plan.header).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
                members: mapping,
                not_before: plan.not_before,
                deadline: plan.deadline,
            };
        }
        let (projection, encoding) =
            limits(s.config).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            super::with_queue(p.outbox, |outbox| {
                call(CallerMmsCandidatePublication {
                    outbox,
                    plans: &s.plans[..p.count],
                    projection,
                    encoding,
                    values: s.values,
                    packets: s.packets,
                    inclusion: s.inclusion,
                    lengths: s.lengths,
                    now,
                })
            })
        }
    })();
    s.plans.fill(EMPTY_PLAN);
    s.mapping.fill(EMPTY_MAPPING);
    result
}
pub(in crate::arena_server) fn valid_member(
    regions: &[(*mut c_void, usize)],
    m: OpenIec61850ArenaCandidateReportMember,
) -> bool {
    m.has_reference <= 1
        && m.has_reason <= 1
        && m.reason <= 255
        && (m.has_reference != 0 || m.reference.length == 0)
        && span(regions, m.alternate_access, 1_048_576).is_some()
        && text(regions, m.reference).is_some()
}
pub(in crate::arena_server) fn parse_member(
    regions: &[(*mut c_void, usize)],
    m: OpenIec61850ArenaCandidateReportMember,
    fields: usize,
    depth: usize,
) -> Result<CallerMmsReportMemberMapping<'static>, i32> {
    let encoded =
        span(regions, m.alternate_access, 1_048_576).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    let selection = if encoded.is_empty() {
        None
    } else {
        Some(
            BorrowedAlternateAccess::decode_field(
                encoded,
                VariableAccessLimits {
                    max_items: fields.min(1024),
                    max_alternate_access_depth: depth,
                    ..Default::default()
                },
            )
            .map_err(|_| crate::OPENIEC61850_STATUS_MALFORMED_INPUT)?,
        )
    };
    Ok(CallerMmsReportMemberMapping {
        index: m.index,
        source: m.source,
        selection,
        reference: if m.has_reference == 0 {
            None
        } else {
            Some(text(regions, m.reference).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?)
        },
        reason: if m.has_reason == 0 {
            None
        } else {
            u8::try_from(m.reason).ok()
        },
    })
}
