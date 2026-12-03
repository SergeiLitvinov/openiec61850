//! Fixed event workspace over the original projection detector and report runtime.
use super::{ARGUMENT, STATE, c_void, mem, ptr, slice};
use crate::{
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaCandidateReportMember,
    OpenIec61850ArenaReportOutboxLayout,
    arena_server::reports::outbox::{Regions, candidates, snapshots},
    valid_byte_range,
};
use openiec61850_mms::{
    caller_ied::rcb::TriggerOptions,
    server::{
        CallerMmsEventBinding, CallerMmsReadLimits, CallerMmsReportEventStaging,
        CallerMmsReportMemberMapping, CallerMmsReportRuntime, CallerMmsWriteBuffer,
    },
};
const MAGIC: u64 = 0x6185_0a00_e0e0_0001;
const EMPTY_MEMBER: CallerMmsReportMemberMapping<'static> = CallerMmsReportMemberMapping {
    index: 0,
    source: 0,
    selection: None,
    reference: None,
    reason: None,
};
/// Explicit projection/detection capacities; this workspace has no queue or allocator.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaEventConfig {
    /// Ordered event declarations and final-value slots, 0..=1024.
    pub maximum_members: usize,
    /// Bytes per old/final projection and staged value, 1..=1048576.
    pub maximum_value_bytes: usize,
    /// AlternateAccess field/branch bound, 1..=65536.
    pub maximum_fields: usize,
    /// Data/selection depth, 1..=32.
    pub maximum_depth: usize,
    /// Data nodes per projected value, 1..=65536.
    pub maximum_nodes: usize,
    /// Shared per-pass projection work, 1..=1000000, not a time guarantee.
    pub maximum_work: usize,
    /// Explicit provisional branch Structure projection opt-in, zero/one.
    pub allow_branch_structure: u32,
}
/// One explicit declaration/update footprint; reason is detected, never taken from the member.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaEventBinding {
    /// Original Write source/index/selection. Reference is validated then replaced by copied RCB engineering.
    pub member: OpenIec61850ArenaCandidateReportMember,
    /// Shared TrgOps wire octet; reserved/padding bits must be zero.
    pub declaration: u32,
    /// Zero/one; explicit data-update footprint, including an equal-value update.
    pub updated: u32,
}
/// One transient caller event batch, with no retained application pointers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaEventStaging {
    /// Live exclusive event workspace base.
    pub arena: *mut c_void,
    /// Exact initialized extent, including supplied unused tail capacity.
    pub length: usize,
    /// Readable aligned immutable declarations outside all participating regions.
    pub bindings: *const OpenIec61850ArenaEventBinding,
    /// Complete ordered declaration count; zero commits a Write without detected events.
    pub count: usize,
}
#[repr(C)]
struct EventState {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaEventConfig,
    bindings: &'static mut [CallerMmsEventBinding<'static>],
    members: &'static mut [CallerMmsReportMemberMapping<'static>],
    values: &'static mut [CallerMmsWriteBuffer<'static>],
    comparison: &'static mut [u8],
}
fn projection(c: OpenIec61850ArenaEventConfig) -> Option<CallerMmsReadLimits> {
    candidates::limits(crate::OpenIec61850ArenaCandidateReportConfig {
        maximum_reports: 1,
        maximum_members: c.maximum_members,
        maximum_value_bytes: c.maximum_value_bytes,
        maximum_packet_bytes: c.maximum_value_bytes,
        maximum_data_set_members: c.maximum_members,
        maximum_fields: c.maximum_fields,
        maximum_depth: c.maximum_depth,
        maximum_nodes: c.maximum_nodes,
        maximum_work: c.maximum_work,
        allow_branch_structure: c.allow_branch_structure,
    })
    .map(|p| p.0)
}
fn offsets(r: &mut Regions, c: OpenIec61850ArenaEventConfig) -> Option<[usize; 5]> {
    Some([
        r.reserve::<CallerMmsEventBinding<'static>>(c.maximum_members)?,
        r.reserve::<CallerMmsReportMemberMapping<'static>>(c.maximum_members)?,
        r.reserve::<CallerMmsWriteBuffer<'static>>(c.maximum_members)?,
        r.reserve::<u8>(c.maximum_value_bytes.checked_mul(2)?)?,
        r.reserve::<u8>(c.maximum_value_bytes.checked_mul(c.maximum_members)?)?,
    ])
}
fn layout(c: OpenIec61850ArenaEventConfig) -> Option<OpenIec61850ArenaReportOutboxLayout> {
    projection(c)?;
    let mut r = Regions::new::<EventState>();
    offsets(&mut r, c)?;
    Some(r.layout())
}
unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut EventState> {
    if length < mem::size_of::<EventState>()
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(mem::align_of::<EventState>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let s = unsafe { &mut *arena.cast::<EventState>() };
    (s.length == length).then_some(s)
}
/// Query the exact event workspace extent/alignment for this binary; failure preserves output.
/// # Safety
/// Writable aligned output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_events_layout(
    c: OpenIec61850ArenaEventConfig,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    let Some(value) = layout(c) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Initialize caller-owned descriptors and projection scratch without allocation or I/O.
/// # Safety
/// Queried aligned exclusive fixed region with zero eight-byte header; serialize until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_events_init(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaEventConfig,
) -> i32 {
    let Some(required) = layout(c) else {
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
    let Some(value) = (unsafe { build(arena, length, c) }) else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<EventState>().write(value);
    }
    0
}
unsafe fn build(
    arena: *mut c_void,
    length: usize,
    c: OpenIec61850ArenaEventConfig,
) -> Option<EventState> {
    let mut r = Regions::new::<EventState>();
    let o = offsets(&mut r, c)?;
    let bindings = unsafe {
        arena
            .byte_add(o[0])
            .cast::<CallerMmsEventBinding<'static>>()
    };
    let members = unsafe {
        arena
            .byte_add(o[1])
            .cast::<CallerMmsReportMemberMapping<'static>>()
    };
    let values = unsafe { arena.byte_add(o[2]).cast::<CallerMmsWriteBuffer<'static>>() };
    let data = unsafe { arena.byte_add(o[4]).cast::<u8>() };
    for n in 0..c.maximum_members {
        unsafe {
            bindings.add(n).write(CallerMmsEventBinding {
                member: EMPTY_MEMBER,
                declaration: TriggerOptions::default(),
                updated: false,
            });
            members.add(n).write(EMPTY_MEMBER);
            values
                .add(n)
                .write(CallerMmsWriteBuffer::new(slice::from_raw_parts_mut(
                    data.add(n * c.maximum_value_bytes),
                    c.maximum_value_bytes,
                )));
        }
    }
    Some(EventState {
        magic: MAGIC,
        length,
        config: c,
        bindings: unsafe { slice::from_raw_parts_mut(bindings, c.maximum_members) },
        members: unsafe { slice::from_raw_parts_mut(members, c.maximum_members) },
        values: unsafe { slice::from_raw_parts_mut(values, c.maximum_members) },
        comparison: unsafe {
            slice::from_raw_parts_mut(arena.byte_add(o[3]).cast::<u8>(), c.maximum_value_bytes * 2)
        },
    })
}
/// Invalidate live workspace without freeing or scrubbing; no model/RCB state changes.
/// # Safety
/// Original exclusive fixed region, no active dispatch, serialized calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_events_deinit(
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
pub(in crate::arena_server) unsafe fn validate(
    regions: &[(*mut c_void, usize)],
    e: OpenIec61850ArenaEventStaging,
) -> bool {
    if e.count > 1024 || !snapshots::array(regions, e.bindings, e.count) {
        return false;
    }
    let bindings = if e.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(e.bindings, e.count) }
    };
    bindings.iter().all(|b| {
        b.updated <= 1
            && u8::try_from(b.declaration).is_ok_and(|v| TriggerOptions::from_wire(v).is_ok())
            && candidates::valid_member(regions, b.member)
    })
}
pub(in crate::arena_server) unsafe fn prepare<'a>(
    regions: &[(*mut c_void, usize)],
    e: OpenIec61850ArenaEventStaging,
    runtime: Option<&CallerMmsReportRuntime<'static, 'static, 'static>>,
) -> Result<CallerMmsReportEventStaging<'a, 'static, 'static>, i32> {
    let s = unsafe { state(e.arena, e.length) }.ok_or(STATE)?;
    if e.count > s.config.maximum_members {
        return Err(RESOURCE);
    }
    let bindings = if e.count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(e.bindings, e.count) }
    };
    for (n, b) in bindings.iter().enumerate() {
        let mut member = candidates::parse_member(
            regions,
            b.member,
            s.config.maximum_fields,
            s.config.maximum_depth,
        )?;
        if let Some(runtime) = runtime {
            if member.index >= runtime.changes().member_count() {
                return Err(ARGUMENT);
            }
            member.reference = runtime.changes().member_reference(member.index);
        }
        member.reason = None;
        s.bindings[n] = CallerMmsEventBinding {
            member,
            declaration: TriggerOptions::from_wire(
                u8::try_from(b.declaration).map_err(|_| ARGUMENT)?,
            )
            .map_err(|_| ARGUMENT)?,
            updated: b.updated != 0,
        };
    }
    let (previous, candidate) = s.comparison.split_at_mut(s.config.maximum_value_bytes);
    Ok(CallerMmsReportEventStaging {
        bindings: &s.bindings[..e.count],
        members: s.members,
        previous,
        candidate,
        values: s.values,
        projection: projection(s.config).ok_or(ARGUMENT)?,
    })
}
pub(in crate::arena_server) unsafe fn clear(arena: *mut c_void, length: usize) {
    if let Some(s) = unsafe { state(arena, length) } {
        s.bindings.fill(CallerMmsEventBinding {
            member: EMPTY_MEMBER,
            declaration: TriggerOptions::default(),
            updated: false,
        });
        s.members.fill(EMPTY_MEMBER);
    }
}
pub(in crate::arena_server) unsafe fn with_staging<R>(
    regions: &[(*mut c_void, usize)],
    e: OpenIec61850ArenaEventStaging,
    runtime: &mut CallerMmsReportRuntime<'static, 'static, 'static>,
    call: impl FnOnce(
        &mut CallerMmsReportRuntime<'static, 'static, 'static>,
        CallerMmsReportEventStaging<'_, 'static, 'static>,
    ) -> R,
) -> Result<R, i32> {
    let result =
        unsafe { prepare(regions, e, Some(runtime)) }.map(|staging| call(runtime, staging));
    unsafe { clear(e.arena, e.length) };
    result
}
