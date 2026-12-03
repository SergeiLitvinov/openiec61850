//! One caller-region membership/validation/scheduling engine for original client/server arenas.
use crate::{
    OPENIEC61850_STATUS_CANCELLED as CANCELLED, OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG,
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OPENIEC61850_STATUS_OPERATION_FAILED as FAILED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850ArenaClientIo, arena_support::Clock,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::runner::{CallerMmsGroupSchedule, CallerMmsGroupStop, MmsPhase};
use openiec61850_platform::{
    AdmissionError, AdmissionLimits, AdmissionSnapshot, Cancellation, OperationContext,
    OperationStop,
};
mod memory;
use memory::{arena_region, load, preflight, usage};
pub(crate) use memory::{layout, out_region};
pub(crate) type Region = (*const u8, usize);
#[derive(Clone, Copy)]
pub(crate) enum Role {
    Client,
    #[cfg(feature = "caller-server")]
    Server,
}
impl Role {
    fn magic(self) -> u64 {
        match self {
            Self::Client => 0x6185_0a00_6700_0002,
            #[cfg(feature = "caller-server")]
            Self::Server => 0x6185_0a00_6700_0001,
        }
    }
    fn minimum(self) -> usize {
        match self {
            Self::Client => crate::arena_client::group_minimum(),
            #[cfg(feature = "caller-server")]
            Self::Server => crate::arena_server::group_minimum(),
        }
    }
    unsafe fn metadata(self, member: Member) -> Option<Metadata> {
        match self {
            Self::Client => unsafe {
                crate::arena_client::group_metadata(member.arena, member.length)
            },
            #[cfg(feature = "caller-server")]
            Self::Server => unsafe {
                crate::arena_server::group_metadata(member.arena, member.length)
            },
        }
    }
}
pub(crate) struct Metadata {
    pub phase: MmsPhase,
    pub stopped: bool,
}
#[derive(Clone, Copy)]
pub(crate) struct Config {
    pub abi_version: u32,
    pub capacity: usize,
    pub limits: AdmissionLimits,
    pub deadline_ms: u64,
}
pub(crate) struct Layout {
    pub bytes: usize,
    pub alignment: usize,
}
#[derive(Clone, Copy)]
pub(crate) struct Member {
    pub arena: *mut c_void,
    pub length: usize,
    pub io: OpenIec61850ArenaClientIo,
    pub context_bytes: usize,
    pub buffered_octets: usize,
}
#[derive(Clone, Copy)]
pub(crate) struct Token {
    pub owner: *const c_void,
    pub slot: usize,
    pub generation: u64,
}
pub(crate) struct Info {
    pub usage: AdmissionSnapshot,
    pub eligible: usize,
    pub capacity: usize,
    pub failure_kind: u32,
}
pub(crate) struct Poll<E> {
    pub token: Option<Token>,
    pub member_status: i32,
    pub event: E,
    pub stop: Option<CallerMmsGroupStop>,
}
#[repr(C)]
struct Header {
    magic: u64,
    length: usize,
    config: Config,
    schedule: CallerMmsGroupSchedule,
}
#[derive(Clone, Copy)]
struct Slot {
    member: Member,
    generation: u64,
    occupied: bool,
    running: bool,
}
const EMPTY: Slot = Slot {
    member: Member {
        arena: ptr::null_mut(),
        length: 0,
        io: OpenIec61850ArenaClientIo {
            context: ptr::null_mut(),
            receive: None,
            transmit: None,
        },
        context_bytes: 0,
        buffered_octets: 0,
    },
    generation: 0,
    occupied: false,
    running: false,
};
struct Cancel(bool);
impl Cancellation for Cancel {
    fn is_cancelled(&self) -> bool {
        self.0
    }
}
pub(crate) fn stop_status(stop: CallerMmsGroupStop) -> (i32, u32) {
    match stop {
        CallerMmsGroupStop::Context(OperationStop::Cancelled) => (CANCELLED, 3),
        CallerMmsGroupStop::Context(OperationStop::DeadlineElapsed) => (FAILED, 1),
        CallerMmsGroupStop::Clock => (FAILED, 2),
        CallerMmsGroupStop::Admission(_) => (LIMIT, 4),
    }
}
fn slot(slots: &mut [Slot], token: Token, pointer: *mut c_void) -> Result<&mut Slot, i32> {
    if token.owner != pointer.cast_const() {
        return Err(STATE);
    }
    slots
        .get_mut(token.slot)
        .filter(|s| s.occupied && s.generation == token.generation && token.generation != 0)
        .ok_or(STATE)
}
/// All raw memory callers retain this build's stable exclusive initialized group and owners.
pub(crate) unsafe fn init(
    pointer: *mut c_void,
    length: usize,
    config: Config,
    role: Role,
) -> Result<(), i32> {
    let value = layout(config).ok_or(ARG)?;
    arena_region(pointer, length).ok_or(ARG)?;
    if length < value.bytes || !pointer.addr().is_multiple_of(value.alignment) {
        return Err(ARG);
    }
    let magic = unsafe { pointer.cast::<u64>().read() };
    if magic == Role::Client.magic() {
        return Err(STATE);
    }
    #[cfg(feature = "caller-server")]
    if magic == Role::Server.magic() {
        return Err(STATE);
    }
    let schedule = CallerMmsGroupSchedule::with_limits(
        config.capacity,
        config.deadline_ms,
        config.limits,
        AdmissionSnapshot {
            connections: 0,
            handshakes: 0,
            buffered_octets: 0,
        },
    )
    .map_err(|_| ARG)?;
    unsafe {
        let slots = memory::slots_pointer(pointer);
        for i in 0..config.capacity {
            slots.add(i).write(EMPTY);
        }
        pointer.cast::<Header>().write(Header {
            magic: role.magic(),
            length,
            config,
            schedule,
        });
    }
    Ok(())
}
unsafe fn checked<'a>(
    pointer: *mut c_void,
    length: usize,
    role: Role,
    output: Region,
    candidate: Option<Member>,
) -> Result<(&'a mut Header, &'a mut [Slot]), i32> {
    let group = arena_region(pointer, length).ok_or(ARG)?;
    if !crate::abi_support::separate(&[group, output]) {
        return Err(ARG);
    }
    let (header, slots) = unsafe { load(pointer, length, role) }?;
    unsafe { preflight(slots, group, output, candidate, role) }?;
    Ok((header, slots))
}
pub(crate) unsafe fn attach(
    pointer: *mut c_void,
    length: usize,
    role: Role,
    member: Member,
    now_ms: u64,
    output: Region,
) -> Result<Token, i32> {
    unsafe { attach_when(pointer, length, role, member, now_ms, output, || Ok(true)) }?.ok_or(STATE)
}

/// Only the slot commit follows a successful admission callback.
pub(crate) unsafe fn attach_when(
    pointer: *mut c_void,
    length: usize,
    role: Role,
    member: Member,
    now_ms: u64,
    output: Region,
    accept: impl FnOnce() -> Result<bool, i32>,
) -> Result<Option<Token>, i32> {
    let (header, slots) = unsafe { checked(pointer, length, role, output, Some(member)) }?;
    if let Some(stop) = header.schedule.stopped() {
        return Err(stop_status(stop).0);
    }
    let index = slots.iter().position(|s| !s.occupied).ok_or(LIMIT)?;
    let generation = slots[index].generation.checked_add(1).ok_or(LIMIT)?;
    #[cfg(feature = "caller-server")]
    if matches!(role, Role::Server)
        && let Some((id, _)) =
            unsafe { crate::arena_server::service_owner(member.arena, member.length) }?
    {
        unsafe { available_id(slots, member, id) }?;
    }
    let snapshot = unsafe { usage(slots, Some(member), role) }.map_err(|_| LIMIT)?;
    header
        .config
        .limits
        .check_usage(snapshot)
        .map_err(|_| LIMIT)?;
    let clock = Clock(now_ms);
    let cancel = Cancel(false);
    header
        .schedule
        .checkpoint(OperationContext::new(
            header.config.deadline_ms,
            &clock,
            &cancel,
        ))
        .map_err(|s| stop_status(s).0)?;
    if !accept()? {
        return Ok(None);
    }
    slots[index] = Slot {
        member,
        generation,
        occupied: true,
        running: true,
    };
    Ok(Some(Token {
        owner: pointer.cast_const(),
        slot: index,
        generation,
    }))
}
#[cfg(feature = "caller-server")]
unsafe fn available_id(slots: &[Slot], member: Member, id: u64) -> Result<(), i32> {
    for other in slots
        .iter()
        .filter(|s| s.occupied && s.member.arena != member.arena)
    {
        if unsafe { crate::arena_server::service_owner(other.member.arena, other.member.length) }?
            .is_some_and(|(used, _)| used == id)
        {
            return Err(STATE);
        }
    }
    Ok(())
}
#[cfg(feature = "caller-server")]
pub(crate) unsafe fn service_member(
    pointer: *mut c_void,
    length: usize,
    token: Token,
    id: u64,
) -> Result<Member, i32> {
    let (_, slots) = unsafe { checked(pointer, length, Role::Server, (ptr::null(), 0), None) }?;
    let member = slot(slots, token, pointer)?.member;
    unsafe { available_id(slots, member, id) }?;
    Ok(member)
}
pub(crate) unsafe fn member(
    pointer: *mut c_void,
    length: usize,
    role: Role,
    token: Token,
    output: Region,
    detach: bool,
) -> Result<Member, i32> {
    let (_, slots) = unsafe { checked(pointer, length, role, output, None) }?;
    let slot = slot(slots, token, pointer)?;
    let member = slot.member;
    if detach {
        slot.occupied = false;
        slot.running = false;
        slot.member = EMPTY.member;
    }
    Ok(member)
}
pub(crate) unsafe fn poll<E: Default>(
    pointer: *mut c_void,
    length: usize,
    role: Role,
    now_ms: u64,
    cancelled: u32,
    output: Region,
    execute: impl FnOnce(Member) -> (i32, E, bool),
) -> Result<Poll<E>, i32> {
    if cancelled > 1 {
        return Err(ARG);
    }
    let (header, slots) = unsafe { checked(pointer, length, role, output, None) }?;
    let clock = Clock(now_ms);
    let cancel = Cancel(cancelled != 0);
    let context = OperationContext::new(header.config.deadline_ms, &clock, &cancel);
    let selected = header.schedule.select(
        context,
        || unsafe { usage(slots, None, role) },
        |i| slots[i].occupied && slots[i].running,
    );
    let mut result = Poll {
        token: None,
        member_status: 0,
        event: E::default(),
        stop: None,
    };
    let index = match selected {
        Ok(Some(i)) => i,
        Ok(None) => return Ok(result),
        Err(stop) => {
            result.stop = Some(stop);
            return Ok(result);
        }
    };
    let slot = &mut slots[index];
    let (status, event, running) = execute(slot.member);
    slot.running = running;
    result.token = Some(Token {
        owner: pointer.cast_const(),
        slot: index,
        generation: slot.generation,
    });
    result.member_status = status;
    result.event = event;
    Ok(result)
}
pub(crate) unsafe fn info(
    pointer: *mut c_void,
    length: usize,
    role: Role,
    output: Region,
) -> Result<Info, i32> {
    let (header, slots) = unsafe { checked(pointer, length, role, output, None) }?;
    Ok(Info {
        usage: unsafe { usage(slots, None, role) }.map_err(|_| LIMIT)?,
        eligible: slots.iter().filter(|s| s.occupied && s.running).count(),
        capacity: header.config.capacity,
        failure_kind: header.schedule.stopped().map_or(0, |s| stop_status(s).1),
    })
}
pub(crate) unsafe fn deinit(pointer: *mut c_void, length: usize, role: Role) -> Result<(), i32> {
    let (_, slots) = unsafe { load(pointer, length, role) }?;
    if slots.iter().any(|s| s.occupied) {
        return Err(STATE);
    }
    unsafe { ptr::write_bytes(pointer.cast::<u8>(), 0, length) };
    Ok(())
}
