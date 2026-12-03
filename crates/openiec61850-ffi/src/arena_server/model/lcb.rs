//! Fixed native LG workspace, with no second LCB, journal, codec or transport implementation.
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OpenIec61850ArenaLogBinding, OpenIec61850ArenaReportOutboxLayout,
    OpenIec61850ArenaServerRcbPolicy, OpenIec61850Bytes,
    arena_server::reports::outbox::{Regions, candidates, snapshots},
    valid_byte_range,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::{
    server::{
        CallerMmsLcbAttribute as A, CallerMmsLcbBinding, CallerMmsLcbMetadata,
        CallerMmsLcbReadTarget, CallerMmsLogCommand,
    },
    variable_access::WriteResult,
};
pub(super) mod catalog;
mod lifecycle;
pub use catalog::*;
pub use lifecycle::*;
pub(super) mod dispatch;
pub use dispatch::*;
const MAGIC: u64 = 0x6185_0a00_16cb_0003;
/// Native per-operation LG metadata/workspace; every span is transient and external to owners.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbEndpoint {
    /// Original initialized LG service workspace.
    pub arena: *mut c_void,
    /// Exact initialized extent.
    pub length: usize,
    /// Original LCB and independent event workspace for process Writes.
    pub log: OpenIec61850ArenaLogBinding,
    /// Exact MMS domain.
    pub domain: OpenIec61850Bytes,
    /// Logical node identifier.
    pub logical_node: OpenIec61850Bytes,
    /// Original LCB name.
    pub name: OpenIec61850Bytes,
    /// Fixed dataset reference.
    pub data_set: OpenIec61850Bytes,
    /// Exact original domain journal reference.
    pub log_reference: OpenIec61850Bytes,
    /// Separate trusted LG Read/Write/configuration-lease permissions and error profile.
    /// Uses the same bit contract as the existing native RCB policy, not an RCB reservation.
    pub policy: OpenIec61850ArenaServerRcbPolicy,
}
#[repr(C)]
pub(super) struct StateData {
    magic: u64,
    length: usize,
    pub(super) maximum: usize,
    pub(super) source_namespace: u64,
    pub(super) metadata: Option<CallerMmsLcbMetadata>,
    pub(super) metadata_permissions: u32,
    names: [[u8; 64]; 11],
    directory: &'static mut [usize],
    pub(super) attributes: &'static mut [A],
    pub(super) read_targets: &'static mut [CallerMmsLcbReadTarget],
    pub(super) commands: &'static mut [CallerMmsLogCommand],
    pub(super) results: &'static mut [WriteResult],
}
fn layout(maximum: usize) -> Option<OpenIec61850ArenaReportOutboxLayout> {
    if !(1..=64).contains(&maximum) {
        return None;
    }
    let mut r = Regions::new::<StateData>();
    r.reserve::<usize>(maximum + 11)?;
    r.reserve::<A>(maximum)?;
    r.reserve::<CallerMmsLcbReadTarget>(maximum)?;
    r.reserve::<CallerMmsLogCommand>(maximum)?;
    r.reserve::<WriteResult>(maximum)?;
    Some(r.layout())
}
pub(super) unsafe fn state<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut StateData> {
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
/// Query fixed caller-region LG scratch for 1..=64 Read targets/attributes/commands per request.
/// # Safety
/// Writable aligned output, preserved on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_service_layout(
    maximum: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARGUMENT;
    }
    let Some(value) = layout(maximum) else {
        return ARGUMENT;
    };
    unsafe {
        out.write(value);
    }
    0
}
/// Initialize reusable Read-target/attribute/command/result arrays without allocation or I/O.
/// # Safety
/// Queried aligned exclusive extent with zero eight-byte header, stable until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_service_init(
    arena: *mut c_void,
    length: usize,
    maximum: usize,
) -> i32 {
    let Some(required) = layout(maximum) else {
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
    let Some(value) = (unsafe { build(arena, length, maximum) }) else {
        return ARGUMENT;
    };
    unsafe {
        arena.cast::<StateData>().write(value);
    }
    0
}
unsafe fn build(arena: *mut c_void, length: usize, maximum: usize) -> Option<StateData> {
    let mut r = Regions::new::<StateData>();
    let directory = unsafe {
        arena
            .byte_add(r.reserve::<usize>(maximum + 11)?)
            .cast::<usize>()
    };
    for i in 0..maximum + 11 {
        unsafe {
            directory.add(i).write(0);
        }
    }
    let attributes = unsafe { arena.byte_add(r.reserve::<A>(maximum)?).cast::<A>() };
    let read_targets = unsafe {
        arena
            .byte_add(r.reserve::<CallerMmsLcbReadTarget>(maximum)?)
            .cast::<CallerMmsLcbReadTarget>()
    };
    let commands = unsafe {
        arena
            .byte_add(r.reserve::<CallerMmsLogCommand>(maximum)?)
            .cast::<CallerMmsLogCommand>()
    };
    let results = unsafe {
        arena
            .byte_add(r.reserve::<WriteResult>(maximum)?)
            .cast::<WriteResult>()
    };
    for i in 0..maximum {
        unsafe {
            attributes.add(i).write(A::Enabled);
            read_targets
                .add(i)
                .write(CallerMmsLcbReadTarget::Attribute(A::Enabled));
            commands.add(i).write(CallerMmsLogCommand::Enable(false));
            results.add(i).write(WriteResult::Success);
        }
    }
    Some(StateData {
        magic: MAGIC,
        length,
        maximum,
        source_namespace: 0,
        metadata: None,
        metadata_permissions: 0,
        names: [[0; 64]; 11],
        directory: unsafe { slice::from_raw_parts_mut(directory, maximum + 11) },
        attributes: unsafe { slice::from_raw_parts_mut(attributes, maximum) },
        read_targets: unsafe { slice::from_raw_parts_mut(read_targets, maximum) },
        commands: unsafe { slice::from_raw_parts_mut(commands, maximum) },
        results: unsafe { slice::from_raw_parts_mut(results, maximum) },
    })
}
/// End idle service scratch without changing any LCB/model/history or freeing/scrubbing bytes.
/// # Safety
/// Original exclusive initialized workspace with no active dispatch or views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_service_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(state) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    state.magic = 0;
    unsafe {
        ptr::drop_in_place(state);
    }
    0
}
pub(super) fn binding<'a>(
    regions: &[(*mut c_void, usize)],
    endpoint: OpenIec61850ArenaLcbEndpoint,
) -> Option<CallerMmsLcbBinding<'a>> {
    let b = CallerMmsLcbBinding {
        domain: candidates::text(regions, endpoint.domain)?,
        logical_node: candidates::text(regions, endpoint.logical_node)?,
        name: candidates::text(regions, endpoint.name)?,
        data_set: candidates::text(regions, endpoint.data_set)?,
        log_reference: candidates::text(regions, endpoint.log_reference)?,
    };
    b.attribute_into(A::Enabled, 64, &mut [0; 64]).ok()?;
    Some(b)
}

/// Explicit local history schema and independent LG discovery/schema disclosure permissions.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbMetadataConfig {
    /// Positive maximum opaque EntryID octets, <= INT32_MAX; zero disables only with other fields zero.
    pub maximum_entry_id: u32,
    /// Zero: four-octet TimeOfDay; one: six-octet TimeOfDay including date.
    pub includes_date: u32,
    /// Bit 0 name/domain discovery, bit 1 type disclosure; other bits zero. Independent of Read/Write.
    pub permissions: u32,
}
/// Configure/disable explicit LG metadata on idle service scratch, without changing LCB/history.
/// Retained history is checked against this profile before LG service schema/value disclosure.
/// The caller must use the declared ID/time profile for every journal insertion path.
/// # Safety
/// Original exclusive initialized workspace, no active dispatch, callbacks or retained views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_service_metadata(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaLcbMetadataConfig,
) -> i32 {
    if i32::try_from(config.maximum_entry_id).is_err()
        || config.includes_date > 1
        || config.permissions & !3 != 0
        || (config.maximum_entry_id == 0 && (config.includes_date != 0 || config.permissions != 0))
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    s.metadata = (config.maximum_entry_id != 0).then_some(CallerMmsLcbMetadata {
        maximum_entry_id: config.maximum_entry_id,
        includes_date: config.includes_date != 0,
    });
    s.metadata_permissions = config.permissions;
    0
}
