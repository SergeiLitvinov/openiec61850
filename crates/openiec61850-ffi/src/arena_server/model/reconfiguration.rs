//! Native final-registry/catalog/LCB admission over the original Rust transaction.
use super::{data_limits, journal, lcb, lcb_group::Slots, model_state, variable_limits};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaLcbCatalog,
    OpenIec61850ArenaLcbDestinationConfig, OpenIec61850ArenaLcbDestinationInput,
    OpenIec61850ArenaLcbEndpoint, OpenIec61850ArenaNamedListIdentity,
    OpenIec61850ArenaReportOutboxLayout, OpenIec61850Bytes, OpenIec61850SclDataSetPlan,
    arena_server::{
        log_control, rcb,
        reports::outbox::{Regions, snapshots},
    },
};
use core::{
    ffi::c_void,
    mem::{self, MaybeUninit},
    ptr, slice,
};
use openiec61850_mms::{
    caller_ied::rcb::TriggerOptions,
    server::{
        CallerMmsLcbDestinationConfig, CallerMmsLcbReconfiguration,
        CallerMmsLcbReconfigurationSlot, CallerMmsLogCommand, CallerMmsReadLimits,
        CallerNamedListIdentity, CallerNamedListUpdate, CallerNamedListUpdateSlot,
    },
};
mod storage;
pub use storage::*;
mod engineering;
mod frame;
mod guards;
mod regions;
mod reports;
pub(in crate::arena_server) use reports::CommitGuard;
mod publication;
mod services;
mod transports;
pub use frame::*;
#[cfg(feature = "hosted")]
pub(in crate::arena_server::model) use publication::Admission as PublicationAdmission;
pub use publication::{
    OpenIec61850ArenaBrcbHistoryReconfiguration, OpenIec61850ArenaBrcbHistoryReconfigurations,
    OpenIec61850ArenaModelProducerReconfiguration,
};
#[cfg(feature = "hosted")]
pub(in crate::arena_server) use reports::commit_guarded;
#[cfg(feature = "hosted")]
pub(in crate::arena_server::model) use reports::commit_mode;
pub use reports::*;
pub use services::*;
pub use transports::*;
type Region = (*mut c_void, usize);
type Target<'a> = CallerMmsLcbReconfiguration<'a, 'a, 'static, 'static, 'static>;
struct Native<'a> {
    catalog: &'a mut lcb::catalog::StateData,
    lg: &'a mut lcb::StateData,
    start: usize,
    selected: usize,
    count: usize,
}
/// Exact fixed capacities; source/model quotas additionally apply.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReconfigurationConfig {
    /// Definition operations, 1..64.
    pub maximum_updates: usize,
    /// Distinct original LCB/catalog/LG triples, 1..64.
    pub maximum_controls: usize,
    /// Total catalog positions across controls, 1..4096.
    pub maximum_catalog_entries: usize,
    /// Complete staged Define bytes per operation, 1..1048576.
    pub maximum_definition_bytes: usize,
    /// Original commands per control, 1..64.
    pub maximum_commands: usize,
}
/// Trusted local engineering operation; protected static lists may be replaced/removed.
/// Remote management policy is unchanged. All used spans are transient.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaNamedListUpdate {
    /// 1 create, 2 replace, 3 remove.
    pub kind: u32,
    /// Original captured version for replace/remove; zero for create.
    pub expected: OpenIec61850ArenaNamedListIdentity,
    /// Original visibility identity, not authentication.
    pub association: u64,
    /// 0 global, 1 proposed AA owner; zero for remove/plan source.
    pub has_owner: u32,
    /// Proposed owner when has_owner=1, otherwise zero.
    pub owner: u64,
    /// Proposed deletion flag, zero/one; zero for remove/plan source.
    pub deletable: u32,
    /// Optional immutable SCL plan. Definition must then be empty, with global/non-deletable
    /// ownership. Original source schemas are checked against the actual model.
    pub plan: *const OpenIec61850SclDataSetPlan,
    /// Complete Define PDU for generic create/replace when plan=null; invoke ID ignored.
    pub definition: OpenIec61850Bytes,
}
/// One original-engine command, applied only after disabled member rebinding.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLogCommand {
    /// 1 Enable (value 0/1), 2 Triggers (wire octet), 3 Period (unsigned32 milliseconds).
    pub kind: u32,
    /// Exact command payload.
    pub value: u32,
}
/// Replace a complete fixed-count catalog and committed selection using original owners.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbReconfiguration {
    /// Original LG/control. Fixed DatSet/LogRef/events are unused; catalog is authoritative.
    pub endpoint: OpenIec61850ArenaLcbEndpoint,
    /// Original catalog and its complete current journal/read-policy inputs.
    pub catalog: OpenIec61850ArenaLcbCatalog,
    /// Complete proposed copied configurations, normally catalog.count. The resized commit
    /// supplies an explicit final count for this array and inputs.
    pub entries: *const OpenIec61850ArenaLcbDestinationConfig,
    /// Complete proposed original journal/read-policy inputs, normally catalog.count.
    /// Record/events are unused here; supply fresh producer inputs on later dispatch/poll.
    pub inputs: *const OpenIec61850ArenaLcbDestinationInput,
    /// Proposed selected position.
    pub selected: usize,
    /// Original captured dataset identity for the currently selected destination.
    pub expected: OpenIec61850ArenaNamedListIdentity,
    /// Definition operation position, or SIZE_MAX to retain expected.
    pub definition_update: usize,
    /// Transient original command array; no callback or driver call occurs.
    pub commands: *const OpenIec61850ArenaLogCommand,
    /// 0..maximum_commands; every original control must already be disabled.
    pub command_count: usize,
}
/// Complete transient request; outputs must be external to every owner and input.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReconfiguration {
    /// Definition operations; null only for count zero.
    pub updates: *const OpenIec61850ArenaNamedListUpdate,
    /// 0..maximum_updates.
    pub update_count: usize,
    /// Distinct original control/catalog triples; null only for count zero.
    pub controls: *const OpenIec61850ArenaLcbReconfiguration,
    /// 0..maximum_controls.
    pub control_count: usize,
    /// Writable update_count identities in request order; remove writes all zeros.
    pub definition_identities: *mut OpenIec61850ArenaNamedListIdentity,
    /// Writable control_count committed captured identities.
    pub control_identities: *mut OpenIec61850ArenaNamedListIdentity,
}
#[repr(C)]
struct StateData {
    magic: u64,
    length: usize,
    config: OpenIec61850ArenaReconfigurationConfig,
    regions: &'static mut [Region],
    kinds: &'static mut [u8],
    updates: &'static mut [MaybeUninit<CallerNamedListUpdate<'static>>],
    staging: &'static mut [CallerNamedListUpdateSlot<'static>],
    definitions: &'static mut [Option<CallerNamedListIdentity>],
    targets: &'static mut [MaybeUninit<Target<'static>>],
    native: &'static mut [MaybeUninit<Native<'static>>],
    candidates: &'static mut [CallerMmsLcbReconfigurationSlot],
    old: &'static mut [Option<CallerMmsLcbDestinationConfig>],
    proposed: &'static mut [Option<CallerMmsLcbDestinationConfig>],
    identities: &'static mut [CallerNamedListIdentity],
    commands: &'static mut [CallerMmsLogCommand],
    entries: &'static mut [Option<lcb::catalog::Stored>],
    reports: reports::Memory,
}
