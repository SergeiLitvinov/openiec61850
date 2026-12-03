//! Persistent owned engineering and transient original-owner resolution for native LCBs.
use super::{ARGUMENT, OpenIec61850ArenaLcbMetadataConfig, STATE};
use crate::{OpenIec61850ArenaEventStaging, OpenIec61850ArenaJournalBinding, OpenIec61850Bytes};
use core::{ffi::c_void, mem::MaybeUninit};
use openiec61850_mms::server::{CallerMmsLcbDestination, CallerMmsLcbDestinationConfig};
type Region = (*mut c_void, usize);
type Destination<'a> = CallerMmsLcbDestination<'a, 'static, 'static, 'static>;
pub(in crate::arena_server::model) mod storage;
pub use storage::*;
mod runtime;
pub(in crate::arena_server::model) use runtime::{Prepared, Runtime};
pub(in crate::arena_server::model) mod group;
pub(in crate::arena_server::model) use group::{compatible, inspect, resolve};
mod dispatch;
pub use dispatch::*;
mod poll;
pub use poll::*;

/// One allowed DatSet/LogRef pair copied into caller-owned catalog memory at initialization.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbDestinationConfig {
    /// Nonempty printable ASCII reference, at most 129 bytes; copied, never retained as a pointer.
    pub data_set: OpenIec61850Bytes,
    /// Exact original domain/item journal reference, copied, at most 129 bytes.
    pub log_reference: OpenIec61850Bytes,
    /// Producer projection member bound, 0..=1024.
    pub members: usize,
    /// Explicit selected history schema and independent disclosure permissions.
    pub metadata: OpenIec61850ArenaLcbMetadataConfig,
}
/// Per-dispatch original owners and producer plan at the corresponding catalog position.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbDestinationInput {
    /// Original journal, record and independent ReadJournal permissions; not retained.
    pub journal: OpenIec61850ArenaJournalBinding,
    /// Actual producer declaration/projection for this entry's dataset, not retained.
    pub events: OpenIec61850ArenaEventStaging,
}
/// Reuse initialized catalog text/selection with a fresh immutable array of original owners.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLcbCatalog {
    /// Original initialized catalog region.
    pub arena: *mut c_void,
    /// Exact original extent.
    pub length: usize,
    /// Transient aligned input array outside every participating complete region.
    pub inputs: *const OpenIec61850ArenaLcbDestinationInput,
    /// Must equal the initialized catalog count.
    pub count: usize,
}
#[derive(Clone)]
pub(in crate::arena_server::model) struct Stored {
    pub(in crate::arena_server::model) config: CallerMmsLcbDestinationConfig,
    pub(in crate::arena_server::model) permissions: u32,
}
#[repr(C)]
pub(in crate::arena_server::model) struct StateData {
    magic: u64,
    length: usize,
    pub(in crate::arena_server::model) count: usize,
    pub(in crate::arena_server::model) selected: usize,
    pub(in crate::arena_server::model) source_namespace: u64,
    pub(in crate::arena_server::model) entries: &'static mut [Option<Stored>],
    destinations: &'static mut [MaybeUninit<Destination<'static>>],
    regions: &'static mut [Region],
}
