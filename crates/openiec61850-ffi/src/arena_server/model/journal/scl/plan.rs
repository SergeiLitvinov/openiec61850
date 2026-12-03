//! Plain journal declaration through the original name/tag validator and empty store installer.
use super::{
    ARG, OpenIec61850ArenaJournalStoreConfig, OpenIec61850ArenaSclJournalLayout, Origin, c_void,
    journal_init, journal_layout, region,
};
#[cfg(feature = "hosted")]
use crate::OpenIec61850SclCallerPlan;
use crate::{
    OpenIec61850Bytes,
    arena_server::model::producer_seed::{bytes, disjoint},
};
/// Fresh original journal metadata; carries no records, restored history or SCL source identity.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalSeed {
    /// Unique nonzero fresh journal lifetime namespace; never reuse after reinitialization.
    pub namespace: u64,
    /// Exact MMS journal domain identifier.
    pub domain: OpenIec61850Bytes,
    /// Exact journal item identifier.
    pub item: OpenIec61850Bytes,
    /// Original logged variable tag; names/tag are copied during initialization.
    pub variable: OpenIec61850Bytes,
}
#[derive(Clone, Copy)]
pub(super) enum Plan<'a> {
    #[cfg(feature = "hosted")]
    Hosted(&'a OpenIec61850SclCallerPlan, usize),
    Borrowed(&'a OpenIec61850ArenaJournalSeed),
}
#[cfg_attr(
    not(feature = "hosted"),
    allow(
        clippy::unnecessary_wraps,
        clippy::trivially_copy_pass_by_ref,
        reason = "Shared source-adapter signatures retain hosted validation errors and borrowed return lifetimes"
    )
)]
impl Plan<'_> {
    pub(super) unsafe fn validate(self, protected: &[(*const u8, usize)]) -> Result<(), i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, _) => {
                if protected.iter().any(|r| p.overlaps_storage(r.0, r.1)) {
                    return Err(ARG);
                }
            }
            Self::Borrowed(p) => {
                if p.namespace == 0 {
                    return Err(ARG);
                }
                for span in [p.domain, p.item, p.variable] {
                    if span.length > 256 {
                        return Err(ARG);
                    }
                    disjoint(region(span.data, span.length).ok_or(ARG)?, protected)?;
                }
            }
        }
        Ok(())
    }
    pub(super) unsafe fn fields(&self) -> Result<[&[u8]; 3], i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => Ok(p.journal(*i).ok_or(ARG)?.text.each_ref().map(Vec::as_slice)),
            Self::Borrowed(p) => Ok([p.domain, p.item, p.variable].map(|v| unsafe { bytes(v) })),
        }
    }
    pub(super) fn index(self) -> usize {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(_, i) => i,
            Self::Borrowed(_) => usize::MAX,
        }
    }
    pub(super) fn origin(self) -> Option<Origin> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, _) => Some(p.source_origin().clone()),
            Self::Borrowed(_) => None,
        }
    }
    pub(super) fn plan_origin(self) -> Option<Origin> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, _) => Some(p.startup_origin().clone()),
            Self::Borrowed(_) => None,
        }
    }
}
/// Query journal/checkpoint storage from plain C domain/item/tag metadata.
/// # Safety
/// Readable spans; aligned writable out disjoint from each source extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_seed_layout(
    plan: OpenIec61850ArenaJournalSeed,
    config: OpenIec61850ArenaJournalStoreConfig,
    out: *mut OpenIec61850ArenaSclJournalLayout,
) -> i32 {
    unsafe { journal_layout(Plan::Borrowed(&plan), config, out) }
}
/// Install a fresh empty journal and source checkpoint, without allocation or graph provenance.
/// Reuse existing journal operations/check/deinit APIs; NULL graph checks runtime lineage only.
/// # Safety
/// Readable spans outside both exclusive queried aligned zero-prefix regions, stable through deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_seed_init(
    plan: OpenIec61850ArenaJournalSeed,
    config: OpenIec61850ArenaJournalStoreConfig,
    journal: *mut c_void,
    journal_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
) -> i32 {
    unsafe {
        journal_init(
            Plan::Borrowed(&plan),
            config,
            plan.namespace,
            journal,
            journal_length,
            checkpoint,
            checkpoint_length,
            None,
        )
    }
}

/// Retained records and append positions from one application-owned checkpoint.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaJournalSeedHistory {
    /// Readable aligned array of retained records in append order.
    pub records: *const super::OpenIec61850ArenaJournalCheckpointRecord,
    /// Number of retained records.
    pub count: usize,
    /// Inclusive first retained position.
    pub retained_from: u64,
    /// Exclusive end position.
    pub next_position: u64,
}

/// Restore a journal and bind it to the supplied model seed without allocating.
/// The application verifies the checkpoint belongs to the seed and its history namespace.
/// Failure leaves both regions inactive.
/// # Safety
/// Same region and seed requirements as seed init. The record array and encoded spans
/// must be readable and immutable for the call, outside both writable regions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_journal_seed_restore(
    plan: OpenIec61850ArenaJournalSeed,
    config: OpenIec61850ArenaJournalStoreConfig,
    journal: *mut c_void,
    journal_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    history: OpenIec61850ArenaJournalSeedHistory,
) -> i32 {
    unsafe {
        journal_init(
            Plan::Borrowed(&plan),
            config,
            plan.namespace,
            journal,
            journal_length,
            checkpoint,
            checkpoint_length,
            Some(history),
        )
    }
}

impl OpenIec61850ArenaJournalSeed {
    pub(in crate::arena_server::model) unsafe fn validate(
        self,
        protected: &[(*const u8, usize)],
    ) -> Result<(), i32> {
        unsafe { Plan::Borrowed(&self).validate(protected) }
    }
}
