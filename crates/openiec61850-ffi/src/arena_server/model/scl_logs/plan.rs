//! Plain log engineering over the original complete LG/model/static-list/journal installer.
use super::{
    ARG, OpenIec61850ArenaSclLogConfig, OpenIec61850ArenaSclLogInstance,
    OpenIec61850ArenaSclLogLayout, OpenIec61850Bytes, c_void, journal, layout_view, region, source,
};
#[cfg(feature = "hosted")]
use crate::OpenIec61850SclCallerPlan;
use crate::source_identity::Origin;
use crate::{
    OpenIec61850ArenaDataSetSeed, OpenIec61850ArenaJournalSeed,
    arena_server::model::producer_seed::{bytes as input, disjoint},
};
/// Complete fresh disabled LG engineering; no timers, records, application handlers or SCL proof.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLogSeed {
    /// Exact LG domain.
    pub domain: OpenIec61850Bytes,
    /// Exact logical node.
    pub logical_node: OpenIec61850Bytes,
    /// Exact LG name.
    pub name: OpenIec61850Bytes,
    /// Exact mapped static DataSet reference.
    pub data_set_reference: OpenIec61850Bytes,
    /// Exact mapped LogRef.
    pub log_reference: OpenIec61850Bytes,
    /// Complete static definition and ordered full base schemas.
    pub data_set: OpenIec61850ArenaDataSetSeed,
    /// Expected original journal namespace/name/tag; checked against the live journal checkpoint.
    pub journal: OpenIec61850ArenaJournalSeed,
    /// Original integrity milliseconds; no clock or timer is installed.
    pub integrity_period: u32,
    /// Original shared TrgOps wire octet; reserved bits must remain zero.
    pub trigger_options: u32,
}
#[derive(Clone, Copy)]
pub(super) enum Plan<'a> {
    #[cfg(feature = "hosted")]
    Hosted(&'a OpenIec61850SclCallerPlan, usize),
    Borrowed(&'a OpenIec61850ArenaLogSeed),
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
    pub(super) fn members(self) -> Result<usize, i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => Ok(p.log(i).ok_or(ARG)?.0.members),
            Self::Borrowed(p) => Ok(p.data_set.count),
        }
    }
    pub(super) fn period(self) -> Result<u32, i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => Ok(p.log(i).ok_or(ARG)?.0.period),
            Self::Borrowed(p) => Ok(p.integrity_period),
        }
    }
    pub(super) fn triggers(self) -> Result<u32, i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => Ok(p.log(i).ok_or(ARG)?.0.triggers),
            Self::Borrowed(p) => Ok(p.trigger_options),
        }
    }
    pub(super) fn origin(self) -> Option<Origin> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, _) => Some(p.source_origin().clone()),
            Self::Borrowed(_) => None,
        }
    }
    pub(super) unsafe fn fields(&self) -> Result<[&[u8]; 5], i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => Ok(p.log(*i).ok_or(ARG)?.0.text.each_ref().map(Vec::as_slice)),
            Self::Borrowed(p) => Ok([
                p.domain,
                p.logical_node,
                p.name,
                p.data_set_reference,
                p.log_reference,
            ]
            .map(|v| unsafe { input(v) })),
        }
    }
    pub(super) unsafe fn definition(&self) -> Result<&[u8], i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => Ok(p.log(*i).ok_or(ARG)?.1.encoded_definition()),
            Self::Borrowed(p) => Ok(unsafe { input(p.data_set.definition) }),
        }
    }
    pub(super) unsafe fn schema(&self, i: usize) -> Result<&[u8], i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, j) => Ok(p.log(*j).ok_or(ARG)?.1.schemas().get(i).ok_or(ARG)?),
            Self::Borrowed(p) => Ok(unsafe { input(*p.data_set.schemas.add(i)) }),
        }
    }
    pub(super) unsafe fn validate(self, protected: &[(*const u8, usize)]) -> Result<(), i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => {
                p.log(i).ok_or(ARG)?;
                if protected.iter().any(|r| p.overlaps_storage(r.0, r.1)) {
                    return Err(ARG);
                }
            }
            Self::Borrowed(p) => {
                unsafe {
                    p.data_set.validate(protected)?;
                    p.journal.validate(protected)?;
                }
                for v in [
                    p.domain,
                    p.logical_node,
                    p.name,
                    p.data_set_reference,
                    p.log_reference,
                ] {
                    if v.length > 256 {
                        return Err(ARG);
                    }
                    disjoint(region(v.data, v.length).ok_or(ARG)?, protected)?;
                }
            }
        }
        Ok(())
    }
    pub(super) unsafe fn bind(
        self,
        model: *mut c_void,
        length: usize,
    ) -> Result<
        (
            openiec61850_mms::server::CallerMmsModelVersion,
            openiec61850_mms::server::CallerNamedListIdentity,
        ),
        i32,
    > {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => unsafe {
                super::super::validate_report_source(model, length, p.log(i).ok_or(ARG)?.1)
            },
            Self::Borrowed(p) => unsafe {
                p.data_set.bind(
                    model,
                    length,
                    core::str::from_utf8(input(p.data_set_reference)).map_err(|_| ARG)?,
                )
            },
        }
    }
    pub(super) unsafe fn validate_journal(
        self,
        checkpoint: *const c_void,
        length: usize,
        store: *mut c_void,
        store_length: usize,
    ) -> Result<(), i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => unsafe {
                journal::validate_scl_source(
                    p,
                    p.log(i).ok_or(ARG)?.0.journal,
                    checkpoint,
                    length,
                    store,
                    store_length,
                )
            },
            Self::Borrowed(p) => unsafe {
                journal::validate_seed(p.journal, checkpoint, length, store, store_length)
            },
        }
    }
}
/// Query the original control/LG/catalog/schema workspace with explicit future catalog capacity.
/// # Safety
/// Readable source arrays/spans; aligned writable output outside every source extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_seed_layout(
    plan: OpenIec61850ArenaLogSeed,
    resources: OpenIec61850ArenaSclLogConfig,
    catalog_capacity: usize,
    out: *mut OpenIec61850ArenaSclLogLayout,
) -> i32 {
    unsafe { layout_view(Plan::Borrowed(&plan), resources, catalog_capacity, out) }
}
/// Install fresh original control/LG/catalog and tracked owner checkpoint from C engineering.
/// Validates full schemas, protected LG fields, exact static definition and actual journal lifetime.
/// No source pointer or graph proof is retained. Schema scratch is cleared before return.
/// # Safety
/// Readable sources outside complete disjoint original owners, queried zero-prefix targets,
/// checkpoint and writable queried schema scratch. Namespace must be unique/nonzero for this lifetime.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "Original tracked source/owners/capacity and explicit scratch regions"
)]
pub unsafe extern "C" fn openiec61850_arena_log_seed_init(
    plan: OpenIec61850ArenaLogSeed,
    resources: OpenIec61850ArenaSclLogConfig,
    catalog_capacity: usize,
    owner: OpenIec61850ArenaSclLogInstance,
    namespace: u64,
    checkpoint: *mut c_void,
    length: usize,
    schema: *mut c_void,
    schema_length: usize,
) -> i32 {
    unsafe {
        source::initialize_tracked(
            Plan::Borrowed(&plan),
            resources,
            catalog_capacity,
            owner,
            namespace,
            checkpoint,
            length,
            schema,
            schema_length,
        )
    }
}
