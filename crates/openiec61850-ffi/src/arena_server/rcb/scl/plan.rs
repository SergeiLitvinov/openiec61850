//! Fresh report engineering without an SCL handle; original RCB and DataSet engines only.
#[cfg(feature = "hosted")]
use super::config;
use super::{
    ARG, CallerMmsModelVersion, CallerNamedListIdentity, Config, OpenIec61850ArenaSclReportLayout,
    OpenIec61850ArenaServerRcbBinding, OpenIec61850ArenaServerRcbMember, Origin, Source, boundary,
    c_void, initialize_report, mem, region,
};
use crate::{
    OpenIec61850ArenaDataSetSeed,
    arena_server::model::producer_seed::{bytes as input, disjoint},
};
#[cfg(feature = "hosted")]
use crate::{OpenIec61850ArenaSclReportConfig, OpenIec61850SclCallerPlan};
/// Borrowed fresh RCB engineering and exact complete DataSet definition/base schemas.
/// No owner/history/sequence, SCL identity, authorization or I/O is imported.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportSeed {
    /// Unique nonzero fresh lifetime namespace; never reuse on reinitialization.
    pub instance_namespace: u64,
    /// Existing RCB engineering/resources. sequence must be zero for fresh construction.
    pub config: crate::OpenIec61850ArenaServerRcbConfig,
    /// Exact original domain/LN/name/RptID/DatSet strings.
    pub binding: OpenIec61850ArenaServerRcbBinding,
    /// Readable config.members ordered descriptors; no pointers are retained after initialization.
    pub members: *const OpenIec61850ArenaServerRcbMember,
    /// Complete original static definition and ordered full base schemas.
    pub data_set: OpenIec61850ArenaDataSetSeed,
}
#[derive(Clone, Copy)]
pub(super) enum Plan<'a> {
    #[cfg(feature = "hosted")]
    Hosted(
        &'a OpenIec61850SclCallerPlan,
        usize,
        OpenIec61850ArenaSclReportConfig,
    ),
    Borrowed(&'a OpenIec61850ArenaReportSeed),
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
    pub(super) fn config(self) -> Result<(Config, usize), i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i, c) => config(p, i, c),
            Self::Borrowed(p) => {
                if p.instance_namespace == 0
                    || p.config.sequence != 0
                    || p.config.members != p.data_set.count
                    || p.config.members > 1024
                {
                    return Err(ARG);
                }
                Ok((p.config, usize::MAX))
            }
        }
    }
    pub(super) fn namespace(self) -> u64 {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(_, _, c) => c.instance_namespace,
            Self::Borrowed(p) => p.instance_namespace,
        }
    }
    pub(super) fn origin(self) -> Option<Origin> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, _, _) => Some(p.source_origin().clone()),
            Self::Borrowed(_) => None,
        }
    }
    pub(super) unsafe fn validate(self, protected: &[(*const u8, usize)]) -> Result<(), i32> {
        self.config()?;
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, _, _) => {
                if protected.iter().any(|r| p.overlaps_storage(r.0, r.1)) {
                    return Err(ARG);
                }
            }
            Self::Borrowed(p) => {
                unsafe { p.data_set.validate(protected)? };
                let b = p.binding;
                for (v, max) in [b.domain, b.logical_node, b.name, b.report_id, b.data_set]
                    .into_iter()
                    .zip([64, 64, 64, 129, 129])
                {
                    if v.length > max {
                        return Err(ARG);
                    }
                    disjoint(region(v.data, v.length).ok_or(ARG)?, protected)?;
                }
                disjoint(region(p.members, p.config.members).ok_or(ARG)?, protected)?;
                for i in 0..p.config.members {
                    let m = unsafe { *p.members.add(i) };
                    if m.present > 1
                        || m.reference.length > 129
                        || (m.present == 0 && m.reference.length != 0)
                    {
                        return Err(ARG);
                    }
                    disjoint(
                        region(m.reference.data, m.reference.length).ok_or(ARG)?,
                        protected,
                    )?;
                }
            }
        }
        Ok(())
    }
    pub(super) unsafe fn fields(&self) -> Result<[&[u8]; 5], i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i, _) => {
                let (r, set) = p.report(*i).ok_or(ARG)?;
                Ok([
                    &r.domain,
                    &r.node,
                    &r.name,
                    &r.id,
                    set.reference().as_bytes(),
                ])
            }
            Self::Borrowed(p) => {
                let b = p.binding;
                Ok([b.domain, b.logical_node, b.name, b.report_id, b.data_set]
                    .map(|v| unsafe { input(v) }))
            }
        }
    }
    pub(super) unsafe fn member(self, i: usize) -> Result<OpenIec61850ArenaServerRcbMember, i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, index, _) => {
                let (r, _) = p.report(index).ok_or(ARG)?;
                let v = r.references.get(i).ok_or(ARG)?;
                Ok(OpenIec61850ArenaServerRcbMember {
                    present: u32::from(!v.is_empty()),
                    reference: super::bytes(v),
                })
            }
            Self::Borrowed(p) => Ok(unsafe { *p.members.add(i) }),
        }
    }
    pub(super) unsafe fn bind(
        self,
        model: *mut c_void,
        length: usize,
    ) -> Result<(CallerMmsModelVersion, CallerNamedListIdentity), i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i, _) => unsafe {
                crate::arena_server::model::validate_report_source(
                    model,
                    length,
                    p.report(i).ok_or(ARG)?.1,
                )
            },
            Self::Borrowed(p) => unsafe {
                p.data_set.bind(
                    model,
                    length,
                    core::str::from_utf8(input(p.binding.data_set)).map_err(|_| ARG)?,
                )
            },
        }
    }
}
/// Query original RCB/checkpoint storage with explicit future member capacity.
/// The reused layout's data_set field is SIZE_MAX because no SCL catalog index is present.
/// # Safety
/// Source arrays/spans readable; aligned writable out disjoint from each source extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_seed_layout(
    plan: OpenIec61850ArenaReportSeed,
    maximum_members: usize,
    out: *mut OpenIec61850ArenaSclReportLayout,
) -> i32 {
    boundary(|| {
        let source = Plan::Borrowed(&plan);
        unsafe { source.validate(&[region(out, 1).ok_or(ARG)?])? };
        let (c, set) = source.config()?;
        let rcb = super::super::layout_capacity(c, maximum_members).ok_or(ARG)?;
        unsafe {
            out.write(OpenIec61850ArenaSclReportLayout {
                rcb,
                source_bytes: mem::size_of::<Source>(),
                source_alignment: mem::align_of::<Source>(),
                members: c.members,
                data_set: set,
            });
        };
        Ok(())
    })
}
/// Install a fresh report through the original RCB/model/static-list admission transaction.
/// Input names/member references/schemas are consumed only during this call; workspace is cleared.
/// NULL graph in existing report_check verifies actual owners; a graph is never asserted here.
/// # Safety
/// Readable source spans/arrays outside all complete exclusive queried zero-prefix owners and
/// writable member workspace. Keep model, RCB and checkpoint fixed/live until separate deinit.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "Original independent model/RCB/checkpoint/member workspace ownership"
)]
pub unsafe extern "C" fn openiec61850_arena_report_seed_init(
    plan: OpenIec61850ArenaReportSeed,
    maximum_members: usize,
    model: *mut c_void,
    model_length: usize,
    rcb: *mut c_void,
    rcb_length: usize,
    checkpoint: *mut c_void,
    checkpoint_length: usize,
    members: *mut OpenIec61850ArenaServerRcbMember,
    member_capacity: usize,
) -> i32 {
    unsafe {
        initialize_report(
            Plan::Borrowed(&plan),
            Some(maximum_members),
            model,
            model_length,
            rcb,
            rcb_length,
            checkpoint,
            checkpoint_length,
            members,
            member_capacity,
        )
    }
}
