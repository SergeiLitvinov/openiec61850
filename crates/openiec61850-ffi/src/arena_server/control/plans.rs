//! Borrowed C declarations and hosted artifacts use the original control-plan engine.
use super::{ARG, LIMIT, OpenIec61850Bytes, STATE, c_void, region};
use crate::ranges_overlap;
#[cfg(feature = "hosted")]
use crate::{OpenIec61850SclCallerPlan, OpenIec61850SclControlPlan};
use core::{mem, slice};
use openiec61850_mms::{
    server::{
        CallerMmsModel,
        control::ControlModel,
        control_service::{
            CallerMmsControlService, ControlBindingPlan, ControlBindingPlanAttribute,
            ControlBindingPlanError, ControlBindingPlanLimits, ControlBindingRole,
            ControlPlanInstallation, ControlServiceError, ControlServiceLimits,
        },
    },
    variable_access::ObjectName,
};

/// One borrowed immutable CO declaration; no live command or authorization is imported.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaControlPlanAttribute {
    /// 1 Oper, 2 ctlModel, 3 SBO, 4 SBOw, 5 Cancel; order is independent of role.
    pub role: u32,
    /// Exact MMS domain identifier, without a terminator.
    pub domain: OpenIec61850Bytes,
    /// Exact MMS item identifier, including the FC mapping.
    pub item: OpenIec61850Bytes,
    /// Complete resolved TypeDescription TLV; never inferred from a current value.
    pub schema: OpenIec61850Bytes,
}
/// Borrowed bounded CO binding plan; consumed only during initialization.
/// This describes engineering intent, not SCL origin, authenticity or normative acceptance.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaControlPlan {
    /// 1 direct normal, 2 SBO normal, 3 direct enhanced, 4 SBO enhanced.
    pub mode: u32,
    /// Aggregate domain/item/schema byte bound, 1..=16777216.
    pub maximum_encoded_bytes: usize,
    /// Readable array of 2..=4 complete role/name/schema descriptors.
    pub attributes: *const OpenIec61850ArenaControlPlanAttribute,
    /// Descriptor count; exact roles/topology must match mode and the original target.
    pub count: usize,
}
pub(in crate::arena_server) fn check_source(
    source: (*const u8, usize),
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
) -> Result<(), i32> {
    if ranges_overlap(source.0, source.1, arena.cast(), length)
        || ranges_overlap(source.0, source.1, model.cast(), model_length)
    {
        Err(ARG)
    } else {
        Ok(())
    }
}
fn disjoint(
    source: (*const u8, usize),
    mut protected: impl Iterator<Item = (*const u8, usize)>,
) -> Result<(), i32> {
    if protected.any(|r| ranges_overlap(source.0, source.1, r.0, r.1)) {
        Err(ARG)
    } else {
        Ok(())
    }
}
fn mode(value: u32) -> Result<ControlModel, i32> {
    match value {
        1 => Ok(ControlModel::Direct),
        2 => Ok(ControlModel::SelectBeforeOperate),
        3 => Ok(ControlModel::DirectEnhanced),
        4 => Ok(ControlModel::SelectBeforeOperateEnhanced),
        _ => Err(ARG),
    }
}
fn failure(error: &ControlBindingPlanError) -> i32 {
    match error {
        ControlBindingPlanError::Limits
        | ControlBindingPlanError::Endpoint(ControlServiceError::Capacity { .. }) => LIMIT,
        _ => STATE,
    }
}
// SAFETY: external C contract supplies readable initialized spans; validation excludes mutable owners.
unsafe fn bytes<'a>(span: OpenIec61850Bytes) -> &'a [u8] {
    if span.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(span.data, span.length) }
    }
}
#[derive(Clone, Copy)]
pub(in crate::arena_server) enum Plan<'a> {
    #[cfg(feature = "hosted")]
    Hosted(&'a OpenIec61850SclControlPlan),
    Borrowed(&'a OpenIec61850ArenaControlPlan),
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
    // SAFETY: the source is readable throughout the call, before mutable owner references exist.
    pub(in crate::arena_server) unsafe fn validate(
        &self,
        protected: &[(*const u8, usize)],
    ) -> Result<(), i32> {
        unsafe { self.validate_regions(&protected.iter().copied()) }
    }
    pub(in crate::arena_server) unsafe fn validate_regions(
        &self,
        protected: &(impl Iterator<Item = (*const u8, usize)> + Clone),
    ) -> Result<(), i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p) => {
                if (*protected).clone().any(|r| p.overlaps_storage(r.0, r.1)) {
                    Err(ARG)
                } else {
                    Ok(())
                }
            }
            Self::Borrowed(p) => {
                mode(p.mode)?;
                if !(2..=4).contains(&p.count)
                    || !(1..=16_777_216).contains(&p.maximum_encoded_bytes)
                {
                    return Err(ARG);
                }
                disjoint(
                    region(p.attributes, p.count).ok_or(ARG)?,
                    (*protected).clone(),
                )?;
                let rows = unsafe { slice::from_raw_parts(p.attributes, p.count) };
                let mut total = 0usize;
                for row in rows {
                    if !(1..=5).contains(&row.role) {
                        return Err(ARG);
                    }
                    for span in [row.domain, row.item, row.schema] {
                        total = total
                            .checked_add(span.length)
                            .filter(|n| *n <= p.maximum_encoded_bytes)
                            .ok_or(LIMIT)?;
                        disjoint(
                            region(span.data, span.length).ok_or(ARG)?,
                            (*protected).clone(),
                        )?;
                    }
                }
                Ok(())
            }
        }
    }
    // SAFETY: validate has checked all descriptor/span ranges against the mutable owners.
    // The common engine returns bindings into model/references, never the temporary plan rows.
    pub(in crate::arena_server) unsafe fn install<'name, 'memory>(
        &self,
        model: &CallerMmsModel<'_, 'name, '_, '_>,
        references: &'name mut [u8],
        mut installation: ControlPlanInstallation<'memory>,
    ) -> Result<CallerMmsControlService<'name, 'memory>, i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p) => p.install(model, references, installation),
            Self::Borrowed(p) => {
                installation.policy.model = mode(p.mode)?;
                unsafe { p.with_plan(|plan| plan.install(model, references, installation)) }
            }
        }
    }
    // SAFETY: source ranges were checked against all mutable owners before preparation.
    pub(in crate::arena_server) unsafe fn bind<'name>(
        &self,
        model: &CallerMmsModel<'_, 'name, '_, '_>,
        references: &'name mut [u8],
    ) -> Result<openiec61850_mms::server::control_service::ControlBinding<'name>, i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p) => p.binding(model, references),
            Self::Borrowed(p) => unsafe { p.with_plan(|plan| plan.bind(model, references)) },
        }
    }
}
#[derive(Clone, Copy)]
pub(in crate::arena_server) enum Plans<'a> {
    #[cfg(feature = "hosted")]
    Hosted(&'a OpenIec61850SclCallerPlan),
    Borrowed(&'a [OpenIec61850ArenaControlPlan]),
}
impl Plans<'_> {
    pub(in crate::arena_server) fn len(&self) -> usize {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p) => p.controls().len(),
            Self::Borrowed(p) => p.len(),
        }
    }
    pub(in crate::arena_server) fn iter(&self) -> impl Iterator<Item = Plan<'_>> {
        (0..self.len()).map(move |i| match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p) => Plan::Hosted(&p.controls()[i]),
            Self::Borrowed(p) => Plan::Borrowed(&p[i]),
        })
    }
    // SAFETY: immutable C source stays readable through validation/initialization.
    pub(in crate::arena_server) unsafe fn validate(
        &self,
        protected: &[(*const u8, usize)],
    ) -> Result<(), i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p) => {
                if protected.iter().any(|r| p.overlaps_storage(r.0, r.1)) {
                    return Err(ARG);
                }
            }
            Self::Borrowed(p) => disjoint(
                (p.as_ptr().cast(), mem::size_of_val(*p)),
                protected.iter().copied(),
            )?,
        }
        for plan in self.iter() {
            unsafe { plan.validate(protected)? };
        }
        Ok(())
    }
}

impl OpenIec61850ArenaControlPlan {
    // SAFETY: external descriptors and byte spans were validated and remain readable.
    unsafe fn with_plan<T>(
        &self,
        action: impl FnOnce(ControlBindingPlan<'_>) -> Result<T, ControlBindingPlanError>,
    ) -> Result<T, i32> {
        let mut rows = [ControlBindingPlanAttribute {
            role: ControlBindingRole::Operate,
            name: ObjectName::VmdSpecific(b""),
            encoded_type: &[],
        }; 4];
        for (out, input) in rows
            .iter_mut()
            .zip(unsafe { slice::from_raw_parts(self.attributes, self.count) })
        {
            *out = ControlBindingPlanAttribute {
                role: match input.role {
                    1 => ControlBindingRole::Operate,
                    2 => ControlBindingRole::Model,
                    3 => ControlBindingRole::Select,
                    4 => ControlBindingRole::SelectWithValue,
                    5 => ControlBindingRole::Cancel,
                    _ => return Err(ARG),
                },
                name: ObjectName::DomainSpecific {
                    domain_id: unsafe { bytes(input.domain) },
                    item_id: unsafe { bytes(input.item) },
                },
                encoded_type: unsafe { bytes(input.schema) },
            };
        }
        let plan = ControlBindingPlan::attach(
            &rows[..self.count],
            mode(self.mode)?,
            ControlBindingPlanLimits {
                service: ControlServiceLimits::default(),
                maximum_encoded_bytes: self.maximum_encoded_bytes,
            },
        )
        .map_err(|e| failure(&e))?;
        action(plan).map_err(|e| failure(&e))
    }
}
