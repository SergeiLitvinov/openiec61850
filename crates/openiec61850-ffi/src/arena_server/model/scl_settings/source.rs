//! Borrowed C seed tables and offline SCL artifacts feed one original SGCB installer.
#[cfg(feature = "hosted")]
use super::STATE;
use super::{
    ARG, LIMIT, OpenIec61850ArenaReportOutboxLayout, OpenIec61850ArenaSclSettingConfig, Origin,
    boundary, c_void, initialize, layout, region,
};
#[cfg(feature = "hosted")]
use crate::OpenIec61850SclCallerPlan;
use crate::{OpenIec61850Bytes, ranges_overlap};
use core::slice;
use openiec61850_mms::server::setting_group::CallerSettingAttribute;

/// One immutable SG/SE pair and its complete shared declaration type.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSettingBinding {
    /// Exact committed SG domain and item identifiers, without terminators.
    pub committed_domain: OpenIec61850Bytes,
    /// Exact committed SG item identifier.
    pub committed_item: OpenIec61850Bytes,
    /// Exact private SE domain identifier.
    pub editable_domain: OpenIec61850Bytes,
    /// Exact private SE item identifier.
    pub editable_item: OpenIec61850Bytes,
    /// Complete TypeDescription TLV, not inferred from a process value.
    pub schema: OpenIec61850Bytes,
}
/// One SP.SGCB role/name/type declaration; array order is independent of role.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSettingAttribute {
    /// 1 NumOfSG,2 ActSG,3 EditSG,4 CnfEdit,5 LActTm,6 optional ResvTms.
    pub role: u32,
    /// Exact domain identifier.
    pub domain: OpenIec61850Bytes,
    /// Exact SP.SGCB item identifier.
    pub item: OpenIec61850Bytes,
    /// Complete TypeDescription TLV.
    pub schema: OpenIec61850Bytes,
}
/// Borrowed complete SGCB engineering and committed seeds, consumed during the call.
/// Carries no SCL origin, edit owner, private edits, activation policy or physical handler.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSettingPlan {
    /// SG/SE pair array.
    pub bindings: *const OpenIec61850ArenaSettingBinding,
    /// Positive pair count, within config.maximum_settings.
    pub binding_count: usize,
    /// Complete role/name/schema declarations.
    pub attributes: *const OpenIec61850ArenaSettingAttribute,
    /// Exactly five mandatory roles and optional ResvTms: 5..=6 records.
    pub attribute_count: usize,
    /// Group-major complete initial MMS Data TLVs; one per pair per group.
    pub values: *const OpenIec61850Bytes,
    /// Exactly groups * binding_count.
    pub value_count: usize,
    /// Positive committed group count within config.maximum_groups.
    pub groups: usize,
    /// One-based initial active group; protected target values must agree exactly.
    pub active_group: u32,
    /// Aggregate descriptor-array and pointed byte extents, 1..=16777216.
    /// Counts repeated spans each time; immutable inputs may share storage.
    pub maximum_source_bytes: usize,
}
#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    #[cfg(feature = "hosted")]
    Hosted(&'a OpenIec61850SclCallerPlan, usize),
    Borrowed(&'a OpenIec61850ArenaSettingPlan),
}
#[cfg_attr(
    not(feature = "hosted"),
    allow(
        clippy::unnecessary_wraps,
        clippy::trivially_copy_pass_by_ref,
        reason = "Shared source-adapter signatures retain hosted validation errors and borrowed return lifetimes"
    )
)]
impl Source<'_> {
    #[cfg(feature = "hosted")]
    fn hosted(&self) -> Result<&crate::scl_engineering::CallerSettingPlan, i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, i) => p.setting(*i).ok_or(ARG),
            Self::Borrowed(_) => Err(STATE),
        }
    }
    pub(super) fn bindings(&self) -> Result<usize, i32> {
        Ok(match self {
            Self::Borrowed(p) => p.binding_count,
            #[cfg(feature = "hosted")]
            Self::Hosted(..) => self.hosted()?.bindings.len(),
        })
    }
    pub(super) fn attributes(&self) -> Result<usize, i32> {
        Ok(match self {
            Self::Borrowed(p) => p.attribute_count,
            #[cfg(feature = "hosted")]
            Self::Hosted(..) => self.hosted()?.attributes.len(),
        })
    }
    pub(super) fn values(&self) -> Result<usize, i32> {
        Ok(match self {
            Self::Borrowed(p) => p.value_count,
            #[cfg(feature = "hosted")]
            Self::Hosted(..) => self.hosted()?.values.len(),
        })
    }
    pub(super) fn groups(&self) -> Result<usize, i32> {
        Ok(match self {
            Self::Borrowed(p) => p.groups,
            #[cfg(feature = "hosted")]
            Self::Hosted(..) => self.hosted()?.groups,
        })
    }
    pub(super) fn active(&self) -> Result<u16, i32> {
        match self {
            Self::Borrowed(p) => u16::try_from(p.active_group).map_err(|_| ARG),
            #[cfg(feature = "hosted")]
            Self::Hosted(..) => Ok(self.hosted()?.active),
        }
    }
    pub(super) fn origin(&self) -> Option<Origin> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(p, _) => Some(p.source_origin().clone()),
            Self::Borrowed(_) => None,
        }
    }
    // SAFETY: validation precedes these reads; immutable source extents remain live for the call.
    pub(super) unsafe fn binding(&self, i: usize) -> Result<[&[u8]; 5], i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(_, _) => Ok(self
                .hosted()?
                .bindings
                .get(i)
                .ok_or(ARG)?
                .text
                .each_ref()
                .map(Vec::as_slice)),
            Self::Borrowed(p) => {
                let b = unsafe { &*p.bindings.add(i) };
                Ok([
                    b.committed_domain,
                    b.committed_item,
                    b.editable_domain,
                    b.editable_item,
                    b.schema,
                ]
                .map(|s| unsafe { bytes(s) }))
            }
        }
    }
    pub(super) unsafe fn attribute(
        &self,
        i: usize,
    ) -> Result<(CallerSettingAttribute, [&[u8]; 3]), i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(_, _) => {
                let a = self.hosted()?.attributes.get(i).ok_or(ARG)?;
                Ok((a.role, a.text.each_ref().map(Vec::as_slice)))
            }
            Self::Borrowed(p) => {
                let a = unsafe { &*p.attributes.add(i) };
                Ok((
                    role(a.role)?,
                    [a.domain, a.item, a.schema].map(|s| unsafe { bytes(s) }),
                ))
            }
        }
    }
    pub(super) unsafe fn value(&self, i: usize) -> Result<&[u8], i32> {
        match self {
            #[cfg(feature = "hosted")]
            Self::Hosted(_, _) => Ok(self.hosted()?.values.get(i).ok_or(ARG)?),
            Self::Borrowed(p) => Ok(unsafe { bytes(*p.values.add(i)) }),
        }
    }
    // SAFETY: external source arrays/spans are readable. Validate protected owner ranges before reads.
    pub(super) unsafe fn validate(
        &self,
        protected: &[(*const u8, usize)],
        maximum_settings: usize,
        maximum_groups: usize,
    ) -> Result<(), i32> {
        #[cfg(feature = "hosted")]
        if let Self::Hosted(p, _) = self {
            if protected.iter().any(|r| p.overlaps_storage(r.0, r.1)) {
                return Err(ARG);
            }
            self.hosted()?;
            return Ok(());
        }
        let p = match self {
            Self::Borrowed(p) => p,
            #[cfg(feature = "hosted")]
            Self::Hosted(..) => unreachable!(),
        };
        if p.binding_count == 0
            || p.groups == 0
            || !(5..=6).contains(&p.attribute_count)
            || p.groups.checked_mul(p.binding_count) != Some(p.value_count)
            || p.active_group == 0
            || usize::try_from(p.active_group).map_or(true, |n| n > p.groups)
            || !(1..=16_777_216).contains(&p.maximum_source_bytes)
        {
            return Err(ARG);
        }
        self.active()?;
        if p.binding_count > maximum_settings || p.groups > maximum_groups {
            return Err(LIMIT);
        }
        let arrays = [
            region(p.bindings, p.binding_count).ok_or(ARG)?,
            region(p.attributes, p.attribute_count).ok_or(ARG)?,
            region(p.values, p.value_count).ok_or(ARG)?,
        ];
        let mut total = 0usize;
        let mut add = |r: (*const u8, usize)| -> Result<(), i32> {
            total = total
                .checked_add(r.1)
                .filter(|n| *n <= p.maximum_source_bytes)
                .ok_or(LIMIT)?;
            if protected.iter().any(|v| ranges_overlap(r.0, r.1, v.0, v.1)) {
                return Err(ARG);
            }
            Ok(())
        };
        for r in arrays {
            add(r)?;
        }
        for b in unsafe { slice::from_raw_parts(p.bindings, p.binding_count) } {
            for s in [
                b.committed_domain,
                b.committed_item,
                b.editable_domain,
                b.editable_item,
                b.schema,
            ] {
                add(region(s.data, s.length).ok_or(ARG)?)?;
            }
        }
        for a in unsafe { slice::from_raw_parts(p.attributes, p.attribute_count) } {
            role(a.role)?;
            for s in [a.domain, a.item, a.schema] {
                add(region(s.data, s.length).ok_or(ARG)?)?;
            }
        }
        for s in unsafe { slice::from_raw_parts(p.values, p.value_count) } {
            add(region(s.data, s.length).ok_or(ARG)?)?;
        }
        Ok(())
    }
}
fn role(value: u32) -> Result<CallerSettingAttribute, i32> {
    match value {
        1 => Ok(CallerSettingAttribute::Number),
        2 => Ok(CallerSettingAttribute::Active),
        3 => Ok(CallerSettingAttribute::Edit),
        4 => Ok(CallerSettingAttribute::Confirm),
        5 => Ok(CallerSettingAttribute::LastActivation),
        6 => Ok(CallerSettingAttribute::Reservation),
        _ => Err(ARG),
    }
}
// SAFETY: caller-provided validated readable extent; NULL is accepted only for zero.
unsafe fn bytes<'a>(s: OpenIec61850Bytes) -> &'a [u8] {
    if s.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(s.data, s.length) }
    }
}
/// Query the existing SGCB region from plain borrowed C seed/declaration arrays.
/// declaration_bytes reserves optional inactive banks as in the SCL extended layout.
/// # Safety
/// Readable source arrays/spans; aligned writable out disjoint from every source extent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_setting_layout(
    plan: OpenIec61850ArenaSettingPlan,
    c: OpenIec61850ArenaSclSettingConfig,
    declaration_bytes: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    boundary(|| {
        let source = Source::Borrowed(&plan);
        unsafe {
            source.validate(
                &[region(out, 1).ok_or(ARG)?],
                c.maximum_settings,
                c.maximum_groups,
            )?;
        };
        let l = layout(source, c, declaration_bytes)?;
        unsafe { out.write(l.public) };
        Ok(())
    })
}
/// Install fresh SGCB/private/committed state through the original shared seed installer.
/// Copies all source bytes, retains no source pointers and performs no activation/model mutation.
/// No SCL origin is asserted. Use the existing setting command/value/activation/IED APIs afterwards.
/// # Safety
/// Readable source arrays/spans and original live model, exclusive queried zero-prefix aligned
/// region, all source extents outside model/region. Keep model and region stable until deinit.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit original model/region plus source and declaration-bank budgets"
)]
pub unsafe extern "C" fn openiec61850_arena_setting_init(
    plan: OpenIec61850ArenaSettingPlan,
    c: OpenIec61850ArenaSclSettingConfig,
    declaration_bytes: usize,
    model: *mut c_void,
    model_length: usize,
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| unsafe {
        initialize(
            Source::Borrowed(&plan),
            c,
            declaration_bytes,
            model,
            model_length,
            arena,
            length,
        )
    })
}

/// Prepare a new declaration bank from a plain borrowed plan; values/active selection are not imported.
/// Uses the original pending-bank publication rules. Does not publish, activate, edit or mutate the model.
/// Carries no SCL origin; only an explicit later SCL declaration publication can establish one.
/// Replacing an inactive hosted source proof may release it, as with the SCL staging API.
/// # Safety
/// Readable source arrays/spans outside the complete live exclusive setting/model regions.
/// Serialize all related settings/model/engineering operations; source is released after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_setting_stage_declaration(
    arena: *mut c_void,
    length: usize,
    plan: OpenIec61850ArenaSettingPlan,
) -> i32 {
    boundary(|| unsafe { super::declarations::stage(Source::Borrowed(&plan), arena, length) })
}
