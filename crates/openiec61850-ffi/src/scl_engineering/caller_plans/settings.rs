//! Original complete committed setting tables and declarations, without working/session state.
use super::{
    ARGUMENT, OpenIec61850SclCallerPlan, SMALL, boundary, read_caller_plan, region, separate,
};
use core::ptr;
use openiec61850_mms::{
    server::setting_group::CallerSettingAttribute, variable_access::ObjectName,
};
use openiec61850_server::fixed_model::CallerIedPlan;
pub(crate) struct Binding {
    pub text: [Vec<u8>; 5],
}
pub(crate) struct Attribute {
    pub text: [Vec<u8>; 3],
    pub role: CallerSettingAttribute,
}
pub(crate) struct Setting {
    pub bindings: Vec<Binding>,
    pub attributes: Vec<Attribute>,
    pub values: Vec<Vec<u8>>,
    pub active: u16,
    pub edit_timeout_ms: u64,
    pub groups: usize,
}
fn name(n: ObjectName<'_>) -> (Vec<u8>, Vec<u8>) {
    let ObjectName::DomainSpecific { domain_id, item_id } = n else {
        unreachable!("source view constructs domain-specific names")
    };
    (domain_id.to_vec(), item_id.to_vec())
}
pub(super) fn export(plan: &CallerIedPlan) -> Vec<Setting> {
    plan.setting_groups()
        .map(|s| Setting {
            bindings: s
                .bindings()
                .map(|b| {
                    let (sgd, sgi) = name(b.committed);
                    let (sed, sei) = name(b.editable);
                    Binding {
                        text: [sgd, sgi, sed, sei, b.encoded_type.to_vec()],
                    }
                })
                .collect(),
            attributes: s
                .attributes()
                .map(|a| {
                    let (d, i) = name(a.name);
                    Attribute {
                        text: [d, i, a.encoded_type.to_vec()],
                        role: a.role,
                    }
                })
                .collect(),
            values: s.values().map(<[u8]>::to_vec).collect(),
            active: s.active_group(),
            edit_timeout_ms: s.edit_timeout_ms(),
            groups: s.group_count(),
        })
        .collect()
}
/// Original supported SGCB topology and initial active selection; no edit owner is exported.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclCallerSettingInfo {
    /// Original SG/SE pairs.
    pub bindings: usize,
    /// Original committed groups.
    pub groups: usize,
    /// Original SGCB attributes, including optional ResvTms.
    pub attributes: usize,
    /// Group-major initial value cells.
    pub values: usize,
    /// One-based source initial active group.
    pub active_group: u32,
}
/// Copied SGCB role and name/schema lengths.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclCallerSettingAttributeInfo {
    /// 1 NumOfSG,2 ActSG,3 EditSG,4 CnfEdit,5 LActTm,6 ResvTms.
    pub role: u32,
    /// Domain/item/full TypeDescription byte lengths.
    pub octets: [usize; 3],
}
impl OpenIec61850SclCallerPlan {
    pub(crate) fn setting(&self, index: usize) -> Option<&Setting> {
        self.settings.get(index)
    }
}
/// Copy the source edit reservation duration in milliseconds. Errors preserve output.
/// # Safety
/// Original immutable plan and aligned writable output outside all plan capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_setting_edit_timeout_ms(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let r = region(out, 1).ok_or(ARGUMENT)?;
        if p.overlaps_storage(r.0, r.1) {
            return Err(ARGUMENT);
        }
        let s = p.setting(index).ok_or(ARGUMENT)?;
        unsafe { out.write(s.edit_timeout_ms) };
        Ok(())
    })
}
/// Copy complete original setting topology, preserving output on error.
/// # Safety
/// Original immutable plan and aligned writable output outside all plan capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_setting_info(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    out: *mut OpenIec61850SclCallerSettingInfo,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let r = region(out, 1).ok_or(ARGUMENT)?;
        if p.overlaps_storage(r.0, r.1) {
            return Err(ARGUMENT);
        }
        let s = p.setting(index).ok_or(ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850SclCallerSettingInfo {
                bindings: s.bindings.len(),
                groups: s.groups,
                attributes: s.attributes.len(),
                values: s.values.len(),
                active_group: u32::from(s.active),
            });
        }
        Ok(())
    })
}
/// Copy original SGCB role and complete domain/item/schema lengths.
/// # Safety
/// Original immutable plan and aligned writable output outside all plan capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_setting_attribute_info(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    attribute: usize,
    out: *mut OpenIec61850SclCallerSettingAttributeInfo,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let r = region(out, 1).ok_or(ARGUMENT)?;
        if p.overlaps_storage(r.0, r.1) {
            return Err(ARGUMENT);
        }
        let a = p
            .setting(index)
            .and_then(|s| s.attributes.get(attribute))
            .ok_or(ARGUMENT)?;
        let role = match a.role {
            CallerSettingAttribute::Number => 1,
            CallerSettingAttribute::Active => 2,
            CallerSettingAttribute::Edit => 3,
            CallerSettingAttribute::Confirm => 4,
            CallerSettingAttribute::LastActivation => 5,
            CallerSettingAttribute::Reservation => 6,
        };
        unsafe {
            out.write(OpenIec61850SclCallerSettingAttributeInfo {
                role,
                octets: a.text.each_ref().map(Vec::len),
            });
        }
        Ok(())
    })
}
/// Copy original bytes without terminator. Kind 1 binding fields 0 SG domain,1 SG item,2 SE
/// domain,3 SE item,4 complete schema; kind 2 SGCB fields 0 domain,1 item,2 schema; kind 3
/// group-major initial cell BER with field 0. Element selects original binding/attribute/cell.
/// SMALL writes required only; every other refusal preserves outputs.
/// # Safety
/// Original immutable plan; writable buffer/required disjoint and outside all plan capacities.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_setting_copy(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    kind: u32,
    element: usize,
    field: usize,
    out: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let p = unsafe { read_caller_plan(plan)? };
        let regions = [
            region(out, capacity).ok_or(ARGUMENT)?,
            region(required, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) || regions.iter().any(|r| p.overlaps_storage(r.0, r.1)) {
            return Err(ARGUMENT);
        }
        let s = p.setting(index).ok_or(ARGUMENT)?;
        let v = match kind {
            1 => s.bindings.get(element).and_then(|b| b.text.get(field)),
            2 => s.attributes.get(element).and_then(|a| a.text.get(field)),
            3 if field == 0 => s.values.get(element),
            _ => None,
        }
        .ok_or(ARGUMENT)?;
        if capacity < v.len() {
            unsafe {
                required.write(v.len());
            }
            return Err(SMALL);
        }
        if !v.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(v.as_ptr(), out, v.len());
            }
        }
        unsafe {
            required.write(v.len());
        }
        Ok(())
    })
}
