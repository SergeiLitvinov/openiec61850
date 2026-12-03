//! Copied native views; every output is checked against complete owned allocation capacities.
use super::{
    ARGUMENT, Arc, OpenIec61850SclCallerPlan, OpenIec61850SclCallerPlanInfo,
    OpenIec61850SclCallerSeedInfo, OpenIec61850SclControlAttributeInfo, OpenIec61850SclControlPlan,
    OpenIec61850SclControlPlanInfo, OpenIec61850SclDataSetPlan, OpenIec61850SclEngineering, SMALL,
    STATE, boundary, mem, ptr, ranges_overlap, region, separate, view,
};

fn overlaps(address: *const u8, length: usize, pointer: *const u8, size: usize) -> bool {
    ranges_overlap(address, length, pointer, size)
}
fn vector<T>(values: &Vec<T>, address: *const u8, length: usize) -> bool {
    overlaps(
        address,
        length,
        values.as_ptr().cast(),
        values.capacity().saturating_mul(mem::size_of::<T>()),
    )
}
trait Artifact: Sized {
    fn origin(&self) -> &Arc<()>;
    fn protected(&self, address: *const u8, length: usize) -> bool;
}
pub(super) fn plan_overlaps(
    plan: &OpenIec61850SclCallerPlan,
    address: *const u8,
    length: usize,
) -> bool {
    plan.protected(address, length)
}
pub(super) fn control_overlaps(
    plan: &OpenIec61850SclControlPlan,
    address: *const u8,
    length: usize,
) -> bool {
    plan.protected(address, length)
}
impl Artifact for OpenIec61850SclControlPlan {
    fn origin(&self) -> &Arc<()> {
        &self.origin
    }
    fn protected(&self, address: *const u8, length: usize) -> bool {
        overlaps(
            address,
            length,
            ptr::from_ref(self).cast(),
            mem::size_of::<Self>(),
        ) || vector(&self.reference, address, length)
            || vector(&self.source, address, length)
            || vector(&self.attributes, address, length)
            || self.attributes.iter().any(|attribute| {
                vector(&attribute.domain, address, length)
                    || vector(&attribute.item, address, length)
                    || vector(&attribute.schema, address, length)
            })
    }
}
impl Artifact for OpenIec61850SclCallerPlan {
    fn origin(&self) -> &Arc<()> {
        &self.origin
    }
    fn protected(&self, address: *const u8, length: usize) -> bool {
        overlaps(
            address,
            length,
            ptr::from_ref(self).cast(),
            mem::size_of::<Self>(),
        ) || vector(&self.source, address, length)
            || vector(&self.seeds, address, length)
            || vector(&self.controls, address, length)
            || vector(&self.data_sets, address, length)
            || vector(&self.reports, address, length)
            || vector(&self.logs, address, length)
            || vector(&self.journals, address, length)
            || vector(&self.settings, address, length)
            || self.settings.iter().any(|s| {
                vector(&s.bindings, address, length)
                    || vector(&s.attributes, address, length)
                    || vector(&s.values, address, length)
                    || s.bindings
                        .iter()
                        .any(|b| b.text.iter().any(|v| vector(v, address, length)))
                    || s.attributes
                        .iter()
                        .any(|a| a.text.iter().any(|v| vector(v, address, length)))
                    || s.values.iter().any(|v| vector(v, address, length))
            })
            || self
                .logs
                .iter()
                .any(|l| l.text.iter().any(|v| vector(v, address, length)))
            || self
                .journals
                .iter()
                .any(|j| j.text.iter().any(|v| vector(v, address, length)))
            || self.reports.iter().any(|r| {
                vector(&r.domain, address, length)
                    || vector(&r.node, address, length)
                    || vector(&r.name, address, length)
                    || vector(&r.id, address, length)
                    || vector(&r.references, address, length)
                    || r.references
                        .iter()
                        .any(|value| vector(value, address, length))
            })
            || self.seeds.iter().any(|seed| {
                vector(&seed.domain, address, length)
                    || vector(&seed.item, address, length)
                    || vector(&seed.value, address, length)
                    || vector(&seed.schema, address, length)
            })
            || self
                .controls
                .iter()
                .any(|control| control.protected(address, length))
            || self
                .data_sets
                .iter()
                .any(|set| set.overlaps_storage(address, length))
    }
}
unsafe fn read<'a, T: Artifact>(handle: *const T) -> Result<&'a T, i32> {
    region(handle, 1).ok_or(ARGUMENT)?;
    Ok(unsafe { &*handle })
}
unsafe fn output<'a, T: Artifact, R>(handle: *const T, out: *mut R) -> Result<&'a T, i32> {
    let handle = unsafe { read(handle)? };
    let region = region(out, 1).ok_or(ARGUMENT)?;
    if handle.protected(region.0, region.1) {
        Err(ARGUMENT)
    } else {
        Ok(handle)
    }
}
unsafe fn copied<T: Artifact>(
    handle: *const T,
    data: &[u8],
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> Result<(), i32> {
    let artifact = unsafe { read(handle)? };
    let regions = [
        region(buffer, capacity).ok_or(ARGUMENT)?,
        region(required, 1).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions)
        || regions
            .iter()
            .any(|region| artifact.protected(region.0, region.1))
    {
        return Err(ARGUMENT);
    }
    if capacity < data.len() {
        unsafe {
            required.write(data.len());
        }
        return Err(SMALL);
    }
    if !data.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), buffer, data.len());
        }
    }
    unsafe {
        required.write(data.len());
    }
    Ok(())
}
unsafe fn check<T: Artifact>(
    handle: *const T,
    graph: *const OpenIec61850SclEngineering,
) -> Result<(), i32> {
    let regions = [
        region(handle, 1).ok_or(ARGUMENT)?,
        region(graph, 1).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    let graph = unsafe { view(graph)? };
    let handle = unsafe { read(handle)? };
    if graph.matches_origin(Some(handle.origin())) {
        Ok(())
    } else {
        Err(STATE)
    }
}
/// Copy complete startup counts, including explicit unsupported service counts. No allocation.
/// # Safety
/// Live immutable handle and aligned writable out outside all plan-owned storage; no destruction race.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_info(
    plan: *const OpenIec61850SclCallerPlan,
    out: *mut OpenIec61850SclCallerPlanInfo,
) -> i32 {
    boundary(|| {
        let plan = unsafe { output(plan, out)? };
        unsafe {
            out.write(plan.info);
        }
        Ok(())
    })
}
/// Copy one row's explicit write gate and complete field lengths. Invalid index preserves out.
/// # Safety
/// Live immutable plan and aligned writable output outside all owned storage, no destruction race.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_seed_info(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    out: *mut OpenIec61850SclCallerSeedInfo,
) -> i32 {
    boundary(|| {
        let plan = unsafe { output(plan, out)? };
        let seed = plan.seeds.get(index).ok_or(ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850SclCallerSeedInfo {
                writable: seed.writable,
                domain_octets: seed.domain.len(),
                item_octets: seed.item.len(),
                value_octets: seed.value.len(),
                type_octets: seed.schema.len(),
            });
        }
        Ok(())
    })
}
/// Copy field 0=whole generated Rust source (index must be 0), or process row fields
/// 1=domain,2=item,3=complete initial Data BER,4=complete TypeDescription BER. No terminators.
/// Short/count-query output sets only required and returns BUFFER_TOO_SMALL. Invalid arguments
/// preserve all outputs; success leaves excess capacity untouched. No allocation or callbacks.
/// # Safety
/// Live immutable plan, writable buffer/required outside every owned allocation and disjoint.
/// NULL buffer only for zero capacity. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_copy(
    plan: *const OpenIec61850SclCallerPlan,
    field: u32,
    index: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let artifact = unsafe { read(plan)? };
        let data = if field == 0 && index == 0 {
            artifact.source.as_slice()
        } else {
            let seed = artifact.seeds.get(index).ok_or(ARGUMENT)?;
            match field {
                1 => &seed.domain,
                2 => &seed.item,
                3 => &seed.value,
                4 => &seed.schema,
                _ => return Err(ARGUMENT),
            }
        };
        unsafe { copied(plan, data, buffer, capacity, required) }
    })
}
/// Copy one CO plan summary. No runtime model values or control state are consulted.
/// # Safety
/// Live immutable plan and aligned writable out outside all plan storage; serialized with destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_control_plan_info(
    plan: *const OpenIec61850SclControlPlan,
    out: *mut OpenIec61850SclControlPlanInfo,
) -> i32 {
    boundary(|| {
        let plan = unsafe { output(plan, out)? };
        unsafe {
            out.write(OpenIec61850SclControlPlanInfo {
                mode: plan.mode,
                attributes: plan.attributes.len(),
                source_octets: plan.source.len(),
            });
        }
        Ok(())
    })
}
/// Copy the original role and field lengths of one declaration-derived CO attribute.
/// # Safety
/// Immutable live plan and aligned writable out outside all plan storage; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_control_plan_attribute_info(
    plan: *const OpenIec61850SclControlPlan,
    index: usize,
    out: *mut OpenIec61850SclControlAttributeInfo,
) -> i32 {
    boundary(|| {
        let plan = unsafe { output(plan, out)? };
        let attribute = plan.attributes.get(index).ok_or(ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850SclControlAttributeInfo {
                role: attribute.role,
                domain_octets: attribute.domain.len(),
                item_octets: attribute.item.len(),
                type_octets: attribute.schema.len(),
            });
        }
        Ok(())
    })
}
/// Copy field 0=canonical CO reference or 1=generated Rust source (index must be 0), or
/// attribute fields 2=domain,3=item,4=complete TypeDescription BER. Same atomic size/query,
/// no-terminator and protected-allocation contract as caller_plan_copy. No allocation.
/// # Safety
/// Live immutable plan; writable buffer/required mutually disjoint and outside all plan storage.
/// NULL buffer only for zero capacity; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_control_plan_copy(
    plan: *const OpenIec61850SclControlPlan,
    field: u32,
    index: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let artifact = unsafe { read(plan)? };
        let data = match (field, index) {
            (0, 0) => &artifact.reference,
            (1, 0) => &artifact.source,
            (2..=4, index) => {
                let attribute = artifact.attributes.get(index).ok_or(ARGUMENT)?;
                match field {
                    2 => &attribute.domain,
                    3 => &attribute.item,
                    _ => &attribute.schema,
                }
            }
            _ => return Err(ARGUMENT),
        };
        unsafe { copied(plan, data, buffer, capacity, required) }
    })
}
/// Clone a fully detached child CO plan with the same historical graph token. Allocates offline;
/// no target binding or authority is installed. Parent can be destroyed after success.
/// # Safety
/// Live immutable parent, aligned writable out outside all owned storage. Do not overwrite a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_control(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    out: *mut *mut OpenIec61850SclControlPlan,
) -> i32 {
    boundary(|| {
        let plan = unsafe { output(plan, out)? };
        let child = plan.controls.get(index).ok_or(ARGUMENT)?.clone();
        unsafe {
            out.write(Box::into_raw(Box::new(child)));
        }
        Ok(())
    })
}
/// Clone a fully detached child DataSet plan for the original native caller-registry installer.
/// Allocates offline, retains graph origin, installs no target state. Parent may then be destroyed.
/// # Safety
/// Live immutable parent, aligned writable out outside all plan storage. Do not overwrite a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_data_set(
    plan: *const OpenIec61850SclCallerPlan,
    index: usize,
    out: *mut *mut OpenIec61850SclDataSetPlan,
) -> i32 {
    boundary(|| {
        let plan = unsafe { output(plan, out)? };
        let child = plan.data_sets.get(index).ok_or(ARGUMENT)?.clone();
        unsafe {
            out.write(Box::into_raw(Box::new(OpenIec61850SclDataSetPlan {
                origin: Some(plan.origin.clone()),
                plan: child,
            })));
        }
        Ok(())
    })
}
/// Check exact historical graph-instance origin; no target/model/subscription admission.
/// # Safety
/// Disjoint immutable live plan/graph handles; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_check_engineering(
    plan: *const OpenIec61850SclCallerPlan,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| unsafe { check(plan, graph) })
}
/// Check exact historical graph-instance origin; identical XML reparsed elsewhere is foreign.
/// # Safety
/// Disjoint immutable live plan/graph handles; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_control_plan_check_engineering(
    plan: *const OpenIec61850SclControlPlan,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| unsafe { check(plan, graph) })
}
/// Release a detached IED plan; null is allowed. No target state is touched.
/// # Safety
/// Original unique live handle, exactly once, with no concurrent readers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_caller_plan_destroy(
    plan: *mut OpenIec61850SclCallerPlan,
) {
    if !plan.is_null() {
        drop(unsafe { Box::from_raw(plan) });
    }
}
/// Release a detached CO plan; null is allowed. No target control state is touched.
/// # Safety
/// Original unique live handle, exactly once, with no concurrent readers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_control_plan_destroy(
    plan: *mut OpenIec61850SclControlPlan,
) {
    if !plan.is_null() {
        drop(unsafe { Box::from_raw(plan) });
    }
}
