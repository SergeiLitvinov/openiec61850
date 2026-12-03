//! Original-graph offline DataSet plans for the existing caller-memory installation API.
use super::{
    ARGUMENT, MALFORMED, OpenIec61850SclEngineering, OpenIec61850SclEngineeringModelSelection,
    boundary, prepare_model, region, separate, view,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT,
    OpenIec61850Bytes, OpenIec61850SclDataSetPlan,
};
use openiec61850_server::fixed_model::{CallerDataSetPlanError, CallerDataSetPlanLimits};

/// Build an immutable ordered static DataSet definition/schema plan from this exact graph.
/// Uses default model/export quotas and the existing caller-memory installation engine.
/// Reference is the explicit mapped domain/LN$set (1..1024 UTF-8 bytes). Graph/name/reference
/// spans can be released after success. Offline construction allocates and parses original
/// type/instance XML; it does not install runtime rows, permissions, values or subscriptions.
/// Failure preserves out. Existing plan_copy/install/destroy APIs accept the resulting handle.
/// # Safety
/// Immutable graph, readable selection/reference spans, disjoint aligned writable out. Do not
/// overwrite a live handle or destroy the graph concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_data_set_plan_create(
    graph: *const OpenIec61850SclEngineering,
    selection: OpenIec61850SclEngineeringModelSelection,
    reference: OpenIec61850Bytes,
    out: *mut *mut OpenIec61850SclDataSetPlan,
) -> i32 {
    boundary(|| {
        let regions = [
            region(reference.data, reference.length).ok_or(ARGUMENT)?,
            region(out, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) || reference.length == 0 {
            return Err(ARGUMENT);
        }
        let reference = unsafe { crate::application::text(reference, 1024)? };
        let (model, origin) = unsafe { prepare_model(graph, selection, out)? };
        let plan = model
            .caller_data_set_plan(&reference, CallerDataSetPlanLimits::default())
            .map_err(|failure| {
                if failure == CallerDataSetPlanError::Limits {
                    LIMIT
                } else {
                    MALFORMED
                }
            })?;
        unsafe {
            out.write(Box::into_raw(Box::new(OpenIec61850SclDataSetPlan {
                origin: Some(origin.graph),
                plan,
            })));
        }
        Ok(())
    })
}
/// Check historical graph-instance origin of an offline static DataSet plan. Foreign or
/// legacy XML-built plans return INVALID_STATE. No target registry/model admission is granted.
/// # Safety
/// Live immutable plan and graph, disjoint and externally synchronized against destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_data_set_plan_check_engineering(
    plan: *const OpenIec61850SclDataSetPlan,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let regions = [
            region(plan, 1).ok_or(ARGUMENT)?,
            region(graph, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { view(graph)? };
        let plan = unsafe { &*plan };
        if graph.matches_origin(plan.origin.as_ref()) {
            Ok(())
        } else {
            Err(STATE)
        }
    })
}
