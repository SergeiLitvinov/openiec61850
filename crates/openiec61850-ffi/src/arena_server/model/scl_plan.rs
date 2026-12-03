//! Atomic static SCL definition import into the original arena model/list owners.
use super::{data_limits, model_state};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaNamedListIdentity,
    OpenIec61850SclDataSetPlan,
    arena_server::reports::outbox::snapshots,
    scl_data_set::{overlaps, read},
};
use core::{ffi::c_void, mem};
use openiec61850_mms::server::{
    CallerMmsReadLimits, CallerNamedListBindingError, CallerNamedListError,
};
use openiec61850_server::fixed_model::CallerDataSetPlanError;
pub(in crate::arena_server) unsafe fn validate_report_source(
    model: *mut c_void,
    length: usize,
    plan: &openiec61850_server::fixed_model::CallerDataSetPlan,
) -> Result<
    (
        openiec61850_mms::server::CallerMmsModelVersion,
        openiec61850_mms::server::CallerNamedListIdentity,
    ),
    i32,
> {
    let s = unsafe { model_state(model, length) }.ok_or(STATE)?;
    let c = s.config;
    let version = s.model.version().ok_or(STATE)?;
    let definition = plan
        .definition_for_model(&s.model)
        .map_err(|e| failure(&e))?;
    let (id, _) = openiec61850_mms::server::validate_caller_static_data_set(
        definition,
        plan.reference(),
        &s.model,
        &s.lists,
        CallerMmsReadLimits {
            data: data_limits(c),
            max_response_bytes: c.maximum_pdu,
            max_projection_work: c.maximum_work,
            allow_branch_structure: false,
        },
    )
    .map_err(|_| STATE)?;
    Ok((version, id))
}

pub(super) fn failure(error: &CallerDataSetPlanError) -> i32 {
    match error {
        CallerDataSetPlanError::Binding(CallerNamedListBindingError::Registry(
            CallerNamedListError::Storage { .. }
            | CallerNamedListError::Limit { .. }
            | CallerNamedListError::Model(_),
        )) => RESOURCE,
        _ => STATE,
    }
}
/// Install one immutable source plan as an independently copied non-deletable static list.
/// Uses the actual model's exact name/type schemas and original projection/registry engines.
/// Requires a previously enabled unique model namespace. Existing model config supplies read
/// data/PDU/work bounds; provisional branch Structure interpretation remains disabled.
/// Success writes the original new identity. Every error preserves output, target values and
/// definitions/generations. Plan may be destroyed after success. No allocation or driver I/O.
/// This trusted local operation requires application engineering quiescence/authorization; it
/// does not rebind a live LCB/RCB, infer ConfRev or admit a multi-definition transaction.
/// # Safety
/// Original live exclusive complete model arena and live immutable plan, serialized with all
/// dispatch/publication/destruction. Aligned writable output external to model and every plan
/// allocation; model and all plan allocations disjoint. No retained views or reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_model_install_scl_data_set_plan(
    model: *mut c_void,
    model_length: usize,
    plan: *const OpenIec61850SclDataSetPlan,
    out: *mut OpenIec61850ArenaNamedListIdentity,
) -> i32 {
    let regions = [
        (model, model_length),
        (
            plan.cast_mut().cast(),
            mem::size_of::<OpenIec61850SclDataSetPlan>(),
        ),
    ];
    if !snapshots::regions_valid(&regions) || !snapshots::array(&regions, out, 1) {
        return ARGUMENT;
    }
    let plan = match unsafe { read(plan) } {
        Ok(p) => p,
        Err(e) => return e,
    };
    if overlaps(plan, model.cast(), model_length)
        || overlaps(
            plan,
            out.cast(),
            mem::size_of::<OpenIec61850ArenaNamedListIdentity>(),
        )
    {
        return ARGUMENT;
    }
    let Some(state) = (unsafe { model_state(model, model_length) }) else {
        return STATE;
    };
    let c = state.config;
    let limits = CallerMmsReadLimits {
        data: data_limits(c),
        max_response_bytes: c.maximum_pdu,
        max_projection_work: c.maximum_work,
        allow_branch_structure: false,
    };
    match plan.plan.install(&state.model, &mut state.lists, limits) {
        Ok(identity) => {
            unsafe {
                out.write(OpenIec61850ArenaNamedListIdentity {
                    namespace: identity.namespace,
                    slot: identity.slot,
                    generation: identity.generation,
                });
            }
            0
        }
        Err(error) => failure(&error),
    }
}
