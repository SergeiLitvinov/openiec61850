//! Optional empty service tracking configuration, copied before polling.
use super::settings::records;
use crate::application::{OpenIec61850Bytes, OpenIec61850Model, boundary, valid_byte_range};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::{
    fixed_model::{FixedMmsModel, FixedModelError, StaticServiceTracking},
    service_tracking::ServiceTrackingLimits,
};
use std::mem;
/// Nonzero initial limits for a fresh empty service tracker; at most one row.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticServiceTracking {
    /// Retained records, at most 4096.
    pub max_records: usize,
    /// UTF-8 reference bytes, at most 1024.
    pub max_object_reference_octets: usize,
    /// Records in one query, at most 1024.
    pub max_query_records: usize,
}
pub(in crate::application) unsafe fn definitions<T>(
    dest: *mut T,
    rows: *const OpenIec61850StaticServiceTracking,
    count: usize,
    budget: usize,
) -> Result<Vec<StaticServiceTracking>, i32> {
    if dest.is_null()
        || !dest.is_aligned()
        || !valid_byte_range(dest.cast(), mem::size_of::<T>())
        || !(1..=8 * 1024 * 1024).contains(&budget)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count > 1 {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let out = OpenIec61850Bytes {
        data: dest.cast(),
        length: mem::size_of::<T>(),
    };
    let mut total = 0;
    let rows = unsafe { records(rows, count, out, &mut total, budget)? };
    Ok(rows
        .iter()
        .map(|r| StaticServiceTracking {
            limits: ServiceTrackingLimits {
                max_records: r.max_records,
                max_object_reference_octets: r.max_object_reference_octets,
                max_query_records: r.max_query_records,
            },
        })
        .collect())
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    rows: &[StaticServiceTracking],
    budget: usize,
) -> Result<(), i32> {
    model
        .apply_static_service_tracking(rows, budget)
        .map_err(|e| match e {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}
/// Install at most one empty tracker before serving. Empty batch preserves configuration;
/// duplicate/rejected batches preserve history/sequences/drop/failure counters.
/// Nonzero bounded limits; 1..8 MiB descriptor budget. Inputs copied; heap-backed storage.
/// No callbacks, I/O or installation service records.
/// # Safety
/// Exclusive live model; readable initialized aligned rows disjoint from its opaque allocation.
/// Null rows allowed for zero count. No input retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_service_tracking(
    model: *mut OpenIec61850Model,
    rows: *const OpenIec61850StaticServiceTracking,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe { definitions(model, rows, count, max_input_octets)? };
        let model = unsafe { super::super::handle(model)? };
        apply(&mut model.model, &rows, max_input_octets)
    })
}
#[cfg(test)]
mod tests;
