//! Bounded numeric reporting policy before observers or clients are admitted.
use super::{borrowed, checked_span, settings::records};
use crate::application::{OpenIec61850Bytes, OpenIec61850Model, boundary, valid_byte_range};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::fixed_model::{FixedMmsModel, FixedModelError, StaticDeadband};
use std::mem;

/// Absolute scalar reporting threshold. No saved comparison baseline.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticDeadband {
    /// Existing domain, at most 256 bytes.
    pub domain: OpenIec61850Bytes,
    /// Existing numeric scalar item, at most 256 bytes.
    pub item: OpenIec61850Bytes,
    /// Finite nonnegative absolute threshold; zero allowed.
    pub threshold: f64,
}
pub(in crate::application) unsafe fn definitions<'a, T>(
    destination: *mut T,
    rows: *const OpenIec61850StaticDeadband,
    count: usize,
    budget: usize,
) -> Result<Vec<StaticDeadband<'a>>, i32> {
    if destination.is_null()
        || !destination.is_aligned()
        || !valid_byte_range(destination.cast(), mem::size_of::<T>())
        || !(1..=8 * 1024 * 1024).contains(&budget)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count > 1024 {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let out = OpenIec61850Bytes {
        data: destination.cast(),
        length: mem::size_of::<T>(),
    };
    let mut total = 0;
    let rows = unsafe { records(rows, count, out, &mut total, budget)? };
    let mut result = Vec::with_capacity(count);
    for row in rows {
        if !row.threshold.is_finite() || row.threshold < 0.0 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        for span in [row.domain, row.item] {
            checked_span(span, 256, out.data, out.length, &mut total, budget)?;
        }
        result.push(StaticDeadband {
            domain: unsafe { borrowed(row.domain.data, row.domain.length) },
            item: unsafe { borrowed(row.item.data, row.item.length) },
            threshold: row.threshold,
        });
    }
    Ok(result)
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    rows: &[StaticDeadband<'_>],
    budget: usize,
) -> Result<(), i32> {
    model
        .apply_static_deadbands(rows, budget)
        .map_err(|e| match e {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}
/// Atomically install copied thresholds before reports/logs and clients. No callbacks/events.
/// Invalid batches preserve values and previous policies. Limit 1024 rows, identifiers 256
/// bytes, budget 1..8 MiB for C and independently Rust descriptors/fields. Uses heap storage.
/// # Safety
/// Exclusive live model; readable initialized aligned rows, readable nested spans, all
/// disjoint from its opaque allocation. Null rows permitted for zero count. Nothing retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_deadbands(
    model: *mut OpenIec61850Model,
    rows: *const OpenIec61850StaticDeadband,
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
