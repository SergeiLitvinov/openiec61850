//! Initial trusted substitution values, copied before observers/clients.
use super::{borrowed, checked_span, settings::records};
use crate::application::{OpenIec61850Bytes, OpenIec61850Model, boundary, valid_byte_range};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::fixed_model::{FixedMmsModel, FixedModelError, StaticSubstitution};
use std::mem;

/// Explicit trusted effective value; physical process seed and quality remain separate.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticSubstitution {
    /// Existing variable domain, at most 256 bytes.
    pub domain: OpenIec61850Bytes,
    /// Existing explicitly typed item, at most 256 bytes.
    pub item: OpenIec61850Bytes,
    /// Complete schema-compatible MMS Data BER, at most 65536 bytes.
    pub encoded_value: OpenIec61850Bytes,
}
pub(in crate::application) unsafe fn definitions<'a, T>(
    destination: *mut T,
    rows: *const OpenIec61850StaticSubstitution,
    count: usize,
    budget: usize,
) -> Result<Vec<StaticSubstitution<'a>>, i32> {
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
        for span in [row.domain, row.item] {
            checked_span(span, 256, out.data, out.length, &mut total, budget)?;
        }
        checked_span(
            row.encoded_value,
            65536,
            out.data,
            out.length,
            &mut total,
            budget,
        )?;
        result.push(StaticSubstitution {
            domain: unsafe { borrowed(row.domain.data, row.domain.length) },
            item: unsafe { borrowed(row.item.data, row.item.length) },
            encoded_value: unsafe { borrowed(row.encoded_value.data, row.encoded_value.length) },
        });
    }
    Ok(result)
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    rows: &[StaticSubstitution<'_>],
    budget: usize,
) -> Result<(), i32> {
    model
        .apply_static_substitutions(rows, budget)
        .map_err(|e| match e {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}
/// Atomically copy trusted substitutions before reports/logs and clients. No callbacks/events.
/// Physical seeds and old substitutions survive rejection. Quality is separate application data.
/// Limits: 1024 rows, 256-byte identifiers, 65536-byte MMS fields, 1..8 MiB C and independently
/// Rust descriptor/field budgets. Decoders retain default limits. Storage is heap-backed.
/// # Safety
/// Exclusive live model; readable initialized aligned rows/nested spans, disjoint from
/// its opaque allocation. Null rows permitted for zero count. No input storage retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_substitutions(
    model: *mut OpenIec61850Model,
    rows: *const OpenIec61850StaticSubstitution,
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
