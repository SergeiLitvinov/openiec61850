//! Pre-poll bounded LogControl binding over existing process/data-set/journal seeds.
use super::{borrowed, checked_span, settings::records};
use crate::application::{OpenIec61850Bytes, OpenIec61850Model, boundary, valid_byte_range};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::fixed_model::{FixedMmsModel, FixedModelError, StaticLogControl};
use std::mem;
/// Initial disabled LogControl. Paired journal must already exist and be empty/unbound.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticLogControl {
    /// Existing logical-device domain, at most 256 bytes.
    pub domain: OpenIec61850Bytes,
    /// LN$LG$name base, with nine existing typed fields, each at most 256 bytes.
    pub item: OpenIec61850Bytes,
    /// Existing static data-set reference, at most 129 bytes; empty leaves DatSet unbound.
    pub data_set: OpenIec61850Bytes,
    /// Existing empty journal whose tag is its reference, at most 129 bytes; empty leaves LogRef unbound.
    pub journal: OpenIec61850Bytes,
    /// Integrity interval in milliseconds, zero disables periodic recording.
    pub period_ms: u32,
    /// TrgOps in bits 0x78. Set bit 0x01 to omit journal reason codes.
    pub trigger_bits: u8,
}
pub(in crate::application) unsafe fn definitions<'a, T>(
    dest: *mut T,
    rows: *const OpenIec61850StaticLogControl,
    count: usize,
    budget: usize,
) -> Result<Vec<StaticLogControl<'a>>, i32> {
    if dest.is_null()
        || !dest.is_aligned()
        || !valid_byte_range(dest.cast(), mem::size_of::<T>())
        || !(1..=8 * 1024 * 1024).contains(&budget)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count > 64 {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let out = OpenIec61850Bytes {
        data: dest.cast(),
        length: mem::size_of::<T>(),
    };
    let mut total = 0;
    let rows = unsafe { records(rows, count, out, &mut total, budget)? };
    let mut result = Vec::with_capacity(count);
    for row in rows {
        for (span, max) in [
            (row.domain, 256),
            (row.item, 256),
            (row.data_set, 129),
            (row.journal, 129),
        ] {
            checked_span(span, max, out.data, out.length, &mut total, budget)?;
        }
        if row.trigger_bits & !StaticLogControl::VALID_BITS != 0 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let data_set =
            std::str::from_utf8(unsafe { borrowed(row.data_set.data, row.data_set.length) })
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let journal =
            std::str::from_utf8(unsafe { borrowed(row.journal.data, row.journal.length) })
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        result.push(StaticLogControl {
            domain: unsafe { borrowed(row.domain.data, row.domain.length) },
            item: unsafe { borrowed(row.item.data, row.item.length) },
            data_set,
            journal,
            period_ms: row.period_ms,
            trigger_bits: row.trigger_bits,
        });
    }
    Ok(result)
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    rows: &[StaticLogControl<'_>],
    budget: usize,
) -> Result<(), i32> {
    model
        .apply_static_log_controls(rows, budget)
        .map_err(|e| match e {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}
/// Atomically bind LogControls to existing typed LG fields, static sets and empty journals.
/// New controls are disabled with cleared entry metadata/deadlines; no history imported.
/// At most 64 controls; 1..8 MiB descriptor/identifier budget. No callbacks/events or I/O.
/// # Safety
/// Exclusive live model; readable initialized aligned rows/nested spans disjoint from its
/// opaque allocation. Null rows permitted for zero count. Inputs copied, never retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_log_controls(
    model: *mut OpenIec61850Model,
    rows: *const OpenIec61850StaticLogControl,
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
