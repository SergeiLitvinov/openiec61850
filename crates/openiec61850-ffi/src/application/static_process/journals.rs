//! Bounded empty application-journal configuration; no retained event import.
use super::{borrowed, checked_span, settings::records};
use crate::application::{OpenIec61850Bytes, OpenIec61850Model, boundary, valid_byte_range};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_mms::{
    data::DataLimits,
    journal::{JournalLimits, JournalVariableEncoding},
};
use openiec61850_server::{
    fixed_model::{FixedMmsModel, FixedModelError, StaticJournal},
    logging::LogLimits,
};
use std::mem;

/// Nonzero bounded retention, wire and MMS Data budgets for an empty journal.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticJournalLimits {
    /// Retained entries, at most 4096.
    pub retained_entries: usize,
    /// Entry bytes, at most 1 MiB.
    pub entry_octets: usize,
    /// Retained bytes, entry_octets..16 MiB.
    pub total_octets: usize,
    /// Store query entries, at most 1024.
    pub query_entries: usize,
    /// Wire PDU bytes, at most 65536.
    pub pdu_octets: usize,
    /// Wire page entries, at most 256.
    pub page_entries: usize,
    /// Wire variable count, at most 256.
    pub variables: usize,
    /// Wire entry ID bytes, at most 64.
    pub entry_id_octets: usize,
    /// Wire string bytes, at most 256.
    pub text_octets: usize,
    /// Data encoded bytes, at most 16 MiB.
    pub data_octets: usize,
    /// Data nesting depth, at most 32.
    pub data_depth: usize,
    /// Data value count, at most 4096.
    pub data_values: usize,
    /// Data scalar bytes, at most 1 MiB.
    pub data_value_octets: usize,
    /// Explicit wire variable encoding: 0 untagged, 1 legacy context-tagged.
    pub encoding: u8,
}
/// Empty data-form journal. Inputs are copied; no history/cursors or LogControl.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticJournal {
    /// UTF-8 domain/item reference; each identifier at most 256 bytes.
    pub reference: OpenIec61850Bytes,
    /// Explicit application variable tag, at most 256 bytes.
    pub variable: OpenIec61850Bytes,
    /// Explicit profile-limited retention/wire/data bounds.
    pub limits: OpenIec61850StaticJournalLimits,
}
pub(in crate::application) unsafe fn definitions<'a, T>(
    dest: *mut T,
    rows: *const OpenIec61850StaticJournal,
    count: usize,
    budget: usize,
) -> Result<Vec<StaticJournal<'a>>, i32> {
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
        checked_span(row.reference, 513, out.data, out.length, &mut total, budget)?;
        checked_span(row.variable, 256, out.data, out.length, &mut total, budget)?;
        let reference =
            std::str::from_utf8(unsafe { borrowed(row.reference.data, row.reference.length) })
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let variable =
            std::str::from_utf8(unsafe { borrowed(row.variable.data, row.variable.length) })
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let l = row.limits;
        let encoding = match l.encoding {
            0 => JournalVariableEncoding::Untagged,
            1 => JournalVariableEncoding::ContextTagged,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        result.push(StaticJournal {
            reference,
            variable,
            storage: LogLimits {
                max_entries: l.retained_entries,
                max_entry_octets: l.entry_octets,
                max_total_octets: l.total_octets,
                max_query_entries: l.query_entries,
            },
            wire: JournalLimits {
                max_pdu_size: l.pdu_octets,
                max_entries: l.page_entries,
                max_variables: l.variables,
                max_entry_id: l.entry_id_octets,
                max_text: l.text_octets,
                data: DataLimits {
                    max_encoded_size: l.data_octets,
                    max_depth: l.data_depth,
                    max_values: l.data_values,
                    max_value_octets: l.data_value_octets,
                },
                encoding,
            },
        });
    }
    Ok(result)
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    rows: &[StaticJournal<'_>],
    budget: usize,
) -> Result<(), i32> {
    model
        .apply_static_journals(rows, budget)
        .map_err(|e| match e {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}
/// Atomically install empty journals before serving; existing histories/counters survive rejection.
/// At most 64 total journals, 256-byte identifier/tag fields, 1..8 MiB descriptor/string budget.
/// Limits use the declared static profile; no history/overflow/cursors are imported.
/// Heap storage; inputs copied, no callbacks, process events, XML or I/O.
/// # Safety
/// Exclusive live model; readable initialized aligned rows/nested fields, disjoint from its
/// opaque allocation. Null rows allowed for zero count. Nothing borrowed after return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_journals(
    model: *mut OpenIec61850Model,
    rows: *const OpenIec61850StaticJournal,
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
pub(super) mod tests;
