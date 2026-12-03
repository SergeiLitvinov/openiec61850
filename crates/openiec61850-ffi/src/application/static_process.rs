//! Owned static process seeds: no SCL parsing, sockets or workers.
use super::{
    OpenIec61850Bytes, OpenIec61850Model, boundary, mem, output, ranges_overlap, slice,
    valid_byte_range,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_OPERATION_FAILED, OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::fixed_model::{
    FixedMmsModel, FixedModelError, FixedModelLimits, StaticProcessError, StaticProcessVariable,
};

/// One generated process row. Complete MMS encodings, no XML; copied during creation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticProcessVariable {
    /// Domain bytes.
    pub domain: *const u8,
    /// Domain size.
    pub domain_len: usize,
    /// Item bytes.
    pub item: *const u8,
    /// Item size.
    pub item_len: usize,
    /// Complete MMS Data value.
    pub encoded_value: *const u8,
    /// Value size.
    pub encoded_value_len: usize,
    /// Optional resolved MMS type or generated type with SCL Enum restrictions. Zero size means absent.
    pub encoded_type: *const u8,
    /// Type size.
    pub encoded_type_len: usize,
    /// Optional Data-shaped trigger mask.
    pub encoded_triggers: *const u8,
    /// Trigger size.
    pub encoded_triggers_len: usize,
    /// Exactly 0=remote read-only or 1=remote writable.
    pub remote_writable: u8,
}
/// Immutable process construction input, copied before return.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticProcessInput {
    /// Vendor, nonempty visible ASCII, at most 256 bytes.
    pub vendor: OpenIec61850Bytes,
    /// Model identity, same limits.
    pub model: OpenIec61850Bytes,
    /// Revision identity, same limits.
    pub revision: OpenIec61850Bytes,
    /// Readable aligned row array; null permitted for zero rows.
    pub variables: *const OpenIec61850StaticProcessVariable,
    /// Number of rows.
    pub variable_count: usize,
}
/// Caller-selected limits, with hard ceilings for bounded host/device imports.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticProcessConfig {
    /// Maximum rows, 1..1024.
    pub max_variables: usize,
    /// Maximum domain/item bytes, 1..256.
    pub max_identifier_octets: usize,
    /// Maximum total identity/descriptor/field bytes, 1..8 MiB.
    pub max_input_octets: usize,
}

fn checked_span(
    value: OpenIec61850Bytes,
    maximum: usize,
    out: *const u8,
    out_len: usize,
    total: &mut usize,
    budget: usize,
) -> Result<(), i32> {
    if value.length > maximum
        || !valid_byte_range(value.data, value.length)
        || ranges_overlap(value.data, value.length, out, out_len)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    *total = total
        .checked_add(value.length)
        .ok_or(OPENIEC61850_STATUS_RESOURCE_LIMIT)?;
    if *total > budget {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    Ok(())
}
unsafe fn borrowed<'a>(data: *const u8, length: usize) -> &'a [u8] {
    if length == 0 {
        &[]
    } else {
        // SAFETY: checked extents and caller-provided readable allocation.
        unsafe { slice::from_raw_parts(data, length) }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "extent/alias validation precedes borrowing and owned publication"
)]
pub(super) unsafe fn build_static(
    input: OpenIec61850StaticProcessInput,
    config: OpenIec61850StaticProcessConfig,
    out: *const u8,
    out_len: usize,
) -> Result<FixedMmsModel, i32> {
    if !(1..=1024).contains(&config.max_variables)
        || !(1..=256).contains(&config.max_identifier_octets)
        || !(1..=8 * 1024 * 1024).contains(&config.max_input_octets)
        || !valid_byte_range(out, out_len)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if input.variable_count > config.max_variables {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let row_len = input
        .variable_count
        .checked_mul(mem::size_of::<OpenIec61850StaticProcessVariable>())
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if (row_len != 0 && (input.variables.is_null() || !input.variables.is_aligned()))
        || !valid_byte_range(input.variables.cast(), row_len)
        || ranges_overlap(input.variables.cast(), row_len, out, out_len)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let mut total = 0;
    checked_span(
        OpenIec61850Bytes {
            data: input.variables.cast(),
            length: row_len,
        },
        usize::MAX,
        out,
        out_len,
        &mut total,
        config.max_input_octets,
    )?;
    for identity in [input.vendor, input.model, input.revision] {
        checked_span(
            identity,
            256,
            out,
            out_len,
            &mut total,
            config.max_input_octets,
        )?;
    }
    let rows = if row_len == 0 {
        &[]
    } else {
        // SAFETY: alignment/extent checked; caller promises initialized readable rows.
        unsafe { slice::from_raw_parts(input.variables, input.variable_count) }
    };
    for row in rows {
        if row.remote_writable > 1 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        for (data, length, maximum) in [
            (row.domain, row.domain_len, config.max_identifier_octets),
            (row.item, row.item_len, config.max_identifier_octets),
            (row.encoded_value, row.encoded_value_len, 65536),
            (row.encoded_type, row.encoded_type_len, 65536),
            (row.encoded_triggers, row.encoded_triggers_len, 65536),
        ] {
            checked_span(
                OpenIec61850Bytes { data, length },
                maximum,
                out,
                out_len,
                &mut total,
                config.max_input_octets,
            )?;
        }
    }
    let seeds: Vec<_> = rows
        .iter()
        .map(|row| StaticProcessVariable {
            // SAFETY: all nested extents and aliases were checked before borrowing fields.
            domain: unsafe { borrowed(row.domain, row.domain_len) },
            item: unsafe { borrowed(row.item, row.item_len) },
            encoded_value: unsafe { borrowed(row.encoded_value, row.encoded_value_len) },
            encoded_type: unsafe { borrowed(row.encoded_type, row.encoded_type_len) },
            encoded_triggers: unsafe { borrowed(row.encoded_triggers, row.encoded_triggers_len) },
            remote_writable: row.remote_writable == 1,
        })
        .collect();
    // SAFETY: identity extents validated and not retained by the owned constructor.
    let (vendor, model, revision) = unsafe {
        (
            borrowed(input.vendor.data, input.vendor.length),
            borrowed(input.model.data, input.model.length),
            borrowed(input.revision.data, input.revision.length),
        )
    };
    FixedMmsModel::from_static_process_variables(
        vendor,
        model,
        revision,
        &seeds,
        FixedModelLimits {
            max_variables: config.max_variables,
            max_identifier_length: config.max_identifier_octets,
            max_identity_length: 256,
        },
    )
    .map_err(|error| match error {
        StaticProcessError::Fixed(FixedModelError::ResourceLimit(_)) => {
            OPENIEC61850_STATUS_RESOURCE_LIMIT
        }
        StaticProcessError::Fixed(_) => OPENIEC61850_STATUS_MALFORMED_INPUT,
        _ => OPENIEC61850_STATUS_OPERATION_FAILED,
    })
}

/// Create an owned process model from generated rows without XML parsing or I/O.
/// No data pointer is retained. Values/types/masks are validated; services remain unconfigured.
/// # Safety
/// Input identities/rows/nested fields are initialized readable extents. Out is aligned,
/// writable for one pointer and disjoint from the row array and every input field.
/// Failure preserves out. Destroy with openiec61850_model_destroy; synchronize all calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_create_static(
    input: OpenIec61850StaticProcessInput,
    config: OpenIec61850StaticProcessConfig,
    out: *mut *mut OpenIec61850Model,
) -> i32 {
    boundary(|| {
        if out.is_null() || !out.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let model = unsafe {
            build_static(
                input,
                config,
                out.cast(),
                mem::size_of::<*mut OpenIec61850Model>(),
            )?
        };
        // SAFETY: validated writable/disjoint output, model owns all copied fields.
        unsafe {
            output(
                out,
                OpenIec61850Model {
                    origin: None,
                    model,
                    result: Vec::new(),
                },
            )
        }
    })
}
#[cfg(test)]
mod tests;

/// Validate all input extents before borrowing the exclusive destination handle.
pub(super) unsafe fn data_set_definitions<'a, T>(
    destination: *mut T,
    definitions: *const OpenIec61850Bytes,
    count: usize,
    budget: usize,
) -> Result<Vec<&'a [u8]>, i32> {
    if destination.is_null()
        || !destination.is_aligned()
        || !valid_byte_range(destination.cast(), mem::size_of::<T>())
        || !(1..=8 * 1024 * 1024).contains(&budget)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count > 4096 {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let length = count
        .checked_mul(mem::size_of::<OpenIec61850Bytes>())
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if length != 0 && (definitions.is_null() || !definitions.is_aligned()) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let mut total = 0;
    checked_span(
        OpenIec61850Bytes {
            data: definitions.cast(),
            length,
        },
        usize::MAX,
        destination.cast(),
        mem::size_of::<T>(),
        &mut total,
        budget,
    )?;
    let rows = if count == 0 {
        &[]
    } else {
        // SAFETY: validated alignment/extents; caller promises initialized readable rows.
        unsafe { slice::from_raw_parts(definitions, count) }
    };
    for row in rows {
        if row.length > 65536 {
            return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
        }
        checked_span(
            *row,
            65536,
            destination.cast(),
            mem::size_of::<T>(),
            &mut total,
            budget,
        )?;
    }
    Ok(rows
        .iter()
        .map(|row| {
            // SAFETY: all fields validated and disjoint from the destination allocation.
            unsafe { borrowed(row.data, row.length) }
        })
        .collect())
}

pub(super) fn apply_data_sets(
    model: &mut FixedMmsModel,
    definitions: &[&[u8]],
    budget: usize,
) -> Result<(), i32> {
    model
        .apply_static_data_sets(definitions, budget)
        .map_err(|error| match error {
            FixedModelError::ResourceLimit(_)
            | FixedModelError::DataSet(
                openiec61850_server::data_set::DataSetError::ResourceLimit { .. },
            ) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}

/// Atomically add static data sets from complete MMS DefineNamedVariableList requests.
/// Copies ordered members/selections; validates references against the process model.
/// Duplicate/invalid definitions leave all existing sets unchanged. No input is retained.
/// Limits: 4096 definitions, 65536 bytes each, budget 1..8 MiB including descriptors.
/// # Safety
/// Live exclusive model; readable initialized aligned descriptors and field extents,
/// all disjoint from the opaque model allocation. Null descriptors allowed for count 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_data_sets(
    model: *mut OpenIec61850Model,
    definitions: *const OpenIec61850Bytes,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let definitions =
            unsafe { data_set_definitions(model, definitions, count, max_input_octets)? };
        let model = unsafe { super::handle(model)? };
        apply_data_sets(&mut model.model, &definitions, max_input_octets)
    })
}

pub(super) mod branch_policy;
pub(super) mod controls;
pub(super) mod deadbands;
pub(super) mod files;
pub(super) mod journals;
pub(super) mod log_controls;
mod reconfiguration;
pub(super) mod reports;
pub use reconfiguration::*;
pub(super) mod settings;
pub(super) mod substitutions;
pub(super) mod tracking;
pub use branch_policy::openiec61850_model_apply_static_branch_access_policy;
pub use controls::{
    OpenIec61850ControlActuation, OpenIec61850ControlActuationCallback,
    OpenIec61850ControlActuationRequest, OpenIec61850ControlPolicy, OpenIec61850StaticControl,
    openiec61850_model_apply_static_controls, openiec61850_model_complete_control,
};
pub use deadbands::{OpenIec61850StaticDeadband, openiec61850_model_apply_static_deadbands};
pub use files::{
    OpenIec61850StaticFileService, OpenIec61850StaticFileServiceProfile,
    openiec61850_model_apply_static_file_service,
    openiec61850_model_apply_static_file_service_profile,
    openiec61850_model_get_file_upload_timeout, openiec61850_model_set_file_directory_scan_entries,
    openiec61850_model_set_file_upload_timeout,
};
pub use journals::{
    OpenIec61850StaticJournal, OpenIec61850StaticJournalLimits,
    openiec61850_model_apply_static_journals,
};
pub use log_controls::{
    OpenIec61850StaticLogControl, openiec61850_model_apply_static_log_controls,
};
pub use reports::{
    OPENIEC61850_REPORT_OWNER, OPENIEC61850_REPORT_RESV_TMS, OpenIec61850ReportLimits,
    OpenIec61850StaticReportControl, openiec61850_model_apply_static_reports,
    openiec61850_model_set_report_edition,
};
pub use settings::*;
pub use substitutions::{
    OpenIec61850StaticSubstitution, openiec61850_model_apply_static_substitutions,
};
pub use tracking::{
    OpenIec61850StaticServiceTracking, openiec61850_model_apply_static_service_tracking,
};
