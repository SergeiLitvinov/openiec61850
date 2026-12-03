//! Bounded C report configuration import, independent of XML and session state.
use super::{
    FixedMmsModel, FixedModelError, OpenIec61850Bytes, OpenIec61850Model, borrowed, boundary,
    checked_span, mem, slice, valid_byte_range,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT,
};
use openiec61850_server::{
    fixed_model::StaticReportControl,
    reporting::{ReportClass, ReportLimits, TriggerOptions},
};

/// Explicit per-report resource profile. Every field must be nonzero and within its ceiling.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ReportLimits {
    /// Maximum members, at most 4096.
    pub max_members: usize,
    /// Maximum reference bytes, at most 1024.
    pub max_reference_length: usize,
    /// Maximum encoded member bytes, at most 1 MiB.
    pub max_value_size: usize,
    /// Maximum pending events, at most 16384.
    pub max_pending_events: usize,
    /// Maximum pending bytes, at most 16 MiB.
    pub max_pending_bytes: usize,
    /// Maximum entries per segment, at most 1024.
    pub max_report_entries: usize,
    /// Maximum checkpoint bytes, at most 64 MiB.
    pub max_checkpoint_size: usize,
}
/// Immutable URCB/BRCB construction seed. Loaded after process and static data sets.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850StaticReportControl {
    /// Domain bytes, at most 256.
    pub domain: OpenIec61850Bytes,
    /// LN$RP$instance or LN$BR$instance bytes, at most 256.
    pub item: OpenIec61850Bytes,
    /// Visible ASCII report ID, at most 129 bytes.
    pub report_id: OpenIec61850Bytes,
    /// Existing static data-set reference, at most 129 bytes.
    pub data_set: OpenIec61850Bytes,
    /// Exactly 0=unbuffered or 1=buffered.
    pub report_class: u8,
    /// Initial ConfRev.
    pub configuration_revision: u32,
    /// Coalescing interval in caller clock units, at most UINT32_MAX.
    pub buffer_time: u64,
    /// Integrity interval in caller clock units, at most UINT32_MAX.
    pub integrity_period: u64,
    /// Exactly 0=absent (period must be zero), 1=present.
    pub has_integrity_period: u8,
    /// TriggerOptions::encoded_bits payload; low three bits must be zero.
    pub triggers: u8,
    /// OptFlds two-octet payload, with reserved/padding bits zero.
    pub options: [u8; 2],
    /// Explicit resource ceilings; not an initial allocation or memory reservation.
    pub limits: OpenIec61850ReportLimits,
}
fn limits(value: OpenIec61850ReportLimits) -> Result<ReportLimits, i32> {
    let result = ReportLimits {
        max_members: value.max_members,
        max_reference_length: value.max_reference_length,
        max_value_size: value.max_value_size,
        max_pending_events: value.max_pending_events,
        max_pending_bytes: value.max_pending_bytes,
        max_report_entries: value.max_report_entries,
        max_checkpoint_size: value.max_checkpoint_size,
    };
    let ceiling = ReportLimits::default();
    for (actual, max) in [
        (result.max_members, ceiling.max_members),
        (result.max_reference_length, ceiling.max_reference_length),
        (result.max_value_size, ceiling.max_value_size),
        (result.max_pending_events, ceiling.max_pending_events),
        (result.max_pending_bytes, ceiling.max_pending_bytes),
        (result.max_report_entries, ceiling.max_report_entries),
        (result.max_checkpoint_size, ceiling.max_checkpoint_size),
    ] {
        if actual == 0 || actual > max {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
    }
    Ok(result)
}
/// Validate every nested field before creating an exclusive destination reference.
#[allow(
    clippy::too_many_lines,
    reason = "all extent and alias checks precede borrowing and publication"
)]
pub(in crate::application) unsafe fn definitions<'a, T>(
    destination: *mut T,
    rows: *const OpenIec61850StaticReportControl,
    count: usize,
    budget: usize,
) -> Result<Vec<StaticReportControl<'a>>, i32> {
    if destination.is_null()
        || !destination.is_aligned()
        || !valid_byte_range(destination.cast(), mem::size_of::<T>())
        || !(1..=8 * 1024 * 1024).contains(&budget)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if count > 16 {
        return Err(OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    let length = count
        .checked_mul(mem::size_of::<OpenIec61850StaticReportControl>())
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    if length != 0 && (rows.is_null() || !rows.is_aligned()) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let mut total = 0;
    checked_span(
        OpenIec61850Bytes {
            data: rows.cast(),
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
        // SAFETY: validated alignment/extents; caller promises initialized readable descriptors.
        unsafe { slice::from_raw_parts(rows, count) }
    };
    for row in rows {
        if row.report_class > 1
            || row.has_integrity_period > 1
            || (row.has_integrity_period == 0 && row.integrity_period != 0)
            || row.triggers & 7 != 0
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        limits(row.limits)?;
        for (field, max) in [
            (row.domain, 256),
            (row.item, 256),
            (row.report_id, 129),
            (row.data_set, 129),
        ] {
            checked_span(
                field,
                max,
                destination.cast(),
                mem::size_of::<T>(),
                &mut total,
                budget,
            )?;
        }
    }
    rows.iter()
        .map(|row| {
            // SAFETY: all nested fields checked, borrowed only until the caller copies the seeds.
            let (domain, item, report_id, data_set) = unsafe {
                (
                    borrowed(row.domain.data, row.domain.length),
                    borrowed(row.item.data, row.item.length),
                    borrowed(row.report_id.data, row.report_id.length),
                    borrowed(row.data_set.data, row.data_set.length),
                )
            };
            Ok(StaticReportControl {
                domain,
                item,
                report_id: std::str::from_utf8(report_id)
                    .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?,
                data_set: std::str::from_utf8(data_set)
                    .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?,
                class: if row.report_class == 0 {
                    ReportClass::Unbuffered
                } else {
                    ReportClass::Buffered
                },
                configuration_revision: row.configuration_revision,
                buffer_time: row.buffer_time,
                integrity_period: if row.has_integrity_period == 1 {
                    Some(row.integrity_period)
                } else {
                    None
                },
                triggers: TriggerOptions::from_encoded_bits(row.triggers)
                    .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
                options: row.options,
                limits: limits(row.limits)?,
            })
        })
        .collect()
}
pub(in crate::application) fn apply(
    model: &mut FixedMmsModel,
    rows: &[StaticReportControl<'_>],
    budget: usize,
) -> Result<(), i32> {
    model
        .apply_static_report_controls(rows, budget)
        .map_err(|error| match error {
            FixedModelError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
            _ => OPENIEC61850_STATUS_MALFORMED_INPUT,
        })
}
/// Include the Owner attribute in explicit edition 2/2.1 URCB and BRCB schemas.
pub const OPENIEC61850_REPORT_OWNER: u8 = 1;
/// Include ResvTms in the explicit edition 2/2.1 BRCB schema.
pub const OPENIEC61850_REPORT_RESV_TMS: u8 = 2;

pub(in crate::application) fn set_edition(
    model: &mut FixedMmsModel,
    edition: u8,
    options: u8,
) -> Result<(), i32> {
    let profile = parse_edition(edition, options)?;
    model
        .set_report_edition(profile)
        .map_err(|_| crate::OPENIEC61850_STATUS_INVALID_STATE)
}

pub(in crate::application) fn parse_edition(
    edition: u8,
    options: u8,
) -> Result<openiec61850_server::fixed_model::ReportEdition, i32> {
    use openiec61850_server::fixed_model::ReportEdition;
    let profile = match edition {
        crate::OPENIEC61850_SCL_EDITION_1 if options == 0 => ReportEdition::Edition1,
        crate::OPENIEC61850_SCL_EDITION_2_0 | crate::OPENIEC61850_SCL_EDITION_2_1
            if options & !(OPENIEC61850_REPORT_OWNER | OPENIEC61850_REPORT_RESV_TMS) == 0 =>
        {
            ReportEdition::Edition2 {
                owner: options & OPENIEC61850_REPORT_OWNER != 0,
                resv_tms: options & OPENIEC61850_REPORT_RESV_TMS != 0,
            }
        }
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    };
    Ok(profile)
}

/// Select the hosted report schema before installing reports. Pass OPENIEC61850_SCL_EDITION_1
/// with zero options, or OPENIEC61850_SCL_EDITION_2_0 / _2_1 with any combination of
/// OPENIEC61850_REPORT_OWNER and OPENIEC61850_REPORT_RESV_TMS. Failure preserves the schema.
/// # Safety
/// Exclusive live model handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_set_report_edition(
    model: *mut OpenIec61850Model,
    edition: u8,
    options: u8,
) -> i32 {
    boundary(|| {
        set_edition(
            &mut unsafe { super::super::handle(model)? }.model,
            edition,
            options,
        )
    })
}

/// Atomically add URCB/BRCB definitions after static data-set loading. New engines are
/// disabled/unowned; no history, sessions, callbacks or XML are imported. Failure preserves
/// existing reports. Up to 16 total controls; budget 1..8 MiB includes descriptors/fields.
/// Input buffers are copied and not retained. Explicit engine limits do not reserve memory.
/// # Safety
/// Exclusive live model, readable initialized aligned rows and nested fields, all disjoint
/// from its opaque allocation. Null rows allowed for count zero. Configure before admission.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_apply_static_reports(
    model: *mut OpenIec61850Model,
    rows: *const OpenIec61850StaticReportControl,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe { definitions(model, rows, count, max_input_octets)? };
        let model = unsafe { super::super::handle(model)? };
        apply(&mut model.model, &rows, max_input_octets)
    })
}
