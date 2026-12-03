//! Owned C projections delegate schema, source-type and batch validation to Rust.
use super::{OpenIec61850SclReportInputs, SclReportReference, entries};
use crate::application::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OpenIec61850Bytes, OpenIec61850ReportMonitor,
    OpenIec61850SclMulticastInputs, boundary, bytes, handle, output, text, typed_reports,
};
use openiec61850_mms::{
    data::{BorrowedData, decode_data_borrowed_with_limits},
    ied::{
        report_data::ReportClass,
        scl_values::{InputProjectionLimits, InputValueProjection},
    },
    variable_access::type_description::{TypeDescription, decode_type},
};
mod diagnostic;
mod limits;
mod live;
pub use limits::*;
mod metadata;
pub use diagnostic::*;
pub use metadata::*;
mod report_state;
mod sample;
pub(in crate::application) use live::PendingSclProjection;
pub use live::*;
pub(in crate::application) use sample::mappings_with_depth as sample_mappings;
pub use sample::*;
#[cfg(test)]
mod tests;
mod values;
pub use report_state::*;
pub(in crate::application) use values::encode_rows;
pub use values::*;
enum Source {
    Report {
        id: String,
        data_set: String,
        revision: u32,
        class: ReportClass,
    },
    Goose,
    Sample,
}
/// Immutable compiled typed ExtRef projection; creation copies all schema/plan metadata.
/// Requires admitted full DataSet-output schemas after FCDA selection; no network I/O.
pub struct OpenIec61850SclValueProjection {
    projection: InputValueProjection,
    source: Source,
}
unsafe fn schemas(
    spans: *const OpenIec61850Bytes,
    count: usize,
) -> Result<Vec<TypeDescription>, i32> {
    let limits = InputProjectionLimits::default();
    let spans = unsafe { entries(spans, count)? };
    let mut total = 0usize;
    let mut result = Vec::with_capacity(spans.len());
    for span in spans {
        total = total
            .checked_add(span.length)
            .filter(|n| *n <= limits.max_schema_octets)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let bytes = unsafe { bytes(span, limits.types.max_pdu_size)? };
        result.push(
            decode_type(&bytes, limits.types).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?,
        );
    }
    Ok(result)
}
unsafe fn disjoint_output<T, U>(owner: *mut T, out: *mut *mut U) -> Result<(), i32> {
    if out.is_null()
        || !out.is_aligned()
        || crate::ranges_overlap(
            owner.cast(),
            std::mem::size_of::<T>(),
            out.cast(),
            std::mem::size_of::<*mut U>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
/// Compile a report plan with copied exact RptID and ordered standalone BER TypeDescriptions.
/// Schemas must already be admitted against the original source; this does no live preflight.
/// Default InputProjectionLimits apply; failure leaves output untouched. Plan/schema storage
/// may be released immediately after success. Buffered class/DataSet/ConfRev come from SCL.
/// # Safety
/// Exclusive live plan, readable schema spans/array, aligned writable output disjoint from inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_value_projection_create(
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    schemas_pointer: *const OpenIec61850Bytes,
    schema_count: usize,
    out: *mut *mut OpenIec61850SclValueProjection,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(plan, out)? };
        let projection = unsafe { prepare_report(plan, report_id, schemas_pointer, schema_count)? };
        unsafe { output(out, projection) }
    })
}
unsafe fn prepare_report(
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    schemas_pointer: *const OpenIec61850Bytes,
    schema_count: usize,
) -> Result<OpenIec61850SclValueProjection, i32> {
    let id = unsafe { text(report_id, 129)? };
    if id.is_empty() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let schemas = unsafe { schemas(schemas_pointer, schema_count)? };
    let plan = &unsafe { handle(plan)? }.plan;
    if schemas.len() != plan.members() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let projection =
        InputValueProjection::new(plan.inputs(), &schemas, InputProjectionLimits::default())
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
    let class = match plan.reference() {
        SclReportReference::Unbuffered(_) => ReportClass::Unbuffered,
        SclReportReference::Buffered(_) => ReportClass::Buffered,
    };
    Ok(OpenIec61850SclValueProjection {
        projection,
        source: Source::Report {
            id,
            data_set: plan.data_set().into(),
            revision: plan.configuration_revision(),
            class,
        },
    })
}
/// Compile a GOOSE/SV input plan with full ordered standalone BER output schemas.
/// Source/schema provenance and live admission remain the caller's responsibility. No raw
/// SV layout is inferred. Plan and input spans may be released after successful construction.
/// # Safety
/// Exclusive live plan, readable schema spans/array, aligned writable disjoint output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_value_projection_create(
    plan: *mut OpenIec61850SclMulticastInputs,
    schemas_pointer: *const OpenIec61850Bytes,
    schema_count: usize,
    out: *mut *mut OpenIec61850SclValueProjection,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(plan, out)? };
        let schemas = unsafe { schemas(schemas_pointer, schema_count)? };
        let plan = &unsafe { handle(plan)? }.plan;
        let projection = plan
            .value_projection(&schemas, InputProjectionLimits::default())
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let source = if plan.kind() == openiec61850_scl::engineering::ControlBlockKind::Goose {
            Source::Goose
        } else {
            Source::Sample
        };
        unsafe { output(out, OpenIec61850SclValueProjection { projection, source }) }
    })
}
/// Validate full ordered columns, each one complete BER Data TLV, and publish detached typed
/// selected values atomically. No access-error encoding, partial set or trailing bytes accepted.
/// Output owns all selected data; input/projection lifetimes need not outlive it. Every column
/// including unselected ones passes shared schema/enum/aggregate/resource checks.
/// # Safety
/// Exclusive projection, readable initialized spans/array; aligned disjoint writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_value_projection_columns(
    projection: *mut OpenIec61850SclValueProjection,
    columns: *const OpenIec61850Bytes,
    count: usize,
    out: *mut *mut OpenIec61850ProjectedValues,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(projection, out)? };
        let spans = unsafe { entries(columns, count)? };
        if count != unsafe { handle(projection)? }.projection.members() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let limits = InputProjectionLimits::default();
        let mut total = 0usize;
        let mut storage = Vec::with_capacity(spans.len());
        for span in spans {
            total = total
                .checked_add(span.length)
                .filter(|n| *n <= limits.max_value_octets)
                .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            storage.push(unsafe { bytes(span, limits.max_value_octets)? });
        }
        let projection = &unsafe { handle(projection)? }.projection;
        let data = storage
            .iter()
            .map(|column| {
                decode_data_borrowed_with_limits(column, limits.data)
                    .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let selected = projection
            .project(&data)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        publish(selected, out)
    })
}
/// Project exact GOOSE allData from a GOOSE plan after external runtime source/ConfRev/freshness
/// admission. Entry count and complete BER consumption are validated; this does not parse a frame.
/// # Safety
/// Exclusive projection, readable allData, aligned writable disjoint output; unchanged on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_value_projection_goose(
    projection: *mut OpenIec61850SclValueProjection,
    all_data: OpenIec61850Bytes,
    entries: u32,
    out: *mut *mut OpenIec61850ProjectedValues,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(projection, out)? };
        let data = unsafe { bytes(all_data, InputProjectionLimits::default().max_value_octets)? };
        let projection = unsafe { handle(projection)? };
        if !matches!(projection.source, Source::Goose) {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let selected = projection
            .projection
            .project_goose(&data, entries)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        publish(selected, out)
    })
}
/// Project a complete full-column snapshot retained by the existing typed report monitor.
/// Exact RptID/DataSet/ConfRev/class are checked against the compiled report plan. This is a
/// snapshot operation, not a delta cache; caller admits freshness/continuity on the original
/// association. Report/projection are preserved on failure, output remains untouched.
/// # Safety
/// Two distinct exclusive live handles; aligned writable output disjoint from both allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_value_projection_report(
    projection: *mut OpenIec61850SclValueProjection,
    report: *mut OpenIec61850ReportMonitor,
    out: *mut *mut OpenIec61850ProjectedValues,
) -> i32 {
    boundary(|| {
        unsafe {
            disjoint_output(projection, out)?;
            disjoint_output(report, out)?;
        }
        if crate::ranges_overlap(
            projection.cast(),
            std::mem::size_of::<OpenIec61850SclValueProjection>(),
            report.cast(),
            std::mem::size_of::<OpenIec61850ReportMonitor>(),
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let projection = unsafe { handle(projection)? };
        let report = typed_reports::retained_report(unsafe { handle(report)? })?;
        let Source::Report {
            id,
            data_set,
            revision,
            class,
        } = &projection.source
        else {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        };
        if report.report_id != *id
            || report.data_set.as_deref() != Some(data_set.as_str())
            || report.configuration_revision != Some(*revision)
            || report.class != *class
            || report.buffer_overflow == Some(true)
        {
            return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
        }
        let selected = projection
            .projection
            .project_report(report)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        publish(selected, out)
    })
}
fn publish(
    selected: Vec<BorrowedData<'_>>,
    out: *mut *mut OpenIec61850ProjectedValues,
) -> Result<(), i32> {
    let values = values::encode(selected)?;
    unsafe { output(out, values) }
}
/// Destroy a projection. Detached results remain valid; NULL is harmless.
/// # Safety
/// NULL or unique live handle, no concurrent calls, destroyed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_value_projection_destroy(
    projection: *mut OpenIec61850SclValueProjection,
) {
    if !projection.is_null() && projection.is_aligned() {
        unsafe {
            drop(Box::from_raw(projection));
        }
    }
}
