//! Copied schemas and explicit historical admission, without borrowed C pointers.
use super::{OpenIec61850SclValueProjection, SclReportReference, Source};
use crate::application::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850IedClient,
    boundary, copy_result, handle,
};
use openiec61850_mms::ied::report_data::ReportClass;

/// Copied projection metadata; schema admission and actual RCB identity observation are separate.
/// Historical source observations require freshness checks before reuse.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclProjectionInfo {
    /// 1 unbuffered report, 2 buffered report, 3 GOOSE, 4 SV.
    pub source_kind: u32,
    /// 0 caller-supplied schemas; 1 successful original-association live observation.
    pub admission: u32,
    /// Expected report SCL ConfRev (0 for multicast); matched by bracketing reads when admission=1.
    pub configuration_revision: u32,
    /// 1 only when explicit binding mode matched actual RCB.DatSet/RptID before/after types;
    /// 0 for ordinary schema observation and caller-supplied schemas. Historical, not freshness.
    pub rcb_configuration_verified: u32,
    /// Complete ordered DataSet-output schema count, including unselected columns.
    pub members: usize,
    /// Selected input row count.
    pub inputs: usize,
}
unsafe fn scalar_output<T>(
    owner: *mut OpenIec61850SclValueProjection,
    out: *mut T,
) -> Result<(), i32> {
    if out.is_null()
        || !out.is_aligned()
        || crate::ranges_overlap(
            owner.cast(),
            std::mem::size_of::<OpenIec61850SclValueProjection>(),
            out.cast(),
            std::mem::size_of::<T>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
/// Copy projection/source metadata. Failure preserves output. No I/O or live revalidation.
/// # Safety
/// Exclusive live projection and aligned writable output disjoint from all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_value_projection_info(
    projection: *mut OpenIec61850SclValueProjection,
    out: *mut OpenIec61850SclProjectionInfo,
) -> i32 {
    boundary(|| {
        unsafe { scalar_output(projection, out)? };
        let value = unsafe { handle(projection)? };
        let (source_kind, revision) = match &value.source {
            Source::Report {
                class, revision, ..
            } => (
                if *class == ReportClass::Buffered {
                    2
                } else {
                    1
                },
                *revision,
            ),
            Source::Goose => (3, 0),
            Source::Sample => (4, 0),
        };
        let metadata = OpenIec61850SclProjectionInfo {
            source_kind,
            admission: u32::from(value.projection.admission().is_some()),
            configuration_revision: revision,
            rcb_configuration_verified: u32::from(
                value
                    .projection
                    .admission()
                    .and_then(|admission| admission.report_binding())
                    .is_some(),
            ),
            members: value.projection.members(),
            inputs: value.projection.inputs(),
        };
        unsafe {
            out.write(metadata);
        }
        Ok(())
    })
}
/// Copy one complete canonical BER DataSet-output TypeDescription, in original member order.
/// No query, schema synthesis or selected-row filtering. Includes full containers after FCDA
/// selection. Size query uses NULL/0; BUFFER_TOO_SMALL writes required only, leaving bytes intact.
/// Invalid member/arguments preserve outputs. Schemas alone grant no live admission authority.
/// # Safety
/// Exclusive live projection, writable output buffer and aligned required, mutually disjoint
/// and disjoint from all projection-owned storage; NULL buffer is allowed only with capacity 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_value_projection_schema(
    projection: *mut OpenIec61850SclValueProjection,
    member: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let bytes = unsafe { handle(projection)? }
            .projection
            .schema(member)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe { copy_result(projection, bytes, buffer, capacity, required) }
    })
}
/// Copy UTF-8 source metadata without NUL: field 0 intended report ID (not observed),
/// 1 expected DataSet, 2 observed-source RCB MMS domain, 3 RCB item including indexed instance.
/// Fields 2/3 require live admission. Report-only; multicast/unknown fields refuse.
/// Fields 4/5 copy actually observed RptID/DatSet, only after explicit binding observation.
/// BUFFER_TOO_SMALL writes required only; other failures preserve buffer/required. No I/O.
/// # Safety
/// Exclusive live projection, writable disjoint buffer/required and projection storage;
/// NULL buffer allowed only with capacity 0, required must be aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_value_projection_source(
    projection: *mut OpenIec61850SclValueProjection,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let value = unsafe { handle(projection)? };
        let Source::Report { id, data_set, .. } = &value.source else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        let text = match field {
            0 => id.as_str(),
            1 => data_set.as_str(),
            4 | 5 => {
                let binding = value
                    .projection
                    .admission()
                    .and_then(|admission| admission.report_binding())
                    .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
                if field == 4 {
                    binding.report_id()
                } else {
                    binding.data_set()
                }
            }
            2 | 3 => {
                let admission = value
                    .projection
                    .admission()
                    .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
                match admission.reference() {
                    SclReportReference::Unbuffered(reference) => {
                        if field == 2 {
                            reference.domain()
                        } else {
                            reference.item_name()
                        }
                    }
                    SclReportReference::Buffered(reference) => {
                        if field == 2 {
                            reference.domain()
                        } else {
                            reference.item_name()
                        }
                    }
                }
            }
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        unsafe { copy_result(projection, text.as_bytes(), buffer, capacity, required) }
    })
}
/// Check original live observation against this Ready client; no I/O or freshness guarantee.
/// Caller-supplied, foreign, disconnected and replaced client observations return INVALID_STATE.
/// Retained schemas remain readable after disconnect; reuse requires explicit source re-admission.
/// # Safety
/// Distinct exclusive live projection/client handles; no concurrent or reentrant access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_value_projection_check_client(
    projection: *mut OpenIec61850SclValueProjection,
    client: *mut OpenIec61850IedClient,
) -> i32 {
    boundary(|| {
        if crate::ranges_overlap(
            projection.cast(),
            std::mem::size_of::<OpenIec61850SclValueProjection>(),
            client.cast(),
            std::mem::size_of::<OpenIec61850IedClient>(),
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let value = unsafe { handle(projection)? };
        let client = unsafe { handle(client)? };
        if !value
            .projection
            .admission()
            .is_some_and(|admission| admission.matches_client(&client.client))
        {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        Ok(())
    })
}
