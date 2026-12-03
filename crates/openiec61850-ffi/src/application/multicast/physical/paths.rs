//! Original path descriptors and historical copied path getters; no alternate SCL resolver.
use super::{
    ARG, EngineeringWork, Error, OpenIec61850Bytes, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclMulticastSource, OpenIec61850SclPhysicalBinding, OpenIec61850SclPhysicalInfo,
    OpenIec61850SclPhysicalLimits, OpenIec61850SclPhysicalMapping,
    OpenIec61850SclPhysicalParameter, OpenIec61850SclPhysicalSpec, SourceSpan, boundary,
    create_mapping_paths, execute, region, separate, slice,
};
use crate::OpenIec61850SclInstanceQuery;
use openiec61850_scl::engineering::inspection::InstanceValueSelection;
use openiec61850_server::multicast::{
    SclPhysicalParameterField as Field, SclPhysicalPathParameter as Parameter,
    SclPhysicalPathProvenance as Provenance,
};

/// Explicit original numeric ObjRef request; all referenced bytes are borrowed only during creation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclPhysicalPathParameter {
    /// Destination measurement index.
    pub measurement: usize,
    /// 1 scale,2 offset,3 positive per-unit base.
    pub field: u32,
    /// Exact UTF-8 DeclaredDataV1 ObjRef, at most 4096 bytes; indices are part of this string.
    pub reference: OpenIec61850Bytes,
    /// Original source AP node index, or SIZE_MAX to search all declared APs.
    pub access_point: usize,
    /// Exact group/default policy. offset=0,limit=1,choices=NULL,choice_count=0 required.
    pub query: OpenIec61850SclInstanceQuery,
}
/// Copied historical path scope. The associated UTF-8 bytes have no trailing NUL.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclPhysicalPathInfo {
    /// Index in the owner's parameter list, not its path-only list.
    pub parameter: usize,
    /// Selected AP node or SIZE_MAX for global unique lookup.
    pub access_point: usize,
}
pub(super) struct Copied {
    entries: Vec<(OpenIec61850SclPhysicalPathParameter, String, Field)>,
    bytes: usize,
}
impl Copied {
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }
    pub(super) fn rows(&self) -> Vec<Parameter<'_>> {
        self.entries
            .iter()
            .map(|(p, reference, field)| Parameter {
                measurement: p.measurement,
                field: *field,
                reference,
                access_point: (p.access_point != usize::MAX).then_some(p.access_point),
                selection: InstanceValueSelection {
                    setting_group: (p.query.has_setting_group != 0)
                        .then_some(p.query.setting_group),
                    allow_template_defaults: p.query.allow_template_defaults != 0,
                },
            })
            .collect()
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "copied path staging shares the original ABI operation, budget and output regions"
)]
pub(super) unsafe fn copy_paths(
    pointer: *const OpenIec61850SclPhysicalPathParameter,
    count: usize,
    measurements: usize,
    maximum: usize,
    control: OpenIec61850SclEngineeringOperation,
    out: *mut *mut OpenIec61850SclPhysicalMapping,
    info: *mut OpenIec61850SclPhysicalInfo,
    work: &mut EngineeringWork<'_>,
) -> Result<Copied, Error> {
    if count > measurements.saturating_mul(3) {
        return Err(Error::Limit);
    }
    let mut copied = Copied {
        entries: Vec::new(),
        bytes: count.saturating_mul(
            std::mem::size_of::<(OpenIec61850SclPhysicalPathParameter, String, Field)>()
                + std::mem::size_of::<Parameter<'_>>(),
        ),
    };
    if copied.bytes > maximum {
        return Err(Error::Limit);
    }
    work.checkpoint(SourceSpan { start: 0, end: 0 }, copied.bytes)?;
    let rows = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(pointer, count) }
    };
    for p in rows {
        let q = p.query;
        if p.measurement >= measurements
            || q.offset != 0
            || q.limit != 1
            || q.choice_count != 0
            || !q.choices.is_null()
            || q.has_setting_group > 1
            || q.allow_template_defaults > 1
            || (q.has_setting_group == 0 && q.setting_group != 0)
        {
            return Err(Error::Argument("parameter path query"));
        }
        let field = match p.field {
            1 => Field::Scale,
            2 => Field::Offset,
            3 => Field::Base,
            _ => return Err(Error::Argument("parameter path field")),
        };
        if p.reference.length > 4096 {
            return Err(Error::Limit);
        }
        let input = region(p.reference.data, p.reference.length)
            .ok_or(Error::Argument("parameter reference"))?;
        if !separate(&[
            input,
            region(out, 1).ok_or(Error::Argument("parameter out"))?,
            region(info, 1).ok_or(Error::Argument("parameter info"))?,
            region(
                control.cancellation,
                usize::from(!control.cancellation.is_null()),
            )
            .ok_or(Error::Argument("parameter token"))?,
        ]) {
            return Err(Error::Argument("parameter reference overlap"));
        }
        copied.bytes = copied
            .bytes
            .checked_add(p.reference.length)
            .filter(|n| *n <= maximum)
            .ok_or(Error::Limit)?;
        work.checkpoint(SourceSpan { start: 0, end: 0 }, p.reference.length)?;
        let raw = if p.reference.length == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(p.reference.data, p.reference.length) }
        };
        let text =
            std::str::from_utf8(raw).map_err(|_| Error::Argument("parameter reference UTF-8"))?;
        copied.entries.push((*p, text.to_owned(), field));
    }
    Ok(copied)
}
/// Prepare mixed FCDA and declared-path numeric parameters through the original Rust mapping.
/// Descriptors/strings are copied under shared bounds; no device readback, I/O or unit inference.
/// # Safety
/// Live source/roles/token and initialized readable descriptor/byte arrays; disjoint writable
/// out/info outside all owned storage; no mutation, destruction or reentry during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_create_parameter_paths(
    source: *const OpenIec61850SclMulticastSource,
    specs: *const OpenIec61850SclPhysicalSpec,
    count: usize,
    parameters: *const OpenIec61850SclPhysicalParameter,
    parameter_count: usize,
    paths: *const OpenIec61850SclPhysicalPathParameter,
    path_count: usize,
    limits: OpenIec61850SclPhysicalLimits,
    control: OpenIec61850SclEngineeringOperation,
    out: *mut *mut OpenIec61850SclPhysicalMapping,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> i32 {
    unsafe {
        create_mapping_paths(
            source,
            specs,
            count,
            parameters,
            parameter_count,
            paths,
            path_count,
            limits,
            control,
            out,
            info,
        )
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "one historical path copy implementation preserves atomic outputs for both mapping and binding owners"
)]
unsafe fn copy_path<T>(
    owner: *mut T,
    parameter: usize,
    control: OpenIec61850SclEngineeringOperation,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
    path_info: *mut OpenIec61850SclPhysicalPathInfo,
    info: *mut OpenIec61850SclPhysicalInfo,
    get: impl FnOnce(&T) -> &[Provenance],
) -> i32 {
    boundary(|| unsafe {
        execute(
            owner,
            control,
            &[
                region(buffer, capacity).ok_or(ARG)?,
                region(required, 1).ok_or(ARG)?,
                region(path_info, 1).ok_or(ARG)?,
            ],
            info,
            |value, work| {
                let mut selected = None;
                for row in get(value) {
                    work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
                    if row.parameter == parameter {
                        selected = Some(row);
                        break;
                    }
                }
                let row = selected.ok_or(Error::Argument("parameter path index"))?;
                work.checkpoint(SourceSpan { start: 0, end: 0 }, row.reference.len())?;
                match super::super::copy_result(
                    owner,
                    row.reference.as_bytes(),
                    buffer,
                    capacity,
                    required,
                ) {
                    Ok(()) => {
                        path_info.write(OpenIec61850SclPhysicalPathInfo {
                            parameter: row.parameter,
                            access_point: row.access_point.unwrap_or(usize::MAX),
                        });
                        Ok(())
                    }
                    Err(crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL) => Err(Error::Engineering(
                        openiec61850_scl::engineering::EngineeringError {
                            span: SourceSpan { start: 0, end: 0 },
                            code: "SCL_SHORT",
                            detail: String::new(),
                        },
                    )),
                    Err(_) => Err(Error::Argument("parameter path output")),
                }
            },
        )
    })
}
/// Copy a historical path by parameter index. SMALL writes only required; invalid arguments
/// change nothing; execution refusal changes only info. No terminator, I/O or new authority.
/// # Safety
/// Live mapping/token and disjoint initialized writable outputs outside owned allocations;
/// no concurrent destruction/mutation/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_parameter_path(
    owner: *mut OpenIec61850SclPhysicalMapping,
    parameter: usize,
    control: OpenIec61850SclEngineeringOperation,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
    path_info: *mut OpenIec61850SclPhysicalPathInfo,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> i32 {
    unsafe {
        copy_path(
            owner,
            parameter,
            control,
            buffer,
            capacity,
            required,
            path_info,
            info,
            |v| v.mapping.parameter_paths(),
        )
    }
}
/// Copy a receipt-retained historical path after owner retirement. Same atomic copy contract.
/// # Safety
/// Live binding/token and disjoint initialized writable outputs outside owned allocations;
/// no concurrent destruction/mutation/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_binding_parameter_path(
    owner: *mut OpenIec61850SclPhysicalBinding,
    parameter: usize,
    control: OpenIec61850SclEngineeringOperation,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
    path_info: *mut OpenIec61850SclPhysicalPathInfo,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> i32 {
    unsafe {
        copy_path(
            owner,
            parameter,
            control,
            buffer,
            capacity,
            required,
            path_info,
            info,
            |v| v.binding.parameter_paths(),
        )
    }
}
