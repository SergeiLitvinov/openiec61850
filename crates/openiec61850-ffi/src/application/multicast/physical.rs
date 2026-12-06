//! Original Rust physical owner/binding facade; no alternate resolver or receive path.
use super::{
    ARG, MALFORMED, OpenIec61850IedClient, OpenIec61850SclMulticastSource,
    OpenIec61850SclMulticastStream, STATE, boundary, distinct, handle, scalar,
};
use crate::{
    OpenIec61850Bytes, OpenIec61850FrameSpan, OpenIec61850MeasurementAssessment,
    OpenIec61850MeasurementConfig, OpenIec61850SclEngineeringOperation,
    scl_engineering::Operation,
    scl_runtime::{region, separate},
};
use openiec61850_platform::OperationContext;
use openiec61850_scl::{SourceSpan, engineering::EngineeringWork};
use openiec61850_server::multicast::{
    SclMulticastStreamError as StreamError, SclPhysicalBinding as Binding,
    SclPhysicalDelivery as Delivery, SclPhysicalError as Error, SclPhysicalLimits as Limits,
    SclPhysicalMapping as Mapping, SclPhysicalPollError as PollError, SclPhysicalRole as Role,
    SclPhysicalRoleProvenance as Proof, SclPhysicalSpec as Spec, SclPhysicalState as State,
};
use std::{ffi::c_void, ptr, slice};
mod meaning;
pub use meaning::*;
mod live;
mod parameters;
mod paths;
pub use live::*;
pub use parameters::*;
pub use paths::*;
#[cfg(test)]
mod tests;
/// Opaque original selected ExtRef role. Destroy after mapping creation if no longer needed.
pub struct OpenIec61850SclPhysicalRole {
    role: Role,
}
/// Sole frozen caller mapping owner. Destroy/retire revokes all bindings; no I/O.
pub struct OpenIec61850SclPhysicalMapping {
    mapping: Mapping,
}
/// Unforgeable binding to one source/mapping/stream/schema/association. No raw-value admission API.
pub struct OpenIec61850SclPhysicalBinding {
    binding: Binding,
    max_bytes: usize,
}
/// Complete physical preparation/poll bounds, copied and retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclPhysicalLimits {
    /// Nonzero maximum definitions.
    pub max_measurements: usize,
    /// Nonzero logical preparation/batch/copy byte bound; shared source/allocator spare excluded.
    pub max_bytes: usize,
    /// Nonzero conservative per-batch scalar/row/copy work admission.
    pub max_work_units: usize,
}
/// Caller role pointers are borrowed only through creation; definitions copy their actual owners.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclPhysicalSpec {
    /// Required original selected numeric role.
    pub value: *const OpenIec61850SclPhysicalRole,
    /// Optional explicitly selected Quality role.
    pub quality: *const OpenIec61850SclPhysicalRole,
    /// Optional explicitly selected value Timestamp role; never defaults to event/RefrTm.
    pub utc: *const OpenIec61850SclPhysicalRole,
    /// Existing explicit-only unit/arithmetic/role policy, copied. No normative meaning inferred.
    pub configuration: OpenIec61850MeasurementConfig,
}
/// Typed whole-operation diagnostic; no partial handle/batch is published.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclPhysicalInfo {
    /// 0 success,3 retired,4 limit,5 unsupported input,6 conflicting roles;
    /// 11..19 existing engineering diagnostic+10 (18 cancellation,19 deadline).
    pub diagnostic: u32,
    /// Original source range when supplied by the shared engine.
    pub source: OpenIec61850FrameSpan,
    /// Original source node (ExtRef, parameter FCDA or path target), or conflicting measurement row;
    /// SIZE_MAX when inapplicable.
    pub input: usize,
}
/// Copied exact original role evidence. IDs are local to the retained source/mapping owner.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclPhysicalRoleInfo {
    /// Original ExtRef graph node.
    pub ext_ref: usize,
    /// Original full ExtRef range.
    pub ext_ref_span: OpenIec61850FrameSpan,
    /// Original FCDA graph node.
    pub fcda: usize,
    /// Original full FCDA range.
    pub fcda_span: OpenIec61850FrameSpan,
    /// Original LN/LN0 graph node.
    pub logical_node: usize,
    /// Original DA/BDA graph node.
    pub declaration: usize,
    /// Original full DA/BDA range.
    pub declaration_span: OpenIec61850FrameSpan,
    /// Original DA supplying inherited FC.
    pub fc_source: usize,
    /// Original referenced template, SIZE_MAX absent.
    pub referenced_type: usize,
    /// Original DataSet index.
    pub data_set: usize,
    /// Original ordered FCDA member.
    pub member: usize,
    /// Declared cardinality,zero scalar.
    pub array_count: u32,
    /// Explicit selected element,zero absent.
    pub array_index: u32,
    /// Zero/one terminal selector presence.
    pub has_array_index: u32,
}
impl From<Proof> for OpenIec61850SclPhysicalRoleInfo {
    fn from(p: Proof) -> Self {
        Self {
            ext_ref: p.ext_ref,
            ext_ref_span: span(p.ext_ref_span),
            fcda: p.fcda,
            fcda_span: span(p.fcda_span),
            logical_node: p.logical_node,
            declaration: p.declaration,
            declaration_span: span(p.declaration_span),
            fc_source: p.fc_source,
            referenced_type: p.referenced_type.unwrap_or(usize::MAX),
            data_set: p.data_set,
            member: p.member,
            array_count: p.array_count,
            array_index: p.array_index.unwrap_or(0),
            has_array_index: u32::from(p.array_index.is_some()),
        }
    }
}
/// Copied historical role proof. Caller configuration is the metadata origin, never normative.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpenIec61850SclPhysicalDefinition {
    /// Numeric original evidence.
    pub value: OpenIec61850SclPhysicalRoleInfo,
    /// Quality original evidence, meaningful only when flags bit0.
    pub quality: OpenIec61850SclPhysicalRoleInfo,
    /// Timestamp original evidence, meaningful only when flags bit1.
    pub utc: OpenIec61850SclPhysicalRoleInfo,
    /// bit0 Quality selected,bit1 UTC selected; all physical metadata origin is explicit caller.
    pub flags: u32,
    /// Exact original source ConfRev, not a current peer read.
    pub configuration_revision: u32,
    /// Exact frozen caller configuration; no dependency on a later application DTO.
    pub configuration: OpenIec61850MeasurementConfig,
    /// 1 caller metadata;2 caller roles/policy with SCL numeric overrides;0 unused output.
    pub metadata_origin: u32,
}
impl Default for OpenIec61850SclPhysicalDefinition {
    fn default() -> Self {
        Self {
            value: OpenIec61850SclPhysicalRoleInfo::default(),
            quality: OpenIec61850SclPhysicalRoleInfo::default(),
            utc: OpenIec61850SclPhysicalRoleInfo::default(),
            flags: 0,
            configuration_revision: 0,
            configuration: OpenIec61850MeasurementConfig {
                unit: 0,
                exponent: 0,
                scale: 0.0,
                offset: 0.0,
                base: 0.0,
                flags: 0,
                allowed_validities: 0,
                rejected_quality_flags: 0,
                maximum_accuracy: 0,
                allowed_sample_sync: 0,
            },
            metadata_origin: 0,
        }
    }
}
fn definition(
    row: &openiec61850_server::multicast::SclPhysicalDefinition,
    revision: u32,
) -> OpenIec61850SclPhysicalDefinition {
    let mapping = row.mapping;
    let policy = row.policy;
    let flags = u32::from(mapping.base.is_some())
        | (u32::from(mapping.negate) << 1)
        | (u32::from(
            mapping.integers
                == openiec61850_mms::iec_values::measurement::IntegerPolicy::AllowRounding,
        ) << 2)
        | (u32::from(policy.require_quality) << 3)
        | (u32::from(policy.require_utc) << 4)
        | (u32::from(policy.reject_clock_failure) << 5)
        | (u32::from(policy.reject_unsynchronized_utc) << 6)
        | (u32::from(policy.require_leap_known) << 7)
        | (u32::from(policy.require_sample_sync) << 8);
    OpenIec61850SclPhysicalDefinition {
        value: row.value.into(),
        quality: row.quality.map(Into::into).unwrap_or_default(),
        utc: row.utc.map(Into::into).unwrap_or_default(),
        flags: u32::from(row.quality.is_some()) | (u32::from(row.utc.is_some()) << 1),
        configuration_revision: revision,
        configuration: OpenIec61850MeasurementConfig {
            unit: mapping.unit as u32,
            exponent: i32::from(mapping.exponent),
            scale: mapping.scale,
            offset: mapping.offset,
            base: mapping.base.unwrap_or(0.0),
            flags,
            allowed_validities: u32::from(policy.allowed_validities),
            rejected_quality_flags: policy.rejected_quality_flags,
            maximum_accuracy: u32::from(policy.maximum_accuracy),
            allowed_sample_sync: u32::from(policy.allowed_sample_sync),
        },
        metadata_origin: 1,
    }
}
fn span(s: SourceSpan) -> OpenIec61850FrameSpan {
    OpenIec61850FrameSpan {
        offset: s.start,
        length: s.end.saturating_sub(s.start),
    }
}
unsafe fn execute<T>(
    owner: *const T,
    control: OpenIec61850SclEngineeringOperation,
    extra: &[(*const u8, usize)],
    info: *mut OpenIec61850SclPhysicalInfo,
    run: impl FnOnce(&T, &mut EngineeringWork<'_>) -> Result<(), Error>,
) -> Result<(), i32> {
    let mut regions = vec![
        region(owner, 1).ok_or(ARG)?,
        region(info, 1).ok_or(ARG)?,
        region(
            control.cancellation,
            usize::from(!control.cancellation.is_null()),
        )
        .ok_or(ARG)?,
    ];
    regions.extend_from_slice(extra);
    if !separate(&regions) {
        return Err(ARG);
    }
    let operation = unsafe { Operation::new(control)? };
    let mut cancel = || operation.cancelled();
    let mut work = EngineeringWork::new(operation.limit, &mut cancel);
    match run(unsafe { &*owner }, &mut work) {
        Ok(()) => {
            unsafe {
                info.write(OpenIec61850SclPhysicalInfo::default());
            }
            Ok(())
        }
        Err(Error::Argument(_) | Error::ForeignRole) => Err(ARG),
        Err(Error::Engineering(error)) if error.code == "SCL_SHORT" => {
            Err(crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL)
        }
        Err(error) => {
            let mut copied = OpenIec61850SclPhysicalInfo {
                input: usize::MAX,
                ..Default::default()
            };
            let status = match error {
                Error::Retired => {
                    copied.diagnostic = 3;
                    STATE
                }
                Error::Limit => {
                    copied.diagnostic = 4;
                    crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
                }
                Error::Unsupported(input) => {
                    copied.diagnostic = 5;
                    copied.input = input;
                    MALFORMED
                }
                Error::Conflict(input) => {
                    copied.diagnostic = 6;
                    copied.input = input;
                    MALFORMED
                }
                Error::Engineering(error) => {
                    let (code, status) = operation.refusal(&error);
                    copied.diagnostic = 10 + code;
                    copied.source = span(error.span);
                    status
                }
                _ => STATE,
            };
            unsafe {
                info.write(copied);
            }
            Err(status)
        }
    }
}
/// Create a source-bound role for an original EngineeringDocument.inputs index selected in source.
/// No I/O; identical replacement sources create foreign roles. No pointer into source escapes.
/// # Safety
/// Live source/token and aligned writable disjoint out/info; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_role_create(
    source: *const OpenIec61850SclMulticastSource,
    input_index: usize,
    control: OpenIec61850SclEngineeringOperation,
    out: *mut *mut OpenIec61850SclPhysicalRole,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> i32 {
    boundary(|| unsafe {
        execute(
            source,
            control,
            &[region(out, 1).ok_or(ARG)?],
            info,
            |source, work| {
                let node = source
                    .source
                    .document()
                    .inputs
                    .get(input_index)
                    .ok_or(Error::Argument("original input index"))?
                    .node;
                let role = source.source.physical_role(node, work)?;
                out.write(Box::into_raw(Box::new(OpenIec61850SclPhysicalRole {
                    role,
                })));
                Ok(())
            },
        )
    })
}
/// Release a role. Completed mappings retain copied role/source ownership.
/// # Safety
/// Null or exclusive live unreleased role, outside callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_role_destroy(
    role: *mut OpenIec61850SclPhysicalRole,
) {
    if !role.is_null() && role.is_aligned() {
        drop(unsafe { Box::from_raw(role) });
    }
}
unsafe fn role(
    pointer: *const OpenIec61850SclPhysicalRole,
    out: *mut *mut OpenIec61850SclPhysicalMapping,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> Result<Option<Role>, Error> {
    if pointer.is_null() {
        return Ok(None);
    }
    let input = region(pointer, 1).ok_or(Error::Argument("role pointer"))?;
    if !separate(&[
        input,
        region(out, 1).ok_or(Error::Argument("mapping output"))?,
        region(info, 1).ok_or(Error::Argument("diagnostic output"))?,
    ]) {
        return Err(Error::Argument("role/output overlap"));
    }
    Ok(Some(unsafe { &*pointer }.role.clone()))
}
/// Freeze original SCL role/type evidence and explicit metadata with common work/token/deadline.
/// Uses shared original graph/type/path engines; no separate XML resolver. Roles/config copied;
/// caller can release role handles after return. Publication is atomic. Invalid arguments change
/// nothing; global execution refusal changes only info. No I/O or physical delivery authority.
/// # Safety
/// Live source/roles/token, readable specs, aligned disjoint out/info outside all owned allocations;
/// no concurrent destruction/mutation or callback reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_create(
    source: *const OpenIec61850SclMulticastSource,
    specs: *const OpenIec61850SclPhysicalSpec,
    count: usize,
    limits: OpenIec61850SclPhysicalLimits,
    control: OpenIec61850SclEngineeringOperation,
    out: *mut *mut OpenIec61850SclPhysicalMapping,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> i32 {
    unsafe {
        create_mapping(
            source,
            specs,
            count,
            ptr::null(),
            0,
            limits,
            control,
            out,
            info,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "shared implementation preserves existing C entry point and adds bounded parameter descriptors"
)]
unsafe fn create_mapping(
    source: *const OpenIec61850SclMulticastSource,
    specs: *const OpenIec61850SclPhysicalSpec,
    count: usize,
    parameters: *const OpenIec61850SclPhysicalParameter,
    parameter_count: usize,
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
            ptr::null(),
            0,
            limits,
            control,
            out,
            info,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one ABI preparation implementation retains legacy constructors and adds original path descriptors"
)]
unsafe fn create_mapping_paths(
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
    boundary(|| unsafe {
        execute(
            source,
            control,
            &[
                region(specs, count).ok_or(ARG)?,
                region(parameters, parameter_count).ok_or(ARG)?,
                region(paths, path_count).ok_or(ARG)?,
                region(out, 1).ok_or(ARG)?,
            ],
            info,
            |source, work| {
                if count > limits.max_measurements
                    || parameter_count.saturating_add(path_count) > count.saturating_mul(3)
                    || count.saturating_mul(std::mem::size_of::<Spec>()) > limits.max_bytes
                {
                    return Err(Error::Limit);
                }
                work.checkpoint(
                    SourceSpan { start: 0, end: 0 },
                    count.saturating_mul(std::mem::size_of::<Spec>()),
                )?;
                let raw = if count == 0 {
                    &[]
                } else {
                    slice::from_raw_parts(specs, count)
                };
                let mut selected = Vec::new();
                for spec in raw {
                    work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
                    let (mapping, policy) =
                        crate::iec_values::measurement_configuration(spec.configuration)
                            .map_err(|_| Error::Argument("physical configuration"))?;
                    selected.push(Spec {
                        value: role(spec.value, out, info)?
                            .ok_or(Error::Argument("numeric role required"))?,
                        quality: role(spec.quality, out, info)?,
                        utc: role(spec.utc, out, info)?,
                        mapping,
                        policy,
                    });
                }
                let parameters = parameters::copy_parameters(
                    parameters,
                    parameter_count,
                    count,
                    limits
                        .max_bytes
                        .checked_sub(count.saturating_mul(std::mem::size_of::<Spec>()))
                        .ok_or(Error::Limit)?,
                    control,
                    out,
                    info,
                    work,
                )?;
                let rows = parameters.rows();
                let paths = paths::copy_paths(
                    paths,
                    path_count,
                    count,
                    limits
                        .max_bytes
                        .checked_sub(
                            count
                                .saturating_mul(std::mem::size_of::<Spec>())
                                .saturating_add(parameters.bytes()),
                        )
                        .ok_or(Error::Limit)?,
                    control,
                    out,
                    info,
                    work,
                )?;
                let path_rows = paths.rows();
                let mapping = source
                    .source
                    .prepare_physical_mapping_with_parameter_paths(
                        &selected,
                        &rows,
                        &path_rows,
                        Limits {
                            max_measurements: limits.max_measurements,
                            max_bytes: limits
                                .max_bytes
                                .checked_sub(
                                    count
                                        .saturating_mul(std::mem::size_of::<Spec>())
                                        .saturating_add(parameters.bytes())
                                        .saturating_add(paths.bytes()),
                                )
                                .ok_or(Error::Limit)?,
                            max_work_units: limits.max_work_units,
                        },
                        work,
                    )?;
                out.write(Box::into_raw(Box::new(OpenIec61850SclPhysicalMapping {
                    mapping,
                })));
                Ok(())
            },
        )
    })
}
/// Irrevocably revoke every binding of this mapping; historical metadata remains readable. No I/O.
/// # Safety
/// Exclusive live mapping, outside callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_retire(
    mapping: *mut OpenIec61850SclPhysicalMapping,
) -> i32 {
    boundary(|| {
        unsafe { handle(mapping)? }.mapping.retire();
        Ok(())
    })
}
/// Destroy sole mapping owner and revoke bindings. A new identical mapping needs a new bind.
/// # Safety
/// Null or exclusive unreleased mapping, outside callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_destroy(
    mapping: *mut OpenIec61850SclPhysicalMapping,
) {
    if !mapping.is_null() && mapping.is_aligned() {
        drop(unsafe { Box::from_raw(mapping) });
    }
}
/// Copy a historical definition, including original spans and role provenance. No I/O/authority.
/// # Safety
/// Live mapping and aligned writable output outside owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_definition(
    mapping: *mut OpenIec61850SclPhysicalMapping,
    index: usize,
    out: *mut OpenIec61850SclPhysicalDefinition,
) -> i32 {
    boundary(|| {
        scalar(mapping, out)?;
        let mapping = unsafe { handle(mapping)? };
        let row = mapping.mapping.definitions().get(index).ok_or(ARG)?;
        let mut copied = definition(row, mapping.mapping.configuration_revision());
        if mapping
            .mapping
            .parameters()
            .iter()
            .any(|p| p.measurement == index)
        {
            copied.metadata_origin = 2;
        }
        unsafe {
            out.write(copied);
        }
        Ok(())
    })
}
/// Copy byte-exact retained original XML with common work/token/deadline. SMALL writes only
/// required; invalid arguments write nothing; global refusal changes only info. No I/O/authority.
/// # Safety
/// Live mapping and disjoint writable buffer/required outside owned allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_source(
    mapping: *mut OpenIec61850SclPhysicalMapping,
    control: OpenIec61850SclEngineeringOperation,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
    info: *mut OpenIec61850SclPhysicalInfo,
) -> i32 {
    unsafe {
        source_copy(
            mapping,
            control,
            buffer,
            capacity,
            required,
            info,
            |value| value.mapping.document().original(),
        )
    }
}
unsafe fn source_copy<T>(
    owner: *mut T,
    control: OpenIec61850SclEngineeringOperation,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
    info: *mut OpenIec61850SclPhysicalInfo,
    original: impl FnOnce(&T) -> &[u8],
) -> i32 {
    boundary(|| unsafe {
        execute(
            owner,
            control,
            &[
                region(buffer, capacity).ok_or(ARG)?,
                region(required, 1).ok_or(ARG)?,
            ],
            info,
            |value, work| {
                let data = original(value);
                work.checkpoint(
                    SourceSpan {
                        start: 0,
                        end: data.len(),
                    },
                    data.len(),
                )?;
                match super::copy_result(owner, data, buffer, capacity, required) {
                    Ok(()) => Ok(()),
                    Err(crate::OPENIEC61850_STATUS_BUFFER_TOO_SMALL) => Err(Error::Engineering(
                        openiec61850_scl::engineering::EngineeringError {
                            span: SourceSpan { start: 0, end: 0 },
                            code: "SCL_SHORT",
                            detail: String::new(),
                        },
                    )),
                    Err(_) => Err(Error::Argument("source output")),
                }
            },
        )
    })
}

/// Copy one retained intermediate-array payload step for a selected input row (not a measurement
/// or publisher member index). The frozen caller row order matches source.inputs in Rust.
/// Reuse original ExtRef identities to correlate input rows and measurement role definitions.
/// step0 on a row without intermediate steps returns metadata only. Indexed FCDA roots appear
/// separately as indexed_count and are never extracted twice. Invalid row/step preserves out.
/// Historical inspection only; no I/O, allocation, state refresh or new admission.
/// # Safety
/// Live mapping, aligned writable output outside owned storage, externally serialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_physical_mapping_array_projection(
    mapping: *mut OpenIec61850SclPhysicalMapping,
    row: usize,
    step: usize,
    out: *mut crate::OpenIec61850SclArrayProjection,
) -> i32 {
    boundary(|| {
        scalar(mapping, out)?;
        let mapping = unsafe { handle(mapping)? };
        let input = mapping.mapping.inputs().get(row).ok_or(ARG)?;
        let value = crate::application::scl_inputs::describe_array(input, step)?;
        unsafe {
            out.write(value);
        }
        Ok(())
    })
}
