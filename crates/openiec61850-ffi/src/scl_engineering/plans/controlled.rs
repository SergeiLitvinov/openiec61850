//! Cancellable bounded preparation through the original graph and shared plan engines.
use super::{
    ARGUMENT, OpenIec61850SclEngineering, OpenIec61850SclEngineeringPathSelection,
    OpenIec61850SclEngineeringSelection, OpenIec61850SclMulticastInputs,
    OpenIec61850SclReportInputs, boundary, region, separate, view,
};
use crate::{
    OPENIEC61850_STATUS_CANCELLED as CANCELLED, OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850Cancellation, OpenIec61850FrameSpan,
};
use openiec61850_mms::ied::scl_inputs::{SclReportInputs, SclReportPlanError};
use openiec61850_platform::Cancellation;
use openiec61850_scl::engineering::{EngineeringError, PublisherBindingLimits};
use openiec61850_server::multicast::{MulticastError, SclMulticastInputs};

/// Original preparation quotas and permanent shared cancellation, copied for this call.
/// Zero limits are invalid. These limits may reduce the published conservative defaults.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclPreparationControl {
    /// Optional live shared cancellation handle; NULL selects an uncancelled operation.
    pub cancellation: *const OpenIec61850Cancellation,
    /// 1..65536 original ExtRef rows, including rows not selected for output.
    pub max_inputs: usize,
    /// 1..64 total DO/DA dotted components per row.
    pub max_path_depth: usize,
    /// 1..128000000 conservative aggregate source/template comparisons.
    pub max_work_units: usize,
    /// 1..16000000 conservative publisher/member comparisons.
    pub max_member_checks: usize,
}
/// Copied preparation diagnostic, never a partially valid plan or live subscription receipt.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclPreparationResult {
    /// 0=success, 1=cancelled, 2=source/configuration/type failure, 3=resource quota,
    /// 4=deadline (explicit controlled inspection only).
    pub diagnostic: u32,
    /// Exact original engineering failure span when available, otherwise zero.
    pub source: OpenIec61850FrameSpan,
    /// Selected plan row count on success, zero on failure.
    pub inputs: usize,
}
enum Failure {
    Status(i32),
    Engineering(EngineeringError),
    Configuration,
    Resource,
}
impl From<SclReportPlanError> for Failure {
    fn from(error: SclReportPlanError) -> Self {
        match error {
            SclReportPlanError::Engineering(error) => Self::Engineering(error),
            SclReportPlanError::Configuration(_) => Self::Configuration,
            SclReportPlanError::Resource(_) => Self::Resource,
        }
    }
}
impl From<MulticastError> for Failure {
    fn from(error: MulticastError) -> Self {
        match error {
            MulticastError::Engineering(error) => Self::Engineering(error),
            MulticastError::Resource(_) => Self::Resource,
            _ => Self::Configuration,
        }
    }
}
impl OpenIec61850SclPreparationControl {
    pub(in crate::scl_engineering) fn binding_limits(self) -> Result<PublisherBindingLimits, i32> {
        let control = self;
        if !(1..=65536).contains(&control.max_inputs)
            || !(1..=64).contains(&control.max_path_depth)
            || !(1..=128_000_000).contains(&control.max_work_units)
            || !(1..=16_000_000).contains(&control.max_member_checks)
        {
            return Err(ARGUMENT);
        }
        let mut limits = PublisherBindingLimits::default();
        limits.inputs.max_inputs = control.max_inputs;
        limits.inputs.max_path_depth = control.max_path_depth;
        limits.inputs.max_work_units = control.max_work_units;
        limits.max_member_checks = control.max_member_checks;
        Ok(limits)
    }
}
unsafe fn prepare<T>(
    graph: *const OpenIec61850SclEngineering,
    control: OpenIec61850SclPreparationControl,
    inputs: &[(*const u8, usize)],
    count: usize,
    out: *mut *mut T,
    info: *mut OpenIec61850SclPreparationResult,
    build: impl FnOnce(
        &OpenIec61850SclEngineering,
        PublisherBindingLimits,
        &mut dyn FnMut() -> bool,
    ) -> Result<T, Failure>,
) -> Result<(), i32> {
    let mut regions = vec![
        region(graph, 1).ok_or(ARGUMENT)?,
        region(out, 1).ok_or(ARGUMENT)?,
        region(info, 1).ok_or(ARGUMENT)?,
    ];
    if !control.cancellation.is_null() {
        regions.push(region(control.cancellation, 1).ok_or(ARGUMENT)?);
    }
    regions.extend_from_slice(inputs);
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    let limits = control.binding_limits()?;
    let graph = unsafe { view(graph)? };
    let token = unsafe { crate::application::shared_cancellation(control.cancellation)? };
    let result = if token.is_cancelled() {
        Err(Failure::Status(CANCELLED))
    } else {
        build(graph, limits, &mut || token.is_cancelled())
    };
    let result = match result {
        Ok(plan) if token.is_cancelled() => {
            drop(plan);
            Err(Failure::Status(CANCELLED))
        }
        other => other,
    };
    let plan = match result {
        Ok(plan) => plan,
        Err(Failure::Status(code)) if code != CANCELLED => return Err(code),
        Err(failure) => {
            let (diagnostic, source, status) = match failure {
                Failure::Engineering(error) => {
                    let (diagnostic, status) = if error.is_cancelled() {
                        (1, CANCELLED)
                    } else if error.code == "SCL_LIMIT" {
                        (3, LIMIT)
                    } else {
                        (2, MALFORMED)
                    };
                    (diagnostic, super::super::span(error.span), status)
                }
                Failure::Status(_) => (1, OpenIec61850FrameSpan::default(), CANCELLED),
                Failure::Configuration => (2, OpenIec61850FrameSpan::default(), MALFORMED),
                Failure::Resource => (3, OpenIec61850FrameSpan::default(), LIMIT),
            };
            unsafe {
                info.write(OpenIec61850SclPreparationResult {
                    diagnostic,
                    source,
                    inputs: 0,
                });
            }
            return Err(status);
        }
    };
    let pointer = Box::into_raw(Box::new(plan));
    unsafe {
        out.write(pointer);
        info.write(OpenIec61850SclPreparationResult {
            inputs: count,
            ..Default::default()
        });
    }
    Ok(())
}

/// Prepare the original report input plan with shared cancellation and explicit quotas.
/// Array choices, graph provenance, source validation and runtime lifecycle are unchanged.
/// No I/O or activation. Failure preserves out; argument errors preserve info as well.
/// Cancellation/source/resource refusals set info without publishing a partial plan.
/// # Safety
/// Live immutable graph/token, initialized readable arrays and aligned writable out/info,
/// mutually disjoint through return. Do not destroy concurrently or overwrite a live plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_report_inputs_create_cancellable(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringSelection,
    instance: u16,
    control: OpenIec61850SclPreparationControl,
    out: *mut *mut OpenIec61850SclReportInputs,
    info: *mut OpenIec61850SclPreparationResult,
) -> i32 {
    boundary(|| {
        let inputs = [
            region(input.rows, input.row_count).ok_or(ARGUMENT)?,
            region(input.selections, input.selection_count).ok_or(ARGUMENT)?,
        ];
        unsafe {
            prepare(
                graph,
                control,
                &inputs,
                input.row_count,
                out,
                info,
                |owner, limits, cancelled| {
                    let (_, selection) =
                        super::arguments(graph, input, out).map_err(Failure::Status)?;
                    let plan = SclReportInputs::from_document_cancellable(
                        &owner.document,
                        &selection.rows,
                        &selection.choices,
                        (instance != 0).then_some(instance),
                        limits,
                        cancelled,
                    )
                    .map_err(Failure::from)?;
                    Ok(OpenIec61850SclReportInputs::from_prepared(
                        plan,
                        owner.origin.clone(),
                    ))
                },
            )
        }
    })
}

/// Prepare the original multicast input plan with shared cancellation and explicit quotas.
/// Array choices, graph provenance, source validation and runtime lifecycle are unchanged.
/// No I/O or activation. Failure preserves out; argument errors preserve info as well.
/// Cancellation/source/resource refusals set info without publishing a partial plan.
/// # Safety
/// Live immutable graph/token, initialized readable arrays and aligned writable out/info,
/// mutually disjoint through return. Do not destroy concurrently or overwrite a live plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_multicast_inputs_create_cancellable(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringSelection,
    endpoint: usize,
    control: OpenIec61850SclPreparationControl,
    out: *mut *mut OpenIec61850SclMulticastInputs,
    info: *mut OpenIec61850SclPreparationResult,
) -> i32 {
    boundary(|| {
        let inputs = [
            region(input.rows, input.row_count).ok_or(ARGUMENT)?,
            region(input.selections, input.selection_count).ok_or(ARGUMENT)?,
        ];
        unsafe {
            prepare(
                graph,
                control,
                &inputs,
                input.row_count,
                out,
                info,
                |owner, limits, cancelled| {
                    let (_, selection) =
                        super::arguments(graph, input, out).map_err(Failure::Status)?;
                    let plan = SclMulticastInputs::from_document_cancellable(
                        &owner.document,
                        &selection.rows,
                        &selection.choices,
                        endpoint,
                        limits,
                        cancelled,
                    )
                    .map_err(Failure::from)?;
                    Ok(OpenIec61850SclMulticastInputs::from_prepared(
                        plan,
                        owner.origin.clone(),
                    ))
                },
            )
        }
    })
}

/// Prepare the original report input plan with shared cancellation and explicit quotas.
/// Array choices, graph provenance, source validation and runtime lifecycle are unchanged.
/// No I/O or activation. Failure preserves out; argument errors preserve info as well.
/// Cancellation/source/resource refusals set info without publishing a partial plan.
/// # Safety
/// Live immutable graph/token, initialized readable arrays and aligned writable out/info,
/// mutually disjoint through return. Do not destroy concurrently or overwrite a live plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_report_inputs_create_paths_cancellable(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringPathSelection,
    instance: u16,
    control: OpenIec61850SclPreparationControl,
    out: *mut *mut OpenIec61850SclReportInputs,
    info: *mut OpenIec61850SclPreparationResult,
) -> i32 {
    boundary(|| {
        let inputs = [
            region(input.rows, input.row_count).ok_or(ARGUMENT)?,
            region(input.arrays, input.array_count).ok_or(ARGUMENT)?,
        ];
        unsafe {
            prepare(
                graph,
                control,
                &inputs,
                input.row_count,
                out,
                info,
                |owner, limits, cancelled| {
                    let (_, rows, choices) =
                        super::paths::arguments(graph, input, out).map_err(Failure::Status)?;
                    let plan = SclReportInputs::from_document_paths_cancellable(
                        &owner.document,
                        &rows,
                        &choices,
                        (instance != 0).then_some(instance),
                        limits,
                        cancelled,
                    )
                    .map_err(Failure::from)?;
                    Ok(OpenIec61850SclReportInputs::from_prepared(
                        plan,
                        owner.origin.clone(),
                    ))
                },
            )
        }
    })
}

/// Prepare the original multicast input plan with shared cancellation and explicit quotas.
/// Array choices, graph provenance, source validation and runtime lifecycle are unchanged.
/// No I/O or activation. Failure preserves out; argument errors preserve info as well.
/// Cancellation/source/resource refusals set info without publishing a partial plan.
/// # Safety
/// Live immutable graph/token, initialized readable arrays and aligned writable out/info,
/// mutually disjoint through return. Do not destroy concurrently or overwrite a live plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_multicast_inputs_create_paths_cancellable(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringPathSelection,
    endpoint: usize,
    control: OpenIec61850SclPreparationControl,
    out: *mut *mut OpenIec61850SclMulticastInputs,
    info: *mut OpenIec61850SclPreparationResult,
) -> i32 {
    boundary(|| {
        let inputs = [
            region(input.rows, input.row_count).ok_or(ARGUMENT)?,
            region(input.arrays, input.array_count).ok_or(ARGUMENT)?,
        ];
        unsafe {
            prepare(
                graph,
                control,
                &inputs,
                input.row_count,
                out,
                info,
                |owner, limits, cancelled| {
                    let (_, rows, choices) =
                        super::paths::arguments(graph, input, out).map_err(Failure::Status)?;
                    let plan = SclMulticastInputs::from_document_paths_cancellable(
                        &owner.document,
                        &rows,
                        &choices,
                        endpoint,
                        limits,
                        cancelled,
                    )
                    .map_err(Failure::from)?;
                    Ok(OpenIec61850SclMulticastInputs::from_prepared(
                        plan,
                        owner.origin.clone(),
                    ))
                },
            )
        }
    })
}
