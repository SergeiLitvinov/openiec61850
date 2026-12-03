//! One bounded copied-inspection operation, preserving original row diagnostics and outputs.
use super::{
    ARGUMENT, EngineeringDocument, OpenIec61850SclEngineering, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclInputInspection, OpenIec61850SclPathArraySelection,
    OpenIec61850SclPreparationControl, OpenIec61850SclPreparationResult, SMALL, SourceSpan,
    boundary, operation::Operation, region, separate, span, view,
};
use crate::OpenIec61850SclInputSelection;
use openiec61850_scl::engineering::{
    EngineeringError, EngineeringWork, InputArrayLocation, InputArraySelection,
    InputPathArraySelection, PublisherBindingInspection, PublisherBindingLimits,
};
use std::{mem, ptr, slice};

/// Comparison/type/path quotas plus one cumulative checkpoint/copy budget and deadline.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInspectionControl {
    /// Original binding quotas and optional permanent cancellation token.
    pub preparation: OpenIec61850SclPreparationControl,
    /// Nonzero cumulative parser/checkpoint/copied-row-byte budget, never reset between phases.
    pub max_operation_work_units: usize,
    /// Relative monotonic milliseconds; zero disables. Cooperative, not hard realtime.
    pub timeout_ms: u64,
}
/// Complete copied output contract; no row/required writes on execution failure.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInspectionOutput {
    /// Initialized writable rows; NULL only for zero capacity.
    pub rows: *mut OpenIec61850SclInputInspection,
    /// Complete output row capacity; extra rows remain unchanged.
    pub capacity: usize,
    /// Aligned required-row count. A short-buffer query updates only this field.
    pub required: *mut usize,
    /// Aligned operation diagnostic. Source/quota/cancel/deadline failures update only this result.
    pub result: *mut OpenIec61850SclPreparationResult,
}
// Charge the entire selection buffer before reserving it. Leave one unit per
// row for its cancellation checkpoint so existing work budgets stay valid.
fn selection_buffer<T>(
    count: usize,
    work: &mut EngineeringWork<'_>,
) -> Result<Vec<T>, EngineeringError> {
    if count != 0 {
        work.checkpoint(
            SourceSpan { start: 0, end: 0 },
            count * (mem::size_of::<T>() - 1),
        )?;
    }
    Ok(Vec::with_capacity(count))
}
unsafe fn inspect(
    graph: *const OpenIec61850SclEngineering,
    selections: (*const u8, usize),
    control: OpenIec61850SclInspectionControl,
    output: OpenIec61850SclInspectionOutput,
    validate: impl FnOnce() -> Result<(), i32>,
    build: impl FnOnce(
        &EngineeringDocument,
        PublisherBindingLimits,
        &mut EngineeringWork<'_>,
    ) -> Result<Vec<PublisherBindingInspection>, EngineeringError>,
) -> Result<(), i32> {
    let token = control.preparation.cancellation;
    let regions = [
        region(graph, 1).ok_or(ARGUMENT)?,
        selections,
        region(token, usize::from(!token.is_null())).ok_or(ARGUMENT)?,
        region(output.rows, output.capacity).ok_or(ARGUMENT)?,
        region(output.required, 1).ok_or(ARGUMENT)?,
        region(output.result, 1).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    validate()?;
    let limits = control.preparation.binding_limits()?;
    let operation = unsafe {
        Operation::new(OpenIec61850SclEngineeringOperation {
            cancellation: token,
            max_work_units: control.max_operation_work_units,
            timeout_ms: control.timeout_ms,
        })?
    };
    let graph = unsafe { view(graph)? };
    let count = graph.document.inputs.len();
    if output.capacity < count {
        unsafe {
            output.required.write(count);
        }
        return Err(SMALL);
    }
    let mut cancelled = || operation.cancelled();
    let mut work = EngineeringWork::new(operation.limit, &mut cancelled);
    let result = (|| {
        let zero = SourceSpan { start: 0, end: 0 };
        work.checkpoint(
            zero,
            count.saturating_mul(mem::size_of::<OpenIec61850SclInputInspection>()),
        )?;
        let rows = build(&graph.document, limits, &mut work)
            .map_err(|error| work.failure(error.span).unwrap_or(error))?;
        let mut copied = Vec::with_capacity(rows.len());
        for (input, row) in rows.into_iter().enumerate() {
            let source = graph
                .document
                .inputs
                .get(input)
                .and_then(|input| graph.document.nodes.get(input.node))
                .map_or(zero, |node| node.span);
            work.checkpoint(source, 1)?;
            copied.push(super::inspection::copied_row(graph, input, row));
        }
        if copied.len() != count {
            return Err(EngineeringError {
                span: zero,
                code: "SCL_MODEL",
                detail: String::from("input row count"),
            });
        }
        work.checkpoint(zero, 1)?;
        Ok::<_, EngineeringError>(copied)
    })();
    let rows = match result {
        Ok(rows) => rows,
        Err(error) => {
            let (diagnostic, status) = operation.refusal(&error);
            let diagnostic = match diagnostic {
                8 => 1,
                9 => 4,
                7 => 3,
                _ => 2,
            };
            unsafe {
                output.result.write(OpenIec61850SclPreparationResult {
                    diagnostic,
                    source: span(error.span),
                    inputs: 0,
                });
            }
            return Err(status);
        }
    };
    if count != 0 {
        unsafe {
            ptr::copy_nonoverlapping(rows.as_ptr(), output.rows, count);
        }
    }
    unsafe {
        output.required.write(count);
        output.result.write(OpenIec61850SclPreparationResult {
            inputs: count,
            ..Default::default()
        });
    }
    Ok(())
}
/// Inspect all original terminal-array input rows with common cancellation/work/deadline.
/// Row diagnostics do not fail the operation. Global failures preserve rows/required and set
/// only result. A short-buffer query sets only required, without type/source resolution.
/// No I/O, graph mutation, live admission or partial output. Existing strict source policy applies.
/// # Safety
/// Live immutable graph/token, readable choices and initialized writable output descriptors,
/// mutually disjoint through return. Only requests on the separate token may run concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_inspect_inputs_cancellable(
    graph: *const OpenIec61850SclEngineering,
    selections: *const OpenIec61850SclInputSelection,
    selection_count: usize,
    control: OpenIec61850SclInspectionControl,
    output: OpenIec61850SclInspectionOutput,
) -> i32 {
    boundary(|| {
        if selection_count > 4096 {
            return Err(ARGUMENT);
        }
        let region = region(selections, selection_count).ok_or(ARGUMENT)?;
        unsafe {
            inspect(
                graph,
                region,
                control,
                output,
                || Ok(()),
                |graph, limits, work| {
                    let mut choices = selection_buffer(selection_count, work)?;
                    let input = if selection_count == 0 {
                        &[]
                    } else {
                        slice::from_raw_parts(selections, selection_count)
                    };
                    for choice in input {
                        work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
                        choices.push(InputArraySelection {
                            input: choice.input,
                            index: choice.index,
                        });
                    }
                    graph.inspect_publisher_bindings_selected_cancellable(
                        limits,
                        &choices,
                        &mut || work.poll(),
                    )
                },
            )
        }
    })
}
/// Inspect explicit intermediate/terminal array dimensions with the same bounded atomic output.
/// Invalid dimension kinds/components are argument errors and preserve every output.
/// # Safety
/// Same original graph/token, readable disjoint choices and writable output contract as
/// inspect_inputs_cancellable. Do not destroy handles concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_inspect_inputs_paths_cancellable(
    graph: *const OpenIec61850SclEngineering,
    selections: *const OpenIec61850SclPathArraySelection,
    selection_count: usize,
    control: OpenIec61850SclInspectionControl,
    output: OpenIec61850SclInspectionOutput,
) -> i32 {
    boundary(|| {
        if selection_count > 4096 * 64 {
            return Err(ARGUMENT);
        }
        let region = region(selections, selection_count).ok_or(ARGUMENT)?;
        unsafe {
            inspect(
                graph,
                region,
                control,
                output,
                || {
                    let input = if selection_count == 0 {
                        &[]
                    } else {
                        slice::from_raw_parts(selections, selection_count)
                    };
                    if input
                        .iter()
                        .any(|choice| !matches!(choice.kind, 1 | 2) || choice.component >= 64)
                    {
                        Err(ARGUMENT)
                    } else {
                        Ok(())
                    }
                },
                |graph, limits, work| {
                    let mut choices = selection_buffer(selection_count, work)?;
                    let input = if selection_count == 0 {
                        &[]
                    } else {
                        slice::from_raw_parts(selections, selection_count)
                    };
                    for choice in input {
                        work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
                        choices.push(InputPathArraySelection {
                            input: choice.input,
                            index: choice.index,
                            location: if choice.kind == 1 {
                                InputArrayLocation::DataObject(choice.component)
                            } else {
                                InputArrayLocation::DataAttribute(choice.component)
                            },
                        });
                    }
                    graph.inspect_publisher_bindings_paths_cancellable(
                        limits,
                        &choices,
                        &mut || work.poll(),
                    )
                },
            )
        }
    })
}
