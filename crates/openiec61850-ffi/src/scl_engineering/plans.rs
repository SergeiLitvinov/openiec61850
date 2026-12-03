//! Native plan construction from original graph IDs, with non-forgeable graph provenance.
use super::{ARGUMENT, OpenIec61850SclEngineering, boundary, region, separate, view};
use crate::{
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850SclInputSelection,
    OpenIec61850SclMulticastInputs, OpenIec61850SclReportInputs,
};
use openiec61850_scl::engineering::InputArraySelection;
use std::slice;

/// Original semantic ExtRef row selection, copied before returning. Node IDs must first be
/// mapped through EngineeringNode.input; row indices must belong to the supplied graph.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclEngineeringSelection {
    /// Readable 1..4096 distinct original input-row indices, in requested output order.
    pub rows: *const usize,
    /// Number of row indices.
    pub row_count: usize,
    /// Optional explicit terminal-array choices, using original input-row indices.
    pub selections: *const OpenIec61850SclInputSelection,
    /// 0..4096 choices; NULL is allowed only for zero.
    pub selection_count: usize,
}
mod paths;
pub use paths::*;
mod controlled;
pub use controlled::*;
struct Selection {
    rows: Vec<usize>,
    choices: Vec<InputArraySelection>,
}
unsafe fn arguments<'a, T>(
    handle: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringSelection,
    out: *mut *mut T,
) -> Result<(&'a OpenIec61850SclEngineering, Selection), i32> {
    if !(1..=4096).contains(&input.row_count) || input.selection_count > 4096 {
        return Err(ARGUMENT);
    }
    let regions = [
        region(handle, 1).ok_or(ARGUMENT)?,
        region(input.rows, input.row_count).ok_or(ARGUMENT)?,
        region(input.selections, input.selection_count).ok_or(ARGUMENT)?,
        region(out, 1).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    let rows = unsafe { slice::from_raw_parts(input.rows, input.row_count) }.to_vec();
    let choices = if input.selection_count == 0 {
        Vec::new()
    } else {
        unsafe { slice::from_raw_parts(input.selections, input.selection_count) }
            .iter()
            .map(|choice| InputArraySelection {
                input: choice.input,
                index: choice.index,
            })
            .collect()
    };
    Ok((unsafe { view(handle)? }, Selection { rows, choices }))
}
/// Prepare an ordinary report plan from this exact engineering graph; no new engineering
/// graph is parsed. The shared strict source/type/publisher checks still apply and may
/// generate types from the graph's original source. No I/O, RCB write or live admission.
/// instance=0 for nonindexed controls; otherwise select 1..RptEnabled/max, current cap 16.
/// Output stays unchanged on refusal. Arrays and graph can be released after success;
/// the owned plan retains copied bindings and a graph-origin token, not the source buffer.
/// # Safety
/// Live immutable graph, readable initialized arrays and aligned writable output, mutually
/// disjoint and live through return. Do not overwrite a live plan handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_report_inputs_create(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringSelection,
    instance: u16,
    out: *mut *mut OpenIec61850SclReportInputs,
) -> i32 {
    boundary(|| {
        let (graph, input) = unsafe { arguments(graph, input, out)? };
        let plan = OpenIec61850SclReportInputs::from_engineering(
            &graph.document,
            &input.rows,
            &input.choices,
            instance,
            Some(graph.origin.clone()),
        )?;
        unsafe {
            out.write(Box::into_raw(Box::new(plan)));
        }
        Ok(())
    })
}
/// Prepare a GOOSE/SV input plan from this exact graph and explicit ConnectedAP row.
/// Same strict original resolver, endpoint/array/source checks and output-preservation
/// contract as the XML multicast constructor, with retained graph provenance. No port
/// opens or subscription starts. Type generation may inspect the graph's original source.
/// Graph/arrays can be released after success; the immutable plan owns its copied state.
/// # Safety
/// Same live immutable graph, initialized readable disjoint arrays and aligned writable
/// output contract as engineering_report_inputs_create; do not overwrite a live plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_multicast_inputs_create(
    graph: *const OpenIec61850SclEngineering,
    input: OpenIec61850SclEngineeringSelection,
    endpoint: usize,
    out: *mut *mut OpenIec61850SclMulticastInputs,
) -> i32 {
    boundary(|| {
        let (graph, input) = unsafe { arguments(graph, input, out)? };
        let plan = OpenIec61850SclMulticastInputs::from_engineering(
            &graph.document,
            &input.rows,
            &input.choices,
            endpoint,
            Some(graph.origin.clone()),
        )?;
        unsafe {
            out.write(Box::into_raw(Box::new(plan)));
        }
        Ok(())
    })
}
fn distinct<T>(plan: *const T, graph: *const OpenIec61850SclEngineering) -> Result<(), i32> {
    let regions = [
        region(plan, 1).ok_or(ARGUMENT)?,
        region(graph, 1).ok_or(ARGUMENT)?,
    ];
    if separate(&regions) {
        Ok(())
    } else {
        Err(ARGUMENT)
    }
}
/// Check that the report plan was constructed from this exact graph instance. Identical
/// XML/reparsed graphs or legacy XML constructors do not grant this provenance. Returns
/// INVALID_STATE on absent/foreign origin. No I/O, live freshness/schema/association claim.
/// # Safety
/// Live immutable original plan and graph handles, disjoint and not concurrently destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_inputs_check_engineering(
    plan: *const OpenIec61850SclReportInputs,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        distinct(plan, graph)?;
        let graph = unsafe { view(graph)? };
        let plan = unsafe { &*plan };
        if plan.matches_engineering(&graph.origin) {
            Ok(())
        } else {
            Err(OPENIEC61850_STATUS_INVALID_STATE)
        }
    })
}
/// Same graph-instance provenance check for an immutable GOOSE/SV input plan. This
/// historical declaration origin does not grant receive admission or live source trust.
/// # Safety
/// Live immutable original plan and graph handles, disjoint and not concurrently destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_inputs_check_engineering(
    plan: *const OpenIec61850SclMulticastInputs,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        distinct(plan, graph)?;
        let graph = unsafe { view(graph)? };
        let plan = unsafe { &*plan };
        if plan.matches_engineering(&graph.origin) {
            Ok(())
        } else {
            Err(OPENIEC61850_STATUS_INVALID_STATE)
        }
    })
}
