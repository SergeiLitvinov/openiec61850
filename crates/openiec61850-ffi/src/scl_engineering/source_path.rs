//! Original FCDA declaration traces over the existing native type/path inspector.
use super::{
    ARGUMENT, OpenIec61850SclEngineering, OpenIec61850SclEngineeringInfo,
    OpenIec61850SclEngineeringOperation, SMALL, boundary, operation::Operation, region, separate,
    view,
};
use crate::OpenIec61850SclInspectionConfig;
use openiec61850_scl::engineering::{EngineeringWork, SourceLogicalNodeState};
use std::{ptr, slice};

/// Explicit intermediate index in doName followed by daName, split on dots.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OpenIec61850SclFcdaArraySelection {
    /// Zero-based component; terminal selection comes exclusively from the FCDA's ix.
    pub component: usize,
    /// Zero-based index. Duplicate, terminal and unknown component choices are refused.
    pub index: u32,
}
/// One proven component, using IDs exclusively in the original engineering graph.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclFcdaPathStep {
    /// Original DO/SDO/DA/BDA node ID, never a type-table row ID.
    pub declaration: usize,
    /// Original owning LNodeType/DOType/DAType ID.
    pub owner_type: usize,
    /// Original referenced DOType/DAType/EnumType ID, SIZE_MAX for a primitive.
    pub referenced_type: usize,
    /// 5=DO,6=SDO,7=DA,8=BDA, matching type-inspection member kinds.
    pub kind: u32,
    /// Declared array count; zero means scalar. Arrays are never expanded.
    pub count: u32,
    /// Selected zero-based index, zero when absent.
    pub index: u32,
    /// 0=whole/scalar,1=selected element.
    pub has_index: u32,
}
/// Source and typed-path outcomes are independent; no live/runtime authority is granted.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclFcdaPathResult {
    /// Original queried FCDA ID.
    pub declaration: usize,
    /// Original server LN/LN0 ID, SIZE_MAX unless source_state=0.
    pub logical_node: usize,
    /// Original LNodeType ID, SIZE_MAX when unavailable.
    pub logical_node_type: usize,
    /// Terminal original member ID, SIZE_MAX unless the complete path and FC succeeded.
    pub terminal: usize,
    /// Original owning DA supplying FC; SIZE_MAX for a whole DO/SDO or a failed path.
    pub fc_source: usize,
    /// Failing component, SIZE_MAX on success or source/template-level refusal.
    pub failed_component: usize,
    /// 0=resolved,1=unbound,2=missing,3=ambiguous,4=unsupported, as source_logical_node.
    pub source_state: u32,
    /// 0=success,1..10=existing type-path diagnostics,11=work/depth (global refusal),
    /// 12=source unavailable,13=missing LD,14=invalid DO/DA shape,
    /// 15=invalid intermediate choices. Semantic failures publish no partial trace.
    pub diagnostic: u32,
}

/// One node of the selected terminal value's FC-filtered declaration tree.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclFcdaProjectionNode {
    /// Original DO/SDO/DA/BDA ID in the engineering graph.
    pub declaration: usize,
    /// Projection-array parent index; SIZE_MAX for the single root. Preorder, parent first.
    pub parent: usize,
    /// Original owning template ID.
    pub owner_type: usize,
    /// Original referenced template ID, SIZE_MAX for primitive members.
    pub referenced_type: usize,
    /// Original owning DA ID, inherited through BDA structures; SIZE_MAX for DO/SDO.
    pub fc_source: usize,
    /// 5=DO,6=SDO,7=DA,8=BDA. Template/Val/EnumVal rows are not value nodes.
    pub kind: u32,
    /// Original array count, zero for scalar; arrays are represented once, not expanded.
    pub count: u32,
    /// Root's FCDA ix, otherwise zero. Descendant arrays remain whole.
    pub index: u32,
    /// 0=whole/scalar,1=root selected element. A selected root retains its declared count.
    pub has_index: u32,
}
/// Two complete copied arrays. Short buffers update both required counts only.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclFcdaProjectionOutput {
    /// Original path steps through the terminal declaration.
    pub steps: *mut OpenIec61850SclFcdaPathStep,
    /// Writable step capacity.
    pub capacity: usize,
    /// Required step count.
    pub required: *mut usize,
    /// Complete projected terminal subtree, with projection-local parents.
    pub nodes: *mut OpenIec61850SclFcdaProjectionNode,
    /// Writable projection-node capacity.
    pub node_capacity: usize,
    /// Required projection-node count.
    pub nodes_required: *mut usize,
    /// Original source/path outcome; no partial success on semantic failure.
    pub result: *mut OpenIec61850SclFcdaPathResult,
    /// Global operation diagnostic, as controlled engineering construction.
    pub info: *mut OpenIec61850SclEngineeringInfo,
}

/// Resolve a declared FCDA to original LN/type/member IDs, checking inherited FC and arrays.
/// Reuses the original declaration parser/resolver; retained XML is inspected synchronously
/// with allocation. Config kind/policy must match the frozen graph. No rewriting/domain inference.
/// At most 64 components/choices and 4096 name bytes. Whole DO/SDO checks only the declared FC;
/// use fcda_projection to retrieve its complete filtered subtree. fc_source is then SIZE_MAX.
/// OK writes result/required/info and exactly required complete steps (zero on semantic failure).
/// SMALL writes only required after bounded resolution; invalid arguments write nothing.
/// Operation refusal writes only info; no partial result/trace is published.
/// # Safety
/// Graph/token live, choices readable, outputs aligned/writable through return; all regions
/// mutually disjoint. NULL arrays require zero extent. No concurrent destruction.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_arguments,
    reason = "additive bounded copied-output C query"
)]
pub unsafe extern "C" fn openiec61850_scl_engineering_fcda_path(
    graph: *const OpenIec61850SclEngineering,
    declaration: usize,
    config: OpenIec61850SclInspectionConfig,
    control: OpenIec61850SclEngineeringOperation,
    choices: *const OpenIec61850SclFcdaArraySelection,
    choice_count: usize,
    steps: *mut OpenIec61850SclFcdaPathStep,
    capacity: usize,
    required: *mut usize,
    result: *mut OpenIec61850SclFcdaPathResult,
    info: *mut OpenIec61850SclEngineeringInfo,
) -> i32 {
    boundary(|| unsafe {
        run(
            graph,
            declaration,
            config,
            control,
            choices,
            choice_count,
            OpenIec61850SclFcdaProjectionOutput {
                steps,
                capacity,
                required,
                nodes: ptr::null_mut(),
                node_capacity: 0,
                nodes_required: ptr::null_mut(),
                result,
                info,
            },
            false,
        )
    })
}
/// Resolve FCDA and copy its complete FC-filtered terminal value topology.
/// DO/SDO branches with no requested FC are pruned; selected DAs retain every nested BDA,
/// declaration order and all array dimensions. No array expansion or mixed-FC whole-object
/// fallback. Unknown/invalid FC, unresolved/ambiguous references, cycles and omitted members
/// that prevent proving the complete projection refuse without a partial trace.
/// Return/operation semantics match fcda_path; SMALL updates both required counts only.
/// The original full-template type resolver retains its complete-object semantics.
/// # Safety
/// Same live graph/token/input contract as fcda_path. Both arrays/counts/result/info must be
/// aligned, writable, mutually disjoint and outside both handles and all choices.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_fcda_projection(
    graph: *const OpenIec61850SclEngineering,
    declaration: usize,
    config: OpenIec61850SclInspectionConfig,
    control: OpenIec61850SclEngineeringOperation,
    choices: *const OpenIec61850SclFcdaArraySelection,
    choice_count: usize,
    output: OpenIec61850SclFcdaProjectionOutput,
) -> i32 {
    boundary(|| unsafe {
        run(
            graph,
            declaration,
            config,
            control,
            choices,
            choice_count,
            output,
            true,
        )
    })
}
#[allow(
    clippy::too_many_arguments,
    reason = "shared implementation for the two existing copied-output ABI profiles"
)]
unsafe fn run(
    graph: *const OpenIec61850SclEngineering,
    declaration: usize,
    config: OpenIec61850SclInspectionConfig,
    control: OpenIec61850SclEngineeringOperation,
    choices: *const OpenIec61850SclFcdaArraySelection,
    choice_count: usize,
    output: OpenIec61850SclFcdaProjectionOutput,
    projection: bool,
) -> Result<(), i32> {
    let OpenIec61850SclFcdaProjectionOutput {
        steps,
        capacity,
        required,
        nodes,
        node_capacity,
        nodes_required,
        result,
        info,
    } = output;
    if choice_count > 64 {
        return Err(ARGUMENT);
    }
    let regions = [
        region(graph, 1).ok_or(ARGUMENT)?,
        region(
            control.cancellation,
            usize::from(!control.cancellation.is_null()),
        )
        .ok_or(ARGUMENT)?,
        region(choices, choice_count).ok_or(ARGUMENT)?,
        region(steps, capacity).ok_or(ARGUMENT)?,
        region(required, 1).ok_or(ARGUMENT)?,
        region(result, 1).ok_or(ARGUMENT)?,
        region(info, 1).ok_or(ARGUMENT)?,
        region(nodes, if projection { node_capacity } else { 0 }).ok_or(ARGUMENT)?,
        region(nodes_required, usize::from(projection)).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    let graph = unsafe { view(graph)? };
    crate::scl_types::validate_engineering_inspection(&graph.document, config)?;
    if declaration >= graph.document.nodes.len() {
        return Err(ARGUMENT);
    }
    let choices = if choice_count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(choices, choice_count) }
    };
    let operation = unsafe { Operation::new(control)? };
    let mut cancelled = || operation.cancelled();
    let mut work = EngineeringWork::new(operation.limit, &mut cancelled);
    let resolved = inspect(graph, declaration, config, choices, &mut work, projection);
    let (value, copied, projected) = match resolved {
        Ok(output) => output,
        Err(error) => return Err(unsafe { operation.graph_failure(&error, info) }),
    };
    if capacity < copied.len() || (projection && node_capacity < projected.len()) {
        unsafe {
            required.write(copied.len());
            if projection {
                nodes_required.write(projected.len());
            }
        }
        return Err(SMALL);
    }
    unsafe {
        if !copied.is_empty() {
            ptr::copy_nonoverlapping(copied.as_ptr(), steps, copied.len());
        }
        if projection {
            if !projected.is_empty() {
                ptr::copy_nonoverlapping(projected.as_ptr(), nodes, projected.len());
            }
            nodes_required.write(projected.len());
        }
        required.write(copied.len());
        result.write(value);
        info.write(OpenIec61850SclEngineeringInfo::default());
    }
    Ok(())
}

fn inspect(
    graph: &OpenIec61850SclEngineering,
    declaration: usize,
    config: OpenIec61850SclInspectionConfig,
    choices: &[OpenIec61850SclFcdaArraySelection],
    work: &mut EngineeringWork<'_>,
    projection: bool,
) -> Result<
    (
        OpenIec61850SclFcdaPathResult,
        Vec<OpenIec61850SclFcdaPathStep>,
        Vec<OpenIec61850SclFcdaProjectionNode>,
    ),
    openiec61850_scl::engineering::EngineeringError,
> {
    let link = graph
        .document
        .source_logical_node_with_work(declaration, work)?;
    let mut value = OpenIec61850SclFcdaPathResult {
        declaration,
        logical_node: link.logical_node.unwrap_or(usize::MAX),
        logical_node_type: usize::MAX,
        terminal: usize::MAX,
        fc_source: usize::MAX,
        failed_component: usize::MAX,
        diagnostic: 12,
        source_state: match link.state {
            SourceLogicalNodeState::Resolved => 0,
            SourceLogicalNodeState::Unbound => 1,
            SourceLogicalNodeState::Missing => 2,
            SourceLogicalNodeState::Ambiguous => 3,
            SourceLogicalNodeState::Unsupported => 4,
        },
    };
    let node = &graph.document.nodes[declaration];
    let output = if node.name != "FCDA" || node.opaque {
        value.logical_node = usize::MAX;
        value.source_state = 4;
        (value, Vec::new(), Vec::new())
    } else if link.logical_node.is_some() {
        crate::scl_types::engineering_projection_cached(
            &graph.document,
            value,
            config,
            choices,
            work,
            projection,
            Some(&graph.fcda_types),
        )?
    } else {
        if value.source_state == 2
            && let Some(ld) = node.attribute("ldInst")
        {
            let nodes = &graph.document.nodes;
            let mut ancestor = node.parent;
            while let Some(id) = ancestor {
                work.checkpoint(nodes[id].opening, 1)?;
                if nodes[id].name == "Server" {
                    value.diagnostic = 13;
                    for device in nodes {
                        work.checkpoint(device.opening, 1)?;
                        if device.parent == Some(id) && device.name == "LDevice" && !device.opaque {
                            work.checkpoint(
                                device.opening,
                                device.opening.end - device.opening.start,
                            )?;
                            if device.attribute("inst") == Some(ld) {
                                value.diagnostic = 12;
                                break;
                            }
                        }
                    }
                    break;
                }
                ancestor = nodes[id].parent;
            }
        }
        (value, Vec::new(), Vec::new())
    };
    work.checkpoint(node.opening, 1)?;
    Ok(output)
}
