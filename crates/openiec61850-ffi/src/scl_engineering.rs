//! One original engineering graph with copied native traversal and declaration identities.
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT,
    OpenIec61850Bytes, OpenIec61850FrameSpan, OpenIec61850SclConfig,
    application::boundary,
    scl_runtime::{region, separate},
};
use openiec61850_scl::{
    SourceSpan,
    engineering::{AccessPointIndex, ControlBlockKind, EngineeringDocument, EngineeringWork},
};
use std::{collections::BTreeMap, ptr, slice};
mod caller_plans;
mod controlled_inspection;
mod data_set;
mod hierarchy;
mod inspection;
mod inspection_graph;
pub use controlled_inspection::*;
pub use inspection_graph::*;
mod model;
mod operation;
pub use operation::OpenIec61850SclEngineeringOperation;
pub(crate) use operation::Operation;
mod plans;
mod rows;
mod source_link;
mod source_path;
pub use caller_plans::*;
pub(crate) use caller_plans::{Setting as CallerSettingPlan, read_caller_plan};
pub use data_set::*;
pub use hierarchy::*;
pub use inspection::*;
pub(crate) use model::EngineeringModelOrigin;
pub(crate) use model::prepare_model;
pub use model::*;
pub use plans::*;
pub use source_link::*;
pub use source_path::*;
#[cfg(test)]
mod tests;

/// Original-graph construction profile. It does not construct a runtime or admit subscriptions.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OpenIec61850SclEngineeringConfig {
    /// Edition, XML and top-level validation quotas, all honored by the shared core.
    pub core: OpenIec61850SclConfig,
    /// 1=ICD,2=CID,3=SCD,4=IID,5=SED.
    pub document_kind: u32,
    /// Nonzero maximum original graph elements, including opaque extensions.
    pub max_nodes: usize,
}
/// Construction summary/diagnostic. No partial graph is published on failure.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclEngineeringInfo {
    /// 0=success,1=XML/core model,2=owner,3=reference,4=duplicate,5=attribute,6=text,7=quota,
    /// 8=cancelled,9=deadline (only explicit controlled construction).
    pub diagnostic: u32,
    /// Original byte range of the failure; zero on success.
    pub source: OpenIec61850FrameSpan,
    /// All original graph elements, including opaque nodes.
    pub nodes: usize,
    /// ExtRef rows in document order, including client-LN and unbound declarations.
    pub inputs: usize,
    /// Server control declarations.
    pub controls: usize,
    /// Complete static DataSet declarations.
    pub data_sets: usize,
    /// ConnectedAP rows in original order.
    pub endpoints: usize,
}
/// One original element. Every node ID is local to this immutable handle; SIZE_MAX means absent.
/// These are declarations/source links, never live type/schema or subscription admission.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclEngineeringNode {
    /// 0=other,1=IED,2=AP,3=server LN/LN0,4=client LN,5=ExtRef,6=DataSet,7=FCDA,
    /// 8=report,9=log,10=GOOSE control,11=SV control,12=SGCB,13=ConnectedAP,
    /// 14=communication GSE,15=communication SMV. Opaque elements always have kind 0.
    pub kind: u32,
    /// Bit 0: opaque Private/foreign subtree; bit 1: unresolved declaration link;
    /// bit 2: ambiguous declaration link; bit 3: buffered ReportControl.
    /// Raw attributes/source remain readable.
    pub flags: u32,
    /// Original parent node ID, or SIZE_MAX for the root.
    pub parent: usize,
    /// Nearest original LN/LN0 node ID, including self; no owner is invented for a client LD.
    pub owner_node: usize,
    /// Semantic input row index, or SIZE_MAX.
    pub input: usize,
    /// Semantic control row index, or SIZE_MAX.
    pub control: usize,
    /// Semantic DataSet row index for DataSet/FCDA, or SIZE_MAX.
    pub data_set: usize,
    /// Semantic ConnectedAP row index for endpoint/multicast entry, or SIZE_MAX.
    pub endpoint: usize,
    /// Control-to-DataSet, FCDA-to-DataSet, ConnectedAP-to-AccessPoint, or
    /// communication-entry-to-control original node ID.
    /// SIZE_MAX otherwise. ExtRef source resolution is deliberately separate from declarations.
    pub related_node: usize,
    /// 0=not ExtRef,1=unbound (no iedName),2=source declared but not resolved/admitted here.
    pub input_state: u32,
    /// Full original element range.
    pub source: OpenIec61850FrameSpan,
    /// Original opening/empty tag range.
    pub opening: OpenIec61850FrameSpan,
    /// Original immediate child count, including opaque children.
    pub children: usize,
    /// Expanded attribute count, excluding namespace declarations.
    pub attributes: usize,
    /// Complete FCDA count for DataSet, or configured multicast-entry count for ConnectedAP.
    /// Zero for other kinds; use entry_node kind 4/6 to retrieve these ordered members.
    pub members: usize,
}
/// Owned original SCL engineering graph. No retained caller pointer, I/O, callback or background work.
pub struct OpenIec61850SclEngineering {
    fcda_types: std::sync::OnceLock<crate::scl_types::CachedFcdaTypes>,
    prepared_model:
        std::sync::OnceLock<Result<openiec61850_server::scl_model::PreparedSclModel, i32>>,
    origin: std::sync::Arc<()>,
    document: EngineeringDocument,
    access_points: AccessPointIndex,
    nodes: Vec<OpenIec61850SclEngineeringNode>,
    inputs: Vec<usize>,
    controls: Vec<usize>,
    sets: Vec<(usize, Vec<usize>)>,
    endpoints: Vec<(usize, Vec<usize>)>,
}
fn span(value: SourceSpan) -> OpenIec61850FrameSpan {
    OpenIec61850FrameSpan {
        offset: value.start,
        length: value.end - value.start,
    }
}
impl OpenIec61850SclEngineering {
    pub(crate) fn document(&self) -> &EngineeringDocument {
        &self.document
    }
    pub(crate) fn matches_origin(&self, origin: Option<&std::sync::Arc<()>>) -> bool {
        origin.is_some_and(|origin| std::sync::Arc::ptr_eq(origin, &self.origin))
    }
    fn info(&self) -> OpenIec61850SclEngineeringInfo {
        OpenIec61850SclEngineeringInfo {
            nodes: self.nodes.len(),
            inputs: self.inputs.len(),
            controls: self.controls.len(),
            data_sets: self.sets.len(),
            endpoints: self.endpoints.len(),
            ..Default::default()
        }
    }
}
pub(crate) unsafe fn view<'a>(
    handle: *const OpenIec61850SclEngineering,
) -> Result<&'a OpenIec61850SclEngineering, i32> {
    region(handle, 1).ok_or(ARGUMENT)?;
    Ok(unsafe { &*handle })
}
fn output<T>(handle: *const OpenIec61850SclEngineering, out: *mut T) -> Result<(), i32> {
    let regions = [
        region(handle, 1).ok_or(ARGUMENT)?,
        region(out, 1).ok_or(ARGUMENT)?,
    ];
    if separate(&regions) {
        Ok(())
    } else {
        Err(ARGUMENT)
    }
}
unsafe fn copied(
    handle: *const OpenIec61850SclEngineering,
    data: &[u8],
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> Result<(), i32> {
    let regions = [
        region(handle, 1).ok_or(ARGUMENT)?,
        region(data.as_ptr(), data.len()).ok_or(ARGUMENT)?,
        region(buffer, capacity).ok_or(ARGUMENT)?,
        region(required, 1).ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    unsafe { required.write(data.len()) };
    if capacity < data.len() {
        return Err(SMALL);
    }
    if !data.is_empty() {
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), buffer, data.len()) };
    }
    Ok(())
}
/// Parse one owned original graph using the existing engineering engine. Input may be released
/// after return. No type generation, binding resolution, inferred domain or live admission.
/// Argument failures preserve output/info. Parse/quota failures preserve output and set info;
/// success transfers one new handle. Parsing is synchronous; no cancellation is implied.
/// # Safety
/// Readable input and aligned writable output/info, mutually disjoint and live. Output must not
/// overwrite a live handle. Use the resulting immutable handle without concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_create(
    config: OpenIec61850SclEngineeringConfig,
    input: OpenIec61850Bytes,
    out: *mut *mut OpenIec61850SclEngineering,
    info: *mut OpenIec61850SclEngineeringInfo,
) -> i32 {
    boundary(|| unsafe {
        create_graph(
            config,
            input,
            OpenIec61850SclEngineeringOperation {
                cancellation: ptr::null(),
                max_work_units: usize::MAX,
                timeout_ms: 0,
            },
            out,
            info,
        )
    })
}
/// Construct the same strict original graph and complete native inventory with one cumulative
/// work quota, optional shared cancellation and monotonic deadline. No I/O or partial handle.
/// Argument failures preserve both outputs; execution refusals preserve out and set info.
/// Info 8 reports cancellation (CANCELLED); info 9 reports deadline (RESOURCE_LIMIT).
/// # Safety
/// Readable input/token and aligned writable output/info, all mutually disjoint through return.
/// Only token requests may run concurrently; do not overwrite a live graph or destroy the token.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_create_cancellable(
    config: OpenIec61850SclEngineeringConfig,
    input: OpenIec61850Bytes,
    operation: OpenIec61850SclEngineeringOperation,
    out: *mut *mut OpenIec61850SclEngineering,
    info: *mut OpenIec61850SclEngineeringInfo,
) -> i32 {
    boundary(|| unsafe { create_graph(config, input, operation, out, info) })
}
unsafe fn create_graph(
    config: OpenIec61850SclEngineeringConfig,
    input: OpenIec61850Bytes,
    operation: OpenIec61850SclEngineeringOperation,
    out: *mut *mut OpenIec61850SclEngineering,
    info: *mut OpenIec61850SclEngineeringInfo,
) -> Result<(), i32> {
    let regions = [
        region(input.data, input.length).ok_or(ARGUMENT)?,
        region(out, 1).ok_or(ARGUMENT)?,
        region(info, 1).ok_or(ARGUMENT)?,
        region(
            operation.cancellation,
            usize::from(!operation.cancellation.is_null()),
        )
        .ok_or(ARGUMENT)?,
    ];
    if !separate(&regions) || config.max_nodes == 0 || config.core.reserved_0 != [0; 6] {
        return Err(ARGUMENT);
    }
    let core = config.core;
    if [
        core.max_document_octets,
        core.max_depth,
        core.max_attributes,
        core.max_name_octets,
        core.max_text_octets,
        core.max_ieds,
        core.max_substations,
        core.max_connected_ap_references,
    ]
    .contains(&0)
    {
        return Err(ARGUMENT);
    }
    let policy = crate::scl::compatibility_policy(core.compatibility_policy, core.edition)
        .ok_or(ARGUMENT)?;
    let kind = crate::scl::document_kind(config.document_kind).ok_or(ARGUMENT)?;
    let operation = unsafe { operation::Operation::new(operation)? };
    if input.length > core.max_document_octets {
        unsafe {
            info.write(OpenIec61850SclEngineeringInfo {
                diagnostic: 7,
                ..Default::default()
            });
        };
        return Err(LIMIT);
    }
    let bytes = if input.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input.data, input.length) }
    };
    let mut cancelled = || operation.cancelled();
    let mut work =
        openiec61850_scl::engineering::EngineeringWork::new(operation.limit, &mut cancelled);
    let document = match EngineeringDocument::parse_with_work(
        bytes,
        kind,
        policy,
        crate::scl::validation_limits(core),
        config.max_nodes,
        &mut work,
    ) {
        Ok(document) => document,
        Err(error) => return Err(unsafe { operation.graph_failure(&error, info) }),
    };
    let graph = match rows::build(document, &mut work, core.max_depth) {
        Ok(graph) => graph,
        Err(error) => return Err(unsafe { operation.graph_failure(&error, info) }),
    };
    if let Err(error) = work.checkpoint(SourceSpan { start: 0, end: 0 }, 1) {
        return Err(unsafe { operation.graph_failure(&error, info) });
    }
    unsafe {
        info.write(graph.info());
        out.write(Box::into_raw(Box::new(graph)));
    };
    Ok(())
}
/// Copy graph counts; no I/O or allocation.
/// # Safety
/// Live immutable handle and aligned writable result, disjoint and live through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_info(
    handle: *const OpenIec61850SclEngineering,
    out: *mut OpenIec61850SclEngineeringInfo,
) -> i32 {
    boundary(|| {
        output(handle, out)?;
        let graph = unsafe { view(handle)? };
        unsafe { out.write(graph.info()) };
        Ok(())
    })
}
/// Copy an original node by zero-based ID; invalid index/argument preserves output.
/// # Safety
/// Live immutable handle and aligned writable result, mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_node(
    handle: *const OpenIec61850SclEngineering,
    node: usize,
    out: *mut OpenIec61850SclEngineeringNode,
) -> i32 {
    boundary(|| {
        output(handle, out)?;
        let graph = unsafe { view(handle)? };
        let row = *graph.nodes.get(node).ok_or(ARGUMENT)?;
        unsafe { out.write(row) };
        Ok(())
    })
}
/// Copy one original immediate-child ID, including opaque children, in source order.
/// # Safety
/// Live immutable handle and aligned writable result, mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_child(
    handle: *const OpenIec61850SclEngineering,
    node: usize,
    child: usize,
    out: *mut usize,
) -> i32 {
    boundary(|| {
        output(handle, out)?;
        let graph = unsafe { view(handle)? };
        let id = *graph
            .document
            .nodes
            .get(node)
            .and_then(|n| n.children.get(child))
            .ok_or(ARGUMENT)?;
        unsafe { out.write(id) };
        Ok(())
    })
}
/// Resolve a semantic table row to its original node ID: kind 1=input,2=control,3=DataSet,
/// 4=DataSet member (index=set,subindex=ordered FCDA),5=ConnectedAP,
/// 6=communication control (index=ConnectedAP,subindex=entry),
/// 7=original Server (index=AccessPoint node ID, follows ServerAt). Other kinds require subindex=0.
/// For kind 7 the Server node's parent is the declaring AccessPoint. Missing servers return
/// INVALID_ARGUMENT and malformed alias chains return MALFORMED_INPUT. Failure preserves out.
/// Full publisher membership is kind 4; selected ExtRef rows never replace that ordered table.
/// # Safety
/// Live immutable handle and aligned writable result, mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_entry_node(
    handle: *const OpenIec61850SclEngineering,
    kind: u32,
    index: usize,
    subindex: usize,
    out: *mut usize,
) -> i32 {
    boundary(|| {
        output(handle, out)?;
        let graph = unsafe { view(handle)? };
        if !matches!(kind, 4 | 6) && subindex != 0 {
            return Err(ARGUMENT);
        }
        let id = match kind {
            1 => graph.inputs.get(index).copied(),
            2 => graph.controls.get(index).copied(),
            3 => graph.sets.get(index).map(|s| s.0),
            4 => graph
                .sets
                .get(index)
                .and_then(|s| s.1.get(subindex))
                .copied(),
            5 => graph.endpoints.get(index).map(|s| s.0),
            6 => graph
                .endpoints
                .get(index)
                .and_then(|s| s.1.get(subindex))
                .copied(),
            7 => Some(server_node(graph, index)?),
            _ => None,
        }
        .ok_or(ARGUMENT)?;
        unsafe { out.write(id) };
        Ok(())
    })
}

fn server_node(graph: &OpenIec61850SclEngineering, index: usize) -> Result<usize, i32> {
    let document = &graph.document;
    let ap = document
        .nodes
        .get(index)
        .filter(|node| !node.opaque && node.name == "AccessPoint")
        .ok_or(ARGUMENT)?;
    let ied = ap
        .parent
        .and_then(|parent| document.nodes.get(parent))
        .filter(|node| !node.opaque && node.name == "IED" && node.parent == Some(0))
        .ok_or(ARGUMENT)?;
    let limit = document.nodes.len().saturating_mul(3).saturating_add(3);
    document
        .inspect_access_point_server_indexed(
            &graph.access_points,
            ied.attribute("name").ok_or(ARGUMENT)?,
            ap.attribute("name").ok_or(ARGUMENT)?,
            &mut EngineeringWork::new(limit, &mut || false),
        )
        .map_err(|_| MALFORMED)?
        .filter(|resolved| resolved.selected_access_point == index)
        .map(|resolved| resolved.server)
        .ok_or(ARGUMENT)
}
/// Copy UTF-8/raw source bytes without NUL: field 0=local name,1=namespace,2=full original
/// element,3=original opening tag. NULL/0 queries required size. BUFFER_TOO_SMALL writes
/// required only; invalid arguments/indices leave both outputs unchanged.
/// # Safety
/// Live immutable handle and writable output capacity/aligned required, mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_node_text(
    handle: *const OpenIec61850SclEngineering,
    node: usize,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let graph = unsafe { view(handle)? };
        let row = graph.document.nodes.get(node).ok_or(ARGUMENT)?;
        let data = match field {
            0 => row.name.as_bytes(),
            1 => row.namespace.as_bytes(),
            2 => &graph.document.original()[row.span.start..row.span.end],
            3 => &graph.document.original()[row.opening.start..row.opening.end],
            _ => return Err(ARGUMENT),
        };
        unsafe { copied(handle, data, buffer, capacity, required) }
    })
}
/// Copy one expanded attribute: field 0=local name,1=namespace,2=decoded value. Source order
/// is retained; namespace declarations are excluded. Same capacity/atomic-output contract as node_text.
/// # Safety
/// Live immutable handle and writable output capacity/aligned required, mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_attribute_text(
    handle: *const OpenIec61850SclEngineering,
    node: usize,
    attribute: usize,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let graph = unsafe { view(handle)? };
        let row = graph
            .document
            .nodes
            .get(node)
            .and_then(|n| n.attributes.get(attribute))
            .ok_or(ARGUMENT)?;
        let data = match field {
            0 => row.name.as_bytes(),
            1 => row.namespace.as_bytes(),
            2 => row.value.as_bytes(),
            _ => return Err(ARGUMENT),
        };
        unsafe { copied(handle, data, buffer, capacity, required) }
    })
}
/// Copy the complete exact original input, including BOM, comments and extensions; no NUL.
/// Same size-query/atomic-output contract as node_text.
/// # Safety
/// Live immutable handle and writable output capacity/aligned required, mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_source(
    handle: *const OpenIec61850SclEngineering,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let graph = unsafe { view(handle)? };
        unsafe {
            copied(
                handle,
                graph.document.original(),
                buffer,
                capacity,
                required,
            )
        }
    })
}
/// Release the complete graph. Null is allowed; all node IDs belong only to this handle.
/// # Safety
/// Original live uniquely owned handle, no concurrent access or double destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_destroy(
    handle: *mut OpenIec61850SclEngineering,
) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}
