//! Copied document-bound graph rows/pages. Publication follows the final cooperative checkpoint.
use super::{
    ARGUMENT, EngineeringError, InspectionDocument, InspectionNodeId, OpenIec61850FrameSpan,
    OpenIec61850SclEngineeringOperation, OpenIec61850SclInspectionGraph,
    OpenIec61850SclInspectionGraphInfo, OpenIec61850SclInspectionNodeId, SourceSpan, boundary,
    copied_id, key, ptr, query, region, span,
};

/// Original node metadata, never runtime/type-table row identities.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionGraphNode {
    /// Original document-bound element ID.
    pub id: OpenIec61850SclInspectionNodeId,
    /// Original parent; index=SIZE_MAX for the root, with the same document generation.
    pub parent: OpenIec61850SclInspectionNodeId,
    /// Complete original element bytes.
    pub source: OpenIec61850FrameSpan,
    /// Original opening/empty tag bytes.
    pub opening: OpenIec61850FrameSpan,
    /// Original child count, including opaque children.
    pub children: usize,
    /// Expanded non-xmlns attribute count, in source order.
    pub attributes: usize,
    /// 0=core syntax,1=opaque Private/foreign subtree. Neither proves semantic validity.
    pub opaque: u32,
}
/// Local semantic diagnostic copied with original coordinates.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionGraphDiagnostic {
    /// Original containing node; index=SIZE_MAX if no original node contains the diagnostic span.
    pub node: OpenIec61850SclInspectionNodeId,
    /// Original unmodified byte range.
    pub source: OpenIec61850FrameSpan,
    /// Rust InspectionDiagnosticKind:1 core,2 attribute,3 placement,4 duplicate,5 basic type,
    /// 6 type reference,7 FC,8 value,9 unverified namespace,10 source missing,
    /// 11 source ambiguous,12 source unavailable,13 source unsupported.
    pub kind: u32,
}
/// Caller-owned text buffer. No terminator is added; embedded source bytes are preserved.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInspectionTextOutput {
    /// Writable bytes; NULL allowed only for zero capacity.
    pub data: *mut u8,
    /// Initialized writable byte capacity.
    pub capacity: usize,
    /// Complete byte count; SMALL updates only required, leaving bytes/info unchanged.
    pub required: *mut usize,
    /// On execution refusal only this diagnostic changes; invalid arguments change nothing.
    pub info: *mut OpenIec61850SclInspectionGraphInfo,
}
/// Complete forward source outcome and bounded copied candidate count.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionLinkResult {
    /// Original queried LNode/FCDA declaration.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Unique original LN/LN0, or index=SIZE_MAX when state is not Resolved.
    pub logical_node: OpenIec61850SclInspectionNodeId,
    /// 0 resolved,1 explicit unbound,2 missing,3 ambiguous,4 unsupported,5 unavailable.
    pub state: u32,
    /// 0 none,1 opaque,2 placement,3 required attribute,4 target missing,5 duplicate identity.
    pub reason: u32,
    /// Complete matching original LN/LN0 count, independent of offset/capacity.
    pub total: usize,
    /// Number of IDs copied to rows, never greater than capacity.
    pub copied: usize,
}
/// Bounded forward source query output. Extra row elements remain unchanged.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInspectionLinkOutput {
    /// Writable original candidate IDs, NULL only for zero capacity.
    pub rows: *mut OpenIec61850SclInspectionNodeId,
    /// Maximum IDs to retain/copy; zero is a complete-count-only query.
    pub capacity: usize,
    /// Complete outcome; unchanged on operation failure.
    pub result: *mut OpenIec61850SclInspectionLinkResult,
    /// Only this output changes on quota/cancel/deadline; invalid/foreign arguments change nothing.
    pub info: *mut OpenIec61850SclInspectionGraphInfo,
}
/// One original reverse declaration, including ambiguous links containing this target candidate.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionReference {
    /// Original LNode/FCDA, never a synthesized reference.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Full forward state (0 resolved or 3 ambiguous); candidate membership alone grants nothing.
    pub state: u32,
}
/// Complete reverse-reference count and copied page size.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionReferenceResult {
    /// Complete references containing the requested original LN/LN0 as a candidate.
    pub total: usize,
    /// Copied row count, independent of extra capacity.
    pub copied: usize,
}
/// Caller-owned reverse-reference output. No positive partial rows on refusal.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInspectionReferenceOutput {
    /// Writable copied rows; NULL only with zero capacity.
    pub rows: *mut OpenIec61850SclInspectionReference,
    /// Maximum retained/copied rows; offset counts matching declarations.
    pub capacity: usize,
    /// Complete summary, unchanged on failure.
    pub result: *mut OpenIec61850SclInspectionReferenceResult,
    /// Execution diagnostic; only this output changes on quota/cancel/deadline.
    pub info: *mut OpenIec61850SclInspectionGraphInfo,
}

/// Copy one original unverified node. Foreign/stale node generations return INVALID_ARGUMENT.
/// Operation refusal changes only info; OK writes result and zero info. No I/O or reparsing.
/// # Safety
/// Live immutable graph/token; aligned writable result/info disjoint from each other/handles.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_node(
    graph: *const OpenIec61850SclInspectionGraph,
    id: OpenIec61850SclInspectionNodeId,
    control: OpenIec61850SclEngineeringOperation,
    result: *mut OpenIec61850SclInspectionGraphNode,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| unsafe {
        query(
            graph,
            control,
            &[region(result, 1).ok_or(ARGUMENT)?],
            info,
            |graph, work| {
                let node = graph.document.node(key(graph, id)?)?;
                work.checkpoint(
                    node.opening,
                    std::mem::size_of::<OpenIec61850SclInspectionGraphNode>(),
                )?;
                result.write(OpenIec61850SclInspectionGraphNode {
                    id,
                    parent: copied_id(graph, node.parent.unwrap_or(usize::MAX)),
                    source: span(node.span),
                    opening: span(node.opening),
                    children: node.children.len(),
                    attributes: node.attributes.len(),
                    opaque: u32::from(node.opaque),
                });
                Ok(())
            },
        )
    })
}
/// Copy an original child ID by direct child offset, including opaque/incomplete declarations.
/// Foreign IDs/invalid offsets preserve every output; operation refusal changes only info.
/// # Safety
/// Live graph/token and aligned writable disjoint result/info outside owned graph allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_child(
    graph: *const OpenIec61850SclInspectionGraph,
    id: OpenIec61850SclInspectionNodeId,
    child: usize,
    control: OpenIec61850SclEngineeringOperation,
    result: *mut OpenIec61850SclInspectionNodeId,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| unsafe {
        query(
            graph,
            control,
            &[region(result, 1).ok_or(ARGUMENT)?],
            info,
            |graph, work| {
                let node = graph.document.node(key(graph, id)?)?;
                let index = *node
                    .children
                    .get(child)
                    .ok_or_else(|| argument(node.opening))?;
                work.checkpoint(
                    node.opening,
                    std::mem::size_of::<OpenIec61850SclInspectionNodeId>(),
                )?;
                result.write(copied_id(graph, index));
                Ok(())
            },
        )
    })
}
/// Copy a local semantic diagnostic. Diagnostic categories do not claim exhaustive conformance.
/// Invalid indices preserve outputs; operation refusal changes only info.
/// # Safety
/// Live graph/token and aligned writable disjoint result/info outside owned graph allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_diagnostic(
    graph: *const OpenIec61850SclInspectionGraph,
    index: usize,
    control: OpenIec61850SclEngineeringOperation,
    result: *mut OpenIec61850SclInspectionGraphDiagnostic,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| unsafe {
        query(
            graph,
            control,
            &[region(result, 1).ok_or(ARGUMENT)?],
            info,
            |graph, work| {
                let diagnostic = graph
                    .document
                    .diagnostic(index)
                    .ok_or_else(|| argument(SourceSpan { start: 0, end: 0 }))?;
                work.checkpoint(
                    diagnostic.source,
                    std::mem::size_of::<OpenIec61850SclInspectionGraphDiagnostic>(),
                )?;
                result.write(OpenIec61850SclInspectionGraphDiagnostic {
                    node: copied_id(
                        graph,
                        diagnostic.node.map_or(usize::MAX, InspectionNodeId::index),
                    ),
                    source: span(diagnostic.source),
                    kind: diagnostic.kind as u32,
                });
                Ok(())
            },
        )
    })
}
fn argument(span: SourceSpan) -> EngineeringError {
    EngineeringError {
        span,
        code: "SCL_ARGUMENT",
        detail: String::from("inspection query argument"),
    }
}
unsafe fn text_query(
    graph: *const OpenIec61850SclInspectionGraph,
    id: OpenIec61850SclInspectionNodeId,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInspectionTextOutput,
    select: impl for<'a> FnOnce(
        &'a InspectionDocument,
        InspectionNodeId<'a>,
    ) -> Result<&'a str, EngineeringError>,
) -> Result<(), i32> {
    let regions = [
        region(output.data, output.capacity).ok_or(ARGUMENT)?,
        region(output.required, 1).ok_or(ARGUMENT)?,
    ];
    unsafe {
        query(graph, control, &regions, output.info, |graph, work| {
            let key = key(graph, id)?;
            let node = graph.document.node(key)?;
            let text = select(&graph.document, key)?.as_bytes();
            work.checkpoint(
                node.opening,
                text.len()
                    .saturating_add(node.opening.end - node.opening.start),
            )?;
            if output.capacity < text.len() {
                output.required.write(text.len());
                return Err(EngineeringError {
                    span: node.opening,
                    code: "SCL_SHORT",
                    detail: String::new(),
                });
            }
            if !text.is_empty() {
                ptr::copy_nonoverlapping(text.as_ptr(), output.data, text.len());
            }
            output.required.write(text.len());
            Ok(())
        })
    }
}
/// Copy node text:0 original full element,1 namespace URI,2 local name,3 lexical QName,
/// 4 original opening tag,5 byte-exact entire document including BOM/comments. No terminator.
/// SMALL writes only required; operation refusal writes only info; invalid arguments write nothing.
/// # Safety
/// Live graph/token; output buffer/required/info aligned, writable, mutually disjoint and outside
/// every graph allocation. NULL buffer only with zero capacity. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_node_text(
    graph: *const OpenIec61850SclInspectionGraph,
    id: OpenIec61850SclInspectionNodeId,
    field: u32,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInspectionTextOutput,
) -> i32 {
    boundary(|| unsafe {
        text_query(graph, id, control, output, |document, key| {
            let node = document.node(key)?;
            match field {
                0 => Ok(&document.original()[node.span.start..node.span.end]),
                1 => Ok(node.namespace.as_str()),
                2 => Ok(node.name.as_str()),
                3 => document.qualified_name(key),
                4 => Ok(&document.original()[node.opening.start..node.opening.end]),
                5 => Ok(document.original()),
                _ => Err(argument(node.opening)),
            }
        })
    })
}
/// Copy original expanded attribute:field0 namespace,1 local name,2 decoded XML value.
/// Namespace declarations remain in original source; they are not expanded attribute rows.
/// Same short-buffer/refusal/atomicity behavior as node_text. No I/O or XML reparsing.
/// # Safety
/// Same live/disjoint/aligned buffer/handle contract as node_text; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_attribute_text(
    graph: *const OpenIec61850SclInspectionGraph,
    id: OpenIec61850SclInspectionNodeId,
    attribute: usize,
    field: u32,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInspectionTextOutput,
) -> i32 {
    boundary(|| unsafe {
        text_query(graph, id, control, output, |document, key| {
            let node = document.node(key)?;
            let row = node
                .attributes
                .get(attribute)
                .ok_or_else(|| argument(node.opening))?;
            match field {
                0 => Ok(row.namespace.as_str()),
                1 => Ok(row.name.as_str()),
                2 => Ok(row.value.as_str()),
                _ => Err(argument(node.opening)),
            }
        })
    })
}
/// Copy a bounded forward source page. Offset counts matching original LN/LN0 nodes; capacity
/// zero counts without retaining IDs, and offset past total returns an empty successful page.
/// State/reason/total do not depend on pagination. No synthesized LN/instance/type rows or
/// first-candidate fallback. One work/token/deadline covers all scans and retained/copied bytes.
/// On execution refusal only info changes; invalid/foreign IDs change nothing. A final admitted
/// output-copy loop is not individually interruptible. No positive partial cache is retained.
/// # Safety
/// Live graph/token and aligned writable output regions, all mutually disjoint and outside
/// every graph allocation. NULL rows only with zero capacity; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_source_links(
    graph: *const OpenIec61850SclInspectionGraph,
    id: OpenIec61850SclInspectionNodeId,
    offset: usize,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInspectionLinkOutput,
) -> i32 {
    boundary(|| {
        let regions = [
            region(output.rows, output.capacity).ok_or(ARGUMENT)?,
            region(output.result, 1).ok_or(ARGUMENT)?,
        ];
        unsafe {
            query(graph, control, &regions, output.info, |graph, work| {
                let page = graph.document.source_links_with_work(
                    key(graph, id)?,
                    offset,
                    output.capacity,
                    work,
                )?;
                let span = graph.document.node(page.declaration)?.opening;
                work.checkpoint(
                    span,
                    std::mem::size_of::<OpenIec61850SclInspectionLinkResult>().saturating_add(
                        page.candidates
                            .len()
                            .saturating_mul(std::mem::size_of::<OpenIec61850SclInspectionNodeId>()),
                    ),
                )?;
                let result = OpenIec61850SclInspectionLinkResult {
                    declaration: id,
                    logical_node: copied_id(
                        graph,
                        page.logical_node
                            .map_or(usize::MAX, InspectionNodeId::index),
                    ),
                    state: page.state as u32,
                    reason: page.reason as u32,
                    total: page.total,
                    copied: page.candidates.len(),
                };
                for (index, id) in page.candidates.iter().enumerate() {
                    output.rows.add(index).write(copied_id(graph, id.index()));
                }
                output.result.write(result);
                Ok(())
            })
        }
    })
}
/// Copy bounded reverse LNode/FCDA declarations containing the selected original LN/LN0 as a
/// candidate, including ambiguous forward outcomes. Nonserver/foreign IDs are invalid arguments.
/// Same pagination, common control, copy-loop and atomicity contract as source_links.
/// # Safety
/// Live graph/token and aligned writable disjoint regions outside graph allocations. NULL rows
/// only with zero capacity; no concurrent destruction/query through a destroyed handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_source_references(
    graph: *const OpenIec61850SclInspectionGraph,
    id: OpenIec61850SclInspectionNodeId,
    offset: usize,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInspectionReferenceOutput,
) -> i32 {
    boundary(|| {
        let regions = [
            region(output.rows, output.capacity).ok_or(ARGUMENT)?,
            region(output.result, 1).ok_or(ARGUMENT)?,
        ];
        unsafe {
            query(graph, control, &regions, output.info, |graph, work| {
                let page = graph.document.source_references_with_work(
                    key(graph, id)?,
                    offset,
                    output.capacity,
                    work,
                )?;
                let span = graph.document.node(key(graph, id)?)?.opening;
                work.checkpoint(
                    span,
                    std::mem::size_of::<OpenIec61850SclInspectionReferenceResult>().saturating_add(
                        page.references.len().saturating_mul(std::mem::size_of::<
                            OpenIec61850SclInspectionReference,
                        >()),
                    ),
                )?;
                let result = OpenIec61850SclInspectionReferenceResult {
                    total: page.total,
                    copied: page.references.len(),
                };
                for (index, row) in page.references.iter().enumerate() {
                    output
                        .rows
                        .add(index)
                        .write(OpenIec61850SclInspectionReference {
                            declaration: copied_id(graph, row.declaration.index()),
                            state: row.state as u32,
                        });
                }
                output.result.write(result);
                Ok(())
            })
        }
    })
}
