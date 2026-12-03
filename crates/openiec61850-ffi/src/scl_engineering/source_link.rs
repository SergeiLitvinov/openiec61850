//! Additive original source navigation; existing engineering-node relations stay unchanged.
use super::{
    ARGUMENT, OpenIec61850SclEngineering, OpenIec61850SclEngineeringInfo,
    OpenIec61850SclEngineeringOperation, boundary, operation::Operation, region, separate, view,
};
use openiec61850_scl::engineering::{
    EngineeringWork, SourceLogicalNodeLink, SourceLogicalNodeState,
};

/// Source logical-node lookup only; no DO/DA, FC, array or runtime admission assertion.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclSourceLogicalNode {
    /// Original queried LNode/FCDA node ID, local to the supplied engineering graph.
    pub declaration: usize,
    /// Original server LN/LN0 node ID; SIZE_MAX unless state is zero.
    pub logical_node: usize,
    /// 0=resolved,1=unbound LNode,2=missing,3=ambiguous,4=unsupported/opaque declaration.
    /// These are semantic outcomes returned with OK, not operation failures.
    pub state: u32,
}
impl From<SourceLogicalNodeLink> for OpenIec61850SclSourceLogicalNode {
    fn from(link: SourceLogicalNodeLink) -> Self {
        Self {
            declaration: link.declaration,
            logical_node: link.logical_node.unwrap_or(usize::MAX),
            state: match link.state {
                SourceLogicalNodeState::Resolved => 0,
                SourceLogicalNodeState::Unbound => 1,
                SourceLogicalNodeState::Missing => 2,
                SourceLogicalNodeState::Ambiguous => 3,
                SourceLogicalNodeState::Unsupported => 4,
            },
        }
    }
}

/// Complete candidate count and bounded copied page, local to the original graph.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclSourceLogicalNodePage {
    /// Singleton outcome independent of page offset/capacity; ambiguity never picks a candidate.
    pub link: OpenIec61850SclSourceLogicalNode,
    /// Complete matching LN/LN0 count, including candidates outside the copied page.
    pub total: usize,
    /// Number of original node IDs copied to rows.
    pub copied: usize,
}
/// Caller-owned candidate output buffers. Extra rows remain unchanged.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclSourceLogicalNodeOutput {
    /// Writable original node IDs; NULL allowed only for zero capacity (count-only query).
    pub rows: *mut usize,
    /// Maximum number of matching IDs to retain/copy, not the full graph size.
    pub capacity: usize,
    /// Writable complete summary, unchanged on failure.
    pub page: *mut OpenIec61850SclSourceLogicalNodePage,
    /// Writable operation diagnostic, the only output changed on quota/cancel/deadline failure.
    pub info: *mut OpenIec61850SclEngineeringInfo,
}

/// Copy a bounded page of source LN/LN0 candidates in original document order.
/// Offset counts matching nodes; an offset beyond total returns an empty successful page.
/// Capacity zero counts without retaining IDs. Every page scans the immutable source using one
/// work/token/deadline budget, including comparison/copy work. Partial pages are never published.
/// Duplicate AP identities stay ambiguous even with one LN candidate. Opaque/unbound/missing
/// declarations return empty pages. Existing strict graph construction is unchanged; this query
/// does not admit type paths, runtime instances or normative validity. No I/O or XML reparsing.
/// Invalid arguments change no outputs; operation failures change only info. Success writes
/// copied rows, page and zero info. Copied IDs remain usable only with this original graph.
/// # Safety
/// Graph/token live through return; output pointers aligned, writable and pairwise disjoint
/// from buffers and handles. Rows contain capacity writable usize elements. No concurrent destroy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_source_logical_node_candidates(
    graph: *const OpenIec61850SclEngineering,
    declaration: usize,
    offset: usize,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclSourceLogicalNodeOutput,
) -> i32 {
    boundary(|| {
        let regions = [
            region(graph, 1).ok_or(ARGUMENT)?,
            region(
                control.cancellation,
                usize::from(!control.cancellation.is_null()),
            )
            .ok_or(ARGUMENT)?,
            region(output.rows, output.capacity).ok_or(ARGUMENT)?,
            region(output.page, 1).ok_or(ARGUMENT)?,
            region(output.info, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { view(graph)? };
        if declaration >= graph.document.nodes.len() {
            return Err(ARGUMENT);
        }
        let operation = unsafe { Operation::new(control)? };
        let mut cancelled = || operation.cancelled();
        let mut work = EngineeringWork::new(operation.limit, &mut cancelled);
        let page = match graph.document.source_logical_node_candidates_with_work(
            declaration,
            offset,
            output.capacity,
            &mut work,
        ) {
            Ok(page) => page,
            Err(error) => return Err(unsafe { operation.graph_failure(&error, output.info) }),
        };
        let summary = OpenIec61850SclSourceLogicalNodePage {
            link: page.link.into(),
            total: page.total,
            copied: page.candidates.len(),
        };
        unsafe {
            if !page.candidates.is_empty() {
                std::ptr::copy_nonoverlapping(
                    page.candidates.as_ptr(),
                    output.rows,
                    page.candidates.len(),
                );
            }
            output.page.write(summary);
            output.info.write(OpenIec61850SclEngineeringInfo::default());
        }
        Ok(())
    })
}

/// Locate the original source LN/LN0 of a Substation LNode or DataSet FCDA.
/// Uses the shared Rust graph query, preserving IED/access-point scope and duplicate refusal.
/// Existing node.related_node values and struct layouts are unchanged. No XML reparsing, I/O,
/// runtime model or domain inference. Explicit work/token/deadline control is cooperative.
/// On OK writes both outputs, including semantic missing/ambiguous/unsupported outcomes.
/// Invalid arguments write nothing. Cancellation/quota/deadline writes only info using the
/// same diagnostic/status mapping as controlled graph construction; result is unchanged.
/// # Safety
/// Graph and optional cancellation handle must be live through return. Both outputs must be
/// aligned, writable and disjoint from each other and both handles. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_source_logical_node(
    graph: *const OpenIec61850SclEngineering,
    declaration: usize,
    control: OpenIec61850SclEngineeringOperation,
    result: *mut OpenIec61850SclSourceLogicalNode,
    info: *mut OpenIec61850SclEngineeringInfo,
) -> i32 {
    boundary(|| {
        let regions = [
            region(graph, 1).ok_or(ARGUMENT)?,
            region(
                control.cancellation,
                usize::from(!control.cancellation.is_null()),
            )
            .ok_or(ARGUMENT)?,
            region(result, 1).ok_or(ARGUMENT)?,
            region(info, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { view(graph)? };
        if declaration >= graph.document.nodes.len() {
            return Err(ARGUMENT);
        }
        let operation = unsafe { Operation::new(control)? };
        let mut cancelled = || operation.cancelled();
        let mut work = EngineeringWork::new(operation.limit, &mut cancelled);
        let link = match graph
            .document
            .source_logical_node_with_work(declaration, &mut work)
        {
            Ok(link) => link,
            Err(error) => return Err(unsafe { operation.graph_failure(&error, info) }),
        };
        let copied = link.into();
        unsafe {
            result.write(copied);
            info.write(OpenIec61850SclEngineeringInfo::default());
        }
        Ok(())
    })
}
