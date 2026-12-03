//! Owned prepared original-source instances; no Rust layout crosses the C ABI.
use super::{
    ARGUMENT, Arc, EngineeringError, InspectionNodeId, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclInspectionGraph, OpenIec61850SclInspectionGraphInfo,
    OpenIec61850SclInspectionNodeId, SourceSpan, boundary, query, region,
};
use openiec61850_scl::{
    engineering::inspection::{InspectionTypeLimits, SharedInspectionTypes},
    type_model::TypeProfile,
};
mod metadata;
pub use metadata::*;
mod enums;
pub use enums::*;
mod instances;
pub use instances::*;
mod objref;
pub use objref::*;
#[cfg(test)]
mod tests;
/// Opaque owned normalized inspection preserving the original immutable document/generation.
/// It cannot be passed to a strict model/runtime constructor.
pub struct OpenIec61850SclInspectionTypes {
    shared: SharedInspectionTypes,
    identity: u64,
}
/// Preparation/query limits. Original frozen graph supplies XML/type-inspector bounds and syntax.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInspectionPreparationConfig {
    /// 0=Supported,1=LegacyInt128 engineering only. Neither enables 128-bit MMS runtime storage.
    pub declaration_profile: u32,
    /// Nonzero retained logical prepared payload; bounded parser/allocator temporaries excluded.
    pub max_retained_bytes: usize,
    /// Nonzero admitted query rows and trace/candidate/staging records before pagination.
    pub max_query_records: usize,
    /// Nonzero admitted logical query bytes, including decoded lexical strings.
    pub max_query_bytes: usize,
}
/// Copied preparation identity/retention information, separate from runtime/physical admission.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionPreparationInfo {
    /// Same original document generation as the source graph, never a reparsed replacement.
    pub document: u64,
    /// 0=Supported,1=LegacyInt128 engineering only.
    pub declaration_profile: u32,
    /// Retained logical normalized payload, excluding shared original graph/allocator temporaries.
    pub retained_bytes: usize,
}
fn id(owner: &OpenIec61850SclInspectionTypes, index: usize) -> OpenIec61850SclInspectionNodeId {
    OpenIec61850SclInspectionNodeId {
        document: owner.identity,
        index,
    }
}
fn key(
    owner: &OpenIec61850SclInspectionTypes,
    node: OpenIec61850SclInspectionNodeId,
) -> Result<InspectionNodeId<'_>, EngineeringError> {
    if node.document == owner.identity
        && let Some(key) = owner.shared.document().node_id(node.index)
    {
        return Ok(key);
    }
    Err(EngineeringError {
        span: SourceSpan { start: 0, end: 0 },
        code: "SCL_ARGUMENT",
        detail: String::from("foreign original inspection node"),
    })
}
/// Prepare original type/declaration evidence once for related FCDA/instance query batches.
/// Source syntax/edition and XML/type bounds come from the frozen graph; caller selects an explicit
/// declaration policy and retained/query limits. Shared core normalization/attachment/path rules
/// are the same ones used by the original native type inspector. No second XML resolver or source
/// authority is created. Owns the original document independently, without copying/replacing it.
/// Invalid arguments change nothing; global failure changes only info; success writes output/result
/// and zero info. Destroy the returned owner exactly once. No partial normalized handle.
/// # Safety
/// Live graph/token; aligned writable mutually disjoint output/result/info outside graph allocations.
/// Keep inputs live through return; do not overwrite an existing owned handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_prepare(
    graph: *const OpenIec61850SclInspectionGraph,
    config: OpenIec61850SclInspectionPreparationConfig,
    control: OpenIec61850SclEngineeringOperation,
    output: *mut *mut OpenIec61850SclInspectionTypes,
    result: *mut OpenIec61850SclInspectionPreparationInfo,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| {
        let regions = [
            region(output, 1).ok_or(ARGUMENT)?,
            region(result, 1).ok_or(ARGUMENT)?,
        ];
        let declarations = match config.declaration_profile {
            0 => TypeProfile::Supported,
            1 => TypeProfile::LegacyInt128,
            _ => return Err(ARGUMENT),
        };
        if config.max_retained_bytes == 0
            || config.max_query_records == 0
            || config.max_query_bytes == 0
        {
            return Err(ARGUMENT);
        }
        unsafe {
            query(graph, control, &regions, info, |graph, work| {
                work.checkpoint(
                    SourceSpan { start: 0, end: 0 },
                    core::mem::size_of::<OpenIec61850SclInspectionTypes>(),
                )?;
                let limits = InspectionTypeLimits {
                    types: graph.document.type_inspection_limits(),
                    declarations,
                    max_retained_bytes: config.max_retained_bytes,
                    max_query_records: config.max_query_records,
                    max_query_bytes: config.max_query_bytes,
                };
                let shared =
                    SharedInspectionTypes::prepare(Arc::clone(&graph.document), limits, work)?;
                let copied = OpenIec61850SclInspectionPreparationInfo {
                    document: graph.identity,
                    declaration_profile: config.declaration_profile,
                    retained_bytes: shared.retained_bytes(),
                };
                output.write(Box::into_raw(Box::new(OpenIec61850SclInspectionTypes {
                    shared,
                    identity: graph.identity,
                })));
                result.write(copied);
                Ok(())
            })
        }
    })
}
/// Clone a graph owner of the same original prepared document. Node IDs/generation are preserved;
/// this does not reparse, validate or promote a strict/runtime identity. The clone is destroyed with
/// inspection_graph_destroy. Preparation and graph owners may be released independently.
/// # Safety
/// Live prepared handle/token and aligned writable disjoint output/info. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_graph(
    owner: *const OpenIec61850SclInspectionTypes,
    control: OpenIec61850SclEngineeringOperation,
    output: *mut *mut OpenIec61850SclInspectionGraph,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| unsafe {
        query(
            owner,
            control,
            &[region(output, 1).ok_or(ARGUMENT)?],
            info,
            |owner, work| {
                work.checkpoint(
                    SourceSpan { start: 0, end: 0 },
                    core::mem::size_of::<OpenIec61850SclInspectionGraph>(),
                )?;
                output.write(Box::into_raw(Box::new(OpenIec61850SclInspectionGraph {
                    document: owner.shared.document_owner(),
                    identity: owner.identity,
                })));
                Ok(())
            },
        )
    })
}
/// Release one prepared owner. NULL allowed. Original graph/cloned graph owners remain independent.
/// # Safety
/// NULL or one live owned handle, released exactly once, with no concurrent query/destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_destroy(
    owner: *mut OpenIec61850SclInspectionTypes,
) {
    if !owner.is_null() {
        unsafe {
            drop(Box::from_raw(owner));
        }
    }
}
