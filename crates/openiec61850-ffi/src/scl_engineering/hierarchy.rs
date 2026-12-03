//! Original-graph provenance over the existing hierarchy generator.
use super::{ARGUMENT, OpenIec61850SclEngineering, boundary, region, separate, view};
use crate::{
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OpenIec61850SclRuntime,
    OpenIec61850SclRuntimeConfig, OpenIec61850SclRuntimeResult,
};

/// Construct the existing owned hierarchy from this exact graph's original bytes.
/// Config kind/policy must match the graph; all additional hierarchy/XML quotas are honored.
/// Does not rebuild engineering inventory, but hierarchy generation still parses retained XML.
/// Existing runtime_node/destroy APIs apply; runtime row IDs remain distinct from graph node IDs.
/// Graph can be destroyed after success. Failure/result semantics match runtime_create.
/// # Safety
/// Live immutable graph, aligned writable output/result, all disjoint; no concurrent destruction.
/// Do not overwrite a live runtime handle. Model generation allocates and is synchronous.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_engineering_runtime_create(
    graph: *const OpenIec61850SclEngineering,
    config: OpenIec61850SclRuntimeConfig,
    out: *mut *mut OpenIec61850SclRuntime,
    result: *mut OpenIec61850SclRuntimeResult,
) -> i32 {
    boundary(|| {
        let regions = [
            region(graph, 1).ok_or(ARGUMENT)?,
            region(out, 1).ok_or(ARGUMENT)?,
            region(result, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { view(graph)? };
        if crate::scl::document_kind(config.document_kind) != Some(graph.document.kind)
            || crate::scl::compatibility_policy(
                config.core.compatibility_policy,
                config.core.edition,
            ) != Some(graph.document.compatibility_policy())
        {
            return Err(ARGUMENT);
        }
        let original = graph.document.original();
        let status = unsafe {
            crate::openiec61850_scl_runtime_create(
                config,
                original.as_ptr(),
                original.len(),
                out,
                result,
            )
        };
        if status != 0 {
            return Err(status);
        }
        unsafe {
            (**out).origin = Some(graph.origin.clone());
        }
        Ok(())
    })
}
/// Check historical original-graph provenance. Identical reparsed graphs and legacy XML-built
/// hierarchies return INVALID_STATE; no model/binding or live admission is asserted.
/// # Safety
/// Disjoint live immutable runtime/graph handles, serialized against destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_runtime_check_engineering(
    runtime: *const OpenIec61850SclRuntime,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let regions = [
            region(runtime, 1).ok_or(ARGUMENT)?,
            region(graph, 1).ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let graph = unsafe { view(graph)? };
        let runtime = unsafe { &*runtime };
        if graph.matches_origin(runtime.origin.as_ref()) {
            Ok(())
        } else {
            Err(STATE)
        }
    })
}
