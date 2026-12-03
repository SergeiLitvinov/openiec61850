//! Atomic copied ObjRef batches over one immutable prepared original document.
use super::{
    ARGUMENT, EngineeringError, InspectionNodeId, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclInspectionGraphInfo, OpenIec61850SclInspectionNodeId,
    OpenIec61850SclInspectionTypes, SourceSpan, boundary, id, key, query, region,
};
use crate::{OpenIec61850Bytes, OpenIec61850FrameSpan};
use openiec61850_scl::engineering::inspection::{ObjRefProfile, ObjRefRequest};
use std::{slice, str};
/// One ObjRef request in a shared readable UTF-8 byte buffer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclObjRefRequest {
    /// Exact decoded lexical bytes, offset/length into the batch text buffer. No NUL terminator.
    pub lexical: OpenIec61850FrameSpan,
    /// Optional original AccessPoint; {document=0,index=SIZE_MAX} means all declared APs.
    pub access_point: OpenIec61850SclInspectionNodeId,
}
/// Complete per-request engineering outcome, with a span into the copied target array.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclObjRefResult {
    /// 0 resolved,1 empty (validity unclaimed),2 missing,3 ambiguous,4 external-unavailable,
    /// 5 unsupported,6 invalid syntax,7 unavailable,8 invalid/missing array index.
    pub state: u32,
    /// 0 none,1 syntax/profile,2 LD,3 LN,4 declaration,5 containing hierarchy.
    pub reason: u32,
    /// Shared declaration-path diagnostic 0..11.
    pub path_diagnostic: u32,
    /// Zero-based member component, or SIZE_MAX when inapplicable.
    pub failed_component: usize,
    /// Complete original target/candidate rows, local to this output batch.
    pub targets: OpenIec61850FrameSpan,
}
/// Original declaration evidence, not an instance/runtime/physical admission.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclObjRefTarget {
    /// Original target or qualified hierarchy candidate; state determines its authority.
    pub node: OpenIec61850SclInspectionNodeId,
    /// Original LD containing the target.
    pub logical_device: OpenIec61850SclInspectionNodeId,
    /// Original LN/LN0, or index=SIZE_MAX when absent.
    pub logical_node: OpenIec61850SclInspectionNodeId,
    /// Original unique referenced template, or index=SIZE_MAX when absent.
    pub referenced_type: OpenIec61850SclInspectionNodeId,
    /// Original DA supplying inherited FC, or index=SIZE_MAX. No FC is invented.
    pub fc_source: OpenIec61850SclInspectionNodeId,
    /// 1 LD,2 LN,5 DO,6 SDO,7 DA,8 BDA.
    pub kind: u32,
    /// Zero scalar, otherwise original unexpanded array cardinality.
    pub count: u32,
    /// Explicit terminal index, zero when absent.
    pub index: u32,
    /// Zero/one; absence includes whole declared array scope.
    pub has_index: u32,
}
/// Required complete copied batch capacities; SMALL changes only this struct.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclObjRefSizes {
    /// Exactly one result per admitted request.
    pub results: usize,
    /// All qualified original target/candidate rows.
    pub targets: usize,
}
/// Caller-owned copied batch outputs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclObjRefOutput {
    /// Writable outcome rows; NULL only for zero capacity.
    pub results: *mut OpenIec61850SclObjRefResult,
    /// Outcome capacity.
    pub result_capacity: usize,
    /// Writable original target rows; NULL only for zero capacity.
    pub targets: *mut OpenIec61850SclObjRefTarget,
    /// Target capacity.
    pub target_capacity: usize,
    /// Required complete counts. SMALL writes only this struct.
    pub required: *mut OpenIec61850SclObjRefSizes,
    /// Global failure diagnostic; invalid arguments preserve every output.
    pub info: *mut OpenIec61850SclInspectionGraphInfo,
}
fn argument() -> EngineeringError {
    EngineeringError {
        span: SourceSpan { start: 0, end: 0 },
        code: "SCL_ARGUMENT",
        detail: String::from("ObjRef batch argument"),
    }
}
fn optional(
    owner: &OpenIec61850SclInspectionTypes,
    value: Option<InspectionNodeId<'_>>,
) -> OpenIec61850SclInspectionNodeId {
    id(owner, value.map_or(usize::MAX, InspectionNodeId::index))
}
/// Resolve exact original model targets in a bounded atomic batch. Profile 0 is the authored
/// DeclaredDataV1 grammar: LD or LD/LN[.member[(unsigned-index)]...], ASCII letters/digits/_.
/// Uses explicit ldName when present, otherwise exact IED name + LD inst, with no fallback alias.
/// Empty has a separate state without normative validity. No relative/DataSet/control/FC syntax,
/// external-model fetching, guessed FC, synthetic instance, runtime or physical authority.
/// Arrays are checked per level and never expanded. Missing overrides do not imply missing targets.
/// Only state=resolved grants unique static declaration lookup. Other states may retain qualified
/// hierarchy evidence. Original spans/text remain available through a graph clone of this owner.
/// Aggregate staging/result/copy budgets and one work/token/deadline cover the complete batch.
/// Global refusal publishes no partial result; SMALL writes only required after complete resolution.
/// OK copies all outcomes/targets and required, zeroes info; extra buffer elements are unchanged.
/// # Safety
/// Live owner/token, readable requests/text and aligned writable outputs, mutually disjoint and
/// outside owned allocations. NULL arrays only for zero count/capacity. No concurrent destruction.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "one bounded transaction validates, resolves and atomically copies both batch arrays"
)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_resolve_objrefs(
    owner: *const OpenIec61850SclInspectionTypes,
    profile: u32,
    text: OpenIec61850Bytes,
    requests: *const OpenIec61850SclObjRefRequest,
    request_count: usize,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclObjRefOutput,
) -> i32 {
    boundary(|| {
        if profile != 0 {
            return Err(ARGUMENT);
        }
        let regions = [
            region(text.data, text.length).ok_or(ARGUMENT)?,
            region(requests, request_count).ok_or(ARGUMENT)?,
            region(output.results, output.result_capacity).ok_or(ARGUMENT)?,
            region(output.targets, output.target_capacity).ok_or(ARGUMENT)?,
            region(output.required, 1).ok_or(ARGUMENT)?,
        ];
        unsafe {
            query(owner, control, &regions, output.info, |owner, work| {
                let span = SourceSpan { start: 0, end: 0 };
                let limits = owner.shared.limits();
                let staging_bytes =
                    request_count.saturating_mul(core::mem::size_of::<ObjRefRequest<'_, '_>>());
                if request_count > limits.max_query_records
                    || staging_bytes.saturating_add(text.length) > limits.max_query_bytes
                {
                    return Err(EngineeringError {
                        span,
                        code: "SCL_LIMIT",
                        detail: String::from("ObjRef input staging"),
                    });
                }
                work.checkpoint(span, staging_bytes.saturating_add(text.length))?;
                let bytes = if text.length == 0 {
                    &[]
                } else {
                    slice::from_raw_parts(text.data, text.length)
                };
                let raw = if request_count == 0 {
                    &[]
                } else {
                    slice::from_raw_parts(requests, request_count)
                };
                let mut batch = Vec::new();
                for request in raw {
                    work.checkpoint(span, 1)?;
                    let end = request
                        .lexical
                        .offset
                        .checked_add(request.lexical.length)
                        .ok_or_else(argument)?;
                    let lexical = str::from_utf8(
                        bytes
                            .get(request.lexical.offset..end)
                            .ok_or_else(argument)?,
                    )
                    .map_err(|_| argument())?;
                    let access_point = if request.access_point.document == 0
                        && request.access_point.index == usize::MAX
                    {
                        None
                    } else {
                        Some(key(owner, request.access_point)?)
                    };
                    batch.push(ObjRefRequest {
                        lexical,
                        access_point,
                    });
                }
                let results = owner.shared.view().resolve_objrefs_with_work(
                    ObjRefProfile::DeclaredDataV1,
                    &batch,
                    work,
                )?;
                let sizes = OpenIec61850SclObjRefSizes {
                    results: results.len(),
                    targets: results.iter().map(|row| row.targets.len()).sum(),
                };
                let copy_bytes = sizes
                    .results
                    .saturating_mul(core::mem::size_of::<OpenIec61850SclObjRefResult>())
                    .saturating_add(
                        sizes
                            .targets
                            .saturating_mul(core::mem::size_of::<OpenIec61850SclObjRefTarget>()),
                    );
                if staging_bytes.saturating_add(copy_bytes) > limits.max_query_bytes {
                    return Err(EngineeringError {
                        span,
                        code: "SCL_LIMIT",
                        detail: String::from("ObjRef output bytes"),
                    });
                }
                work.checkpoint(span, copy_bytes)?;
                if output.result_capacity < sizes.results || output.target_capacity < sizes.targets
                {
                    output.required.write(sizes);
                    return Err(EngineeringError {
                        span,
                        code: "SCL_SHORT",
                        detail: String::new(),
                    });
                }
                let mut target_at = 0;
                for (at, result) in results.iter().enumerate() {
                    output.results.add(at).write(OpenIec61850SclObjRefResult {
                        state: result.state as u32,
                        reason: result.reason as u32,
                        path_diagnostic: result.path_diagnostic,
                        failed_component: result.failed_component,
                        targets: OpenIec61850FrameSpan {
                            offset: target_at,
                            length: result.targets.len(),
                        },
                    });
                    for target in &result.targets {
                        output
                            .targets
                            .add(target_at)
                            .write(OpenIec61850SclObjRefTarget {
                                node: id(owner, target.node.index()),
                                logical_device: id(owner, target.logical_device.index()),
                                logical_node: optional(owner, target.logical_node),
                                referenced_type: optional(owner, target.referenced_type),
                                fc_source: optional(owner, target.fc_source),
                                kind: target.kind,
                                count: target.count,
                                index: target.index.unwrap_or(0),
                                has_index: u32::from(target.index.is_some()),
                            });
                        target_at += 1;
                    }
                }
                output.required.write(sizes);
                Ok(())
            })
        }
    })
}
