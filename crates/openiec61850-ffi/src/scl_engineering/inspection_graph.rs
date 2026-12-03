//! Distinct unverified document handles; no strict engineering/runtime identity conversion.
use super::{
    ARGUMENT, OpenIec61850SclEngineeringOperation, SMALL, boundary, operation::Operation, region,
    separate, span,
};
use crate::{OpenIec61850Bytes, OpenIec61850FrameSpan, OpenIec61850SclInspectionConfig};
use openiec61850_scl::{
    SourceSpan,
    engineering::{
        EngineeringError, EngineeringWork,
        inspection::{InspectionDocument, InspectionGraphLimits, InspectionNodeId},
    },
    type_model::{TypeInspectionLimits, TypeInspectionProfile, TypeModelLimits},
    version::SclEdition,
};
use std::{
    ptr, slice,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
mod prepared;
mod queries;
pub use prepared::*;
pub use queries::*;
#[cfg(test)]
mod tests;

static NEXT_DOCUMENT: AtomicU64 = AtomicU64::new(1);
fn next_identity(
    counter: &AtomicU64,
    work: &mut EngineeringWork<'_>,
) -> Result<u64, EngineeringError> {
    let zero = SourceSpan { start: 0, end: 0 };
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        work.checkpoint(zero, 1)?;
        let next = current.checked_add(1).ok_or_else(|| EngineeringError {
            span: zero,
            code: "SCL_LIMIT",
            detail: String::from("inspection document generations exhausted"),
        })?;
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Ok(current),
            Err(observed) => current = observed,
        }
    }
}
/// Opaque immutable unverified source graph; never accepted by strict/model/runtime constructors.
pub struct OpenIec61850SclInspectionGraph {
    document: Arc<InspectionDocument>,
    identity: u64,
}
/// Original node index plus a nonreused document generation. Not a runtime/source-admission token.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionNodeId {
    /// Exact original handle generation; foreign/replaced-document IDs are invalid arguments.
    pub document: u64,
    /// Original preorder XML element index. SIZE_MAX denotes absent in copied rows only.
    pub index: usize,
}
/// Explicit unverified source/retention limits; existing strict configuration layouts are unchanged.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInspectionGraphConfig {
    /// Existing XML/type/diagnostic/semantic-work limits. document_kind is validated when nonzero;
    /// this inspection does not grant a validated exchange-role identity.
    pub inspection: OpenIec61850SclInspectionConfig,
    /// 0=SCL namespace/explicit edition policy;1=legacy no namespace, unknown edition.
    /// Legacy requires core.edition=core.compatibility_policy=0.
    pub profile: u32,
    /// Nonzero original element bound, including opaque and incomplete declarations.
    pub max_nodes: usize,
    /// Nonzero retained logical payload bound; allocator spare/bookkeeping and bounded temporary
    /// XML/type-inspector storage are excluded. Never advertised as peak process-memory usage.
    pub max_retained_bytes: usize,
}
/// Copied original unverified source summary or global operation diagnostic.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInspectionGraphInfo {
    /// 0=success,1=fatal source/type,7=quota,8=cancelled,9=deadline.
    pub diagnostic: u32,
    /// Original failure span on refusal; original root opening on successful construction.
    pub source: OpenIec61850FrameSpan,
    /// Original element count on successful construction; zero on refusal/query success.
    pub nodes: usize,
    /// Local semantic diagnostics on construction, not normative-rule coverage.
    pub diagnostics: usize,
    /// 0=standard namespace,1=legacy no namespace. All graph handles are unverified.
    pub profile: u32,
    /// 1/20/21/22 fingerprinted namespace edition; zero for legacy, never inferred from attributes.
    pub edition: u32,
    /// Nonreused document generation; node index zero addresses the original root.
    pub document: u64,
    /// Retained logical graph payload, as max_retained_bytes defines.
    pub retained_bytes: usize,
}
fn copied_id(
    graph: &OpenIec61850SclInspectionGraph,
    index: usize,
) -> OpenIec61850SclInspectionNodeId {
    OpenIec61850SclInspectionNodeId {
        document: graph.identity,
        index,
    }
}
fn key(
    graph: &OpenIec61850SclInspectionGraph,
    id: OpenIec61850SclInspectionNodeId,
) -> Result<InspectionNodeId<'_>, EngineeringError> {
    if id.document == graph.identity
        && let Some(id) = graph.document.node_id(id.index)
    {
        return Ok(id);
    }
    Err(EngineeringError {
        span: SourceSpan { start: 0, end: 0 },
        code: "SCL_ARGUMENT",
        detail: String::from("foreign or invalid inspection node"),
    })
}
unsafe fn failure(
    operation: &Operation,
    error: &EngineeringError,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    if error.code == "SCL_ARGUMENT" {
        return ARGUMENT;
    }
    let (diagnostic, status) = operation.refusal(error);
    unsafe {
        info.write(OpenIec61850SclInspectionGraphInfo {
            diagnostic,
            source: span(error.span),
            ..Default::default()
        });
    }
    status
}
unsafe fn query<T>(
    graph: *const T,
    control: OpenIec61850SclEngineeringOperation,
    extra: &[(*const u8, usize)],
    info: *mut OpenIec61850SclInspectionGraphInfo,
    run: impl FnOnce(&T, &mut EngineeringWork<'_>) -> Result<(), EngineeringError>,
) -> Result<(), i32> {
    let mut regions = vec![
        region(graph, 1).ok_or(ARGUMENT)?,
        region(
            control.cancellation,
            usize::from(!control.cancellation.is_null()),
        )
        .ok_or(ARGUMENT)?,
        region(info, 1).ok_or(ARGUMENT)?,
    ];
    regions.extend_from_slice(extra);
    if !separate(&regions) {
        return Err(ARGUMENT);
    }
    let operation = unsafe { Operation::new(control)? };
    let graph = unsafe { &*graph };
    let mut cancelled = || operation.cancelled();
    let mut work = EngineeringWork::new(operation.limit, &mut cancelled);
    match run(graph, &mut work) {
        Ok(()) => {
            unsafe {
                info.write(OpenIec61850SclInspectionGraphInfo::default());
            }
            Ok(())
        }
        Err(error) if error.code == "SCL_SHORT" => Err(SMALL),
        Err(error) => Err(unsafe { failure(&operation, &error, info) }),
    }
}
fn configuration(
    config: OpenIec61850SclInspectionGraphConfig,
) -> Result<
    (
        Option<openiec61850_scl::version::CompatibilityPolicy>,
        TypeInspectionProfile,
        InspectionGraphLimits,
    ),
    i32,
> {
    let settings = config.inspection;
    let types = settings.types;
    if !crate::scl_types::valid_config(types)
        || settings.max_diagnostics == 0
        || settings.max_work == 0
        || config.max_nodes == 0
        || config.max_retained_bytes == 0
        || (types.document_kind != 0 && crate::scl::document_kind(types.document_kind).is_none())
    {
        return Err(ARGUMENT);
    }
    let (profile, policy) = match config.profile {
        0 => (
            TypeInspectionProfile::SclNamespace,
            Some(
                crate::scl::compatibility_policy(
                    types.core.compatibility_policy,
                    types.core.edition,
                )
                .ok_or(ARGUMENT)?,
            ),
        ),
        1 if types.core.compatibility_policy == 0 && types.core.edition == 0 => {
            (TypeInspectionProfile::LegacyNoNamespace, None)
        }
        _ => return Err(ARGUMENT),
    };
    Ok((
        policy,
        profile,
        InspectionGraphLimits {
            types: TypeInspectionLimits {
                types: TypeModelLimits {
                    validation: crate::scl::validation_limits(types.core),
                    max_types_per_kind: types.max_types_per_kind,
                    max_members: types.max_members,
                    max_array_count: types.max_array_count,
                    max_initial_values: types.max_initial_values,
                },
                max_diagnostics: settings.max_diagnostics,
                max_work: settings.max_work,
            },
            max_nodes: config.max_nodes,
            max_retained_bytes: config.max_retained_bytes,
        },
    ))
}
/// Create an immutable explicitly unverified source graph through semantic failures, using the
/// original namespace/XML/type readers. Missing/ambiguous LNode/FCDA source links become typed
/// diagnostics and remain queryable. No node is synthesized or converted to a runtime model.
/// Original source/QName/Private/vendor content is retained. Namespace policy is explicit.
/// One work/token/deadline budget covers all passes/copies; separate parser/type/retention bounds
/// apply. No partial handle on fatal XML/admission/resource/cancel/deadline refusal; only info
/// changes. Invalid arguments change nothing. On success output owns the handle; destroy once.
/// # Safety
/// Readable input/live optional token and aligned writable disjoint output/info. Keep all live
/// through return; do not overwrite an existing owned handle. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_create(
    config: OpenIec61850SclInspectionGraphConfig,
    input: OpenIec61850Bytes,
    control: OpenIec61850SclEngineeringOperation,
    output: *mut *mut OpenIec61850SclInspectionGraph,
    info: *mut OpenIec61850SclInspectionGraphInfo,
) -> i32 {
    boundary(|| {
        let regions = [
            region(input.data, input.length).ok_or(ARGUMENT)?,
            region(output, 1).ok_or(ARGUMENT)?,
            region(info, 1).ok_or(ARGUMENT)?,
            region(
                control.cancellation,
                usize::from(!control.cancellation.is_null()),
            )
            .ok_or(ARGUMENT)?,
        ];
        if !separate(&regions) {
            return Err(ARGUMENT);
        }
        let (policy, profile, limits) = configuration(config)?;
        let operation = unsafe { Operation::new(control)? };
        let bytes = if input.length == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(input.data, input.length) }
        };
        let mut cancelled = || operation.cancelled();
        let mut work = EngineeringWork::new(operation.limit, &mut cancelled);
        let document =
            match InspectionDocument::parse_with_work(bytes, policy, profile, limits, &mut work) {
                Ok(document) => document,
                Err(error) => return Err(unsafe { failure(&operation, &error, info) }),
            };
        let identity = match next_identity(&NEXT_DOCUMENT, &mut work) {
            Ok(identity) => identity,
            Err(error) => return Err(unsafe { failure(&operation, &error, info) }),
        };
        let evidence = document.evidence();
        let copied = OpenIec61850SclInspectionGraphInfo {
            nodes: document.node_count(),
            diagnostics: document.diagnostic_count(),
            source: span(evidence.span),
            profile: config.profile,
            edition: match evidence.edition {
                None => 0,
                Some(SclEdition::Edition1) => 1,
                Some(SclEdition::Edition2_0) => 20,
                Some(SclEdition::Edition2_1) => 21,
                Some(SclEdition::Edition2_2) => 22,
            },
            document: identity,
            retained_bytes: document.retained_bytes(),
            ..Default::default()
        };
        unsafe {
            output.write(Box::into_raw(Box::new(OpenIec61850SclInspectionGraph {
                document: Arc::new(document),
                identity,
            })));
            info.write(copied);
        }
        Ok(())
    })
}
/// Release one owned unverified graph. NULL is allowed. IDs require a matching live graph or
/// prepared owner; independent owners retain the same immutable original document/generation.
/// # Safety
/// NULL or one live owned handle, destroyed exactly once with no concurrent query/destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_graph_destroy(
    graph: *mut OpenIec61850SclInspectionGraph,
) {
    if !graph.is_null() {
        unsafe {
            drop(Box::from_raw(graph));
        }
    }
}
