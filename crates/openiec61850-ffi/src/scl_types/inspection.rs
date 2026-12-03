//! Additive inspection construction, original source evidence and explicit non-strict status.
use super::{
    INVALID, LIMIT, MALFORMED, OK, OpenIec61850FrameSpan, OpenIec61850SclTypes,
    OpenIec61850SclTypesConfig, OpenIec61850SclTypesResult, TypeModelError, create, failure,
    region, separate,
};
/// Explicit inspection budgets; existing configuration layouts remain unchanged.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInspectionConfig {
    /// Existing XML/edition/role/type/member/value bounds.
    pub types: OpenIec61850SclTypesConfig,
    /// Maximum retained semantic diagnostics; zero invalid.
    pub max_diagnostics: usize,
    /// Maximum event/validation visits; also bounds native row conversion and each resolution.
    pub max_work: usize,
}
/// Copied inspection status; a successful path never promotes document validity.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclInspectionInfo {
    /// 0=strict checked-template constructor,1=unverified declaration inspection.
    pub profile: u32,
    /// Published declaration/member rows.
    pub nodes: usize,
    /// Retained semantic diagnostics; not an exhaustive normative conformance report.
    pub diagnostics: usize,
}
/// Copied local diagnostic/source evidence. String buffers and original XML are not retained.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850SclTypeDiagnostic {
    /// Existing type diagnostic codes, zero means no reported local issue for node inspection.
    pub diagnostic: u32,
    /// Original native row, SIZE_MAX when a malformed/omitted declaration has no row.
    pub node_index: usize,
    /// Zero/one; exact declaration/value context span is known.
    pub has_source: u32,
    /// Half-open original XML byte span; zero when unknown. Not a guessed attribute offset.
    pub source: crate::OpenIec61850FrameSpan,
}
/// Create explicitly unverified declarations while preserving independent valid paths.
/// Uses the original template parser/scalar checks. Invalid/missing declaration attributes may
/// omit that subtree with a source diagnostic; references never silently choose a duplicate ID.
/// Malformed XML, resource/edition/cancellation refusal publishes no handle. Token NULL disables
/// cancellation. Checks cover parser/validation/copy visits; one XML scan, allocation, scalar
/// validation or cleanup step is not interruptible. No hard realtime completion is promised.
/// # Safety
/// Same readable input/aligned disjoint outputs/live cancellation-token contract as strict create.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_create_inspection(
    config: OpenIec61850SclInspectionConfig,
    input: *const u8,
    length: usize,
    token: *const crate::OpenIec61850Cancellation,
    output: *mut *mut OpenIec61850SclTypes,
    result: *mut OpenIec61850SclTypesResult,
) -> i32 {
    if config.max_diagnostics == 0 || config.max_work == 0 {
        return INVALID;
    }
    unsafe {
        create(
            config.types,
            input,
            length,
            token,
            output,
            result,
            super::BuildOptions {
                inspection: Some((config.max_diagnostics, config.max_work)),
                ..Default::default()
            },
        )
    }
}
pub(super) fn attach(
    model: &mut OpenIec61850SclTypes,
    diagnostics: &[TypeModelError],
    sources: Vec<openiec61850_scl::SourceSpan>,
    incomplete: &[openiec61850_scl::SourceSpan],
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), i32> {
    use openiec61850_scl::type_model::navigation::{self, AttachmentFailure};
    let attached = navigation::attach(
        &mut model.rows,
        diagnostics,
        &sources,
        incomplete,
        model.maximum_work,
        cancelled,
        |error| failure(error).1.diagnostic,
    )
    .map_err(|failure| match failure {
        AttachmentFailure::Cancelled => crate::OPENIEC61850_STATUS_CANCELLED,
        AttachmentFailure::Limit => LIMIT,
        AttachmentFailure::Sources => MALFORMED,
    })?;
    for row in attached {
        let (_, result) = failure(&diagnostics[row.diagnostic]);
        model.diagnostics.push(OpenIec61850SclTypeDiagnostic {
            diagnostic: result.diagnostic,
            node_index: row.row.unwrap_or(usize::MAX),
            has_source: 1,
            source: result.source,
        });
    }
    model.sources = sources;
    Ok(())
}
/// Inspect construction profile/row/diagnostic counts; no allocation or mutation.
/// # Safety
/// Live immutable handle and aligned writable output outside every owned allocation; no destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_inspection_info(
    handle: *const OpenIec61850SclTypes,
    output: *mut OpenIec61850SclInspectionInfo,
) -> i32 {
    let (Some(h), Some(o)) = (region(handle, 1), region(output, 1)) else {
        return INVALID;
    };
    if !separate(&[h, o]) {
        return INVALID;
    }
    let model = unsafe { &*handle };
    unsafe {
        output.write(OpenIec61850SclInspectionInfo {
            profile: u32::from(model.inspection),
            nodes: model.rows.len(),
            diagnostics: model.diagnostics.len(),
        });
    }
    OK
}
/// Copy one retained diagnostic; invalid index/arguments preserve output. No input is retained.
/// # Safety
/// Same immutable handle/disjoint aligned output contract as inspection_info.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_diagnostic(
    handle: *const OpenIec61850SclTypes,
    index: usize,
    output: *mut OpenIec61850SclTypeDiagnostic,
) -> i32 {
    let (Some(h), Some(o)) = (region(handle, 1), region(output, 1)) else {
        return INVALID;
    };
    if !separate(&[h, o]) {
        return INVALID;
    }
    let model = unsafe { &*handle };
    let Some(value) = model.diagnostics.get(index) else {
        return INVALID;
    };
    unsafe {
        output.write(*value);
    }
    OK
}
/// Copy local issue/source for an exact native row. Zero issue is not proof of path or document
/// validity. Strict handles currently have no retained source and report has_source=0.
/// # Safety
/// Same immutable handle/disjoint aligned output contract as inspection_info.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_node_diagnostic(
    handle: *const OpenIec61850SclTypes,
    index: usize,
    output: *mut OpenIec61850SclTypeDiagnostic,
) -> i32 {
    let (Some(h), Some(o)) = (region(handle, 1), region(output, 1)) else {
        return INVALID;
    };
    if !separate(&[h, o]) {
        return INVALID;
    }
    let model = unsafe { &*handle };
    let Some(row) = model.rows.get(index) else {
        return INVALID;
    };
    let source = model.sources.get(index);
    unsafe {
        output.write(OpenIec61850SclTypeDiagnostic {
            diagnostic: row.issue,
            node_index: index,
            has_source: u32::from(source.is_some()),
            source: source.map_or(OpenIec61850FrameSpan::default(), |s| {
                OpenIec61850FrameSpan {
                    offset: s.start,
                    length: s.end - s.start,
                }
            }),
        });
    }
    OK
}

pub(super) fn build(
    input: &[u8],
    kind: Option<openiec61850_scl::model::DocumentKind>,
    policy: Option<openiec61850_scl::version::CompatibilityPolicy>,
    limits: super::TypeModelLimits,
    options: super::BuildOptions,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<OpenIec61850SclTypes, TypeModelError> {
    use openiec61850_scl::{
        SourceSpan,
        namespace::NamespaceError,
        type_model::{self, TypeModelErrorKind},
    };
    let mode = options.inspection;
    let (declarations, edition, evidence) = if let Some((max_diagnostics, max_work)) = mode {
        let value = type_model::inspect_with_profile_cancellable(
            input,
            policy,
            options.inspection_profile,
            type_model::TypeInspectionLimits {
                types: limits,
                max_diagnostics,
                max_work,
            },
            cancelled,
        )?;
        (
            value.declarations,
            value.source.edition,
            Some((
                value.diagnostics,
                value.sources,
                value.incomplete_templates,
                value.source,
            )),
        )
    } else {
        let (model, edition) = type_model::generate_with_source_edition(
            input,
            kind.ok_or(TypeModelError {
                span: SourceSpan { start: 0, end: 0 },
                kind: TypeModelErrorKind::InvalidAttribute("document kind"),
            })?,
            policy.ok_or(TypeModelError {
                span: SourceSpan { start: 0, end: 0 },
                kind: TypeModelErrorKind::InvalidAttribute("edition policy"),
            })?,
            options.profile,
            limits,
            cancelled,
        )?;
        (model, Some(edition), None)
    };
    let mut model = if mode.is_some() {
        super::flatten_profile(declarations, cancelled, true)
    } else {
        super::flatten(declarations, cancelled)
    }
    .ok_or_else(|| TypeModelError {
        span: SourceSpan { start: 0, end: 0 },
        kind: if cancelled() {
            TypeModelErrorKind::Namespace(NamespaceError::Cancelled)
        } else {
            TypeModelErrorKind::Model(super::ModelError::InconsistentDocument)
        },
    })?;
    model.edition = edition;
    if let Some((diagnostics, sources, incomplete, source)) = evidence {
        model.inspection_source = Some(source);
        model.maximum_work = mode.expect("inspection evidence").1;
        if let Err(status) = attach(&mut model, &diagnostics, sources, &incomplete, cancelled) {
            return Err(TypeModelError {
                span: SourceSpan { start: 0, end: 0 },
                kind: match status {
                    crate::OPENIEC61850_STATUS_CANCELLED => {
                        TypeModelErrorKind::Namespace(NamespaceError::Cancelled)
                    }
                    LIMIT => TypeModelErrorKind::ResourceLimit(
                        "inspection row conversion",
                        model.maximum_work,
                    ),
                    _ => TypeModelErrorKind::Model(super::ModelError::InconsistentDocument),
                },
            });
        }
    }
    Ok(model)
}
