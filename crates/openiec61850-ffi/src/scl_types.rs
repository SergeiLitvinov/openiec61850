//! Owned, reference-checked SCL template ABI. Normative verification remains PROVISIONAL.
use crate::scl_runtime::{region, separate};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT as INVALID,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OPENIEC61850_STATUS_OK as OK,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850FrameSpan, OpenIec61850SclConfig,
};
use openiec61850_platform::Cancellation;
#[cfg(test)]
use openiec61850_scl::type_model;
use openiec61850_scl::{
    model::ModelError,
    type_model::{
        TypeInspectionProfile, TypeInspectionSource, TypeModel, TypeModelError, TypeModelErrorKind,
        TypeModelLimits, TypeProfile,
    },
};
use std::{ptr, slice};

/// Explicit edition/role and nonzero resource bounds for template generation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclTypesConfig {
    /// Core XML/SCL validation policy.
    pub core: OpenIec61850SclConfig,
    /// Exchange role: 1=ICD, 2=CID, 3=SCD, 4=IID, 5=SED. Zero is accepted only by
    /// the explicit unverified no-namespace inspection constructor.
    pub document_kind: u32,
    /// Maximum array count on a declaration. Arrays are not expanded.
    pub max_array_count: u32,
    /// Maximum declarations of each template kind.
    pub max_types_per_kind: usize,
    /// Maximum total members across all templates.
    pub max_members: usize,
    /// Maximum total initial Val entries.
    pub max_initial_values: usize,
}
/// Creation summary or diagnostic. Invalid arguments leave it untouched.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclTypesResult {
    /// Zero on success; core diagnostic codes 1..14, or template codes:
    /// 200=attribute, 201=placement, 202=duplicate, 203=basic type, 204=FC,
    /// 205=unknown reference, 206=mistyped reference, 207=enum value,
    /// 208=initial value, 209=inconsistent document, 210=legacy profile required,
    /// 211=unsupported lexical representation,212=unverified no-namespace inspection.
    /// Resource failures use 14; cancellation uses 15.
    pub diagnostic: u32,
    /// Half-open byte range in source XML. Graph errors identify the offending start/empty tag;
    /// initialization, cancellation and XML errors may have empty ranges at the reported cursor.
    pub source: OpenIec61850FrameSpan,
    /// Number of rows; zero on error. Empty templates produce zero rows.
    pub node_count: usize,
}
/// Template or member row. All string spans address the caller's UTF-8 buffer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclTypeNode {
    /// 1=LNodeType, 2=DOType, 3=DAType, 4=EnumType, 5=DO, 6=SDO,
    /// 7=DA, 8=BDA, 9=EnumVal, 10=Val.
    pub kind: u32,
    /// Bit 0=transient, 1=dchg, 2=qchg, 3=dupd, 4=valImport, 5=sGroup present,
    /// 6=type present, 7=FC present. Unused bits are zero.
    pub flags: u32,
    /// Parent row index; SIZE_MAX for template declarations. Parents precede children.
    pub parent: usize,
    /// Referenced template index for DO/SDO/Struct/Enum; SIZE_MAX otherwise or when unresolved
    /// or ambiguous in an explicitly unverified inspection handle.
    pub reference: usize,
    /// SDO/DA/BDA array count; zero means scalar. Zero for other rows.
    pub count: u32,
    /// DA/BDA value ownership: 0=not applicable, 1=Spec, 2=Conf, 3=RO, 4=Set.
    pub value_kind: u32,
    /// Signed EnumVal ordinal; zero for other rows.
    pub ordinal: i32,
    /// Val setting group; use flags bit 5 to distinguish presence.
    pub setting_group: u32,
    /// Template fields: id, lnClass/cdc, empty, empty. DO/SDO: name, empty, type, empty.
    /// DA/BDA: name, bType, type, fc. EnumVal/Val: lexical text, empty, empty, empty.
    /// Strings are not NUL-terminated; absent fields have zero length.
    pub fields: [OpenIec61850FrameSpan; 4],
    /// Required text buffer bytes, excluding terminators.
    pub text_octets: usize,
}
struct Row {
    issue: u32,
    incomplete: bool,
    node: OpenIec61850SclTypeNode,
    fields: [String; 4],
}
/// Opaque immutable template graph owning all strings. Input XML is not retained.
pub struct OpenIec61850SclTypes {
    edition: Option<openiec61850_scl::version::SclEdition>,
    declaration_profile: TypeProfile,
    rows: Vec<Row>,
    inspection: bool,
    diagnostics: Vec<inspection::OpenIec61850SclTypeDiagnostic>,
    sources: Vec<openiec61850_scl::SourceSpan>,
    maximum_work: usize,
    inspection_source: Option<TypeInspectionSource>,
}
fn flatten_profile(
    model: TypeModel,
    cancelled: &mut dyn FnMut() -> bool,
    inspection: bool,
) -> Option<OpenIec61850SclTypes> {
    let declaration_profile = model.profile;
    let normalized =
        openiec61850_scl::type_model::navigation::flatten(model, cancelled, inspection)?;
    let mut rows = Vec::with_capacity(normalized.len());
    for row in normalized {
        if cancelled() {
            return None;
        }
        let node = row.node;
        rows.push(Row {
            issue: row.issue,
            incomplete: row.incomplete,
            fields: row.fields,
            node: OpenIec61850SclTypeNode {
                kind: node.kind,
                flags: node.flags,
                parent: node.parent,
                reference: node.reference,
                count: node.count,
                value_kind: node.value_kind,
                ordinal: node.ordinal,
                setting_group: node.setting_group,
                ..Default::default()
            },
        });
    }
    Some(OpenIec61850SclTypes {
        edition: None,
        declaration_profile,
        rows,
        inspection,
        diagnostics: Vec::new(),
        sources: Vec::new(),
        maximum_work: usize::MAX,
        inspection_source: None,
    })
}
pub(super) fn failure(error: &TypeModelError) -> (i32, OpenIec61850SclTypesResult) {
    let mut result = OpenIec61850SclTypesResult {
        source: OpenIec61850FrameSpan {
            offset: error.span.start,
            length: error.span.end - error.span.start,
        },
        ..Default::default()
    };
    let mut status = MALFORMED;
    result.diagnostic = match &error.kind {
        TypeModelErrorKind::Model(ModelError::Validation(e)) => {
            let core = crate::scl::error_result(e);
            result.source = OpenIec61850FrameSpan {
                offset: core.diagnostic_start,
                length: core.diagnostic_end - core.diagnostic_start,
            };
            status = crate::scl::validation_status(e);
            core.diagnostic
        }
        TypeModelErrorKind::Namespace(e) | TypeModelErrorKind::Model(ModelError::Namespace(e)) => {
            if matches!(e, openiec61850_scl::namespace::NamespaceError::Cancelled) {
                status = crate::OPENIEC61850_STATUS_CANCELLED;
                15
            } else if crate::scl::namespace_is_resource_limit(e) {
                status = LIMIT;
                14
            } else {
                2
            }
        }
        TypeModelErrorKind::Model(ModelError::InconsistentDocument) => 209,
        TypeModelErrorKind::InvalidAttribute(_) => 200,
        TypeModelErrorKind::InvalidPlacement(_) => 201,
        TypeModelErrorKind::DuplicateIdentifier(..) => 202,
        TypeModelErrorKind::InvalidBasicType(_) => 203,
        TypeModelErrorKind::LegacyTypeRequiresProfile(_) => 210,
        TypeModelErrorKind::UnsupportedInitialValue(_) => 211,
        TypeModelErrorKind::UnverifiedInspectionNamespace => 212,
        TypeModelErrorKind::InvalidFunctionalConstraint(_) => 204,
        TypeModelErrorKind::InvalidReference { .. } => 205,
        TypeModelErrorKind::InvalidTypeReference { .. } => 206,
        TypeModelErrorKind::InvalidEnumValue => 207,
        TypeModelErrorKind::InvalidInitialValue { .. } => 208,
        TypeModelErrorKind::ResourceLimit(..) => {
            status = LIMIT;
            14
        }
    };
    (status, result)
}
/// Generate an owned template graph using the existing built-in SCL validator.
/// No I/O, callbacks, cancellation or external XSD processing. Input is not retained.
/// On failure output is unchanged; result is written only after argument validation.
/// # Safety
/// Input must be readable; output/result must be aligned, writable and disjoint from input
/// and each other. Do not overwrite a live handle. All pointers are borrowed only for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_create(
    config: OpenIec61850SclTypesConfig,
    input: *const u8,
    length: usize,
    output: *mut *mut OpenIec61850SclTypes,
    result: *mut OpenIec61850SclTypesResult,
) -> i32 {
    // SAFETY: same caller contract, with cancellation disabled.
    unsafe {
        openiec61850_scl_types_create_cancellable(
            config,
            input,
            length,
            ptr::null(),
            output,
            result,
        )
    }
}

/// Create with a shared cancellation token; null disables cancellation.
/// Returns CANCELLED and diagnostic 15 without publishing a handle when cancellation is observed.
/// Checks cover event passes, reference validation and ABI row conversion. One XML event,
/// scalar validation, allocation or cleanup step is not interruptible. A request racing the
/// final publication check may arrive after success; it does not revoke an existing model.
/// # Safety
/// Same input/output contract as create. Token must be null or a live aligned cancellation
/// handle, disjoint from writable outputs and not destroyed during this call.
/// Concurrent cancellation_request is allowed; this function retains no callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_create_cancellable(
    config: OpenIec61850SclTypesConfig,
    input: *const u8,
    length: usize,
    token: *const crate::OpenIec61850Cancellation,
    output: *mut *mut OpenIec61850SclTypes,
    result: *mut OpenIec61850SclTypesResult,
) -> i32 {
    unsafe {
        create(
            config,
            input,
            length,
            token,
            output,
            result,
            BuildOptions::default(),
        )
    }
}
#[derive(Clone, Copy, Default)]
struct BuildOptions {
    inspection: Option<(usize, usize)>,
    profile: TypeProfile,
    inspection_profile: TypeInspectionProfile,
}
mod profiles;
pub use profiles::*;
mod inspection_syntax;
pub use inspection_syntax::*;
mod engineering_path;
mod navigation;
mod projection;
pub(crate) use engineering_path::{
    CachedFcdaTypes, engineering_projection_cached, validate_engineering_inspection,
};
#[cfg(test)]
pub(crate) use engineering_path::{engineering_path, engineering_projection};
pub(crate) fn valid_config(config: OpenIec61850SclTypesConfig) -> bool {
    let core = config.core;
    core.reserved_0 == [0; 6]
        && config.max_array_count != 0
        && ![
            core.max_document_octets,
            core.max_depth,
            core.max_attributes,
            core.max_name_octets,
            core.max_text_octets,
            core.max_ieds,
            core.max_substations,
            core.max_connected_ap_references,
            config.max_types_per_kind,
            config.max_members,
            config.max_initial_values,
        ]
        .contains(&0)
}
unsafe fn create(
    config: OpenIec61850SclTypesConfig,
    input: *const u8,
    length: usize,
    token: *const crate::OpenIec61850Cancellation,
    output: *mut *mut OpenIec61850SclTypes,
    result: *mut OpenIec61850SclTypesResult,
    options: BuildOptions,
) -> i32 {
    let (Some(a), Some(b), Some(c)) = (region(input, length), region(output, 1), region(result, 1))
    else {
        return INVALID;
    };
    if !token.is_null() {
        let Some(t) = region(token, 1) else {
            return INVALID;
        };
        if !separate(&[a, t, b, c]) {
            return INVALID;
        }
    }
    let core = config.core;
    if !separate(&[a, b, c]) || !valid_config(config) {
        return INVALID;
    }
    let (kind, policy) = match inspection_syntax::admission(config, options) {
        Ok(admission) => admission,
        Err(status) => return status,
    };
    let limits = TypeModelLimits {
        validation: crate::scl::validation_limits(core),
        max_types_per_kind: config.max_types_per_kind,
        max_members: config.max_members,
        max_array_count: config.max_array_count,
        max_initial_values: config.max_initial_values,
    };
    // SAFETY: validated token extent and exclusive lifetime against destruction.
    let token = match unsafe { crate::application::shared_cancellation(token) } {
        Ok(token) => token,
        Err(status) => return status,
    };
    let cancelled_result = || OpenIec61850SclTypesResult {
        diagnostic: 15,
        ..Default::default()
    };
    let input = if length == 0 {
        &[]
    } else {
        // SAFETY: checked readable extent, valid for this synchronous call.
        unsafe { slice::from_raw_parts(input, length) }
    };
    let model = match inspection::build(input, kind, policy, limits, options, &mut || {
        token.is_cancelled()
    }) {
        Ok(model) => model,
        Err(error) => {
            let (status, diagnostic) = failure(&error);
            unsafe {
                result.write(diagnostic);
            }
            return status;
        }
    };
    if token.is_cancelled() {
        // SAFETY: validated result; unpublished model is dropped on return.
        unsafe {
            result.write(cancelled_result());
        }
        return crate::OPENIEC61850_STATUS_CANCELLED;
    }
    let summary = OpenIec61850SclTypesResult {
        node_count: model.rows.len(),
        ..Default::default()
    };
    // SAFETY: checked disjoint outputs; complete handle ownership transfers only on success.
    unsafe {
        output.write(Box::into_raw(Box::new(model)));
        result.write(summary);
    }
    OK
}
/// Find an EnumVal row by signed ordinal within one EnumType row (kind 4).
/// OK writes its row index, or SIZE_MAX if absent. Read its label with scl_types_node.
/// A flagged or incomplete catalog or entry returns MALFORMED_INPUT. Inspection
/// scans obey the handle's work limit. Errors leave output unchanged.
/// # Safety
/// The handle must be live and output aligned, writable and outside model storage.
/// Concurrent reads require separate outputs and no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_enum_by_ordinal(
    handle: *const OpenIec61850SclTypes,
    enum_type: usize,
    ordinal: i32,
    output: *mut usize,
) -> i32 {
    let (Some(h), Some(o)) = (region(handle, 1), region(output, 1)) else {
        return INVALID;
    };
    if !separate(&[h, o]) {
        return INVALID;
    }
    // SAFETY: caller supplies a live handle and disjoint writable storage.
    unsafe {
        find_enum_row(&*handle, enum_type, output, |row| {
            row.node.ordinal == ordinal
        })
    }
}

/// Find an EnumVal row by UTF-8 label in one EnumType row. Surrounding XML whitespace
/// is trimmed. Empty labels are supported. Numeric text is matched literally.
/// Uses the same status, output and work-limit contract as enum_by_ordinal.
/// # Safety
/// The handle must be live, the label readable, and output aligned, writable and
/// disjoint from the label and model. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_enum_by_label(
    handle: *const OpenIec61850SclTypes,
    enum_type: usize,
    label: crate::OpenIec61850Bytes,
    output: *mut usize,
) -> i32 {
    let (Some(h), Some(l), Some(o)) = (
        region(handle, 1),
        region(label.data, label.length),
        region(output, 1),
    ) else {
        return INVALID;
    };
    if !separate(&[h, l, o]) {
        return INVALID;
    }
    let bytes = if label.length == 0 {
        &[]
    } else {
        // SAFETY: caller supplies a readable nonempty span.
        unsafe { slice::from_raw_parts(label.data, label.length) }
    };
    let Ok(value) = std::str::from_utf8(bytes) else {
        return INVALID;
    };
    let normalize = openiec61850_scl::lexical::normalize_value;
    let value = normalize("Enum", value);
    // SAFETY: caller supplies a live handle and disjoint writable storage.
    unsafe {
        find_enum_row(&*handle, enum_type, output, |row| {
            normalize("Enum", &row.fields[0]) == value
        })
    }
}

// Caller supplies aligned writable output disjoint from the model and lookup inputs.
unsafe fn find_enum_row(
    model: &OpenIec61850SclTypes,
    enum_type: usize,
    output: *mut usize,
    matches: impl Fn(&Row) -> bool,
) -> i32 {
    let Some(catalog) = model.rows.get(enum_type).filter(|r| r.node.kind == 4) else {
        return INVALID;
    };
    if catalog.issue != 0 || catalog.incomplete {
        return MALFORMED;
    }
    let mut found = usize::MAX;
    for (offset, row) in model.rows[enum_type + 1..].iter().enumerate() {
        if row.node.parent != enum_type {
            break;
        }
        if offset >= model.maximum_work {
            return LIMIT;
        }
        if row.node.kind != 9 || row.issue != 0 || row.incomplete {
            return MALFORMED;
        }
        if matches(row) {
            if found != usize::MAX {
                return MALFORMED;
            }
            found = enum_type + 1 + offset;
        }
    }
    // SAFETY: output was validated by the caller and can be uninitialized.
    unsafe { output.write(found) };
    OK
}

/// Copy one row by index; null/zero text queries capacity. SMALL updates metadata only.
/// Invalid index/arguments write nothing. Templates are grouped LN, DO, DA, Enum, retaining
/// declaration/member order within each group. References may point forward or form cycles;
/// callers traversing references must bound visits. Array declarations are not expanded.
/// # Safety
/// Handle must be live; text/output must be valid writable, disjoint and outside model storage.
/// Concurrent reads with distinct outputs are allowed. Destruction requires exclusive access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_node(
    handle: *const OpenIec61850SclTypes,
    index: usize,
    text: *mut u8,
    capacity: usize,
    output: *mut OpenIec61850SclTypeNode,
) -> i32 {
    let (Some(h), Some(t), Some(o)) =
        (region(handle, 1), region(text, capacity), region(output, 1))
    else {
        return INVALID;
    };
    if !separate(&[h, t, o]) {
        return INVALID;
    }
    // SAFETY: caller guarantees live immutable handle, no concurrent destruction.
    let model = unsafe { &*handle };
    let Some(row) = model.rows.get(index) else {
        return INVALID;
    };
    let mut value = row.node;
    for (span, string) in value.fields.iter_mut().zip(&row.fields) {
        *span = OpenIec61850FrameSpan {
            offset: value.text_octets,
            length: string.len(),
        };
        let Some(size) = value.text_octets.checked_add(string.len()) else {
            return LIMIT;
        };
        value.text_octets = size;
    }
    // SAFETY: checked aligned writable output, outside immutable model per caller contract.
    unsafe { output.write(value) };
    if capacity < value.text_octets {
        return SMALL;
    }
    for (span, string) in value.fields.iter().zip(&row.fields) {
        if !string.is_empty() {
            // SAFETY: writable buffer has sufficient capacity and is disjoint from model storage.
            unsafe {
                ptr::copy_nonoverlapping(string.as_ptr(), text.add(span.offset), string.len());
            }
        }
    }
    OK
}
/// Destroy the immutable template graph. Null is a no-op.
/// # Safety
/// Pass null or one live handle exactly once, after all readers have finished.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_destroy(handle: *mut OpenIec61850SclTypes) {
    if !handle.is_null() {
        // SAFETY: unique handle ownership returns from caller exactly once.
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

#[cfg(test)]
mod tests;

mod resolve;
pub use resolve::*;

mod inspection;
pub use inspection::*;

fn flatten(model: TypeModel, cancelled: &mut dyn FnMut() -> bool) -> Option<OpenIec61850SclTypes> {
    flatten_profile(model, cancelled, false)
}
