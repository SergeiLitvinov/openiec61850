//! Owned SCL hierarchy ABI over the existing PROVISIONAL runtime generator.
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT as INVALID,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OPENIEC61850_STATUS_OK as OK,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850FrameSpan, OpenIec61850SclConfig,
};
use openiec61850_platform::Cancellation;
use openiec61850_scl::{
    model::ModelError,
    runtime::{
        self, LogicalNodeKind, RuntimeError, RuntimeErrorKind, RuntimeLimits, RuntimeLogicalNode,
    },
};
use std::{ptr, slice};

/// Configuration for owned hierarchy generation. Every resource limit must be nonzero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclRuntimeConfig {
    /// Existing SCL edition policy and core validation limits.
    pub core: OpenIec61850SclConfig,
    /// Explicit exchange role: 1=ICD, 2=CID, 3=SCD, 4=IID, 5=SED.
    pub document_kind: u32,
    /// Maximum access points across the document.
    pub max_access_points: usize,
    /// Maximum server logical devices.
    pub max_logical_devices: usize,
    /// Maximum logical nodes, including client nodes.
    pub max_logical_nodes: usize,
    /// Maximum LNodeType declarations.
    pub max_lnode_types: usize,
}

/// Creation summary or source diagnostic. Argument failures leave this unchanged.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenIec61850SclRuntimeResult {
    /// Zero on success; core SCL diagnostic codes 1..14; runtime codes:
    /// 100=attribute, 101=placement, 102=duplicate, 103=LN0, 104=unknown LN type,
    /// 105=inconsistent document. Resource failures use 14; cancellation uses 15.
    pub diagnostic: u32,
    /// Half-open byte range in the original input; may be empty for root failures.
    pub source: OpenIec61850FrameSpan,
    /// Total rows including the document root; zero on error.
    pub node_count: usize,
}

/// One hierarchy row copied by index. Strings are UTF-8 and not NUL-terminated.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenIec61850SclRuntimeNode {
    /// 0=document, 1=IED, 2=AccessPoint, 3=LDevice, 4=LN0, 5=LN.
    pub kind: u32,
    /// Bit 0 marks a present LDevice ldName, including an explicitly empty value.
    pub flags: u32,
    /// Parent row index, or SIZE_MAX for the document root. Parents precede children.
    pub parent: usize,
    /// Spans into caller text output: root `Header id`, IED/AP `name`,
    /// LDevice `inst, ldName`, LN/LN0 `prefix, lnClass, inst, lnType`.
    pub fields: [OpenIec61850FrameSpan; 4],
    /// Required text capacity, excluding terminators.
    pub text_octets: usize,
}

struct Row {
    kind: u32,
    flags: u32,
    parent: usize,
    fields: [String; 4],
}
/// Opaque immutable hierarchy. Owns all strings; input is not retained.
/// No I/O, callbacks or background threads. Destroy requires exclusive access.
pub struct OpenIec61850SclRuntime {
    pub(crate) origin: Option<std::sync::Arc<()>>,
    rows: Vec<Row>,
}
pub(super) use crate::abi_support::{region, separate};
fn row(rows: &mut Vec<Row>, kind: u32, parent: usize, name: String) -> usize {
    let index = rows.len();
    rows.push(Row {
        kind,
        parent,
        flags: 0,
        fields: [name, String::new(), String::new(), String::new()],
    });
    index
}
fn logical_node(rows: &mut Vec<Row>, parent: usize, node: RuntimeLogicalNode) {
    rows.push(Row {
        kind: if node.kind == LogicalNodeKind::Ln0 {
            4
        } else {
            5
        },
        parent,
        flags: 0,
        fields: [node.prefix, node.class, node.inst, node.ln_type],
    });
}
fn flatten(
    model: runtime::RuntimeModel,
    cancelled: &mut dyn FnMut() -> bool,
) -> Option<OpenIec61850SclRuntime> {
    let mut rows = Vec::new();
    row(&mut rows, 0, usize::MAX, model.header_id);
    for ied in model.ieds {
        if cancelled() {
            return None;
        }
        let i = row(&mut rows, 1, 0, ied.name);
        for ap in ied.access_points {
            if cancelled() {
                return None;
            }
            let a = row(&mut rows, 2, i, ap.name);
            for ld in ap.logical_devices {
                if cancelled() {
                    return None;
                }
                let d = row(&mut rows, 3, a, ld.inst);
                if let Some(name) = ld.ld_name {
                    rows[d].flags = 1;
                    rows[d].fields[1] = name;
                }
                for ln in ld.logical_nodes {
                    if cancelled() {
                        return None;
                    }
                    logical_node(&mut rows, d, ln);
                }
            }
            for ln in ap.client_logical_nodes {
                if cancelled() {
                    return None;
                }
                logical_node(&mut rows, a, ln);
            }
        }
    }
    Some(OpenIec61850SclRuntime { origin: None, rows })
}
pub(super) fn failure(error: &RuntimeError) -> (i32, OpenIec61850SclRuntimeResult) {
    let mut result = OpenIec61850SclRuntimeResult {
        source: OpenIec61850FrameSpan {
            offset: error.span.start,
            length: error.span.end - error.span.start,
        },
        ..Default::default()
    };
    let mut status = MALFORMED;
    result.diagnostic = match &error.kind {
        RuntimeErrorKind::Model(ModelError::Validation(e)) => {
            let core = crate::scl::error_result(e);
            status = crate::scl::validation_status(e);
            result.source = OpenIec61850FrameSpan {
                offset: core.diagnostic_start,
                length: core.diagnostic_end - core.diagnostic_start,
            };
            core.diagnostic
        }
        RuntimeErrorKind::Namespace(e) | RuntimeErrorKind::Model(ModelError::Namespace(e)) => {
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
        RuntimeErrorKind::Model(ModelError::InconsistentDocument) => 105,
        RuntimeErrorKind::InvalidAttribute(_) => 100,
        RuntimeErrorKind::InvalidPlacement(_) => 101,
        RuntimeErrorKind::DuplicateIdentifier { .. } => 102,
        RuntimeErrorKind::InvalidLn0 => 103,
        RuntimeErrorKind::UnknownLNodeType { .. } | RuntimeErrorKind::LNodeClassMismatch { .. } => {
            104
        }
        RuntimeErrorKind::ResourceLimitExceeded { .. } => {
            status = LIMIT;
            14
        }
    };
    (status, result)
}
/// Validate and generate an owned hierarchy synchronously using built-in SCL rules.
/// No external XSD validation or cancellation is performed. Source bytes may be freed on return.
/// Success transfers one handle; errors leave output unchanged and set result after argument checks.
/// # Safety
/// Input must be readable for length bytes. Output/result must be aligned, writable and disjoint
/// from input and each other. Do not overwrite a live handle. No pointers are retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_runtime_create(
    config: OpenIec61850SclRuntimeConfig,
    input: *const u8,
    length: usize,
    output: *mut *mut OpenIec61850SclRuntime,
    result: *mut OpenIec61850SclRuntimeResult,
) -> i32 {
    // SAFETY: same caller contract, with cancellation disabled.
    unsafe {
        openiec61850_scl_runtime_create_cancellable(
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
pub unsafe extern "C" fn openiec61850_scl_runtime_create_cancellable(
    config: OpenIec61850SclRuntimeConfig,
    input: *const u8,
    length: usize,
    token: *const crate::OpenIec61850Cancellation,
    output: *mut *mut OpenIec61850SclRuntime,
    result: *mut OpenIec61850SclRuntimeResult,
) -> i32 {
    let (Some(a), Some(b), Some(c)) = (region(input, length), region(output, 1), region(result, 1))
    else {
        return INVALID;
    };
    if !token.is_null() {
        let Some(t) = region(token, 1) else {
            return INVALID;
        };
        if !separate(&[t, b, c]) {
            return INVALID;
        }
    }
    let core = config.core;
    if !separate(&[a, b, c])
        || core.reserved_0 != [0; 6]
        || [
            core.max_document_octets,
            core.max_depth,
            core.max_attributes,
            core.max_name_octets,
            core.max_text_octets,
            core.max_ieds,
            core.max_substations,
            core.max_connected_ap_references,
            config.max_access_points,
            config.max_logical_devices,
            config.max_logical_nodes,
            config.max_lnode_types,
        ]
        .contains(&0)
    {
        return INVALID;
    }
    let Some(policy) = crate::scl::compatibility_policy(core.compatibility_policy, core.edition)
    else {
        return INVALID;
    };
    let Some(kind) = crate::scl::document_kind(config.document_kind) else {
        return INVALID;
    };
    let limits = RuntimeLimits {
        validation: crate::scl::validation_limits(core),
        max_access_points: config.max_access_points,
        max_logical_devices: config.max_logical_devices,
        max_logical_nodes: config.max_logical_nodes,
        max_lnode_types: config.max_lnode_types,
    };
    // SAFETY: validated token extent and exclusive lifetime against destruction.
    let token = match unsafe { crate::application::shared_cancellation(token) } {
        Ok(token) => token,
        Err(status) => return status,
    };
    let cancelled_result = || OpenIec61850SclRuntimeResult {
        diagnostic: 15,
        ..Default::default()
    };
    let input = if length == 0 {
        &[]
    } else {
        // SAFETY: checked readable extent, valid for this synchronous call.
        unsafe { slice::from_raw_parts(input, length) }
    };
    let model = match runtime::generate_cancellable(input, kind, policy, limits, &mut || {
        token.is_cancelled()
    }) {
        Ok(model) => {
            let Some(model) = flatten(model, &mut || token.is_cancelled()) else {
                // SAFETY: validated result; partial model has been dropped.
                unsafe {
                    result.write(cancelled_result());
                }
                return crate::OPENIEC61850_STATUS_CANCELLED;
            };
            model
        }
        Err(error) => {
            let (status, diagnostic) = failure(&error);
            // SAFETY: validated aligned, disjoint writable result.
            unsafe { result.write(diagnostic) };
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
    let summary = OpenIec61850SclRuntimeResult {
        node_count: model.rows.len(),
        ..Default::default()
    };
    // SAFETY: validated writable disjoint outputs; handle ownership transfers to caller.
    unsafe {
        output.write(Box::into_raw(Box::new(model)));
        result.write(summary);
    }
    OK
}
/// Copy one row and its strings. Null/zero text output queries capacity.
/// SMALL writes metadata only; invalid arguments/index leave all outputs unchanged.
/// Rows use deterministic hierarchy order: server devices precede client LNs within an AP.
/// # Safety
/// Handle must be live. Outputs must be writable/aligned and disjoint from each other and all
/// model-owned storage. Concurrent reads are allowed; concurrent destroy is forbidden.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_runtime_node(
    handle: *const OpenIec61850SclRuntime,
    index: usize,
    text: *mut u8,
    capacity: usize,
    output: *mut OpenIec61850SclRuntimeNode,
) -> i32 {
    let (Some(h), Some(t), Some(o)) =
        (region(handle, 1), region(text, capacity), region(output, 1))
    else {
        return INVALID;
    };
    if !separate(&[h, t, o]) {
        return INVALID;
    }
    // SAFETY: caller guarantees live immutable handle and excludes concurrent destruction.
    let model = unsafe { &*handle };
    let Some(row) = model.rows.get(index) else {
        return INVALID;
    };
    let mut value = OpenIec61850SclRuntimeNode {
        kind: row.kind,
        flags: row.flags,
        parent: row.parent,
        ..Default::default()
    };
    for (field, string) in value.fields.iter_mut().zip(&row.fields) {
        *field = OpenIec61850FrameSpan {
            offset: value.text_octets,
            length: string.len(),
        };
        let Some(size) = value.text_octets.checked_add(string.len()) else {
            return LIMIT;
        };
        value.text_octets = size;
    }
    // SAFETY: checked writable metadata and caller contract excludes model-owned storage.
    unsafe { output.write(value) };
    if capacity < value.text_octets {
        return SMALL;
    }
    for (field, string) in value.fields.iter().zip(&row.fields) {
        if !string.is_empty() {
            // SAFETY: capacity covers all disjoint source strings; destination is writable.
            unsafe {
                ptr::copy_nonoverlapping(string.as_ptr(), text.add(field.offset), string.len());
            }
        }
    }
    OK
}
/// Release an owned hierarchy; null is a no-op.
/// # Safety
/// Handle must be null or a live handle returned by create, with no concurrent users.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_runtime_destroy(handle: *mut OpenIec61850SclRuntime) {
    if !handle.is_null() {
        // SAFETY: unique ownership returns exactly once from the C caller.
        unsafe {
            drop(Box::from_raw(handle));
        }
    }
}

#[cfg(test)]
mod tests;
