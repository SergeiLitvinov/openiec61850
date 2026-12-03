//! Bounded declaration-path resolution; component syntax is explicit, not a wire reference.
use super::{INVALID, LIMIT, MALFORMED, OK, OpenIec61850SclTypes, region, separate, slice};
use crate::OpenIec61850Bytes;
use openiec61850_scl::type_model::navigation;

/// One path component. Names are exact UTF-8 SCL member names, without separators or indices.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclPathComponent {
    /// Borrowed nonempty name. All component names together may contain at most 4096 bytes.
    pub name: OpenIec61850Bytes,
    /// Zero-based array index when has_index=1; otherwise must be zero.
    pub index: u32,
    /// 0=no index, 1=select one element. Other values are invalid arguments.
    pub has_index: u32,
}
/// Resolution result. Invalid arguments leave it unchanged; semantic errors return MALFORMED_INPUT.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclPathResult {
    /// 0=success, 1=unknown member, 2=index on scalar, 3=index out of bounds,
    /// 4=array index required before descent, 5=not a structured member,
    /// 6=unresolved reference, 7=ambiguous declaration, 8=cycle,
    /// 9=invalid or mismatched FC, 10=invalid/incomplete declaration,
    /// 11=work/depth limit (RESOURCE_LIMIT status).
    pub diagnostic: u32,
    /// Failing component index, or SIZE_MAX on success.
    pub failed_component: usize,
    /// Terminal declaration row, or SIZE_MAX on failure.
    pub node_index: usize,
    /// DA row supplying inherited FC and trigger declarations; SIZE_MAX for DO/SDO or failure.
    pub fc_node_index: usize,
    /// Terminal selected index; zero if absent. Intermediate selections remain in caller path.
    pub index: u32,
    /// Whether the terminal array element was selected.
    pub has_index: u32,
}

fn resolve(
    model: &OpenIec61850SclTypes,
    start: usize,
    path: &[(&str, u32, u32)],
) -> OpenIec61850SclPathResult {
    resolve_traced(model, start, path, &mut [], &mut || false)
}

pub(super) fn resolve_traced(
    model: &OpenIec61850SclTypes,
    start: usize,
    path: &[(&str, u32, u32)],
    trace: &mut [usize],
    cancelled: &mut dyn FnMut() -> bool,
) -> OpenIec61850SclPathResult {
    navigation::resolve_traced(
        &super::navigation::Adapter(model),
        start,
        path,
        trace,
        cancelled,
    )
    .into()
}
pub(super) fn resolve_fcda_projected(
    model: &OpenIec61850SclTypes,
    start: usize,
    path: &[(&str, u32, u32)],
    do_count: usize,
    trace: &mut [usize],
    cancelled: &mut dyn FnMut() -> bool,
    projection: super::projection::Terminal<'_>,
) -> OpenIec61850SclPathResult {
    navigation::resolve_fcda_projected(
        &super::navigation::Adapter(model),
        start,
        path,
        do_count,
        trace,
        cancelled,
        projection,
    )
    .into()
}
/// Resolve 1..64 explicit member components starting at an LNodeType row.
/// No allocation, I/O or XML parsing. Paths have at most 64 components. Inspection terminal
/// validation uses bounded recursion (at most 64 levels) and shares the stored work quota
/// with member-lookup scans; a complete compound can require more visits than its path alone.
/// Names are exact; this does not parse MMS/IEC reference strings or check a requested FC.
/// A terminal array may be returned as a whole; descending through an array requires an index.
/// DO/SDO and Struct members allow descent; EnumVal/Val entries are not object-path members.
/// FC/trigger inheritance comes from the nearest DA declaration and is returned as its row index.
/// Invalid pointers, names, selectors or start row write nothing. Names total >4096 bytes or
/// more than 64 components return RESOURCE_LIMIT without writes. Semantic failures set result.
/// # Safety
/// Handle must be live. Component array and nested names must be readable for the call. Output
/// must be aligned, writable and disjoint from the handle, array, all names and model storage.
/// Concurrent reads are allowed with distinct outputs; no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_resolve(
    handle: *const OpenIec61850SclTypes,
    lnode_type: usize,
    components: *const OpenIec61850SclPathComponent,
    count: usize,
    output: *mut OpenIec61850SclPathResult,
) -> i32 {
    unsafe { resolve_input(handle, lnode_type, components, count, None, output) }
}
/// Resolve a proven declaration path and require an exact inherited owning-DA FC.
/// Strict/default construction is unchanged. Inspection additionally refuses unresolved (6),
/// ambiguous (7), cyclic (8), FC (9), invalid/incomplete declaration (10), and work/depth (11)
/// paths. Whole terminal compounds must be proven; an unrelated sibling need not invalidate a
/// selected primitive path. Successful resolution is not whole-document validation.
/// # Safety
/// Same live-handle/component/name/disjoint-output contract as resolve. expected_fc is readable,
/// nonempty supported FC text and external to output. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_types_resolve_with_fc(
    handle: *const OpenIec61850SclTypes,
    lnode_type: usize,
    components: *const OpenIec61850SclPathComponent,
    count: usize,
    expected_fc: OpenIec61850Bytes,
    output: *mut OpenIec61850SclPathResult,
) -> i32 {
    unsafe {
        resolve_input(
            handle,
            lnode_type,
            components,
            count,
            Some(expected_fc),
            output,
        )
    }
}
unsafe fn resolve_input(
    handle: *const OpenIec61850SclTypes,
    lnode_type: usize,
    components: *const OpenIec61850SclPathComponent,
    count: usize,
    expected_fc: Option<OpenIec61850Bytes>,
    output: *mut OpenIec61850SclPathResult,
) -> i32 {
    let (Some(h), Some(c), Some(o)) = (
        region(handle, 1),
        region(components, count),
        region(output, 1),
    ) else {
        return INVALID;
    };
    if !separate(&[h, c, o]) || count == 0 {
        return INVALID;
    }
    if count > 64 {
        return LIMIT;
    }
    // SAFETY: caller provides live model and checked readable component array.
    let model = unsafe { &*handle };
    let expected_fc = if let Some(fc) = expected_fc {
        let Some(region) = region(fc.data, fc.length) else {
            return INVALID;
        };
        if !separate(&[region, o]) || fc.length == 0 || fc.length > 2 {
            return INVALID;
        }
        let bytes = unsafe { slice::from_raw_parts(fc.data, fc.length) };
        let Ok(fc) = std::str::from_utf8(bytes) else {
            return INVALID;
        };
        if !openiec61850_scl::type_model::accepts_functional_constraint(fc, model.edition) {
            return INVALID;
        }
        Some(fc)
    } else {
        None
    };
    if model.rows.get(lnode_type).is_none_or(|r| r.node.kind != 1) {
        return INVALID;
    }
    // SAFETY: checked nonempty aligned component extent, valid for this call.
    let components = unsafe { slice::from_raw_parts(components, count) };
    let mut path = [("", 0, 0); 64];
    let mut bytes = 0usize;
    for (component, target) in components.iter().zip(&mut path) {
        let Some(n) = region(component.name.data, component.name.length) else {
            return INVALID;
        };
        if component.name.length == 0
            || component.has_index > 1
            || (component.has_index == 0 && component.index != 0)
            || !separate(&[n, o])
        {
            return INVALID;
        }
        let Some(total) = bytes.checked_add(component.name.length) else {
            return LIMIT;
        };
        if total > 4096 {
            return LIMIT;
        }
        bytes = total;
        // SAFETY: nonempty readable name, immutable for call and disjoint from output.
        let name = unsafe { slice::from_raw_parts(component.name.data, component.name.length) };
        let Ok(name) = std::str::from_utf8(name) else {
            return INVALID;
        };
        *target = (name, component.index, component.has_index);
    }
    let mut result = resolve(model, lnode_type, &path[..count]);
    require_fc(model, &mut result, expected_fc, count);
    // SAFETY: all inputs validated before writing the disjoint output.
    unsafe { output.write(result) };
    if result.diagnostic == 0 {
        OK
    } else if result.diagnostic == 11 {
        LIMIT
    } else {
        MALFORMED
    }
}

pub(super) fn require_fc(
    model: &OpenIec61850SclTypes,
    result: &mut OpenIec61850SclPathResult,
    expected_fc: Option<&str>,
    count: usize,
) {
    let mut shared = navigation::PathResult::from(*result);
    navigation::require_fc(
        &super::navigation::Adapter(model),
        &mut shared,
        expected_fc,
        count,
    );
    *result = shared.into();
}
