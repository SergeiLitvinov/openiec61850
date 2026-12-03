//! Explicit bounded raw-SV mapping through the shared Rust converter and typed result API.
use super::{
    OpenIec61850Bytes, OpenIec61850ProjectedValues, OpenIec61850SclMulticastInputs,
    disjoint_output, entries, publish, schemas,
};
use crate::application::{
    OPENIEC61850_STATUS_MALFORMED_INPUT, boundary, bytes, handle, l2, output,
};
use core::num::NonZeroU64;
use openiec61850_mms::ied::scl_values::InputProjectionLimits;
use openiec61850_server::multicast::{SampleColumnMapping as M, SampleValueProjection};
use std::collections::BTreeMap;
#[cfg(test)]
mod tests;
/// One prefix-order raw-field mapping node. One complete tree per full DataSet column,
/// followed by the next column tree; all nodes must be consumed. No pointers/graph cycles.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SampleMapping {
    /// 0=scalar field,1=array,2=structure,3=explicit Quality13 MSB word,4=explicit
    /// Quality13 wire-position mask. Kinds3/4 require Quality raw type and MMS BitString(13);
    /// unassigned word bits must be zero. These caller-selected layouts are not normative profiles.
    pub kind: u32,
    /// Field index for kind0/3/4; immediate child count for kind1/2. Children follow in
    /// prefix order and must exactly match the admitted output schema's shape/order.
    pub value: usize,
}
/// Exact integer ratio applied to one scalar mapping field.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SampleIntegerScale {
    /// Zero-based raw field index used by a kind-0 mapping node.
    pub field: usize,
    /// Signed scale numerator.
    pub numerator: i64,
    /// Positive scale denominator.
    pub denominator: u64,
}
type Scales = BTreeMap<usize, (i64, NonZeroU64)>;
/// Immutable owned raw-SV typed conversion plan; does not open a port or retain C spans.
pub struct OpenIec61850SclSampleProjection {
    projection: SampleValueProjection,
}
fn mapping_tree(
    nodes: &[OpenIec61850SampleMapping],
    cursor: &mut usize,
    depth: usize,
    maximum_depth: usize,
    scales: &mut Scales,
) -> Result<M, i32> {
    if depth > maximum_depth || depth > 64 {
        return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
    }
    let node = nodes
        .get(*cursor)
        .ok_or(OPENIEC61850_STATUS_MALFORMED_INPUT)?;
    *cursor += 1;
    match node.kind {
        0 => {
            return Ok(match scales.remove(&node.value) {
                Some((numerator, denominator)) => M::ScaledInteger {
                    field: node.value,
                    numerator,
                    denominator,
                },
                None => M::Field(node.value),
            });
        }
        3 => return Ok(M::Quality13Msb(node.value)),
        4 => return Ok(M::Quality13Positions(node.value)),
        _ => {}
    }
    if !matches!(node.kind, 1 | 2) || node.value > nodes.len() - *cursor {
        return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
    }
    let mut children = Vec::with_capacity(node.value);
    for _ in 0..node.value {
        children.push(mapping_tree(
            nodes,
            cursor,
            depth + 1,
            maximum_depth,
            scales,
        )?);
    }
    Ok(if node.kind == 1 {
        M::Array(children)
    } else {
        M::Structure(children)
    })
}
pub(in crate::application) fn mappings_with_depth(
    nodes: &[OpenIec61850SampleMapping],
    columns: usize,
    maximum_depth: usize,
) -> Result<Vec<M>, i32> {
    compile_mappings(nodes, columns, maximum_depth, Scales::new())
}

fn compile_mappings(
    nodes: &[OpenIec61850SampleMapping],
    columns: usize,
    maximum_depth: usize,
    mut scales: Scales,
) -> Result<Vec<M>, i32> {
    if !(1..=64).contains(&maximum_depth) {
        return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
    }
    if columns == 0 || columns > nodes.len() {
        return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
    }
    let mut cursor = 0;
    let mut result = Vec::with_capacity(columns);
    for _ in 0..columns {
        result.push(mapping_tree(
            nodes,
            &mut cursor,
            1,
            maximum_depth,
            &mut scales,
        )?);
    }
    if cursor != nodes.len() || !scales.is_empty() {
        return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
    }
    Ok(result)
}
/// Compile an SV input plan with full ordered standalone BER output schemas, explicit
/// wire field types and complete prefix mapping trees. All inputs are copied/compiled.
/// sample_types uses L2 codes 1..14 (I8/I16/I32/I64/U8/U16/U32/F32/F64/Quality/UTC/U64/I24/U24).
/// Limits: 1..4096 mapping nodes/columns, 1..1024 fields, 1400 raw octets, default shared
/// type/schema/Data quotas. Every raw field must be used exactly once; shapes, source types,
/// precision and enum ordinals use the shared Rust projector. No CDC layout, scaling,
/// padding or quality extraction is guessed; mapping kinds3/4 explicitly select the
/// documented exact13-bit representation and reject all unassigned bits. Wrong family/shape/type/limits reject
/// atomically; plan/schema/mapping/type-code storage can be released after success.
/// # Safety
/// Exclusive live SCL multicast plan; initialized readable arrays/spans; aligned writable
/// output disjoint from every input and owned allocation. Failure leaves output untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_sample_projection_create(
    plan: *mut OpenIec61850SclMulticastInputs,
    schema_spans: *const OpenIec61850Bytes,
    schema_count: usize,
    sample_types: OpenIec61850Bytes,
    mapping: *const OpenIec61850SampleMapping,
    mapping_count: usize,
    out: *mut *mut OpenIec61850SclSampleProjection,
) -> i32 {
    unsafe {
        openiec61850_scl_sample_projection_create_scaled(
            plan,
            schema_spans,
            schema_count,
            sample_types,
            mapping,
            mapping_count,
            core::ptr::null(),
            0,
            out,
        )
    }
}

/// Compile a raw-SV projection with explicit exact integer ratios. Each scale
/// must name a unique kind-0 integer field. Fractions and results outside the
/// target MMS width fail during decoding. A zero scale count is allowed.
/// # Safety
/// Same buffer and handle requirements as the unscaled constructor. A nonempty
/// scale array must be readable, aligned and disjoint from output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_sample_projection_create_scaled(
    plan: *mut OpenIec61850SclMulticastInputs,
    schema_spans: *const OpenIec61850Bytes,
    schema_count: usize,
    sample_types: OpenIec61850Bytes,
    mapping: *const OpenIec61850SampleMapping,
    mapping_count: usize,
    scales: *const OpenIec61850SampleIntegerScale,
    scale_count: usize,
    out: *mut *mut OpenIec61850SclSampleProjection,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(plan, out)? };
        let layout = l2::sample_layout(unsafe { bytes(sample_types, 1024)? })?;
        let schemas = unsafe { schemas(schema_spans, schema_count)? };
        let nodes = unsafe { entries(mapping, mapping_count)? };
        if scale_count > layout.fields().len() {
            return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
        }
        let mut scale_index = Scales::new();
        if scale_count != 0 {
            for scale in unsafe { entries(scales, scale_count)? } {
                let denominator = NonZeroU64::new(scale.denominator)
                    .ok_or(OPENIEC61850_STATUS_MALFORMED_INPUT)?;
                if scale_index
                    .insert(scale.field, (scale.numerator, denominator))
                    .is_some()
                {
                    return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
                }
            }
        }
        let limits = InputProjectionLimits::default();
        let mappings = compile_mappings(&nodes, schemas.len(), limits.data.max_depth, scale_index)?;
        let projection = unsafe { handle(plan)? }
            .plan
            .sample_projection(&schemas, &mappings, &layout, limits)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        unsafe { output(out, OpenIec61850SclSampleProjection { projection }) }
    })
}
/// Decode an exact raw ASDU sample from an externally admitted SV delivery, validate all
/// columns and publish detached selected values through the existing count/get/copy API.
/// This does not parse a frame or check publisher/ConfRev/counter/clock/freshness; use the
/// original runtime admission before conversion. Boolean requires U8 0/1, IEEE and UTC
/// preserve bytes; ordinary Quality maps to BitString(32), explicit kinds3/4 to
/// BitString(13) with zero unassigned bits. All columns, including
/// unselected ones, and aggregate selected copy quotas pass before any output publication.
/// # Safety
/// Exclusive live compiled handle, readable raw sample, aligned writable disjoint output.
/// Failure leaves output untouched; selected results need separate destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_sample_projection_decode(
    projection: *mut OpenIec61850SclSampleProjection,
    sample: OpenIec61850Bytes,
    out: *mut *mut OpenIec61850ProjectedValues,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(projection, out)? };
        let raw = unsafe { bytes(sample, 1400)? };
        let projection = &unsafe { handle(projection)? }.projection;
        let columns = projection
            .decode(&raw)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let selected = projection
            .projection()
            .project_owned(&columns)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        publish(selected, out)
    })
}
/// Destroy raw-SV projection; detached selected results remain valid. NULL is harmless.
/// # Safety
/// NULL or exclusive unique live handle, destroyed exactly once with no concurrent calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_sample_projection_destroy(
    projection: *mut OpenIec61850SclSampleProjection,
) {
    if !projection.is_null() && projection.is_aligned() {
        unsafe {
            drop(Box::from_raw(projection));
        }
    }
}
