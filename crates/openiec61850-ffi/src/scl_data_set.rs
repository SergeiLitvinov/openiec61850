//! Owned offline SCL plans; native installation reuses the original caller registry.
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850Bytes, OpenIec61850FrameSpan,
    OpenIec61850SclConfig,
    scl_runtime::{region, separate},
};
use openiec61850_mms::variable_access::{VariableAccessLimits, type_description::TypeLimits};
use openiec61850_scl::{
    engineering::EngineeringLimits, instance_model::InstanceLimits, runtime::RuntimeLimits,
    type_model::TypeModelLimits,
};
use openiec61850_server::{
    fixed_model::{CallerDataSetPlan, CallerDataSetPlanLimits, FixedModelLimits},
    scl_model::{
        SclBuildLimits, SclCallerDataSetPlanRequest, SclServerSelection,
        caller_data_set_plan_from_document,
    },
};
use std::{mem, ptr, slice};
mod diagnostics;
mod inspection;
pub use inspection::*;
mod members;
pub use members::*;

/// Explicit XML/materialization/export quotas for one owned offline plan.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclDataSetPlanConfig {
    /// Existing XML/edition policy; every bound positive, reserved bytes zero.
    pub core: OpenIec61850SclConfig,
    /// 1 ICD, 2 CID, 3 SCD, 4 IID, 5 SED.
    pub document_kind: u32,
    /// Common bound for engineering nodes, hierarchy counts, template members and overrides.
    pub maximum_graph_nodes: usize,
    /// Maximum declaration array cardinality, positive; never expanded by type export.
    pub maximum_array_count: u32,
    /// Maximum materialized variables in the selected model, 1..1024.
    pub maximum_variables: usize,
    /// Maximum members in the selected definition, 1..1024.
    pub maximum_members: usize,
    /// Maximum mapped name/identity/component bytes, 1..1024.
    pub maximum_identifier_bytes: usize,
    /// Maximum type/selection depth, 1..32; XML depth is separate.
    pub maximum_depth: usize,
    /// Maximum nodes per complete base schema, 1..65536.
    pub maximum_nodes: usize,
    /// Maximum encoded definition bytes, 1..1048576.
    pub maximum_definition_bytes: usize,
    /// Maximum encoded complete schema bytes, 1..1048576.
    pub maximum_schema_bytes: usize,
    /// Definition plus all per-member schemas, 1..67108864; not a heap-size estimate.
    pub maximum_encoded_bytes: usize,
}
/// Immutable construction spans, retained only for this call; text is UTF-8 without terminators.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclDataSetPlanInput {
    /// Complete source XML, bounded by config.core.
    pub xml: OpenIec61850Bytes,
    /// Exact IED name.
    pub ied: OpenIec61850Bytes,
    /// Exact access point under that IED.
    pub access_point: OpenIec61850Bytes,
    /// Exact mapped domain/LN$dataset, respecting source ldName.
    pub reference: OpenIec61850Bytes,
    /// Temporary construction identity; never asserted as runtime ownership/provenance.
    pub vendor: OpenIec61850Bytes,
    /// Temporary construction model identity.
    pub model: OpenIec61850Bytes,
    /// Temporary construction revision; not an IEC ConfRev.
    pub revision: OpenIec61850Bytes,
}
/// Creation summary or diagnostic; argument errors preserve the entire output.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclDataSetPlanResult {
    /// 0 success; existing core/runtime/template codes; 14 recognized quota,
    /// 300 SCL construction/reference, 301 static definition/schema export.
    pub diagnostic: u32,
    /// Original half-open source range where the shared constructor supplies one; otherwise zero.
    pub source: OpenIec61850FrameSpan,
    /// Complete ordered member count, zero on failure.
    pub members: usize,
    /// Full DefineNamedVariableList PDU bytes, invoke ID zero; zero on failure.
    pub definition_bytes: usize,
    /// Definition plus encoded per-member base schemas; zero on failure.
    pub encoded_bytes: usize,
}
/// Immutable owned offline artifact. No source pointers, model/control owners or I/O retained.
pub struct OpenIec61850SclDataSetPlan {
    pub(crate) origin: Option<std::sync::Arc<()>>,
    pub(crate) plan: CallerDataSetPlan,
}
/// Initialize a bounded ICD/Ed.2.0 exact profile. Set document kind/edition explicitly for other
/// source roles. Defaults: XML 4 MiB, graph 65536, arrays 4096, variables/members 1024,
/// names 256, type/selection depth 32, schema nodes 1024, per-definition/schema 64 KiB,
/// aggregate encoded export 1 MiB. This does not allocate or parse source.
/// # Safety
/// Aligned writable output; failure preserves it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_data_set_plan_config_default(
    out: *mut OpenIec61850SclDataSetPlanConfig,
) -> i32 {
    if region(out, 1).is_none() {
        return ARGUMENT;
    }
    let value = OpenIec61850SclDataSetPlanConfig {
        core: OpenIec61850SclConfig {
            compatibility_policy: crate::OPENIEC61850_SCL_POLICY_EXACT,
            edition: crate::OPENIEC61850_SCL_EDITION_2_0,
            reserved_0: [0; 6],
            max_document_octets: 4 * 1024 * 1024,
            max_depth: 64,
            max_attributes: 64,
            max_name_octets: 256,
            max_text_octets: 1024 * 1024,
            max_ieds: 4096,
            max_substations: 4096,
            max_connected_ap_references: 16384,
        },
        document_kind: 1,
        maximum_graph_nodes: 65536,
        maximum_array_count: 4096,
        maximum_variables: 1024,
        maximum_members: 1024,
        maximum_identifier_bytes: 256,
        maximum_depth: 32,
        maximum_nodes: 1024,
        maximum_definition_bytes: 65536,
        maximum_schema_bytes: 65536,
        maximum_encoded_bytes: 1024 * 1024,
    };
    unsafe {
        out.write(value);
    }
    0
}
pub(crate) unsafe fn read<'a>(
    plan: *const OpenIec61850SclDataSetPlan,
) -> Result<&'a OpenIec61850SclDataSetPlan, i32> {
    if plan.is_null() || region(plan, 1).is_none() {
        return Err(ARGUMENT);
    }
    Ok(unsafe { &*plan })
}
pub(crate) fn overlaps(
    plan: &OpenIec61850SclDataSetPlan,
    address: *const u8,
    length: usize,
) -> bool {
    crate::ranges_overlap(
        ptr::from_ref(plan).cast(),
        mem::size_of_val(plan),
        address,
        length,
    ) || plan.plan.overlaps_storage(address, length)
}
fn limits(c: OpenIec61850SclDataSetPlanConfig) -> Option<SclBuildLimits> {
    let core = c.core;
    if core.reserved_0 != [0; 6]
        || [
            core.max_document_octets,
            core.max_depth,
            core.max_attributes,
            core.max_name_octets,
            core.max_text_octets,
            core.max_ieds,
            core.max_substations,
            core.max_connected_ap_references,
            c.maximum_graph_nodes,
        ]
        .contains(&0)
        || core.max_document_octets > 64 * 1024 * 1024
        || c.maximum_array_count == 0
        || !(1..=1024).contains(&c.maximum_variables)
        || !(1..=1024).contains(&c.maximum_members)
        || !(1..=1024).contains(&c.maximum_identifier_bytes)
        || !(1..=32).contains(&c.maximum_depth)
        || !(1..=65536).contains(&c.maximum_nodes)
        || !(1..=1_048_576).contains(&c.maximum_schema_bytes)
        || !(1..=1_048_576).contains(&c.maximum_definition_bytes)
        || !(1..=67_108_864).contains(&c.maximum_encoded_bytes)
    {
        return None;
    }
    let validation = crate::scl::validation_limits(core);
    let n = c.maximum_graph_nodes;
    Some(SclBuildLimits {
        engineering: EngineeringLimits {
            xml: validation.xml,
            nodes: n,
        },
        runtime: RuntimeLimits {
            validation,
            max_access_points: n,
            max_logical_devices: n,
            max_logical_nodes: n,
            max_lnode_types: n,
        },
        types: TypeModelLimits {
            validation,
            max_types_per_kind: n,
            max_members: n,
            max_array_count: c.maximum_array_count,
            max_initial_values: n,
        },
        instances: InstanceLimits {
            max_nodes: n,
            max_overrides: n,
            max_path_depth: c.maximum_depth,
            max_values: n,
        },
        model: FixedModelLimits {
            max_variables: c.maximum_variables,
            max_identifier_length: c.maximum_identifier_bytes,
            max_identity_length: c.maximum_identifier_bytes,
        },
    })
}
unsafe fn bytes<'a>(span: OpenIec61850Bytes, maximum: usize) -> Result<&'a [u8], i32> {
    if span.length == 0 || span.length > maximum || region(span.data, span.length).is_none() {
        return Err(ARGUMENT);
    }
    Ok(unsafe { slice::from_raw_parts(span.data, span.length) })
}
unsafe fn text<'a>(span: OpenIec61850Bytes, maximum: usize) -> Result<&'a str, i32> {
    std::str::from_utf8(unsafe { bytes(span, maximum) }?).map_err(|_| ARGUMENT)
}
/// Construct an offline owned plan with the original SCL/type/FCDA engine. May allocate.
/// Output handle is published only on success; structured source/export errors write result.
/// No runtime model/LCB changes, automatic source authenticity claims or cancellation callbacks.
/// # Safety
/// Readable initialized inputs; aligned writable outputs disjoint from every input and each
/// other. Do not overwrite a live handle. Serialized call; no input pointer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_data_set_plan_create(
    config: OpenIec61850SclDataSetPlanConfig,
    input: OpenIec61850SclDataSetPlanInput,
    out: *mut *mut OpenIec61850SclDataSetPlan,
    result: *mut OpenIec61850SclDataSetPlanResult,
) -> i32 {
    crate::application::boundary(|| {
        let (Some(a), Some(b)) = (region(out, 1), region(result, 1)) else {
            return Err(ARGUMENT);
        };
        if !separate(&[a, b]) {
            return Err(ARGUMENT);
        }
        for span in [
            input.xml,
            input.ied,
            input.access_point,
            input.reference,
            input.vendor,
            input.model,
            input.revision,
        ] {
            let Some(r) = region(span.data, span.length) else {
                return Err(ARGUMENT);
            };
            if !separate(&[r, a, b]) {
                return Err(ARGUMENT);
            }
        }
        let build_limits = limits(config).ok_or(ARGUMENT)?;
        let core = config.core;
        let policy = crate::scl::compatibility_policy(core.compatibility_policy, core.edition)
            .ok_or(ARGUMENT)?;
        let kind = crate::scl::document_kind(config.document_kind).ok_or(ARGUMENT)?;
        let m = config.maximum_identifier_bytes;
        let request = SclCallerDataSetPlanRequest {
            kind,
            policy,
            selection: SclServerSelection {
                ied_name: unsafe { text(input.ied, m) }?,
                access_point_name: unsafe { text(input.access_point, m) }?,
            },
            reference: unsafe { text(input.reference, m.saturating_mul(2).saturating_add(1)) }?,
            vendor: unsafe { bytes(input.vendor, m) }?,
            model: unsafe { bytes(input.model, m) }?,
            revision: unsafe { bytes(input.revision, m) }?,
            build_limits,
            plan_limits: CallerDataSetPlanLimits {
                definition: VariableAccessLimits {
                    max_items: config.maximum_members,
                    max_identifier_length: m,
                    max_alternate_access_depth: config.maximum_depth,
                    ..VariableAccessLimits::default()
                },
                types: TypeLimits {
                    max_pdu_size: config.maximum_schema_bytes,
                    max_identifier_length: m,
                    max_depth: config.maximum_depth,
                    max_nodes: config.maximum_nodes,
                },
                maximum_encoded_bytes: config.maximum_encoded_bytes,
            },
        };
        let xml = unsafe { bytes(input.xml, core.max_document_octets) }?;
        let plan = match caller_data_set_plan_from_document(xml, request) {
            Ok(plan) => plan,
            Err(error) => {
                let (status, value) = diagnostics::failure(&error);
                unsafe {
                    result.write(value);
                }
                return Err(status);
            }
        };
        if plan.encoded_definition().len() > config.maximum_definition_bytes {
            unsafe {
                result.write(OpenIec61850SclDataSetPlanResult {
                    diagnostic: 14,
                    ..Default::default()
                });
            }
            return Err(RESOURCE);
        }
        let value = OpenIec61850SclDataSetPlanResult {
            diagnostic: 0,
            source: OpenIec61850FrameSpan::default(),
            members: plan.schemas().len(),
            definition_bytes: plan.encoded_definition().len(),
            encoded_bytes: plan.encoded_definition().len()
                + plan.schemas().iter().map(Vec::len).sum::<usize>(),
        };
        let handle = Box::new(OpenIec61850SclDataSetPlan { origin: None, plan });
        unsafe {
            out.write(Box::into_raw(handle));
            result.write(value);
        }
        Ok(())
    })
}
/// Destroy one idle original owned plan; null is ignored. Installed lists contain independent
/// copies and remain valid. The handle is unusable afterwards; no model/control is changed.
/// # Safety
/// Null or the exact live original handle with no active calls or borrowed views; destroy once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_data_set_plan_destroy(
    plan: *mut OpenIec61850SclDataSetPlan,
) {
    if !plan.is_null() {
        unsafe {
            drop(Box::from_raw(plan));
        }
    }
}
