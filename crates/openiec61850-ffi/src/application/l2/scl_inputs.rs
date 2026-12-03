//! Owned C SCL multicast plans over the shared Rust resolver and Ethernet runtime.
use super::{NoPort, OpenIec61850L2Subscriber, sample_layout};
use crate::application::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT, OpenIec61850Bytes,
    boundary, bytes, copy_result, handle, output,
    scl_inputs::{OpenIec61850SclInputSelection, entries},
    text,
};
use openiec61850_ethernet::{
    MacAddress, goose::GooseSubscriberConfig, runtime::EthernetRuntime,
    sampled_values::SampledValuesSubscriberConfig,
};
use openiec61850_scl::{
    engineering::{
        ControlBlockKind, EngineeringDocument, EngineeringLimits, InputArraySelection,
        PublisherBindingLimits,
    },
    model::DocumentKind,
    version::CompatibilityPolicy,
};
use openiec61850_server::multicast::SclMulticastInputs;

/// SCL construction input for one GOOSE/SV publisher, all spans/arrays copied.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclMulticastInput {
    /// Complete XML, at most 4 MiB.
    pub xml: OpenIec61850Bytes,
    /// Explicit extension icd/cid/scd/iid/sed.
    pub kind: OpenIec61850Bytes,
    /// Exact edition selector 1,20,21,22, matching model_create.
    pub edition: u32,
    /// ExtRef rows, readable for row_count entries.
    pub rows: *const usize,
    /// 1..4096 unique rows from one explicit multicast publisher.
    pub row_count: usize,
    /// Optional explicit terminal-array choices.
    pub selections: *const OpenIec61850SclInputSelection,
    /// 0..4096 choices; NULL only for zero entries.
    pub selection_count: usize,
    /// Explicit ConnectedAP index in EngineeringDocument.communication.
    pub endpoint: usize,
}
/// Owns immutable multicast input metadata and exact SCL partition, without opening a port.
pub struct OpenIec61850SclMulticastInputs {
    pub(in crate::application) plan: SclMulticastInputs,
    origin: Option<std::sync::Arc<()>>,
}
impl OpenIec61850SclMulticastInputs {
    pub(crate) fn from_prepared(plan: SclMulticastInputs, origin: std::sync::Arc<()>) -> Self {
        Self {
            plan,
            origin: Some(origin),
        }
    }
    pub(crate) fn from_engineering_paths(
        graph: &EngineeringDocument,
        rows: &[usize],
        choices: &[openiec61850_scl::engineering::InputPathArraySelection],
        endpoint: usize,
        origin: Option<std::sync::Arc<()>>,
    ) -> Result<Self, i32> {
        let plan = SclMulticastInputs::from_document_paths(
            graph,
            rows,
            choices,
            endpoint,
            PublisherBindingLimits::default(),
        )
        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        Ok(Self { plan, origin })
    }
    pub(crate) fn array_projection(
        &self,
        row: usize,
        step: usize,
    ) -> Result<crate::OpenIec61850SclArrayProjection, i32> {
        crate::application::scl_inputs::describe_array(
            self.plan
                .inputs()
                .get(row)
                .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            step,
        )
    }
    pub(crate) fn from_engineering(
        graph: &EngineeringDocument,
        rows: &[usize],
        choices: &[InputArraySelection],
        endpoint: usize,
        origin: Option<std::sync::Arc<()>>,
    ) -> Result<Self, i32> {
        let plan = SclMulticastInputs::from_document(
            graph,
            rows,
            choices,
            endpoint,
            PublisherBindingLimits::default(),
        )
        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        Ok(Self { plan, origin })
    }
    pub(crate) fn matches_engineering(&self, origin: &std::sync::Arc<()>) -> bool {
        self.origin
            .as_ref()
            .is_some_and(|stored| std::sync::Arc::ptr_eq(stored, origin))
    }
}
/// Copied partition and selected-row metadata; pointers are not returned.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastProjection {
    /// 1=GOOSE,2=SV.
    pub protocol: u32,
    /// Exact destination MAC.
    pub destination: [u8; 6],
    /// Exact APPID.
    pub app_id: u16,
    /// 0..4094 VLAN; 65535 explicitly means untagged.
    pub vlan_id: u16,
    /// Required SCL ConfRev.
    pub revision: u32,
    /// Full publisher column count, including unselected columns.
    pub members: usize,
    /// Number of selected rows.
    pub inputs: usize,
    /// Original ExtRef row.
    pub input: usize,
    /// Publisher column.
    pub member: usize,
    /// Named component count.
    pub components: usize,
    /// 1 when array_index is an explicitly selected source element.
    pub has_array_index: u8,
    /// Source element index, zero when absent.
    pub array_index: u32,
    /// 1 when payload indexing follows component extraction; absent for indexed FCDA.
    pub has_payload_index: u8,
    /// Payload element index, zero when absent.
    pub payload_index: u32,
}
/// Explicit receive policy; SCL supplies identity, partition, count and ConfRev.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclMulticastPolicy {
    /// Required receiving interface; zero accepts any/absent metadata.
    pub interface_index: u32,
    /// 0=source unconstrained,1=pin source MAC. Other values reject.
    pub has_source: u8,
    /// Source MAC when has_source=1.
    pub source: [u8; 6],
    /// GOOSE maximum TTL in milliseconds; positive for GOOSE.
    pub maximum_ttl_ms: u32,
    /// 0/1 simulation policy for GOOSE.
    pub accept_simulation: u8,
    /// 0/1 commissioning policy for GOOSE.
    pub accept_needs_commissioning: u8,
    /// SV counter modulus, 3..65536.
    pub sample_count_wrap: u32,
    /// 0/1 synchronization policy for SV.
    pub accept_unsynchronized: u8,
    /// 0=require absent SV DataSet,1=require exact SCL DataSet.
    pub data_set_present: u8,
    /// Explicit SV field codes as in OpenIec61850L2Config, at most 1024 fields.
    pub sample_types: OpenIec61850Bytes,
}
/// Create an immutable multicast plan atomically. No input pointers retained; no I/O.
/// On failure output is untouched. Publisher and endpoint are explicit; ambiguity rejects.
/// # Safety
/// Readable initialized spans/arrays; output aligned/writable and disjoint from inputs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_inputs_create(
    input: OpenIec61850SclMulticastInput,
    out: *mut *mut OpenIec61850SclMulticastInputs,
) -> i32 {
    boundary(|| {
        if out.is_null() || !out.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let xml = unsafe { bytes(input.xml, 4 * 1024 * 1024)? };
        let kind = DocumentKind::from_extension(&unsafe { text(input.kind, 4)? })
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let edition = crate::application::model_edition(input.edition)?;
        let rows = unsafe { entries(input.rows, input.row_count)? };
        let selections = unsafe { entries(input.selections, input.selection_count)? }
            .into_iter()
            .map(|choice| InputArraySelection {
                input: choice.input,
                index: choice.index,
            })
            .collect::<Vec<_>>();
        let graph = EngineeringDocument::parse(
            &xml,
            kind,
            CompatibilityPolicy::Exact(edition),
            EngineeringLimits::default(),
        )
        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let plan = OpenIec61850SclMulticastInputs::from_engineering(
            &graph,
            &rows,
            &selections,
            input.endpoint,
            None,
        )?;
        unsafe { output(out, plan) }
    })
}
/// Copy scalar metadata for one selected row in requested order. No state changes on failure.
/// # Safety
/// Exclusive live plan; writable aligned output disjoint from all plan allocations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_inputs_projection(
    plan: *mut OpenIec61850SclMulticastInputs,
    index: usize,
    out: *mut OpenIec61850SclMulticastProjection,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || crate::ranges_overlap(
                plan.cast(),
                std::mem::size_of::<OpenIec61850SclMulticastInputs>(),
                out.cast(),
                std::mem::size_of::<OpenIec61850SclMulticastProjection>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let plan = &unsafe { handle(plan)? }.plan;
        let row = plan
            .inputs()
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let partition = plan.admission();
        let value = OpenIec61850SclMulticastProjection {
            protocol: if plan.kind() == ControlBlockKind::Goose {
                1
            } else {
                2
            },
            destination: partition.destination.octets(),
            app_id: partition.app_id,
            vlan_id: partition
                .vlan
                .map_or(u16::MAX, openiec61850_ethernet::VlanId::get),
            revision: plan.configuration_revision(),
            members: plan.members(),
            inputs: plan.inputs().len(),
            input: row.input.input,
            member: row.member,
            components: row.projection.len(),
            has_array_index: u8::from(row.array_index.is_some()),
            array_index: row.array_index.unwrap_or(0),
            has_payload_index: u8::from(row.payload_array_index.is_some()),
            payload_index: row.payload_array_index.unwrap_or(0),
        };
        unsafe {
            out.write(value);
        }
        Ok(())
    })
}
/// Copy text: field=0 wire control/stream identifier,1 DataSet,2 selected FC,3 component.
/// index selects a row for fields 2/3; component selects a path element for field 3.
/// Required length is returned on BUFFER_TOO_SMALL; the plan is preserved for retry.
/// # Safety
/// Exclusive live plan; valid writable buffer/required extents mutually disjoint from plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_inputs_text(
    plan: *mut OpenIec61850SclMulticastInputs,
    field: u32,
    index: usize,
    component: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let value = &unsafe { handle(plan)? }.plan;
        let result = match field {
            0 => value.wire_identifier(),
            1 => value.data_set(),
            2 => {
                &value
                    .inputs()
                    .get(index)
                    .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?
                    .functional_constraint
            }
            3 => value
                .inputs()
                .get(index)
                .and_then(|row| row.projection.get(component))
                .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        unsafe { copy_result(plan, result.as_bytes(), buffer, capacity, required) }
    })
}
/// Create a captured-frame subscriber from a plan and explicit receive policy.
/// The existing L2 feed/destroy API drives it; no capture port opens. Runtime copies all
/// identities/schema, so the plan and input spans may be destroyed after success.
/// Unsigned profile only; SV interpretation/scaling/field extraction remains application-defined.
/// # Safety
/// Exclusive live plan; readable policy spans and aligned writable output, all disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_create_from_scl(
    plan: *mut OpenIec61850SclMulticastInputs,
    policy: OpenIec61850SclMulticastPolicy,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Subscriber,
) -> i32 {
    unsafe { create(plan, policy, now_ms, out, None) }
}
/// Create an SCL-selected SV subscriber with an immutable explicit BER/fixed numeric selector.
/// Existing plan/config layouts and legacy BER construction remain unchanged. Unknown selectors
/// and GOOSE plans refuse before handle publication. Configuration/source/layout admission is
/// the same original runtime; no frame normalization, heuristic decoder or capture port is used.
/// # Safety
/// Same exclusive plan/readable-span/disjoint-output contract as the legacy constructor.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_create_from_scl_with_sv_encoding(
    plan: *mut OpenIec61850SclMulticastInputs,
    policy: OpenIec61850SclMulticastPolicy,
    numeric_encoding: u32,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Subscriber,
) -> i32 {
    let Ok(encoding) = crate::multicast_codec::profile(numeric_encoding) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe { create(plan, policy, now_ms, out, Some(encoding)) }
}
unsafe fn create(
    plan: *mut OpenIec61850SclMulticastInputs,
    policy: OpenIec61850SclMulticastPolicy,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Subscriber,
    encoding: Option<openiec61850_ethernet::apdu::SvNumericEncoding>,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || crate::ranges_overlap(
                plan.cast(),
                std::mem::size_of::<OpenIec61850SclMulticastInputs>(),
                out.cast(),
                std::mem::size_of::<*mut OpenIec61850L2Subscriber>(),
            )
            || policy.has_source > 1
            || policy.accept_simulation > 1
            || policy.accept_needs_commissioning > 1
            || policy.accept_unsynchronized > 1
            || policy.data_set_present > 1
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let plan = &unsafe { handle(plan)? }.plan;
        if encoding.is_some() && plan.kind() != ControlBlockKind::SampledValue {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let mut runtime = EthernetRuntime::new(NoPort, 1, 1522, now_ms)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let interface = (policy.interface_index != 0).then_some(policy.interface_index);
        let source = (policy.has_source == 1).then_some(MacAddress::new(policy.source));
        match plan.kind() {
            ControlBlockKind::Goose => {
                plan.attach_goose(
                    &mut runtime,
                    interface,
                    source,
                    GooseSubscriberConfig {
                        configuration_revision: plan.configuration_revision(),
                        maximum_time_allowed_to_live_ms: policy.maximum_ttl_ms,
                        accept_simulation: policy.accept_simulation == 1,
                        accept_needs_commissioning: policy.accept_needs_commissioning == 1,
                    },
                )
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            }
            ControlBlockKind::SampledValue => {
                let layout = sample_layout(unsafe { bytes(policy.sample_types, 1024)? })?;
                plan.attach_sample_with_encoding(
                    &mut runtime,
                    interface,
                    source,
                    policy.data_set_present == 1,
                    layout,
                    SampledValuesSubscriberConfig {
                        configuration_revision: plan.configuration_revision(),
                        sample_count_wrap: policy.sample_count_wrap,
                        max_sample_octets: 1400,
                        accept_unsynchronized: policy.accept_unsynchronized == 1,
                    },
                    encoding.unwrap_or(openiec61850_ethernet::apdu::SvNumericEncoding::BerInteger),
                )
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            }
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        }
        unsafe { output(out, OpenIec61850L2Subscriber { runtime }) }
    })
}
/// Destroy a plan; existing subscribers retain their own copied configuration. NULL is harmless.
/// # Safety
/// NULL or unique live plan, no concurrent calls and exactly one destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_inputs_destroy(
    plan: *mut OpenIec61850SclMulticastInputs,
) {
    if !plan.is_null() && plan.is_aligned() {
        unsafe {
            drop(Box::from_raw(plan));
        }
    }
}
