//! Explicit ExtRef publisher selection over the existing caller-polled Ethernet runtime.
use super::{
    Binding, ControlBlockKind, EngineeringDocument, MulticastError, preparation_checkpoint, runtime,
};
use alloc::{collections::BTreeSet, vec::Vec};
use openiec61850_ethernet::{
    MacAddress,
    apdu::SvNumericEncoding,
    goose::GooseSubscriberConfig,
    runtime::{Admission, EthernetRuntime},
    sample_layout::SampleLayout,
    sampled_values::SampledValuesSubscriberConfig,
};
use openiec61850_platform::EthernetPort;
use openiec61850_scl::engineering::{
    InputArraySelection, InputPathArraySelection, PublisherBinding, PublisherBindingLimits,
    PublisherInput,
};
fn legacy_error(error: MulticastError) -> MulticastError {
    match error {
        MulticastError::Engineering(error) => runtime(error),
        MulticastError::Resource(detail) => MulticastError::Configuration(detail),
        other => other,
    }
}

/// Owned multicast plan for selected ExtRef rows of one explicitly configured publisher.
/// No port opens and no subscription starts during preparation; projections retain input order.
pub struct SclMulticastInputs {
    binding: Binding,
    admission: Admission,
    members: usize,
    inputs: Vec<PublisherBinding>,
}
impl SclMulticastInputs {
    /// Bind selected input rows to one GOOSE/SV control and one explicit ConnectedAP endpoint.
    /// endpoint is an index in document.communication; multiple destinations reject rather
    /// than choosing the first. Interface/source metadata policy is supplied at attachment.
    /// # Errors
    /// Unbound/source-only/duplicate/mixed rows, wrong family, publisher membership,
    /// missing/ambiguous address, absent ConfRev or structural/resource limit failure.
    pub fn from_document(
        document: &EngineeringDocument,
        rows: &[usize],
        selections: &[InputArraySelection],
        endpoint: usize,
        limits: PublisherBindingLimits,
    ) -> Result<Self, MulticastError> {
        Self::from_document_cancellable(document, rows, selections, endpoint, limits, &mut || false)
            .map_err(legacy_error)
    }
    /// Prepare the same original multicast plan with shared type/binding/endpoint cancellation.
    /// # Errors
    /// Normal source/configuration failures or exact SCL_CANCELLED, without partial publication.
    pub fn from_document_cancellable(
        document: &EngineeringDocument,
        rows: &[usize],
        selections: &[InputArraySelection],
        endpoint: usize,
        limits: PublisherBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, MulticastError> {
        preparation_checkpoint(openiec61850_scl::SourceSpan { start: 0, end: 0 }, cancelled)?;
        if rows.is_empty() {
            return Err(MulticastError::Configuration("multicast input row limit"));
        }
        if rows.len() > limits.inputs.max_inputs {
            return Err(MulticastError::Resource("multicast input row limit"));
        }
        let resolved = document
            .resolve_publisher_bindings_selected_cancellable(limits, selections, cancelled)
            .map_err(MulticastError::Engineering)?;
        Self::admitted(document, rows, &resolved, endpoint, cancelled)
    }
    /// Prepare GOOSE/SV inputs with explicit intermediate/terminal source-array indices.
    /// Uses the ordinary endpoint/source/ConfRev lifecycle; no port opens during preparation.
    /// # Errors
    /// Invalid/missing array choices or the normal publisher/endpoint/row admission failures.
    pub fn from_document_paths(
        document: &EngineeringDocument,
        rows: &[usize],
        selections: &[InputPathArraySelection],
        endpoint: usize,
        limits: PublisherBindingLimits,
    ) -> Result<Self, MulticastError> {
        Self::from_document_paths_cancellable(
            document,
            rows,
            selections,
            endpoint,
            limits,
            &mut || false,
        )
        .map_err(legacy_error)
    }
    /// Prepare the same original multicast plan with shared type/binding/endpoint cancellation.
    /// # Errors
    /// Normal source/configuration failures or exact SCL_CANCELLED, without partial publication.
    pub fn from_document_paths_cancellable(
        document: &EngineeringDocument,
        rows: &[usize],
        selections: &[InputPathArraySelection],
        endpoint: usize,
        limits: PublisherBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, MulticastError> {
        preparation_checkpoint(openiec61850_scl::SourceSpan { start: 0, end: 0 }, cancelled)?;
        if rows.is_empty() {
            return Err(MulticastError::Configuration("multicast input row limit"));
        }
        if rows.len() > limits.inputs.max_inputs {
            return Err(MulticastError::Resource("multicast input row limit"));
        }
        let resolved = document
            .resolve_publisher_bindings_paths_cancellable(limits, selections, cancelled)
            .map_err(MulticastError::Engineering)?;
        Self::admitted(document, rows, &resolved, endpoint, cancelled)
    }
    fn admitted(
        document: &EngineeringDocument,
        rows: &[usize],
        resolved: &[PublisherInput],
        endpoint: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, MulticastError> {
        let mut seen = BTreeSet::new();
        let mut inputs = Vec::new();
        for row in rows {
            preparation_checkpoint(
                document
                    .inputs
                    .get(*row)
                    .and_then(|input| document.nodes.get(input.node))
                    .map_or(openiec61850_scl::SourceSpan { start: 0, end: 0 }, |node| {
                        node.span
                    }),
                cancelled,
            )?;
            if !seen.insert(*row) {
                return Err(MulticastError::Configuration(
                    "duplicate multicast input row",
                ));
            }
            let Some(PublisherInput::Publisher(input)) = resolved.get(*row) else {
                return Err(MulticastError::Configuration(
                    "input requires an explicit multicast publisher",
                ));
            };
            inputs.push(input.clone());
        }
        let control = inputs[0]
            .input
            .control
            .ok_or(MulticastError::Configuration("missing multicast publisher"))?;
        let set = inputs[0].data_set;
        if inputs
            .iter()
            .any(|input| input.input.control != Some(control) || input.data_set != set)
        {
            return Err(MulticastError::Configuration("mixed multicast publishers"));
        }
        let control_row = document
            .controls
            .get(control)
            .ok_or(MulticastError::Configuration("invalid control index"))?;
        if !matches!(
            control_row.kind,
            ControlBlockKind::Goose | ControlBlockKind::SampledValue
        ) {
            return Err(MulticastError::Configuration(
                "input publisher is not GOOSE/SV",
            ));
        }
        let node = document
            .nodes
            .get(control_row.node)
            .ok_or(MulticastError::Configuration("invalid control node"))?;
        if node.attribute("confRev").is_none() {
            return Err(MulticastError::Configuration(
                "explicit multicast ConfRev required",
            ));
        }
        if control_row.kind == ControlBlockKind::SampledValue
            && node.attribute("smvID").is_none_or(str::is_empty)
        {
            return Err(MulticastError::Configuration(
                "explicit SV stream identifier required",
            ));
        }
        let binding = Binding::parse_selected_cancellable(
            document,
            control,
            control_row.kind,
            Some(endpoint),
            cancelled,
        )?;
        let members = document
            .data_sets
            .get(set)
            .ok_or(MulticastError::Configuration("invalid data set index"))?
            .members
            .len();
        if members == 0 {
            return Err(MulticastError::Configuration(
                "multicast data set size limit",
            ));
        }
        if members > 4096 {
            return Err(MulticastError::Resource("multicast data set size limit"));
        }
        let admission = Admission {
            interface: None,
            destination: binding.destination,
            source: None,
            vlan: binding.vlan.map(|tag| tag.vlan_id),
            app_id: binding.app_id,
        };
        preparation_checkpoint(node.span, cancelled)?;
        Ok(Self {
            binding,
            admission,
            members,
            inputs,
        })
    }
    /// GOOSE or sampled values; MMS report plans are rejected at construction.
    pub const fn kind(&self) -> ControlBlockKind {
        self.binding.kind
    }
    /// Full declared publisher column count, including columns not selected by these inputs.
    pub const fn members(&self) -> usize {
        self.members
    }
    /// Pinned ConfRev from the selected control.
    pub const fn configuration_revision(&self) -> u32 {
        self.binding.revision
    }
    /// Ordered column/component/terminal-array metadata; application interprets payload values.
    pub fn inputs(&self) -> &[PublisherBinding] {
        &self.inputs
    }
    /// Exact selected destination/VLAN/APPID. VLAN None means untagged, never a wildcard.
    pub fn admission(&self) -> &Admission {
        &self.admission
    }
    /// Exact declared DataSet reference; optional SV wire presence is chosen at attachment.
    pub fn data_set(&self) -> &str {
        &self.binding.data_set
    }
    /// GOOSE control reference or SV stream ID used for exact wire admission.
    pub fn wire_identifier(&self) -> &str {
        if self.binding.kind == ControlBlockKind::Goose {
            &self.binding.reference
        } else {
            &self.binding.identifier
        }
    }
    /// Compile automatic named/terminal-array extraction for admitted MMS/GOOSE column schemas.
    /// Schemas describe full DataSet output columns after FCDA selection, in publisher order.
    /// Caller authenticates/version-checks their provenance; raw SV schema conversion is separate.
    /// # Errors
    /// Wrong full column count, unsupported type/profile, source/cardinality or resource mismatch.
    pub fn value_projection(
        &self,
        schemas: &[openiec61850_mms::variable_access::type_description::TypeDescription],
        limits: openiec61850_mms::ied::scl_values::InputProjectionLimits,
    ) -> Result<openiec61850_mms::ied::scl_values::InputValueProjection, MulticastError> {
        if schemas.len() != self.members {
            return Err(MulticastError::Configuration(
                "multicast projection full schema count",
            ));
        }
        openiec61850_mms::ied::scl_values::InputValueProjection::new(&self.inputs, schemas, limits)
            .map_err(MulticastError::Configuration)
    }
    fn selected_admission(&self, interface: Option<u32>, source: Option<MacAddress>) -> Admission {
        Admission {
            interface,
            source,
            ..self.admission.clone()
        }
    }
    /// Compile explicit raw-SV field-to-column mapping over admitted full output schemas.
    /// No layout, scaling or quality interpretation is inferred from the SCL model.
    /// # Errors
    /// Wrong publisher family/count or scalar/mapping/source/resource mismatch.
    pub fn sample_projection(
        &self,
        schemas: &[openiec61850_mms::variable_access::type_description::TypeDescription],
        mappings: &[super::SampleColumnMapping],
        layout: &SampleLayout,
        limits: openiec61850_mms::ied::scl_values::InputProjectionLimits,
    ) -> Result<super::SampleValueProjection, MulticastError> {
        if self.kind() != ControlBlockKind::SampledValue || schemas.len() != self.members {
            return Err(MulticastError::Configuration(
                "SV projection family/full column count",
            ));
        }
        super::SampleValueProjection::new(&self.inputs, schemas, mappings, layout, limits)
            .map_err(MulticastError::Configuration)
    }
    /// Add a GOOSE subscription to an already opened application-owned runtime.
    /// ConfRev, control reference, DataSet and full count come from SCL. TTL, simulation,
    /// commissioning and optional interface/source constraints remain explicit caller policy.
    /// Returned index is stable; use inputs() to map selected rows in delivery callbacks.
    /// # Errors
    /// Wrong family, duplicate partition or runtime quota/configuration failure; no partial addition.
    pub fn attach_goose<P: EthernetPort>(
        &self,
        receiver: &mut EthernetRuntime<P>,
        interface: Option<u32>,
        source: Option<MacAddress>,
        mut policy: GooseSubscriberConfig,
    ) -> Result<usize, MulticastError> {
        if self.binding.kind != ControlBlockKind::Goose {
            return Err(MulticastError::Configuration("GOOSE input family required"));
        }
        policy.configuration_revision = self.binding.revision;
        receiver
            .add_goose(
                self.selected_admission(interface, source),
                self.binding.reference.clone(),
                self.binding.data_set.clone(),
                self.members
                    .try_into()
                    .map_err(|_| MulticastError::Configuration("GOOSE member count"))?,
                policy,
            )
            .map_err(runtime)
    }
    /// Add an SV subscription with the application's explicit raw sample schema and counter policy.
    /// The profile supplies wire field order/widths, scaling and synchronization policy; no CDC
    /// layout is guessed from FCDA count, bType or sample size. data_set_present explicitly selects
    /// whether the ASDU must carry the exact SCL DataSet or must omit it. Caller uses column/path
    /// metadata to declare its own field extraction; this method does not synthesize field mappings.
    /// # Errors
    /// Wrong family, invalid layout/policy, duplicate partition or registry/resource failure.
    pub fn attach_sample<P: EthernetPort>(
        &self,
        receiver: &mut EthernetRuntime<P>,
        interface: Option<u32>,
        source: Option<MacAddress>,
        data_set_present: bool,
        layout: SampleLayout,
        policy: SampledValuesSubscriberConfig,
    ) -> Result<usize, MulticastError> {
        self.attach_sample_with_encoding(
            receiver,
            interface,
            source,
            data_set_present,
            layout,
            policy,
            SvNumericEncoding::BerInteger,
        )
    }
    /// Attach an immutable explicit SV numeric profile through the original selected admission.
    /// SCL ConfRev remains authoritative; no wire rewriting or numeric format inference occurs.
    /// # Errors
    /// Wrong family, invalid raw layout/policy, duplicate partition or runtime resource refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep raw layout, receive policy and independent wire profile explicit"
    )]
    pub fn attach_sample_with_encoding<P: EthernetPort>(
        &self,
        receiver: &mut EthernetRuntime<P>,
        interface: Option<u32>,
        source: Option<MacAddress>,
        data_set_present: bool,
        layout: SampleLayout,
        mut policy: SampledValuesSubscriberConfig,
        encoding: SvNumericEncoding,
    ) -> Result<usize, MulticastError> {
        if self.binding.kind != ControlBlockKind::SampledValue {
            return Err(MulticastError::Configuration("SV input family required"));
        }
        policy.configuration_revision = self.binding.revision;
        receiver
            .add_sample_with_encoding(
                self.selected_admission(interface, source),
                self.binding.identifier.clone(),
                data_set_present.then(|| self.binding.data_set.clone()),
                layout,
                policy,
                encoding,
            )
            .map_err(runtime)
    }
}
