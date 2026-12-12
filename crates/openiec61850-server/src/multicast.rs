//! SCL-bound multicast controls and application-polled Ethernet publishers.
//! IEC 61850-8-1/-9-2 Ed.2.1; PROVISIONAL. No network interface opens implicitly.
use crate::fixed_model::{FixedMmsModel, FixedModelError, FixedVariable};
use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use openiec61850_ethernet::{
    self as ethernet, MacAddress, VlanId, VlanPriority, VlanTag,
    apdu::{self, ApduLimits, GoosePdu, SampledValuesAsdu},
    goose::{GoosePublisher, GoosePublisherConfig, GooseTransmission, ManualGoosePublisher},
    sampled_values::{SampledValuesPublisher, SampledValuesPublisherConfig},
};
use openiec61850_mms::{
    data::{Data, encode_data},
    variable_access::{
        AccessResult, ObjectName, VariableSpecification, type_description::TypeDescription,
    },
};
use openiec61850_scl::engineering::{
    ControlBlockKind, EngineeringDocument, EthernetDestinationError,
};
mod inputs;
pub use inputs::SclMulticastInputs;
mod schema;
pub use schema::{
    SclGooseStreamOptions, SclMulticastDelivery, SclMulticastStream, SclMulticastStreamError,
    SclMulticastStreamState, SclSampleStreamOptions,
};
pub use schema::{
    SclMulticastConnectionId, SclMulticastConnectionRefusal, SclMulticastGroup,
    SclMulticastGroupError, SclMulticastGroupPoll, SclMulticastReleasedConnection,
    SclMulticastStreamId, SclMulticastStreamRefusal, SclMulticastStreamStatistics,
};
pub use schema::{SclMulticastGroupLimits, SclMulticastGroupUsage};
pub use schema::{
    SclMulticastSchemaAdmission, SclMulticastSchemaEvent, SclMulticastSchemaLimits,
    SclMulticastSchemaSnapshot, SclMulticastSchemaSource,
};
pub use schema::{
    SclPhysicalBinding, SclPhysicalDefinition, SclPhysicalDelivery, SclPhysicalError,
    SclPhysicalIngress, SclPhysicalLimits, SclPhysicalMapping, SclPhysicalMetadata,
    SclPhysicalParameter, SclPhysicalParameterField, SclPhysicalParameterProvenance,
    SclPhysicalPathParameter, SclPhysicalPathProvenance, SclPhysicalPollError, SclPhysicalRole,
    SclPhysicalRoleProvenance, SclPhysicalSpec, SclPhysicalState,
};
mod sample_projection;
pub use sample_projection::{SampleColumnMapping, SampleValueProjection};

/// Publisher configuration, model, acquisition or encoding failure.
#[derive(Debug)]
pub enum MulticastError {
    /// Missing/unsupported SCL configuration.
    Configuration(&'static str),
    /// Original SCL source/cancellation failure during inactive plan preparation.
    Engineering(openiec61850_scl::engineering::EngineeringError),
    /// Explicit inactive plan row/member quota exceeded.
    Resource(&'static str),
    /// Live data-set/model operation failed.
    Model(FixedModelError),
    /// Scheduler, acquisition or bounded wire encoder failed.
    Runtime(String),
}
impl core::fmt::Display for MulticastError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Configuration(s) | Self::Resource(s) => f.write_str(s),
            Self::Engineering(error) => error.fmt(f),
            Self::Model(e) => e.fmt(f),
            Self::Runtime(s) => f.write_str(s),
        }
    }
}
impl core::error::Error for MulticastError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Engineering(error) => Some(error),
            Self::Model(error) => Some(error),
            _ => None,
        }
    }
}
fn preparation_checkpoint(
    span: openiec61850_scl::SourceSpan,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), MulticastError> {
    if cancelled() {
        Err(MulticastError::Engineering(
            openiec61850_scl::engineering::EngineeringError {
                span,
                code: "SCL_CANCELLED",
                detail: String::from("operation cancelled"),
            },
        ))
    } else {
        Ok(())
    }
}
impl From<FixedModelError> for MulticastError {
    fn from(e: FixedModelError) -> Self {
        Self::Model(e)
    }
}
fn runtime(e: impl core::fmt::Display) -> MulticastError {
    MulticastError::Runtime(e.to_string())
}

#[derive(Clone)]
struct Binding {
    domain: Vec<u8>,
    base: Vec<u8>,
    enable: Vec<u8>,
    reference: String,
    data_set: String,
    identifier: String,
    destination: MacAddress,
    vlan: Option<VlanTag>,
    app_id: u16,
    revision: u32,
    kind: ControlBlockKind,
}
impl Binding {
    fn parse(
        document: &EngineeringDocument,
        index: usize,
        kind: ControlBlockKind,
    ) -> Result<Self, MulticastError> {
        Self::parse_selected(document, index, kind, None)
    }
    fn parse_selected(
        document: &EngineeringDocument,
        index: usize,
        kind: ControlBlockKind,
        endpoint: Option<usize>,
    ) -> Result<Self, MulticastError> {
        Self::parse_selected_cancellable(document, index, kind, endpoint, &mut || false)
    }
    #[allow(
        clippy::too_many_lines,
        reason = "One original control parser validates configuration and cancellation before atomic binding publication"
    )]
    fn parse_selected_cancellable(
        document: &EngineeringDocument,
        index: usize,
        kind: ControlBlockKind,
        endpoint: Option<usize>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, MulticastError> {
        preparation_checkpoint(openiec61850_scl::SourceSpan { start: 0, end: 0 }, cancelled)?;
        let control = document
            .controls
            .get(index)
            .filter(|c| c.kind == kind)
            .ok_or(MulticastError::Configuration("SCL control family mismatch"))?;
        let node = document
            .nodes
            .get(control.node)
            .ok_or(MulticastError::Configuration("invalid SCL control node"))?;
        let (control_element, destination_element) = match kind {
            ControlBlockKind::Goose => ("GSEControl", "GSE"),
            ControlBlockKind::SampledValue => ("SampledValueControl", "SMV"),
            _ => return Err(MulticastError::Configuration("SCL control family mismatch")),
        };
        if node.opaque
            || node.name != control_element
            || node.attribute("name") != Some(control.name.as_str())
            || document.owner(control.node).as_ref() != Some(&control.owner)
        {
            return Err(MulticastError::Configuration(
                "SCL control node does not match its declaration",
            ));
        }
        document
            .access_point_index_cancellable(cancelled)
            .map_err(MulticastError::Engineering)?
            .resolve(&control.owner.ied, &control.owner.access_point)
            .map_err(|issue| {
                MulticastError::Configuration(match issue {
                    openiec61850_scl::engineering::AccessPointLookupError::Missing => {
                        "missing SCL publisher access point"
                    }
                    openiec61850_scl::engineering::AccessPointLookupError::Ambiguous => {
                        "ambiguous SCL publisher access point"
                    }
                })
            })?;
        if kind == ControlBlockKind::Goose
            && !matches!(node.attribute("type"), None | Some("GOOSE"))
        {
            return Err(MulticastError::Configuration(
                "unsupported GSE control type",
            ));
        }
        if endpoint.is_some_and(|index| index >= document.communication.len()) {
            return Err(MulticastError::Configuration(
                "invalid communication endpoint",
            ));
        }
        let mut destination = None;
        for (ap_index, ap) in document.communication.iter().enumerate() {
            preparation_checkpoint(ap.span, cancelled)?;
            if endpoint.is_some_and(|selected| selected != ap_index) {
                continue;
            }
            for candidate in &ap.controls {
                preparation_checkpoint(
                    document
                        .nodes
                        .get(candidate.node)
                        .map_or(ap.span, |node| node.span),
                    cancelled,
                )?;
                if candidate.control == index && candidate.kind == kind {
                    let valid = document.nodes.get(candidate.node).is_some_and(|entry| {
                        !entry.opaque
                            && entry.name == destination_element
                            && entry.attribute("ldInst")
                                == Some(control.owner.logical_device.as_str())
                            && entry.attribute("cbName") == Some(control.name.as_str())
                            && entry
                                .parent
                                .and_then(|parent| document.nodes.get(parent))
                                .is_some_and(|parent| {
                                    !parent.opaque
                                        && parent.name == "ConnectedAP"
                                        && parent.span == ap.span
                                        && parent.attribute("iedName") == Some(ap.ied.as_str())
                                        && parent.attribute("apName")
                                            == Some(ap.access_point.as_str())
                                        && parent
                                            .parent
                                            .and_then(|index| document.nodes.get(index))
                                            .is_some_and(|subnetwork| {
                                                !subnetwork.opaque
                                                    && subnetwork.name == "SubNetwork"
                                                    && subnetwork.attribute("name")
                                                        == Some(ap.subnetwork.as_str())
                                            })
                                })
                    });
                    if !valid
                        || ap.ied != control.owner.ied
                        || ap.access_point != control.owner.access_point
                    {
                        return Err(MulticastError::Configuration(
                            "SCL destination node does not match its declaration",
                        ));
                    }
                    if destination.replace(candidate).is_some() {
                        return Err(MulticastError::Configuration(
                            "ambiguous SCL communication destination",
                        ));
                    }
                }
            }
        }
        let destination = destination.ok_or(MulticastError::Configuration(
            "SCL control lacks a communication destination",
        ))?;
        let address = destination.ethernet_destination().map_err(|error| {
            use EthernetDestinationError::{Invalid, MacLength, Missing};
            MulticastError::Configuration(match error {
                Missing("MAC-Address") => "MAC-Address required",
                Missing("APPID") => "APPID required",
                Invalid("MAC-Address") => "invalid MAC-Address",
                Invalid("APPID") => "invalid APPID",
                Invalid("VLAN-ID") => "invalid VLAN-ID",
                Invalid("VLAN-PRIORITY") => "invalid VLAN-PRIORITY",
                MacLength => "invalid MAC length",
                _ => "invalid Ethernet destination",
            })
        })?;
        let destination = MacAddress::new(address.mac);
        if kind == ControlBlockKind::Goose && !destination.is_multicast() {
            return Err(MulticastError::Configuration(
                "GOOSE destination must be multicast",
            ));
        }
        let app_id = address.app_id;
        let vlan = address
            .vlan_id
            .and_then(VlanId::new)
            .map(|vlan_id| VlanTag {
                vlan_id,
                priority: VlanPriority::new(address.vlan_priority.unwrap_or(4))
                    .expect("validated VLAN priority"),
                drop_eligible: false,
            });

        let multicast = node
            .boolean_attribute("multicast")
            .map_err(|_| MulticastError::Configuration("invalid multicast flag"))?
            .unwrap_or(true);
        if kind == ControlBlockKind::SampledValue && destination.is_multicast() != multicast {
            return Err(MulticastError::Configuration(
                "SV destination differs from multicast declaration",
            ));
        }
        let fc = match kind {
            ControlBlockKind::Goose => "GO",
            _ if multicast => "MS",
            _ => "US",
        };
        let domain = control.owner.domain();
        let base = format!("{}${fc}${}", control.owner.logical_node, control.name);
        let enable = format!(
            "{base}${}",
            if kind == ControlBlockKind::Goose {
                "GoEna"
            } else {
                "SvEna"
            }
        );
        let data_set = control
            .data_set
            .as_ref()
            .ok_or(MulticastError::Configuration("publisher data set required"))?;
        let data_set = format!("{domain}/{}${data_set}", control.owner.logical_node);
        let identifier = node
            .attribute(if kind == ControlBlockKind::Goose {
                "appID"
            } else {
                "smvID"
            })
            .unwrap_or(&control.name)
            .to_owned();
        let revision = node
            .unsigned_attribute("confRev")
            .map_err(|_| MulticastError::Configuration("invalid confRev"))?
            .unwrap_or(1);
        preparation_checkpoint(node.span, cancelled)?;
        Ok(Self {
            reference: format!("{domain}/{base}"),
            domain: domain.into_bytes(),
            base: base.into_bytes(),
            enable: enable.into_bytes(),
            data_set,
            identifier,
            destination,
            vlan,
            app_id,
            revision,
            kind,
        })
    }
    fn install(&self, model: &mut FixedMmsModel) -> Result<(), MulticastError> {
        model.encode_data_set(&self.data_set, ApduLimits::default().max_data_octets)?;
        let id_name = if self.kind == ControlBlockKind::Goose {
            "GoID"
        } else {
            "SvID"
        };
        let fields = [
            (
                if self.kind == ControlBlockKind::Goose {
                    "GoEna"
                } else {
                    "SvEna"
                },
                Data::Boolean(false),
                TypeDescription::Boolean,
            ),
            (
                "DatSet",
                Data::VisibleString(self.data_set.as_bytes()),
                TypeDescription::VisibleString(-129),
            ),
            (
                "ConfRev",
                Data::Unsigned(u64::from(self.revision)),
                TypeDescription::Unsigned(32),
            ),
            (
                id_name,
                Data::VisibleString(self.identifier.as_bytes()),
                TypeDescription::VisibleString(-129),
            ),
            ("NdsCom", Data::Boolean(false), TypeDescription::Boolean),
        ];
        let mut variables = Vec::new();
        let mut names = Vec::new();
        for (name, value, kind) in fields {
            let mut item = self.base.clone();
            item.push(b'$');
            item.extend_from_slice(name.as_bytes());
            let mut encoded_value = Vec::new();
            encode_data(&value, &mut encoded_value).map_err(runtime)?;
            names.push(item.clone());
            variables.push((
                FixedVariable {
                    domain: self.domain.clone(),
                    item,
                    encoded_value,
                },
                kind,
            ));
        }
        model.add_variables(variables)?;
        for item in &names {
            model.set_remote_writable(
                ObjectName::DomainSpecific {
                    domain_id: &self.domain,
                    item_id: item,
                },
                *item == self.enable,
            )?;
        }
        Ok(())
    }
    fn enabled(&self, model: &FixedMmsModel) -> bool {
        matches!(
            model.read_local(&VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: &self.domain,
                    item_id: &self.enable
                },
                alternate_access: None
            }),
            AccessResult::Success(Data::Boolean(true))
        )
    }
    fn frame(
        &self,
        source: MacAddress,
        apdu: &[u8],
        ether_type: u16,
    ) -> Result<Vec<u8>, MulticastError> {
        let mut payload = [0u8; 1500];
        let count = ethernet::encode_application_pdu(
            ethernet::ApplicationPdu {
                app_id: self.app_id,
                reserved_1: 0,
                reserved_2: 0,
                apdu,
            },
            &mut payload,
            ApduLimits::default().max_apdu_octets,
        )
        .map_err(runtime)?;
        let mut frame = vec![0u8; 1522];
        let count = ethernet::encode_ethernet_frame(
            ethernet::EthernetFrame {
                destination: self.destination,
                source,
                vlan: self.vlan,
                ether_type,
                payload: &payload[..count],
            },
            &mut frame,
            ethernet::EthernetLimits::default(),
        )
        .map_err(runtime)?;
        frame.truncate(count);
        Ok(frame)
    }
}
/// One SCL GOOSE control and retransmission scheduler. Caller sends returned frames through its
/// selected EthernetPort. The MMS GoEna field starts false and requires explicit authorization.
#[derive(Clone)]
pub struct SclGoosePublisher<const N: usize = 0> {
    binding: Binding,
    engine: GooseEngine<N>,
    previous: Option<Vec<u8>>,
    timestamp: [u8; 8],
    active: bool,
}
impl SclGoosePublisher {
    /// Attach a SCL GSEControl by index; timing policy is explicitly selected by the application.
    /// # Errors
    /// Invalid SCL binding, revision/timing policy, data set or model resource bounds.
    pub fn from_scl(
        model: &mut FixedMmsModel,
        document: &EngineeringDocument,
        control: usize,
        policy: GoosePublisherConfig,
        now: u64,
    ) -> Result<Self, MulticastError> {
        let engine = GoosePublisher::new(policy, now).map_err(runtime)?;
        Self::from_engine(
            model,
            document,
            control,
            policy.configuration_revision,
            GooseEngine::Timed(engine),
        )
    }

    /// Attach an explicit, inline GOOSE retransmission curve to the original SCL control.
    /// Timing follows [`GoosePublisher::with_curve`]; no IEC timing table is inferred.
    /// This model adapter uses alloc; its underlying scheduler does not.
    /// # Errors
    /// Invalid curve, revision, binding or model bounds; timing is checked before installation.
    pub fn from_scl_with_curve<const N: usize>(
        model: &mut FixedMmsModel,
        document: &EngineeringDocument,
        control: usize,
        policy: GoosePublisherConfig,
        now: u64,
        intervals_ms: [u64; N],
    ) -> Result<SclGoosePublisher<N>, MulticastError> {
        let engine = GoosePublisher::with_curve(policy, now, intervals_ms).map_err(runtime)?;
        SclGoosePublisher::from_engine(
            model,
            document,
            control,
            policy.configuration_revision,
            GooseEngine::Timed(engine),
        )
    }

    /// Attach a manual GOOSE publisher. Use next_manual_frame/publish_manual_to with
    /// explicit nonzero TTL. Live data changes and re-enable still restart the state.
    /// The supplied interval configuration is validated, as for ManualGoosePublisher.
    /// # Errors
    /// Invalid policy, revision, binding or model bounds.
    pub fn from_scl_manual(
        model: &mut FixedMmsModel,
        document: &EngineeringDocument,
        control: usize,
        policy: GoosePublisherConfig,
        now: u64,
    ) -> Result<Self, MulticastError> {
        let engine = ManualGoosePublisher::new(policy, now).map_err(runtime)?;
        Self::from_engine(
            model,
            document,
            control,
            policy.configuration_revision,
            GooseEngine::Manual(engine),
        )
    }
}

#[derive(Clone)]
enum GooseEngine<const N: usize> {
    Timed(GoosePublisher<N>),
    Manual(ManualGoosePublisher),
}
impl<const N: usize> GooseEngine<N> {
    fn state_changed(&mut self, now: u64) -> Result<(), MulticastError> {
        match self {
            Self::Timed(engine) => engine.state_changed(now),
            Self::Manual(engine) => engine.state_changed(now),
        }
        .map_err(runtime)
    }
    fn poll(
        &mut self,
        now: u64,
        ttl: Option<u32>,
    ) -> Result<Option<GooseTransmission>, MulticastError> {
        match (self, ttl) {
            (Self::Timed(engine), None) => engine.poll(now).map_err(runtime),
            (Self::Manual(engine), Some(ttl)) => engine
                .prepare(now, ttl)
                .map(openiec61850_ethernet::PreparedPublisherPoll::commit)
                .map_err(runtime),
            _ => Err(MulticastError::Configuration("GOOSE timing mode mismatch")),
        }
    }
}
impl<const N: usize> SclGoosePublisher<N> {
    fn from_engine(
        model: &mut FixedMmsModel,
        document: &EngineeringDocument,
        control: usize,
        revision: u32,
        engine: GooseEngine<N>,
    ) -> Result<Self, MulticastError> {
        let binding = Binding::parse(document, control, ControlBlockKind::Goose)?;
        if binding.revision != revision {
            return Err(MulticastError::Configuration("GOOSE confRev mismatch"));
        }
        binding.install(model)?;
        Ok(Self {
            binding,
            engine,
            previous: None,
            timestamp: model.utc_time(),
            active: false,
        })
    }
    /// Prepare at most one complete frame, including data-change and retransmission scheduling.
    /// A returned frame is owned by the caller; there is no hidden output queue or interface I/O.
    /// # Errors
    /// Model, clock or APDU/frame limit failure; publisher state is preserved on encoding failure.
    pub fn next_frame(
        &mut self,
        model: &FixedMmsModel,
        source: MacAddress,
        now: u64,
    ) -> Result<Option<Vec<u8>>, MulticastError> {
        self.next_frame_inner(model, source, now, None)
    }

    /// Prepare one manually requested frame with an explicit nonzero TTL.
    /// Same SCL/model/enable/data-change and encoding path as scheduled publication.
    /// Equal timestamps permit caller-requested bursts. Successful encoding advances state;
    /// use publish_manual_to to defer that advance until port acceptance.
    /// # Errors
    /// Wrong timing mode, zero TTL, clock, model or encoding failure preserves protocol state.
    pub fn next_manual_frame(
        &mut self,
        model: &FixedMmsModel,
        source: MacAddress,
        now: u64,
        ttl_ms: u32,
    ) -> Result<Option<Vec<u8>>, MulticastError> {
        self.next_frame_inner(model, source, now, Some(ttl_ms))
    }

    fn next_frame_inner(
        &mut self,
        model: &FixedMmsModel,
        source: MacAddress,
        now: u64,
        ttl_ms: Option<u32>,
    ) -> Result<Option<Vec<u8>>, MulticastError> {
        if matches!(self.engine, GooseEngine::Manual(_)) != ttl_ms.is_some() || ttl_ms == Some(0) {
            return Err(MulticastError::Configuration("GOOSE timing mode or TTL"));
        }
        if !self.binding.enabled(model) {
            self.active = false;
            return Ok(None);
        }
        let (count, data) = model.encode_data_set(
            &self.binding.data_set,
            ApduLimits::default().max_data_octets,
        )?;
        let mut engine = self.engine.clone();
        let mut timestamp = self.timestamp;
        if self.previous.as_ref().is_some_and(|old| old != &data)
            || (!self.active && self.previous.is_some())
        {
            engine.state_changed(now)?;
            timestamp = model.utc_time();
        } else if self.previous.is_none() {
            timestamp = model.utc_time();
        }
        let Some(publication) = engine.poll(now, ttl_ms)? else {
            self.engine = engine;
            return Ok(None);
        };
        let mut apdu = [0u8; 1492];
        let length = apdu::encode_goose_apdu(
            GoosePdu {
                control_block_reference: &self.binding.reference,
                time_allowed_to_live_ms: publication.time_allowed_to_live_ms,
                data_set: &self.binding.data_set,
                goose_id: Some(&self.binding.identifier),
                timestamp: &timestamp,
                state_number: publication.state_number,
                sequence_number: publication.sequence_number,
                simulation: publication.simulation,
                configuration_revision: publication.configuration_revision,
                needs_commissioning: publication.needs_commissioning,
                data_entry_count: u32::try_from(count)
                    .map_err(|_| MulticastError::Configuration("data-set count"))?,
                all_data: &data,
                security: None,
            },
            &mut apdu,
            ApduLimits::default(),
        )
        .map_err(runtime)?;
        let frame = self
            .binding
            .frame(source, &apdu[..length], ethernet::GOOSE_ETHERTYPE)?;
        self.engine = engine;
        self.timestamp = timestamp;
        self.previous = Some(data);
        self.active = true;
        Ok(Some(frame))
    }
}
/// One SCL sampled-values control; explicit sample acquisition defines the raw wire layout.
/// The application selects sampling timing, synchronization and interface delivery.
#[derive(Clone)]
pub struct SclSampledValuesPublisher {
    binding: Binding,
    engine: SampledValuesPublisher,
    policy: SampledValuesPublisherConfig,
    rate_hz: Option<u32>,
    asdu_count: usize,
    sample_rate: Option<u16>,
    sample_mode: Option<u16>,
    active: bool,
}
impl SclSampledValuesPublisher {
    /// Attach bounded multi-ASDU SV publication to a live SvEna field and a resolved SCL destination.
    /// # Errors
    /// Unsupported ASDU count, binding/configuration mismatch or model/encoder limits.
    pub fn from_scl(
        model: &mut FixedMmsModel,
        document: &EngineeringDocument,
        control: usize,
        policy: SampledValuesPublisherConfig,
        now_ns: u64,
    ) -> Result<Self, MulticastError> {
        Self::from_scl_with_rate(model, document, control, policy, now_ns, None)
    }

    /// Attach SV publication using the SCL batch size and an exact acquisition rate in Hz.
    /// The caller supplies the physical sample rate separately from the SCL wire metadata.
    /// # Errors
    /// Invalid rate, SCL binding or publisher policy.
    pub fn from_scl_with_sample_rate_hz(
        model: &mut FixedMmsModel,
        document: &EngineeringDocument,
        control: usize,
        policy: SampledValuesPublisherConfig,
        now_ns: u64,
        rate_hz: u32,
    ) -> Result<Self, MulticastError> {
        Self::from_scl_with_rate(model, document, control, policy, now_ns, Some(rate_hz))
    }

    fn from_scl_with_rate(
        model: &mut FixedMmsModel,
        document: &EngineeringDocument,
        control: usize,
        policy: SampledValuesPublisherConfig,
        now_ns: u64,
        rate_hz: Option<u32>,
    ) -> Result<Self, MulticastError> {
        let binding = Binding::parse(document, control, ControlBlockKind::SampledValue)?;
        let SvParameters {
            asdu_count,
            sample_rate,
            sample_mode,
        } = sv_parameters(document, control)?;
        if binding.revision != policy.configuration_revision
            || policy.max_sample_octets > ApduLimits::default().max_data_octets
        {
            return Err(MulticastError::Configuration(
                "SV publisher policy mismatch",
            ));
        }
        let engine = sv_engine(policy, now_ns, rate_hz)?;
        binding.install(model)?;
        Ok(Self {
            binding,
            engine,
            policy,
            rate_hz,
            asdu_count,
            sample_rate,
            sample_mode,
            active: false,
        })
    }
    /// Acquire and prepare one due frame; the source reads the current model and writes raw sample
    /// bytes. Each call performs at most the declared nofASDU (maximum sixteen) acquisitions. Re-enabling starts a new sample sequence.
    /// # Errors
    /// Acquisition, clock or bounded frame encoding failure.
    pub fn next_frame<E: core::fmt::Display>(
        &mut self,
        model: &FixedMmsModel,
        source: MacAddress,
        now_ns: u64,
        mut sample: impl FnMut(u16, u64, &FixedMmsModel, &mut [u8]) -> Result<usize, E>,
    ) -> Result<Option<Vec<u8>>, MulticastError> {
        if !self.binding.enabled(model) {
            self.active = false;
            return Ok(None);
        }
        let mut engine = if self.active {
            self.engine.clone()
        } else {
            sv_engine(self.policy, now_ns, self.rate_hz)?
        };
        let span = engine
            .deadline_after(u32::try_from(self.asdu_count - 1).map_err(runtime)?)
            .ok_or(MulticastError::Configuration("SV schedule overflow"))?;
        if now_ns < span {
            self.engine = engine;
            self.active = true;
            return Ok(None);
        }
        let mut buffers = vec![[0u8; 1400]; self.asdu_count];
        let mut samples = Vec::with_capacity(self.asdu_count);
        for buffer in &mut buffers {
            let mut acquire =
                |count: u16, time: u64, bytes: &mut [u8]| sample(count, time, model, bytes);
            let value = engine
                .poll(now_ns, buffer, &mut acquire)
                .map_err(runtime)?
                .ok_or(MulticastError::Configuration(
                    "incomplete scheduled ASDU group",
                ))?;
            samples.push(SampledValuesAsdu {
                stream_id: &self.binding.identifier,
                data_set: Some(&self.binding.data_set),
                sample_count: value.sample_count,
                configuration_revision: value.configuration_revision,
                reference_time: None,
                synchronization: value.synchronization,
                sample_rate: self.sample_rate,
                sample: value.sample,
                sample_mode: self.sample_mode,
            });
        }
        let mut apdu = [0u8; 1492];
        let length = apdu::encode_sampled_values_asdus(&samples, &mut apdu, ApduLimits::default())
            .map_err(runtime)?;
        let frame =
            self.binding
                .frame(source, &apdu[..length], ethernet::SAMPLED_VALUES_ETHERTYPE)?;
        self.engine = engine;
        self.active = true;
        Ok(Some(frame))
    }
}

fn sv_engine(
    policy: SampledValuesPublisherConfig,
    now_ns: u64,
    rate_hz: Option<u32>,
) -> Result<SampledValuesPublisher, MulticastError> {
    match rate_hz {
        Some(rate) => SampledValuesPublisher::with_sample_rate_hz(policy, now_ns, rate),
        None => SampledValuesPublisher::new(policy, now_ns),
    }
    .map_err(runtime)
}

impl<const N: usize> SclGoosePublisher<N> {
    /// Prepare and inject one frame, committing scheduler state only after successful injection.
    /// # Errors
    /// Model/encoding or port error. Failed injection preserves publisher state for explicit retry.
    pub fn publish_to<P: openiec61850_platform::EthernetPort>(
        &mut self,
        model: &FixedMmsModel,
        source: MacAddress,
        now_ms: u64,
        port: &mut P,
    ) -> Result<bool, MulticastError> {
        self.publish_frame_to(model, source, now_ms, None, port)
    }

    /// Manually prepare/inject one frame and commit only after successful port acceptance.
    /// No retry queue is retained; the live model may be read again on explicit retry.
    /// # Errors
    /// Wrong mode, zero TTL, model/encoding/clock or port failure preserves publisher state.
    pub fn publish_manual_to<P: openiec61850_platform::EthernetPort>(
        &mut self,
        model: &FixedMmsModel,
        source: MacAddress,
        now_ms: u64,
        ttl_ms: u32,
        port: &mut P,
    ) -> Result<bool, MulticastError> {
        self.publish_frame_to(model, source, now_ms, Some(ttl_ms), port)
    }

    fn publish_frame_to<P: openiec61850_platform::EthernetPort>(
        &mut self,
        model: &FixedMmsModel,
        source: MacAddress,
        now_ms: u64,
        ttl_ms: Option<u32>,
        port: &mut P,
    ) -> Result<bool, MulticastError> {
        let mut candidate = self.clone();
        let Some(frame) = candidate.next_frame_inner(model, source, now_ms, ttl_ms)? else {
            *self = candidate;
            return Ok(false);
        };
        port.transmit(&frame).map_err(runtime)?;
        *self = candidate;
        Ok(true)
    }
}
impl SclSampledValuesPublisher {
    /// Inject a complete scheduled ASDU group and commit counters only on successful injection.
    /// Acquisition callbacks must be repeatable: failed injection may acquire the same counts again.
    /// # Errors
    /// Acquisition/model/encoding or port failure; protocol counters are preserved on failure.
    pub fn publish_to<P: openiec61850_platform::EthernetPort, E: core::fmt::Display>(
        &mut self,
        model: &FixedMmsModel,
        source: MacAddress,
        now_ns: u64,
        port: &mut P,
        sample: impl FnMut(u16, u64, &FixedMmsModel, &mut [u8]) -> Result<usize, E>,
    ) -> Result<bool, MulticastError> {
        let mut candidate = self.clone();
        let Some(frame) = candidate.next_frame(model, source, now_ns, sample)? else {
            *self = candidate;
            return Ok(false);
        };
        port.transmit(&frame).map_err(runtime)?;
        *self = candidate;
        Ok(true)
    }
}

/// Typed GOOSE-to-process binding. State/TTL filtering belongs to EthernetRuntime; this adapter
/// validates all MMS values before one atomic model update. Applications explicitly choose targets.
pub struct GooseModelBinding {
    targets: Vec<(String, String, TypeDescription)>,
}
impl GooseModelBinding {
    /// Pin live ST/MX targets and declared schemas. This never creates missing objects.
    /// # Errors
    /// Empty/excessive list, duplicate target, absent schema or non-process FC.
    pub fn new(
        model: &FixedMmsModel,
        targets: &[(String, String)],
    ) -> Result<Self, MulticastError> {
        if targets.is_empty() || targets.len() > 256 {
            return Err(MulticastError::Configuration("GOOSE binding size"));
        }
        let mut bound = Vec::with_capacity(targets.len());
        for (domain, item) in targets {
            if !matches!(item.split('$').nth(1), Some("ST" | "MX"))
                || bound.iter().any(|(d, i, _)| d == domain && i == item)
            {
                return Err(MulticastError::Configuration(
                    "invalid or duplicate process target",
                ));
            }
            let kind = model
                .declarations()
                .find(|(v, _)| v.domain == domain.as_bytes() && v.item == item.as_bytes())
                .and_then(|(_, kind)| kind)
                .cloned()
                .ok_or(MulticastError::Configuration(
                    "missing typed process target",
                ))?;
            bound.push((domain.clone(), item.clone(), kind));
        }
        Ok(Self { targets: bound })
    }
    /// Validate a complete GOOSE allData vector and atomically publish it to the local model.
    /// Call only after admission/freshness checks. Return false from the runtime callback on failure.
    /// # Errors
    /// Count/schema mismatch, malformed data, stale local schema or model/report resource failure.
    pub fn apply(
        &self,
        model: &mut FixedMmsModel,
        pdu: GoosePdu<'_>,
    ) -> Result<(), MulticastError> {
        if usize::try_from(pdu.data_entry_count).ok() != Some(self.targets.len()) {
            return Err(MulticastError::Configuration("GOOSE target count"));
        }
        let mut input = pdu.all_data;
        let mut changes = Vec::with_capacity(self.targets.len());
        for (domain, item, kind) in &self.targets {
            let (_, rest) = openiec61850_ber::decode_tlv(input).map_err(runtime)?;
            let length = input.len() - rest.len();
            let value = openiec61850_mms::data::decode_data(&input[..length]).map_err(runtime)?;
            if !kind.accepts_value(&value) {
                return Err(MulticastError::Configuration("GOOSE member schema"));
            }
            changes.push((
                VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: domain.as_bytes(),
                        item_id: item.as_bytes(),
                    },
                    alternate_access: None,
                },
                value,
            ));
            input = rest;
        }
        if !input.is_empty() {
            return Err(MulticastError::Configuration("GOOSE trailing values"));
        }
        model.update_batch(&changes)?;
        Ok(())
    }
}

/// Explicit receive clock policy. No timestamp or good-quality state is synthesized.
#[derive(Clone, Copy, Debug)]
pub struct SampleClockPolicy {
    /// Minimum synchronization: 0 allows none,1 requires local/global,2 requires global.
    pub minimum_synchronization: u8,
    /// Require the ASDU's optional reference time.
    pub require_reference_time: bool,
    /// Reject reference-time quality bytes containing any of these caller-selected bits.
    pub rejected_time_quality: u8,
}
/// Typed SV process binding. Subscriber identity/revision/order admission must occur first.
pub struct SampleModelBinding {
    layout: ethernet::sample_layout::SampleLayout,
    targets: Vec<(String, String, TypeDescription)>,
    clock: SampleClockPolicy,
}
impl SampleModelBinding {
    /// Pin ST/MX targets and one explicit sample schema with a declared clock policy.
    /// # Errors
    /// Duplicate/missing target/schema, wrong count, invalid clock policy or more than 256 fields.
    pub fn new(
        model: &FixedMmsModel,
        layout: ethernet::sample_layout::SampleLayout,
        targets: &[(String, String)],
        clock: SampleClockPolicy,
    ) -> Result<Self, MulticastError> {
        if layout.fields().len() != targets.len() || clock.minimum_synchronization > 2 {
            return Err(MulticastError::Configuration(
                "SV target layout/clock policy",
            ));
        }
        let bound = GooseModelBinding::new(model, targets)?;
        Ok(Self {
            layout,
            targets: bound.targets,
            clock,
        })
    }
    /// Validate and atomically publish a complete sample. Mapping is explicit: the application
    /// must interpret quality, scaling, floating representations and UTC using its chosen profile.
    /// It receives the exact decoded value, field index and full ASDU; returns one owned MMS Data.
    /// No partial updates on a rejected field, schema mismatch or bad clock. Callback must not
    /// produce external side effects before the whole batch is accepted.
    /// # Errors
    /// Clock policy, sample width, mapper rejection, destination type or model resource failure.
    pub fn apply(
        &self,
        model: &mut FixedMmsModel,
        asdu: SampledValuesAsdu<'_>,
        mut map: impl FnMut(
            usize,
            ethernet::sample_layout::SampleValue,
            SampledValuesAsdu<'_>,
        ) -> Result<openiec61850_mms::runner::OwnedData, MulticastError>,
    ) -> Result<(), MulticastError> {
        let sync = asdu.synchronization.level();
        if sync < self.clock.minimum_synchronization
            || (self.clock.require_reference_time && asdu.reference_time.is_none())
            || asdu
                .reference_time
                .is_some_and(|time| time[7] & self.clock.rejected_time_quality != 0)
        {
            return Err(MulticastError::Configuration(
                "SV clock policy rejected sample",
            ));
        }
        let mut values = Vec::with_capacity(self.targets.len());
        for (index, (_, _, kind)) in self.targets.iter().enumerate() {
            let raw = self.layout.value(asdu.sample, index).map_err(runtime)?;
            let value = map(index, raw, asdu)?;
            if !kind.accepts_value(&value.as_borrowed()) {
                return Err(MulticastError::Configuration("SV target type mismatch"));
            }
            values.push(value);
        }
        let changes = self
            .targets
            .iter()
            .zip(&values)
            .map(|((domain, item, _), value)| {
                (
                    VariableSpecification {
                        name: ObjectName::DomainSpecific {
                            domain_id: domain.as_bytes(),
                            item_id: item.as_bytes(),
                        },
                        alternate_access: None,
                    },
                    value.as_borrowed(),
                )
            })
            .collect::<Vec<_>>();
        model.update_batch(&changes)?;
        Ok(())
    }
}

/// Resolved control metadata for application inspection; never guesses missing profile options.
#[derive(Clone, Debug)]
pub struct MulticastControlInfo {
    /// Canonical MMS control reference.
    pub reference: String,
    /// Exact dataset wire reference.
    pub data_set: String,
    /// GoID/svID.
    pub identifier: String,
    /// Configured multicast address.
    pub destination: MacAddress,
    /// Exact VLAN/priority if present.
    pub vlan: Option<VlanTag>,
    /// APPID.
    pub app_id: u16,
    /// Configuration revision.
    pub revision: u32,
    /// Number of ASDUs in one frame (one for GOOSE).
    pub asdu_count: usize,
    /// SCL sample rate, when declared.
    pub sample_rate: Option<u16>,
    /// SCL sample mode, when declared.
    pub sample_mode: Option<u16>,
}

/// Resolve GOOSE engineering without attaching a publisher or modifying the live model.
/// An explicit endpoint selects a Communication row. With no endpoint the destination
/// must be unique across the original graph.
/// # Errors
/// Invalid GOOSE control, ambiguous destination, or unsupported communication parameters.
pub fn project_scl_goose_control(
    document: &EngineeringDocument,
    control: usize,
    endpoint: Option<usize>,
) -> Result<MulticastControlInfo, MulticastError> {
    Binding::parse_selected(document, control, ControlBlockKind::Goose, endpoint)
        .map(|binding| binding.info())
}

struct SvParameters {
    asdu_count: usize,
    sample_rate: Option<u16>,
    sample_mode: Option<u16>,
}

// Called only after Binding validates the control and its node index.
fn sv_parameters(
    document: &EngineeringDocument,
    control: usize,
) -> Result<SvParameters, MulticastError> {
    let node = &document.nodes[document.controls[control].node];
    let asdu_count = node
        .unsigned_attribute("nofASDU")
        .map_err(|_| MulticastError::Configuration("invalid nofASDU"))?
        .unwrap_or(1);
    if !(1..=16).contains(&asdu_count) {
        return Err(MulticastError::Configuration("nofASDU bound is 1..16"));
    }
    let sample_rate = node
        .unsigned_attribute("smpRate")
        .map_err(|_| MulticastError::Configuration("invalid smpRate"))?
        .map(u16::try_from)
        .transpose()
        .map_err(|_| MulticastError::Configuration("invalid smpRate"))?;
    let sample_mode = match node.attribute("smpMod") {
        None => None,
        Some("SmpPerPeriod") => Some(0),
        Some("SmpPerSec") => Some(1),
        Some("SecPerSmp") => Some(2),
        Some(_) => return Err(MulticastError::Configuration("invalid smpMod")),
    };
    Ok(SvParameters {
        asdu_count: asdu_count as usize, // Validated against the 16-ASDU limit.
        sample_rate,
        sample_mode,
    })
}

/// Resolve an SV control and its Communication destination without installing a publisher.
/// An explicit endpoint selects a Communication row. Omit it for a unique destination.
/// # Errors
/// Invalid control, ambiguous address, inconsistent multicast flag, unsupported count,
/// rate or sample mode.
pub fn project_scl_sv_control(
    document: &EngineeringDocument,
    control: usize,
    endpoint: Option<usize>,
) -> Result<MulticastControlInfo, MulticastError> {
    let binding =
        Binding::parse_selected(document, control, ControlBlockKind::SampledValue, endpoint)?;
    let params = sv_parameters(document, control)?;
    Ok(MulticastControlInfo {
        asdu_count: params.asdu_count,
        sample_rate: params.sample_rate,
        sample_mode: params.sample_mode,
        ..binding.info()
    })
}

impl Binding {
    fn info(&self) -> MulticastControlInfo {
        MulticastControlInfo {
            reference: self.reference.clone(),
            data_set: self.data_set.clone(),
            identifier: self.identifier.clone(),
            destination: self.destination,
            vlan: self.vlan,
            app_id: self.app_id,
            revision: self.revision,
            asdu_count: 1,
            sample_rate: None,
            sample_mode: None,
        }
    }
    fn set_enabled(&self, model: &mut FixedMmsModel, enabled: bool) -> Result<(), MulticastError> {
        let result = model.update_local(
            &VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: &self.domain,
                    item_id: &self.enable,
                },
                alternate_access: None,
            },
            &Data::Boolean(enabled),
        )?;
        if result != openiec61850_mms::variable_access::WriteResult::Success {
            return Err(MulticastError::Configuration("enable rejected"));
        }
        Ok(())
    }
}
impl<const N: usize> SclGoosePublisher<N> {
    /// Return the exact resolved control configuration.
    pub fn control_info(&self) -> MulticastControlInfo {
        self.binding.info()
    }
    /// Explicit trusted application enable/disable, visible through the live MMS model.
    /// # Errors
    /// Model validation/report resource failure; no network frame is sent.
    pub fn set_enabled(
        &self,
        model: &mut FixedMmsModel,
        enabled: bool,
    ) -> Result<(), MulticastError> {
        self.binding.set_enabled(model, enabled)
    }
}
impl SclSampledValuesPublisher {
    /// Return exact resolved SCL metadata, including declared multi-ASDU sampling profile.
    pub fn control_info(&self) -> MulticastControlInfo {
        let mut value = self.binding.info();
        value.asdu_count = self.asdu_count;
        value.sample_rate = self.sample_rate;
        value.sample_mode = self.sample_mode;
        value
    }
    /// Explicit trusted application enable/disable, with no implicit network operation.
    /// # Errors
    /// Model validation or resource failure.
    pub fn set_enabled(
        &self,
        model: &mut FixedMmsModel,
        enabled: bool,
    ) -> Result<(), MulticastError> {
        self.binding.set_enabled(model, enabled)
    }
}

#[cfg(test)]
#[path = "multicast/portable_tests.rs"]
mod portable_tests;
