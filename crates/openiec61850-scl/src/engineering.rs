//! Owned SCL engineering graph and lossless editing boundary.
//! IEC 61850-6 Ed.2.x; PROVISIONAL. External XSD validation remains caller-selected.
use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
mod access_point;
pub(crate) mod array_count;
pub use array_count::{ArrayCount, ArrayCountError, InstanceMember, InstanceTypeView};
mod fcda_components;
mod input_binding;
pub use access_point::{AccessPointIndex, AccessPointLookupError, AccessPointServer};
pub use fcda_components::{FcdaComponents, FcdaComponentsError};
#[cfg(feature = "nsd")]
pub(crate) use input_binding::fcda_matches_type;
mod network;
mod source_link;
pub use source_link::{SourceLogicalNodeLink, SourceLogicalNodePage, SourceLogicalNodeState};
pub mod inspection;
pub(crate) mod raw;
mod work;
use crate::{
    SourceSpan, XmlLimits,
    model::DocumentKind,
    version::{CompatibilityPolicy, SCL_NAMESPACE},
};
pub use input_binding::{
    InputArrayDimension, InputArrayLocation, InputBinding, InputBindingDiagnostic,
    InputBindingInspection, InputBindingIssue, InputBindingLimits,
};
pub use work::EngineeringWork;
mod routed;
pub use routed::{RoutedGroup, RoutedGroupId, RoutedRole, RoutedService};
mod publisher_binding;
mod service_capacity;
mod service_settings;
pub use network::{
    ClientNodeIdentity, CommunicationControl, ConnectedAccessPoint, EthernetDestination,
    EthernetDestinationError, ExternalReference, InputOwner, LogicalNodeReference,
    ServiceCapabilities, SettingGroupCapability, SettingGroupOperation, SettingGroupServices,
};
pub use publisher_binding::{
    InputArraySelection, InputPathArraySelection, PublisherArrayProjection, PublisherBinding,
    PublisherBindingInspection, PublisherBindingLimits, PublisherInput,
};
pub use service_settings::{
    ConfiguredDataSets, DataSetCapacity, GooseCapabilities, GseSettings, LogSettings,
    MulticastSecurity, MulticastSecurityFlags, ReportBufferMode, ReportControlCapacity,
    ReportSettings, ServiceSettingMode, SmvCapabilities, SmvDelivery, SmvSamplingValue,
    SmvSettings, TimeSyncProtocols, TimeSyncServices,
};

/// Bounded graph construction.
#[derive(Clone, Copy, Debug)]
pub struct EngineeringLimits {
    /// XML parser bounds.
    pub xml: XmlLimits,
    /// Maximum retained element nodes.
    pub nodes: usize,
}
impl Default for EngineeringLimits {
    fn default() -> Self {
        Self {
            xml: XmlLimits::default(),
            nodes: 1_000_000,
        }
    }
}
/// Deterministic error with exact source context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EngineeringError {
    /// Offending source bytes, or a zero-width end position.
    pub span: SourceSpan,
    /// Stable diagnostic category.
    pub code: &'static str,
    /// Non-secret diagnostic detail.
    pub detail: String,
}
impl core::fmt::Display for EngineeringError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} at {}..{}: {}",
            self.code, self.span.start, self.span.end, self.detail
        )
    }
}
impl core::error::Error for EngineeringError {}
impl EngineeringError {
    /// Cooperative cancellation is an operation-level refusal, never a per-row binding issue.
    pub fn is_cancelled(&self) -> bool {
        self.code == "SCL_CANCELLED"
    }
}
fn checkpoint(
    span: SourceSpan,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), EngineeringError> {
    if cancelled() {
        Err(error(span, "SCL_CANCELLED", "operation cancelled"))
    } else {
        Ok(())
    }
}
fn type_failure(failure: &crate::type_model::TypeModelError) -> EngineeringError {
    let cancelled = crate::namespace::has_cancellation(failure);
    error(
        failure.span,
        if cancelled {
            "SCL_CANCELLED"
        } else {
            "SCL_TYPE"
        },
        failure.to_string(),
    )
}
fn error(span: SourceSpan, code: &'static str, detail: impl Into<String>) -> EngineeringError {
    EngineeringError {
        span,
        code,
        detail: detail.into(),
    }
}
fn namespace_limit(error: &crate::namespace::NamespaceError) -> bool {
    matches!(
        error,
        crate::namespace::NamespaceError::Xml(crate::XmlError {
            kind: crate::XmlErrorKind::ResourceLimitExceeded { .. },
            ..
        })
    )
}
fn xml_error(span: SourceSpan, failure: &crate::namespace::NamespaceError) -> EngineeringError {
    error(
        span,
        if namespace_limit(failure) {
            "SCL_LIMIT"
        } else {
            "SCL_XML"
        },
        failure.to_string(),
    )
}
fn model_failure(span: SourceSpan, failure: &crate::model::ModelError) -> EngineeringError {
    use crate::{model::ModelError, validation::ValidationErrorKind};
    let limited = match failure {
        ModelError::Validation(failure) => match &failure.kind {
            ValidationErrorKind::ResourceLimitExceeded { .. } => true,
            ValidationErrorKind::Namespace(failure)
            | ValidationErrorKind::Version(crate::version::VersionError::Namespace(failure)) => {
                namespace_limit(failure)
            }
            _ => false,
        },
        ModelError::Namespace(failure) => namespace_limit(failure),
        ModelError::InconsistentDocument => false,
    };
    error(
        span,
        if limited { "SCL_LIMIT" } else { "SCL_MODEL" },
        failure.to_string(),
    )
}
/// One expanded attribute; prefixes do not affect semantic identity.
#[derive(Clone, Debug)]
pub struct EngineeringAttribute {
    /// Expanded namespace, empty for unqualified attributes.
    pub namespace: String,
    /// Local name.
    pub name: String,
    /// Decoded XML attribute contents.
    pub value: String,
}
/// Element retaining source and extension identity.
#[derive(Clone, Debug)]
pub struct EngineeringNode {
    /// Expanded namespace URI.
    pub namespace: String,
    /// Local element name.
    pub name: String,
    /// Attributes in source order.
    pub attributes: Vec<EngineeringAttribute>,
    /// Full element byte range, including children and closing tag.
    pub span: SourceSpan,
    /// Opening or empty-element tag.
    pub opening: SourceSpan,
    /// Parent index.
    pub parent: Option<usize>,
    /// Child indices in source order.
    pub children: Vec<usize>,
    /// Private or foreign-namespace subtree; retained but not interpreted as ACSI configuration.
    pub opaque: bool,
}
impl EngineeringNode {
    /// Read an optional unqualified XML boolean attribute.
    ///
    /// # Errors
    /// A present attribute is not true, false, 1 or 0 after XML whitespace trimming.
    pub fn boolean_attribute(&self, name: &str) -> Result<Option<bool>, EngineeringError> {
        self.attribute(name)
            .map(|value| {
                crate::lexical::xml_boolean(value)
                    .ok_or_else(|| error(self.opening, "SCL_BOOLEAN", value))
            })
            .transpose()
    }

    /// Read an optional unqualified unsignedInt attribute using XML decimal syntax.
    ///
    /// # Errors
    /// A present attribute is malformed or outside the unsigned 32-bit range.
    pub fn unsigned_attribute(&self, name: &str) -> Result<Option<u32>, core::num::ParseIntError> {
        self.attribute(name)
            .map(crate::lexical::unsigned_int_attribute)
            .transpose()
    }

    /// Unqualified attribute value.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.namespace.is_empty() && a.name == name)
            .map(|a| a.value.as_str())
    }
}
/// Association-independent identity of a server logical node.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct NodeIdentity {
    /// IED name.
    pub ied: String,
    /// Access-point name.
    pub access_point: String,
    /// Logical-device instance.
    pub logical_device: String,
    /// Optional explicit domain name.
    pub logical_device_name: Option<String>,
    /// Prefix + class + instance.
    pub logical_node: String,
}
impl NodeIdentity {
    /// IEC mapping to the MMS domain identifier.
    pub fn domain(&self) -> String {
        self.logical_device_name
            .clone()
            .unwrap_or_else(|| format!("{}{}", self.ied, self.logical_device))
    }
}
/// One FCDA declaration retaining array/component selection.
#[derive(Clone, Debug)]
pub struct Fcda {
    /// Owning or explicitly referenced LD instance.
    pub logical_device: String,
    /// Prefix + class + instance.
    pub logical_node: String,
    /// Dotted object path.
    pub data_object: String,
    /// Optional dotted attribute path; absent means the FC object.
    pub data_attribute: Option<String>,
    /// Functional constraint.
    pub functional_constraint: String,
    /// Optional zero-based array element.
    pub index: Option<u32>,
    /// Source of the declaration.
    pub span: SourceSpan,
}
impl Fcda {
    /// Split the pinned publisher's `path(index).component` spelling into the
    /// path to the indexed array and the optional path within its element.
    /// Ordinary attributes without parentheses return `None`.
    /// # Errors
    /// The spelling is malformed or its embedded index disagrees with `ix`.
    pub fn indexed_attribute_path(&self) -> Result<Option<(&str, Option<&str>)>, EngineeringError> {
        let Some(path) = self.data_attribute.as_deref() else {
            return Ok(None);
        };
        let invalid = || {
            error(
                self.span,
                "SCL_REFERENCE",
                "invalid indexed FCDA attribute path",
            )
        };
        let Some((root, tail)) = path.split_once('(') else {
            return if path.contains(')') {
                Err(invalid())
            } else {
                Ok(None)
            };
        };
        let (digits, suffix) = tail.split_once(')').ok_or_else(invalid)?;
        let component = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix('.').ok_or_else(invalid)?)
        };
        if !root
            .split('.')
            .chain(component.into_iter().flat_map(|s| s.split('.')))
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            || digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || Some(digits.parse::<u32>().map_err(|_| invalid())?) != self.index
        {
            return Err(invalid());
        }
        Ok(Some((root, component)))
    }
}
/// Static data set declared under one logical node.
#[derive(Clone, Debug)]
pub struct DataSetDefinition {
    /// Owning LN.
    pub owner: NodeIdentity,
    /// Local data-set name.
    pub name: String,
    /// Ordered members.
    pub members: Vec<Fcda>,
    /// Complete source declaration.
    pub span: SourceSpan,
}
/// Named control block family with a typed family discriminator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlBlockKind {
    /// URCB or BRCB selected by buffered.
    Report,
    /// Log control.
    Log,
    /// GOOSE control.
    Goose,
    /// Sampled values control.
    SampledValue,
    /// Setting group control.
    SettingGroup,
}
/// Control declaration with preserved edition-specific attributes and child options.
#[derive(Clone, Debug)]
pub struct ControlBlockDefinition {
    /// Owning LN.
    pub owner: NodeIdentity,
    /// Block family.
    pub kind: ControlBlockKind,
    /// Name (SGCB uses SGCB).
    pub name: String,
    /// Local data-set reference when specified.
    pub data_set: Option<String>,
    /// Buffered reports.
    pub buffered: bool,
    /// Index into the owned graph for all edition-specific fields and children.
    pub node: usize,
}
/// Numeric parameters of a SettingControl in its owning logical device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingControlParameters {
    /// Number of selectable groups.
    pub count: u32,
    /// Initial active group, defaulting to one.
    pub active: u32,
    /// Explicit reservation duration in seconds.
    pub reservation_seconds: Option<u16>,
}

impl SettingControlParameters {
    /// Resolve an explicit sGroup or, if omitted, the configured startup actSG.
    /// Returns None outside 1..=numOfSGs. The result can be passed directly
    /// to the grouped setting readers.
    pub fn select_group(&self, requested: Option<u32>) -> Option<core::num::NonZeroU32> {
        core::num::NonZeroU32::new(requested.unwrap_or(self.active))
            .filter(|group| group.get() <= self.count)
    }
}

/// SettingGroups declarations applicable to the owner of a selected server.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SettingGroupServiceScopes {
    /// Declaration on the owning IED.
    pub ied_services: Option<SettingGroupServices>,
    /// Declaration on the access point containing the server.
    pub access_point_services: Option<SettingGroupServices>,
}

/// Service declarations for the IED and the access point containing the resolved server.
#[derive(Clone, Copy, Debug)]
pub struct ServerServiceScopes<'a> {
    /// Services directly under the IED, if declared.
    pub ied: Option<&'a ServiceCapabilities>,
    /// Services directly under the server owner's access point, if declared.
    pub access_point: Option<&'a ServiceCapabilities>,
}

/// Configuration and advertised setting-group operations for one SGCB.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingGroupContext {
    /// Configuration of this logical device's SettingControl.
    pub control: SettingControlParameters,
    /// SettingGroups in Services on the owning IED.
    pub ied_services: Option<SettingGroupServices>,
    /// SettingGroups in Services on the access point containing the server.
    pub access_point_services: Option<SettingGroupServices>,
}

/// Explicit multicast declarations, without edition defaults or wire identifier inference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MulticastControlParameters<'a> {
    /// GSEControl, retaining its declared service type.
    Gse {
        /// SCL appID text, distinct from the numeric Ethernet APPID.
        app_id: Option<&'a str>,
        /// Literal type attribute.
        service_type: Option<&'a str>,
        /// Configuration revision.
        conf_rev: Option<u32>,
    },
    /// SampledValueControl.
    SampledValue {
        /// Stream identifier.
        smv_id: Option<&'a str>,
        /// Explicit multicast flag.
        multicast: Option<bool>,
        /// Declared sample rate, without unit conversion.
        sample_rate: Option<u32>,
        /// Literal sample mode.
        sample_mode: Option<&'a str>,
        /// Number of ASDUs declared per message.
        asdu_count: Option<u32>,
        /// Configuration revision.
        conf_rev: Option<u32>,
    },
}

impl ControlBlockDefinition {
    /// Read original GSE or SV attributes, distinguishing zero and false from omission.
    /// Numeric fields are checked as XML unsigned integers. Wire and edition limits
    /// must be applied separately when configuring a publisher or subscriber.
    /// # Errors
    /// Wrong block family, inconsistent graph identity, malformed number or Boolean.
    pub fn multicast_parameters<'a>(
        &self,
        document: &'a EngineeringDocument,
    ) -> Result<MulticastControlParameters<'a>, EngineeringError> {
        let node = document
            .nodes
            .get(self.node)
            .filter(|node| {
                !node.opaque
                    && node.attribute("name") == Some(self.name.as_str())
                    && node.attribute("datSet").filter(|s| !s.is_empty())
                        == self.data_set.as_deref()
                    && document.owner(self.node).as_ref() == Some(&self.owner)
            })
            .ok_or_else(|| error(SourceSpan { start: 0, end: 0 }, "SCL_OWNER", &self.name))?;
        let number = |key| {
            node.unsigned_attribute(key).map_err(|_| {
                error(
                    document
                        .attribute_value_span(self.node, key)
                        .unwrap_or(node.opening),
                    "SCL_ATTRIBUTE",
                    key,
                )
            })
        };
        match (self.kind, node.name.as_str()) {
            (ControlBlockKind::Goose, "GSEControl") => Ok(MulticastControlParameters::Gse {
                app_id: node.attribute("appID"),
                service_type: node.attribute("type"),
                conf_rev: number("confRev")?,
            }),
            (ControlBlockKind::SampledValue, "SampledValueControl") => {
                Ok(MulticastControlParameters::SampledValue {
                    smv_id: node.attribute("smvID"),
                    multicast: node.boolean_attribute("multicast")?,
                    sample_rate: number("smpRate")?,
                    sample_mode: node.attribute("smpMod"),
                    asdu_count: number("nofASDU")?,
                    conf_rev: number("confRev")?,
                })
            }
            _ => Err(error(node.opening, "SCL_OWNER", &self.name)),
        }
    }

    /// Whether report instances use a numbered suffix. Omission selects indexed naming.
    ///
    /// # Errors
    /// Invalid report owner, malformed boolean, or explicit indexed attribute in Edition 1.
    pub fn report_is_indexed(
        &self,
        document: &EngineeringDocument,
    ) -> Result<bool, EngineeringError> {
        let node = document
            .nodes
            .get(self.node)
            .filter(|node| {
                self.kind == ControlBlockKind::Report
                    && !node.opaque
                    && node.name == "ReportControl"
                    && document.owner(self.node).as_ref() == Some(&self.owner)
            })
            .ok_or_else(|| {
                error(
                    SourceSpan { start: 0, end: 0 },
                    "SCL_OWNER",
                    "ReportControl",
                )
            })?;
        let indexed = node.boolean_attribute("indexed")?;
        if indexed.is_some()
            && document.scl_fingerprint("ReportControl")?
                == crate::version::SclFingerprint::Edition1
        {
            let span = document
                .attribute_value_span(self.node, "indexed")
                .unwrap_or(node.opening);
            return Err(error(span, "SCL_ATTRIBUTE", "indexed"));
        }
        Ok(indexed.unwrap_or(true))
    }

    /// Resolve the SGCB configuration together with both service scopes from its owner.
    /// An empty SettingGroups remains distinguishable from a missing declaration.
    ///
    /// # Errors
    /// Invalid control, owner, configuration or setting-group service declaration.
    pub fn setting_group_context(
        &self,
        document: &EngineeringDocument,
    ) -> Result<SettingGroupContext, EngineeringError> {
        self.setting_group_context_with_work(
            document,
            &mut EngineeringWork::new(usize::MAX, &mut || false),
        )
    }

    fn setting_group_context_with_work(
        &self,
        document: &EngineeringDocument,
        work: &mut EngineeringWork<'_>,
    ) -> Result<SettingGroupContext, EngineeringError> {
        let control = self.setting_control_parameters(document)?;
        let span = document.nodes[self.node].opening;
        let services =
            document.setting_group_scopes(&self.owner.ied, &self.owner.access_point, span, work)?;
        Ok(SettingGroupContext {
            control,
            ied_services: services.ied_services,
            access_point_services: services.access_point_services,
        })
    }

    /// Read the parameters of a SettingControl from its original document.
    ///
    /// # Errors
    /// Invalid owner or declaration, missing count, invalid numbers or active group.
    pub fn setting_control_parameters(
        &self,
        document: &EngineeringDocument,
    ) -> Result<SettingControlParameters, EngineeringError> {
        let node = document.nodes.get(self.node).ok_or_else(|| {
            error(
                SourceSpan { start: 0, end: 0 },
                "SCL_OWNER",
                "SettingControl node is missing",
            )
        })?;
        if self.kind != ControlBlockKind::SettingGroup
            || node.opaque
            || node.name != "SettingControl"
            || document.owner(self.node).as_ref() != Some(&self.owner)
            || !node
                .parent
                .and_then(|p| document.nodes.get(p))
                .is_some_and(|p| !p.opaque && p.name == "LN0")
        {
            return Err(error(
                node.opening,
                "SCL_OWNER",
                "SettingControl node or owner does not match its declaration",
            ));
        }
        let invalid = |field| {
            let span = document
                .attribute_value_span(self.node, field)
                .unwrap_or(node.opening);
            error(span, "SCL_ATTRIBUTE", field)
        };
        let number = |field| node.unsigned_attribute(field).map_err(|_| invalid(field));
        let count = number("numOfSGs")?
            .filter(|n| *n > 0)
            .ok_or_else(|| invalid("numOfSGs"))?;
        let active = number("actSG")?.unwrap_or(1);
        if !(1..=count).contains(&active) {
            return Err(invalid("actSG"));
        }
        let reservation_seconds = match number("resvTms")? {
            Some(n)
                if document
                    .scl_fingerprint("SettingControl")?
                    .supports_setting_group_reservation() =>
            {
                Some(u16::try_from(n).map_err(|_| invalid("resvTms"))?)
            }
            None => None,
            _ => return Err(invalid("resvTms")),
        };
        Ok(SettingControlParameters {
            count,
            active,
            reservation_seconds,
        })
    }
}
/// Full engineering document; unknown extensions round-trip without reserialization.
#[derive(Clone, Debug)]
pub struct EngineeringDocument {
    policy: CompatibilityPolicy,
    owner_depth: usize,
    validation_limits: crate::validation::ValidationLimits,
    source: Vec<u8>,
    /// Caller-selected exchange role.
    pub kind: DocumentKind,
    /// Ordered, parent-linked elements.
    pub nodes: Vec<EngineeringNode>,
    /// Resolved static data-set declarations.
    pub data_sets: Vec<DataSetDefinition>,
    /// Reports/logs/GOOSE/SV/settings.
    pub controls: Vec<ControlBlockDefinition>,
    /// Communication endpoints and configured multicast control references.
    pub communication: Vec<ConnectedAccessPoint>,
    /// Inputs/ExtRef declarations, including explicitly unbound entries.
    pub inputs: Vec<ExternalReference>,
    /// IED and access-point declarations, preserving edition-specific child options.
    pub services: Vec<ServiceCapabilities>,
    /// Substation LNode references with resolved server identities when bound.
    pub substation_nodes: Vec<LogicalNodeReference>,
}
impl EngineeringDocument {
    fn scl_fingerprint(
        &self,
        element: &str,
    ) -> Result<crate::version::SclFingerprint, EngineeringError> {
        let root = &self.nodes[0];
        crate::version::fingerprint(
            root.attribute("version"),
            root.attribute("revision"),
            root.attribute("release"),
        )
        .map_err(|_| error(root.opening, "SCL_VERSION", element))
    }

    /// Byte range of an unqualified attribute's raw value in the original XML.
    pub fn attribute_value_span(&self, node: usize, name: &str) -> Option<SourceSpan> {
        crate::source::attribute_span(
            &self.source,
            self.nodes.get(node)?.opening,
            name,
            self.validation_limits.xml,
        )
    }

    /// Inspect SettingGroups declarations for the selected server, including servers
    /// without an SGCB. ServerAt selects the physical server owner's service scope.
    /// Returns None if no server is available at this access point.
    ///
    /// # Errors
    /// Invalid server reference, ambiguous or malformed services, work limit or cancellation.
    pub fn setting_group_services_at(
        &self,
        ied: &str,
        access_point: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<SettingGroupServiceScopes>, EngineeringError> {
        let Some(server) = self.inspect_access_point_server(ied, access_point, work)? else {
            return Ok(None);
        };
        self.setting_group_scopes(
            ied,
            server.owner_name,
            self.nodes[server.server].opening,
            work,
        )
        .map(Some)
    }

    /// Select the two Services declarations for a server, following ServerAt.
    /// Returns None for an access point without a server.
    /// # Errors
    /// Invalid server reference, ambiguous Services, cancellation or exhausted work.
    pub fn server_service_scopes_at(
        &self,
        ied: &str,
        access_point: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<ServerServiceScopes<'_>>, EngineeringError> {
        let Some(server) = self.inspect_access_point_server(ied, access_point, work)? else {
            return Ok(None);
        };
        self.server_service_scopes(
            ied,
            server.owner_name,
            self.nodes[server.server].opening,
            work,
        )
        .map(Some)
    }

    fn server_service_scopes(
        &self,
        ied_name: &str,
        owner_ap: &str,
        span: SourceSpan,
        work: &mut EngineeringWork<'_>,
    ) -> Result<ServerServiceScopes<'_>, EngineeringError> {
        let mut ied = None;
        let mut access_point = None;
        for entry in &self.services {
            work.checkpoint(span, 1)?;
            let Some((owner, ap)) = self.service_owner(entry.node) else {
                continue;
            };
            if owner.attribute("name") != Some(ied_name) {
                continue;
            }
            let scope = match ap {
                None => &mut ied,
                Some(ap) if ap.attribute("name") == Some(owner_ap) => &mut access_point,
                _ => continue,
            };
            if scope.replace(entry).is_some() {
                return Err(error(
                    self.nodes[entry.node].opening,
                    "SCL_DUPLICATE",
                    "Services",
                ));
            }
        }
        Ok(ServerServiceScopes { ied, access_point })
    }

    fn setting_group_scopes(
        &self,
        ied_name: &str,
        owner_ap: &str,
        span: SourceSpan,
        work: &mut EngineeringWork<'_>,
    ) -> Result<SettingGroupServiceScopes, EngineeringError> {
        let ServerServiceScopes { ied, access_point } =
            self.server_service_scopes(ied_name, owner_ap, span, work)?;
        let mut read = |scope: Option<&ServiceCapabilities>| match scope {
            Some(entry) => entry.setting_groups_with_work(self, work),
            None => Ok(None),
        };
        Ok(SettingGroupServiceScopes {
            ied_services: read(ied)?,
            access_point_services: read(access_point)?,
        })
    }

    /// Find the SGCB governing the selected logical device. The access point
    /// may refer to its server through ServerAt. IED and access-point services
    /// are returned separately, using the owning server's access point.
    /// Returns None if the selected server or its requested SGCB is absent.
    ///
    /// # Errors
    /// Invalid server reference, ambiguous SGCB, invalid setting-group declaration,
    /// work limit or cancellation.
    pub fn setting_group_context_at(
        &self,
        ied: &str,
        access_point: &str,
        logical_device: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<SettingGroupContext>, EngineeringError> {
        let Some(server) = self.inspect_access_point_server(ied, access_point, work)? else {
            return Ok(None);
        };
        let span = self.nodes[server.server].opening;
        let mut selected = None;
        for block in &self.controls {
            work.checkpoint(span, 1)?;
            if block.kind == ControlBlockKind::SettingGroup
                && block.owner.ied == ied
                && block.owner.access_point == server.owner_name
                && block.owner.logical_device == logical_device
                && selected.replace(block).is_some()
            {
                return Err(error(span, "SCL_DUPLICATE", "SettingControl"));
            }
        }
        selected
            .map(|block| block.setting_group_context_with_work(self, work))
            .transpose()
    }

    /// Parse an owned engineering graph with exact source ranges.
    /// # Errors
    /// XML/edition/model errors, graph limits or unresolved local configuration references.
    pub fn parse(
        input: &[u8],
        kind: DocumentKind,
        policy: CompatibilityPolicy,
        limits: EngineeringLimits,
    ) -> Result<Self, EngineeringError> {
        let validation = crate::validation::ValidationLimits {
            xml: limits.xml,
            ..crate::validation::ValidationLimits::default()
        };
        Self::parse_with_validation_limits(input, kind, policy, validation, limits.nodes)
    }
    /// Parse the same strict graph with cooperative cancellation through final publication.
    /// Existing XML/node quotas remain authoritative; no partial graph escapes.
    /// # Errors
    /// Normal strict failures or SCL_CANCELLED with original source context.
    pub fn parse_cancellable(
        input: &[u8],
        kind: DocumentKind,
        policy: CompatibilityPolicy,
        limits: EngineeringLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, EngineeringError> {
        Self::parse_with_validation_limits_cancellable(
            input,
            kind,
            policy,
            crate::validation::ValidationLimits {
                xml: limits.xml,
                ..Default::default()
            },
            limits.nodes,
            cancelled,
        )
    }
    /// Parse the same original graph with explicit core validation and retained-node quotas.
    /// # Errors
    /// Same XML, edition, model, placement/reference and resource failures as parse().
    pub fn parse_with_validation_limits(
        input: &[u8],
        kind: DocumentKind,
        policy: CompatibilityPolicy,
        validation: crate::validation::ValidationLimits,
        max_nodes: usize,
    ) -> Result<Self, EngineeringError> {
        Self::parse_with_validation_limits_cancellable(
            input,
            kind,
            policy,
            validation,
            max_nodes,
            &mut || false,
        )
    }
    /// Explicit core limits and common cancellation over parsing and engineering inventory.
    /// # Errors
    /// Normal strict failures or global SCL_CANCELLED; no partial graph is published.
    pub fn parse_with_validation_limits_cancellable(
        input: &[u8],
        kind: DocumentKind,
        policy: CompatibilityPolicy,
        validation: crate::validation::ValidationLimits,
        max_nodes: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, EngineeringError> {
        Self::parse_with_work(
            input,
            kind,
            policy,
            validation,
            max_nodes,
            &mut EngineeringWork::new(usize::MAX, cancelled),
        )
    }
    /// Share one explicit work/cancellation budget across strict parsing and graph inventory.
    /// Charges parser checkpoints, retained source/attribute bytes, node visits and conservative
    /// ancestor/comparison scans before executing them. The caller may compose subsequent work
    /// with the same control; successful phases never reset its quota or cancellation state.
    /// # Errors
    /// Normal strict failures, SCL_CANCELLED or SCL_LIMIT, without partial graph publication.
    pub fn parse_with_work(
        input: &[u8],
        kind: DocumentKind,
        policy: CompatibilityPolicy,
        validation: crate::validation::ValidationLimits,
        max_nodes: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Self, EngineeringError> {
        let zero = SourceSpan { start: 0, end: 0 };
        let limits = EngineeringLimits {
            xml: validation.xml,
            nodes: max_nodes,
        };
        work.checkpoint(zero, input.len())?;
        crate::model::parse_spanned_cancellable(input, kind, policy, validation, &mut || {
            work.poll()
        })
        .map_err(|e| {
            if let Some(failure) = work.failure(e.span) {
                return failure;
            }
            model_failure(e.span, &e.value)
        })?;
        let (nodes, _) = raw::nodes(input, limits, Some(SCL_NAMESPACE), usize::MAX, work)?;
        work.checkpoint(zero, input.len())?;
        let mut result = Self {
            policy,
            owner_depth: limits.xml.max_depth,
            validation_limits: validation,
            source: input.to_vec(),
            kind,
            nodes,
            data_sets: Vec::new(),
            controls: Vec::new(),
            communication: Vec::new(),
            inputs: Vec::new(),
            services: Vec::new(),
            substation_nodes: Vec::new(),
        };
        result.resolve_configuration(work)?;
        result.resolve_network(limits.xml, work)?;
        work.checkpoint(zero, 1)?;
        Ok(result)
    }
    /// Return the original document byte-for-byte, including Private, comments and extensions.
    pub fn original(&self) -> &[u8] {
        &self.source
    }
    /// Original compatibility policy, retained for construction from this graph's source.
    pub fn compatibility_policy(&self) -> CompatibilityPolicy {
        self.policy
    }
    /// Iterate known semantic elements; opaque Private/extension descendants are excluded.
    pub fn elements<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = (usize, &'a EngineeringNode)> + 'a {
        self.nodes
            .iter()
            .enumerate()
            .filter(move |(_, node)| !node.opaque && node.name == name)
    }
    /// Resolve logical-node ownership without guessing an access point or IED.
    pub fn owner(&self, mut index: usize) -> Option<NodeIdentity> {
        let mut remaining = self.owner_depth.min(self.nodes.len());
        let ln = loop {
            remaining = remaining.checked_sub(1)?;
            let node = self.nodes.get(index)?;
            if node.opaque {
                return None;
            }
            if matches!(node.name.as_str(), "LN" | "LN0") {
                break node;
            }
            index = node.parent?;
        };
        // The remaining walk must fit LD, Server, AccessPoint, IED and SCL.
        if remaining < 5 {
            return None;
        }
        let ld = self.nodes.get(ln.parent?)?;
        let server = self.nodes.get(ld.parent?)?;
        let access_point = self.nodes.get(server.parent?)?;
        let ied = self.nodes.get(access_point.parent?)?;
        if [
            (ld, "LDevice"),
            (server, "Server"),
            (access_point, "AccessPoint"),
            (ied, "IED"),
        ]
        .iter()
        .any(|(node, name)| node.opaque || node.name != *name)
            || ied.parent != Some(0)
        {
            return None;
        }
        let root = self.nodes.first()?;
        if root.opaque || root.name != "SCL" || root.parent.is_some() {
            return None;
        }
        Some(NodeIdentity {
            ied: ied.attribute("name")?.to_owned(),
            access_point: access_point.attribute("name")?.to_owned(),
            logical_device: ld.attribute("inst")?.to_owned(),
            logical_device_name: ld.attribute("ldName").map(str::to_owned),
            logical_node: if ln.name == "LN0" {
                "LLN0".to_owned()
            } else {
                format!(
                    "{}{}{}",
                    ln.attribute("prefix").unwrap_or(""),
                    ln.attribute("lnClass")?,
                    ln.attribute("inst").unwrap_or("")
                )
            },
        })
    }
    fn required<'a>(node: &'a EngineeringNode, name: &str) -> Result<&'a str, EngineeringError> {
        node.attribute(name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| error(node.opening, "SCL_ATTRIBUTE", format!("missing {name}")))
    }
    #[allow(
        clippy::too_many_lines,
        reason = "ordered data-set and control resolution share one source graph"
    )]
    fn resolve_configuration(
        &mut self,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        let mut data_sets = Vec::new();
        for (index, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.span, 1)?;
            if node.opaque || node.name != "DataSet" {
                continue;
            }
            work.checkpoint(
                node.span,
                self.owner_depth
                    .min(self.nodes.len())
                    .saturating_add(data_sets.len()),
            )?;
            let owner = self
                .owner(index)
                .ok_or_else(|| error(node.opening, "SCL_OWNER", "DataSet outside server LN"))?;
            let name = Self::required(node, "name")?.to_owned();
            if data_sets
                .iter()
                .any(|old: &DataSetDefinition| old.owner == owner && old.name == name)
            {
                return Err(error(node.opening, "SCL_DUPLICATE", name));
            }
            let mut members = Vec::new();
            for child in &node.children {
                let child = &self.nodes[*child];
                work.checkpoint(child.span, 1)?;
                if child.opaque || child.name != "FCDA" {
                    continue;
                }
                let index = child
                    .attribute("ix")
                    .map(|s| {
                        crate::lexical::unsigned_int_attribute(s)
                            .map_err(|_| error(child.opening, "SCL_INDEX", s))
                    })
                    .transpose()?;
                members.push(Fcda {
                    logical_device: child
                        .attribute("ldInst")
                        .unwrap_or(&owner.logical_device)
                        .to_owned(),
                    logical_node: format!(
                        "{}{}{}",
                        child.attribute("prefix").unwrap_or(""),
                        Self::required(child, "lnClass")?,
                        child.attribute("lnInst").unwrap_or("")
                    ),
                    data_object: Self::required(child, "doName")?.to_owned(),
                    data_attribute: child.attribute("daName").map(str::to_owned),
                    functional_constraint: Self::required(child, "fc")?.to_owned(),
                    index,
                    span: child.span,
                });
            }
            if members.is_empty() {
                return Err(error(node.span, "SCL_DATASET", "empty data set"));
            }
            data_sets.push(DataSetDefinition {
                owner,
                name,
                members,
                span: node.span,
            });
        }
        let mut controls = Vec::new();
        for (index, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.span, 1)?;
            if node.opaque {
                continue;
            }
            let kind = match node.name.as_str() {
                "ReportControl" => ControlBlockKind::Report,
                "LogControl" => ControlBlockKind::Log,
                "GSEControl" => ControlBlockKind::Goose,
                "SampledValueControl" => ControlBlockKind::SampledValue,
                "SettingControl" => ControlBlockKind::SettingGroup,
                _ => continue,
            };
            work.checkpoint(
                node.span,
                self.owner_depth
                    .min(self.nodes.len())
                    .saturating_add(controls.len())
                    .saturating_add(data_sets.len()),
            )?;
            let owner = self
                .owner(index)
                .ok_or_else(|| error(node.opening, "SCL_OWNER", &node.name))?;
            let name = if kind == ControlBlockKind::SettingGroup {
                "SGCB"
            } else {
                Self::required(node, "name")?
            }
            .to_owned();
            if controls.iter().any(|c: &ControlBlockDefinition| {
                c.kind == kind
                    && c.name == name
                    && (c.owner == owner
                        || (kind == ControlBlockKind::SettingGroup
                            && c.owner.ied == owner.ied
                            && c.owner.access_point == owner.access_point
                            && c.owner.logical_device == owner.logical_device))
            }) {
                return Err(error(node.opening, "SCL_DUPLICATE", name));
            }
            let data_set = node
                .attribute("datSet")
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            if let Some(set) = &data_set
                && !data_sets.iter().any(|d| d.owner == owner && d.name == *set)
            {
                return Err(error(
                    node.opening,
                    "SCL_REFERENCE",
                    format!("unknown data set {set}"),
                ));
            }
            let buffered = node.boolean_attribute("buffered")?.unwrap_or(false);
            controls.push(ControlBlockDefinition {
                owner,
                kind,
                name,
                data_set,
                buffered,
                node: index,
            });
        }
        work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
        self.data_sets = data_sets;
        self.controls = controls;
        Ok(())
    }
    /// Replace selected complete elements, preserving every byte outside those source spans.
    /// Edits cannot overlap; the result is reparsed before publication. Source remains unchanged.
    /// # Errors
    /// Missing/overlapping nodes, output limit or invalid replacement model.
    pub fn replace_elements(
        &self,
        edits: &[(usize, Vec<u8>)],
        policy: CompatibilityPolicy,
        limits: EngineeringLimits,
    ) -> Result<Self, EngineeringError> {
        self.replace_elements_with_work(
            edits,
            policy,
            limits,
            &mut EngineeringWork::new(usize::MAX, &mut || false),
        )
    }

    /// Apply selected exchange edits and reparse the result under one caller budget.
    /// Original indices and semantic validation quotas come from this graph.
    /// The supplied XML and node limits apply to the edited bytes. Cancellation or refusal publishes no graph.
    /// # Errors
    /// Invalid or overlapping spans, work or output limits, cancellation or invalid SCL.
    pub fn replace_elements_with_work(
        &self,
        edits: &[(usize, Vec<u8>)],
        policy: CompatibilityPolicy,
        limits: EngineeringLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Self, EngineeringError> {
        let origin = SourceSpan { start: 0, end: 0 };
        work.checkpoint(origin, edits.len())?;
        let mut replacements = Vec::new();
        for (index, bytes) in edits {
            let node = self.nodes.get(*index).ok_or_else(|| {
                error(SourceSpan { start: 0, end: 0 }, "SCL_EDIT", "node missing")
            })?;
            if self.source.get(node.span.start..node.span.end).is_none() {
                return Err(error(origin, "SCL_EDIT", "invalid source span"));
            }
            replacements.push((node.span, bytes));
        }
        work.checkpoint(
            origin,
            edits
                .len()
                .saturating_mul(edits.len().max(1).ilog2() as usize + 1),
        )?;
        replacements.sort_unstable_by_key(|(span, _)| span.start);
        let mut cursor = 0;
        let mut output = Vec::new();
        for (span, bytes) in replacements {
            if span.start < cursor {
                return Err(error(span, "SCL_EDIT", "overlapping replacement"));
            }
            let size = output
                .len()
                .checked_add(span.start - cursor)
                .and_then(|n| n.checked_add(bytes.len()))
                .filter(|n| *n <= limits.xml.max_document_size)
                .ok_or_else(|| error(span, "SCL_LIMIT", "edited document"))?;
            work.checkpoint(span, size - output.len())?;
            output.reserve(size - output.len());
            output.extend_from_slice(&self.source[cursor..span.start]);
            output.extend_from_slice(bytes);
            cursor = span.end;
        }
        if output.len().saturating_add(self.source.len() - cursor) > limits.xml.max_document_size {
            return Err(error(
                SourceSpan {
                    start: cursor,
                    end: cursor,
                },
                "SCL_LIMIT",
                "edited document",
            ));
        }
        work.checkpoint(origin, self.source.len() - cursor)?;
        output.extend_from_slice(&self.source[cursor..]);
        Self::parse_with_work(
            &output,
            self.kind,
            policy,
            crate::validation::ValidationLimits {
                xml: limits.xml,
                ..self.validation_limits
            },
            limits.nodes,
            work,
        )
    }
}
fn decode_attribute(value: &str, span: SourceSpan) -> Result<String, EngineeringError> {
    crate::lexical::decode_xml_attribute(value)
        .map(alloc::borrow::Cow::into_owned)
        .map_err(|detail| error(span, "SCL_ENTITY", detail))
}
