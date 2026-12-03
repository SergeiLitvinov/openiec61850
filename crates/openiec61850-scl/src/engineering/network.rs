//! Typed engineering links; unknown extension subtrees remain opaque.
use super::{
    ControlBlockKind, EngineeringDocument, EngineeringError, EngineeringNode, EngineeringWork,
    NodeIdentity, SourceSpan, error,
};
use crate::{Event, Reader, XmlLimits};
use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
/// One configured GOOSE/SV destination under Communication/ConnectedAP.
#[derive(Clone, Debug)]
pub struct CommunicationControl {
    /// GOOSE or sampled values.
    pub kind: ControlBlockKind,
    /// Resolved declaration index in EngineeringDocument::controls.
    pub control: usize,
    /// Address parameter type to decoded text, in lexical key order.
    pub address: BTreeMap<String, String>,
    /// Source element retaining timing and edition-specific children.
    pub node: usize,
}

/// Decoded Ethernet address parameters for a GOOSE or SV destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthernetDestination {
    /// Destination MAC address.
    pub mac: [u8; 6],
    /// Ethernet application identifier.
    pub app_id: u16,
    /// VLAN identifier, including explicit priority tagging with zero.
    pub vlan_id: Option<u16>,
    /// Configured VLAN priority, if supplied independently of VLAN ID.
    pub vlan_priority: Option<u8>,
}

impl EthernetDestination {
    /// Write the four recognized fields to an engineering address map in canonical
    /// SCL form. Absent VLAN fields remove their old entries. Other entries survive.
    ///
    /// # Errors
    /// An out-of-range VLAN ID or priority leaves the map untouched.
    #[allow(clippy::many_single_char_names, reason = "Local notation")]
    pub fn write_address(
        &self,
        address: &mut BTreeMap<String, String>,
    ) -> Result<(), EthernetDestinationError> {
        if self.vlan_id.is_some_and(|id| id >= 4095) {
            return Err(EthernetDestinationError::Invalid("VLAN-ID"));
        }
        if self.vlan_priority.is_some_and(|p| p > 7) {
            return Err(EthernetDestinationError::Invalid("VLAN-PRIORITY"));
        }
        let [a, b, c, d, e, f] = self.mac;
        address.insert(
            "MAC-Address".into(),
            format!("{a:02X}-{b:02X}-{c:02X}-{d:02X}-{e:02X}-{f:02X}"),
        );
        address.insert("APPID".into(), format!("{:04X}", self.app_id));
        for (name, value) in [
            ("VLAN-ID", self.vlan_id.map(|v| format!("{v:03X}"))),
            ("VLAN-PRIORITY", self.vlan_priority.map(|v| format!("{v}"))),
        ] {
            if let Some(value) = value {
                address.insert(name.into(), value);
            } else {
                address.remove(name);
            }
        }
        Ok(())
    }
}

/// An invalid or missing Ethernet destination parameter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EthernetDestinationError {
    /// A required parameter was not supplied.
    Missing(&'static str),
    /// A supplied parameter cannot be represented in the Ethernet profile.
    Invalid(&'static str),
    /// The MAC address does not have six components.
    MacLength,
}

impl core::fmt::Display for EthernetDestinationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Missing(parameter) => write!(f, "{parameter} required"),
            Self::Invalid(parameter) => write!(f, "invalid {parameter}"),
            Self::MacLength => f.write_str("invalid MAC length"),
        }
    }
}

impl core::error::Error for EthernetDestinationError {}

impl CommunicationControl {
    /// Decode the selected L2 destination without applying publisher defaults
    /// or discarding unknown address parameters from the engineering model.
    ///
    /// # Errors
    /// MAC-Address or APPID is missing, or a known parameter is malformed.
    pub fn ethernet_destination(&self) -> Result<EthernetDestination, EthernetDestinationError> {
        use EthernetDestinationError::{Invalid, MacLength, Missing};
        let required = |name| self.address.get(name).ok_or(Missing(name));
        let mac = required("MAC-Address")?;
        let mut parts = mac.split(if mac.contains(':') { ':' } else { '-' });
        let mut octets = [0; 6];
        for octet in &mut octets {
            let part = parts.next().ok_or(MacLength)?;
            if part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(Invalid("MAC-Address"));
            }
            *octet = u8::from_str_radix(part, 16).map_err(|_| Invalid("MAC-Address"))?;
        }
        if parts.next().is_some() {
            return Err(MacLength);
        }
        let number = |value: &str, radix| {
            if value.starts_with('+') {
                return None;
            }
            u16::from_str_radix(value, radix).ok()
        };
        let app_id = number(required("APPID")?, 16).ok_or(Invalid("APPID"))?;
        let vlan_id = self
            .address
            .get("VLAN-ID")
            .map(|value| {
                number(value, 16)
                    .filter(|&id| id < 4095)
                    .ok_or(Invalid("VLAN-ID"))
            })
            .transpose()?;
        let vlan_priority = self
            .address
            .get("VLAN-PRIORITY")
            .map(|value| {
                number(value, 10)
                    .and_then(|priority| u8::try_from(priority).ok())
                    .filter(|&priority| priority < 8)
                    .ok_or(Invalid("VLAN-PRIORITY"))
            })
            .transpose()?;
        Ok(EthernetDestination {
            mac: octets,
            app_id,
            vlan_id,
            vlan_priority,
        })
    }
}
/// Explicit communication endpoint; no listener or publisher is started by parsing it.
#[derive(Clone, Debug)]
pub struct ConnectedAccessPoint {
    /// Parent SubNetwork name.
    pub subnetwork: String,
    /// Resolved IED name.
    pub ied: String,
    /// Resolved access-point name.
    pub access_point: String,
    /// IP/OSI address parameters.
    pub address: BTreeMap<String, String>,
    /// Resolved multicast controls.
    pub controls: Vec<CommunicationControl>,
    /// Complete source location.
    pub span: SourceSpan,
}
/// One Inputs/ExtRef; unbound engineering inputs remain explicit.
#[derive(Clone, Debug)]
pub struct ExternalReference {
    /// Destination logical node.
    pub owner: InputOwner,
    /// Source IED, if bound.
    pub ied: Option<String>,
    /// Source LD instance.
    pub logical_device: Option<String>,
    /// Source LN prefix/class/instance combined when the class is present.
    pub logical_node: Option<String>,
    /// Source DO path.
    pub data_object: Option<String>,
    /// Source DA path.
    pub data_attribute: Option<String>,
    /// MMS/GOOSE/SMV/Poll service declaration, if specified.
    pub service_type: Option<String>,
    /// Vendor-local input binding address.
    pub internal_address: Option<String>,
    /// Exact source element, including source control block attributes.
    pub node: usize,
}
/// Client LN identity; it has no server logical-device instance or MMS domain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientNodeIdentity {
    /// IED name.
    pub ied: String,
    /// Access-point name.
    pub access_point: String,
    /// Prefix + class + instance of the LN directly below the access point.
    pub logical_node: String,
}
/// Explicit destination ownership, independent of the ExtRef's optional source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InputOwner {
    /// LN in a server logical device.
    Server(NodeIdentity),
    /// LN directly below an AccessPoint, without an invented LD/domain.
    Client(ClientNodeIdentity),
}
impl InputOwner {
    /// Server identity only when the destination is a server LN.
    pub fn server(&self) -> Option<&NodeIdentity> {
        if let Self::Server(owner) = self {
            Some(owner)
        } else {
            None
        }
    }
    /// Client identity only when the destination is an access-point client LN.
    pub fn client(&self) -> Option<&ClientNodeIdentity> {
        if let Self::Client(owner) = self {
            Some(owner)
        } else {
            None
        }
    }
}
/// IED or access-point service capabilities with options retained in the graph.
#[derive(Clone, Debug)]
pub struct ServiceCapabilities {
    /// Owning IED name.
    pub ied: String,
    /// Services element.
    pub node: usize,
    /// Capability local names and their source node indices.
    pub capabilities: BTreeMap<String, usize>,
}
/// An explicitly declared setting-group operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingGroupOperation {
    /// Explicit resvTms flag. None means the attribute was omitted.
    pub reservation_time: Option<bool>,
}

impl SettingGroupOperation {
    /// Whether this operation advertises reservation time. An omitted flag
    /// does not advertise the capability.
    pub fn supports_reservation_time(self) -> bool {
        self.reservation_time.unwrap_or(false)
    }
}

/// Operations declared in a single Services/SettingGroups element.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SettingGroupServices {
    /// SGEdit declaration.
    pub edit: Option<SettingGroupOperation>,
    /// ConfSG declaration.
    pub configure: Option<SettingGroupOperation>,
}

/// Fact selected by a condition identifier in an application's NSD catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingGroupCapability {
    /// SGEdit is declared.
    Edit,
    /// ConfSG is declared.
    Configure,
    /// SGEdit advertises resvTms.
    EditReservation,
    /// ConfSG advertises resvTms.
    ConfigureReservation,
}

#[cfg(feature = "nsd")]
impl SettingGroupServices {
    /// Evaluate MOcond, MFcond or OFcond in this SettingGroups declaration.
    /// The caller maps the exact identifier from its selected catalog and edition.
    /// Unknown identifiers and unrelated conditions yield no requirement.
    pub fn presence_requirement(
        &self,
        rule: &str,
        args: Option<&str>,
        identify: impl FnOnce(&str) -> Option<SettingGroupCapability>,
    ) -> Option<crate::nsd::NsdPresenceRequirement> {
        crate::nsd::service_fact_requirement(rule, args, |fact| {
            let crate::nsd::NsdServiceFact::Condition(id) = fact else {
                return None;
            };
            Some(match identify(id)? {
                SettingGroupCapability::Edit => self.edit.is_some(),
                SettingGroupCapability::Configure => self.configure.is_some(),
                SettingGroupCapability::EditReservation => self
                    .edit
                    .is_some_and(SettingGroupOperation::supports_reservation_time),
                SettingGroupCapability::ConfigureReservation => self
                    .configure
                    .is_some_and(SettingGroupOperation::supports_reservation_time),
            })
        })
    }
}

impl ServiceCapabilities {
    /// Read SGEdit and ConfSG from this IED or access-point service declaration.
    /// An absent SettingGroups yields None; an empty declaration yields empty operations.
    /// Pass the original engineering document.
    ///
    /// # Errors
    /// Duplicate operations, invalid reservation flags or flags outside the edition profile.
    pub fn setting_groups(
        &self,
        document: &EngineeringDocument,
    ) -> Result<Option<SettingGroupServices>, EngineeringError> {
        self.setting_groups_with_work(
            document,
            &mut EngineeringWork::new(usize::MAX, &mut || false),
        )
    }

    pub(super) fn setting_groups_with_work(
        &self,
        document: &EngineeringDocument,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<SettingGroupServices>, EngineeringError> {
        let Some(&index) = self.capabilities.get("SettingGroups") else {
            return Ok(None);
        };
        let Some(groups) = document.nodes.get(index).filter(|node| {
            !node.opaque
                && node.name == "SettingGroups"
                && node.parent == Some(self.node)
                && document
                    .service_owner(self.node)
                    .is_some_and(|(ied, _)| ied.attribute("name") == Some(self.ied.as_str()))
        }) else {
            return Err(error(
                SourceSpan { start: 0, end: 0 },
                "SCL_OWNER",
                "SettingGroups",
            ));
        };
        work.checkpoint(groups.opening, 1)?;
        let supports_reservation = document
            .scl_fingerprint("SettingGroups")?
            .supports_setting_group_reservation();
        let mut result = SettingGroupServices::default();
        for child in &groups.children {
            let option = document
                .nodes
                .get(*child)
                .ok_or_else(|| error(groups.opening, "SCL_OWNER", "SettingGroups child"))?;
            work.checkpoint(option.opening, 1)?;
            if option.parent != Some(index) {
                return Err(error(option.opening, "SCL_OWNER", "SettingGroups child"));
            }
            if option.opaque {
                continue;
            }
            let slot = match option.name.as_str() {
                "SGEdit" => &mut result.edit,
                "ConfSG" => &mut result.configure,
                _ => continue,
            };
            if slot.is_some() {
                return Err(error(option.opening, "SCL_DUPLICATE", &option.name));
            }
            let reservation_time = option
                .boolean_attribute("resvTms")
                .map_err(|_| error(option.opening, "SCL_ATTRIBUTE", "resvTms"))?;
            if !supports_reservation && reservation_time.is_some() {
                let span = document
                    .attribute_value_span(*child, "resvTms")
                    .unwrap_or(option.opening);
                return Err(error(span, "SCL_ATTRIBUTE", "resvTms"));
            }
            *slot = Some(SettingGroupOperation { reservation_time });
        }
        Ok(Some(result))
    }

    /// Name of the declaring access point, if scoped to an access point.
    /// Pass the original graph from which this record was obtained.
    pub fn access_point<'a>(&self, document: &'a EngineeringDocument) -> Option<&'a str> {
        let (ied, access_point) = document.service_owner(self.node)?;
        if ied.attribute("name") != Some(self.ied.as_str()) {
            return None;
        }
        access_point?.attribute("name")
    }

    /// Iterate the declared capabilities in XML order, including their original nodes.
    /// Pass the graph from which this record was obtained. Opaque children are skipped.
    pub fn declarations<'a>(
        &'a self,
        document: &'a EngineeringDocument,
    ) -> impl Iterator<Item = &'a EngineeringNode> + 'a {
        document
            .nodes
            .get(self.node)
            .filter(|node| !node.opaque && node.name == "Services")
            .into_iter()
            .flat_map(|node| &node.children)
            .filter_map(move |index| {
                let node = document.nodes.get(*index)?;
                (!node.opaque
                    && node.parent == Some(self.node)
                    && self.capabilities.get(&node.name) == Some(index))
                .then_some(node)
            })
    }
}
/// Substation-to-server LN assignment; unbound iedName=None remains unbound.
#[derive(Clone, Debug)]
pub struct LogicalNodeReference {
    /// Exact source element.
    pub node: usize,
    /// Resolved server identity, absent for an unbound engineering node.
    pub target: Option<NodeIdentity>,
}
impl EngineeringDocument {
    /// Locate the Services declaration for exactly one IED or access point.
    /// Pass None for the IED scope. A missing access-point declaration yields
    /// None even when that IED declares its own services.
    pub fn services_at(
        &self,
        ied: &str,
        access_point: Option<&str>,
    ) -> Option<&ServiceCapabilities> {
        let mut matches = self.services.iter().filter(|entry| {
            let Some((owner, ap)) = self.service_owner(entry.node) else {
                return false;
            };
            owner.attribute("name") == Some(ied)
                && ap.and_then(|node| node.attribute("name")) == access_point
        });
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    pub(super) fn service_owner(
        &self,
        index: usize,
    ) -> Option<(&EngineeringNode, Option<&EngineeringNode>)> {
        let services = self.nodes.get(index)?;
        if services.opaque || services.name != "Services" {
            return None;
        }
        let parent = self.nodes.get(services.parent?)?;
        let (ied, access_point) = match parent.name.as_str() {
            "IED" => (parent, None),
            "AccessPoint" if !parent.opaque => (self.nodes.get(parent.parent?)?, Some(parent)),
            _ => return None,
        };
        (!ied.opaque && ied.name == "IED" && ied.parent == Some(0)).then_some((ied, access_point))
    }

    /// Resolve an ExtRef/destination owner explicitly, including an access-point client LN.
    /// Opaque/invalid placement and ancestry-budget exhaustion return None. No LD is synthesized.
    pub fn input_owner(&self, mut index: usize) -> Option<InputOwner> {
        let start = self.nodes.get(index)?;
        if start.name == "ExtRef" {
            let inputs = self.nodes.get(start.parent?)?;
            let owner = self.nodes.get(inputs.parent?)?;
            if inputs.opaque
                || inputs.name != "Inputs"
                || owner.opaque
                || !matches!(owner.name.as_str(), "LN" | "LN0")
            {
                return None;
            }
        }
        let mut remaining = self.owner_depth.min(self.nodes.len());
        while remaining > 0 {
            remaining -= 1;
            let node = self.nodes.get(index)?;
            if node.opaque {
                return None;
            }
            if node.name == "LN0" || node.name == "LN" {
                let parent = self.nodes.get(node.parent?)?;
                if !parent.opaque && parent.name == "AccessPoint" && node.name == "LN" {
                    let ied = self.nodes.get(parent.parent?)?;
                    if ied.opaque || ied.name != "IED" || ied.parent != Some(0) {
                        return None;
                    }
                    let root = self.nodes.first()?;
                    if root.opaque || root.name != "SCL" || root.parent.is_some() {
                        return None;
                    }
                    return Some(InputOwner::Client(ClientNodeIdentity {
                        ied: Self::required(ied, "name").ok()?.to_owned(),
                        access_point: Self::required(parent, "name").ok()?.to_owned(),
                        logical_node: format!(
                            "{}{}{}",
                            node.attribute("prefix").unwrap_or(""),
                            Self::required(node, "lnClass").ok()?,
                            node.attribute("inst").unwrap_or("")
                        ),
                    }));
                }
                return self.owner(index).map(InputOwner::Server);
            }
            index = node.parent?;
        }
        None
    }
    fn ancestor(
        &self,
        mut index: usize,
        name: &str,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<&EngineeringNode>, EngineeringError> {
        loop {
            let node = &self.nodes[index];
            work.checkpoint(node.span, 1)?;
            if !node.opaque && node.name == name {
                return Ok(Some(node));
            }
            let Some(parent) = node.parent else {
                return Ok(None);
            };
            index = parent;
        }
    }
    pub(super) fn simple_text(
        &self,
        index: usize,
        limits: XmlLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<String, EngineeringError> {
        let node = &self.nodes[index];
        work.checkpoint(node.span, node.span.end.saturating_sub(node.span.start))?;
        if node.opening.end == node.span.end {
            return Ok(String::new());
        }
        let source = &self.source[node.span.start..node.span.end];
        let read_error = |failure| error(node.span, "SCL_TEXT", format!("{failure}"));
        let mut reader = Reader::with_limits(source, limits).map_err(read_error)?;
        reader.next_event().map_err(read_error)?;
        let mut text = String::new();
        while let Some(event) = reader.next_event().map_err(read_error)? {
            work.checkpoint(node.span, 1)?;
            match event {
                Event::Text(part) | Event::Cdata(part) => {
                    let decoded =
                        crate::lexical::decode_xml_text(part, matches!(event, Event::Cdata(_)))
                            .map_err(|detail| error(node.span, "SCL_ENTITY", detail))?;
                    text.push_str(&decoded);
                }
                Event::EndElement { .. } => {
                    return Ok(text.trim_matches(crate::lexical::XML_WHITESPACE).to_owned());
                }
                _ => {
                    return Err(error(
                        node.span,
                        "SCL_TEXT",
                        "nested element in simple text",
                    ));
                }
            }
        }
        Err(error(node.span, "SCL_TEXT", "missing closing tag"))
    }
    fn address(
        &self,
        index: usize,
        limits: XmlLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<BTreeMap<String, String>, EngineeringError> {
        let mut result = BTreeMap::new();
        let mut found = false;
        for child in &self.nodes[index].children {
            let node = &self.nodes[*child];
            work.checkpoint(node.span, 1)?;
            if node.opaque || node.name != "Address" {
                continue;
            }
            if found {
                return Err(error(node.span, "SCL_DUPLICATE", "Address"));
            }
            found = true;
            for parameter in &node.children {
                let p = &self.nodes[*parameter];
                work.checkpoint(p.span, 1)?;
                if p.opaque || p.name != "P" {
                    continue;
                }
                let kind = Self::required(p, "type")?;
                match result.entry(kind.to_owned()) {
                    alloc::collections::btree_map::Entry::Occupied(_) => {
                        return Err(error(
                            p.opening,
                            "SCL_DUPLICATE",
                            format!("address parameter {kind}"),
                        ));
                    }
                    alloc::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(self.simple_text(*parameter, limits, work)?);
                    }
                }
            }
        }
        Ok(result)
    }
    #[allow(
        clippy::too_many_lines,
        reason = "one bounded pass resolves communication and external engineering links"
    )]
    pub(super) fn resolve_network(
        &mut self,
        limits: XmlLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        let access_points = self.index_access_points(|span| work.checkpoint(span, 1))?;
        let mut goose_controls = BTreeMap::new();
        let mut sv_controls = BTreeMap::new();
        for (index, control) in self.controls.iter().enumerate() {
            work.checkpoint(self.nodes[control.node].span, 1)?;
            let controls = match control.kind {
                ControlBlockKind::Goose => &mut goose_controls,
                ControlBlockKind::SampledValue => &mut sv_controls,
                _ => continue,
            };
            controls
                .entry((
                    control.owner.ied.as_str(),
                    control.owner.access_point.as_str(),
                    control.owner.logical_device.as_str(),
                    control.name.as_str(),
                ))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(index));
        }
        let mut communication = Vec::new();
        let mut subnetworks = BTreeMap::new();
        let mut endpoints = BTreeSet::new();
        for (index, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.span, 1)?;
            if node.opaque {
                continue;
            }
            if node.name == "SubNetwork" {
                if node.parent.is_some_and(|parent| {
                    let owner = &self.nodes[parent];
                    !owner.opaque && owner.name == "Communication" && owner.parent == Some(0)
                }) {
                    let name = Self::required(node, "name")?;
                    if subnetworks.insert(name, index).is_some() {
                        return Err(error(
                            node.opening,
                            "SCL_DUPLICATE",
                            format!("subnetwork {name}"),
                        ));
                    }
                }
                continue;
            }
            if node.name != "ConnectedAP" {
                continue;
            }
            let Some(subnetwork_index) = node.parent else {
                continue;
            };
            let Some(subnetwork) = self.nodes[subnetwork_index]
                .attribute("name")
                .filter(|name| subnetworks.get(name) == Some(&subnetwork_index))
            else {
                continue;
            };
            let ied = Self::required(node, "iedName")?;
            let ap = Self::required(node, "apName")?;
            // Inventory retains ambiguous declarations for inspection. Strict
            // source and model construction still require a unique AccessPoint.
            if access_points.resolve(ied, ap) == Err(super::AccessPointLookupError::Missing) {
                return Err(error(
                    node.span,
                    "SCL_REFERENCE",
                    format!("unknown access point {ied}/{ap}"),
                ));
            }
            if !endpoints.insert((subnetwork_index, ied, ap)) {
                return Err(error(
                    node.span,
                    "SCL_DUPLICATE",
                    format!("connected access point {ied}/{ap} in {subnetwork}"),
                ));
            }
            let mut controls = Vec::new();
            let mut used_controls = BTreeSet::new();
            for child in &node.children {
                let entry = &self.nodes[*child];
                work.checkpoint(entry.span, 1)?;
                if entry.opaque {
                    continue;
                }
                let (kind, declarations) = match entry.name.as_str() {
                    "GSE" => (ControlBlockKind::Goose, &goose_controls),
                    "SMV" => (ControlBlockKind::SampledValue, &sv_controls),
                    _ => continue,
                };
                let ld = Self::required(entry, "ldInst")?;
                let name = Self::required(entry, "cbName")?;
                let Some(Some(control)) = declarations.get(&(ied, ap, ld, name)).copied() else {
                    return Err(error(
                        entry.span,
                        "SCL_REFERENCE",
                        format!("ambiguous or missing control {ied}/{ld}/{name}"),
                    ));
                };
                if !used_controls.insert(control) {
                    return Err(error(entry.span, "SCL_DUPLICATE", name));
                }
                controls.push(CommunicationControl {
                    kind,
                    control,
                    address: self.address(*child, limits, work)?,
                    node: *child,
                });
            }
            communication.push(ConnectedAccessPoint {
                subnetwork: subnetwork.to_owned(),
                ied: ied.to_owned(),
                access_point: ap.to_owned(),
                address: self.address(index, limits, work)?,
                controls,
                span: node.span,
            });
        }
        let mut inputs = Vec::new();
        for (index, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.span, 1)?;
            if node.opaque || node.name != "ExtRef" {
                continue;
            }
            work.checkpoint(node.span, self.owner_depth.min(self.nodes.len()))?;
            let owner = self
                .input_owner(index)
                .ok_or_else(|| error(node.span, "SCL_OWNER", "ExtRef outside LN/Inputs"))?;
            let text = |key| {
                node.attribute(key)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
            };
            let logical_node = node.attribute("lnClass").map(|class| {
                format!(
                    "{}{}{}",
                    node.attribute("prefix").unwrap_or(""),
                    class,
                    node.attribute("lnInst").unwrap_or("")
                )
            });
            inputs.push(ExternalReference {
                owner,
                ied: text("iedName"),
                logical_device: text("ldInst"),
                logical_node,
                data_object: text("doName"),
                data_attribute: text("daName"),
                service_type: text("serviceType"),
                internal_address: text("intAddr"),
                node: index,
            });
        }
        let mut services = Vec::new();
        let mut service_owners = BTreeSet::new();
        for (index, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.span, 1)?;
            if node.opaque || node.name != "Services" {
                continue;
            }
            let (ied, access_point) = self.service_owner(index).ok_or_else(|| {
                error(
                    node.span,
                    "SCL_OWNER",
                    "Services outside IED or AccessPoint",
                )
            })?;
            let ied = Self::required(ied, "name")?;
            if let Some(access_point) = access_point {
                Self::required(access_point, "name")?;
            }
            if !service_owners.insert(node.parent) {
                return Err(error(node.opening, "SCL_DUPLICATE", "Services"));
            }
            let mut capabilities = BTreeMap::new();
            for child in &node.children {
                let entry = &self.nodes[*child];
                work.checkpoint(entry.span, 1)?;
                if entry.opaque {
                    continue;
                }
                if capabilities.insert(entry.name.clone(), *child).is_some() {
                    return Err(error(entry.span, "SCL_DUPLICATE", &entry.name));
                }
            }
            services.push(ServiceCapabilities {
                ied: ied.to_owned(),
                node: index,
                capabilities,
            });
        }
        let mut substation_nodes = Vec::new();
        let mut server_nodes = Vec::new();
        for (index, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.span, 1)?;
            if !node.opaque && matches!(node.name.as_str(), "LN" | "LN0") {
                work.checkpoint(node.span, self.owner_depth.min(self.nodes.len()))?;
                if let Some(owner) = self.owner(index) {
                    server_nodes.push(owner);
                }
            }
        }
        let mut server_node_index = BTreeMap::new();
        for owner in &server_nodes {
            work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
            server_node_index
                .entry((
                    owner.ied.as_str(),
                    owner.logical_device.as_str(),
                    owner.logical_node.as_str(),
                ))
                .and_modify(|entry| *entry = None)
                .or_insert(Some(owner));
        }
        for (index, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.span, 1)?;
            if node.opaque || node.name != "LNode" {
                continue;
            }
            if self.ancestor(index, "Substation", work)?.is_none() {
                continue;
            }
            let ied = node
                .attribute("iedName")
                .filter(|v| !v.is_empty() && *v != "None");
            let target = if let Some(ied) = ied {
                let ld = Self::required(node, "ldInst")?;
                let ln = format!(
                    "{}{}{}",
                    node.attribute("prefix").unwrap_or(""),
                    Self::required(node, "lnClass")?,
                    node.attribute("lnInst").unwrap_or("")
                );
                work.checkpoint(node.span, 1)?;
                let target = server_node_index
                    .get(&(ied, ld, ln.as_str()))
                    .copied()
                    .flatten()
                    .ok_or_else(|| {
                        error(
                            node.span,
                            "SCL_REFERENCE",
                            format!("ambiguous or missing LN {ied}/{ld}/{ln}"),
                        )
                    })?;
                Some(target.clone())
            } else {
                None
            };
            substation_nodes.push(LogicalNodeReference {
                node: index,
                target,
            });
        }
        work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
        self.communication = communication;
        self.inputs = inputs;
        self.services = services;
        self.substation_nodes = substation_nodes;
        Ok(())
    }
}
