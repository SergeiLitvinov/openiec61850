//! Owned runtime hierarchy generated from validated SCL.
//!
//! Standard baseline: IEC 61850-6:2009, Edition 2.0 normative `SCL_IED.xsd` and
//! `SCL_DataTypeTemplates.xsd`; normative `2007B4` and `2007C5` XSD bundles are also acquired.
//! Verification remains `PROVISIONAL` until their complete constraints are implemented.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::SourceSpan;
use crate::model::{self, DocumentKind, ModelError};
use crate::namespace::{
    ExpandedAttribute, ExpandedName, NamespaceError, NamespaceEvent, NamespaceReader,
};
use crate::validation::ValidationLimits;
use crate::version::{CompatibilityPolicy, SCL_NAMESPACE};

/// Limits for owned runtime-model generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeLimits {
    /// Core XML and semantic limits.
    pub validation: ValidationLimits,
    /// Maximum access points across all IEDs.
    pub max_access_points: usize,
    /// Maximum logical devices across all access points.
    pub max_logical_devices: usize,
    /// Maximum logical nodes, including client-side LNs.
    pub max_logical_nodes: usize,
    /// Maximum logical-node type declarations.
    pub max_lnode_types: usize,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            validation: ValidationLimits::default(),
            max_access_points: 262_144,
            max_logical_devices: 1_048_576,
            max_logical_nodes: 4_194_304,
            max_lnode_types: 1_048_576,
        }
    }
}

/// Owned runtime model suitable after the source SCL buffer is released.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeModel {
    /// Explicit SCL exchange role.
    pub document_kind: DocumentKind,
    /// SCL `Header/@id`.
    pub header_id: String,
    /// Runtime IED hierarchy in document order.
    pub ieds: Vec<RuntimeIed>,
}

/// One runtime IED.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeIed {
    /// Unique IED name.
    pub name: String,
    /// Access points in document order.
    pub access_points: Vec<RuntimeAccessPoint>,
}

/// One runtime access point.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeAccessPoint {
    /// Unique access-point name within the IED.
    pub name: String,
    /// Server logical devices.
    pub logical_devices: Vec<RuntimeLogicalDevice>,
    /// Client logical nodes declared directly below the access point.
    pub client_logical_nodes: Vec<RuntimeLogicalNode>,
}

/// One runtime logical device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeLogicalDevice {
    /// Logical-device instance identifier.
    pub inst: String,
    /// Optional explicit logical-device name.
    pub ld_name: Option<String>,
    /// Logical nodes in document order, including LN0.
    pub logical_nodes: Vec<RuntimeLogicalNode>,
    span: SourceSpan,
}

#[cfg(test)]
impl RuntimeLogicalDevice {
    pub(crate) fn new_for_generator_test() -> Self {
        Self {
            inst: "LD0".to_owned(),
            ld_name: None,
            logical_nodes: vec![RuntimeLogicalNode {
                kind: LogicalNodeKind::Ln0,
                prefix: String::new(),
                class: "LLN0".to_owned(),
                inst: String::new(),
                ln_type: "T0".to_owned(),
                span: SourceSpan { start: 0, end: 0 },
            }],
            span: SourceSpan { start: 0, end: 0 },
        }
    }
}

/// Logical-node role within an access point or logical device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogicalNodeKind {
    /// Required zero logical node (`LLN0`).
    Ln0,
    /// Ordinary or client logical node.
    Ln,
}

/// One runtime logical node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeLogicalNode {
    /// LN0 or ordinary LN.
    pub kind: LogicalNodeKind,
    /// Optional product prefix, defaulting to empty.
    pub prefix: String,
    /// IEC logical-node class.
    pub class: String,
    /// Logical-node instance, empty for LN0.
    pub inst: String,
    /// Referenced `LNodeType/@id`.
    pub ln_type: String,
    span: SourceSpan,
}

impl RuntimeLogicalNode {
    pub(crate) fn matches_instance_name(&self, name: &str) -> bool {
        name.strip_prefix(self.prefix.as_str())
            .and_then(|s| s.strip_suffix(self.inst.as_str()))
            == Some(self.class.as_str())
    }

    pub(crate) fn source_span(&self) -> Option<SourceSpan> {
        (self.span.start < self.span.end).then_some(self.span)
    }
}

/// Runtime generation diagnostic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeError {
    /// Source range associated with the failure.
    pub span: SourceSpan,
    /// Failure category.
    pub kind: RuntimeErrorKind,
}

/// Runtime generation failure category.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeErrorKind {
    /// Top-level model validation failed.
    Model(ModelError),
    /// Namespace-aware model pass failed.
    Namespace(NamespaceError),
    /// A required attribute is absent or encoded.
    InvalidAttribute(&'static str),
    /// A hierarchy element occurs under an invalid parent.
    InvalidPlacement(&'static str),
    /// A scoped identifier is duplicated.
    DuplicateIdentifier {
        /// Identifier category.
        element: &'static str,
        /// Duplicate identifier.
        value: String,
    },
    /// A logical device has no LN0 or more than one LN0.
    InvalidLn0,
    /// A logical node references no matching `(id, lnClass)` template key.
    UnknownLNodeType {
        /// Referenced type identifier.
        id: String,
        /// Expected logical-node class.
        class: String,
    },
    /// The type ID exists but its declared class differs from the instance class.
    LNodeClassMismatch {
        /// Referenced LNodeType identifier.
        id: String,
        /// Class on LN or LN0.
        instance: String,
        /// A class declared for this identifier.
        template: String,
    },
    /// A runtime collection limit was exceeded.
    ResourceLimitExceeded {
        /// Limited collection.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SCL bytes {}..{}: ",
            self.span.start, self.span.end
        )?;
        match &self.kind {
            RuntimeErrorKind::Model(error) => error.fmt(formatter),
            RuntimeErrorKind::Namespace(error) => error.fmt(formatter),
            RuntimeErrorKind::InvalidAttribute(name) => {
                write!(formatter, "invalid required attribute {name}")
            }
            RuntimeErrorKind::InvalidPlacement(name) => {
                write!(formatter, "invalid placement of {name}")
            }
            RuntimeErrorKind::DuplicateIdentifier { element, value } => {
                write!(formatter, "duplicate {element} identifier {value:?}")
            }
            RuntimeErrorKind::InvalidLn0 => {
                formatter.write_str("logical device must contain exactly one valid LN0")
            }
            RuntimeErrorKind::UnknownLNodeType { id, class } => {
                write!(formatter, "unknown LNodeType key ({id:?}, {class:?})")
            }
            RuntimeErrorKind::LNodeClassMismatch {
                id,
                instance,
                template,
            } => {
                write!(
                    formatter,
                    "instance class {instance:?} references LNodeType {id:?} declared for {template:?}"
                )
            }
            RuntimeErrorKind::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "{resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for RuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            RuntimeErrorKind::Model(error) => Some(error),
            RuntimeErrorKind::Namespace(error) => Some(error),
            _ => None,
        }
    }
}

fn failure(span: SourceSpan, kind: RuntimeErrorKind) -> RuntimeError {
    RuntimeError { span, kind }
}

fn attribute<'a>(attributes: &[ExpandedAttribute<'a>], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|attribute| {
            attribute.name.namespace_uri.is_none() && attribute.name.local_name == name
        })
        .map(|attribute| attribute.value)
}

fn required(
    attributes: &[ExpandedAttribute<'_>],
    name: &'static str,
    span: SourceSpan,
) -> Result<String, RuntimeError> {
    let value = attribute(attributes, name)
        .filter(|value| !value.contains('&'))
        .ok_or_else(|| failure(span, RuntimeErrorKind::InvalidAttribute(name)))?;
    Ok(value.to_owned())
}

struct Builder<'a> {
    path: Vec<Option<&'a str>>,
    ieds: Vec<RuntimeIed>,
    ied_spans: Vec<SourceSpan>,
    access_point_spans: Vec<Vec<SourceSpan>>,
    templates: BTreeSet<(String, String)>,
    access_point_count: usize,
    logical_device_count: usize,
    logical_node_count: usize,
    limits: RuntimeLimits,
}

impl<'a> Builder<'a> {
    fn new(limits: RuntimeLimits) -> Self {
        Self {
            path: Vec::new(),
            ieds: Vec::new(),
            ied_spans: Vec::new(),
            access_point_spans: Vec::new(),
            templates: BTreeSet::new(),
            access_point_count: 0,
            logical_device_count: 0,
            logical_node_count: 0,
            limits,
        }
    }

    fn parent(&self) -> Option<&str> {
        self.path.last().copied().flatten()
    }

    fn check_limit(
        count: usize,
        limit: usize,
        resource: &'static str,
        span: SourceSpan,
    ) -> Result<(), RuntimeError> {
        if count >= limit {
            Err(failure(
                span,
                RuntimeErrorKind::ResourceLimitExceeded { resource, limit },
            ))
        } else {
            Ok(())
        }
    }

    fn add_ied(
        &mut self,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
    ) -> Result<(), RuntimeError> {
        let name = required(attributes, "name", span)?;
        self.ieds.push(RuntimeIed {
            name,
            access_points: Vec::new(),
        });
        self.ied_spans.push(span);
        self.access_point_spans.push(Vec::new());
        Ok(())
    }

    fn add_access_point(
        &mut self,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
    ) -> Result<(), RuntimeError> {
        Self::check_limit(
            self.access_point_count,
            self.limits.max_access_points,
            "access point count",
            span,
        )?;
        let name = required(attributes, "name", span)?;
        let ied = self
            .ieds
            .last_mut()
            .ok_or_else(|| failure(span, RuntimeErrorKind::InvalidPlacement("AccessPoint")))?;
        if ied.access_points.iter().any(|item| item.name == name) {
            return Err(failure(
                span,
                RuntimeErrorKind::DuplicateIdentifier {
                    element: "AccessPoint/@name",
                    value: name,
                },
            ));
        }
        ied.access_points.push(RuntimeAccessPoint {
            name,
            logical_devices: Vec::new(),
            client_logical_nodes: Vec::new(),
        });
        self.access_point_spans
            .last_mut()
            .expect("IED span recorded")
            .push(span);
        self.access_point_count += 1;
        Ok(())
    }

    fn add_logical_device(
        &mut self,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
    ) -> Result<(), RuntimeError> {
        Self::check_limit(
            self.logical_device_count,
            self.limits.max_logical_devices,
            "logical device count",
            span,
        )?;
        let inst = required(attributes, "inst", span)?;
        let ied = self
            .ieds
            .last_mut()
            .ok_or_else(|| failure(span, RuntimeErrorKind::InvalidPlacement("LDevice")))?;
        if ied
            .access_points
            .iter()
            .flat_map(|ap| &ap.logical_devices)
            .any(|item| item.inst == inst)
        {
            return Err(failure(
                span,
                RuntimeErrorKind::DuplicateIdentifier {
                    element: "LDevice/@inst",
                    value: inst,
                },
            ));
        }
        let access_point = ied
            .access_points
            .last_mut()
            .ok_or_else(|| failure(span, RuntimeErrorKind::InvalidPlacement("LDevice")))?;
        access_point.logical_devices.push(RuntimeLogicalDevice {
            inst,
            ld_name: attribute(attributes, "ldName").map(str::to_owned),
            logical_nodes: Vec::new(),
            span,
        });
        self.logical_device_count += 1;
        Ok(())
    }

    fn logical_node(
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
        kind: LogicalNodeKind,
    ) -> Result<RuntimeLogicalNode, RuntimeError> {
        let class = required(attributes, "lnClass", span)?;
        let inst = required(attributes, "inst", span)?;
        if kind == LogicalNodeKind::Ln0 && (class != "LLN0" || !inst.is_empty()) {
            return Err(failure(span, RuntimeErrorKind::InvalidLn0));
        }
        Ok(RuntimeLogicalNode {
            kind,
            prefix: attribute(attributes, "prefix")
                .unwrap_or_default()
                .to_owned(),
            class,
            inst,
            ln_type: required(attributes, "lnType", span)?,
            span,
        })
    }

    fn add_logical_node(
        &mut self,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
        kind: LogicalNodeKind,
    ) -> Result<(), RuntimeError> {
        Self::check_limit(
            self.logical_node_count,
            self.limits.max_logical_nodes,
            "logical node count",
            span,
        )?;
        let node = Self::logical_node(attributes, span, kind)?;
        let in_logical_device = self.parent() == Some("LDevice");
        let access_point = self
            .ieds
            .last_mut()
            .and_then(|ied| ied.access_points.last_mut())
            .ok_or_else(|| failure(span, RuntimeErrorKind::InvalidPlacement("LN")))?;
        let nodes = if in_logical_device {
            &mut access_point
                .logical_devices
                .last_mut()
                .ok_or_else(|| failure(span, RuntimeErrorKind::InvalidPlacement("LN")))?
                .logical_nodes
        } else {
            &mut access_point.client_logical_nodes
        };
        let duplicate = nodes.iter().any(|item| {
            item.prefix == node.prefix && item.class == node.class && item.inst == node.inst
        });
        if duplicate {
            return Err(failure(
                span,
                RuntimeErrorKind::DuplicateIdentifier {
                    element: "logical node",
                    value: format!("{}{}{}", node.prefix, node.class, node.inst),
                },
            ));
        }
        if kind == LogicalNodeKind::Ln0
            && nodes.iter().any(|item| item.kind == LogicalNodeKind::Ln0)
        {
            return Err(failure(span, RuntimeErrorKind::InvalidLn0));
        }
        nodes.push(node);
        self.logical_node_count += 1;
        Ok(())
    }

    fn add_template(
        &mut self,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
    ) -> Result<(), RuntimeError> {
        Self::check_limit(
            self.templates.len(),
            self.limits.max_lnode_types,
            "LNodeType count",
            span,
        )?;
        let key = (
            required(attributes, "id", span)?,
            required(attributes, "lnClass", span)?,
        );
        if !self.templates.insert(key.clone()) {
            return Err(failure(
                span,
                RuntimeErrorKind::DuplicateIdentifier {
                    element: "LNodeType/(id,lnClass)",
                    value: format!("{}/{}", key.0, key.1),
                },
            ));
        }
        Ok(())
    }

    fn element(
        &mut self,
        name: ExpandedName<'a>,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
    ) -> Result<(), RuntimeError> {
        if name.namespace_uri != Some(SCL_NAMESPACE) {
            return Ok(());
        }
        let parent = self.parent();
        match name.local_name {
            "IED" if parent == Some("SCL") => self.add_ied(attributes, span),
            "AccessPoint" if parent == Some("IED") => self.add_access_point(attributes, span),
            "LDevice" if parent == Some("Server") => self.add_logical_device(attributes, span),
            "LN0" if parent == Some("LDevice") => {
                self.add_logical_node(attributes, span, LogicalNodeKind::Ln0)
            }
            "LN" if matches!(parent, Some("LDevice" | "AccessPoint")) => {
                self.add_logical_node(attributes, span, LogicalNodeKind::Ln)
            }
            "LNodeType" if parent == Some("DataTypeTemplates") => {
                self.add_template(attributes, span)
            }
            "IED" | "AccessPoint" | "LDevice" | "LN0" | "LN" | "LNodeType" => Err(failure(
                span,
                RuntimeErrorKind::InvalidPlacement(match name.local_name {
                    "IED" => "IED",
                    "AccessPoint" => "AccessPoint",
                    "LDevice" => "LDevice",
                    "LN0" => "LN0",
                    "LN" => "LN",
                    "LNodeType" => "LNodeType",
                    _ => unreachable!(),
                }),
            )),
            _ => Ok(()),
        }
    }

    fn finish(self, cancelled: &mut dyn FnMut() -> bool) -> Result<Vec<RuntimeIed>, RuntimeError> {
        for (ied_index, ied) in self.ieds.iter().enumerate() {
            checkpoint(self.ied_spans[ied_index], cancelled)?;
            for (ap_index, access_point) in ied.access_points.iter().enumerate() {
                checkpoint(self.access_point_spans[ied_index][ap_index], cancelled)?;
                for device in &access_point.logical_devices {
                    checkpoint(device.span, cancelled)?;
                    let mut ln0_count = 0;
                    for node in &device.logical_nodes {
                        checkpoint(node.span, cancelled)?;
                        ln0_count += usize::from(node.kind == LogicalNodeKind::Ln0);
                    }
                    if ln0_count != 1 {
                        return Err(failure(device.span, RuntimeErrorKind::InvalidLn0));
                    }
                    for node in &device.logical_nodes {
                        checkpoint(node.span, cancelled)?;
                        self.check_reference(node)?;
                    }
                }
                for node in &access_point.client_logical_nodes {
                    checkpoint(node.span, cancelled)?;
                    self.check_reference(node)?;
                }
            }
        }
        Ok(self.ieds)
    }

    fn check_reference(&self, node: &RuntimeLogicalNode) -> Result<(), RuntimeError> {
        if self
            .templates
            .contains(&(node.ln_type.clone(), node.class.clone()))
        {
            Ok(())
        } else {
            let first = self
                .templates
                .range((node.ln_type.clone(), String::new())..)
                .next();
            let kind = match first {
                Some((id, class)) if id == &node.ln_type => RuntimeErrorKind::LNodeClassMismatch {
                    id: id.clone(),
                    instance: node.class.clone(),
                    template: class.clone(),
                },
                _ => RuntimeErrorKind::UnknownLNodeType {
                    id: node.ln_type.clone(),
                    class: node.class.clone(),
                },
            };
            Err(failure(node.span, kind))
        }
    }
}

/// Validates SCL and generates an owned IED/AP/LD/LN runtime hierarchy.
///
/// # Errors
///
/// Returns [`RuntimeError`] for top-level validation errors, invalid hierarchy/identifiers,
/// unresolved logical-node types, or exceeded runtime limits.
pub fn generate(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    limits: RuntimeLimits,
) -> Result<RuntimeModel, RuntimeError> {
    generate_cancellable(input, document_kind, policy, limits, &mut || false)
}

/// Generate with cooperative cancellation in validation, construction and reference checks.
/// # Errors
/// Ordinary runtime errors or nested Namespace(Cancelled). No partial model is returned.
pub fn generate_cancellable(
    input: &[u8],
    document_kind: DocumentKind,
    policy: CompatibilityPolicy,
    limits: RuntimeLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<RuntimeModel, RuntimeError> {
    let document = model::parse_spanned_cancellable(
        input,
        document_kind,
        policy,
        limits.validation,
        cancelled,
    )
    .map_err(|cause| failure(cause.span, RuntimeErrorKind::Model(cause.value)))?;
    generate_validated_cancellable(
        input,
        document_kind,
        limits,
        &document.model().header,
        cancelled,
    )
}

fn checkpoint(span: SourceSpan, cancelled: &mut dyn FnMut() -> bool) -> Result<(), RuntimeError> {
    crate::namespace::check_cancel(cancelled)
        .map_err(|cause| failure(span, RuntimeErrorKind::Namespace(cause)))
}

pub(crate) fn generate_validated_cancellable(
    input: &[u8],
    document_kind: DocumentKind,
    limits: RuntimeLimits,
    header: &crate::model::Header<'_>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<RuntimeModel, RuntimeError> {
    generate_validated_inner(input, document_kind, limits, header, cancelled).map_err(
        |mut error| {
            let attribute = match &error.kind {
                RuntimeErrorKind::InvalidAttribute(name) => Some(*name),
                RuntimeErrorKind::UnknownLNodeType { .. }
                | RuntimeErrorKind::LNodeClassMismatch { .. } => Some("lnType"),
                RuntimeErrorKind::DuplicateIdentifier {
                    element: "AccessPoint",
                    ..
                } => Some("name"),
                RuntimeErrorKind::DuplicateIdentifier {
                    element: "LDevice", ..
                } => Some("inst"),
                _ => None,
            };
            if let Some(span) = attribute.and_then(|name| {
                crate::source::attribute_span(input, error.span, name, limits.validation.xml)
            }) {
                error.span = span;
            }
            error
        },
    )
}
fn generate_validated_inner(
    input: &[u8],
    document_kind: DocumentKind,
    limits: RuntimeLimits,
    header: &crate::model::Header<'_>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<RuntimeModel, RuntimeError> {
    checkpoint(SourceSpan { start: 0, end: 0 }, cancelled)?;
    let mut reader =
        NamespaceReader::with_limits(input, limits.validation.xml).map_err(|cause| {
            failure(
                SourceSpan { start: 0, end: 0 },
                RuntimeErrorKind::Namespace(cause),
            )
        })?;
    let mut builder = Builder::new(limits);
    while let Some(event) = reader
        .next_spanned_event_cancellable(cancelled)
        .map_err(|cause| failure(reader.diagnostic_span(), RuntimeErrorKind::Namespace(cause)))?
    {
        let empty = matches!(event.value, NamespaceEvent::EmptyElement { .. });
        match event.value {
            NamespaceEvent::StartElement { name, attributes }
            | NamespaceEvent::EmptyElement { name, attributes } => {
                let semantic = name.namespace_uri == Some(SCL_NAMESPACE);
                if semantic {
                    crate::namespace::with_decoded_attributes(
                        &attributes,
                        || {
                            failure(
                                event.span,
                                RuntimeErrorKind::InvalidAttribute("attribute character reference"),
                            )
                        },
                        |attributes| builder.element(name, attributes, event.span),
                    )?;
                }
                if !empty {
                    builder.path.push(semantic.then_some(name.local_name));
                }
            }
            NamespaceEvent::EndElement { .. } => {
                builder.path.pop();
            }
            NamespaceEvent::Text(_) | NamespaceEvent::Cdata(_) => {}
        }
    }
    let ieds = builder.finish(cancelled)?;
    checkpoint(
        SourceSpan {
            start: reader.offset(),
            end: reader.offset(),
        },
        cancelled,
    )?;
    Ok(RuntimeModel {
        document_kind,
        header_id: crate::lexical::decode_xml_attribute(header.id)
            .map_err(|_| failure(header.span, RuntimeErrorKind::InvalidAttribute("id")))?
            .into_owned(),
        ieds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::SclEdition;

    fn policy() -> CompatibilityPolicy {
        CompatibilityPolicy::Exact(SclEdition::Edition2_0)
    }

    fn document(body: &str) -> String {
        format!(
            r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="P"/>{body}</SCL>"#
        )
    }

    #[test]
    fn generates_owned_runtime_hierarchy_and_resolves_types() {
        let input = document(
            r#"<IED name="A"><AccessPoint name="P"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="T0"/><LN prefix="P" lnClass="XCBR" inst="1" lnType="T1"/></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="T0" lnClass="LLN0"><DO name="Beh" type="D0"/></LNodeType><LNodeType id="T1" lnClass="XCBR"><DO name="Pos" type="D1"/></LNodeType></DataTypeTemplates>"#,
        );
        let runtime = generate(
            input.as_bytes(),
            DocumentKind::Scd,
            policy(),
            RuntimeLimits::default(),
        );
        let runtime = runtime.expect("runtime model");
        assert_eq!(runtime.header_id, "P");
        assert_eq!(
            runtime.ieds[0].access_points[0].logical_devices[0]
                .logical_nodes
                .len(),
            2
        );
        drop(input);
        assert_eq!(runtime.ieds[0].name, "A");
    }

    #[test]
    fn rejects_missing_ln0_and_unknown_type() {
        let missing_ln0 = document(
            r#"<IED name="A"><AccessPoint name="P"><Server><LDevice inst="LD0"><LN lnClass="XCBR" inst="1" lnType="T"/></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="T" lnClass="XCBR"><DO name="Pos" type="D"/></LNodeType></DataTypeTemplates>"#,
        );
        assert!(matches!(
            generate(
                missing_ln0.as_bytes(),
                DocumentKind::Icd,
                policy(),
                RuntimeLimits::default()
            ),
            Err(RuntimeError {
                kind: RuntimeErrorKind::InvalidLn0,
                ..
            })
        ));
        let unknown = document(
            r#"<IED name="A"><AccessPoint name="P"><Server><LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="missing"/></LDevice></Server></AccessPoint></IED>"#,
        );
        assert!(matches!(
            generate(
                unknown.as_bytes(),
                DocumentKind::Icd,
                policy(),
                RuntimeLimits::default()
            ),
            Err(RuntimeError {
                kind: RuntimeErrorKind::UnknownLNodeType { .. },
                ..
            })
        ));
    }

    #[test]
    fn enforces_runtime_collection_limits() {
        let input = document(r#"<IED name="A"><AccessPoint name="P"/></IED>"#);
        let limits = RuntimeLimits {
            max_access_points: 0,
            ..RuntimeLimits::default()
        };
        assert!(matches!(
            generate(input.as_bytes(), DocumentKind::Icd, policy(), limits),
            Err(RuntimeError {
                kind: RuntimeErrorKind::ResourceLimitExceeded {
                    resource: "access point count",
                    ..
                },
                ..
            })
        ));
    }
}

#[cfg(test)]
mod cancellation_tests;
