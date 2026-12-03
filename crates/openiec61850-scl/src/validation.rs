//! Resource-bounded core semantic validation for SCL documents.
//!
//! Standard baseline: IEC 61850-6:2009, Edition 2.0 normative XSD (`SCL.xsd`, schema version
//! 3.0) for root ordering, required identifiers, and root key/keyref constraints. Normative
//! `2007B4` and `2007C5` XSD bundles are acquired; their complete rule set is not yet implemented.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
#[cfg(test)]
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::namespace::{ExpandedAttribute, NamespaceError, NamespaceEvent, NamespaceReader};
use crate::version::{self, CompatibilityPolicy, SCL_NAMESPACE, SclFingerprint, VersionError};
use crate::{SourceSpan, Spanned, XmlLimits};

/// Resource limits applied by core SCL semantic validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidationLimits {
    /// XML parser limits.
    pub xml: XmlLimits,
    /// Maximum top-level `IED` elements.
    pub max_ieds: usize,
    /// Maximum top-level `Substation` elements.
    pub max_substations: usize,
    /// Maximum `ConnectedAP` references.
    pub max_connected_ap_references: usize,
}

impl Default for ValidationLimits {
    fn default() -> Self {
        Self {
            xml: XmlLimits::default(),
            max_ieds: 65_536,
            max_substations: 65_536,
            max_connected_ap_references: 262_144,
        }
    }
}

/// Zero-copy summary produced after successful core validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidationSummary<'a> {
    /// Detected SCL schema fingerprint.
    pub fingerprint: SclFingerprint,
    /// Required project/file identifier as spelled in the source `Header/@id`.
    pub header_id: &'a str,
    /// Number of top-level IED definitions.
    pub ied_count: usize,
    /// Number of top-level substation definitions.
    pub substation_count: usize,
    /// Number of validated `ConnectedAP` references.
    pub connected_ap_count: usize,
}

/// Semantic diagnostic with an exact source range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationError {
    /// Element range, or an empty range at the parser offset when no event was available.
    pub span: SourceSpan,
    /// Diagnostic category.
    pub kind: ValidationErrorKind,
}

/// Core SCL semantic diagnostic category.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ValidationErrorKind {
    /// Edition fingerprinting failed.
    Version(VersionError),
    /// Namespace-aware XML parsing failed.
    Namespace(NamespaceError),
    /// The detected edition is rejected by the caller's explicit policy.
    IncompatibleEdition(SclFingerprint),
    /// The SCL root is missing or structurally invalid.
    InvalidRoot,
    /// A mandatory unqualified attribute is absent.
    MissingAttribute(&'static str),
    /// An identifier/reference contains an invalid or unsupported XML reference.
    EncodedAttribute(&'static str),
    /// A root child is absent.
    MissingElement(&'static str),
    /// A root child occurs more than once where the schema allows one.
    DuplicateElement(&'static str),
    /// A top-level SCL element violates the normative root sequence.
    RootElementOrder,
    /// A SCL-namespace child is not permitted directly below `SCL`.
    UnexpectedRootElement(String),
    /// Character data occurs where the SCL root schema is element-only.
    UnexpectedRootText,
    /// An IED or substation key is duplicated.
    DuplicateKey {
        /// Key category.
        element: &'static str,
        /// Duplicated borrowed key copied for stable diagnostics.
        value: String,
    },
    /// `ConnectedAP/@iedName` does not resolve to a top-level `IED/@name`.
    UnknownIedReference(String),
    /// A configured semantic collection limit was exceeded.
    ResourceLimitExceeded {
        /// Limited collection.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "SCL bytes {}..{}: ",
            self.span.start, self.span.end
        )?;
        match &self.kind {
            ValidationErrorKind::Version(error) => error.fmt(formatter),
            ValidationErrorKind::Namespace(error) => error.fmt(formatter),
            ValidationErrorKind::IncompatibleEdition(fingerprint) => {
                write!(
                    formatter,
                    "edition {fingerprint:?} is rejected by compatibility policy"
                )
            }
            ValidationErrorKind::InvalidRoot => formatter.write_str("invalid SCL root"),
            ValidationErrorKind::MissingAttribute(name) => {
                write!(formatter, "missing required attribute {name}")
            }
            ValidationErrorKind::EncodedAttribute(name) => {
                write!(
                    formatter,
                    "attribute {name} contains an invalid XML reference"
                )
            }
            ValidationErrorKind::MissingElement(name) => {
                write!(formatter, "missing required element {name}")
            }
            ValidationErrorKind::DuplicateElement(name) => {
                write!(formatter, "element {name} occurs more than once")
            }
            ValidationErrorKind::RootElementOrder => {
                formatter.write_str("top-level SCL element is out of order")
            }
            ValidationErrorKind::UnexpectedRootElement(name) => {
                write!(formatter, "unexpected top-level SCL element {name}")
            }
            ValidationErrorKind::UnexpectedRootText => {
                formatter.write_str("non-whitespace text directly below SCL")
            }
            ValidationErrorKind::DuplicateKey { element, value } => {
                write!(formatter, "duplicate {element} key {value:?}")
            }
            ValidationErrorKind::UnknownIedReference(name) => {
                write!(formatter, "ConnectedAP references unknown IED {name:?}")
            }
            ValidationErrorKind::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "{resource} exceeds limit {limit}")
            }
        }
    }
}

impl Error for ValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.kind {
            ValidationErrorKind::Version(error) => Some(error),
            ValidationErrorKind::Namespace(error) => Some(error),
            _ => None,
        }
    }
}

fn error(span: SourceSpan, kind: ValidationErrorKind) -> ValidationError {
    ValidationError { span, kind }
}

fn attribute<'a>(attributes: &[ExpandedAttribute<'a>], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|attribute| {
            attribute.name.namespace_uri.is_none() && attribute.name.local_name == name
        })
        .map(|attribute| attribute.value)
}

fn required_attribute<'a>(
    attributes: &[ExpandedAttribute<'a>],
    name: &'static str,
    span: SourceSpan,
) -> Result<&'a str, ValidationError> {
    attribute(attributes, name)
        .ok_or_else(|| error(span, ValidationErrorKind::MissingAttribute(name)))
}

fn decoded_key<'a>(
    value: &'a str,
    name: &'static str,
    span: SourceSpan,
) -> Result<alloc::borrow::Cow<'a, str>, ValidationError> {
    crate::lexical::decode_xml_attribute(value)
        .map_err(|_| error(span, ValidationErrorKind::EncodedAttribute(name)))
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
enum RootRank {
    #[default]
    Extension,
    Text,
    Private,
    Header,
    Substation,
    Communication,
    Ied,
    DataTypeTemplates,
}

fn root_rank(name: &str) -> Option<RootRank> {
    match name {
        "Text" => Some(RootRank::Text),
        "Private" => Some(RootRank::Private),
        "Header" => Some(RootRank::Header),
        "Substation" => Some(RootRank::Substation),
        "Communication" => Some(RootRank::Communication),
        "IED" => Some(RootRank::Ied),
        "DataTypeTemplates" => Some(RootRank::DataTypeTemplates),
        _ => None,
    }
}

struct State<'a> {
    rank: RootRank,
    root_span: SourceSpan,
    header_id: Option<&'a str>,
    text_seen: bool,
    communication_seen: bool,
    templates_seen: bool,
    ieds: BTreeSet<alloc::borrow::Cow<'a, str>>,
    substations: BTreeSet<alloc::borrow::Cow<'a, str>>,
    references: Vec<(alloc::borrow::Cow<'a, str>, SourceSpan)>,
}

impl<'a> State<'a> {
    fn new(root_span: SourceSpan) -> Self {
        Self {
            rank: RootRank::Extension,
            root_span,
            header_id: None,
            text_seen: false,
            communication_seen: false,
            templates_seen: false,
            ieds: BTreeSet::new(),
            substations: BTreeSet::new(),
            references: Vec::new(),
        }
    }

    fn top_level(
        &mut self,
        name: &str,
        attributes: &[ExpandedAttribute<'a>],
        span: SourceSpan,
        limits: ValidationLimits,
    ) -> Result<(), ValidationError> {
        let rank = root_rank(name).ok_or_else(|| {
            error(
                span,
                ValidationErrorKind::UnexpectedRootElement(name.to_owned()),
            )
        })?;
        if rank < self.rank {
            return Err(error(span, ValidationErrorKind::RootElementOrder));
        }
        self.rank = rank;
        match rank {
            RootRank::Text if core::mem::replace(&mut self.text_seen, true) => {
                Err(error(span, ValidationErrorKind::DuplicateElement("Text")))
            }
            RootRank::Header if self.header_id.is_some() => {
                Err(error(span, ValidationErrorKind::DuplicateElement("Header")))
            }
            RootRank::Header => {
                let id = required_attribute(attributes, "id", span)?;
                decoded_key(id, "id", span)?;
                self.header_id = Some(id);
                Ok(())
            }
            RootRank::Substation => {
                if self.substations.len() >= limits.max_substations {
                    return Err(error(
                        span,
                        ValidationErrorKind::ResourceLimitExceeded {
                            resource: "substation count",
                            limit: limits.max_substations,
                        },
                    ));
                }
                let name =
                    decoded_key(required_attribute(attributes, "name", span)?, "name", span)?;
                if self.substations.contains(name.as_ref()) {
                    return Err(error(
                        span,
                        ValidationErrorKind::DuplicateKey {
                            element: "Substation/@name",
                            value: name.into_owned(),
                        },
                    ));
                }
                self.substations.insert(name);
                Ok(())
            }
            RootRank::Communication if core::mem::replace(&mut self.communication_seen, true) => {
                Err(error(
                    span,
                    ValidationErrorKind::DuplicateElement("Communication"),
                ))
            }
            RootRank::Ied => {
                if self.ieds.len() >= limits.max_ieds {
                    return Err(error(
                        span,
                        ValidationErrorKind::ResourceLimitExceeded {
                            resource: "IED count",
                            limit: limits.max_ieds,
                        },
                    ));
                }
                let name =
                    decoded_key(required_attribute(attributes, "name", span)?, "name", span)?;
                if self.ieds.contains(name.as_ref()) {
                    return Err(error(
                        span,
                        ValidationErrorKind::DuplicateKey {
                            element: "IED/@name",
                            value: name.into_owned(),
                        },
                    ));
                }
                self.ieds.insert(name);
                Ok(())
            }
            RootRank::DataTypeTemplates if core::mem::replace(&mut self.templates_seen, true) => {
                Err(error(
                    span,
                    ValidationErrorKind::DuplicateElement("DataTypeTemplates"),
                ))
            }
            RootRank::Extension
            | RootRank::Text
            | RootRank::Private
            | RootRank::Communication
            | RootRank::DataTypeTemplates => Ok(()),
        }
    }

    fn connected_ap(
        &mut self,
        attributes: &[ExpandedAttribute<'a>],
        span: SourceSpan,
        limits: ValidationLimits,
    ) -> Result<(), ValidationError> {
        if self.references.len() >= limits.max_connected_ap_references {
            return Err(error(
                span,
                ValidationErrorKind::ResourceLimitExceeded {
                    resource: "ConnectedAP reference count",
                    limit: limits.max_connected_ap_references,
                },
            ));
        }
        let name = decoded_key(
            required_attribute(attributes, "iedName", span)?,
            "iedName",
            span,
        )?;
        self.references.push((name, span));
        Ok(())
    }
}

struct Validator<'a> {
    state: Option<State<'a>>,
    depth: usize,
    root_closed: bool,
    in_communication: bool,
    in_subnetwork: bool,
    limits: ValidationLimits,
}

impl<'a> Validator<'a> {
    fn new(limits: ValidationLimits) -> Self {
        Self {
            state: None,
            depth: 0,
            root_closed: false,
            in_communication: false,
            in_subnetwork: false,
            limits,
        }
    }

    fn element(
        &mut self,
        name: crate::namespace::ExpandedName<'a>,
        attributes: &[ExpandedAttribute<'a>],
        span: SourceSpan,
        opens: bool,
    ) -> Result<(), ValidationError> {
        if self.state.is_none() {
            if !opens
                || self.root_closed
                || name.namespace_uri != Some(SCL_NAMESPACE)
                || name.local_name != "SCL"
            {
                return Err(error(span, ValidationErrorKind::InvalidRoot));
            }
            self.state = Some(State::new(span));
            self.depth = 1;
            return Ok(());
        }
        if self.root_closed || self.depth == 0 {
            return Err(error(span, ValidationErrorKind::InvalidRoot));
        }
        let state = self.state.as_mut().ok_or_else(|| {
            error(
                SourceSpan { start: 0, end: 0 },
                ValidationErrorKind::InvalidRoot,
            )
        })?;
        if name.namespace_uri == Some(SCL_NAMESPACE) {
            match (self.depth, name.local_name) {
                (1, local_name) => {
                    state.top_level(local_name, attributes, span, self.limits)?;
                    self.in_communication = opens && local_name == "Communication";
                }
                (2, "SubNetwork") if self.in_communication => self.in_subnetwork = opens,
                (3, "ConnectedAP") if self.in_subnetwork => {
                    state.connected_ap(attributes, span, self.limits)?;
                }
                _ => {}
            }
        }
        if opens {
            self.depth += 1;
        }
        Ok(())
    }

    fn event(&mut self, spanned: Spanned<NamespaceEvent<'a>>) -> Result<(), ValidationError> {
        let span = spanned.span;
        match spanned.value {
            NamespaceEvent::StartElement { name, attributes } => {
                self.element(name, &attributes, span, true)
            }
            NamespaceEvent::EmptyElement { name, attributes } => {
                self.element(name, &attributes, span, false)
            }
            NamespaceEvent::EndElement { .. } => {
                self.depth = self
                    .depth
                    .checked_sub(1)
                    .ok_or_else(|| error(span, ValidationErrorKind::InvalidRoot))?;
                if self.depth == 0 {
                    self.root_closed = true;
                }
                if self.depth == 2 {
                    self.in_subnetwork = false;
                }
                if self.depth == 1 {
                    self.in_communication = false;
                }
                Ok(())
            }
            NamespaceEvent::Text(text)
                if !crate::lexical::is_xml_whitespace(text) && self.depth <= 1 =>
            {
                Err(error(span, ValidationErrorKind::UnexpectedRootText))
            }
            NamespaceEvent::Cdata(_) if self.depth <= 1 => {
                Err(error(span, ValidationErrorKind::UnexpectedRootText))
            }
            NamespaceEvent::Text(_) | NamespaceEvent::Cdata(_) => Ok(()),
        }
    }

    fn finish(self) -> Result<State<'a>, ValidationError> {
        let state = self.state.ok_or_else(|| {
            error(
                SourceSpan { start: 0, end: 0 },
                ValidationErrorKind::InvalidRoot,
            )
        })?;
        if !self.root_closed {
            return Err(error(state.root_span, ValidationErrorKind::InvalidRoot));
        }
        Ok(state)
    }
}

/// Validates core SCL root semantics and cross-references using decoded keys.
/// Unescaped keys borrow the original input.
///
/// # Errors
///
/// Returns [`ValidationError`] for XML/namespace failures, rejected editions, invalid root
/// structure, missing or duplicate keys, unresolved `ConnectedAP` references, and exceeded limits.
pub fn validate(
    input: &[u8],
    policy: CompatibilityPolicy,
    limits: ValidationLimits,
) -> Result<ValidationSummary<'_>, ValidationError> {
    validate_cancellable(input, policy, limits, &mut || false)
}

/// Validate with cooperative cancellation across fingerprinting, events and key references.
/// # Errors
/// Ordinary validation errors or nested Namespace(Cancelled). One event scan is not interruptible.
pub fn validate_cancellable<'a>(
    input: &'a [u8],
    policy: CompatibilityPolicy,
    limits: ValidationLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ValidationSummary<'a>, ValidationError> {
    let detected = version::detect_spanned_cancellable(input, limits.xml, cancelled)
        .map_err(|cause| error(cause.span, ValidationErrorKind::Version(cause.value)))?;
    let fingerprint = detected.value;
    if !policy.accepts(fingerprint) {
        return Err(error(
            detected.span,
            ValidationErrorKind::IncompatibleEdition(fingerprint),
        ));
    }

    crate::namespace::check_cancel(cancelled)
        .map_err(|cause| error(detected.span, ValidationErrorKind::Namespace(cause)))?;
    let mut reader = NamespaceReader::with_limits(input, limits.xml).map_err(|cause| {
        error(
            SourceSpan { start: 0, end: 0 },
            ValidationErrorKind::Namespace(cause),
        )
    })?;
    let mut validator = Validator::new(limits);
    loop {
        let event = reader
            .next_spanned_event_cancellable(cancelled)
            .map_err(|cause| {
                error(
                    reader.diagnostic_span(),
                    ValidationErrorKind::Namespace(cause),
                )
            })?;
        let Some(spanned) = event else { break };
        validator.event(spanned)?;
    }

    let state = validator.finish()?;
    let header_id = state.header_id.ok_or_else(|| {
        error(
            state.root_span,
            ValidationErrorKind::MissingElement("Header"),
        )
    })?;
    for (name, span) in &state.references {
        let span = *span;
        crate::namespace::check_cancel(cancelled)
            .map_err(|cause| error(span, ValidationErrorKind::Namespace(cause)))?;
        if !state.ieds.contains(name.as_ref()) {
            return Err(error(
                span,
                ValidationErrorKind::UnknownIedReference(name.as_ref().to_owned()),
            ));
        }
    }
    Ok(ValidationSummary {
        fingerprint,
        header_id,
        ied_count: state.ieds.len(),
        substation_count: state.substations.len(),
        connected_ap_count: state.references.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::SclEdition;

    const PREFIX: &str =
        r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A">"#;

    fn policy() -> CompatibilityPolicy {
        CompatibilityPolicy::Exact(SclEdition::Edition2_0)
    }

    #[test]
    fn validates_decoded_keys_and_preserves_borrowed_header_spelling() {
        let input = format!(
            "{PREFIX}<Header id=\"p&#49;\"/><Communication><SubNetwork name=\"N\"><ConnectedAP iedName=\"A\" apName=\"P\"/></SubNetwork></Communication><IED name=\"&#65;\"/></SCL>"
        );
        let summary = validate(input.as_bytes(), policy(), ValidationLimits::default()).unwrap();
        assert_eq!(summary.header_id, "p&#49;");
        assert_eq!(summary.connected_ap_count, 1);
        let duplicate = input.replace("</SCL>", "<IED name=\"A\"/></SCL>");
        let failure =
            validate(duplicate.as_bytes(), policy(), ValidationLimits::default()).unwrap_err();
        assert!(
            matches!(failure.kind, ValidationErrorKind::DuplicateKey { element: "IED/@name", value } if value == "A")
        );
        assert_eq!(
            &duplicate[failure.span.start..failure.span.end],
            "<IED name=\"A\"/>"
        );
    }

    #[test]
    fn validates_root_keys_and_connected_ap_references() {
        let input = format!(
            "{PREFIX}<Header id=\"project\"/><Substation name=\"S1\"/><Communication><SubNetwork name=\"N\"><ConnectedAP iedName=\"A\" apName=\"P\"/></SubNetwork></Communication><IED name=\"A\"/><DataTypeTemplates/></SCL>"
        );
        let summary = validate(input.as_bytes(), policy(), ValidationLimits::default())
            .expect("valid core SCL");
        assert_eq!(summary.header_id, "project");
        assert_eq!(summary.ied_count, 1);
        assert_eq!(summary.substation_count, 1);
        assert_eq!(summary.connected_ap_count, 1);
    }

    #[test]
    fn rejects_duplicate_keys_and_reports_second_element_span() {
        let input = format!("{PREFIX}<Header id=\"p\"/><IED name=\"A\"/><IED name=\"A\"/></SCL>");
        let second = input.rfind("<IED").expect("second IED");
        let error = validate(input.as_bytes(), policy(), ValidationLimits::default())
            .expect_err("duplicate IED");
        assert_eq!(error.span.start, second);
        assert!(matches!(
            error.kind,
            ValidationErrorKind::DuplicateKey {
                element: "IED/@name",
                ..
            }
        ));
    }

    #[test]
    fn connected_ap_validation_is_scoped_to_communication_subnetworks() {
        let input = format!(
            r#"{PREFIX}<Private type="test"><ConnectedAP/></Private><Header id="p"/>
            <Communication>
                <SubNetwork name="N">
                    <Private type="test"><ConnectedAP iedName="missing"/></Private>
                    <ConnectedAP iedName="A" apName="P"/>
                </SubNetwork>
                <ext:SubNetwork xmlns:ext="urn:test"><ConnectedAP/></ext:SubNetwork>
            </Communication>
            <IED name="A"><Private type="test"><SubNetwork><ConnectedAP/></SubNetwork></Private></IED>
            </SCL>"#
        );
        let mut limits = ValidationLimits {
            max_connected_ap_references: 1,
            ..ValidationLimits::default()
        };
        let summary = validate(input.as_bytes(), policy(), limits).unwrap();
        assert_eq!(summary.connected_ap_count, 1);
        limits.max_connected_ap_references = 0;
        let failure = validate(input.as_bytes(), policy(), limits).unwrap_err();
        assert!(matches!(
            failure.kind,
            ValidationErrorKind::ResourceLimitExceeded { limit: 0, .. }
        ));
        assert_eq!(
            &input[failure.span.start..failure.span.end],
            r#"<ConnectedAP iedName="A" apName="P"/>"#
        );
    }

    #[test]
    fn rejects_missing_header_bad_order_and_unknown_reference() {
        let cases = [
            (
                format!("{PREFIX}<IED name=\"A\"/></SCL>"),
                ValidationErrorKind::MissingElement("Header"),
            ),
            (
                format!(
                    "{PREFIX}<Header id=\"p\"/><IED name=\"A\"/><Substation name=\"S\"/></SCL>"
                ),
                ValidationErrorKind::RootElementOrder,
            ),
            (
                format!(
                    "{PREFIX}<Header id=\"p\"/><Communication><SubNetwork name=\"N\"><ConnectedAP iedName=\"missing\"/></SubNetwork></Communication></SCL>"
                ),
                ValidationErrorKind::UnknownIedReference("missing".to_owned()),
            ),
        ];
        for (input, expected) in cases {
            let actual = validate(input.as_bytes(), policy(), ValidationLimits::default())
                .expect_err("invalid core SCL");
            assert_eq!(actual.kind, expected);
            assert!(actual.span.end > actual.span.start);
        }
    }

    #[test]
    fn enforces_semantic_limits_and_edition_policy() {
        let input = format!("{PREFIX}<Header id=\"p\"/><IED name=\"A\"/></SCL>");
        let limits = ValidationLimits {
            max_ieds: 0,
            ..ValidationLimits::default()
        };
        assert!(matches!(
            validate(input.as_bytes(), policy(), limits),
            Err(ValidationError {
                kind: ValidationErrorKind::ResourceLimitExceeded {
                    resource: "IED count",
                    ..
                },
                ..
            })
        ));
        assert!(matches!(
            validate(
                input.as_bytes(),
                CompatibilityPolicy::Exact(SclEdition::Edition1),
                ValidationLimits::default()
            ),
            Err(ValidationError {
                kind: ValidationErrorKind::IncompatibleEdition(_),
                ..
            })
        ));
    }
}

#[cfg(test)]
mod cancellation_tests;
