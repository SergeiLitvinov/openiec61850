//! Zero-copy top-level document models for the IEC 61850 SCL exchange file types.
//!
//! Standard baseline: IEC 61850-6:2009, Edition 2.0 for ICD, CID, SCD, IID, and SED exchange
//! roles and the normative root schema. Edition 2.1/2.2 XSD bundles are acquired; use remains
//! `PROVISIONAL` pending complete constraint implementation.

#[cfg(test)]
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::SourceSpan;
use crate::namespace::{ExpandedAttribute, NamespaceError, NamespaceEvent, NamespaceReader};
use crate::validation::{
    ValidationError, ValidationLimits, ValidationSummary, validate_cancellable,
};
use crate::version::{CompatibilityPolicy, SCL_NAMESPACE};

/// SCL exchange-file role selected by the caller or filename extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentKind {
    /// IED Capability Description.
    Icd,
    /// Configured IED Description.
    Cid,
    /// System Configuration Description.
    Scd,
    /// Instantiated IED Description.
    Iid,
    /// System Exchange Description.
    Sed,
}

impl DocumentKind {
    /// Identifies a document role from an extension, with or without a leading dot.
    #[must_use]
    pub fn from_extension(extension: &str) -> Option<Self> {
        let extension = extension.strip_prefix('.').unwrap_or(extension);
        if extension.eq_ignore_ascii_case("icd") {
            Some(Self::Icd)
        } else if extension.eq_ignore_ascii_case("cid") {
            Some(Self::Cid)
        } else if extension.eq_ignore_ascii_case("scd") {
            Some(Self::Scd)
        } else if extension.eq_ignore_ascii_case("iid") {
            Some(Self::Iid)
        } else if extension.eq_ignore_ascii_case("sed") {
            Some(Self::Sed)
        } else {
            None
        }
    }
}

/// Borrowed SCL header metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header<'a> {
    /// Required SCL file/project identifier as spelled in the source.
    pub id: &'a str,
    /// Optional engineering version.
    pub version: Option<&'a str>,
    /// Optional engineering revision.
    pub revision: Option<&'a str>,
    /// Optional producing-tool identifier.
    pub tool_id: Option<&'a str>,
    /// Source range of the `Header` start or empty tag.
    pub span: SourceSpan,
}

/// Borrowed top-level IED metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ied<'a> {
    /// Unique IED name.
    pub name: &'a str,
    /// Optional product/type identifier.
    pub kind: Option<&'a str>,
    /// Optional manufacturer identifier.
    pub manufacturer: Option<&'a str>,
    /// Optional IED configuration version.
    pub config_version: Option<&'a str>,
    /// Source range of the `IED` start or empty tag.
    pub span: SourceSpan,
}

/// Borrowed top-level substation metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Substation<'a> {
    /// Unique substation name.
    pub name: &'a str,
    /// Optional description.
    pub description: Option<&'a str>,
    /// Source range of the `Substation` start or empty tag.
    pub span: SourceSpan,
}

/// Common validated top-level SCL model shared by all exchange roles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SclModel<'a> {
    /// Semantic validation summary.
    pub validation: ValidationSummary<'a>,
    /// SCL header metadata.
    pub header: Header<'a>,
    /// Top-level substations in document order.
    pub substations: Vec<Substation<'a>>,
    /// Top-level IEDs in document order.
    pub ieds: Vec<Ied<'a>>,
    /// `Communication` start/empty-tag range, when present.
    pub communication_span: Option<SourceSpan>,
    /// `DataTypeTemplates` start/empty-tag range, when present.
    pub data_type_templates_span: Option<SourceSpan>,
}

macro_rules! exchange_document {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub struct $name<'a> {
            /// Common validated SCL content.
            pub model: SclModel<'a>,
        }
    };
}

exchange_document!(IcdDocument, "IED Capability Description model.");
exchange_document!(CidDocument, "Configured IED Description model.");
exchange_document!(ScdDocument, "System Configuration Description model.");
exchange_document!(IidDocument, "Instantiated IED Description model.");
exchange_document!(SedDocument, "System Exchange Description model.");

/// One explicitly classified SCL exchange document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Document<'a> {
    /// IED Capability Description.
    Icd(IcdDocument<'a>),
    /// Configured IED Description.
    Cid(CidDocument<'a>),
    /// System Configuration Description.
    Scd(ScdDocument<'a>),
    /// Instantiated IED Description.
    Iid(IidDocument<'a>),
    /// System Exchange Description.
    Sed(SedDocument<'a>),
}

impl<'a> Document<'a> {
    /// Returns the explicitly selected exchange role.
    #[must_use]
    pub const fn kind(&self) -> DocumentKind {
        match self {
            Self::Icd(_) => DocumentKind::Icd,
            Self::Cid(_) => DocumentKind::Cid,
            Self::Scd(_) => DocumentKind::Scd,
            Self::Iid(_) => DocumentKind::Iid,
            Self::Sed(_) => DocumentKind::Sed,
        }
    }

    /// Returns the common validated SCL model.
    #[must_use]
    pub const fn model(&self) -> &SclModel<'a> {
        match self {
            Self::Icd(document) => &document.model,
            Self::Cid(document) => &document.model,
            Self::Scd(document) => &document.model,
            Self::Iid(document) => &document.model,
            Self::Sed(document) => &document.model,
        }
    }
}

/// Document-model construction failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelError {
    /// Core semantic validation failed.
    Validation(ValidationError),
    /// A second namespace pass failed unexpectedly.
    Namespace(NamespaceError),
    /// A required element validated in the first pass was not observed in the model pass.
    InconsistentDocument,
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(error) => error.fmt(formatter),
            Self::Namespace(error) => error.fmt(formatter),
            Self::InconsistentDocument => {
                formatter.write_str("SCL document changed between validation and model passes")
            }
        }
    }
}

impl Error for ModelError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Validation(error) => Some(error),
            Self::Namespace(error) => Some(error),
            Self::InconsistentDocument => None,
        }
    }
}

impl From<ValidationError> for ModelError {
    fn from(error: ValidationError) -> Self {
        Self::Validation(error)
    }
}

impl From<NamespaceError> for ModelError {
    fn from(error: NamespaceError) -> Self {
        Self::Namespace(error)
    }
}

fn attribute<'a>(attributes: &[ExpandedAttribute<'a>], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|attribute| {
            attribute.name.namespace_uri.is_none() && attribute.name.local_name == name
        })
        .map(|attribute| attribute.value)
}

struct Builder<'a> {
    validation: ValidationSummary<'a>,
    depth: usize,
    header: Option<Header<'a>>,
    substations: Vec<Substation<'a>>,
    ieds: Vec<Ied<'a>>,
    communication_span: Option<SourceSpan>,
    data_type_templates_span: Option<SourceSpan>,
}

impl<'a> Builder<'a> {
    fn new(validation: ValidationSummary<'a>) -> Self {
        Self {
            validation,
            depth: 0,
            header: None,
            substations: Vec::with_capacity(validation.substation_count),
            ieds: Vec::with_capacity(validation.ied_count),
            communication_span: None,
            data_type_templates_span: None,
        }
    }

    fn element(
        &mut self,
        name: crate::namespace::ExpandedName<'a>,
        attributes: &[ExpandedAttribute<'a>],
        span: SourceSpan,
        opens: bool,
    ) {
        if self.depth == 1 && name.namespace_uri == Some(SCL_NAMESPACE) {
            match name.local_name {
                "Header" => {
                    self.header = Some(Header {
                        id: self.validation.header_id,
                        version: attribute(attributes, "version"),
                        revision: attribute(attributes, "revision"),
                        tool_id: attribute(attributes, "toolID"),
                        span,
                    });
                }
                "Substation" => self.substations.push(Substation {
                    name: attribute(attributes, "name").unwrap_or_default(),
                    description: attribute(attributes, "desc"),
                    span,
                }),
                "Communication" => self.communication_span = Some(span),
                "IED" => self.ieds.push(Ied {
                    name: attribute(attributes, "name").unwrap_or_default(),
                    kind: attribute(attributes, "type"),
                    manufacturer: attribute(attributes, "manufacturer"),
                    config_version: attribute(attributes, "configVersion"),
                    span,
                }),
                "DataTypeTemplates" => self.data_type_templates_span = Some(span),
                _ => {}
            }
        }
        if opens {
            self.depth += 1;
        }
    }

    fn finish(self) -> Result<SclModel<'a>, ModelError> {
        let header = self.header.ok_or(ModelError::InconsistentDocument)?;
        if self.ieds.len() != self.validation.ied_count
            || self.substations.len() != self.validation.substation_count
        {
            return Err(ModelError::InconsistentDocument);
        }
        Ok(SclModel {
            validation: self.validation,
            header,
            substations: self.substations,
            ieds: self.ieds,
            communication_span: self.communication_span,
            data_type_templates_span: self.data_type_templates_span,
        })
    }
}

fn build_model<'a>(
    input: &'a [u8],
    validation: ValidationSummary<'a>,
    limits: ValidationLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<SclModel<'a>, crate::Spanned<ModelError>> {
    let initial = SourceSpan { start: 0, end: 0 };
    let initial_error = |cause| crate::Spanned {
        span: initial,
        value: ModelError::Namespace(cause),
    };
    crate::namespace::check_cancel(cancelled).map_err(initial_error)?;
    let mut reader = NamespaceReader::with_limits(input, limits.xml).map_err(initial_error)?;
    let mut builder = Builder::new(validation);
    while let Some(event) = reader
        .next_spanned_event_cancellable(cancelled)
        .map_err(|cause| crate::Spanned {
            span: reader.diagnostic_span(),
            value: ModelError::Namespace(cause),
        })?
    {
        match event.value {
            NamespaceEvent::StartElement { name, attributes } => {
                builder.element(name, &attributes, event.span, true);
            }
            NamespaceEvent::EmptyElement { name, attributes } => {
                builder.element(name, &attributes, event.span, false);
            }
            NamespaceEvent::EndElement { .. } => builder.depth = builder.depth.saturating_sub(1),
            NamespaceEvent::Text(_) | NamespaceEvent::Cdata(_) => {}
        }
    }
    builder.finish().map_err(|value| crate::Spanned {
        span: SourceSpan {
            start: input.len(),
            end: input.len(),
        },
        value,
    })
}

/// Validates and builds an explicitly classified, zero-copy top-level SCL document model.
///
/// File role is an exchange-workflow property and is therefore supplied explicitly rather than
/// guessed from document contents.
///
/// # Errors
///
/// Returns [`ModelError`] when core validation or namespace-aware model construction fails.
pub fn parse(
    input: &[u8],
    kind: DocumentKind,
    policy: CompatibilityPolicy,
    limits: ValidationLimits,
) -> Result<Document<'_>, ModelError> {
    parse_cancellable(input, kind, policy, limits, &mut || false)
}

/// Parse with cooperative cancellation during every validation/model event pass.
/// # Errors
/// Ordinary model errors or nested Namespace(Cancelled); input remains borrowed on success.
pub fn parse_cancellable<'a>(
    input: &'a [u8],
    kind: DocumentKind,
    policy: CompatibilityPolicy,
    limits: ValidationLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Document<'a>, ModelError> {
    parse_spanned_cancellable(input, kind, policy, limits, cancelled).map_err(|error| error.value)
}

/// Parse a classified document with source ranges on every construction failure.
/// Existing parse remains compatible; this API retains second-pass namespace positions.
/// # Errors
/// Validation tag ranges, namespace/parser cursors or EOF for inconsistent construction.
pub fn parse_spanned(
    input: &[u8],
    kind: DocumentKind,
    policy: CompatibilityPolicy,
    limits: ValidationLimits,
) -> Result<Document<'_>, crate::Spanned<ModelError>> {
    parse_spanned_cancellable(input, kind, policy, limits, &mut || false)
}

/// Parse with diagnostic ranges and cooperative cancellation across both passes.
/// Ranges for model-pass failures use the reader's current diagnostic position;
/// cancellation before that pass starts uses 0..0, its actual initial cursor.
/// # Errors
/// Spanned validation/namespace/cancellation errors; no partial model is published.
pub fn parse_spanned_cancellable<'a>(
    input: &'a [u8],
    kind: DocumentKind,
    policy: CompatibilityPolicy,
    limits: ValidationLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Document<'a>, crate::Spanned<ModelError>> {
    let validation =
        validate_cancellable(input, policy, limits, cancelled).map_err(|cause| crate::Spanned {
            span: cause.span,
            value: ModelError::Validation(cause),
        })?;
    let model = build_model(input, validation, limits, cancelled)?;
    Ok(match kind {
        DocumentKind::Icd => Document::Icd(IcdDocument { model }),
        DocumentKind::Cid => Document::Cid(CidDocument { model }),
        DocumentKind::Scd => Document::Scd(ScdDocument { model }),
        DocumentKind::Iid => Document::Iid(IidDocument { model }),
        DocumentKind::Sed => Document::Sed(SedDocument { model }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::SclEdition;

    const INPUT: &[u8] = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="P" version="1" toolID="open-libiec61850"/><Substation name="S" desc="station"/><Communication/><IED name="A" type="T" manufacturer="M" configVersion="7"/><DataTypeTemplates/></SCL>"#;

    fn policy() -> CompatibilityPolicy {
        CompatibilityPolicy::Exact(SclEdition::Edition2_0)
    }

    #[test]
    fn recognizes_exchange_file_extensions() {
        assert_eq!(
            DocumentKind::from_extension(".ICD"),
            Some(DocumentKind::Icd)
        );
        assert_eq!(DocumentKind::from_extension("cid"), Some(DocumentKind::Cid));
        assert_eq!(DocumentKind::from_extension("SCD"), Some(DocumentKind::Scd));
        assert_eq!(
            DocumentKind::from_extension(".iid"),
            Some(DocumentKind::Iid)
        );
        assert_eq!(DocumentKind::from_extension("sed"), Some(DocumentKind::Sed));
        assert_eq!(DocumentKind::from_extension("xml"), None);
    }

    #[test]
    fn builds_borrowed_top_level_model() {
        let document = parse(
            INPUT,
            DocumentKind::Scd,
            policy(),
            ValidationLimits::default(),
        )
        .expect("SCD model");
        assert_eq!(document.kind(), DocumentKind::Scd);
        let model = document.model();
        assert_eq!(model.header.id, "P");
        assert_eq!(model.header.tool_id, Some("open-libiec61850"));
        assert_eq!(model.substations[0].name, "S");
        assert_eq!(model.ieds[0].name, "A");
        assert_eq!(model.ieds[0].manufacturer, Some("M"));
        assert_eq!(
            &INPUT[model.ieds[0].span.start..model.ieds[0].span.end],
            br#"<IED name="A" type="T" manufacturer="M" configVersion="7"/>"#
        );
    }

    #[test]
    fn constructs_each_explicit_document_type() {
        for kind in [
            DocumentKind::Icd,
            DocumentKind::Cid,
            DocumentKind::Scd,
            DocumentKind::Iid,
            DocumentKind::Sed,
        ] {
            let document =
                parse(INPUT, kind, policy(), ValidationLimits::default()).expect("document model");
            assert_eq!(document.kind(), kind);
            assert_eq!(document.model().ieds.len(), 1);
        }
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one cancellation checkpoint verifies unchanged legacy errors and all owned model spans"
    )]
    fn spanned_model_pass_cancellation_survives_all_owned_builders() {
        use crate::{instance_model, runtime, type_model};
        let input = [b"<!--prefix-->\n   ".as_slice(), INPUT].concat();
        let mut count = 0;
        parse_spanned_cancellable(
            &input,
            DocumentKind::Scd,
            policy(),
            ValidationLimits::default(),
            &mut || {
                count += 1;
                false
            },
        )
        .unwrap();
        let mut positioned = 0;
        for target in 1..=count {
            let mut calls = 0;
            let error = parse_spanned_cancellable(
                &input,
                DocumentKind::Scd,
                policy(),
                ValidationLimits::default(),
                &mut || {
                    calls += 1;
                    calls == target
                },
            )
            .unwrap_err();
            if !matches!(
                error.value,
                ModelError::Namespace(NamespaceError::Cancelled)
            ) || error.span.start == 0
            {
                continue;
            }
            positioned += 1;
            assert!(error.span.start <= error.span.end && error.span.end <= input.len());
            let mut calls = 0;
            let legacy = parse_cancellable(
                &input,
                DocumentKind::Scd,
                policy(),
                ValidationLimits::default(),
                &mut || {
                    calls += 1;
                    calls == target
                },
            )
            .unwrap_err();
            assert_eq!(legacy, error.value);
            let mut calls = 0;
            let runtime = runtime::generate_cancellable(
                &input,
                DocumentKind::Scd,
                policy(),
                runtime::RuntimeLimits::default(),
                &mut || {
                    calls += 1;
                    calls == target
                },
            )
            .unwrap_err();
            assert_eq!(runtime.span, error.span);
            assert_eq!(
                runtime.kind,
                runtime::RuntimeErrorKind::Model(error.value.clone())
            );
            let mut calls = 0;
            let types = type_model::generate_cancellable(
                &input,
                DocumentKind::Scd,
                policy(),
                type_model::TypeModelLimits::default(),
                &mut || {
                    calls += 1;
                    calls == target
                },
            )
            .unwrap_err();
            assert_eq!(types.span, error.span);
            assert_eq!(
                types.kind,
                type_model::TypeModelErrorKind::Model(error.value.clone())
            );
            let mut calls = 0;
            let instances = instance_model::generate_cancellable(
                &input,
                DocumentKind::Scd,
                policy(),
                runtime::RuntimeLimits::default(),
                type_model::TypeModelLimits::default(),
                instance_model::InstanceLimits::default(),
                &mut || {
                    calls += 1;
                    calls == target
                },
            )
            .unwrap_err();
            assert_eq!(instances.span, error.span);
            assert_eq!(
                instances.kind,
                instance_model::InstanceErrorKind::Model(Box::new(error.value))
            );
        }
        assert!(
            positioned > 0,
            "exercise actual second-pass cursor positions"
        );
    }

    #[test]
    fn spanned_validation_and_inconsistent_eof_are_retained() {
        let invalid = b"<!--prefix-->\n<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"A\"><Header id=\"P\"/><p:IED/></SCL>";
        let error = parse_spanned(
            invalid,
            DocumentKind::Scd,
            policy(),
            ValidationLimits::default(),
        )
        .unwrap_err();
        let ModelError::Validation(cause) = &error.value else {
            panic!("validation error");
        };
        assert_eq!(error.span, cause.span);
        assert_eq!(&invalid[error.span.start..error.span.end], b"<p:IED/>");
        let validation =
            crate::validation::validate(INPUT, policy(), ValidationLimits::default()).unwrap();
        let inconsistent = b"<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\"></SCL>   ";
        let error = build_model(
            inconsistent,
            validation,
            ValidationLimits::default(),
            &mut || false,
        )
        .unwrap_err();
        assert_eq!(error.value, ModelError::InconsistentDocument);
        assert_eq!(
            error.span,
            SourceSpan {
                start: inconsistent.len(),
                end: inconsistent.len()
            }
        );
    }
}
