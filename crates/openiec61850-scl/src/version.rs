//! SCL edition fingerprinting and explicit compatibility policy.
//!
//! Standard baselines: IEC 61850-6:2004, Edition 1; IEC 61850-6:2009, Edition 2.0;
//! IEC 61850-6:2009+A1:2018 CSV, Edition 2.1; IEC 61850-6:2009+A1:2018+A2:2024 CSV,
//! Edition 2.2. Edition 1 and 2.0 fingerprints were checked against local normative text/XSD;
//! Edition 2.1 and 2.2 identifiers were checked against the official IEC Edition 2.2 preview.
//! Verification: `NORMATIVE` for fingerprinting only; schema semantics remain `PROVISIONAL`.

use alloc::borrow::ToOwned;
use alloc::string::String;
use core::error::Error;
use core::fmt;

use crate::XmlLimits;
use crate::namespace::{ExpandedAttribute, NamespaceError, NamespaceEvent, NamespaceReader};

/// Namespace shared by the supported SCL editions.
pub const SCL_NAMESPACE: &str = "http://www.iec.ch/61850/2003/SCL";

/// Recognized IEC 61850-6 SCL edition.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SclEdition {
    /// IEC 61850-6:2004.
    Edition1,
    /// IEC 61850-6:2009.
    Edition2_0,
    /// IEC 61850-6:2009+A1:2018.
    Edition2_1,
    /// IEC 61850-6:2009+A1:2018+A2:2024.
    Edition2_2,
}

/// Exact root-attribute fingerprint used to identify an SCL schema generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SclFingerprint {
    /// Edition 1 has no SCL root version attributes.
    Edition1,
    /// Early Edition 2.0 normative XSD: `version="2007" revision="A"`.
    Edition2_0RevisionA,
    /// Edition 2.0 namespace generation `2007B`.
    Edition2_0,
    /// Edition 2.1 namespace generation `2007B4`.
    Edition2_1,
    /// Edition 2.2 namespace generation `2007C5`.
    Edition2_2,
}

impl SclFingerprint {
    pub(crate) fn supports_setting_group_reservation(self) -> bool {
        matches!(self, Self::Edition2_0 | Self::Edition2_1 | Self::Edition2_2)
    }

    /// Returns the IEC publication edition represented by this fingerprint.
    pub const fn edition(self) -> SclEdition {
        match self {
            Self::Edition1 => SclEdition::Edition1,
            Self::Edition2_0RevisionA | Self::Edition2_0 => SclEdition::Edition2_0,
            Self::Edition2_1 => SclEdition::Edition2_1,
            Self::Edition2_2 => SclEdition::Edition2_2,
        }
    }
}

/// Caller-selected edition acceptance policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompatibilityPolicy {
    /// Accept only one exact publication edition.
    Exact(SclEdition),
    /// Accept recognized editions no newer than the supplied edition.
    Through(SclEdition),
}

impl CompatibilityPolicy {
    /// Reports whether a fingerprint is allowed by this policy.
    pub fn accepts(self, fingerprint: SclFingerprint) -> bool {
        let edition = fingerprint.edition();
        match self {
            Self::Exact(expected) => edition == expected,
            Self::Through(maximum) => edition <= maximum,
        }
    }
}

/// SCL root identification failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VersionError {
    /// XML namespace processing failed.
    Namespace(NamespaceError),
    /// The document contains no root element.
    MissingRoot,
    /// The root is not an `SCL` element in the IEC namespace.
    InvalidRoot,
    /// A version attribute contains an XML entity reference.
    EncodedVersionAttribute,
    /// The root attribute tuple does not identify a supported SCL edition.
    UnsupportedFingerprint {
        /// Root `version` attribute.
        version: Option<String>,
        /// Root `revision` attribute.
        revision: Option<String>,
        /// Root `release` attribute.
        release: Option<String>,
    },
}

impl fmt::Display for VersionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Namespace(error) => error.fmt(formatter),
            Self::MissingRoot => formatter.write_str("SCL document has no root element"),
            Self::InvalidRoot => formatter.write_str("root is not an IEC 61850 SCL element"),
            Self::EncodedVersionAttribute => {
                formatter.write_str("SCL version attribute contains an entity reference")
            }
            Self::UnsupportedFingerprint {
                version,
                revision,
                release,
            } => write!(
                formatter,
                "unsupported SCL fingerprint version={version:?} revision={revision:?} release={release:?}"
            ),
        }
    }
}

impl Error for VersionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Namespace(error) => Some(error),
            _ => None,
        }
    }
}

impl From<NamespaceError> for VersionError {
    fn from(error: NamespaceError) -> Self {
        Self::Namespace(error)
    }
}

fn attribute<'a>(attributes: &'a [ExpandedAttribute<'a>], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|attribute| {
            attribute.name.namespace_uri.is_none() && attribute.name.local_name == name
        })
        .map(|attribute| attribute.value)
}

/// Identifies the SCL edition from the root element without parsing the remaining document.
///
/// # Errors
///
/// Returns [`VersionError`] for malformed XML namespaces, a non-SCL root, encoded version
/// attributes, or an unknown `version`/`revision`/`release` tuple.
pub fn detect(input: &[u8]) -> Result<SclFingerprint, VersionError> {
    detect_with_limits(input, XmlLimits::default())
}

/// Identifies the SCL edition from the root element with explicit XML resource limits.
///
/// # Errors
///
/// Returns [`VersionError`] for exceeded limits, malformed XML namespaces, a non-SCL root,
/// encoded version attributes, or an unknown `version`/`revision`/`release` tuple.
pub fn detect_with_limits(input: &[u8], limits: XmlLimits) -> Result<SclFingerprint, VersionError> {
    detect_with_limits_cancellable(input, limits, &mut || false)
}

/// Detect an edition with cancellation before reader creation and each event.
/// # Errors
/// Ordinary version errors or Namespace(Cancelled). One XML event scan is not interruptible.
pub fn detect_with_limits_cancellable(
    input: &[u8],
    limits: XmlLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<SclFingerprint, VersionError> {
    detect_spanned_cancellable(input, limits, cancelled)
        .map(|event| event.value)
        .map_err(|event| event.value)
}

fn namespace_span(error: &NamespaceError, fallback: usize) -> crate::SourceSpan {
    let offset = match error {
        NamespaceError::Xml(error) => error.offset,
        _ => fallback,
    };
    crate::SourceSpan {
        start: offset,
        end: offset,
    }
}

pub(crate) fn detect_spanned_cancellable(
    input: &[u8],
    limits: XmlLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<crate::Spanned<SclFingerprint>, crate::Spanned<VersionError>> {
    let mut span = crate::SourceSpan { start: 0, end: 0 };
    let result = (|| {
        crate::namespace::check_cancel(cancelled)?;
        let mut reader = NamespaceReader::with_limits(input, limits).map_err(|cause| {
            span = namespace_span(&cause, 0);
            VersionError::Namespace(cause)
        })?;
        let event = loop {
            let event = reader
                .next_spanned_event_cancellable(cancelled)
                .map_err(|cause| {
                    span = reader.diagnostic_span();
                    VersionError::Namespace(cause)
                })?;
            let Some(event) = event else {
                span = crate::SourceSpan {
                    start: reader.offset(),
                    end: reader.offset(),
                };
                return Err(VersionError::MissingRoot);
            };
            span = event.span;
            match event.value {
                NamespaceEvent::Text(text) if crate::lexical::is_xml_whitespace(text) => {}
                event => break event,
            }
        };
        let (name, attributes) = match event {
            NamespaceEvent::StartElement { name, attributes }
            | NamespaceEvent::EmptyElement { name, attributes } => (name, attributes),
            NamespaceEvent::EndElement { .. }
            | NamespaceEvent::Text(_)
            | NamespaceEvent::Cdata(_) => {
                return Err(VersionError::InvalidRoot);
            }
        };
        if name.namespace_uri != Some(SCL_NAMESPACE) || name.local_name != "SCL" {
            return Err(VersionError::InvalidRoot);
        }
        let version = attribute(&attributes, "version");
        let revision = attribute(&attributes, "revision");
        let release = attribute(&attributes, "release");
        if [version, revision, release]
            .into_iter()
            .flatten()
            .any(|value| value.contains('&'))
        {
            return Err(VersionError::EncodedVersionAttribute);
        }
        fingerprint(version, revision, release)
    })();
    result
        .map(|value| crate::Spanned { span, value })
        .map_err(|value| crate::Spanned { span, value })
}

pub(crate) fn fingerprint(
    version: Option<&str>,
    revision: Option<&str>,
    release: Option<&str>,
) -> Result<SclFingerprint, VersionError> {
    match (version, revision, release) {
        (None, None, None) => Ok(SclFingerprint::Edition1),
        (Some("2007"), Some("A"), None) => Ok(SclFingerprint::Edition2_0RevisionA),
        (Some("2007"), Some("B"), None) => Ok(SclFingerprint::Edition2_0),
        (Some("2007"), Some("B"), Some("4")) => Ok(SclFingerprint::Edition2_1),
        (Some("2007"), Some("C"), Some("5")) => Ok(SclFingerprint::Edition2_2),
        _ => Err(VersionError::UnsupportedFingerprint {
            version: version.map(str::to_owned),
            revision: revision.map(str::to_owned),
            release: release.map(str::to_owned),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_supported_fingerprints() {
        let cases: &[(&[u8], SclFingerprint)] = &[
            (br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL"/>"#, SclFingerprint::Edition1),
            (br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"/>"#, SclFingerprint::Edition2_0RevisionA),
            (br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B"/>"#, SclFingerprint::Edition2_0),
            (br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4"/>"#, SclFingerprint::Edition2_1),
            (br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="C" release="5"/>"#, SclFingerprint::Edition2_2),
        ];
        for &(input, expected) in cases {
            assert_eq!(detect(input), Ok(expected));
        }
    }

    #[test]
    fn applies_explicit_compatibility_policy() {
        assert!(
            CompatibilityPolicy::Exact(SclEdition::Edition2_0)
                .accepts(SclFingerprint::Edition2_0RevisionA)
        );
        assert!(
            !CompatibilityPolicy::Exact(SclEdition::Edition2_0).accepts(SclFingerprint::Edition2_1)
        );
        assert!(
            CompatibilityPolicy::Through(SclEdition::Edition2_1).accepts(SclFingerprint::Edition1)
        );
        assert!(
            !CompatibilityPolicy::Through(SclEdition::Edition2_1)
                .accepts(SclFingerprint::Edition2_2)
        );
    }

    #[test]
    fn rejects_wrong_namespace_unknown_tuple_and_encoded_values() {
        assert_eq!(
            detect(br#"<SCL xmlns="urn:wrong"/>"#),
            Err(VersionError::InvalidRoot)
        );
        assert!(matches!(
            detect(
                br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="Z"/>"#
            ),
            Err(VersionError::UnsupportedFingerprint { .. })
        ));
        assert_eq!(
            detect(br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="20&#48;7" revision="B"/>"#),
            Err(VersionError::EncodedVersionAttribute)
        );
    }

    #[test]
    fn applies_explicit_limits_during_fingerprinting() {
        let limits = XmlLimits {
            max_document_size: 1,
            ..XmlLimits::default()
        };
        assert!(matches!(
            detect_with_limits(
                br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL"/>"#,
                limits
            ),
            Err(VersionError::Namespace(NamespaceError::Xml(
                crate::XmlError {
                    kind: crate::XmlErrorKind::ResourceLimitExceeded { .. },
                    ..
                }
            )))
        ));
    }
}
