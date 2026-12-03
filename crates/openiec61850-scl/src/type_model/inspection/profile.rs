//! Explicit syntax provenance, independent of strict generation and declaration-type profiles.
use super::{TypeInspectionLimits, TypeModelError, TypeModelErrorKind, checkpoint, fail, visit};
use crate::{
    SourceSpan,
    namespace::{NamespaceEvent, NamespaceReader},
    version::{SCL_NAMESPACE, SclEdition},
};
use alloc::{borrow::ToOwned, string::String};
/// Explicit declaration inspection syntax. Neither profile proves whole-document validity.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TypeInspectionProfile {
    /// Existing SCL namespace/recognized-edition admission with caller compatibility policy.
    #[default]
    SclNamespace,
    /// Explicit unverified no-namespace SCL root. Edition is always unknown, even with version attributes.
    LegacyNoNamespace,
}
impl TypeInspectionProfile {
    pub(in crate::type_model) fn accepts(self, namespace: Option<&str>) -> bool {
        match self {
            Self::SclNamespace => namespace == Some(SCL_NAMESPACE),
            Self::LegacyNoNamespace => namespace.is_none(),
        }
    }
}
/// Original root evidence; never substitutes a namespace or a selected edition into XML.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypeInspectionSource {
    /// Explicitly selected syntax profile.
    pub profile: TypeInspectionProfile,
    /// Fingerprinted edition for namespace admission; None for every no-namespace source.
    pub edition: Option<SclEdition>,
    /// Original root opening/empty-element byte range.
    pub span: SourceSpan,
    /// Original undecoded version attribute; presence is independent of an empty value.
    pub version: Option<String>,
    /// Original undecoded revision attribute.
    pub revision: Option<String>,
    /// Original undecoded release attribute.
    pub release: Option<String>,
}
pub(super) fn source(
    input: &[u8],
    profile: TypeInspectionProfile,
    limits: TypeInspectionLimits,
    cancelled: &mut dyn FnMut() -> bool,
    work: &mut usize,
) -> Result<TypeInspectionSource, TypeModelError> {
    let zero = SourceSpan { start: 0, end: 0 };
    checkpoint(zero, cancelled)?;
    let mut reader = NamespaceReader::with_limits(input, limits.types.validation.xml)
        .map_err(|error| fail(zero, TypeModelErrorKind::Namespace(error)))?;
    let event = loop {
        let event = reader
            .next_spanned_event_cancellable(cancelled)
            .map_err(|error| {
                fail(
                    reader.diagnostic_span(),
                    TypeModelErrorKind::Namespace(error),
                )
            })?
            .ok_or_else(|| fail(zero, TypeModelErrorKind::InvalidPlacement("SCL root")))?;
        visit(work, limits, cancelled, event.span)?;
        if matches!(&event.value,NamespaceEvent::Text(value) if crate::lexical::is_xml_whitespace(value))
        {
            continue;
        }
        break event;
    };
    let (NamespaceEvent::StartElement { name, attributes }
    | NamespaceEvent::EmptyElement { name, attributes }) = event.value
    else {
        return Err(fail(
            event.span,
            TypeModelErrorKind::InvalidPlacement("SCL root"),
        ));
    };
    if name.local_name != "SCL" || !profile.accepts(name.namespace_uri) {
        return Err(fail(
            event.span,
            TypeModelErrorKind::InvalidPlacement("inspection SCL root"),
        ));
    }
    let attr = |key| {
        attributes
            .iter()
            .find(|a| a.name.namespace_uri.is_none() && a.name.local_name == key)
            .map(|a| a.value.to_owned())
    };
    let mut result = TypeInspectionSource {
        profile,
        edition: None,
        span: event.span,
        version: attr("version"),
        revision: attr("revision"),
        release: attr("release"),
    };
    if profile == TypeInspectionProfile::SclNamespace {
        let fingerprint = crate::version::detect_with_limits_cancellable(
            input,
            limits.types.validation.xml,
            &mut || {
                if cancelled() {
                    return true;
                }
                *work = work.saturating_add(1);
                *work > limits.max_work
            },
        );
        if *work > limits.max_work {
            return Err(fail(
                event.span,
                TypeModelErrorKind::ResourceLimit("inspection work", limits.max_work),
            ));
        }
        result.edition = Some(
            fingerprint
                .map_err(|cause| {
                    fail(
                        event.span,
                        TypeModelErrorKind::Model(crate::model::ModelError::Validation(
                            crate::validation::ValidationError {
                                span: event.span,
                                kind: crate::validation::ValidationErrorKind::Version(cause),
                            },
                        )),
                    )
                })?
                .edition(),
        );
    }
    Ok(result)
}
