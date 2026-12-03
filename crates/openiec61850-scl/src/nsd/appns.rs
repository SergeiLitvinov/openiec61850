//! Read the service-usage edges of an admitted AppNS document.
use super::{
    ImportedNamespaceDocument, NSD_NAMESPACE, NamespaceDocumentRoot, NsdImportError, NsdManifest,
    attribute, import_namespace_document_profile, valid_identity_marker,
};
use crate::{
    SourceSpan, Spanned, XmlLimits,
    namespace::{ExpandedAttribute, NamespaceError, NamespaceEvent, NamespaceReader},
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::fmt;

pub(super) const APPNS_ROOT: NamespaceDocumentRoot<'static> = NamespaceDocumentRoot {
    namespace_uri: NSD_NAMESPACE,
    local_name: "ApplicableServiceNS",
};
pub(super) const SERVICE_ROOT: NamespaceDocumentRoot<'static> = NamespaceDocumentRoot {
    namespace_uri: NSD_NAMESPACE,
    local_name: "ServiceNS",
};

/// Exact identity on an AppNS service or data-model reference.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AppNsReference<'a> {
    /// Namespace identifier.
    pub id: &'a str,
    /// Version marker.
    pub version: &'a str,
    /// Revision marker, if present.
    pub revision: Option<&'a str>,
    /// Release marker, if present. Omission is retained without defaulting.
    pub release: Option<&'a str>,
}

/// The XML header expected for the reviewed AppNS bytes.
#[derive(Clone, Copy, Debug)]
pub struct AppNsIdentity<'a> {
    /// Root version marker.
    pub version: &'a str,
    /// Exact date attribute when present.
    pub date: Option<&'a str>,
}

/// One service-namespace usage and its data-model targets in declaration order.
#[derive(Debug, Eq, PartialEq)]
pub struct AppNsUsage<'a> {
    /// Service namespace reference.
    pub service: AppNsReference<'a>,
    /// Target data-model references.
    pub applies_to: Vec<AppNsReference<'a>>,
}

/// One AppNS usage linked to admitted service and model documents.
#[derive(Debug)]
pub struct AppNsBoundUsage<'s, 'a> {
    /// Admitted SNSD document that supplies the service namespace.
    pub service: &'s ImportedNamespaceDocument<'a>,
    /// Admitted NSD targets in AppNS declaration order.
    pub applies_to: Vec<&'s ImportedNamespaceDocument<'a>>,
}

/// AppNS binding failure with a location in the admitted AppNS XML when available.
#[derive(Debug)]
pub struct AppNsBindingDiagnostic<'a> {
    /// Original extraction or binding failure.
    pub error: AppNsBindingError<'a>,
    /// Opening tag of the failing reference, or the reader position for XML errors.
    pub span: Option<SourceSpan>,
}

/// AppNS extraction or exact reference binding failed.
#[derive(Debug)]
pub enum AppNsBindingError<'a> {
    /// The caller cancelled extraction or binding.
    Cancelled,
    /// The AppNS usage catalog could not be extracted.
    Catalog(AppNsCatalogError<'a>),
    /// The selected sources have no SNSD with the referenced identity.
    MissingService(AppNsReference<'a>),
    /// The selected sources have no NSD with the referenced identity.
    MissingTarget(AppNsReference<'a>),
    /// More than one admitted SNSD has this exact identity.
    AmbiguousService(AppNsReference<'a>),
    /// More than one admitted NSD has this exact identity.
    AmbiguousTarget(AppNsReference<'a>),
}

impl fmt::Display for AppNsBindingError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("AppNS binding cancelled"),
            Self::Catalog(error) => error.fmt(f),
            Self::MissingService(reference) => write!(f, "missing AppNS service {reference:?}"),
            Self::MissingTarget(reference) => write!(f, "missing AppNS target {reference:?}"),
            Self::AmbiguousService(reference) => write!(f, "ambiguous AppNS service {reference:?}"),
            Self::AmbiguousTarget(reference) => write!(f, "ambiguous AppNS target {reference:?}"),
        }
    }
}

impl core::error::Error for AppNsBindingError<'_> {}

/// Aggregate limits on extracted AppNS usage declarations.
#[derive(Clone, Copy, Debug)]
pub struct AppNsCatalogLimits {
    /// Maximum service usage declarations.
    pub max_services: usize,
    /// Maximum target references across all declarations.
    pub max_targets: usize,
}

/// An admitted AppNS document could not be read as a usage catalog.
#[derive(Debug)]
pub enum AppNsCatalogError<'a> {
    /// The caller cancelled extraction.
    Cancelled,
    /// The admitted root is not AppNS.
    WrongProfile,
    /// The bounded XML reader refused the input.
    Xml(NamespaceError),
    /// A usage or target reference has an invalid identity marker.
    InvalidReference,
    /// Usage or target limits were exceeded.
    Limit,
    /// A service usage is declared twice with the same exact identity.
    DuplicateService(AppNsReference<'a>),
    /// A service usage repeats the same exact target identity.
    DuplicateTarget(AppNsReference<'a>),
}

impl fmt::Display for AppNsCatalogError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("AppNS extraction cancelled"),
            Self::WrongProfile => f.write_str("expected an admitted AppNS root"),
            Self::Xml(error) => error.fmt(f),
            Self::InvalidReference => f.write_str("invalid AppNS namespace reference"),
            Self::Limit => f.write_str("AppNS catalog limit exceeded"),
            Self::DuplicateService(reference) => write!(f, "duplicate AppNS service {reference:?}"),
            Self::DuplicateTarget(reference) => write!(f, "duplicate AppNS target {reference:?}"),
        }
    }
}

impl core::error::Error for AppNsCatalogError<'_> {}

/// Admit reviewed AppNS bytes and verify their exact root version and date.
/// The manifest identifies the reviewed source. Its namespace fields are
/// provenance metadata here, separate from the AppNS XML header.
///
/// # Errors
/// Incomplete review metadata, XML/identity/digest mismatch, schema refusal or cancellation.
pub fn import_appns_cancellable<'a, E>(
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    identity: AppNsIdentity<'_>,
    limits: XmlLimits,
    validate_schema: impl FnOnce(&[u8]) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ImportedNamespaceDocument<'a>, NsdImportError<E>> {
    let mut verified_identity = None;
    let mut document = import_namespace_document_profile(
        bytes,
        manifest,
        APPNS_ROOT,
        limits,
        validate_schema,
        cancelled,
        |attributes| {
            let version = attribute(attributes, "version");
            let date = attribute(attributes, "date");
            verified_identity = version.map(|version| AppNsIdentity { version, date });
            valid_identity_marker(identity.version)
                && identity.date.is_none_or(valid_identity_marker)
                && version == Some(identity.version)
                && date == identity.date
        },
    )?;
    document.appns_identity = verified_identity;
    Ok(document)
}

/// Admit a reviewed SNSD and check its exact namespace identity. When
/// `revision` is absent, the manifest's revision is review metadata only.
/// A supplied revision must agree with both the manifest and the XML header.
///
/// # Errors
/// Incomplete review metadata, XML/identity/digest mismatch, schema refusal or cancellation.
pub fn import_snsd_cancellable<'a, E>(
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    revision: Option<&'a str>,
    limits: XmlLimits,
    validate_schema: impl FnOnce(&[u8]) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ImportedNamespaceDocument<'a>, NsdImportError<E>> {
    let mut document = import_namespace_document_profile(
        bytes,
        manifest,
        SERVICE_ROOT,
        limits,
        validate_schema,
        cancelled,
        |attributes| {
            revision.is_none_or(|value| value == manifest.revision)
                && attribute(attributes, "id") == Some(manifest.id)
                && attribute(attributes, "version") == Some(manifest.version)
                && attribute(attributes, "revision") == revision
                && attribute(attributes, "release") == manifest.release
        },
    )?;
    document.namespace_revision = revision;
    Ok(document)
}

type DocumentMap<'s, 'a> = BTreeMap<AppNsReference<'a>, Option<&'s ImportedNamespaceDocument<'a>>>;

pub(super) struct AppNsSourceIndex<'s, 'a> {
    services: DocumentMap<'s, 'a>,
    targets: DocumentMap<'s, 'a>,
}

fn binding_checkpoint<'a>(
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), AppNsBindingDiagnostic<'a>> {
    crate::namespace::check_cancel(cancelled).map_err(|_| AppNsBindingDiagnostic {
        error: AppNsBindingError::Cancelled,
        span: None,
    })
}

impl<'s, 'a> AppNsSourceIndex<'s, 'a> {
    fn build(
        documents: &'s [ImportedNamespaceDocument<'a>],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, AppNsBindingDiagnostic<'a>> {
        let mut services = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for document in documents {
            binding_checkpoint(cancelled)?;
            let root = document.root();
            if root.namespace_uri != NSD_NAMESPACE {
                continue;
            }
            let manifest = document.manifest();
            let reference = document.snsd_identity().unwrap_or(AppNsReference {
                id: manifest.id,
                version: manifest.version,
                revision: Some(manifest.revision),
                release: manifest.release,
            });
            let index = match root.local_name {
                "ServiceNS" => &mut services,
                "NS" => &mut targets,
                _ => continue,
            };
            index
                .entry(reference)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(document));
        }
        Ok(Self { services, targets })
    }
}

impl<'a> ImportedNamespaceDocument<'a> {
    /// Verified XML header of a document admitted through the AppNS profile.
    #[must_use]
    pub const fn appns_identity(&self) -> Option<AppNsIdentity<'a>> {
        self.appns_identity
    }

    /// Return the verified SNSD identity, preserving absence of a revision.
    #[must_use]
    pub fn snsd_identity(&self) -> Option<AppNsReference<'a>> {
        let manifest = self.manifest();
        (self.root() == SERVICE_ROOT).then_some(AppNsReference {
            id: manifest.id,
            version: manifest.version,
            revision: self.namespace_revision,
            release: manifest.release,
        })
    }

    /// Resolve every AppNS edge against the selected, previously admitted documents.
    /// Only SNSD service roots and NSD model roots can satisfy the corresponding
    /// references. All identity markers match exactly, including optional ones.
    ///
    /// # Errors
    /// Invalid AppNS catalog, missing or ambiguous source, or cancellation.
    /// No partial binding is returned.
    pub fn bind_appns_catalog<'s>(
        &self,
        documents: &'s [ImportedNamespaceDocument<'a>],
        limits: AppNsCatalogLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<AppNsBoundUsage<'s, 'a>>, AppNsBindingError<'a>> {
        self.bind_appns_catalog_diagnosed(documents, limits, cancelled)
            .map_err(|d| d.error)
    }

    /// Bind service and model references with diagnostics in the original AppNS bytes.
    ///
    /// # Errors
    /// Malformed, duplicate, missing or ambiguous references identify the offending tag.
    /// Wrong profile and cancellation outside XML reading have no source range.
    pub fn bind_appns_catalog_diagnosed<'s>(
        &self,
        documents: &'s [ImportedNamespaceDocument<'a>],
        limits: AppNsCatalogLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<AppNsBoundUsage<'s, 'a>>, AppNsBindingDiagnostic<'a>> {
        self.bind_appns_with_index(documents, limits, cancelled, &mut None)
    }

    pub(super) fn bind_appns_with_index<'s>(
        &self,
        documents: &'s [ImportedNamespaceDocument<'a>],
        limits: AppNsCatalogLimits,
        cancelled: &mut dyn FnMut() -> bool,
        cached_index: &mut Option<AppNsSourceIndex<'s, 'a>>,
    ) -> Result<Vec<AppNsBoundUsage<'s, 'a>>, AppNsBindingDiagnostic<'a>> {
        use AppNsBindingError as E;
        let mut span = None;
        let usages = self
            .read_appns_catalog(limits, cancelled, &mut span, |value, span| Spanned {
                span,
                value,
            })
            .map_err(|error| AppNsBindingDiagnostic {
                span,
                error: match error {
                    AppNsCatalogError::Cancelled => E::Cancelled,
                    error => E::Catalog(error),
                },
            })?;
        let index = match cached_index {
            Some(index) => index,
            None => cached_index.insert(AppNsSourceIndex::build(documents, cancelled)?),
        };
        let mut bound = Vec::with_capacity(usages.len());
        for (service_ref, target_refs) in usages {
            binding_checkpoint(cancelled)?;
            let service = index
                .services
                .get(&service_ref.value)
                .ok_or(AppNsBindingDiagnostic {
                    error: E::MissingService(service_ref.value),
                    span: Some(service_ref.span),
                })?
                .ok_or(AppNsBindingDiagnostic {
                    error: E::AmbiguousService(service_ref.value),
                    span: Some(service_ref.span),
                })?;
            let mut applies_to = Vec::with_capacity(target_refs.len());
            for target in target_refs {
                binding_checkpoint(cancelled)?;
                applies_to.push(
                    index
                        .targets
                        .get(&target.value)
                        .ok_or(AppNsBindingDiagnostic {
                            error: E::MissingTarget(target.value),
                            span: Some(target.span),
                        })?
                        .ok_or(AppNsBindingDiagnostic {
                            error: E::AmbiguousTarget(target.value),
                            span: Some(target.span),
                        })?,
                );
            }
            bound.push(AppNsBoundUsage {
                service,
                applies_to,
            });
        }
        binding_checkpoint(cancelled)?;
        Ok(bound)
    }

    /// Extract exact service-to-model usage references from an admitted AppNS document.
    ///
    /// # Errors
    /// Wrong profile, malformed or duplicated references, exhausted limits or cancellation.
    pub fn appns_catalog(
        &self,
        limits: AppNsCatalogLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<AppNsUsage<'a>>, AppNsCatalogError<'a>> {
        self.read_appns_catalog(limits, cancelled, &mut None, |reference, _| reference)
            .map(|rows| {
                rows.into_iter()
                    .map(|(service, applies_to)| AppNsUsage {
                        service,
                        applies_to,
                    })
                    .collect()
            })
    }

    fn read_appns_catalog<T>(
        &self,
        limits: AppNsCatalogLimits,
        cancelled: &mut dyn FnMut() -> bool,
        location: &mut Option<SourceSpan>,
        entry: impl Fn(AppNsReference<'a>, SourceSpan) -> T,
    ) -> Result<Vec<(T, Vec<T>)>, AppNsCatalogError<'a>> {
        use AppNsCatalogError as E;
        if self.root() != APPNS_ROOT {
            return Err(E::WrongProfile);
        }
        let mut reader = NamespaceReader::with_limits(self.bytes(), self.limits).map_err(E::Xml)?;
        let mut catalog: Vec<(T, Vec<T>)> = Vec::new();
        let mut services = BTreeSet::new();
        let mut targets = BTreeSet::new();
        let mut remaining_targets = limits.max_targets;
        let mut depth = 0;
        let mut usage_open = false;
        loop {
            let Some(event) =
                reader
                    .next_spanned_event_cancellable(cancelled)
                    .map_err(|error| {
                        *location = Some(reader.diagnostic_span());
                        match error {
                            NamespaceError::Cancelled => E::Cancelled,
                            error => E::Xml(error),
                        }
                    })?
            else {
                return Ok(catalog);
            };
            let span = event.span;
            let event = event.value;
            let opens = matches!(event, NamespaceEvent::StartElement { .. });
            match event {
                NamespaceEvent::StartElement { name, attributes }
                | NamespaceEvent::EmptyElement { name, attributes } => {
                    if name.namespace_uri == Some(NSD_NAMESPACE) {
                        match (depth, name.local_name) {
                            (1, "ServiceNsUsage") => {
                                *location = Some(span);
                                if catalog.len() == limits.max_services {
                                    return Err(E::Limit);
                                }
                                let service = parse_reference(&attributes)?;
                                if !services.insert(service) {
                                    return Err(E::DuplicateService(service));
                                }
                                targets.clear();
                                catalog.push((entry(service, span), Vec::new()));
                                usage_open = opens;
                            }
                            (2, "AppliesTo") if usage_open => {
                                *location = Some(span);
                                remaining_targets =
                                    remaining_targets.checked_sub(1).ok_or(E::Limit)?;
                                let target = parse_reference(&attributes)?;
                                if !targets.insert(target) {
                                    return Err(E::DuplicateTarget(target));
                                }
                                if let Some((_, targets)) = catalog.last_mut() {
                                    targets.push(entry(target, span));
                                }
                            }
                            _ => {}
                        }
                    }
                    depth += usize::from(opens);
                }
                NamespaceEvent::EndElement { .. } => {
                    depth -= 1;
                    if depth == 1 {
                        usage_open = false;
                    }
                }
                _ => {}
            }
        }
    }
}

fn parse_reference<'a>(
    attributes: &[ExpandedAttribute<'a>],
) -> Result<AppNsReference<'a>, AppNsCatalogError<'a>> {
    let reference = AppNsReference {
        id: attribute(attributes, "id").ok_or(AppNsCatalogError::InvalidReference)?,
        version: attribute(attributes, "version").ok_or(AppNsCatalogError::InvalidReference)?,
        revision: attribute(attributes, "revision"),
        release: attribute(attributes, "release"),
    };
    if [reference.id, reference.version]
        .into_iter()
        .chain(reference.revision)
        .chain(reference.release)
        .all(valid_identity_marker)
    {
        Ok(reference)
    } else {
        Err(AppNsCatalogError::InvalidReference)
    }
}
