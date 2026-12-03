//! Admission of a reviewed collection of namespace documents.
use super::{
    AppNsIdentity, ImportedNamespaceDocument, NamespaceDocumentRoot, NsdImportError, NsdManifest,
    appns::{APPNS_ROOT, SERVICE_ROOT},
    import_appns_cancellable, import_namespace_document_cancellable, import_snsd_cancellable,
};
use crate::XmlLimits;
use alloc::{collections::BTreeMap, vec::Vec};
use core::fmt;

/// One reviewed source and the XML profile it must satisfy.
#[derive(Clone, Copy, Debug)]
pub struct NamespaceSource<'a> {
    /// Exact reviewed bytes.
    pub bytes: &'a [u8],
    /// Expected identity, digest and provenance.
    pub manifest: NsdManifest<'a>,
    /// Expected expanded XML root name.
    pub root: NamespaceDocumentRoot<'a>,
}

/// Header rules for one reviewed namespace source.
#[derive(Clone, Copy, Debug)]
pub enum NamespaceSourceProfile<'a> {
    /// Match the expanded root and the manifest's XML identity attributes.
    Namespace(NamespaceDocumentRoot<'a>),
    /// Match a ServiceNS root and its explicit optional revision.
    Snsd {
        /// Reviewed revision, or absence of the XML attribute.
        revision: Option<&'a str>,
    },
    /// Match the AppNS version and date header.
    AppNs(AppNsIdentity<'a>),
}

impl<'a> NamespaceSourceProfile<'a> {
    /// Expanded root to use when choosing a schema.
    #[must_use]
    pub const fn root(self) -> NamespaceDocumentRoot<'a> {
        match self {
            Self::Namespace(root) => root,
            Self::Snsd { .. } => SERVICE_ROOT,
            Self::AppNs(_) => APPNS_ROOT,
        }
    }
}

/// Reviewed source with explicit profile-specific header rules.
#[derive(Clone, Copy, Debug)]
pub struct ProfiledNamespaceSource<'a> {
    /// Exact reviewed bytes.
    pub bytes: &'a [u8],
    /// Reviewed identity, digest and provenance.
    pub manifest: NsdManifest<'a>,
    /// XML profile and header rules.
    pub profile: NamespaceSourceProfile<'a>,
}

/// Collection-level quotas, in addition to the per-document XML limits.
#[derive(Clone, Copy, Debug)]
pub struct NamespaceAdmissionLimits {
    /// Maximum number of sources.
    pub max_documents: usize,
    /// Maximum total byte count.
    pub max_total_bytes: usize,
    /// Limits applied to each XML document.
    pub xml: XmlLimits,
}

/// A collection could not be admitted.
#[derive(Debug)]
pub enum NamespaceAdmissionError<E> {
    /// The caller cancelled before publication.
    Cancelled,
    /// The collection exceeds the document-count limit.
    DocumentLimit,
    /// The collection exceeds the aggregate byte limit.
    ByteLimit,
    /// Two sources have the same expanded root and profile-specific XML identity.
    Duplicate {
        /// Earlier source index.
        first: usize,
        /// Repeated source index.
        second: usize,
    },
    /// The caller's provenance policy rejected this source index.
    Provenance(usize),
    /// An individual source failed admission.
    Import {
        /// Source index.
        index: usize,
        /// Document diagnostic.
        error: NsdImportError<E>,
    },
}

impl<E: fmt::Display> fmt::Display for NamespaceAdmissionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("namespace collection admission cancelled"),
            Self::DocumentLimit => f.write_str("namespace collection exceeds document count"),
            Self::ByteLimit => f.write_str("namespace collection exceeds byte budget"),
            Self::Duplicate { first, second } => write!(
                f,
                "namespace sources {first} and {second} have the same identity"
            ),
            Self::Provenance(index) => {
                write!(f, "provenance rejected for namespace source {index}")
            }
            Self::Import { index, error } => write!(f, "namespace source {index}: {error}"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for NamespaceAdmissionError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Import { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Admit the collection in input order under aggregate quotas. The caller
/// approves each source's provenance and selects its schema validator.
///
/// # Errors
/// Cancellation, exhausted quotas, duplicate identity, refused provenance
/// or a failed document import. No partial collection is returned.
pub fn import_namespace_sources<'a, E>(
    sources: &[NamespaceSource<'a>],
    limits: NamespaceAdmissionLimits,
    allow_provenance: impl FnMut(NsdManifest<'a>, NamespaceDocumentRoot<'a>) -> bool,
    validate_schema: impl FnMut(NamespaceSource<'a>) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Vec<ImportedNamespaceDocument<'a>>, NamespaceAdmissionError<E>> {
    import_collection(
        sources,
        limits,
        |source| ProfiledNamespaceSource {
            bytes: source.bytes,
            manifest: source.manifest,
            profile: NamespaceSourceProfile::Namespace(source.root),
        },
        allow_provenance,
        validate_schema,
        cancelled,
    )
}

/// Atomically admit a mixed collection with the appropriate header check for
/// each NSD, SNSD, AppNS or externally profiled namespace document.
///
/// # Errors
/// Cancellation, exhausted quotas, duplicate identity, refused provenance
/// or a failed document import. No partial collection is returned.
pub fn import_profiled_namespace_sources<'a, E>(
    sources: &[ProfiledNamespaceSource<'a>],
    limits: NamespaceAdmissionLimits,
    allow_provenance: impl FnMut(NsdManifest<'a>, NamespaceDocumentRoot<'a>) -> bool,
    validate_schema: impl FnMut(ProfiledNamespaceSource<'a>) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Vec<ImportedNamespaceDocument<'a>>, NamespaceAdmissionError<E>> {
    import_collection(
        sources,
        limits,
        |source| source,
        allow_provenance,
        validate_schema,
        cancelled,
    )
}

fn import_collection<'a, S: Copy, E>(
    sources: &[S],
    limits: NamespaceAdmissionLimits,
    describe: impl Fn(S) -> ProfiledNamespaceSource<'a>,
    mut allow_provenance: impl FnMut(NsdManifest<'a>, NamespaceDocumentRoot<'a>) -> bool,
    mut validate_schema: impl FnMut(S) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Vec<ImportedNamespaceDocument<'a>>, NamespaceAdmissionError<E>> {
    use NamespaceAdmissionError as A;
    let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
        crate::namespace::check_cancel(cancelled).map_err(|_| A::Cancelled)
    };
    checkpoint(cancelled)?;
    if sources.len() > limits.max_documents {
        return Err(A::DocumentLimit);
    }
    let mut remaining = limits.max_total_bytes;
    let mut identities = BTreeMap::new();
    for (index, &original) in sources.iter().enumerate() {
        checkpoint(cancelled)?;
        let source = describe(original);
        remaining = remaining
            .checked_sub(source.bytes.len())
            .ok_or(A::ByteLimit)?;
        let root = source.profile.root();
        let manifest = source.manifest;
        let (id, version, revision, release) = match source.profile {
            NamespaceSourceProfile::Namespace(_) => (
                Some(manifest.id),
                manifest.version,
                Some(manifest.revision),
                manifest.release,
            ),
            NamespaceSourceProfile::Snsd { revision } => (
                Some(manifest.id),
                manifest.version,
                revision,
                manifest.release,
            ),
            NamespaceSourceProfile::AppNs(identity) => {
                (None, identity.version, identity.date, None)
            }
        };
        let key = (
            root.namespace_uri,
            root.local_name,
            id,
            version,
            revision,
            release,
        );
        if let Some(first) = identities.insert(key, index) {
            return Err(A::Duplicate {
                first,
                second: index,
            });
        }
    }
    let mut admitted = Vec::with_capacity(sources.len());
    for (index, &original) in sources.iter().enumerate() {
        checkpoint(cancelled)?;
        let source = describe(original);
        let root = source.profile.root();
        if !allow_provenance(source.manifest, root) {
            return Err(A::Provenance(index));
        }
        let validate = |_: &[u8]| validate_schema(original);
        let document = match source.profile {
            NamespaceSourceProfile::Namespace(root) => import_namespace_document_cancellable(
                source.bytes,
                source.manifest,
                root,
                limits.xml,
                validate,
                cancelled,
            ),
            NamespaceSourceProfile::Snsd { revision } => import_snsd_cancellable(
                source.bytes,
                source.manifest,
                revision,
                limits.xml,
                validate,
                cancelled,
            ),
            NamespaceSourceProfile::AppNs(identity) => import_appns_cancellable(
                source.bytes,
                source.manifest,
                identity,
                limits.xml,
                validate,
                cancelled,
            ),
        }
        .map_err(|error| match error {
            NsdImportError::Cancelled => A::Cancelled,
            error => A::Import { index, error },
        })?;
        admitted.push(document);
    }
    checkpoint(cancelled)?;
    Ok(admitted)
}

/// Profile and quotas for constructing one SCL graph with its reviewed namespace sources.
#[derive(Clone, Copy, Debug)]
pub struct NamespaceModelProfile {
    /// Exchange-file role used by the engineering parser.
    pub kind: crate::model::DocumentKind,
    /// Accepted SCL root editions, independent of namespace document versions.
    pub editions: crate::version::CompatibilityPolicy,
    /// XML and model validation limits for the SCL document.
    pub validation: crate::validation::ValidationLimits,
    /// Maximum retained SCL elements.
    pub max_nodes: usize,
    /// Per-source XML and aggregate admission limits for namespace sources.
    pub admission: NamespaceAdmissionLimits,
    /// Total AppNS usages and targets across the collection.
    pub bindings: super::AppNsCatalogLimits,
}

/// The graph and exact sources that passed admission and AppNS binding together.
#[derive(Debug)]
pub struct NamespaceEngineeringModel<'a> {
    /// SCL graph constructed under the selected edition policy.
    pub graph: crate::engineering::EngineeringDocument,
    /// Reviewed sources in input order.
    pub documents: Vec<ImportedNamespaceDocument<'a>>,
}

/// Original failure from one stage of model preparation.
#[derive(Debug)]
pub enum NamespaceModelError<'a, E> {
    /// Collection admission, including provenance and caller schema diagnostics.
    Admission(NamespaceAdmissionError<E>),
    /// Binding failed at a location in the indexed source.
    Binding {
        /// Index in the namespace source list.
        index: usize,
        /// Original AppNS diagnostic and byte range, when available.
        diagnostic: super::AppNsBindingDiagnostic<'a>,
    },
    /// SCL parsing, edition, quota or cancellation diagnostic.
    Engineering(crate::engineering::EngineeringError),
}

impl<E: fmt::Display> fmt::Display for NamespaceModelError<'_, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => error.fmt(f),
            Self::Binding { index, diagnostic } => {
                write!(f, "AppNS source {index}: {}", diagnostic.error)
            }
            Self::Engineering(error) => error.fmt(f),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for NamespaceModelError<'_, E> {}

/// Admit the reviewed documents, resolve each AppNS usage and construct the SCL
/// engineering graph with a shared cancellation callback. The returned documents
/// can be used for further CDC, LN and application-specific checks.
/// # Errors
/// Returns the original stage diagnostic. No partial model is returned.
pub fn prepare_namespace_model<'a, E>(
    scl: &[u8],
    sources: &[ProfiledNamespaceSource<'a>],
    profile: NamespaceModelProfile,
    allow_provenance: impl FnMut(NsdManifest<'a>, NamespaceDocumentRoot<'a>) -> bool,
    validate_schema: impl FnMut(ProfiledNamespaceSource<'a>) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<NamespaceEngineeringModel<'a>, NamespaceModelError<'a, E>> {
    let documents = import_profiled_namespace_sources(
        sources,
        profile.admission,
        allow_provenance,
        validate_schema,
        cancelled,
    )
    .map_err(NamespaceModelError::Admission)?;
    let mut remaining = profile.bindings;
    let mut index_cache = None;
    for (index, document) in documents.iter().enumerate() {
        if document.root() == APPNS_ROOT {
            let usages = document
                .bind_appns_with_index(&documents, remaining, cancelled, &mut index_cache)
                .map_err(|diagnostic| NamespaceModelError::Binding { index, diagnostic })?;
            remaining.max_services -= usages.len();
            for usage in usages {
                remaining.max_targets -= usage.applies_to.len();
            }
        }
    }
    let graph = crate::engineering::EngineeringDocument::parse_with_validation_limits_cancellable(
        scl,
        profile.kind,
        profile.editions,
        profile.validation,
        profile.max_nodes,
        cancelled,
    )
    .map_err(NamespaceModelError::Engineering)?;
    Ok(NamespaceEngineeringModel { graph, documents })
}
