//! Admission of external NSD documents against a caller-reviewed manifest.
use crate::{
    XmlLimits,
    namespace::{ExpandedAttribute, NamespaceError, NamespaceEvent, NamespaceReader},
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use sha2::{Digest, Sha256};

mod admission;
mod appns;
mod bundle;
mod snsd;
mod snsd_validation;
pub use admission::{
    NamespaceAdmissionError, NamespaceAdmissionLimits, NamespaceEngineeringModel,
    NamespaceModelError, NamespaceModelProfile, NamespaceSource, NamespaceSourceProfile,
    ProfiledNamespaceSource, import_namespace_sources, import_profiled_namespace_sources,
    prepare_namespace_model,
};
pub use appns::{
    AppNsBindingDiagnostic, AppNsBindingError, AppNsBoundUsage, AppNsCatalogError,
    AppNsCatalogLimits, AppNsIdentity, AppNsReference, AppNsUsage, import_appns_cancellable,
    import_snsd_cancellable,
};
pub use bundle::{
    NsdCatalogBundleLimits, NsdCatalogPreparationError, NsdDocumentCatalog, NsdSourcePin,
    ValidatedNsdCatalogs,
};
pub use snsd::{
    SnsdAttribute, SnsdCatalog, SnsdCatalogError, SnsdCatalogLimits, SnsdCdc, SnsdConstructedType,
};
pub use snsd_validation::{
    AppNsModelValidationError, AppNsRealizationRequest, SnsdRealizationLimits, SnsdRealizedType,
    SnsdReferenceError,
};
mod cdc;
pub use cdc::{
    NsdCdc, NsdCdcIndex, NsdCdcMember, NsdCdcMemberKind, NsdCdcReferenceError, NsdCdcSubobjectError,
};
mod presence;
pub use presence::{
    ControlPresence, NsdPresenceCondition, NsdPresenceError, NsdPresenceEvaluationError,
    NsdPresenceIndex, NsdPresenceObservation, NsdPresenceProfile, NsdPresenceReference,
    NsdPresenceRequirement, NsdPresenceTarget, NsdServiceFact, presence_references,
    service_fact_requirement,
};
mod scl_types;
mod types;
pub use scl_types::{
    DataSetSiblingRule, DerivedStatisticsContext, NsdInstanceServicePolicy, NsdObjectPresenceScope,
    NsdSclTypeError, validate_data_set_siblings,
};
mod scl_cdc;
pub use scl_cdc::{NsdCdcServiceMember, NsdSclCdcError, NsdSclCdcPolicy};
mod scl_enum;
pub use scl_enum::NsdSclEnumError;
pub use types::{
    NsdAttributeType, NsdAttributeTypeIndex, NsdAttributeTypeKind, NsdLiteral, NsdSubAttribute,
    NsdTypeMemberError, NsdTypeMemberOwner, NsdTypeReferenceError,
};
mod validation;
pub use validation::{
    NsdBundleValidationError, NsdCatalogValidationError, validate_catalogs,
    validate_catalogs_cancellable, validate_dependency_catalogs,
    validate_dependency_catalogs_cancellable,
};

const NSD_NAMESPACE: &str = "http://www.iec.ch/61850/2016/NSD";

/// Expected root identity and provenance recorded during external source review.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdManifest<'a> {
    /// Expected namespace identity.
    pub id: &'a str,
    /// Expected version marker.
    pub version: &'a str,
    /// Expected revision marker.
    pub revision: &'a str,
    /// Optional release marker, checked for exact presence and value.
    pub release: Option<&'a str>,
    /// Digest of the reviewed document bytes.
    pub sha256: [u8; 32],
    /// Reviewed source locator or identifier.
    pub source: &'a str,
    /// License identifier or locator recorded by the reviewer.
    pub license: &'a str,
}

/// Failure before publication of an admitted NSD document.
#[derive(Debug)]
pub enum NsdImportError<E> {
    /// The caller cancelled before admission completed.
    Cancelled,
    /// A required manifest field is blank or an identity marker has surrounding whitespace.
    IncompleteManifest,
    /// The source exceeds the XML document size limit.
    DocumentLimit,
    /// The source differs from the reviewed bytes.
    DigestMismatch,
    /// The XML reader refused the document.
    Xml(NamespaceError),
    /// There is no single root with the expected expanded name.
    WrongRoot,
    /// Root markers differ from the manifest.
    IdentityMismatch,
    /// The selected schema validator refused the source.
    Schema(E),
}

impl<E: core::fmt::Display> core::fmt::Display for NsdImportError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("NSD import cancelled"),
            Self::IncompleteManifest => f.write_str("incomplete NSD manifest"),
            Self::DocumentLimit => f.write_str("NSD exceeds document size limit"),
            Self::DigestMismatch => f.write_str("NSD digest differs from manifest"),
            Self::Xml(error) => write!(f, "invalid NSD XML: {error}"),
            Self::WrongRoot => {
                f.write_str("expected one namespace document root with the reviewed name")
            }
            Self::IdentityMismatch => f.write_str("NSD root identity differs from manifest"),
            Self::Schema(error) => write!(f, "NSD schema validation failed: {error}"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for NsdImportError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Xml(error) => Some(error),
            Self::Schema(error) => Some(error),
            _ => None,
        }
    }
}

/// Original bytes and manifest of an admitted external NSD document.
#[derive(Debug)]
pub struct ImportedNsd<'a> {
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    limits: XmlLimits,
}

/// Expanded root name recorded for a reviewed external namespace document profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceDocumentRoot<'a> {
    /// Expected XML namespace URI.
    pub namespace_uri: &'a str,
    /// Expected unprefixed local name.
    pub local_name: &'a str,
}

/// Exact source bytes and reviewed metadata of an admitted external namespace document.
#[derive(Debug)]
pub struct ImportedNamespaceDocument<'a> {
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    root: NamespaceDocumentRoot<'a>,
    limits: XmlLimits,
    namespace_revision: Option<&'a str>,
    appns_identity: Option<AppNsIdentity<'a>>,
}

impl<'a> ImportedNamespaceDocument<'a> {
    /// Exact bytes supplied to the schema validator.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Reviewed source metadata checked during admission.
    #[must_use]
    pub const fn manifest(&self) -> NsdManifest<'a> {
        self.manifest
    }

    /// Verified expanded root name.
    #[must_use]
    pub const fn root(&self) -> NamespaceDocumentRoot<'a> {
        self.root
    }

    /// Use an already admitted NSD root with the typed catalog reader.
    #[must_use]
    pub fn as_nsd(&self) -> Option<ImportedNsd<'a>> {
        (self.root.namespace_uri == NSD_NAMESPACE && self.root.local_name == "NS").then_some(
            ImportedNsd {
                bytes: self.bytes,
                manifest: self.manifest,
                limits: self.limits,
            },
        )
    }
}

/// Identity declared by a direct NSD dependency.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NsdDependency<'a> {
    /// Namespace identifier.
    pub id: &'a str,
    /// Required version marker.
    pub version: &'a str,
    /// Required revision marker.
    pub revision: &'a str,
}

impl<'a> From<NsdManifest<'a>> for NsdDependency<'a> {
    fn from(manifest: NsdManifest<'a>) -> Self {
        Self {
            id: manifest.id,
            version: manifest.version,
            revision: manifest.revision,
        }
    }
}

/// Dependency graph failure and its originating XML location, when available.
#[derive(Debug)]
pub struct NsdDependencyDiagnostic<'a> {
    /// The same failure reported by the ordinary graph resolver.
    pub error: NsdDependencyError<'a>,
    /// Exact source pin and byte range. Global quotas and cancellation
    /// outside document reading have no associated XML location.
    pub location: Option<crate::Spanned<NsdSourcePin<'a>>>,
}

/// Failure to read or resolve an NSD dependency.
#[derive(Debug)]
pub enum NsdDependencyError<'a> {
    /// The bounded XML reader refused the input.
    Xml(NamespaceError),
    /// A required identity marker is absent or malformed.
    InvalidIdentity,
    /// This dependency profile has no release selector.
    UnsupportedRelease,
    /// The document or graph exceeds the supplied dependency quota.
    Limit,
    /// The graph exceeds the supplied document quota.
    DocumentLimit,
    /// A transitive dependency points to a document already on the current path.
    Cycle(NsdDependency<'a>),
    /// An identity occurs twice or refers to the importing document itself.
    DuplicateOrSelfReference(NsdDependency<'a>),
    /// No admitted source matches the dependency.
    Missing(NsdDependency<'a>),
    /// More than one admitted source matches, so an explicit source choice is required.
    Ambiguous(NsdDependency<'a>),
    /// A document in the dependency graph contains an invalid dependency declaration.
    InvalidDeclaration {
        /// Exact source containing the declaration.
        document: NsdSourcePin<'a>,
        /// Reason the declaration could not be read.
        error: Box<NsdDependencyError<'a>>,
    },
}

impl core::fmt::Display for NsdDependencyError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Xml(error) => write!(f, "invalid NSD XML: {error}"),
            Self::InvalidIdentity => f.write_str("invalid NSD dependency identity"),
            Self::UnsupportedRelease => f.write_str("unsupported NSD dependency release selector"),
            Self::Limit => f.write_str("NSD exceeds dependency limit"),
            Self::DocumentLimit => f.write_str("NSD exceeds dependency graph document limit"),
            Self::Cycle(id) => write!(f, "NSD dependency cycle at {id:?}"),
            Self::DuplicateOrSelfReference(id) => {
                write!(f, "duplicate or self-referential NSD dependency {id:?}")
            }
            Self::Missing(id) => write!(f, "missing admitted NSD dependency {id:?}"),
            Self::Ambiguous(id) => write!(f, "ambiguous admitted NSD dependency {id:?}"),
            Self::InvalidDeclaration { document, error } => {
                write!(f, "NSD {document:?}: {error}")
            }
        }
    }
}

impl core::error::Error for NsdDependencyError<'_> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Xml(error) => Some(error),
            Self::InvalidDeclaration { error, .. } => error.source(),
            _ => None,
        }
    }
}

/// One logical-node class declaration in its original NSD namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdLogicalNodeClass<'a> {
    /// Class name.
    pub name: &'a str,
    /// Declared base class name, if supplied.
    pub base: Option<&'a str>,
    /// Whether the declaration is abstract.
    pub is_abstract: bool,
    /// Explicit extension marker. Absence is retained.
    pub is_extension: Option<bool>,
}

/// A data object declared directly by a logical-node class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdDataObject<'a> {
    /// Object name.
    pub name: &'a str,
    /// Declared type reference.
    pub type_name: &'a str,
    /// Enum type supplied by the LN object to a parameterized CDC.
    pub underlying_type: Option<&'a str>,
    /// Explicit category of the underlying type.
    pub underlying_kind: Option<&'a str>,
    /// Object presence condition, when explicitly supplied.
    pub presence: Option<&'a str>,
    /// Arguments for the object presence condition.
    pub presence_args: Option<&'a str>,
    /// NSD derived-statistics presence condition (legacy Rust field name).
    pub data_set_presence: Option<&'a str>,
    /// Arguments of the derived-statistics condition (legacy Rust field name).
    pub data_set_presence_args: Option<&'a str>,
}

/// A class and its directly declared data objects, in source order.
#[derive(Debug, Eq, PartialEq)]
pub struct NsdLogicalNodeDeclaration<'a> {
    /// Class metadata.
    pub class: NsdLogicalNodeClass<'a>,
    /// Direct members of this class.
    pub data_objects: Vec<NsdDataObject<'a>>,
}

/// Failure to resolve an inheritance chain within one NSD catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NsdInheritanceError<'a> {
    /// The caller cancelled inheritance resolution.
    Cancelled,
    /// The catalog declares the same name more than once.
    DuplicateClass(&'a str),
    /// A referenced base class is absent from the supplied catalog.
    MissingBase(&'a str),
    /// The requested source or a dependency is absent from the supplied catalogs.
    MissingNamespace(NsdDependency<'a>),
    /// More than one supplied catalog has this identity.
    DuplicateNamespace(NsdDependency<'a>),
    /// More than one visible namespace declares the referenced base.
    AmbiguousBase(&'a str),
    /// A class occurs twice in the inheritance chain.
    Cycle(&'a str),
    /// The chain exceeds the caller's limit.
    DepthLimit,
    /// Two levels declare the same object name, requiring an explicit merge policy.
    ObjectConflict(&'a str),
    /// The combined object count exceeds the caller's limit.
    DataObjectLimit,
}

impl core::fmt::Display for NsdInheritanceError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("NSD inheritance resolution cancelled"),
            Self::DuplicateClass(name) => write!(f, "duplicate NSD class {name}"),
            Self::MissingBase(name) => write!(f, "missing NSD base class {name}"),
            Self::MissingNamespace(id) => write!(f, "missing NSD namespace {id:?}"),
            Self::DuplicateNamespace(id) => write!(f, "duplicate NSD namespace {id:?}"),
            Self::AmbiguousBase(name) => write!(f, "ambiguous NSD base class {name}"),
            Self::Cycle(name) => write!(f, "NSD inheritance cycle at {name}"),
            Self::DepthLimit => f.write_str("NSD inheritance exceeds depth limit"),
            Self::ObjectConflict(name) => write!(f, "conflicting NSD data object {name}"),
            Self::DataObjectLimit => f.write_str("NSD inheritance exceeds data object limit"),
        }
    }
}

impl core::error::Error for NsdInheritanceError<'_> {}

/// A local inheritance chain and its unambiguous objects.
#[derive(Debug, Eq, PartialEq)]
pub struct NsdResolvedLogicalNode<'a> {
    /// Classes in base-to-derived order, including the requested class.
    pub classes: Vec<NsdLogicalNodeClass<'a>>,
    /// Objects ordered by declaring class, then by source order.
    pub data_objects: Vec<NsdDataObject<'a>>,
}

/// Logical-node declarations from one document in a verified dependency closure.
#[derive(Debug)]
pub struct NsdNamespaceCatalog<'a> {
    /// Identity, digest, source and license of the contributing document.
    pub manifest: NsdManifest<'a>,
    /// Concrete and abstract declarations in document order.
    pub logical_nodes: Vec<NsdLogicalNodeDeclaration<'a>>,
    dependencies: Vec<NsdDependency<'a>>,
}

/// Limits for loading logical-node declarations across a dependency closure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdNamespaceCatalogLimits {
    /// Reachable documents, including the root.
    pub max_documents: usize,
    /// Dependency edges across all reachable documents.
    pub max_dependencies: usize,
    /// Logical-node classes across all reachable documents.
    pub max_classes: usize,
    /// Direct data objects across all reachable documents.
    pub max_data_objects: usize,
}

/// Failure to construct the dependency-scoped catalog.
#[derive(Debug)]
pub enum NsdNamespaceCatalogError<'a> {
    /// The caller cancelled before the catalog could be published.
    Cancelled,
    /// The dependency closure is incomplete or invalid.
    Dependency(NsdDependencyError<'a>),
    /// A contributing document could not be loaded within the catalog limits.
    Declaration {
        /// Identity of the document that failed.
        namespace: NsdDependency<'a>,
        /// Exact release and digest of the document that failed.
        source: Box<NsdSourcePin<'a>>,
        /// Extraction failure.
        error: NsdCatalogError,
    },
    /// A contributing document's presence declarations failed extraction.
    Presence {
        /// Identity of the document that failed.
        namespace: NsdDependency<'a>,
        /// Exact release and digest of the document that failed.
        source: Box<NsdSourcePin<'a>>,
        /// Extraction failure.
        error: NsdPresenceError<'a>,
    },
}

impl core::fmt::Display for NsdNamespaceCatalogError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("NSD catalog loading cancelled"),
            Self::Dependency(error) => error.fmt(f),
            Self::Declaration { source, error, .. } => write!(f, "NSD {source:?}: {error}"),
            Self::Presence { source, error, .. } => write!(f, "NSD {source:?}: {error}"),
        }
    }
}

impl core::error::Error for NsdNamespaceCatalogError<'_> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Dependency(error) => error.source(),
            Self::Declaration { error, .. } => Some(error),
            Self::Presence { error, .. } => error.source(),
            Self::Cancelled => None,
        }
    }
}

/// Resolve one logical-node name using declarations from a single admitted NSD catalog.
/// Returns None for an unknown starting class. The depth includes the starting class.
/// Cross-namespace dependencies are outside this local lookup profile.
///
/// # Errors
/// Duplicate classes, missing bases, cycles, object conflicts or exceeded quotas.
pub fn resolve_local_logical_node<'a>(
    catalog: &[NsdLogicalNodeDeclaration<'a>],
    class_name: &str,
    max_depth: usize,
    max_data_objects: usize,
) -> Result<Option<NsdResolvedLogicalNode<'a>>, NsdInheritanceError<'a>> {
    resolve_local_logical_node_cancellable(
        catalog,
        class_name,
        max_depth,
        max_data_objects,
        &mut || false,
    )
}

/// Resolve local inheritance with cancellation during indexing, traversal and merging.
///
/// # Errors
/// The same errors as [resolve_local_logical_node], plus cancellation.
pub fn resolve_local_logical_node_cancellable<'a>(
    catalog: &[NsdLogicalNodeDeclaration<'a>],
    class_name: &str,
    max_depth: usize,
    max_data_objects: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Option<NsdResolvedLogicalNode<'a>>, NsdInheritanceError<'a>> {
    use NsdInheritanceError as E;

    let mut by_name = BTreeMap::new();
    for entry in catalog {
        if cancelled() {
            return Err(E::Cancelled);
        }
        if by_name.insert(entry.class.name, entry).is_some() {
            return Err(E::DuplicateClass(entry.class.name));
        }
    }
    if cancelled() {
        return Err(E::Cancelled);
    }
    let Some(mut current) = by_name.get(class_name).copied() else {
        return Ok(None);
    };
    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    loop {
        if cancelled() {
            return Err(E::Cancelled);
        }
        if !visited.insert(current.class.name) {
            return Err(E::Cycle(current.class.name));
        }
        if chain.len() == max_depth {
            return Err(E::DepthLimit);
        }
        chain.push(current);
        let Some(base) = current.class.base else {
            break;
        };
        current = by_name.get(base).copied().ok_or(E::MissingBase(base))?;
    }
    merge_logical_node_chain(chain.into_iter(), max_data_objects, cancelled).map(Some)
}

/// Resolve a class and its bases within the dependency closure of its declaring NSD.
/// Each base lookup uses the current declaration's namespace and transitive dependencies.
/// Multiple visible declarations are reported as ambiguous. The initial class is looked up
/// in the explicitly named namespace only.
///
/// # Errors
/// Missing or duplicate namespaces, invalid inheritance, conflicts or exceeded quotas.
pub fn resolve_namespaced_logical_node<'a>(
    catalogs: &[NsdNamespaceCatalog<'a>],
    namespace: NsdDependency<'a>,
    class_name: &str,
    max_depth: usize,
    max_data_objects: usize,
) -> Result<Option<NsdResolvedLogicalNode<'a>>, NsdInheritanceError<'a>> {
    resolve_namespaced_logical_node_cancellable(
        catalogs,
        namespace,
        class_name,
        max_depth,
        max_data_objects,
        &mut || false,
    )
}

/// Resolve namespaced inheritance with cancellation through the dependency closure.
///
/// # Errors
/// The same errors as [resolve_namespaced_logical_node], plus cancellation.
pub fn resolve_namespaced_logical_node_cancellable<'a>(
    catalogs: &[NsdNamespaceCatalog<'a>],
    namespace: NsdDependency<'a>,
    class_name: &str,
    max_depth: usize,
    max_data_objects: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Option<NsdResolvedLogicalNode<'a>>, NsdInheritanceError<'a>> {
    use NsdInheritanceError as E;
    let mut namespaces = BTreeMap::new();
    for catalog in catalogs {
        if cancelled() {
            return Err(E::Cancelled);
        }
        let id = catalog.manifest.into();
        if namespaces.insert(id, catalog).is_some() {
            return Err(E::DuplicateNamespace(id));
        }
    }
    if cancelled() {
        return Err(E::Cancelled);
    }
    let resolved = resolve_indexed_logical_node(
        &namespaces,
        namespace,
        class_name,
        max_depth,
        max_data_objects,
        cancelled,
    )?;
    if cancelled() {
        return Err(E::Cancelled);
    }
    Ok(resolved)
}

fn resolve_indexed_logical_node<'a>(
    namespaces: &BTreeMap<NsdDependency<'a>, &NsdNamespaceCatalog<'a>>,
    namespace: NsdDependency<'a>,
    class_name: &str,
    max_depth: usize,
    max_data_objects: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Option<NsdResolvedLogicalNode<'a>>, NsdInheritanceError<'a>> {
    resolve_logical_node_chain(namespaces, namespace, class_name, max_depth, cancelled)?
        .map(|chain| {
            merge_logical_node_chain(
                chain.into_iter().map(|(_, entry)| entry),
                max_data_objects,
                cancelled,
            )
        })
        .transpose()
}

type NsdLogicalNodeChain<'s, 'a> = Vec<(NsdDependency<'a>, &'s NsdLogicalNodeDeclaration<'a>)>;

fn resolve_logical_node_chain<'s, 'a>(
    namespaces: &BTreeMap<NsdDependency<'a>, &'s NsdNamespaceCatalog<'a>>,
    namespace: NsdDependency<'a>,
    class_name: &str,
    max_depth: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Option<NsdLogicalNodeChain<'s, 'a>>, NsdInheritanceError<'a>> {
    use NsdInheritanceError as E;
    let root = namespaces
        .get(&namespace)
        .ok_or(E::MissingNamespace(namespace))?;
    let Some(mut current) = find_class(root, class_name, cancelled)? else {
        return Ok(None);
    };
    let mut owner = namespace;
    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    loop {
        if cancelled() {
            return Err(E::Cancelled);
        }
        if !visited.insert((owner, current.class.name)) {
            return Err(E::Cycle(current.class.name));
        }
        if chain.len() == max_depth {
            return Err(E::DepthLimit);
        }
        chain.push((owner, current));
        let Some(base) = current.class.base else {
            break;
        };
        let mut pending = Vec::from([owner]);
        let mut seen = BTreeSet::new();
        let mut found = None;
        while let Some(id) = pending.pop() {
            if cancelled() {
                return Err(E::Cancelled);
            }
            if !seen.insert(id) {
                continue;
            }
            let catalog = namespaces.get(&id).ok_or(E::MissingNamespace(id))?;
            if let Some(entry) = find_class(catalog, base, cancelled)?
                && found.replace((id, entry)).is_some()
            {
                return Err(E::AmbiguousBase(base));
            }
            for &dependency in &catalog.dependencies {
                if cancelled() {
                    return Err(E::Cancelled);
                }
                pending.push(dependency);
            }
        }
        (owner, current) = found.ok_or(E::MissingBase(base))?;
    }
    Ok(Some(chain))
}

fn find_class<'s, 'a>(
    catalog: &'s NsdNamespaceCatalog<'a>,
    name: &str,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Option<&'s NsdLogicalNodeDeclaration<'a>>, NsdInheritanceError<'a>> {
    let mut found = None;
    for entry in &catalog.logical_nodes {
        if cancelled() {
            return Err(NsdInheritanceError::Cancelled);
        }
        if entry.class.name == name && found.replace(entry).is_some() {
            return Err(NsdInheritanceError::DuplicateClass(entry.class.name));
        }
    }
    Ok(found)
}

fn merge_logical_node_chain<'s, 'a: 's>(
    chain: impl ExactSizeIterator<Item = &'s NsdLogicalNodeDeclaration<'a>> + DoubleEndedIterator,
    max_data_objects: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<NsdResolvedLogicalNode<'a>, NsdInheritanceError<'a>> {
    use NsdInheritanceError as E;
    let mut classes = Vec::with_capacity(chain.len());
    let mut data_objects = Vec::new();
    let mut names = BTreeSet::new();
    for entry in chain.rev() {
        if cancelled() {
            return Err(E::Cancelled);
        }
        classes.push(entry.class);
        for object in &entry.data_objects {
            if cancelled() {
                return Err(E::Cancelled);
            }
            if data_objects.len() == max_data_objects {
                return Err(E::DataObjectLimit);
            }
            if !names.insert(object.name) {
                return Err(E::ObjectConflict(object.name));
            }
            data_objects.push(*object);
        }
    }
    if cancelled() {
        return Err(E::Cancelled);
    }
    Ok(NsdResolvedLogicalNode {
        classes,
        data_objects,
    })
}

/// Failure to extract logical-node declarations.
#[derive(Debug)]
pub enum NsdCatalogError {
    /// The bounded XML reader refused the input.
    Xml(NamespaceError),
    /// More declarations were present than permitted.
    ClassLimit,
    /// The same class name was declared more than once.
    DuplicateClass,
    /// More data objects were present than permitted across all classes.
    DataObjectLimit,
    /// A class contains two direct declarations of the same object.
    DuplicateDataObject,
    /// More CDC declarations were present than permitted.
    CdcLimit,
    /// More CDC members were present than permitted across all declarations.
    CdcMemberLimit,
    /// A CDC name and variant were declared more than once.
    DuplicateCdc,
    /// The attribute type or its member quota was exceeded.
    AttributeTypeLimit,
    /// The same type name or direct member name was declared twice.
    DuplicateAttributeTypeName,
    /// A selected declaration attribute is absent or cannot be represented.
    InvalidAttribute(&'static str),
}

impl core::fmt::Display for NsdCatalogError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Xml(error) => write!(f, "invalid NSD XML: {error}"),
            Self::ClassLimit => f.write_str("NSD exceeds logical-node class limit"),
            Self::DuplicateClass => f.write_str("duplicate NSD logical-node class"),
            Self::DataObjectLimit => f.write_str("NSD exceeds data object limit"),
            Self::DuplicateDataObject => f.write_str("duplicate NSD data object in class"),
            Self::CdcLimit => f.write_str("NSD exceeds CDC limit"),
            Self::CdcMemberLimit => f.write_str("NSD exceeds CDC member limit"),
            Self::DuplicateCdc => f.write_str("duplicate NSD CDC name and variant"),
            Self::AttributeTypeLimit => f.write_str("NSD exceeds attribute type or member limit"),
            Self::DuplicateAttributeTypeName => f.write_str("duplicate NSD type or member name"),
            Self::InvalidAttribute(name) => write!(f, "invalid NSD declaration attribute {name}"),
        }
    }
}

impl core::error::Error for NsdCatalogError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Xml(error) => Some(error),
            _ => None,
        }
    }
}

impl<'a> ImportedNsd<'a> {
    /// Exact bytes supplied to the schema validator.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Manifest checked during admission.
    #[must_use]
    pub const fn manifest(&self) -> NsdManifest<'a> {
        self.manifest
    }

    /// Read direct `DependsOn` declarations in source order.
    ///
    /// # Errors
    /// Invalid XML or identity, unsupported release selector, quota, duplicate or self-reference.
    pub fn dependencies(
        &self,
        max_dependencies: usize,
    ) -> Result<Vec<NsdDependency<'a>>, NsdDependencyError<'a>> {
        self.dependencies_cancellable(max_dependencies, &mut || false)
    }

    /// Read direct dependencies with cancellation before returning the complete list.
    ///
    /// # Errors
    /// The same errors as [Self::dependencies], plus cancellation.
    pub fn dependencies_cancellable(
        &self,
        max_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdDependency<'a>>, NsdDependencyError<'a>> {
        self.scan_dependencies(max_dependencies, cancelled)
    }

    /// Read direct dependency identities and their opening-tag byte ranges.
    /// Ranges address the original admitted bytes, including for duplicate declarations.
    ///
    /// # Errors
    /// Declaration and quota errors identify the offending tag. XML errors and
    /// cancellation use the reader's diagnostic range.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn dependencies_spanned(
        &self,
        max_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<crate::Spanned<NsdDependency<'a>>>, crate::Spanned<NsdDependencyError<'a>>>
    {
        self.read_dependencies(max_dependencies, cancelled, |value, span| crate::Spanned {
            span,
            value,
        })
    }

    fn scan_dependencies(
        &self,
        max_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdDependency<'a>>, NsdDependencyError<'a>> {
        self.read_dependencies(max_dependencies, cancelled, |value, _| value)
            .map_err(|error| error.value)
    }

    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn read_dependencies<T>(
        &self,
        max_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
        mut entry: impl FnMut(NsdDependency<'a>, crate::SourceSpan) -> T,
    ) -> Result<Vec<T>, crate::Spanned<NsdDependencyError<'a>>> {
        use NsdDependencyError as E;
        let mut reader =
            NamespaceReader::with_limits(self.bytes, self.limits).map_err(|error| {
                crate::Spanned {
                    span: crate::SourceSpan { start: 0, end: 0 },
                    value: E::Xml(error),
                }
            })?;
        let mut depth = 0;
        let mut seen = BTreeSet::new();
        let mut dependencies = Vec::new();
        let own_identity = NsdDependency::from(self.manifest);
        while let Some(event) =
            reader
                .next_spanned_event_cancellable(cancelled)
                .map_err(|error| crate::Spanned {
                    span: reader.diagnostic_span(),
                    value: E::Xml(error),
                })?
        {
            let span = event.span;
            let failure = |value| crate::Spanned { span, value };
            let event = event.value;
            let opens = matches!(event, NamespaceEvent::StartElement { .. });
            match event {
                NamespaceEvent::StartElement { name, attributes }
                | NamespaceEvent::EmptyElement { name, attributes } => {
                    if depth == 1
                        && name.namespace_uri == Some(NSD_NAMESPACE)
                        && name.local_name == "DependsOn"
                    {
                        if dependencies.len() == max_dependencies {
                            return Err(failure(E::Limit));
                        }
                        if attribute(&attributes, "release").is_some() {
                            return Err(failure(E::UnsupportedRelease));
                        }
                        let marker = |key| {
                            attribute(&attributes, key)
                                .filter(|value| valid_identity_marker(value))
                                .ok_or_else(|| failure(E::InvalidIdentity))
                        };
                        let dependency = NsdDependency {
                            id: marker("id")?,
                            version: marker("version")?,
                            revision: marker("revision")?,
                        };
                        if dependency == own_identity || !seen.insert(dependency) {
                            return Err(failure(E::DuplicateOrSelfReference(dependency)));
                        }
                        dependencies.push(entry(dependency, span));
                    }
                    depth += usize::from(opens);
                }
                NamespaceEvent::EndElement { .. } => depth -= 1,
                _ => {}
            }
        }
        crate::namespace::check_cancel(cancelled).map_err(|error| crate::Spanned {
            span: reader.diagnostic_span(),
            value: E::Xml(error),
        })?;
        Ok(dependencies)
    }

    /// Bind each direct dependency to one admitted source in declaration order.
    /// Select the allowed sources before calling this method. Releases with the same
    /// identity are ambiguous when supplied together.
    ///
    /// # Errors
    /// Invalid dependency declarations or a missing/ambiguous admitted source.
    pub fn bind_dependencies<'s, 'b>(
        &self,
        sources: &'s [ImportedNsd<'b>],
        max_dependencies: usize,
    ) -> Result<Vec<&'s ImportedNsd<'b>>, NsdDependencyError<'a>> {
        self.bind_dependencies_cancellable(sources, max_dependencies, &mut || false)
    }

    /// Bind direct dependencies with cancellation during parsing, indexing and matching.
    ///
    /// # Errors
    /// The same errors as [Self::bind_dependencies], plus cancellation.
    pub fn bind_dependencies_cancellable<'s, 'b>(
        &self,
        sources: &'s [ImportedNsd<'b>],
        max_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<&'s ImportedNsd<'b>>, NsdDependencyError<'a>> {
        let dependencies = self.dependencies_cancellable(max_dependencies, cancelled)?;
        let candidates = index_dependency_sources(sources, cancelled)?;
        let mut bound = Vec::with_capacity(dependencies.len());
        for dependency in dependencies {
            crate::namespace::check_cancel(cancelled).map_err(NsdDependencyError::Xml)?;
            bound.push(match_dependency(dependency, &candidates)?);
        }
        crate::namespace::check_cancel(cancelled).map_err(NsdDependencyError::Xml)?;
        Ok(bound)
    }

    /// Resolve the complete reachable dependency graph in dependency-first order.
    /// The root is last and shared dependencies occur once. Supply candidate sources
    /// separately from the root. Quotas count reachable documents (including the
    /// root) and dependency declarations (including edges to shared documents).
    ///
    /// # Errors
    /// Invalid declarations, missing or ambiguous sources, cycles or exceeded quotas.
    pub fn dependency_order<'s>(
        &'s self,
        sources: &'s [ImportedNsd<'a>],
        max_documents: usize,
        max_dependencies: usize,
    ) -> Result<Vec<&'s ImportedNsd<'a>>, NsdDependencyError<'a>> {
        self.dependency_order_cancellable(sources, max_documents, max_dependencies, &mut || false)
    }

    /// Resolve dependencies with cancellation during source indexing and graph traversal.
    ///
    /// # Errors
    /// The same errors as [Self::dependency_order], plus cancellation reported as
    /// [NsdDependencyError::Xml] with [NamespaceError::Cancelled].
    pub fn dependency_order_cancellable<'s>(
        &'s self,
        sources: &'s [ImportedNsd<'a>],
        max_documents: usize,
        max_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<&'s ImportedNsd<'a>>, NsdDependencyError<'a>> {
        self.dependency_order_diagnosed(sources, max_documents, max_dependencies, cancelled)
            .map_err(|diagnostic| diagnostic.error)
    }

    /// Resolve reachable dependencies and locate failures in the declaring NSD.
    ///
    /// # Errors
    /// Missing or ambiguous dependencies, cycles and traversal quotas identify
    /// the triggering DependsOn tag. Errors reading declarations retain the
    /// source reader's range. No partial dependency order is published.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn dependency_order_diagnosed<'s>(
        &'s self,
        sources: &'s [ImportedNsd<'a>],
        max_documents: usize,
        max_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<&'s ImportedNsd<'a>>, NsdDependencyDiagnostic<'a>> {
        let mut location = None;
        self.walk_dependency_graph(
            sources,
            max_documents,
            max_dependencies,
            cancelled,
            &mut location,
            |document, _| document,
        )
        .map_err(|error| NsdDependencyDiagnostic { error, location })
    }

    fn dependency_graph<'s, T>(
        &'s self,
        sources: &'s [ImportedNsd<'a>],
        max_documents: usize,
        remaining_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
        mut finish: impl FnMut(&'s ImportedNsd<'a>, Vec<NsdDependency<'a>>) -> T,
    ) -> Result<Vec<T>, NsdDependencyError<'a>> {
        self.walk_dependency_graph(
            sources,
            max_documents,
            remaining_dependencies,
            cancelled,
            &mut None,
            |source, edges| finish(source, edges.into_iter().map(|edge| edge.value).collect()),
        )
    }

    fn walk_dependency_graph<'s, T>(
        &'s self,
        sources: &'s [ImportedNsd<'a>],
        max_documents: usize,
        mut remaining_dependencies: usize,
        cancelled: &mut dyn FnMut() -> bool,
        location: &mut Option<crate::Spanned<NsdSourcePin<'a>>>,
        mut finish: impl FnMut(&'s ImportedNsd<'a>, Vec<crate::Spanned<NsdDependency<'a>>>) -> T,
    ) -> Result<Vec<T>, NsdDependencyError<'a>> {
        use NsdDependencyError as E;

        if max_documents == 0 {
            return Err(E::DocumentLimit);
        }
        let candidates = index_dependency_sources(sources, cancelled)?;
        let mut read_edges =
            |document: &ImportedNsd<'a>,
             cancelled: &mut dyn FnMut() -> bool,
             location: &mut Option<crate::Spanned<NsdSourcePin<'a>>>| {
                let edges = document
                    .dependencies_spanned(remaining_dependencies, cancelled)
                    .map_err(|failure| {
                        *location = Some(crate::Spanned {
                            span: failure.span,
                            value: document.manifest.into(),
                        });
                        match failure.value {
                            error @ (E::InvalidIdentity
                            | E::UnsupportedRelease
                            | E::DuplicateOrSelfReference(_)) => E::InvalidDeclaration {
                                document: document.manifest.into(),
                                error: Box::new(error),
                            },
                            error => error,
                        }
                    })?;
                remaining_dependencies -= edges.len();
                Ok(edges)
            };
        let root = NsdDependency::from(self.manifest);
        let mut active = BTreeSet::from([root]);
        let mut completed = BTreeSet::new();
        let mut order = Vec::new();
        let mut stack = Vec::from([(self, read_edges(self, cancelled, location)?, 0)]);
        while let Some((document, edges, next)) = stack.pop() {
            crate::namespace::check_cancel(cancelled).map_err(E::Xml)?;
            let Some(edge) = edges.get(next) else {
                let identity = NsdDependency::from(document.manifest);
                active.remove(&identity);
                completed.insert(identity);
                order.push(finish(document, edges));
                continue;
            };
            let dependency = edge.value;
            let span = edge.span;
            let mut at_edge = |error| {
                *location = Some(crate::Spanned {
                    span,
                    value: document.manifest.into(),
                });
                error
            };
            stack.push((document, edges, next + 1));
            if active.contains(&dependency) {
                return Err(at_edge(E::Cycle(dependency)));
            }
            if completed.contains(&dependency) {
                continue;
            }
            if active.len() + completed.len() == max_documents {
                return Err(at_edge(E::DocumentLimit));
            }
            let child = match_dependency(dependency, &candidates).map_err(at_edge)?;
            active.insert(dependency);
            stack.push((child, read_edges(child, cancelled, location)?, 0));
        }
        Ok(order)
    }

    /// Load logical-node catalogs for the admitted dependency closure, dependency first.
    /// Same-named declarations in different documents retain their original namespaces.
    ///
    /// # Errors
    /// Dependency resolution, malformed declarations or exceeded shared quotas.
    pub fn dependency_logical_node_catalog(
        &self,
        sources: &[ImportedNsd<'a>],
        limits: NsdNamespaceCatalogLimits,
    ) -> Result<Vec<NsdNamespaceCatalog<'a>>, NsdNamespaceCatalogError<'a>> {
        self.dependency_logical_node_catalog_cancellable(sources, limits, &mut || false)
    }

    /// Extract logical node catalogs with cooperative cancellation across dependency
    /// resolution and declaration parsing. A stopped operation publishes no catalogs.
    ///
    /// # Errors
    /// Dependency resolution, malformed declarations, exceeded quotas or cancellation.
    pub fn dependency_logical_node_catalog_cancellable(
        &self,
        sources: &[ImportedNsd<'a>],
        limits: NsdNamespaceCatalogLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdNamespaceCatalog<'a>>, NsdNamespaceCatalogError<'a>> {
        use NsdNamespaceCatalogError as E;
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        let order = self
            .dependency_graph(
                sources,
                limits.max_documents,
                limits.max_dependencies,
                cancelled,
                |source, dependencies| (source, dependencies),
            )
            .map_err(|error| match error {
                NsdDependencyError::Xml(NamespaceError::Cancelled) => E::Cancelled,
                error => E::Dependency(error),
            })?;
        let mut remaining = limits;
        let mut catalogs = Vec::with_capacity(order.len());
        for (source, dependencies) in order {
            catalogs.push(source.load_logical_node_catalog(
                dependencies,
                &mut remaining,
                cancelled,
            )?);
        }
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        Ok(catalogs)
    }

    fn load_logical_node_catalog(
        &self,
        dependencies: Vec<NsdDependency<'a>>,
        remaining: &mut NsdNamespaceCatalogLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<NsdNamespaceCatalog<'a>, NsdNamespaceCatalogError<'a>> {
        use NsdNamespaceCatalogError as E;
        let manifest = self.manifest();
        let logical_nodes = self
            .scan_logical_nodes(
                remaining.max_classes,
                Some(remaining.max_data_objects),
                cancelled,
            )
            .map_err(|error| match error {
                NsdCatalogError::Xml(NamespaceError::Cancelled) => E::Cancelled,
                error => E::Declaration {
                    namespace: manifest.into(),
                    source: Box::new(manifest.into()),
                    error,
                },
            })?;
        remaining.max_classes -= logical_nodes.len();
        remaining.max_data_objects -= logical_nodes
            .iter()
            .map(|node| node.data_objects.len())
            .sum::<usize>();
        Ok(NsdNamespaceCatalog {
            manifest,
            logical_nodes,
            dependencies,
        })
    }

    /// Extract direct declarations from the NSD's `LNClasses` section in source order.
    /// Base names are retained for later resolution across namespaces.
    ///
    /// # Errors
    /// XML, class count, duplicate name or malformed selected attributes.
    pub fn logical_node_classes(
        &self,
        max_classes: usize,
    ) -> Result<Vec<NsdLogicalNodeClass<'a>>, NsdCatalogError> {
        self.logical_node_classes_cancellable(max_classes, &mut || false)
    }

    /// Extract classes with cancellation during parsing and class projection.
    ///
    /// # Errors
    /// The same errors as [Self::logical_node_classes], plus cancellation.
    pub fn logical_node_classes_cancellable(
        &self,
        max_classes: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdLogicalNodeClass<'a>>, NsdCatalogError> {
        let nodes = self.scan_logical_nodes(max_classes, None, cancelled)?;
        let mut classes = Vec::with_capacity(nodes.len());
        for entry in nodes {
            crate::namespace::check_cancel(cancelled).map_err(NsdCatalogError::Xml)?;
            classes.push(entry.class);
        }
        crate::namespace::check_cancel(cancelled).map_err(NsdCatalogError::Xml)?;
        Ok(classes)
    }

    /// Extract classes and their direct data objects. Both quotas apply to the whole document.
    /// Presence conditions and type references are preserved as declared.
    ///
    /// # Errors
    /// XML, quota, duplicate declarations or malformed selected attributes.
    pub fn logical_node_catalog(
        &self,
        max_classes: usize,
        max_data_objects: usize,
    ) -> Result<Vec<NsdLogicalNodeDeclaration<'a>>, NsdCatalogError> {
        self.logical_node_catalog_cancellable(max_classes, max_data_objects, &mut || false)
    }

    /// Extract classes and direct data objects with cooperative cancellation.
    ///
    /// # Errors
    /// The same errors as [Self::logical_node_catalog], plus cancellation.
    pub fn logical_node_catalog_cancellable(
        &self,
        max_classes: usize,
        max_data_objects: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdLogicalNodeDeclaration<'a>>, NsdCatalogError> {
        let catalog = self.scan_logical_nodes(max_classes, Some(max_data_objects), cancelled)?;
        crate::namespace::check_cancel(cancelled).map_err(NsdCatalogError::Xml)?;
        Ok(catalog)
    }

    fn scan_logical_nodes(
        &self,
        max_classes: usize,
        mut remaining_objects: Option<usize>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdLogicalNodeDeclaration<'a>>, NsdCatalogError> {
        let mut reader =
            NamespaceReader::with_limits(self.bytes, self.limits).map_err(NsdCatalogError::Xml)?;
        let mut depth = 0;
        let mut class_section = None;
        let mut in_class = false;
        let mut names = BTreeSet::new();
        let mut object_names = BTreeSet::new();
        let mut classes = Vec::new();
        while let Some(event) = reader
            .next_event_cancellable(cancelled)
            .map_err(NsdCatalogError::Xml)?
        {
            let opens = matches!(event, NamespaceEvent::StartElement { .. });
            match event {
                NamespaceEvent::StartElement { name, attributes }
                | NamespaceEvent::EmptyElement { name, attributes } => {
                    if name.namespace_uri == Some(NSD_NAMESPACE) {
                        match (depth, name.local_name) {
                            (1, section @ ("LNClasses" | "AbstractLNClasses")) => {
                                class_section = opens.then_some(section == "AbstractLNClasses");
                            }
                            (2, "LNClass" | "AbstractLNClass")
                                if class_section == Some(false)
                                    || (class_section == Some(true)
                                        && name.local_name == "AbstractLNClass") =>
                            {
                                if classes.len() == max_classes {
                                    return Err(NsdCatalogError::ClassLimit);
                                }
                                let class = logical_node_class(
                                    &attributes,
                                    name.local_name == "AbstractLNClass",
                                )?;
                                if !names.insert(class.name) {
                                    return Err(NsdCatalogError::DuplicateClass);
                                }
                                classes.push(NsdLogicalNodeDeclaration {
                                    class,
                                    data_objects: Vec::new(),
                                });
                                in_class = opens;
                                object_names.clear();
                            }
                            (3, "DataObject") if in_class => {
                                if let Some(remaining) = &mut remaining_objects {
                                    *remaining = remaining
                                        .checked_sub(1)
                                        .ok_or(NsdCatalogError::DataObjectLimit)?;
                                    let object = data_object(&attributes)?;
                                    if !object_names.insert(object.name) {
                                        return Err(NsdCatalogError::DuplicateDataObject);
                                    }
                                    classes
                                        .last_mut()
                                        .expect("open class")
                                        .data_objects
                                        .push(object);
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
                        class_section = None;
                    }
                    if depth == 2 {
                        in_class = false;
                    }
                }
                _ => {}
            }
        }
        Ok(classes)
    }
}

type DependencySources<'s, 'b> = BTreeMap<NsdDependency<'b>, Option<&'s ImportedNsd<'b>>>;

fn index_dependency_sources<'d, 's, 'b>(
    sources: &'s [ImportedNsd<'b>],
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<DependencySources<'s, 'b>, NsdDependencyError<'d>> {
    let mut candidates = BTreeMap::new();
    for source in sources {
        crate::namespace::check_cancel(cancelled).map_err(NsdDependencyError::Xml)?;
        candidates
            .entry(NsdDependency::from(source.manifest))
            .and_modify(|candidate| *candidate = None)
            .or_insert(Some(source));
    }
    Ok(candidates)
}

fn match_dependency<'d, 's, 'b>(
    dependency: NsdDependency<'d>,
    candidates: &DependencySources<'s, 'b>,
) -> Result<&'s ImportedNsd<'b>, NsdDependencyError<'d>> {
    match candidates.get(&dependency) {
        Some(Some(source)) => Ok(source),
        Some(None) => Err(NsdDependencyError::Ambiguous(dependency)),
        None => Err(NsdDependencyError::Missing(dependency)),
    }
}

fn attribute<'a>(attributes: &[ExpandedAttribute<'a>], key: &str) -> Option<&'a str> {
    attributes.iter().find_map(|item| {
        (item.name.namespace_uri.is_none() && item.name.local_name == key).then_some(item.value)
    })
}

fn logical_node_class<'a>(
    attributes: &[ExpandedAttribute<'a>],
    is_abstract: bool,
) -> Result<NsdLogicalNodeClass<'a>, NsdCatalogError> {
    let name = required_token(attributes, "name")?;
    let base = token(attributes, "base")?;
    let is_extension = match attribute(attributes, "isExtension") {
        None => None,
        Some("true" | "1") => Some(true),
        Some("false" | "0") => Some(false),
        _ => return Err(NsdCatalogError::InvalidAttribute("isExtension")),
    };
    Ok(NsdLogicalNodeClass {
        name,
        base,
        is_abstract,
        is_extension,
    })
}

fn valid_identity_marker(value: &str) -> bool {
    !value.is_empty() && value.trim() == value
}

fn token<'a>(
    attributes: &[ExpandedAttribute<'a>],
    key: &'static str,
) -> Result<Option<&'a str>, NsdCatalogError> {
    attribute(attributes, key)
        .map(|value| {
            if value.is_empty() || value.contains('&') || value.chars().any(char::is_whitespace) {
                Err(NsdCatalogError::InvalidAttribute(key))
            } else {
                Ok(value)
            }
        })
        .transpose()
}

fn required_token<'a>(
    attributes: &[ExpandedAttribute<'a>],
    key: &'static str,
) -> Result<&'a str, NsdCatalogError> {
    token(attributes, key)?.ok_or(NsdCatalogError::InvalidAttribute(key))
}

// Keep the original argument text for the rule evaluator. Unlike the
// condition identifier, an application rule can take several arguments.
fn presence_args<'a>(
    attributes: &[ExpandedAttribute<'a>],
    condition: &'static str,
    key: &'static str,
) -> Result<Option<&'a str>, NsdCatalogError> {
    let args = attribute(attributes, key);
    if args.is_some() && attribute(attributes, condition).is_none() {
        return Err(NsdCatalogError::InvalidAttribute(key));
    }
    Ok(args)
}

fn data_object<'a>(
    attributes: &[ExpandedAttribute<'a>],
) -> Result<NsdDataObject<'a>, NsdCatalogError> {
    Ok(NsdDataObject {
        name: required_token(attributes, "name")?,
        type_name: required_token(attributes, "type")?,
        underlying_type: token(attributes, "underlyingType")?,
        underlying_kind: token(attributes, "underlyingTypeKind")?,
        presence: token(attributes, "presCond")?,
        presence_args: presence_args(attributes, "presCond", "presCondArgs")?,
        data_set_presence: token(attributes, "dsPresCond")?,
        data_set_presence_args: presence_args(attributes, "dsPresCond", "dsPresCondArgs")?,
    })
}

/// Verify the exact bytes, bounded XML and NSD root, then require schema validation.
/// The caller supplies a reviewed manifest and a validator pinned to the corresponding
/// trusted schema. Source and license fields record the caller's review.
///
/// # Errors
/// Missing metadata, limits, digest/XML/identity mismatch or schema refusal.
pub fn import<'a, E>(
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    limits: XmlLimits,
    validate_schema: impl FnOnce(&[u8]) -> Result<(), E>,
) -> Result<ImportedNsd<'a>, NsdImportError<E>> {
    import_cancellable(bytes, manifest, limits, validate_schema, &mut || false)
}

/// Import an NSD with cooperative cancellation before admission is published.
/// Cancellation is checked during hashing, between XML events and around schema validation.
///
/// # Errors
/// The same import errors as [`import`], plus cancellation.
pub fn import_cancellable<'a, E>(
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    limits: XmlLimits,
    validate_schema: impl FnOnce(&[u8]) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ImportedNsd<'a>, NsdImportError<E>> {
    import_namespace_document_cancellable(
        bytes,
        manifest,
        NamespaceDocumentRoot {
            namespace_uri: NSD_NAMESPACE,
            local_name: "NS",
        },
        limits,
        validate_schema,
        cancelled,
    )?;
    Ok(ImportedNsd {
        bytes,
        manifest,
        limits,
    })
}

/// Admit a reviewed external XML namespace document with the standard root identity
/// attributes `id`, `version`, `revision` and optional `release`. The caller
/// supplies the exact expanded root name and a validator pinned to the reviewed schema.
///
/// # Errors
/// Missing metadata, limits, digest/XML/root identity mismatch or schema refusal.
pub fn import_namespace_document<'a, E>(
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    root: NamespaceDocumentRoot<'a>,
    limits: XmlLimits,
    validate_schema: impl FnOnce(&[u8]) -> Result<(), E>,
) -> Result<ImportedNamespaceDocument<'a>, NsdImportError<E>> {
    import_namespace_document_cancellable(
        bytes,
        manifest,
        root,
        limits,
        validate_schema,
        &mut || false,
    )
}

/// Import a reviewed external namespace document with cooperative cancellation.
/// An individual XML event and the caller's schema validator run to completion.
///
/// # Errors
/// The same import errors as [`import_namespace_document`], plus cancellation.
pub fn import_namespace_document_cancellable<'a, E>(
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    root: NamespaceDocumentRoot<'a>,
    limits: XmlLimits,
    validate_schema: impl FnOnce(&[u8]) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ImportedNamespaceDocument<'a>, NsdImportError<E>> {
    import_namespace_document_profile(
        bytes,
        manifest,
        root,
        limits,
        validate_schema,
        cancelled,
        |attributes| {
            attribute(attributes, "id") == Some(manifest.id)
                && attribute(attributes, "version") == Some(manifest.version)
                && attribute(attributes, "revision") == Some(manifest.revision)
                && attribute(attributes, "release") == manifest.release
        },
    )
}

fn import_namespace_document_profile<'a, E>(
    bytes: &'a [u8],
    manifest: NsdManifest<'a>,
    root: NamespaceDocumentRoot<'a>,
    limits: XmlLimits,
    validate_schema: impl FnOnce(&[u8]) -> Result<(), E>,
    cancelled: &mut dyn FnMut() -> bool,
    root_matches: impl FnOnce(&[ExpandedAttribute<'a>]) -> bool,
) -> Result<ImportedNamespaceDocument<'a>, NsdImportError<E>> {
    let mut root_matches = Some(root_matches);
    let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
        crate::namespace::check_cancel(cancelled).map_err(|_| NsdImportError::Cancelled)
    };
    checkpoint(cancelled)?;
    if [manifest.id, manifest.version, manifest.revision]
        .into_iter()
        .chain(manifest.release)
        .any(|value| !valid_identity_marker(value))
        || [
            manifest.source,
            manifest.license,
            root.namespace_uri,
            root.local_name,
        ]
        .iter()
        .any(|value| value.trim().is_empty())
    {
        return Err(NsdImportError::IncompleteManifest);
    }
    if bytes.len() > limits.max_document_size {
        return Err(NsdImportError::DocumentLimit);
    }
    let mut hash = Sha256::new();
    for chunk in bytes.chunks(64 * 1024) {
        checkpoint(cancelled)?;
        hash.update(chunk);
    }
    let digest: [u8; 32] = hash.finalize().into();
    if digest != manifest.sha256 {
        return Err(NsdImportError::DigestMismatch);
    }
    let mut reader = NamespaceReader::with_limits(bytes, limits).map_err(NsdImportError::Xml)?;
    let mut root_seen = false;
    let mut depth = 0;
    loop {
        let Some(event) =
            reader
                .next_event_cancellable(cancelled)
                .map_err(|error| match error {
                    NamespaceError::Cancelled => NsdImportError::Cancelled,
                    error => NsdImportError::Xml(error),
                })?
        else {
            break;
        };
        let opens = matches!(event, NamespaceEvent::StartElement { .. });
        match event {
            NamespaceEvent::StartElement { name, attributes }
            | NamespaceEvent::EmptyElement { name, attributes } => {
                if depth == 0 {
                    if root_seen
                        || name.local_name != root.local_name
                        || name.namespace_uri != Some(root.namespace_uri)
                    {
                        return Err(NsdImportError::WrongRoot);
                    }
                    root_seen = true;
                    if !root_matches
                        .take()
                        .is_some_and(|matches| matches(&attributes))
                    {
                        return Err(NsdImportError::IdentityMismatch);
                    }
                }
                depth += usize::from(opens);
            }
            NamespaceEvent::EndElement { .. } => depth -= 1,
            NamespaceEvent::Text(text)
                if depth == 0 && !crate::lexical::is_xml_whitespace(text) =>
            {
                return Err(NsdImportError::WrongRoot);
            }
            NamespaceEvent::Cdata(_) if depth == 0 => return Err(NsdImportError::WrongRoot),
            _ => {}
        }
    }
    if !root_seen {
        return Err(NsdImportError::WrongRoot);
    }
    checkpoint(cancelled)?;
    validate_schema(bytes).map_err(NsdImportError::Schema)?;
    checkpoint(cancelled)?;
    Ok(ImportedNamespaceDocument {
        bytes,
        manifest,
        root,
        limits,
        namespace_revision: Some(manifest.revision),
        appns_identity: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "std"))]
    use alloc::string::ToString;
    use alloc::{format, vec};

    const NSD: &[u8] = br#"<n:NS xmlns:n="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><n:Copyright/></n:NS>"#;

    fn manifest(bytes: &[u8]) -> NsdManifest<'static> {
        NsdManifest {
            id: "example",
            version: "2007",
            revision: "B",
            release: None,
            sha256: Sha256::digest(bytes).into(),
            source: "synthetic test fixture",
            license: "test fixture",
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn namespace_model_preserves_editions_and_atomic_diagnostics() {
        use crate::{
            model::DocumentKind,
            version::{CompatibilityPolicy, SclEdition},
        };
        const SERVICE: &[u8] =
            br#"<ServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007"/>"#;
        const APP: &[u8] = br#"<ApplicableServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" version="4"><ServiceNsUsage id="example" version="2007"><AppliesTo id="example" version="2007" revision="B"/></ServiceNsUsage></ApplicableServiceNS>"#;
        let second = core::str::from_utf8(APP)
            .unwrap()
            .replace("version=\"4\"", "version=\"5\"");
        let sources = [
            ProfiledNamespaceSource {
                bytes: NSD,
                manifest: manifest(NSD),
                profile: NamespaceSourceProfile::Namespace(NamespaceDocumentRoot {
                    namespace_uri: NSD_NAMESPACE,
                    local_name: "NS",
                }),
            },
            ProfiledNamespaceSource {
                bytes: SERVICE,
                manifest: manifest(SERVICE),
                profile: NamespaceSourceProfile::Snsd { revision: None },
            },
            ProfiledNamespaceSource {
                bytes: APP,
                manifest: manifest(APP),
                profile: NamespaceSourceProfile::AppNs(AppNsIdentity {
                    version: "4",
                    date: None,
                }),
            },
            ProfiledNamespaceSource {
                bytes: second.as_bytes(),
                manifest: manifest(second.as_bytes()),
                profile: NamespaceSourceProfile::AppNs(AppNsIdentity {
                    version: "5",
                    date: None,
                }),
            },
        ];
        let mut profile = NamespaceModelProfile {
            kind: DocumentKind::Icd,
            editions: CompatibilityPolicy::Exact(SclEdition::Edition2_2),
            validation: Default::default(),
            max_nodes: 10000,
            admission: NamespaceAdmissionLimits {
                max_documents: 4,
                max_total_bytes: 4096,
                xml: Default::default(),
            },
            bindings: AppNsCatalogLimits {
                max_services: 2,
                max_targets: 2,
            },
        };
        let prepare = |xml: &[u8], profile, cancel: &mut dyn FnMut() -> bool| {
            prepare_namespace_model(
                xml,
                &sources,
                profile,
                |_, _| true,
                |_| Ok::<_, ()>(()),
                cancel,
            )
        };
        let current = include_bytes!("../tests/fixtures/v1/ed2_2.icd");
        for (edition, xml) in [
            (
                SclEdition::Edition1,
                include_bytes!("../tests/fixtures/v1/ed1.icd").as_slice(),
            ),
            (
                SclEdition::Edition2_0,
                include_bytes!("../tests/fixtures/v1/ed2_0.icd").as_slice(),
            ),
            (
                SclEdition::Edition2_1,
                include_bytes!("../tests/fixtures/v1/ed2_1.icd").as_slice(),
            ),
            (SclEdition::Edition2_2, current.as_slice()),
        ] {
            profile.editions = CompatibilityPolicy::Exact(edition);
            let prepared = prepare(xml, profile, &mut || false).unwrap();
            assert_eq!(prepared.graph.original(), xml);
            assert_eq!(prepared.documents.len(), 4);
            assert_eq!(
                prepared.documents[1].snsd_identity().unwrap().revision,
                None
            );
        }
        let previous = prepare(current, profile, &mut || false).unwrap();
        let mut limited = profile;
        limited.bindings.max_targets = 1;
        let Err(NamespaceModelError::Binding { index, diagnostic }) =
            prepare(current, limited, &mut || false)
        else {
            panic!("expected binding refusal")
        };
        assert_eq!(index, 3);
        let span = diagnostic.span.unwrap();
        assert!(second.as_bytes()[span.start..span.end].starts_with(b"<AppliesTo"));
        limited = profile;
        limited.validation.max_ieds = 0;
        let standalone = crate::engineering::EngineeringDocument::parse_with_validation_limits(
            current,
            profile.kind,
            profile.editions,
            limited.validation,
            profile.max_nodes,
        )
        .unwrap_err();
        assert!(
            matches!(prepare(current, limited, &mut || false), Err(NamespaceModelError::Engineering(error)) if error == standalone)
        );
        let mut steps = 0;
        prepare(current, profile, &mut || {
            steps += 1;
            false
        })
        .unwrap();
        let mut calls = 0;
        let result = prepare(current, profile, &mut || {
            calls += 1;
            calls == steps
        });
        assert!(
            matches!(&result, Err(NamespaceModelError::Engineering(error)) if error.is_cancelled())
        );
        assert_eq!(previous.graph.original(), current);
        assert_eq!(
            prepare(current, profile, &mut || false)
                .unwrap()
                .documents
                .len(),
            4
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "One SNSD fixture verifies declaration extraction and shared quota boundaries"
    )]
    fn snsd_extracts_service_declarations_with_shared_quotas() {
        let bytes = br#"<ServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" xmlns:x="urn:other" id="example" version="2007">
          <FunctionalConstraints><FunctionalConstraint abbreviation="ZZ"/></FunctionalConstraints>
          <ServiceConstructedAttribute name="LabContainer" typeKindParameterized="1">
            <SubDataAttribute name="parameter" typeKind="undefined" presCond="Local" presCondArgs="a  b"/>
          </ServiceConstructedAttribute>
          <ServiceCDC cdc="LabCdc">
            <x:ServiceDataAttribute name="ignored"/>
            <ServiceDataAttribute name="sample" typeKind="CONSTRUCTED" type="LabContainer" underlyingTypeKind="BASIC" underlyingType="INT16" fc="ZZ" presCond="M"/>
          </ServiceCDC>
        </ServiceNS>"#;
        let doc = import_snsd_cancellable(
            bytes,
            manifest(bytes),
            None,
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
            &mut || false,
        )
        .unwrap();
        let limits = SnsdCatalogLimits {
            max_declarations: 3,
            max_members: 2,
        };
        let mut catalog = doc.snsd_catalog(limits, &mut || false).unwrap();
        let references: Vec<_> = catalog.presence_references().collect();
        assert_eq!(
            references.as_slice(),
            &[
                NsdPresenceReference {
                    name: "M",
                    arguments: None,
                    target: NsdPresenceTarget::Cdc {
                        name: "LabCdc",
                        variant: None,
                        member: "sample"
                    }
                },
                NsdPresenceReference {
                    name: "Local",
                    arguments: Some("a  b"),
                    target: NsdPresenceTarget::ConstructedAttribute {
                        name: "LabContainer",
                        member: "parameter"
                    }
                },
            ]
        );
        let conditions = NsdPresenceIndex::new(["M", "Local"].map(|name| NsdPresenceCondition {
            name,
            description_id: None,
        }))
        .unwrap();
        let mut sparse = SnsdCatalog::default();
        let mut plain = catalog.cdcs[0].attributes[0];
        plain.presence = None;
        sparse.cdcs.push(SnsdCdc {
            cdc: "Plain",
            attributes: vec![plain; 256],
        });
        sparse.constructed_types.push(SnsdConstructedType {
            name: "Later",
            parameterized: None,
            attributes: vec![catalog.constructed_types[0].attributes[0]],
        });
        let empty = NsdPresenceIndex::new([]).unwrap();
        let mut visited = 0;
        assert!(matches!(
            sparse.validate_presence_references(&empty, &mut || {
                visited += 1;
                visited == 128
            }),
            Err(NsdPresenceError::Xml(NamespaceError::Cancelled))
        ));
        assert_eq!(visited, 128);
        assert!(
            matches!(sparse.validate_presence_references(&empty, &mut || false),
            Err(NsdPresenceError::MissingReference(reference)) if reference.name == "Local")
        );
        for parameter_present in [true, false] {
            let result = conditions.evaluate(catalog.presence_references(), |reference, _| {
                Ok::<_, ()>(NsdPresenceObservation {
                    requirement: NsdPresenceRequirement::Required,
                    present: reference.name == "M" || parameter_present,
                })
            });
            if parameter_present {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(NsdPresenceEvaluationError::Violation {reference, ..})
                    if reference == references[1])
                );
            }
        }
        assert_eq!(catalog.functional_constraints, ["ZZ"]);
        assert_eq!(catalog.constructed_types[0].parameterized, Some(true));
        assert_eq!(catalog.constructed_types[0].attributes[0].type_name, None);
        assert_eq!(catalog.cdcs[0].attributes.len(), 1);
        assert_eq!(catalog.cdcs[0].attributes[0].underlying_type, Some("INT16"));
        let cdc = NsdCdc {
            name: "LabCdc",
            variant: None,
            enum_parameterized: false,
            members: Vec::new(),
        };
        let ty = NsdAttributeType {
            name: "INT16",
            kind: NsdAttributeTypeKind::Basic,
        };
        let boolean = NsdAttributeType {
            name: "BOOLEAN",
            kind: NsdAttributeTypeKind::Basic,
        };
        let cdcs = NsdCdcIndex::new([&cdc]).unwrap();
        let types = NsdAttributeTypeIndex::new([&ty, &boolean]).unwrap();
        assert_eq!(
            catalog.validate_references(&cdcs, &types, |_| false, &mut || false),
            Ok(())
        );
        let attribute = catalog.cdcs[0].attributes[0];
        let realized = catalog
            .realize_constructed_attribute(attribute, &types, &mut || false)
            .unwrap();
        assert_eq!(realized.attributes[0].type_name, Some("INT16"));
        assert_eq!(realized.attributes[0].type_kind, Some("BASIC"));
        assert_eq!(realized.attributes[0].presence_args, Some("a  b"));
        assert_eq!(
            catalog.constructed_types[0].attributes[0].type_kind,
            Some("undefined")
        );
        assert_eq!(
            catalog.realize_constructed_attribute(
                SnsdAttribute {
                    underlying_type: None,
                    ..attribute
                },
                &types,
                &mut || false,
            ),
            Err(SnsdReferenceError::UnresolvedParameter {
                owner: "LabContainer",
                member: "parameter"
            })
        );
        catalog.cdcs[0].attributes[0].underlying_kind = Some("ENUMERATED");
        assert!(matches!(
            catalog.validate_references(&cdcs, &types, |_| false, &mut || false),
            Err(SnsdReferenceError::AttributeType {
                owner: "LabCdc",
                member: "sample",
                underlying: true,
                error: NsdTypeReferenceError::CategoryMismatch("INT16"),
            })
        ));
        catalog.cdcs[0].attributes[0].underlying_kind = Some("BASIC");
        catalog.cdcs[0].attributes[0].functional_constraint = Some("ST");
        assert!(matches!(
            catalog.validate_references(&cdcs, &types, |_| false, &mut || false),
            Err(SnsdReferenceError::FunctionalConstraint {
                constraint: "ST",
                ..
            })
        ));
        assert_eq!(
            catalog.validate_references(&cdcs, &types, |fc| fc == "ST", &mut || false),
            Ok(())
        );
        let slot = catalog.constructed_types[0].attributes[0];
        catalog.constructed_types.push(SnsdConstructedType {
            name: "Nested",
            parameterized: Some(true),
            attributes: vec![slot],
        });
        catalog.constructed_types[0].attributes.push(SnsdAttribute {
            name: "child",
            type_name: Some("Nested"),
            underlying_type: Some("BOOLEAN"),
            functional_constraint: None,
            ..attribute
        });
        let tree_limits = SnsdRealizationLimits {
            max_depth: 2,
            max_types: 2,
            max_members: 3,
        };
        let tree = catalog
            .realize_constructed_tree(attribute, &types, tree_limits, &mut || false)
            .unwrap();
        assert_eq!(tree[0].ty.attributes[0].type_name, Some("INT16"));
        assert_eq!(tree[1].parent, Some((0, 1)));
        assert_eq!(tree[1].ty.attributes[0].type_name, Some("BOOLEAN"));
        assert_eq!(
            catalog.realize_constructed_tree(
                attribute,
                &types,
                SnsdRealizationLimits {
                    max_depth: 1,
                    ..tree_limits
                },
                &mut || false,
            ),
            Err(SnsdReferenceError::RealizationLimit)
        );
        assert_eq!(
            catalog.realize_constructed_tree(
                attribute,
                &types,
                SnsdRealizationLimits {
                    max_members: 2,
                    ..tree_limits
                },
                &mut || false,
            ),
            Err(SnsdReferenceError::RealizationLimit)
        );
        let member = &mut catalog.constructed_types[0].attributes[0];
        member.type_kind = Some("CONSTRUCTED");
        member.type_name = Some("LabContainer");
        assert_eq!(
            catalog.validate_references(&cdcs, &types, |fc| fc == "ST", &mut || false),
            Err(SnsdReferenceError::ConstructedCycle("LabContainer"))
        );
        assert_eq!(
            catalog.realize_constructed_attribute(attribute, &types, &mut || false),
            Err(SnsdReferenceError::ConstructedCycle("LabContainer"))
        );
        assert!(matches!(
            doc.snsd_catalog(
                SnsdCatalogLimits {
                    max_members: 1,
                    ..limits
                },
                &mut || false
            ),
            Err(SnsdCatalogError::Limit)
        ));
        assert!(matches!(
            doc.snsd_catalog(limits, &mut || true),
            Err(SnsdCatalogError::Cancelled)
        ));
    }

    #[test]
    #[allow(clippy::format_collect, reason = "Collect formatted text fragments")]
    fn service_catalog_extraction_polls_inside_a_single_wide_element() {
        for appns in [false, true] {
            let extract = |extra: &str, cancelled: &mut dyn FnMut() -> bool| {
                let (root, markers) = if appns {
                    ("ApplicableServiceNS", r#"version="7""#)
                } else {
                    ("ServiceNS", r#"id="example" version="2007""#)
                };
                let xml = alloc::format!(r#"<{root} xmlns="{NSD_NAMESPACE}" {markers} {extra}/>"#);
                let bytes = xml.as_bytes();
                if appns {
                    let doc = import_appns_cancellable(
                        bytes,
                        manifest(bytes),
                        AppNsIdentity {
                            version: "7",
                            date: None,
                        },
                        XmlLimits::default(),
                        |_| Ok::<_, ()>(()),
                        &mut || false,
                    )
                    .unwrap();
                    match doc.appns_catalog(
                        AppNsCatalogLimits {
                            max_services: 0,
                            max_targets: 0,
                        },
                        cancelled,
                    ) {
                        Ok(values) => {
                            assert_eq!(values, [] as [crate::nsd::appns::AppNsUsage<'_>; 0]);
                            true
                        }
                        Err(AppNsCatalogError::Cancelled) => false,
                        Err(error) => panic!("{error:?}"),
                    }
                } else {
                    let doc = import_snsd_cancellable(
                        bytes,
                        manifest(bytes),
                        None,
                        XmlLimits::default(),
                        |_| Ok::<_, ()>(()),
                        &mut || false,
                    )
                    .unwrap();
                    match doc.snsd_catalog(
                        SnsdCatalogLimits {
                            max_declarations: 0,
                            max_members: 0,
                        },
                        cancelled,
                    ) {
                        Ok(values) => {
                            assert_eq!(values.cdcs, [] as [crate::nsd::snsd::SnsdCdc<'_>; 0]);
                            true
                        }
                        Err(SnsdCatalogError::Cancelled) => false,
                        Err(error) => panic!("{error:?}"),
                    }
                }
            };
            let mut baseline = 0;
            assert!(extract("", &mut || {
                baseline += 1;
                false
            }));
            let extra: alloc::string::String =
                (0..16).map(|i| alloc::format!(r#" a{i}="x""#)).collect();
            let mut calls = 0;
            assert!(!extract(&extra, &mut || {
                calls += 1;
                calls > baseline
            }));
            assert!(extract(&extra, &mut || false));
        }
    }

    #[test]
    fn appns_uses_its_own_header_and_preserves_exact_target_releases() {
        let bytes = br#"<ApplicableServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" version="7" date="2025-01-01T00:00:00Z">
          <ServiceNsUsage id="synthetic-service" version="2">
            <AppliesTo id="synthetic-model" version="3" revision="C"/>
            <AppliesTo id="synthetic-model" version="3" revision="C" release="1"/>
          </ServiceNsUsage>
        </ApplicableServiceNS>"#;
        let identity = AppNsIdentity {
            version: "7",
            date: Some("2025-01-01T00:00:00Z"),
        };
        let document = import_appns_cancellable(
            bytes,
            manifest(bytes),
            identity,
            XmlLimits::default(),
            |input| {
                assert_eq!(input, bytes);
                Ok::<_, ()>(())
            },
            &mut || false,
        )
        .unwrap();
        let limits = AppNsCatalogLimits {
            max_services: 1,
            max_targets: 2,
        };
        let catalog = document.appns_catalog(limits, &mut || false).unwrap();
        assert_eq!(catalog[0].service.revision, None);
        assert_eq!(catalog[0].applies_to[0].release, None);
        assert_eq!(catalog[0].applies_to[1].release, Some("1"));
        assert!(matches!(
            document.appns_catalog(
                AppNsCatalogLimits {
                    max_targets: 1,
                    ..limits
                },
                &mut || false,
            ),
            Err(AppNsCatalogError::Limit)
        ));
        assert!(matches!(
            document.appns_catalog(limits, &mut || true),
            Err(AppNsCatalogError::Cancelled)
        ));
        assert!(matches!(
            import_appns_cancellable(
                bytes,
                manifest(bytes),
                AppNsIdentity {
                    date: None,
                    ..identity
                },
                XmlLimits::default(),
                |_| panic!("wrong header must fail before schema validation") as Result<(), ()>,
                &mut || false,
            ),
            Err(NsdImportError::IdentityMismatch)
        ));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "One binding fixture checks release and namespace-role isolation"
    )]
    fn appns_binding_keeps_releases_and_namespace_roles_distinct() {
        let bytes = br#"<ApplicableServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" version="7">
          <ServiceNsUsage id="example" version="2007" revision="B" release="1">
            <AppliesTo id="example" version="2007" revision="B" release="1"/>
            <AppliesTo id="example" version="2007" revision="B"/>
          </ServiceNsUsage>
          <ServiceNsUsage id="example" version="2007" release="1">
            <AppliesTo id="example" version="2007" revision="B"/>
          </ServiceNsUsage>
        </ApplicableServiceNS>"#;
        let appns = import_appns_cancellable(
            bytes,
            manifest(bytes),
            AppNsIdentity {
                version: "7",
                date: None,
            },
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
            &mut || false,
        )
        .unwrap();
        let model_release = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B" release="1">
          <PresenceConditions><PresenceCondition name="Local"/></PresenceConditions><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><CDCs><CDC name="LabCdc"/></CDCs></NS>"#;
        let service_release = br#"<ServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B" release="1">
          <ServiceConstructedAttribute name="Container" typeKindParameterized="true"><SubDataAttribute name="slot" typeKind="undefined" presCond="Local"/></ServiceConstructedAttribute>
          <ServiceCDC cdc="LabCdc"><ServiceDataAttribute name="selected" type="Container" typeKind="CONSTRUCTED" underlyingType="BOOLEAN"/></ServiceCDC></ServiceNS>"#;
        let admit = |bytes: &'static [u8], local_name, release| {
            import_namespace_document(
                bytes,
                NsdManifest {
                    release,
                    ..manifest(bytes)
                },
                NamespaceDocumentRoot {
                    namespace_uri: NSD_NAMESPACE,
                    local_name,
                },
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap()
        };
        let limits = AppNsCatalogLimits {
            max_services: 2,
            max_targets: 3,
        };
        let mut docs = vec![
            admit(NSD, "NS", None),
            admit(model_release, "NS", Some("1")),
        ];
        assert!(matches!(
            appns.bind_appns_catalog(&docs, limits, &mut || false),
            Err(AppNsBindingError::MissingService(AppNsReference {
                release: Some("1"),
                ..
            }))
        ));
        let check_span = |docs: &[ImportedNamespaceDocument<'_>], limits, expected: &[u8]| {
            let failure = appns
                .bind_appns_catalog_diagnosed(docs, limits, &mut || false)
                .unwrap_err();
            let span = failure.span.unwrap();
            assert_eq!(&bytes[span.start..span.end], expected);
        };
        check_span(
            &docs,
            limits,
            br#"<ServiceNsUsage id="example" version="2007" revision="B" release="1">"#,
        );
        check_span(
            &docs,
            AppNsCatalogLimits {
                max_targets: 0,
                ..limits
            },
            br#"<AppliesTo id="example" version="2007" revision="B" release="1"/>"#,
        );
        docs.push(admit(service_release, "ServiceNS", Some("1")));
        assert!(matches!(
            appns.bind_appns_catalog(&docs, limits, &mut || false),
            Err(AppNsBindingError::MissingService(AppNsReference {
                revision: None,
                ..
            }))
        ));
        let unrevisioned = br#"<ServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" release="1"/>"#;
        let review = NsdManifest {
            release: Some("1"),
            ..manifest(unrevisioned)
        };
        assert!(matches!(
            import_snsd_cancellable(
                unrevisioned,
                review,
                Some("B"),
                XmlLimits::default(),
                |_| -> Result<(), ()> { panic!("identity must fail before schema validation") },
                &mut || false,
            ),
            Err(NsdImportError::IdentityMismatch)
        ));
        docs.push(
            import_snsd_cancellable(
                unrevisioned,
                review,
                None,
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
                &mut || false,
            )
            .unwrap(),
        );
        let bound = appns
            .bind_appns_catalog(&docs, limits, &mut || false)
            .unwrap();
        assert_eq!(bound[0].service.bytes(), service_release);
        assert_eq!(bound[0].applies_to[0].bytes(), model_release);
        assert_eq!(bound[0].applies_to[1].bytes(), NSD);
        assert_eq!(bound[1].service.bytes(), unrevisioned);
        let model_limits = NsdCatalogBundleLimits {
            nodes: NsdNamespaceCatalogLimits {
                max_documents: 1,
                max_dependencies: 0,
                max_classes: 0,
                max_data_objects: 0,
            },
            max_cdcs: 1,
            max_cdc_members: 0,
            max_attribute_types: 1,
            max_attribute_members: 0,
            max_presence_conditions: 1,
        };
        let model = bound[0].applies_to[0]
            .as_nsd()
            .unwrap()
            .validated_dependency_catalogs(&[], model_limits, 0, 0)
            .unwrap();
        let service_limits = SnsdCatalogLimits {
            max_declarations: 2,
            max_members: 2,
        };
        let mut checkpoints = 0;
        let checked = bound[0]
            .validate_model_target_with_presence(0, &model, service_limits, |_| false, &mut || {
                checkpoints += 1;
                false
            })
            .unwrap();
        assert_eq!(checked.cdcs[0].cdc, "LabCdc");
        for mut remaining in 1..=checkpoints {
            assert!(matches!(
                bound[0].validate_model_target_with_presence(
                    0,
                    &model,
                    service_limits,
                    |_| false,
                    &mut || {
                        remaining -= 1;
                        remaining == 0
                    }
                ),
                Err(AppNsModelValidationError::Cancelled)
            ));
        }
        let unresolved_bytes = br#"<ServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B" release="1">
            <ServiceCDC cdc="LabCdc"><ServiceDataAttribute name="sample" type="BOOLEAN" presCond="External" presCondArgs="x y"/></ServiceCDC></ServiceNS>"#;
        let unresolved = admit(unresolved_bytes, "ServiceNS", Some("1"));
        let usage = AppNsBoundUsage {
            service: &unresolved,
            applies_to: bound[0].applies_to.clone(),
        };
        assert!(
            usage
                .validate_model_target(0, &model, service_limits, |_| false, &mut || false)
                .is_ok()
        );
        assert!(
            matches!(usage.validate_model_target_with_presence(0, &model, service_limits, |_| false, &mut || false),
            Err(AppNsModelValidationError::ModelPresence(NsdPresenceError::MissingReference(reference)))
            if reference.name == "External" && reference.arguments == Some("x y") &&
               matches!(reference.target, NsdPresenceTarget::Cdc { name:"LabCdc", member:"sample", .. }))
        );
        let request = AppNsRealizationRequest {
            target_index: 0,
            cdc: "LabCdc",
            attribute: "selected",
            catalog_limits: service_limits,
            realization_limits: SnsdRealizationLimits {
                max_depth: 1,
                max_types: 1,
                max_members: 1,
            },
        };
        let realized = bound[0]
            .realize_model_attribute(request, &model, |_| false, &mut || false)
            .unwrap();
        assert_eq!(realized[0].ty.attributes[0].type_name, Some("BOOLEAN"));
        let strict = bound[0]
            .realize_model_attribute_with_presence(request, &model, |_| false, &mut || false)
            .unwrap();
        assert_eq!(strict, realized);
        assert_eq!(strict[0].ty.attributes[0].presence, Some("Local"));
        assert!(matches!(usage.realize_model_attribute_with_presence(
            AppNsRealizationRequest { attribute: "sample", ..request }, &model, |_| false, &mut || false),
            Err(AppNsModelValidationError::ModelPresence(NsdPresenceError::MissingReference(reference)))
                if reference.name == "External"));
        assert!(matches!(
            bound[0].realize_model_attribute(
                AppNsRealizationRequest {
                    attribute: "unknown",
                    ..request
                },
                &model,
                |_| false,
                &mut || false,
            ),
            Err(AppNsModelValidationError::ServiceAttribute { ambiguous: false })
        ));
        assert!(matches!(
            bound[0].validate_model_target(1, &model, service_limits, |_| false, &mut || false),
            Err(AppNsModelValidationError::TargetSource(_))
        ));
        // Same XML identity and declarations, but a different reviewed source digest.
        let mut changed_bytes = model_release.to_vec();
        changed_bytes.extend_from_slice(b"\n");
        let changed = import(
            &changed_bytes,
            NsdManifest {
                release: Some("1"),
                ..manifest(&changed_bytes)
            },
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap()
        .validated_dependency_catalogs(&[], model_limits, 0, 0)
        .unwrap();
        assert!(matches!(
            bound[0].validate_model_target(0, &changed, service_limits, |_| false, &mut || false),
            Err(AppNsModelValidationError::TargetSource(identity)) if identity.id == "example"
        ));
        assert!(matches!(
            bound[0].realize_model_attribute(request, &changed, |_| false, &mut || false),
            Err(AppNsModelValidationError::TargetSource(_))
        ));
        let other = bound[0].applies_to[1]
            .as_nsd()
            .unwrap()
            .validated_dependency_catalogs(&[], model_limits, 0, 0)
            .unwrap();
        assert!(matches!(
            bound[0].validate_model_target(1, &other, service_limits, |_| false, &mut || false),
            Err(AppNsModelValidationError::Reference(
                SnsdReferenceError::Cdc(NsdCdcReferenceError::Missing { name: "LabCdc", .. },)
            ))
        ));
        let removed = docs.remove(1);
        assert!(matches!(
            appns.bind_appns_catalog(&docs, limits, &mut || false),
            Err(AppNsBindingError::MissingTarget(AppNsReference {
                release: Some("1"),
                ..
            }))
        ));
        check_span(
            &docs,
            limits,
            br#"<AppliesTo id="example" version="2007" revision="B" release="1"/>"#,
        );
        docs.push(removed);
        let unrelated = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="unrelated" version="2007" revision="B"/>"#;
        for _ in 0..2 {
            docs.push(
                import_namespace_document(
                    unrelated,
                    NsdManifest {
                        id: "unrelated",
                        ..manifest(unrelated)
                    },
                    NamespaceDocumentRoot {
                        namespace_uri: NSD_NAMESPACE,
                        local_name: "NS",
                    },
                    XmlLimits::default(),
                    |_| Ok::<_, ()>(()),
                )
                .unwrap(),
            );
        }
        assert!(
            appns
                .bind_appns_catalog(&docs, limits, &mut || false)
                .is_ok()
        );
        docs.push(admit(NSD, "NS", None));
        check_span(
            &docs,
            limits,
            br#"<AppliesTo id="example" version="2007" revision="B"/>"#,
        );
        assert!(matches!(
            appns.bind_appns_catalog(&docs, limits, &mut || false),
            Err(AppNsBindingError::AmbiguousTarget(AppNsReference {
                release: None,
                ..
            }))
        ));
    }

    #[test]
    fn nested_cdc_uses_transitive_enum_and_scl_lexical_rules() {
        let root=br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><DependsOn id="objects" version="2007" revision="B"/><CDCs><CDC name="SPS"><SubDataObject name="part" type="INS"/></CDC></CDCs></NS>"#;
        let objects=br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="objects" version="2007" revision="B"><DependsOn id="states" version="2007" revision="B"/><CDCs><CDC name="INS"><DataAttribute name="state" type="StateKind" typeKind="ENUMERATED" fc="ST"/></CDC></CDCs></NS>"#;
        let states=br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="states" version="2007" revision="B"><Enumerations><Enumeration name="StateKind"><Literal name="ready" literalVal="-1"/></Enumeration></Enumerations></NS>"#;
        let load = |bytes: &'static [u8], id| {
            import(
                bytes,
                NsdManifest {
                    id,
                    ..manifest(bytes)
                },
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap()
        };
        let root = load(root, "example");
        let bundle = root
            .validated_dependency_catalogs(
                &[load(objects, "objects"), load(states, "states")],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 3,
                        max_dependencies: 2,
                        max_classes: 0,
                        max_data_objects: 0,
                    },
                    max_cdcs: 2,
                    max_cdc_members: 2,
                    max_attribute_types: 1,
                    max_attribute_members: 1,
                    max_presence_conditions: 0,
                },
                0,
                0,
            )
            .unwrap();
        let source=include_str!("../tests/fixtures/v1/ed2_1.cid").replace(r#"<DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"><Val>false</Val></DA>"#,r#"<SDO name="part" type="inner"/>"#).replace("</DataTypeTemplates>",r#"<DOType id="inner" cdc="INS"><DA name="state" bType="Enum" type="State" fc="ST"><Val>ready</Val></DA></DOType><EnumType id="State"><EnumVal ord="-1">ready</EnumVal></EnumType></DataTypeTemplates>"#);
        let mut model = crate::type_model::generate(
            source.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let check = |model: &crate::type_model::TypeModel| {
            bundle
                .validate_scl_data_object_tree_presence(
                    root.manifest().into(),
                    model,
                    "sps",
                    None,
                    Default::default(),
                    None,
                    &mut || false,
                )
                .map_err(|e| e.to_string())
        };
        model.enum_types[0].values[0].value = " \tready\r\n".into();
        let set_value = |model: &mut crate::type_model::TypeModel, text: &str| {
            let crate::type_model::DataObjectMember::Attribute(attr) =
                &mut model.data_object_types[1].members[0]
            else {
                panic!("expected enum")
            };
            attr.initial_values[0].lexical = text.into();
        };
        set_value(&mut model, "\n ready\t");
        assert_eq!(check(&model), Ok(()));
        set_value(&mut model, "ready\u{a0}");
        assert!(check(&model).is_err());
        set_value(&mut model, "ready");
        model.enum_types[0].values[0].ordinal = 1;
        assert!(check(&model).is_err());
    }

    #[test]
    fn service_rules_reach_nested_cdc_and_constructed_members() {
        use NsdPresenceRequirement::{Optional, Required};
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <CDCs><CDC name="SPS"><SubDataObject name="part" type="INS" presCond="M"/></CDC>
        <CDC name="INS"><DataAttribute name="detail" type="Details" typeKind="CONSTRUCTED" fc="ST" presCond="Feature"/></CDC></CDCs>
        <ConstructedAttributes><ConstructedAttribute name="Details"><SubDataAttribute name="flag" type="BOOLEAN" presCond="Feature"/></ConstructedAttribute></ConstructedAttributes>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions><PresenceCondition name="M"/><PresenceCondition name="Feature"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 0,
                        max_data_objects: 0,
                    },
                    max_cdcs: 2,
                    max_cdc_members: 2,
                    max_attribute_types: 2,
                    max_attribute_members: 1,
                    max_presence_conditions: 2,
                },
                0,
                0,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid").replace(r#"<DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"><Val>false</Val></DA>"#, r#"<SDO name="part" type="inner"/>"#)
            .replace("</DataTypeTemplates>", r#"<DOType id="inner" cdc="INS"><DA name="detail" bType="Struct" type="fields" fc="ST"/></DOType><DAType id="fields"/></DataTypeTemplates>"#);
        let model = crate::type_model::generate(
            source.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let check = |flag| {
            bundle.validate_scl_data_object_tree_presence_with_services(
                doc.manifest().into(),
                &model,
                "sps",
                None,
                Default::default(),
                None,
                &|member| match member {
                    NsdCdcServiceMember::Object("INS", m) if m.name == "detail" => Some(Required),
                    NsdCdcServiceMember::Subattribute("Details", m) if m.name == "flag" => flag,
                    other => panic!("unexpected service request {other:?}"),
                },
                &mut || false,
            )
        };
        assert_eq!(check(Some(Optional)), Ok(()));
        for flag in [Some(Required), None] {
            assert!(
                matches!(check(flag), Err(NsdSclCdcError::SubattributePresence {
                member: "flag", condition: "Feature", observation, ..
            }) if observation.map(|o| o.requirement) == flag)
            );
        }
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn pinned_dependency_release_supplies_the_selected_cdc_variants() {
        let root = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><DependsOn id="model" version="2007" revision="B"/><LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/></LNClass></LNClasses></NS>"#;
        let dep = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="model" version="2007" revision="B" release="2"><CDCs><CDC name="SPS" variant="Measured"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC><CDC name="SPS" variant="Empty"/></CDCs><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes></NS>"#;
        let previous = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="model" version="2007" revision="B" release="1"><CDCs><CDC name="SPS" variant="Empty"/></CDCs></NS>"#;
        let load = |bytes: &'static [u8], id, release| {
            import(
                bytes,
                NsdManifest {
                    id,
                    release,
                    ..manifest(bytes)
                },
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap()
        };
        let root = load(root, "example", None);
        let mut sources = [
            load(previous, "model", Some("1")),
            load(dep, "model", Some("2")),
        ];
        let old = NsdSourcePin::from(sources[0].manifest());
        let pin = NsdSourcePin::from(sources[1].manifest());
        let limits = NsdCatalogBundleLimits {
            nodes: NsdNamespaceCatalogLimits {
                max_documents: 2,
                max_dependencies: 1,
                max_classes: 1,
                max_data_objects: 1,
            },
            max_cdcs: 2,
            max_cdc_members: 1,
            max_attribute_types: 1,
            max_attribute_members: 0,
            max_presence_conditions: 0,
        };
        let model = crate::type_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let prepare = |sources: &[ImportedNsd<'static>], pin| {
            root.validated_dependency_catalogs_for_variants_with_pins(
                sources,
                &[pin],
                limits,
                1,
                1,
                &mut || false,
            )
        };
        let check = |bundle: &ValidatedNsdCatalogs<'static>| {
            bundle.validate_scl_logical_node_tree_with_variants(
                root.manifest().into(),
                &model,
                "ln0",
                None,
                Default::default(),
                &|_| Some("Measured"),
                &mut || false,
            )
        };
        assert_eq!(check(&prepare(&sources, pin).unwrap()), Ok(()));
        sources.reverse();
        assert_eq!(check(&prepare(&sources, pin).unwrap()), Ok(()));
        assert!(
            matches!(check(&prepare(&sources,old).unwrap()),Err(NsdSclTypeError::ObjectTree {error,..}) if matches!(*error,NsdSclCdcError::Cdc(NsdCdcReferenceError::Missing {variant:Some("Measured"),..})))
        );
        let wrong = NsdSourcePin {
            sha256: [0; 32],
            ..pin
        };
        assert!(
            matches!(prepare(&sources,wrong),Err(NsdCatalogPreparationError::PinSource{pin:rejected,ambiguous:false}) if rejected==wrong)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn nsd_source_pins_select_reviewed_release_independent_of_order() {
        let root = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <DependsOn id="model" version="2007" revision="B"/></NS>"#;
        let v1 = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="model" version="2007" revision="B" release="1"/>"#;
        let v2 = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="model" version="2007" revision="B" release="2"/>"#;
        let document = import(root, manifest(root), XmlLimits::default(), |_| {
            Ok::<_, ()>(())
        })
        .unwrap();
        let source = |bytes: &'static [u8], release| {
            import(
                bytes,
                NsdManifest {
                    id: "model",
                    release: Some(release),
                    ..manifest(bytes)
                },
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap()
        };
        let first = source(v1, "1");
        let pin = NsdSourcePin::from(first.manifest());
        let mut sources = [source(v2, "2"), first];
        let limits = NsdCatalogBundleLimits {
            nodes: NsdNamespaceCatalogLimits {
                max_documents: 2,
                max_dependencies: 1,
                max_classes: 0,
                max_data_objects: 0,
            },
            max_cdcs: 0,
            max_cdc_members: 0,
            max_attribute_types: 0,
            max_attribute_members: 0,
            max_presence_conditions: 0,
        };
        let prepare = |sources: &[ImportedNsd<'static>], pins: &[NsdSourcePin<'static>]| {
            document.validated_dependency_catalogs_with_pins(
                sources,
                pins,
                limits,
                0,
                0,
                &mut || false,
            )
        };
        assert!(matches!(
            prepare(&sources, &[]),
            Err(NsdCatalogPreparationError::Extraction(_))
        ));
        assert_eq!(
            prepare(&sources, &[pin]).unwrap().documents()[0]
                .namespace
                .manifest
                .release,
            Some("1")
        );
        let root_pin = NsdSourcePin::from(document.manifest());
        let both = prepare(&sources, &[root_pin, pin]).unwrap();
        assert_eq!(
            both.documents().last().unwrap().namespace.manifest.sha256,
            root_pin.sha256
        );
        let alternate_root = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B" release="2"/>"#;
        let alternate = import(
            alternate_root,
            NsdManifest {
                release: Some("2"),
                ..manifest(alternate_root)
            },
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let alternate_pin = NsdSourcePin::from(alternate.manifest());
        let mut with_alternate = vec![source(v1, "1"), alternate];
        assert!(
            matches!(prepare(&with_alternate, &[alternate_pin,pin]), Err(NsdCatalogPreparationError::PinSource { pin: refused, ambiguous:false }) if refused == alternate_pin)
        );
        assert!(prepare(&with_alternate, &[root_pin, pin]).is_ok());
        with_alternate.push(
            import(root, manifest(root), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap(),
        );
        assert!(
            matches!(prepare(&with_alternate, &[root_pin,pin]), Err(NsdCatalogPreparationError::PinSource { pin: refused, ambiguous:true }) if refused == root_pin)
        );
        sources.reverse();
        assert_eq!(
            prepare(&sources, &[pin]).unwrap().documents()[0]
                .namespace
                .manifest
                .sha256,
            pin.sha256
        );
        assert!(matches!(
            prepare(
                &sources,
                &[NsdSourcePin {
                    release: Some("2"),
                    ..pin
                }]
            ),
            Err(NsdCatalogPreparationError::PinSource {
                ambiguous: false,
                ..
            })
        ));
        assert!(matches!(
            prepare(&sources, &[pin, pin]),
            Err(NsdCatalogPreparationError::DuplicatePin(_))
        ));
    }

    #[test]
    fn profiled_service_sources_share_identity_across_import_entry_points() {
        let revisioned = br#"<ServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"/>"#;
        let unrevisioned =
            br#"<ServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007"/>"#;
        let generic = ProfiledNamespaceSource {
            bytes: revisioned,
            manifest: manifest(revisioned),
            profile: NamespaceSourceProfile::Namespace(NamespaceDocumentRoot {
                namespace_uri: NSD_NAMESPACE,
                local_name: "ServiceNS",
            }),
        };
        let specialized = ProfiledNamespaceSource {
            profile: NamespaceSourceProfile::Snsd {
                revision: Some("B"),
            },
            ..generic
        };
        let absent = ProfiledNamespaceSource {
            bytes: unrevisioned,
            manifest: manifest(unrevisioned),
            profile: NamespaceSourceProfile::Snsd { revision: None },
        };
        let limits = NamespaceAdmissionLimits {
            max_documents: 2,
            max_total_bytes: 2 * revisioned.len(),
            xml: XmlLimits::default(),
        };
        for revisioned in [generic, specialized] {
            let documents = import_profiled_namespace_sources(
                &[revisioned, absent],
                limits,
                |_, _| true,
                |_| Ok::<_, ()>(()),
                &mut || false,
            )
            .unwrap();
            assert_eq!(documents[0].snsd_identity().unwrap().revision, Some("B"));
            assert_eq!(documents[1].snsd_identity().unwrap().revision, None);
        }
        assert!(matches!(
            import_profiled_namespace_sources(
                &[generic, specialized],
                limits,
                |_, _| true,
                |_| -> Result<(), ()> { panic!("duplicate must fail before validation") },
                &mut || false,
            ),
            Err(NamespaceAdmissionError::Duplicate {
                first: 0,
                second: 1
            })
        ));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "One mixed fixture exercises admission, binding and atomic cancellation"
    )]
    fn profiled_collection_admits_and_binds_mixed_namespace_documents() {
        let service =
            br#"<ServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007"/>"#;
        let app = br#"<ApplicableServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" version="4">
          <ServiceNsUsage id="example" version="2007"><AppliesTo id="example" version="2007" revision="B"/></ServiceNsUsage>
        </ApplicableServiceNS>"#;
        let mut sources = [
            ProfiledNamespaceSource {
                bytes: NSD,
                manifest: manifest(NSD),
                profile: NamespaceSourceProfile::Namespace(NamespaceDocumentRoot {
                    namespace_uri: NSD_NAMESPACE,
                    local_name: "NS",
                }),
            },
            ProfiledNamespaceSource {
                bytes: service,
                manifest: manifest(service),
                profile: NamespaceSourceProfile::Snsd { revision: None },
            },
            ProfiledNamespaceSource {
                bytes: app,
                manifest: manifest(app),
                profile: NamespaceSourceProfile::AppNs(AppNsIdentity {
                    version: "4",
                    date: None,
                }),
            },
        ];
        let limits = NamespaceAdmissionLimits {
            max_documents: 3,
            max_total_bytes: NSD.len() + service.len() + app.len(),
            xml: XmlLimits::default(),
        };
        let documents = import_profiled_namespace_sources(
            &sources,
            limits,
            |_, _| true,
            |_| Ok::<_, ()>(()),
            &mut || false,
        )
        .unwrap();
        let usages = documents[2]
            .bind_appns_catalog(
                &documents,
                AppNsCatalogLimits {
                    max_services: 1,
                    max_targets: 1,
                },
                &mut || false,
            )
            .unwrap();
        assert!(documents[0].appns_identity().is_none());
        assert!(documents[1].appns_identity().is_none());
        let header = documents[2].appns_identity().unwrap();
        assert_eq!((header.version, header.date), ("4", None));
        assert_eq!(usages[0].service.bytes(), service);
        assert_eq!(usages[0].applies_to[0].bytes(), NSD);
        let mut duplicate_app = sources[2];
        duplicate_app.manifest.id = "another review label";
        let dated = br#"<ApplicableServiceNS xmlns="http://www.iec.ch/61850/2016/NSD" version="4" date="2025-01-01T00:00:00Z"/>"#;
        let dated_app = ProfiledNamespaceSource {
            bytes: dated,
            manifest: manifest(dated),
            profile: NamespaceSourceProfile::AppNs(AppNsIdentity {
                version: "4",
                date: Some("2025-01-01T00:00:00Z"),
            }),
        };
        let paired = import_profiled_namespace_sources(
            &[sources[2], dated_app],
            NamespaceAdmissionLimits {
                max_total_bytes: app.len() + dated.len(),
                ..limits
            },
            |_, _| true,
            |_| Ok::<_, ()>(()),
            &mut || false,
        )
        .unwrap();
        assert_eq!(paired[0].appns_identity().unwrap().date, None);
        assert_eq!(
            paired[1].appns_identity().unwrap().date,
            Some("2025-01-01T00:00:00Z")
        );
        assert!(matches!(
            import_profiled_namespace_sources(
                &[sources[2], duplicate_app],
                NamespaceAdmissionLimits {
                    max_total_bytes: app.len() * 2,
                    ..limits
                },
                |_, _| true,
                |_| -> Result<(), ()> { panic!("duplicate must fail before validation") },
                &mut || false,
            ),
            Err(NamespaceAdmissionError::Duplicate {
                first: 0,
                second: 1
            })
        ));
        for stop_after in 1..=sources.len() {
            let validated = core::cell::Cell::new(0);
            let result = import_profiled_namespace_sources(
                &sources,
                limits,
                |_, _| true,
                |source| {
                    let index = validated.get();
                    assert_eq!(source.bytes, sources[index].bytes);
                    validated.set(index + 1);
                    Ok::<_, ()>(())
                },
                &mut || validated.get() == stop_after,
            );
            assert!(matches!(result, Err(NamespaceAdmissionError::Cancelled)));
            assert_eq!(validated.get(), stop_after);
        }
        sources[2].profile = NamespaceSourceProfile::AppNs(AppNsIdentity {
            version: "5",
            date: None,
        });
        assert!(matches!(
            import_profiled_namespace_sources(
                &sources,
                limits,
                |_, _| true,
                |_| Ok::<_, ()>(()),
                &mut || false,
            ),
            Err(NamespaceAdmissionError::Import {
                index: 2,
                error: NsdImportError::IdentityMismatch
            })
        ));
    }

    #[test]
    fn namespace_collection_checks_quotas_provenance_and_profile_before_publication() {
        let external =
            br#"<Profile xmlns="urn:example" id="example" version="2007" revision="B"/>"#;
        let sources = [
            NamespaceSource {
                bytes: NSD,
                manifest: manifest(NSD),
                root: NamespaceDocumentRoot {
                    namespace_uri: NSD_NAMESPACE,
                    local_name: "NS",
                },
            },
            NamespaceSource {
                bytes: external,
                manifest: manifest(external),
                root: NamespaceDocumentRoot {
                    namespace_uri: "urn:example",
                    local_name: "Profile",
                },
            },
        ];
        let limits = NamespaceAdmissionLimits {
            max_documents: 2,
            max_total_bytes: NSD.len() + external.len(),
            xml: XmlLimits::default(),
        };
        let admitted = import_namespace_sources(
            &sources,
            limits,
            |_, _| true,
            |_| Ok::<_, ()>(()),
            &mut || false,
        )
        .unwrap();
        assert_eq!(admitted[0].as_nsd().unwrap().bytes, NSD);
        assert_eq!(admitted[1].bytes(), external);
        assert!(admitted[1].as_nsd().is_none());
        assert!(matches!(
            import_namespace_sources(
                &[sources[0], sources[0]],
                NamespaceAdmissionLimits {
                    max_total_bytes: usize::MAX,
                    ..limits
                },
                |_, _| panic!("duplicate must fail in preflight"),
                |_| Ok::<_, ()>(()),
                &mut || false,
            ),
            Err(NamespaceAdmissionError::Duplicate {
                first: 0,
                second: 1
            })
        ));
        assert!(matches!(
            import_namespace_sources(
                &sources,
                NamespaceAdmissionLimits {
                    max_total_bytes: limits.max_total_bytes - 1,
                    ..limits
                },
                |_, _| panic!("quota must fail in preflight"),
                |_| Ok::<_, ()>(()),
                &mut || false,
            ),
            Err(NamespaceAdmissionError::ByteLimit)
        ));
        assert!(matches!(
            import_namespace_sources(
                &sources,
                limits,
                |_, root| root.local_name == "NS",
                |_| Ok::<_, ()>(()),
                &mut || false,
            ),
            Err(NamespaceAdmissionError::Provenance(1))
        ));
        assert!(matches!(
            import_namespace_sources(
                &sources,
                limits,
                |_, _| true,
                |source| if source.bytes == NSD {
                    Ok(())
                } else {
                    Err("schema")
                },
                &mut || false,
            ),
            Err(NamespaceAdmissionError::Import {
                index: 1,
                error: NsdImportError::Schema("schema")
            })
        ));
    }

    #[test]
    fn external_namespace_admission_requires_the_reviewed_expanded_root() {
        let bytes = br#"<x:ExampleProfile xmlns:x="urn:synthetic-profile" id="example" version="2007" revision="B"/>"#;
        let root = NamespaceDocumentRoot {
            namespace_uri: "urn:synthetic-profile",
            local_name: "ExampleProfile",
        };
        let reviewed = manifest(bytes);
        let admitted =
            import_namespace_document(bytes, reviewed, root, XmlLimits::default(), |source| {
                assert_eq!(source, bytes);
                Ok::<_, ()>(())
            })
            .unwrap();
        assert_eq!(admitted.root(), root);
        assert_eq!(admitted.manifest(), reviewed);
        assert_eq!(admitted.bytes(), bytes);
        let unexpected =
            |_: &[u8]| -> Result<(), ()> { panic!("schema must not run for a foreign root") };
        assert!(matches!(
            import_namespace_document(
                bytes,
                reviewed,
                NamespaceDocumentRoot {
                    namespace_uri: "urn:wrong",
                    ..root
                },
                XmlLimits::default(),
                unexpected
            ),
            Err(NsdImportError::WrongRoot)
        ));
        assert!(matches!(
            import(bytes, reviewed, XmlLimits::default(), unexpected),
            Err(NsdImportError::WrongRoot)
        ));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the related namespace fixtures and their acceptance matrix together"
    )]
    fn presence_catalog_checks_references_across_declaration_kinds() {
        type Extract = fn(&ImportedNsd<'_>, &mut dyn FnMut() -> bool) -> bool;
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <PresenceConditions><PresenceCondition name="M" descID="Example namespace:M"/><PresenceCondition name="O"/></PresenceConditions>
          <LNClasses><LNClass name="TSTA"><DataObject name="State" type="SPS" presCond="M" dsPresCond="O"/></LNClass></LNClasses>
          <CDCs><CDC name="SPS" variant="Example"><DataAttribute name="value" type="BOOLEAN" presCond="O" presCondArgs="example"/></CDC></CDCs>
          <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes>
          <ConstructedAttributes><ConstructedAttribute name="Shape"><SubDataAttribute name="value" type="BOOLEAN" presCond="M"/></ConstructedAttribute></ConstructedAttributes>
        </NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert!(matches!(
            doc.presence_conditions(1),
            Err(NsdPresenceError::Limit)
        ));
        let conditions = doc.presence_conditions(2).unwrap();
        assert!(matches!(
            NsdPresenceIndex::new([conditions[0]; 2]),
            Err(NsdPresenceError::Duplicate("M"))
        ));
        let index = NsdPresenceIndex::new(conditions.iter().copied()).unwrap();
        assert_eq!(
            index.resolve("M").unwrap().description_id,
            Some("Example namespace:M")
        );
        let mut nodes = doc.logical_node_catalog(1, 1).unwrap();
        let cdcs = doc.cdc_catalog(1, 1).unwrap();
        let types = doc.attribute_type_catalog(2, 1).unwrap();
        let extractors: [Extract; 3] = [
            |doc, cancelled| match doc.cdc_catalog_cancellable(1, 1, cancelled) {
                Ok(catalog) => {
                    assert_eq!(catalog.len(), 1);
                    false
                }
                Err(NsdCatalogError::Xml(NamespaceError::Cancelled)) => true,
                Err(error) => panic!("{error:?}"),
            },
            |doc, cancelled| match doc.attribute_type_catalog_cancellable(2, 1, cancelled) {
                Ok(catalog) => {
                    assert_eq!(catalog.len(), 2);
                    false
                }
                Err(NsdCatalogError::Xml(NamespaceError::Cancelled)) => true,
                Err(error) => panic!("{error:?}"),
            },
            |doc, cancelled| match doc.presence_conditions_cancellable(2, cancelled) {
                Ok(catalog) => {
                    assert_eq!(catalog.len(), 2);
                    false
                }
                Err(NsdPresenceError::Xml(NamespaceError::Cancelled)) => true,
                Err(error) => panic!("{error:?}"),
            },
        ];
        for extract in extractors {
            let mut checkpoints = 0;
            assert!(!extract(&doc, &mut || {
                checkpoints += 1;
                false
            }));
            assert!(checkpoints > 1);
            for mut remaining in 1..=checkpoints {
                assert!(extract(&doc, &mut || {
                    remaining -= 1;
                    remaining == 0
                }));
            }
        }
        let references: Vec<_> = presence_references(&nodes, &cdcs, &types).collect();
        assert_eq!(references.len(), 4);
        let empty_types: Vec<_> = (0..128)
            .map(|_| NsdAttributeType {
                name: "plain",
                kind: NsdAttributeTypeKind::Basic,
            })
            .collect();
        let mut visits = 0;
        assert!(matches!(
            index.validate_references_cancellable(&[], &[], &empty_types, &mut || {
                visits += 1;
                visits == 64
            }),
            Err(NsdPresenceError::Xml(NamespaceError::Cancelled))
        ));
        assert_eq!(visits, 64);
        assert!(matches!(
            index.validate_references_cancellable(&[], &[], &[], &mut || true),
            Err(NsdPresenceError::Xml(NamespaceError::Cancelled))
        ));
        let source = core::str::from_utf8(xml)
            .unwrap()
            .replace(
                r#"dsPresCond="O""#,
                r#"presCondArgs="first  second" dsPresCond="O" dsPresCondArgs="a b""#,
            )
            .replace(r#"presCondArgs="example""#, r#"presCondArgs="a b c""#)
            .replace(
                r#"presCond="M"/></ConstructedAttribute>"#,
                r#"presCond="M" presCondArgs="x y"/></ConstructedAttribute>"#,
            );
        let bytes = source.as_bytes();
        let multi = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
            Ok::<_, ()>(())
        })
        .unwrap();
        let args: Vec<_> = presence_references(
            &multi.logical_node_catalog(1, 1).unwrap(),
            &multi.cdc_catalog(1, 1).unwrap(),
            &multi.attribute_type_catalog(2, 1).unwrap(),
        )
        .map(|reference| reference.arguments)
        .collect();
        assert_eq!(
            args,
            [
                Some("first  second"),
                Some("a b"),
                Some("a b c"),
                Some("x y")
            ]
        );
        for (remove, location, key) in [
            ("presCond=\"M\" presCondArgs=\"first", "LN", "presCondArgs"),
            ("dsPresCond=\"O\" dsPresCondArgs=", "LN", "dsPresCondArgs"),
            ("presCond=\"O\" presCondArgs=\"a", "CDC", "presCondArgs"),
            ("presCond=\"M\" presCondArgs=\"x", "BDA", "presCondArgs"),
        ] {
            let broken = source.replace(remove, remove.split_once(' ').unwrap().1);
            let bytes = broken.as_bytes();
            let broken = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            let error = match location {
                "LN" => broken.logical_node_catalog(1, 1).unwrap_err(),
                "CDC" => broken.cdc_catalog(1, 1).unwrap_err(),
                _ => broken.attribute_type_catalog(2, 1).unwrap_err(),
            };
            assert!(matches!(error, NsdCatalogError::InvalidAttribute(name) if name == key));
        }
        assert_eq!(references[0].name, "M");
        assert_eq!(
            references[1].target,
            NsdPresenceTarget::LogicalNode {
                class: "TSTA",
                object: "State",
                data_set: true,
            },
        );
        assert_eq!(
            references[2],
            NsdPresenceReference {
                name: "O",
                arguments: Some("example"),
                target: NsdPresenceTarget::Cdc {
                    name: "SPS",
                    variant: Some("Example"),
                    member: "value",
                },
            },
        );
        assert_eq!(
            references[3].target,
            NsdPresenceTarget::ConstructedAttribute {
                name: "Shape",
                member: "value",
            },
        );
        check_presence_evaluation(&index, &references);
        index.validate_references(&nodes, &cdcs, &types).unwrap();
        validate_catalogs(&nodes, &cdcs, &types, &conditions).unwrap();
        let mut checkpoints = 0;
        validate_catalogs_cancellable(&nodes, &cdcs, &types, &conditions, &mut || {
            checkpoints += 1;
            false
        })
        .unwrap();
        assert!(checkpoints > 1);
        for mut remaining in 1..=checkpoints {
            let error =
                validate_catalogs_cancellable(&nodes, &cdcs, &types, &conditions, &mut || {
                    remaining -= 1;
                    remaining == 0
                })
                .unwrap_err();
            assert!(error.is_cancelled(), "{error:?}");
        }
        assert!(matches!(
            validate_catalogs(&nodes, &[], &types, &conditions),
            Err(NsdCatalogValidationError::LogicalNodeObject {
                class: "TSTA",
                object: "State",
                error: NsdCdcReferenceError::Missing { name: "SPS", .. },
            })
        ));
        assert!(matches!(
            validate_catalogs(&nodes, &cdcs, &[], &conditions),
            Err(NsdCatalogValidationError::AttributeType(
                NsdTypeReferenceError::Member(error)
            )) if error.owner == (NsdTypeMemberOwner::Cdc { name: "SPS", variant: Some("Example") })
                && error.member == "value" && error.cause == NsdTypeReferenceError::MissingType("BOOLEAN")
        ));
        nodes[0].data_objects[0].data_set_presence = Some("Unknown");
        let missing = NsdPresenceReference {
            name: "Unknown",
            arguments: None,
            target: NsdPresenceTarget::LogicalNode {
                class: "TSTA",
                object: "State",
                data_set: true,
            },
        };
        assert!(matches!(
            validate_catalogs(&nodes, &cdcs, &types, &conditions),
            Err(NsdCatalogValidationError::Presence(
                NsdPresenceError::MissingReference(reference)
            )) if *reference == missing
        ));
        assert!(matches!(
            index.validate_references(&nodes, &cdcs, &types),
            Err(NsdPresenceError::MissingReference(reference)) if *reference == missing
        ));
        assert!(matches!(
            index.resolve("Unknown"),
            Err(NsdPresenceError::Missing("Unknown"))
        ));
    }

    fn check_presence_evaluation(
        index: &NsdPresenceIndex<'_>,
        references: &[NsdPresenceReference<'_>],
    ) {
        use NsdPresenceRequirement::{Forbidden, Optional, Required};
        let rule = |reference: NsdPresenceReference<'_>, condition: NsdPresenceCondition<'_>| {
            let observation = match (condition.name, reference.arguments) {
                ("M", None) => NsdPresenceObservation {
                    requirement: Required,
                    present: true,
                },
                ("O", None) => NsdPresenceObservation {
                    requirement: Optional,
                    present: false,
                },
                ("O", Some("example")) => NsdPresenceObservation {
                    requirement: Forbidden,
                    present: false,
                },
                _ => return Err("unsupported condition"),
            };
            Ok(observation)
        };
        index.evaluate(references.iter().copied(), rule).unwrap();
        for (reference, requirement, present) in [
            (references[0], Required, false),
            (references[2], Forbidden, true),
        ] {
            assert!(matches!(
                index.evaluate([reference], |_, _| Ok::<_, ()>(NsdPresenceObservation { requirement, present })),
                Err(NsdPresenceEvaluationError::Violation { reference: failed, observation })
                    if failed == reference && observation.present == present
            ));
        }
        assert!(matches!(
            index.evaluate(
                [NsdPresenceReference {
                    arguments: Some("unsupported"),
                    ..references[2]
                }],
                rule
            ),
            Err(NsdPresenceEvaluationError::Rule {
                error: "unsupported condition",
                ..
            })
        ));
        assert!(matches!(
            index.evaluate([NsdPresenceReference { name: "Undeclared", ..references[0] }], rule),
            Err(NsdPresenceEvaluationError::Undeclared(reference)) if reference.name == "Undeclared"
        ));
    }

    #[test]
    fn cdc_catalog_preserves_variants_member_roles_and_limits() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" xmlns:e="urn:foreign" id="example" version="2007" revision="B">
            <CDCs>
              <CDC name="TST" variant="A">
                <DataAttribute name="state" type="SyntheticKind" typeKind="ENUMERATED" fc="ST" presCond="M"/>
                <e:SubDataObject name="ignored"/>
                <SubDataObject name="part" type="OTHER" presCond="AtLeastOne" presCondArgs="1"/>
                <ServiceParameter name="command" type="BOOLEAN"/>
              </CDC>
              <CDC name="TST" variant="B"/>
            </CDCs>
        </NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert!(matches!(
            doc.cdc_catalog(1, 3),
            Err(NsdCatalogError::CdcLimit)
        ));
        assert!(matches!(
            doc.cdc_catalog(2, 2),
            Err(NsdCatalogError::CdcMemberLimit)
        ));
        let catalog = doc.cdc_catalog(2, 3).unwrap();
        assert_eq!(catalog[0].variant, Some("A"));
        assert_eq!(catalog[1].variant, Some("B"));
        let members = &catalog[0].members;
        assert_eq!(members[0].kind, NsdCdcMemberKind::DataAttribute);
        assert_eq!(members[0].functional_constraint, Some("ST"));
        assert_eq!(members[0].type_kind, Some("ENUMERATED"));
        assert_eq!(members[1].kind, NsdCdcMemberKind::SubDataObject);
        assert_eq!(members[1].presence_args, Some("1"));
        assert_eq!(members[2].kind, NsdCdcMemberKind::ServiceParameter);
        assert_eq!(members[2].functional_constraint, None);
        let index = NsdCdcIndex::new(&catalog).unwrap();
        assert_eq!(
            index.resolve("TST", None),
            Err(NsdCdcReferenceError::Ambiguous("TST"))
        );
        assert_eq!(index.resolve("TST", Some("B")), Ok(&catalog[1]));
        let type_name = members[1].type_name;
        assert_eq!(
            index.resolve(type_name, None),
            Err(NsdCdcReferenceError::Missing {
                name: "OTHER",
                variant: None
            })
        );
        assert!(matches!(
            NsdCdcIndex::new([&catalog[0], &catalog[0]]),
            Err(NsdCdcReferenceError::Duplicate {
                name: "TST",
                variant: Some("A")
            })
        ));
    }

    #[test]
    fn constructed_type_graph_rejects_cycles_and_accepts_shared_children() {
        let constructed = |name, references: &[&'static str]| NsdAttributeType {
            name,
            kind: NsdAttributeTypeKind::Constructed(
                references
                    .iter()
                    .map(|&type_name| NsdSubAttribute {
                        name: type_name,
                        type_name,
                        type_kind: Some("CONSTRUCTED"),
                        presence: None,
                        presence_args: None,
                    })
                    .collect(),
            ),
        };
        let mut types = [
            constructed("A", &["B", "C"]),
            constructed("B", &["C"]),
            constructed("C", &[]),
        ];
        NsdAttributeTypeIndex::new(&types)
            .unwrap()
            .validate_references(&[])
            .unwrap();
        for target in ["A", "C"] {
            types[2] = constructed("C", &[target]);
            assert_eq!(
                NsdAttributeTypeIndex::new(&types)
                    .unwrap()
                    .validate_references(&[]),
                Err(NsdTypeReferenceError::Cycle(target)),
            );
        }
    }

    #[test]
    fn attribute_types_preserve_literals_and_subattribute_references() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes>
          <Enumerations><Enumeration name="TestKind"><Literal name="negative" literalVal="-1"/><Literal name="positive" literalVal="2"/></Enumeration></Enumerations>
          <ConstructedAttributes><ConstructedAttribute name="TestShape"><SubDataAttribute name="mode" type="TestKind" typeKind="ENUMERATED" presCond="M"/></ConstructedAttribute></ConstructedAttributes>
          <CDCs><CDC name="TST"><DataAttribute name="state" type="TestShape" typeKind="CONSTRUCTED"/>
          <ServiceParameter name="command" type="BOOLEAN"/><SubDataObject name="part" type="OtherCdc"/></CDC></CDCs>
        </NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert!(matches!(
            doc.attribute_type_catalog(2, 3),
            Err(NsdCatalogError::AttributeTypeLimit)
        ));
        assert!(matches!(
            doc.attribute_type_catalog(3, 2),
            Err(NsdCatalogError::AttributeTypeLimit)
        ));
        let types = doc.attribute_type_catalog(3, 3).unwrap();
        assert_eq!(types[0].kind, NsdAttributeTypeKind::Basic);
        let NsdAttributeTypeKind::Enumerated(literals) = &types[1].kind else {
            panic!("expected enumeration")
        };
        assert_eq!(
            literals
                .iter()
                .map(|literal| literal.value)
                .collect::<Vec<_>>(),
            [-1, 2]
        );
        let NsdAttributeTypeKind::Constructed(members) = &types[2].kind else {
            panic!("expected constructed type")
        };
        assert_eq!(members[0].type_name, types[1].name);
        assert_eq!(members[0].presence, Some("M"));
        let index = NsdAttributeTypeIndex::new(&types).unwrap();
        let mut cdcs = doc.cdc_catalog(1, 3).unwrap();
        index.validate_references(&cdcs).unwrap();
        assert_eq!(
            index.resolve("TestKind", Some("ENUMERATED")).unwrap(),
            &types[1]
        );
        assert_eq!(
            index.resolve("TestKind", None),
            Err(NsdTypeReferenceError::CategoryMismatch("TestKind"))
        );
        assert_eq!(
            index.resolve("BOOLEAN", Some("OTHER")),
            Err(NsdTypeReferenceError::UnknownCategory("OTHER"))
        );
        assert!(matches!(
            NsdAttributeTypeIndex::new([&types[0], &types[0]]),
            Err(NsdTypeReferenceError::DuplicateType("BOOLEAN"))
        ));
        cdcs[0].members[0].type_name = "Missing";
        assert!(matches!(
            index.validate_references(&cdcs),
            Err(NsdTypeReferenceError::Member(error))
                if error.owner == (NsdTypeMemberOwner::Cdc { name: "TST", variant: None })
                    && error.member == "state" && error.target == "Missing"
                    && error.cause == NsdTypeReferenceError::MissingType("Missing")
        ));
        let index = NsdAttributeTypeIndex::new([&types[0], &types[2]]).unwrap();
        assert!(matches!(
            index.validate_references(&[]),
            Err(NsdTypeReferenceError::Member(error))
                if error.owner == NsdTypeMemberOwner::Constructed("TestShape")
                    && error.member == "mode" && error.target == "TestKind"
                    && error.cause == NsdTypeReferenceError::MissingType("TestKind")
        ));
    }

    #[test]
    fn cdc_catalog_rejects_duplicate_variants_and_untyped_members() {
        for (body, duplicate) in [
            (r#"<CDC name="TST"/><CDC name="TST"/>"#, true),
            (
                r#"<CDC name="TST"><DataAttribute name="state"/></CDC>"#,
                false,
            ),
        ] {
            let xml = format!(
                r#"<NS xmlns="{NSD_NAMESPACE}" id="example" version="2007" revision="B"><CDCs>{body}</CDCs></NS>"#
            );
            let bytes = xml.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            assert!(matches!(
                (doc.cdc_catalog(2, 1), duplicate),
                (Err(NsdCatalogError::DuplicateCdc), true)
                    | (Err(NsdCatalogError::InvalidAttribute("type")), false)
            ));
        }
    }

    #[test]
    fn binds_only_an_unambiguous_admitted_dependency() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" xmlns:x="urn:foreign" id="example" version="2007" revision="B">
            <x:DependsOn id="ignored"/><Copyright><DependsOn id="ignored"/></Copyright>
            <DependsOn id="example base" version="2007" revision="B"/>
        </NS>"#;
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let dependency = NsdDependency {
            id: "example base",
            version: "2007",
            revision: "B",
        };
        assert_eq!(document.dependencies(1).unwrap(), [dependency]);
        assert!(matches!(
            document.dependencies(0),
            Err(NsdDependencyError::Limit)
        ));
        assert!(
            matches!(document.bind_dependencies(&[], 1), Err(NsdDependencyError::Missing(actual)) if actual == dependency)
        );
        let admit = |bytes, release| {
            let mut reviewed = manifest(bytes);
            reviewed.id = "example base";
            reviewed.release = Some(release);
            import(bytes, reviewed, XmlLimits::default(), |_| Ok::<_, ()>(())).unwrap()
        };
        let releases = [
            admit(br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example base" version="2007" revision="B" release="1"/>"#, "1"),
            admit(br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example base" version="2007" revision="B" release="2"/>"#, "2"),
        ];
        assert!(
            matches!(document.bind_dependencies(&releases, 1), Err(NsdDependencyError::Ambiguous(actual)) if actual == dependency)
        );
        let bound = document.bind_dependencies(&releases[1..], 1).unwrap();
        assert_eq!(bound[0].manifest(), releases[1].manifest());
        let mut checkpoints = 0;
        let bound = document
            .bind_dependencies_cancellable(&releases[1..], 1, &mut || {
                checkpoints += 1;
                false
            })
            .unwrap();
        assert_eq!(bound[0].manifest(), releases[1].manifest());
        for mut remaining in 1..=checkpoints {
            assert!(matches!(
                document.bind_dependencies_cancellable(&releases[1..], 1, &mut || {
                    remaining -= 1;
                    remaining == 0
                }),
                Err(NsdDependencyError::Xml(NamespaceError::Cancelled))
            ));
        }
    }

    #[test]
    fn dependency_spans_select_the_original_tag_and_second_duplicate() {
        let tag = r#"<n:DependsOn id="base" version="1" revision="A">"#;
        let content = format!(
            r#"<n:NS xmlns:n="{NSD_NAMESPACE}" id="example" version="2007" revision="B"><!--µ-->{tag}</n:DependsOn></n:NS>"#
        );
        #[allow(
            clippy::result_large_err,
            reason = "Keep error storage inline without adding allocation"
        )]
        fn parse(
            bytes: &[u8],
            limit: usize,
        ) -> Result<Vec<crate::Spanned<NsdDependency<'_>>>, crate::Spanned<NsdDependencyError<'_>>>
        {
            import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap()
            .dependencies_spanned(limit, &mut || false)
        }
        let result = parse(content.as_bytes(), 1).unwrap();
        assert_eq!(result[0].value.id, "base");
        assert_eq!(&content[result[0].span.start..result[0].span.end], tag);
        for (next, limit) in [
            (tag.replace('>', "/>"), 2),
            (tag.replace('>', "/>"), 1),
            (r#"<n:DependsOn id="bad"/>"#.into(), 2),
        ] {
            let xml = content.replace("</n:NS>", &format!("{next}</n:NS>"));
            let err = parse(xml.as_bytes(), limit).unwrap_err();
            assert_eq!(err.span.start, xml.rfind(&next).unwrap());
            assert_eq!(&xml[err.span.start..err.span.end], next);
            match (limit, next.contains("bad")) {
                (1, _) => assert!(matches!(err.value, NsdDependencyError::Limit)),
                (_, true) => assert!(matches!(err.value, NsdDependencyError::InvalidIdentity)),
                _ => assert!(matches!(
                    err.value,
                    NsdDependencyError::DuplicateOrSelfReference(_)
                )),
            }
        }
    }

    #[test]
    fn refuses_self_reference_and_an_unrecognized_release_selector() {
        for release in ["", " release='2'"] {
            let xml = format!(
                r#"<NS xmlns="{NSD_NAMESPACE}" id="example" version="2007" revision="B">
                <DependsOn id="example" version="2007" revision="B"{release}/></NS>"#
            );
            let bytes = xml.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            assert!(matches!(
                (release, doc.dependencies(1)),
                ("", Err(NsdDependencyError::DuplicateOrSelfReference(_)))
                    | (" release='2'", Err(NsdDependencyError::UnsupportedRelease))
            ));
        }
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one dependency fixture verifies graph and inheritance boundaries"
    )]
    fn dependency_order_deduplicates_shared_sources_and_rejects_incomplete_graphs() {
        fn admit<'a>(xml: &'a str, id: &'a str) -> ImportedNsd<'a> {
            let bytes = xml.as_bytes();
            let reviewed = NsdManifest {
                id,
                ..manifest(bytes)
            };
            import(bytes, reviewed, XmlLimits::default(), |_| Ok::<_, ()>(())).unwrap()
        }
        let xml = |id, dependencies: &[&str]| {
            let mut xml =
                format!(r#"<NS xmlns="{NSD_NAMESPACE}" id="{id}" version="2007" revision="B">"#);
            for dependency in dependencies {
                use core::fmt::Write as _;
                write!(
                    xml,
                    r#"<DependsOn id="{dependency}" version="2007" revision="B"/>"#
                )
                .unwrap();
            }
            xml.push_str(r#"<LNClasses><LNClass name="TSTA"><DataObject name="State" type="SPS"/></LNClass></LNClasses>
                <CDCs><CDC name="SPS"><DataAttribute name="value" type="BOOLEAN"/></CDC></CDCs>
                <ConstructedAttributes><ConstructedAttribute name="Shape"><SubDataAttribute name="value" type="BOOLEAN"/></ConstructedAttribute></ConstructedAttributes>
                <PresenceConditions><PresenceCondition name="M"/></PresenceConditions></NS>"#);
            xml
        };
        let root = xml("Root", &["Left", "Right"]);
        let left = xml("Left", &["Shared"]);
        let right = xml("Right", &["Shared"]);
        let shared = xml("Shared", &[]);
        let cyclic = xml("Shared", &["Root"]);
        let malformed = cyclic.replace(
            r#"<DependsOn id="Root" version="2007" revision="B"/>"#,
            r#"<DependsOn id="Root" version="2007"/>"#,
        );
        let document = admit(&root, "Root");
        let mut sources = [
            admit(&left, "Left"),
            admit(&right, "Right"),
            admit(&shared, "Shared"),
        ];
        let order = document.dependency_order(&sources, 4, 4).unwrap();
        let mut checks = 0;
        assert!(matches!(
            document.dependency_order_cancellable(&sources, 4, 4, &mut || {
                checks += 1;
                checks == 2
            }),
            Err(NsdDependencyError::Xml(NamespaceError::Cancelled))
        ));
        assert_eq!(checks, 2);
        assert_eq!(
            order
                .iter()
                .map(|source| source.manifest().id)
                .collect::<Vec<_>>(),
            ["Shared", "Left", "Right", "Root"]
        );
        let limits = NsdNamespaceCatalogLimits {
            max_documents: 4,
            max_dependencies: 4,
            max_classes: 4,
            max_data_objects: 4,
        };
        let bundle_limits = NsdCatalogBundleLimits {
            nodes: limits,
            max_cdcs: 4,
            max_cdc_members: 4,
            max_attribute_types: 4,
            max_attribute_members: 4,
            max_presence_conditions: 4,
        };
        let mut bundle = document
            .dependency_catalogs(&sources, bundle_limits)
            .unwrap();
        assert_eq!(bundle.len(), 4);
        for (catalog, source) in bundle.iter().zip(order) {
            assert_eq!(catalog.namespace.manifest, source.manifest());
            assert_eq!(catalog.cdcs[0].name, "SPS");
            assert_eq!(catalog.attribute_types[0].name, "Shape");
            assert_eq!(catalog.presence_conditions[0].name, "M");
        }
        for catalog in &mut bundle[1..] {
            catalog.cdcs.clear();
            catalog.attribute_types.clear();
            catalog.presence_conditions.clear();
        }
        // The shared namespace supplies the types used by every branch.
        bundle[0].cdcs[0].members[0].type_name = "Shape";
        bundle[0].cdcs[0].members[0].type_kind = Some("CONSTRUCTED");
        bundle[0].attribute_types.push(NsdAttributeType {
            name: "BOOLEAN",
            kind: NsdAttributeTypeKind::Basic,
        });
        bundle[3].namespace.logical_nodes[0].data_objects[0].presence = Some("M");
        validate_dependency_catalogs(&bundle, 1, 1).unwrap();
        bundle[1].namespace.logical_nodes[0].data_objects[0].data_set_presence =
            Some("SiblingOnly");
        bundle[2].presence_conditions.push(NsdPresenceCondition {
            name: "SiblingOnly",
            description_id: None,
        });
        assert!(matches!(
            validate_dependency_catalogs(&bundle, 1, 1),
            Err(NsdBundleValidationError::Catalog {
                document,
                error: NsdCatalogValidationError::Presence(NsdPresenceError::MissingReference(reference)),
            }) if document.id == "Left" && reference.name == "SiblingOnly"
                && matches!(reference.target, NsdPresenceTarget::LogicalNode {
                    class: "TSTA", object: "State", data_set: true,
                })
        ));
        bundle[1].namespace.logical_nodes[0].data_objects[0].data_set_presence = None;
        bundle[2].presence_conditions.clear();
        bundle[0].namespace.logical_nodes[0].class.name = "SharedBase";
        bundle[0].namespace.logical_nodes[0].data_objects[0].name = "BaseState";
        bundle[1].namespace.logical_nodes[0].class.base = Some("SharedBase");
        validate_dependency_catalogs(&bundle, 2, 2).unwrap();
        let mut checkpoints = 0;
        validate_dependency_catalogs_cancellable(&bundle, 2, 2, &mut || {
            checkpoints += 1;
            false
        })
        .unwrap();
        for stop in 1..=checkpoints {
            let mut checks = 0;
            assert!(matches!(
                validate_dependency_catalogs_cancellable(&bundle, 2, 2, &mut || {
                    checks += 1;
                    checks == stop
                }),
                Err(NsdBundleValidationError::Cancelled)
            ));
            assert_eq!(checks, stop);
        }
        validate_dependency_catalogs(&bundle, 2, 2).unwrap();
        for (depth, objects, expected) in [
            (1, 2, NsdInheritanceError::DepthLimit),
            (2, 1, NsdInheritanceError::DataObjectLimit),
        ] {
            assert!(matches!(
                validate_dependency_catalogs(&bundle, depth, objects),
                Err(NsdBundleValidationError::Inheritance { document, class: "TSTA", error })
                    if document.id == "Left" && error == expected
            ));
        }
        bundle[1].namespace.logical_nodes[0].class.base = Some("TSTA");
        assert!(matches!(
            validate_dependency_catalogs(&bundle, 2, 2),
            Err(NsdBundleValidationError::Inheritance {
                document, class: "TSTA", error: NsdInheritanceError::Cycle("TSTA"),
            }) if document.id == "Left"
        ));
        bundle[1].namespace.logical_nodes[0].class.base = None;
        assert!(matches!(
            validate_dependency_catalogs(&bundle[1..], 2, 2),
            Err(NsdBundleValidationError::Unavailable { document, dependency })
                if document.id == "Left" && dependency.id == "Shared"
        ));
        // A CDC in a sibling must not satisfy the declaration in Left.
        bundle[0].namespace.logical_nodes.clear();
        bundle[2].cdcs = core::mem::take(&mut bundle[0].cdcs);
        assert!(matches!(
            validate_dependency_catalogs(&bundle, 2, 2),
            Err(NsdBundleValidationError::Catalog {
                document,
                error: NsdCatalogValidationError::LogicalNodeObject { object: "State", .. },
            }) if document.id == "Left"
        ));
        for (limits, expected) in [
            (
                NsdCatalogBundleLimits {
                    max_cdc_members: 3,
                    ..bundle_limits
                },
                NsdCatalogError::CdcMemberLimit,
            ),
            (
                NsdCatalogBundleLimits {
                    max_attribute_members: 3,
                    ..bundle_limits
                },
                NsdCatalogError::AttributeTypeLimit,
            ),
        ] {
            assert!(matches!(
                document.dependency_catalogs(&sources, limits),
                Err(NsdNamespaceCatalogError::Declaration { namespace, error, .. })
                    if namespace.id == "Root" && core::mem::discriminant(&error) == core::mem::discriminant(&expected)
            ));
        }
        assert!(matches!(
            document.dependency_catalogs(&sources, NsdCatalogBundleLimits { max_presence_conditions: 3, ..bundle_limits }),
            Err(NsdNamespaceCatalogError::Presence { namespace, error: NsdPresenceError::Limit, .. })
                if namespace.id == "Root"
        ));
        let mut catalogs = document
            .dependency_logical_node_catalog(&sources, limits)
            .unwrap();
        assert_eq!(catalogs[0].manifest, sources[2].manifest());
        assert_eq!(catalogs[3].manifest, document.manifest());
        assert!(
            catalogs
                .iter()
                .all(|catalog| catalog.logical_nodes[0].class.name == "TSTA")
        );
        catalogs[0].logical_nodes[0].class.name = "SharedBase";
        catalogs[1].logical_nodes[0].class.name = "LeftBase";
        catalogs[1].logical_nodes[0].class.base = Some("SharedBase");
        catalogs[2].logical_nodes[0].class.name = "RightBase";
        catalogs[3].logical_nodes[0].class.base = Some("LeftBase");
        for (catalog, name) in
            catalogs
                .iter_mut()
                .zip(["SharedState", "LeftState", "RightState", "RootState"])
        {
            catalog.logical_nodes[0].data_objects[0].name = name;
        }
        let root = document.manifest().into();
        let resolved = resolve_namespaced_logical_node(&catalogs, root, "TSTA", 3, 3)
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved
                .data_objects
                .iter()
                .map(|object| object.name)
                .collect::<Vec<_>>(),
            ["SharedState", "LeftState", "RootState"]
        );
        let mut checkpoints = 0;
        assert_eq!(
            resolve_namespaced_logical_node_cancellable(&catalogs, root, "TSTA", 3, 3, &mut || {
                checkpoints += 1;
                false
            }),
            Ok(Some(resolved))
        );
        for mut remaining in 1..=checkpoints {
            assert_eq!(
                resolve_namespaced_logical_node_cancellable(
                    &catalogs,
                    root,
                    "TSTA",
                    3,
                    3,
                    &mut || {
                        remaining -= 1;
                        remaining == 0
                    }
                ),
                Err(NsdInheritanceError::Cancelled)
            );
        }
        catalogs[1].logical_nodes[0].class.base = Some("RightBase");
        assert_eq!(
            resolve_namespaced_logical_node(&catalogs, root, "TSTA", 3, 3),
            Err(NsdInheritanceError::MissingBase("RightBase"))
        );
        catalogs[2].logical_nodes[0].class.name = "LeftBase";
        assert_eq!(
            resolve_namespaced_logical_node(&catalogs, root, "TSTA", 3, 3),
            Err(NsdInheritanceError::AmbiguousBase("LeftBase"))
        );
        assert!(matches!(
            document.dependency_logical_node_catalog(&sources, NsdNamespaceCatalogLimits { max_data_objects: 3, ..limits }),
            Err(NsdNamespaceCatalogError::Declaration { namespace, error: NsdCatalogError::DataObjectLimit, .. })
                if namespace.id == "Root"
        ));
        assert!(matches!(document.dependency_order(&sources[..2], 4, 4),
            Err(NsdDependencyError::Missing(dependency)) if dependency.id == "Shared"));
        assert!(matches!(
            document.dependency_order(&sources, 3, 4),
            Err(NsdDependencyError::DocumentLimit)
        ));
        assert!(matches!(
            document.dependency_order(&sources, 4, 3),
            Err(NsdDependencyError::Limit)
        ));
        let locate = |candidates: &[ImportedNsd<'_>], documents, edges, owner, tag: &str| {
            let failure = document
                .dependency_order_diagnosed(candidates, documents, edges, &mut || false)
                .unwrap_err();
            let location = failure.location.unwrap();
            let declaring = candidates
                .iter()
                .chain(core::iter::once(&document))
                .find(|s| NsdSourcePin::from(s.manifest()) == location.value)
                .unwrap();
            assert_eq!(location.value.identity.id, owner);
            assert_eq!(
                &declaring.bytes()[location.span.start..location.span.end],
                tag.as_bytes()
            );
        };
        let shared_tag = r#"<DependsOn id="Shared" version="2007" revision="B"/>"#;
        locate(&sources[..2], 4, 4, "Left", shared_tag);
        locate(&sources, 4, 2, "Left", shared_tag);
        locate(&sources, 2, 4, "Left", shared_tag);
        locate(
            &[
                admit(&left, "Left"),
                admit(&shared, "Shared"),
                admit(&shared, "Shared"),
            ],
            4,
            4,
            "Left",
            shared_tag,
        );
        sources[2] = admit(&cyclic, "Shared");
        assert!(matches!(document.dependency_order(&sources, 4, 5),
            Err(NsdDependencyError::Cycle(dependency)) if dependency.id == "Root"));
        locate(
            &sources,
            4,
            5,
            "Shared",
            r#"<DependsOn id="Root" version="2007" revision="B"/>"#,
        );
        sources[2] = admit(&malformed, "Shared");
        locate(
            &sources,
            4,
            5,
            "Shared",
            r#"<DependsOn id="Root" version="2007"/>"#,
        );

        assert!(matches!(
            document.dependency_order(&sources, 4, 5),
            Err(NsdDependencyError::InvalidDeclaration { document, error })
                if document == NsdSourcePin::from(sources[2].manifest())
                    && matches!(*error, NsdDependencyError::InvalidIdentity)
        ));
    }

    #[test]
    fn catalog_respects_scope_order_and_optional_fields() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" xmlns:e="urn:extra" id="example" version="2007" revision="B">
            <e:LNClasses><LNClass name="IGNR"/></e:LNClasses>
            <LNClasses>
                <AbstractLNClass name="SyntheticBase"/>
                <LNClass name="TSTA" base="SyntheticBase" isExtension="0"><LNClass name="IGNR"/></LNClass>
                <e:LNClass name="IGNR"/>
            </LNClasses>
            <LNClass name="IGNR"/>
        </NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert!(matches!(
            doc.logical_node_classes(1),
            Err(NsdCatalogError::ClassLimit)
        ));
        let mut checks = 0;
        let classes = doc
            .logical_node_classes_cancellable(2, &mut || {
                checks += 1;
                false
            })
            .unwrap();
        assert_eq!(classes, doc.logical_node_classes(2).unwrap());
        let mut remaining = checks;
        assert!(matches!(
            doc.logical_node_classes_cancellable(2, &mut || {
                remaining -= 1;
                remaining == 0
            }),
            Err(NsdCatalogError::Xml(NamespaceError::Cancelled))
        ));
        assert!(matches!(
            doc.logical_node_catalog_cancellable(2, 0, &mut || true),
            Err(NsdCatalogError::Xml(NamespaceError::Cancelled))
        ));
        assert_eq!(
            doc.logical_node_classes(2).unwrap(),
            [
                NsdLogicalNodeClass {
                    name: "SyntheticBase",
                    base: None,
                    is_abstract: true,
                    is_extension: None
                },
                NsdLogicalNodeClass {
                    name: "TSTA",
                    base: Some("SyntheticBase"),
                    is_abstract: false,
                    is_extension: Some(false)
                },
            ]
        );
    }

    #[test]
    fn catalog_preserves_direct_members_and_enforces_a_shared_quota() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" xmlns:e="urn:extra" id="example" version="2007" revision="B">
            <LNClasses>
                <AbstractLNClass name="SyntheticBase"><DataObject name="State" type="SPS" presCond="M"/></AbstractLNClass>
                <LNClass name="TSTA" base="SyntheticBase">
                    <e:DataObject name="Ignored"/>
                    <e:Other><DataObject name="Ignored"/></e:Other>
                    <DataObject name="State" type="SPS" dsPresCond="O"/>
                </LNClass>
            </LNClasses>
        </NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        assert!(matches!(
            doc.logical_node_catalog(2, 1),
            Err(NsdCatalogError::DataObjectLimit)
        ));
        let catalog = doc.logical_node_catalog(2, 2).unwrap();
        assert_eq!(
            catalog[0].data_objects,
            [NsdDataObject {
                name: "State",
                type_name: "SPS",
                underlying_type: None,
                underlying_kind: None,
                presence: Some("M"),
                presence_args: None,
                data_set_presence: None,
                data_set_presence_args: None,
            }]
        );
        assert_eq!(
            catalog[1].data_objects,
            [NsdDataObject {
                name: "State",
                type_name: "SPS",
                underlying_type: None,
                underlying_kind: None,
                presence: None,
                presence_args: None,
                data_set_presence: Some("O"),
                data_set_presence_args: None,
            }]
        );
    }

    #[test]
    fn catalog_refuses_duplicate_or_untyped_direct_members() {
        for (second, duplicate) in [
            (r#"<DataObject name="State" type="SPS"/>"#, true),
            (r#"<DataObject name="Other"/>"#, false),
        ] {
            let xml = format!(
                r#"<NS xmlns="{NSD_NAMESPACE}" id="example" version="2007" revision="B">
                <LNClasses><LNClass name="TSTA"><DataObject name="State" type="SPS"/>{second}</LNClass></LNClasses>
                </NS>"#
            );
            let bytes = xml.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            assert_eq!(doc.logical_node_classes(1).unwrap().len(), 1);
            assert!(matches!(
                (doc.logical_node_catalog(1, 2), duplicate),
                (Err(NsdCatalogError::DuplicateDataObject), true)
                    | (Err(NsdCatalogError::InvalidAttribute("type")), false)
            ));
        }
    }

    #[test]
    fn local_inheritance_preserves_order_and_refuses_invalid_chains() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
            <LNClasses>
                <LNClass name="TSTA" base="Middle"><DataObject name="Last" type="SPS"/></LNClass>
                <AbstractLNClass name="Root"><DataObject name="First" type="SPS"/></AbstractLNClass>
                <AbstractLNClass name="Middle" base="Root"><DataObject name="Second" type="SPS"/></AbstractLNClass>
            </LNClasses>
        </NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let mut catalog = doc.logical_node_catalog(3, 3).unwrap();
        let result = resolve_local_logical_node(&catalog, "TSTA", 3, 3)
            .unwrap()
            .unwrap();
        assert_eq!(
            result
                .classes
                .iter()
                .map(|class| class.name)
                .collect::<Vec<_>>(),
            ["Root", "Middle", "TSTA"]
        );
        assert_eq!(
            result
                .data_objects
                .iter()
                .map(|object| object.name)
                .collect::<Vec<_>>(),
            ["First", "Second", "Last"]
        );
        assert_eq!(
            resolve_local_logical_node(&catalog, "Unknown", 3, 3),
            Ok(None)
        );
        assert_eq!(
            resolve_local_logical_node(&catalog, "TSTA", 2, 3),
            Err(NsdInheritanceError::DepthLimit)
        );
        assert_eq!(
            resolve_local_logical_node(&catalog, "TSTA", 3, 2),
            Err(NsdInheritanceError::DataObjectLimit)
        );
        catalog[0].data_objects[0].name = "First";
        assert_eq!(
            resolve_local_logical_node(&catalog, "TSTA", 3, 3),
            Err(NsdInheritanceError::ObjectConflict("First"))
        );
        catalog[1].class.base = Some("External");
        assert_eq!(
            resolve_local_logical_node(&catalog, "TSTA", 4, 3),
            Err(NsdInheritanceError::MissingBase("External"))
        );
        catalog[1].class.base = Some("TSTA");
        assert_eq!(
            resolve_local_logical_node(&catalog, "TSTA", 4, 3),
            Err(NsdInheritanceError::Cycle("TSTA"))
        );
    }

    #[test]
    fn catalog_rejects_duplicate_names_and_malformed_markers() {
        for (second, expected) in [
            (r#"<LNClass name="TSTA"/>"#, None),
            (
                r#"<LNClass name="TSTB" isExtension="yes"/>"#,
                Some("isExtension"),
            ),
            ("<LNClass/>", Some("name")),
        ] {
            let xml = format!(
                r#"<NS xmlns="{NSD_NAMESPACE}" id="example" version="2007" revision="B">
                <LNClasses><LNClass name="TSTA"/>{second}</LNClasses></NS>"#
            );
            let bytes = xml.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            match (doc.logical_node_classes(2), expected) {
                (Err(NsdCatalogError::DuplicateClass), None) => {}
                (Err(NsdCatalogError::InvalidAttribute(actual)), Some(expected)) => {
                    assert_eq!(actual, expected);
                }
                other => panic!("unexpected catalog result: {other:?}"),
            }
        }
    }

    #[test]
    fn publishes_only_after_schema_accepts_exact_source() {
        let reviewed = manifest(NSD);
        let loaded = import(NSD, reviewed, XmlLimits::default(), |bytes| {
            assert_eq!(bytes, NSD);
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(loaded.bytes(), NSD);
        assert_eq!(loaded.manifest(), reviewed);
        assert!(matches!(
            import(NSD, reviewed, XmlLimits::default(), |_| Err("schema")),
            Err(NsdImportError::Schema("schema"))
        ));
        for schema in [Ok(()), Err("schema diagnostic")] {
            let cancelled = core::cell::Cell::new(false);
            let outcome = import_cancellable(
                NSD,
                reviewed,
                XmlLimits::default(),
                |bytes| {
                    assert_eq!(bytes, NSD);
                    cancelled.set(true);
                    schema
                },
                &mut || cancelled.get(),
            );
            match (schema, outcome) {
                (Ok(()), Err(NsdImportError::Cancelled))
                | (Err("schema diagnostic"), Err(NsdImportError::Schema("schema diagnostic"))) => {}
                (_, outcome) => panic!("unexpected admission outcome: {outcome:?}"),
            }
        }
    }

    #[test]
    fn rejects_mismatched_or_unbounded_input_before_schema_validation() {
        let unused = |_: &[u8]| -> Result<(), ()> { panic!("schema must not run") };
        let limits = XmlLimits::default();
        let mut reviewed = manifest(NSD);
        for invalid in [" example", "example ", "\texample", ""] {
            reviewed.id = invalid;
            assert!(matches!(
                import(NSD, reviewed, limits, unused),
                Err(NsdImportError::IncompleteManifest)
            ));
        }
        reviewed = manifest(NSD);
        reviewed.sha256[0] ^= 1;
        assert!(matches!(
            import(NSD, reviewed, limits, unused),
            Err(NsdImportError::DigestMismatch)
        ));
        reviewed = manifest(NSD);
        reviewed.release = Some("4");
        assert!(matches!(
            import(NSD, reviewed, limits, unused),
            Err(NsdImportError::IdentityMismatch)
        ));
        assert!(matches!(
            import(
                NSD,
                manifest(NSD),
                XmlLimits {
                    max_document_size: NSD.len() - 1,
                    ..limits
                },
                unused
            ),
            Err(NsdImportError::DocumentLimit)
        ));
        for invalid in [
            &b"<NS id='example' version='2007' revision='B'/>"[..],
            &NSD[..NSD.len() - 5],
            &[NSD, b"<extra/>"].concat(),
        ] {
            assert!(import(invalid, manifest(invalid), limits, unused).is_err());
        }
    }

    #[test]
    fn import_cancellation_never_publishes_an_admitted_document() {
        let limits = XmlLimits::default();
        let no_schema = |_: &[u8]| -> Result<(), ()> { panic!("schema must not run") };
        assert!(matches!(
            import_cancellable(NSD, manifest(NSD), limits, no_schema, &mut || true),
            Err(NsdImportError::Cancelled)
        ));
        let mut padded = NSD.to_vec();
        padded.resize(128 * 1024, b' ');
        for (bytes, stop) in [(&padded[..], 3), (NSD, 4)] {
            let mut checks = 0;
            assert!(matches!(
                import_cancellable(bytes, manifest(bytes), limits, no_schema, &mut || {
                    checks += 1;
                    checks == stop
                }),
                Err(NsdImportError::Cancelled)
            ));
            assert_eq!(checks, stop);
        }
        let cancelled = core::cell::Cell::new(false);
        assert!(matches!(
            import_cancellable(
                NSD,
                manifest(NSD),
                limits,
                |bytes| {
                    assert_eq!(bytes, NSD);
                    cancelled.set(true);
                    Ok::<_, ()>(())
                },
                &mut || cancelled.get(),
            ),
            Err(NsdImportError::Cancelled)
        ));
    }

    #[test]
    fn bundle_cancellation_returns_no_catalog_at_every_checkpoint() {
        let document = import(
            NSD,
            manifest(NSD),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let limits = NsdCatalogBundleLimits {
            nodes: NsdNamespaceCatalogLimits {
                max_documents: 1,
                max_dependencies: 0,
                max_classes: 0,
                max_data_objects: 0,
            },
            max_cdcs: 0,
            max_cdc_members: 0,
            max_attribute_types: 0,
            max_attribute_members: 0,
            max_presence_conditions: 0,
        };
        let mut checkpoints = 0;
        let bundle = document
            .dependency_catalogs_cancellable(&[], limits, &mut || {
                checkpoints += 1;
                false
            })
            .unwrap();
        assert_eq!(bundle.len(), 1);
        let mut node_checks = 0;
        let nodes = document
            .dependency_logical_node_catalog_cancellable(&[], limits.nodes, &mut || {
                node_checks += 1;
                false
            })
            .unwrap();
        assert_eq!(nodes.len(), bundle.len());
        for stop in 1..=node_checks {
            let mut checks = 0;
            assert!(matches!(
                document.dependency_logical_node_catalog_cancellable(
                    &[],
                    limits.nodes,
                    &mut || {
                        checks += 1;
                        checks == stop
                    },
                ),
                Err(NsdNamespaceCatalogError::Cancelled)
            ));
        }
        assert!(checkpoints > 5);
        for stop in 1..=checkpoints {
            let mut checks = 0;
            assert!(
                matches!(
                    document.dependency_catalogs_cancellable(&[], limits, &mut || {
                        checks += 1;
                        checks == stop
                    }),
                    Err(NsdNamespaceCatalogError::Cancelled)
                ),
                "checkpoint {stop}"
            );
            assert_eq!(checks, stop);
        }
    }

    #[test]
    fn validated_bundle_is_published_only_after_reference_validation() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <LNClasses><LNClass name="TSTA"><DataObject name="State" type="SPS"/></LNClass></LNClasses>
          <CDCs><CDC name="SPS"><DataAttribute name="value" type="BOOLEAN"/></CDC></CDCs>
          <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes>
        </NS>"#;
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let mut limits = NsdCatalogBundleLimits {
            nodes: NsdNamespaceCatalogLimits {
                max_documents: 1,
                max_dependencies: 0,
                max_classes: 1,
                max_data_objects: 1,
            },
            max_cdcs: 1,
            max_cdc_members: 1,
            max_attribute_types: 1,
            max_attribute_members: 0,
            max_presence_conditions: 0,
        };
        let bundle = document
            .validated_dependency_catalogs(&[], limits, 1, 1)
            .unwrap();
        assert_eq!(bundle.documents().len(), 1);
        assert_eq!(
            bundle.documents()[0].namespace.manifest,
            document.manifest()
        );
        assert!(matches!(
            document.validated_dependency_catalogs(&[], limits, 1, 0),
            Err(NsdCatalogPreparationError::Validation(error))
                if matches!(*error, NsdBundleValidationError::Inheritance {
                    error: NsdInheritanceError::DataObjectLimit, ..
                })
        ));

        let mut extraction_checks = 0;
        document
            .dependency_catalogs_cancellable(&[], limits, &mut || {
                extraction_checks += 1;
                false
            })
            .unwrap();
        let mut checks = 0;
        assert!(matches!(
            document.validated_dependency_catalogs_cancellable(&[], limits, 1, 1, &mut || {
                checks += 1;
                checks > extraction_checks
            }),
            Err(NsdCatalogPreparationError::Cancelled)
        ));
        limits.max_cdcs = 0;
        assert!(matches!(
            document.validated_dependency_catalogs(&[], limits, 1, 1),
            Err(NsdCatalogPreparationError::Extraction(error))
                if matches!(&*error, NsdNamespaceCatalogError::Declaration { source, .. }
                    if **source == NsdSourcePin::from(document.manifest()))
        ));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the related namespace fixtures and their acceptance matrix together"
    )]
    #[allow(
        deprecated,
        reason = "regression coverage for the legacy explicit DataSet mapping"
    )]
    fn validated_nsd_checks_concrete_scl_classes_and_inherited_cdc_references() {
        use crate::{
            model::DocumentKind,
            type_model,
            version::{CompatibilityPolicy, SclEdition},
        };
        use NsdPresenceRequirement::{Forbidden, Optional, Required};
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <DependsOn id="base" version="2007" revision="B"/>
          <LNClasses><LNClass name="LLN0" base="Base"/></LNClasses>
        </NS>"#;
        let base = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="base" version="2007" revision="B">
          <LNClasses>
            <AbstractLNClass name="Base"><DataObject name="Mod" type="SPS" presCond="M" dsPresCond="M"/></AbstractLNClass>
          </LNClasses>
          <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC></CDCs>
          <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes>
          <PresenceConditions><PresenceCondition name="M"/></PresenceConditions>
        </NS>"#;
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let base = import(
            base,
            NsdManifest {
                id: "base",
                ..manifest(base)
            },
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = document
            .validated_dependency_catalogs(
                &[base],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 2,
                        max_dependencies: 1,
                        max_classes: 2,
                        max_data_objects: 1,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 1,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 1,
                },
                2,
                1,
            )
            .unwrap();
        let namespace = document.manifest().into();
        let mut scl = type_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            type_model::TypeModelLimits::default(),
        )
        .unwrap();
        bundle
            .validate_scl_logical_node_type(namespace, &scl, "ln0")
            .unwrap();
        let check_presence = |scl: &type_model::TypeModel, requirement| {
            bundle
                .validate_scl_logical_node_type_with_presence(
                    namespace,
                    scl,
                    "ln0",
                    |object| {
                        assert_eq!(object.name, "Mod");
                        assert_eq!(object.presence, Some("M"));
                        requirement
                    },
                    &mut || false,
                )
                .map_err(|error| format!("{error:?}"))
        };
        let mut engineering = crate::engineering::EngineeringDocument::parse(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            crate::engineering::EngineeringLimits::default(),
        )
        .unwrap();
        let (node_index, _) = engineering.elements("LN0").next().unwrap();
        assert_eq!(
            bundle.validate_scl_document_data_set_presence(
                namespace,
                &engineering,
                &scl,
                (0, node_index),
                |_| Some(Required),
                &mut || false,
            ),
            Ok(())
        );
        assert_eq!(
            bundle.validate_scl_document_data_set_presence(
                namespace,
                &engineering,
                &scl,
                (0, 0),
                |_| Some(Required),
                &mut || false,
            ),
            Err(NsdSclTypeError::DataSetTarget(0))
        );
        let data_set = &mut engineering.data_sets[0];
        let target = data_set.owner.clone();
        macro_rules! check_data_set {
            ($rule:expr) => {
                bundle.validate_scl_data_set_presence(
                    namespace,
                    "LLN0",
                    data_set,
                    &target,
                    |_| $rule,
                    &mut || false,
                )
            };
        }
        assert_eq!(check_data_set!(Some(Required)), Ok(()));
        macro_rules! check_data_set_paths {
            () => {
                check_data_set_paths!(false)
            };
            ($cancelled:expr) => {
                bundle.validate_scl_data_set_presence_with_types(
                    namespace,
                    (&scl, "ln0"),
                    data_set,
                    &target,
                    |_| Some(Required),
                    &mut || $cancelled,
                )
            };
        }
        assert_eq!(check_data_set_paths!(), Ok(()));
        let mut path_checks = 0;
        assert_eq!(
            check_data_set_paths!({
                path_checks += 1;
                false
            }),
            Ok(())
        );
        for mut remaining in 1..=path_checks {
            assert_eq!(
                check_data_set_paths!({
                    remaining -= 1;
                    remaining == 0
                }),
                Err(NsdSclTypeError::Cancelled)
            );
        }
        data_set.members[0].functional_constraint = "MX".into();
        assert_eq!(
            check_data_set_paths!(),
            Err(NsdSclTypeError::InvalidDataSetMember(
                data_set.members[0].span
            ))
        );
        data_set.members[0].functional_constraint = "ST".into();
        data_set.members[0].index = Some(0);
        assert_eq!(
            check_data_set_paths!(),
            Err(NsdSclTypeError::InvalidDataSetMember(
                data_set.members[0].span
            ))
        );
        data_set.members[0].index = None;
        assert!(matches!(
            check_data_set!(Some(Forbidden)),
            Err(NsdSclTypeError::DataSetPresence {
                observation: Some(NsdPresenceObservation { present: true, .. }),
                ..
            })
        ));
        assert!(matches!(
            check_data_set!(None),
            Err(NsdSclTypeError::DataSetPresence {
                observation: None,
                ..
            })
        ));
        data_set.members[0].data_object = "Mod.part".into();
        assert_eq!(check_data_set!(Some(Required)), Ok(()));
        assert_eq!(
            check_data_set_paths!(),
            Err(NsdSclTypeError::InvalidDataSetMember(
                data_set.members[0].span
            ))
        );
        data_set.members[0].logical_device = "other".into();
        assert!(matches!(
            check_data_set!(Some(Required)),
            Err(NsdSclTypeError::DataSetPresence {
                observation: Some(NsdPresenceObservation { present: false, .. }),
                ..
            })
        ));
        macro_rules! check_tree {
            () => {
                check_tree!(false)
            };
            ($cancelled:expr) => {
                bundle.validate_scl_logical_node_tree_with_policy(
                    namespace,
                    &scl,
                    "ln0",
                    Some(&mut |_| Some(Required)),
                    NsdSclCdcPolicy {
                        basic_types: Some(&mut Some),
                        ..NsdSclCdcPolicy::default()
                    },
                    &mut || $cancelled,
                )
            };
        }
        assert_eq!(check_tree!(), Ok(()));
        let mut runtime = crate::runtime::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let instance = &mut runtime.ieds[0].access_points[0].logical_devices[0].logical_nodes[0];
        macro_rules! check_instance {
            () => {
                bundle.validate_scl_logical_node_instance_with_policy(
                    namespace,
                    &scl,
                    instance,
                    Some(&mut |_| Some(Required)),
                    NsdSclCdcPolicy {
                        basic_types: Some(&mut Some),
                        ..Default::default()
                    },
                    &mut || false,
                )
            };
        }
        assert_eq!(
            bundle.validate_scl_logical_node_presence(
                namespace,
                &scl,
                instance,
                NsdPresenceProfile::default(),
                &mut || false
            ),
            Ok(())
        );
        let mut missing = scl.clone();
        missing.logical_node_types[0].data_objects.clear();
        assert!(matches!(
            bundle.validate_scl_logical_node_presence(
                namespace,
                &missing,
                instance,
                NsdPresenceProfile::default(),
                &mut || false
            ),
            Err(NsdSclTypeError::PresenceViolation { .. })
        ));
        assert_eq!(check_instance!(), Ok(()));
        instance.class = "XCBR".into();
        assert_eq!(
            check_instance!(),
            Err(NsdSclTypeError::InstanceClassMismatch {
                instance: "XCBR",
                template: "LLN0"
            })
        );
        instance.class = "LLN0".into();
        let mut checkpoints = 0;
        assert_eq!(
            check_tree!({
                checkpoints += 1;
                false
            }),
            Ok(())
        );
        assert!(checkpoints > 1);
        for mut remaining in 1..=checkpoints {
            assert_eq!(
                check_tree!({
                    remaining -= 1;
                    remaining == 0
                }),
                Err(NsdSclTypeError::Cancelled)
            );
        }
        let type_model::DataObjectMember::Attribute(attribute) =
            &mut scl.data_object_types[0].members[0]
        else {
            panic!("expected attribute");
        };
        attribute.basic_type = "INT32".into();
        assert!(
            matches!(check_tree!(), Err(NsdSclTypeError::ObjectTree { object: "Mod", error })
            if matches!(*error, NsdSclCdcError::Mismatch { member: "stVal", field: "bType", .. }))
        );
        assert!(matches!(
            check_instance!(),
            Err(NsdSclTypeError::ObjectTree { object: "Mod", .. })
        ));
        check_presence(&scl, Some(Required)).unwrap();
        assert!(
            check_presence(&scl, Some(Forbidden))
                .unwrap_err()
                .contains("PresenceViolation")
        );
        assert!(
            check_presence(&scl, None)
                .unwrap_err()
                .contains("UnsupportedPresence")
        );
        let removed = scl.logical_node_types[0].data_objects.pop().unwrap();
        assert!(
            check_presence(&scl, Some(Required))
                .unwrap_err()
                .contains("present: false")
        );
        check_presence(&scl, Some(Optional)).unwrap();
        check_presence(&scl, Some(Forbidden)).unwrap();
        scl.logical_node_types[0].data_objects.push(removed);
        assert_eq!(
            bundle.validate_scl_logical_node_type_cancellable(namespace, &scl, "ln0", &mut || true),
            Err(NsdSclTypeError::Cancelled)
        );
        scl.data_object_types[0].cdc = "DPS".into();
        assert_eq!(
            bundle.validate_scl_logical_node_type(namespace, &scl, "ln0"),
            Err(NsdSclTypeError::CdcMismatch {
                object: "Mod",
                expected: "SPS",
                actual: "DPS"
            })
        );
        scl.logical_node_types[0].data_objects[0].name = "Other".into();
        assert_eq!(
            bundle.validate_scl_logical_node_type(namespace, &scl, "ln0"),
            Err(NsdSclTypeError::UnknownObject("Other"))
        );
        scl.logical_node_types[0].class = "Base".into();
        assert_eq!(
            bundle.validate_scl_logical_node_type(
                bundle.documents()[0].namespace.manifest.into(),
                &scl,
                "ln0"
            ),
            Err(NsdSclTypeError::AbstractClass("Base"))
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the related namespace fixtures and their acceptance matrix together"
    )]
    fn validates_explicit_scl_enumeration_pairs() {
        use crate::type_model::{DataAttributeType, DataObjectMember, EnumType, EnumValue};
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="types" version="2007" revision="B">
          <Enumerations><Enumeration name="TestKind"><Literal name="negative" literalVal="-1"/><Literal name="positive" literalVal="2"/></Enumeration></Enumerations>
          <BasicTypes><BasicType name="Flag"/></BasicTypes>
          <ConstructedAttributes><ConstructedAttribute name="Shape">
            <SubDataAttribute name="mode" type="TestKind" typeKind="ENUMERATED" presCond="Explicit"/>
            <SubDataAttribute name="flag" type="Flag"/>
          </ConstructedAttribute></ConstructedAttributes>
          <PresenceConditions><PresenceCondition name="Explicit"/></PresenceConditions>
        </NS>"#;
        let dependency = import(
            xml,
            NsdManifest {
                id: "types",
                ..manifest(xml)
            },
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let root = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <DependsOn id="types" version="2007" revision="B"/>
          <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="TestKind" typeKind="ENUMERATED" fc="ST"/>
            <DataAttribute name="structured" type="Shape" typeKind="CONSTRUCTED" fc="ST" presCond="Explicit"/></CDC></CDCs>
        </NS>"#;
        let document = import(root, manifest(root), XmlLimits::default(), |_| {
            Ok::<_, ()>(())
        })
        .unwrap();
        let bundle = document
            .validated_dependency_catalogs(
                &[dependency],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 2,
                        max_dependencies: 1,
                        max_classes: 0,
                        max_data_objects: 0,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 2,
                    max_attribute_types: 3,
                    max_attribute_members: 4,
                    max_presence_conditions: 1,
                },
                0,
                0,
            )
            .unwrap();
        let mut model = crate::type_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            crate::type_model::TypeModelLimits::default(),
        )
        .unwrap();
        model.enum_types.push(EnumType {
            id: "local-id".into(),
            values: vec![
                EnumValue {
                    ordinal: 2,
                    value: "positive".into(),
                },
                EnumValue {
                    ordinal: -1,
                    value: "negative".into(),
                },
            ],
        });
        let namespace = document.manifest().into();
        macro_rules! check_cdc {
            () => {
                bundle.validate_scl_data_object_type_with_exact_enums(
                    namespace,
                    &model,
                    "sps",
                    None,
                    &mut || false,
                )
            };
        }
        assert!(matches!(
            check_cdc!(),
            Err(NsdSclCdcError::Mismatch { field: "bType", .. })
        ));
        let DataObjectMember::Attribute(attribute) = &mut model.data_object_types[0].members[0]
        else {
            panic!("expected attribute");
        };
        attribute.basic_type = "Enum".into();
        attribute.type_id = Some("local-id".into());
        attribute.initial_values[0].lexical = "positive".into();
        let check_initials = |model: &crate::type_model::TypeModel| {
            bundle
                .validate_scl_data_object_tree_presence_with_services(
                    namespace,
                    model,
                    "sps",
                    None,
                    Default::default(),
                    None,
                    &|_| Some(NsdPresenceRequirement::Optional),
                    &mut || false,
                )
                .map_err(|e| match e {
                    NsdSclCdcError::Enumeration {
                        member,
                        error: NsdSclEnumError::DuplicateInitialGroup(group),
                    } => (member.to_string(), group),
                    other => panic!("unexpected CDC diagnostic {other:?}"),
                })
        };
        assert_eq!(check_initials(&model), Ok(()));
        for group in [None, Some(2)] {
            let mut edited = model.clone();
            let DataObjectMember::Attribute(attr) = &mut edited.data_object_types[0].members[0]
            else {
                unreachable!()
            };
            attr.initial_values[0].setting_group = group;
            attr.initial_values.push(attr.initial_values[0].clone());
            assert_eq!(check_initials(&edited), Err(("stVal".into(), group)));
        }
        assert_eq!(check_cdc!(), Ok(()));
        macro_rules! check {
            ($cancelled:expr) => {
                bundle.validate_scl_enum_type(
                    bundle.documents()[0].namespace.manifest.into(),
                    "TestKind",
                    &model,
                    "local-id",
                    &mut || $cancelled,
                )
            };
        }
        assert_eq!(check!(false), Ok(()));
        assert_eq!(check!(true), Err(NsdSclEnumError::Cancelled));
        let mut checkpoints = 0;
        assert_eq!(
            check!({
                checkpoints += 1;
                false
            }),
            Ok(())
        );
        for mut remaining in 1..=checkpoints {
            assert_eq!(
                check!({
                    remaining -= 1;
                    remaining == 0
                }),
                Err(NsdSclEnumError::Cancelled)
            );
        }
        model.enum_types[0].values[1].value = "different".into();
        assert!(matches!(
            check_cdc!(),
            Err(NsdSclCdcError::Enumeration {
                member: "stVal",
                error: NsdSclEnumError::Literal { ordinal: -1, .. },
            })
        ));
        assert_eq!(
            check!(false),
            Err(NsdSclEnumError::Literal {
                ordinal: -1,
                expected: "negative",
                actual: "different",
            })
        );
        model.enum_types[0].values.pop();
        assert_eq!(check!(false), Err(NsdSclEnumError::MissingOrdinal(-1)));
        model.enum_types[0].values.push(EnumValue {
            ordinal: -1,
            value: "negative".into(),
        });
        model.enum_types[0].values.push(EnumValue {
            ordinal: 3,
            value: "extra".into(),
        });
        assert_eq!(check!(false), Err(NsdSclEnumError::UnexpectedOrdinal(3)));
        model.enum_types[0].values[2].ordinal = 2;
        assert_eq!(check!(false), Err(NsdSclEnumError::DuplicateOrdinal(2)));

        model.enum_types[0].values.pop();
        let DataObjectMember::Attribute(mut mode) = model.data_object_types[0].members.remove(0)
        else {
            panic!("expected attribute");
        };
        let mut structured = mode.clone();
        structured.name = "structured".into();
        structured.basic_type = "Struct".into();
        structured.type_id = Some("local-structure".into());
        mode.name = "mode".into();
        mode.functional_constraint = None;
        model.data_object_types[0]
            .members
            .push(DataObjectMember::Attribute(structured));
        macro_rules! check_structure {
            () => {
                bundle.validate_scl_data_object_type_with_attribute_structure(
                    namespace,
                    &model,
                    "sps",
                    None,
                    &mut || false,
                )
            };
        }
        assert_eq!(
            check_structure!(),
            Err(NsdSclCdcError::StructuredType("local-structure"))
        );
        model.data_attribute_types.push(DataAttributeType {
            id: "local-structure".into(),
            attributes: vec![mode],
        });
        {
            let mut edited = model.clone();
            let mut direct = edited.data_attribute_types[0].attributes[0].clone();
            direct.name = "stVal".into();
            direct.functional_constraint = Some("ST".into());
            edited.data_object_types[0]
                .members
                .insert(0, DataObjectMember::Attribute(direct));
            let check = |m| {
                bundle.validate_scl_data_object_tree_presence_with_services(
                    namespace,
                    m,
                    "sps",
                    None,
                    Default::default(),
                    None,
                    &|_| Some(NsdPresenceRequirement::Optional),
                    &mut || false,
                )
            };
            edited.data_attribute_types[0].attributes[0].initial_values[0].lexical =
                " negative ".into();
            assert_eq!(check(&edited), Ok(()));
            let mut invalid = edited.clone();
            invalid.data_attribute_types[0].attributes[0].initial_values[0].lexical =
                "missing".into();
            assert_eq!(
                check(&invalid),
                Err(NsdSclCdcError::Enumeration {
                    member: "mode",
                    error: NsdSclEnumError::InitialValue("missing"),
                })
            );
        }
        {
            let mut edited = model.clone();
            let values = &mut edited.data_attribute_types[0].attributes[0].initial_values;
            values.push(values[0].clone());
            values[1].setting_group = Some(2);
            assert_eq!(check_initials(&edited), Ok(()));
            let values = &mut edited.data_attribute_types[0].attributes[0].initial_values;
            values.push(values[1].clone());
            assert_eq!(check_initials(&edited), Err(("mode".into(), Some(2))));
        }
        assert_eq!(check_structure!(), Ok(()));
        let mut flag = model.data_attribute_types[0].attributes[0].clone();
        flag.name = "flag".into();
        flag.basic_type = "BOOLEAN".into();
        flag.type_id = None;
        model.data_attribute_types[0].attributes.push(flag);
        macro_rules! check_basic {
            ($mapping:expr) => {
                bundle.validate_scl_data_object_type_with_basic_types(
                    namespace,
                    &model,
                    "sps",
                    None,
                    $mapping,
                    &mut || false,
                )
            };
        }
        let mapping = |ty| (ty == "Flag").then_some("BOOLEAN");
        assert_eq!(check_basic!(mapping), Ok(()));
        let mut direct_checks = 0;
        let mut nested_checks = 0;
        let mut basic_checks = 0;
        assert_eq!(
            bundle.validate_scl_data_object_type_with_policy(
                namespace,
                &model,
                "sps",
                None,
                NsdSclCdcPolicy {
                    member_presence: Some(&mut |member| {
                        assert_eq!(member.name, "structured");
                        direct_checks += 1;
                        Some(NsdPresenceRequirement::Required)
                    }),
                    subattribute_presence: Some(&mut |ty, member| {
                        assert_eq!((ty, member.name), ("Shape", "mode"));
                        nested_checks += 1;
                        Some(NsdPresenceRequirement::Required)
                    }),
                    basic_types: Some(&mut |ty| {
                        basic_checks += 1;
                        mapping(ty)
                    }),
                },
                &mut || false,
            ),
            Ok(())
        );
        assert_eq!((direct_checks, nested_checks, basic_checks), (1, 1, 1));
        assert_eq!(
            check_basic!(|_| None),
            Err(NsdSclCdcError::UnmappedBasicType {
                member: "flag",
                nsd_type: "Flag",
            })
        );
        model.data_attribute_types[0].attributes[1].basic_type = "INT32".into();
        assert_eq!(
            check_basic!(mapping),
            Err(NsdSclCdcError::Mismatch {
                member: "flag",
                field: "bType",
                expected: "BOOLEAN",
                actual: Some("INT32"),
            })
        );
        model.enum_types[0].values[1].value = "different".into();
        assert!(matches!(
            check_structure!(),
            Err(NsdSclCdcError::Enumeration {
                member: "mode",
                error: NsdSclEnumError::Literal { ordinal: -1, .. },
            })
        ));
        model.data_attribute_types[0].attributes[0].name = "unexpected".into();
        assert_eq!(
            check_structure!(),
            Err(NsdSclCdcError::StructuredMember {
                type_id: "local-structure",
                member: "unexpected",
                duplicate: false,
            })
        );
        model.data_attribute_types[0].attributes.clear();
        let error = bundle.validate_scl_data_object_type_with_subattribute_presence(
            namespace,
            &model,
            "sps",
            None,
            |ty, member| {
                assert_eq!((ty, member.name), ("Shape", "mode"));
                Some(NsdPresenceRequirement::Required)
            },
            &mut || false,
        );
        assert_eq!(
            error,
            Err(NsdSclCdcError::SubattributePresence {
                type_id: "local-structure",
                member: "mode",
                condition: "Explicit",
                observation: Some(NsdPresenceObservation {
                    requirement: NsdPresenceRequirement::Required,
                    present: false,
                }),
            })
        );
        assert_eq!(
            bundle.validate_scl_data_object_type_with_subattribute_presence(
                namespace,
                &model,
                "sps",
                None,
                |_, _| Some(NsdPresenceRequirement::Forbidden),
                &mut || false,
            ),
            Ok(())
        );
    }

    #[test]
    #[allow(
        deprecated,
        reason = "regression coverage for the legacy explicit DataSet mapping"
    )]
    #[allow(
        clippy::result_large_err,
        clippy::too_many_lines,
        reason = "Keep error storage inline without adding allocation. Keep the ordered steps together"
    )]
    fn inherited_ln_objects_and_local_objects_share_the_effective_group() {
        let input = include_bytes!("../tests/fixtures/v1/ed2_1.cid");
        let policy =
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1);
        let runtime = crate::runtime::generate(
            input,
            crate::model::DocumentKind::Cid,
            policy,
            Default::default(),
        )
        .unwrap();
        let instance = &runtime.ieds[0].access_points[0].logical_devices[0].logical_nodes[0];
        let mut model = crate::type_model::generate(
            input,
            crate::model::DocumentKind::Cid,
            policy,
            Default::default(),
        )
        .unwrap();
        let object = model.logical_node_types[0].data_objects[0].clone();
        for rule in ["AllOnlyOneGroup", "AllAtLeastOneGroup", "AtMostOne"] {
            let xml = format!(
                r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
            <LNClasses><AbstractLNClass name="Base"><DataObject name="Mod" type="SPS" presCond="{rule}" presCondArgs="1" dsPresCond="{rule}" dsPresCondArgs="2"/></AbstractLNClass>
            <LNClass name="LLN0" base="Base"><DataObject name="Other" type="SPS" presCond="{rule}" presCondArgs="1" dsPresCond="{rule}" dsPresCondArgs="1"/><DataObject name="Alt" type="SPS" presCond="{rule}" presCondArgs="2" dsPresCond="{rule}" dsPresCondArgs="1"/></LNClass></LNClasses>
            <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC></CDCs><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions><PresenceCondition name="{rule}"/></PresenceConditions></NS>"#
            );
            let xml = if rule == "AtMostOne" {
                xml.replace(r#" presCondArgs="1""#, "")
                    .replace(r#" presCondArgs="2""#, "")
                    .replace(r#" dsPresCondArgs="1""#, "")
                    .replace(r#" dsPresCondArgs="2""#, "")
            } else {
                xml
            };
            let valid = |mask: u8, derived: bool| match rule {
                "AtMostOne" => mask.count_ones() <= 1,
                _ if mask == 7 => rule == "AllAtLeastOneGroup",
                _ if derived => matches!(mask, 1 | 6),
                _ => matches!(mask, 3 | 4),
            };
            let xml = xml.as_bytes();
            let doc = import(
                xml,
                manifest(xml),
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
            let bundle = doc
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 2,
                            max_data_objects: 3,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 1,
                        max_attribute_types: 1,
                        max_attribute_members: 0,
                        max_presence_conditions: 1,
                    },
                    2,
                    3,
                )
                .unwrap();
            let mut document = crate::engineering::EngineeringDocument::parse(
                input,
                crate::model::DocumentKind::Cid,
                policy,
                Default::default(),
            )
            .unwrap();
            let (node_index, _) = document.elements("LN0").next().unwrap();
            let entry = document.data_sets[0].members[0].clone();
            model.logical_node_types[0].data_objects = ["Mod", "Other", "Alt"]
                .map(|name| {
                    let mut o = object.clone();
                    o.name = name.into();
                    o
                })
                .into();
            for mask in 0..8 {
                document.data_sets[0].members = ["Mod", "Other", "Alt"]
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, name)| {
                        let mut e = entry.clone();
                        e.data_object = (*name).into();
                        e
                    })
                    .collect();
                use NsdPresenceRequirement::{Forbidden, Optional, Required};
                let sibling_rule = DataSetSiblingRule {
                    object: "Alt",
                    sibling: "Mod",
                    when_present: Required,
                    when_absent: Forbidden,
                };
                let validate = |rules: &[DataSetSiblingRule<'_>]| {
                    validate_data_set_siblings(
                        &document,
                        &model,
                        (0, node_index),
                        rules,
                        &mut || false,
                    )
                };
                assert_eq!(
                    validate(&[sibling_rule]).is_ok(),
                    (mask & 4 != 0) == (mask & 1 != 0)
                );
                assert!(matches!(
                    validate(&[DataSetSiblingRule {
                        sibling: "Missing",
                        ..sibling_rule
                    }]),
                    Err(NsdSclTypeError::DataSetSibling {
                        observation: None,
                        ..
                    })
                ));
                let mut foreign = entry.clone();
                foreign.logical_node = "OtherLN1".into();
                foreign.data_object = "Mod".into();
                document.data_sets[0].members.push(foreign);
                assert_eq!(
                    validate_data_set_siblings(
                        &document,
                        &model,
                        (0, node_index),
                        &[DataSetSiblingRule {
                            when_absent: Optional,
                            ..sibling_rule
                        }],
                        &mut || false
                    )
                    .is_ok(),
                    mask & 1 == 0 || mask & 4 != 0
                );
                let result = bundle.validate_scl_data_set_groups(
                    doc.manifest().into(),
                    &document,
                    &model,
                    (0, node_index),
                    Default::default(),
                    None,
                    &mut || false,
                );
                if valid(mask, true) {
                    assert_eq!(result, Ok(()));
                } else {
                    assert!(
                        matches!(result, Err(NsdSclTypeError::DataSetPresence { .. })),
                        "{result:?}"
                    );
                }
            }
            for mask in 0..8 {
                model.logical_node_types[0].data_objects = ["Mod", "Other", "Alt"]
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, name)| {
                        let mut o = object.clone();
                        o.name = name.into();
                        o
                    })
                    .collect();
                let derived = bundle.validate_derived_statistics_type(
                    doc.manifest().into(),
                    &model,
                    "ln0",
                    Default::default(),
                    &mut || false,
                );
                assert_eq!(derived.is_ok(), valid(mask, true), "{derived:?}");
                let result = bundle.validate_scl_logical_node_presence(
                    doc.manifest().into(),
                    &model,
                    instance,
                    Default::default(),
                    &mut || false,
                );
                if valid(mask, false) {
                    assert_eq!(result, Ok(()));
                } else {
                    assert!(
                        matches!(result, Err(NsdSclTypeError::PresenceViolation { .. })),
                        "{result:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        clippy::too_many_lines,
        reason = "Keep error storage inline without adding allocation. Keep the ordered steps together"
    )]
    fn grouped_device_resolves_root_presence_on_objects_and_members() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><LNClasses><LNClass name="GGIO"><DataObject name="Mod" type="SPS"/><DataObject name="RootOnly" type="SPS" presCond="MOrootLD" dsPresCond="MOrootLD"/></LNClass></LNClasses><CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/><DataAttribute name="extra" type="BOOLEAN" fc="ST" presCond="MOrootLD"/></CDC></CDCs><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions><PresenceCondition name="MOrootLD"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 2,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 2,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 1,
                },
                1,
                2,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace("</LN0>", r#"<DOI name="GrRef"><DAI name="setSrcRef"><Val>@Parent</Val></DAI></DOI></LN0><LN lnClass="GGIO" inst="1" lnType="child"/>"#)
            .replace("</Server>", r#"<LDevice inst="Parent"><LN0 lnClass="LLN0" inst="" lnType="ln0"/></LDevice></Server>"#)
            .replace("</LNodeType>", r#"<DO name="GrRef" type="org"/></LNodeType><LNodeType id="child" lnClass="GGIO"><DO name="Mod" type="sps"/></LNodeType><DOType id="org" cdc="ORG"><DA name="setSrcRef" bType="ObjRef" fc="SP"/></DOType>"#);
        for (reference, resolved) in [
            ("@Parent", true),
            ("@LD0", false),
            ("Other/LLN0", false),
            ("@Missing", false),
        ] {
            let model = crate::instance_model::generate(
                source.replace("@Parent", reference).as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let index = model
                .logical_nodes
                .iter()
                .position(|n| n.name == "GGIO1")
                .unwrap();
            let ordinary = |root| {
                bundle.validate_scl_instance_presence_with_services(
                    doc.manifest().into(),
                    &model,
                    index,
                    Default::default(),
                    root,
                    &|_| None,
                    &|_| None,
                    &mut || false,
                )
            };
            assert_eq!(ordinary(None).is_ok(), resolved, "{reference}");
            assert!(ordinary(Some(false)).is_ok());
            assert!(ordinary(Some(true)).is_err());
            if reference == "@Missing" {
                assert!(
                    matches!(ordinary(None), Err(NsdSclTypeError::InstanceGrouping(i, _)) if i == index)
                );
            }
            assert_eq!(
                bundle
                    .validate_derived_statistics_instance(
                        doc.manifest().into(),
                        &model,
                        index,
                        Default::default(),
                        None,
                        &|_| None,
                        &mut || false
                    )
                    .is_ok(),
                resolved
            );
            if resolved {
                for derived in [false, true] {
                    let validate = |cancelled: &mut dyn FnMut() -> bool| {
                        if derived {
                            bundle.validate_derived_statistics_instance(
                                doc.manifest().into(),
                                &model,
                                index,
                                Default::default(),
                                None,
                                &|_| None,
                                cancelled,
                            )
                        } else {
                            bundle.validate_scl_instance_presence_with_services(
                                doc.manifest().into(),
                                &model,
                                index,
                                Default::default(),
                                None,
                                &|_| None,
                                &|_| None,
                                cancelled,
                            )
                        }
                    };
                    let mut total = 0;
                    validate(&mut || {
                        total += 1;
                        false
                    })
                    .unwrap();
                    for stop in 1..=total {
                        let mut polls = 0;
                        assert!(
                            matches!(
                                validate(&mut || {
                                    polls += 1;
                                    polls == stop
                                }),
                                Err(NsdSclTypeError::Cancelled)
                            ),
                            "derived={derived}, stop={stop}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn ordinary_instance_root_and_additional_service_conditions() {
        use NsdPresenceRequirement::{Optional, Required};
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/>
        <DataObject name="RootOnly" type="SPS" presCond="MOrootLD"/>
        <DataObject name="Extra" type="SPS" presCond="LocalPolicy"/></LNClass></LNClasses>
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC></CDCs>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions>
        <PresenceCondition name="MOrootLD"/><PresenceCondition name="LocalPolicy"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 3,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 1,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 2,
                },
                1,
                3,
            )
            .unwrap();
        let model = crate::instance_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let check = |root, requirement| {
            bundle.validate_scl_instance_presence_with_services(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                root,
                &|_| None,
                &|object| {
                    assert_eq!(object.name, "Extra");
                    requirement
                },
                &mut || false,
            )
        };
        assert_eq!(check(Some(false), Some(Optional)), Ok(()));
        for (root, req, expected) in [(true, Optional, "RootOnly"), (false, Required, "Extra")] {
            assert!(
                matches!(check(Some(root), Some(req)), Err(NsdSclTypeError::PresenceViolation { object, .. }) if object.name == expected)
            );
        }
        assert!(
            matches!(check(None, Some(Optional)), Err(NsdSclTypeError::UnsupportedPresence(object)) if object.name == "RootOnly")
        );
        assert!(
            matches!(check(Some(false), None), Err(NsdSclTypeError::UnsupportedPresence(object)) if object.name == "Extra")
        );
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        clippy::too_many_lines,
        reason = "Keep error storage inline without adding allocation. Keep the ordered steps together"
    )]
    fn cdc_and_constructed_members_use_the_owning_ln_and_device_facts() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/></LNClass></LNClasses>
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST" presCond="MFln0"/>
        <DataAttribute name="detail" type="Details" typeKind="CONSTRUCTED" fc="CF"/></CDC></CDCs>
        <ConstructedAttributes><ConstructedAttribute name="Details"><SubDataAttribute name="flag" type="BOOLEAN" presCond="MOrootLD"/></ConstructedAttribute></ConstructedAttributes>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions><PresenceCondition name="MFln0"/><PresenceCondition name="MOrootLD"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 1,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 2,
                    max_attribute_types: 2,
                    max_attribute_members: 1,
                    max_presence_conditions: 2,
                },
                1,
                1,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace(
                "</DOType>",
                r#"<DA name="detail" type="D" bType="Struct" fc="CF"/></DOType>"#,
            )
            .replace(
                "</DataTypeTemplates>",
                r#"<DAType id="D"><BDA name="flag" bType="BOOLEAN"/></DAType></DataTypeTemplates>"#,
            );
        let model = crate::instance_model::generate(
            source.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let check = |root| {
            bundle.validate_scl_instance_presence_with_policy(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                root,
                &|_| None,
                Default::default(),
                &mut || false,
            )
        };
        assert_eq!(check(Some(true)), Ok(()));
        assert_eq!(check(Some(false)), Ok(()));
        assert!(
            matches!(check(None), Err(NsdSclTypeError::ObjectTree {error, ..})
            if matches!(*error, NsdSclCdcError::SubattributePresence {condition:"MOrootLD", observation:None, ..}))
        );
        for condition in ["MFln0", "MOrootLD"] {
            let source = core::str::from_utf8(xml).unwrap().replace(
                &alloc::format!(r#"presCond="{condition}""#),
                &alloc::format!(r#"presCond="{condition}" presCondArgs="unused""#),
            );
            let bytes = source.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            let invalid = doc
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 1,
                            max_data_objects: 1,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 2,
                        max_attribute_types: 2,
                        max_attribute_members: 1,
                        max_presence_conditions: 2,
                    },
                    1,
                    1,
                )
                .unwrap();
            let result = invalid.validate_scl_instance_presence_with_policy(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                Some(true),
                &|_| None,
                NsdInstanceServicePolicy {
                    object: None,
                    member: Some(&|_, _| panic!("unexpected policy call")),
                },
                &mut || false,
            );
            assert!(
                matches!(result, Err(NsdSclTypeError::ObjectTree {error, ..})
                if matches!(*error, NsdSclCdcError::UnsupportedPresence {condition:"MFln0", ..}
                    | NsdSclCdcError::SubattributePresence {condition:"MOrootLD", observation:None, ..}))
            );
        }
    }

    #[test]
    #[ignore = "requires OPENIEC61850_UPSTREAM_EXAMPLES pointing to the pinned examples"]
    fn upstream_setting_conditions_use_sg_demo_value_constraints() {
        let examples =
            std::path::PathBuf::from(std::env::var_os("OPENIEC61850_UPSTREAM_EXAMPLES").unwrap());
        let source =
            std::fs::read(examples.join("server_example_setting_groups/sg_demo.cid")).unwrap();
        let edition =
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition1);
        let parse = |bytes: &[u8]| {
            crate::type_model::generate(
                bytes,
                crate::model::DocumentKind::Cid,
                edition,
                Default::default(),
            )
        };
        let error = parse(&source).unwrap_err();
        assert!(
            matches!(error.kind, crate::type_model::TypeModelErrorKind::DuplicateIdentifier("DOType", ref id) if id == "SPS")
        );
        // Only the setting templates and their DAType are needed for direct CDC validation.
        let original = core::str::from_utf8(&source).unwrap();
        let mut selected = alloc::string::String::from(
            r#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL"><Header id="settings"/><DataTypeTemplates>"#,
        );
        for (tag, ids) in [
            (
                "DOType",
                &["ASG", "ASG_SG", "ASG_SE", "ING", "ING_SG", "ING_SE", "SPG"][..],
            ),
            ("DAType", &["AnalogueValue_1"][..]),
        ] {
            let open = format!("<{tag} ");
            let close = format!("</{tag}>");
            for element in original.split(&open).skip(1) {
                let (body, _) = element.split_once(&close).unwrap();
                let (attributes, _) = body.split_once('>').unwrap();
                if ids.iter().any(|id| {
                    attributes
                        .split_ascii_whitespace()
                        .any(|attr| attr == format!(r#"id="{id}""#))
                }) {
                    selected.push_str(&open);
                    selected.push_str(body);
                    selected.push_str(&close);
                }
            }
        }
        selected.push_str("</DataTypeTemplates></SCL>");
        let model = parse(selected.as_bytes()).unwrap();
        for (cdc, value, id, grouped) in [
            ("ASG", "setMag", "ASG", false),
            ("ASG", "setMag", "ASG_SG", true),
            ("ASG", "setMag", "ASG_SE", true),
            ("ING", "setVal", "ING", false),
            ("ING", "setVal", "ING_SG", true),
            ("ING", "setVal", "ING_SE", true),
            ("SPG", "setVal", "SPG", false),
        ] {
            verify_setting_fc(&model, cdc, value, id, grouped);
        }
    }

    #[test]
    #[ignore = "requires UNISECREF615.cid alongside OPENIEC61850_REF630_CID"]
    fn vendor_setting_conditions_use_declared_value_constraints() {
        let path = std::path::PathBuf::from(std::env::var_os("OPENIEC61850_REF630_CID").unwrap())
            .with_file_name("UNISECREF615.cid");
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(&bytes)),
            "e0896fd5a483546e10584de11c450ed4d67db1f2b3582cad4c2125dd4919c48d"
        );
        let model = crate::type_model::generate(
            &bytes,
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_0),
            Default::default(),
        )
        .unwrap();
        for (cdc, value, id, grouped) in [
            ("ENG", "setVal", "ABBIED600_Rev2_ENG_SG_TypTmRs_e", true),
            (
                "ENG",
                "setVal",
                "ABBIED600_Rev2_ENG_SP_OpModSG_e_#LIB2",
                false,
            ),
            ("VSG", "setVal", "ABBIED600_Rev1_VSG_2_e_#LIB1", false),
            ("ORG", "setSrcRef", "ABBIED600_Rev4_ORG_SP_1", false),
            ("TSG", "setCal", "ABBIED600_Rev3_TSG_SP_setCal", false),
        ] {
            verify_setting_fc(&model, cdc, value, id, grouped);
        }
    }

    fn verify_setting_fc(
        model: &crate::type_model::TypeModel,
        cdc: &str,
        value: &str,
        id: &str,
        grouped: bool,
    ) {
        for condition in ["MFsg", "MFnsg"] {
            let xml = format!(
                r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
            <CDCs><CDC name="{cdc}"><DataAttribute name="{value}" type="T" presCond="{condition}"/><DataAttribute name="dataNs" type="T" fc="EX"/></CDC></CDCs>
            <BasicTypes><BasicType name="T"/></BasicTypes><PresenceConditions>
            <PresenceCondition name="{condition}"/></PresenceConditions></NS>"#
            );
            let bytes = xml.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            let bundle = doc
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 0,
                            max_data_objects: 0,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 2,
                        max_attribute_types: 1,
                        max_attribute_members: 0,
                        max_presence_conditions: 1,
                    },
                    0,
                    0,
                )
                .unwrap();
            let result = bundle.validate_scl_data_object_presence(
                doc.manifest().into(),
                model,
                id,
                None,
                Default::default(),
                None,
                &mut || false,
            );
            if grouped == (condition == "MFsg") {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(NsdSclCdcError::PresenceViolation { .. })),
                    "{id}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn setting_value_uses_its_own_fc_copy_for_presence_and_type() {
        let xml = r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <CDCs><CDC name="ING"><DataAttribute name="__setVal" type="INT32" fc="SE" presCond="MFsg"/>
        <DataAttribute name="setVal" type="INT32" fc="SP" presCond="MFnsg"/>
        <DataAttribute name="_setVal" type="INT16" fc="SG" presCond="MFsg"/></CDC></CDCs>
        <BasicTypes><BasicType name="INT32"/><BasicType name="INT16"/></BasicTypes>
        <PresenceConditions><PresenceCondition name="MFsg"/><PresenceCondition name="MFnsg"/></PresenceConditions></NS>"#;
        for (fc, basic, ambiguous, ok) in [
            ("SG", "INT16", false, true),
            ("SP", "INT32", false, true),
            ("SE", "INT32", false, true),
            ("SG", "INT32", false, false),
            ("CF", "INT32", false, false),
            ("SG", "INT16", true, false),
        ] {
            let xml = if ambiguous {
                xml.replace(r#"fc="SE""#, r#"fc="SG""#)
            } else {
                xml.to_string()
            };
            let bytes = xml.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            let bundle = doc
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 0,
                            max_data_objects: 0,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 3,
                        max_attribute_types: 2,
                        max_attribute_members: 0,
                        max_presence_conditions: 2,
                    },
                    0,
                    0,
                )
                .unwrap();
            let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
                .replace(r#"cdc="SPS""#, r#"cdc="ING""#)
                .replace(
                    r#"<DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"><Val>false</Val></DA>"#,
                    &format!(r#"<DA name="setVal" bType="{basic}" fc="{fc}"/>"#),
                );
            let model = crate::type_model::generate(
                source.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
            )
            .unwrap();
            let result = bundle
                .validate_scl_data_object_tree_presence(
                    doc.manifest().into(),
                    &model,
                    "sps",
                    None,
                    Default::default(),
                    None,
                    &mut || false,
                )
                .and_then(|()| {
                    bundle.validate_scl_data_object_tree_with_policy(
                        doc.manifest().into(),
                        &model,
                        "sps",
                        None,
                        NsdSclCdcPolicy {
                            basic_types: Some(&mut Some),
                            ..Default::default()
                        },
                        &mut || false,
                    )
                });
            assert_eq!(result.is_ok(), ok, "{fc} {basic}: {result:?}");
            if ambiguous {
                assert_eq!(
                    result,
                    Err(NsdSclCdcError::AmbiguousAttributeView("setVal"))
                );
            }
        }
    }

    #[test]
    fn separate_setting_variants_follow_the_value_fc() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <CDCs><CDC name="WRAP"><SubDataObject name="setting" type="ING"/></CDC><CDC name="ING" variant="plain"><DataAttribute name="setVal" type="INT32" fc="SP"/></CDC>
        <CDC name="ING" variant="group"><DataAttribute name="setVal" type="INT16" fc="SG"/></CDC>
        <CDC name="ING" variant="edit"><DataAttribute name="setVal" type="INT32" fc="SE"/></CDC></CDCs>
        <BasicTypes><BasicType name="INT32"/><BasicType name="INT16"/></BasicTypes></NS>"#;
        for duplicate_fc in [false, true] {
            let input = std::str::from_utf8(xml).unwrap().replace(
                "fc=\"SE\"",
                if duplicate_fc {
                    "fc=\"SG\""
                } else {
                    "fc=\"SE\""
                },
            );
            let data = input.as_bytes();
            let doc = import(data, manifest(data), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            let bundle = doc
                .validated_dependency_catalogs_for_variants(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 0,
                            max_data_objects: 0,
                        },
                        max_cdcs: 4,
                        max_cdc_members: 4,
                        max_attribute_types: 2,
                        max_attribute_members: 0,
                        max_presence_conditions: 0,
                    },
                    0,
                    0,
                    &mut || false,
                )
                .unwrap();
            for (fc, basic, variant, ok) in [
                ("SP", "INT32", None, true),
                ("SG", "INT16", None, !duplicate_fc),
                ("SE", "INT32", None, !duplicate_fc),
                ("SG", "INT32", None, false),
                ("CF", "INT32", None, false),
                ("SG", "INT16", Some("plain"), false),
                ("SG", "INT16", Some("group"), true),
            ] {
                let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
                    .replace(r#"cdc="SPS""#, r#"cdc="ING""#)
                    .replace(r#"<DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"><Val>false</Val></DA>"#,
                        &format!(r#"<DA name="setVal" bType="{basic}" fc="{fc}"/>"#));
                let source = source.replace("</DOType>", r#"</DOType><DOType id="wrapper" cdc="WRAP"><SDO name="setting" type="sps"/></DOType>"#);
                let model = crate::type_model::generate(
                    source.as_bytes(),
                    crate::model::DocumentKind::Cid,
                    crate::version::CompatibilityPolicy::Exact(
                        crate::version::SclEdition::Edition2_1,
                    ),
                    Default::default(),
                )
                .unwrap();
                let result = bundle.validate_scl_data_object_tree_with_policy(
                    doc.manifest().into(),
                    &model,
                    "sps",
                    variant,
                    NsdSclCdcPolicy {
                        basic_types: Some(&mut Some),
                        ..Default::default()
                    },
                    &mut || false,
                );
                assert_eq!(result.is_ok(), ok, "{fc} {basic} {variant:?}: {result:?}");
                if variant.is_none() {
                    let nested = bundle.validate_scl_data_object_tree_with_policy(
                        doc.manifest().into(),
                        &model,
                        "wrapper",
                        None,
                        NsdSclCdcPolicy {
                            basic_types: Some(&mut Some),
                            ..Default::default()
                        },
                        &mut || false,
                    );
                    assert_eq!(nested, result, "{fc} {basic}");
                }
                if variant.is_none() && (fc == "CF" || (duplicate_fc && fc != "SP")) {
                    assert!(matches!(
                        result,
                        Err(NsdSclCdcError::Cdc(NsdCdcReferenceError::Ambiguous("ING")))
                    ));
                }
            }
        }
    }

    #[test]
    #[allow(
        clippy::format_push_string,
        reason = "Format generated text in complete fragments"
    )]
    fn setting_conditions_follow_the_value_fc_of_each_cdc() {
        for (cdc, value) in [
            ("ASG", "setMag"),
            ("ING", "setVal"),
            ("SPG", "setVal"),
            ("ENG", "setVal"),
            ("VSG", "setVal"),
            ("ORG", "setSrcRef"),
            ("TSG", "setCal"),
        ] {
            let xml = format!(
                r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
            <CDCs><CDC name="{cdc}"><DataAttribute name="{value}" type="T"/>
            <DataAttribute name="grouped" type="T" fc="CF" presCond="MFsg"/>
            <DataAttribute name="single" type="T" fc="CF" presCond="MFnsg"/></CDC></CDCs>
            <BasicTypes><BasicType name="T"/></BasicTypes><PresenceConditions>
            <PresenceCondition name="MFsg"/><PresenceCondition name="MFnsg"/></PresenceConditions></NS>"#
            );
            let xml = xml.as_bytes();
            let document = import(
                xml,
                manifest(xml),
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
            let bundle = document
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 0,
                            max_data_objects: 0,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 3,
                        max_attribute_types: 1,
                        max_attribute_members: 0,
                        max_presence_conditions: 2,
                    },
                    0,
                    0,
                )
                .unwrap();
            for fc in ["SG", "SE", "SP", "CF"] {
                for mask in 0..4 {
                    let mut fields = format!(r#"<DA name="{value}" fc="{fc}" bType="INT32"/>"#);
                    for (bit, field) in [(1, "grouped"), (2, "single")] {
                        if mask & bit != 0 {
                            fields.push_str(&format!(
                                r#"<DA name="{field}" fc="CF" bType="INT32"/>"#
                            ));
                        }
                    }
                    let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
                        .replace(r#"cdc="SPS""#, &format!(r#"cdc="{cdc}""#))
                        .replace(r#"<DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"><Val>false</Val></DA>"#, &fields);
                    let model = crate::type_model::generate(
                        source.as_bytes(),
                        crate::model::DocumentKind::Cid,
                        crate::version::CompatibilityPolicy::Exact(
                            crate::version::SclEdition::Edition2_1,
                        ),
                        Default::default(),
                    )
                    .unwrap();
                    let result = bundle.validate_scl_data_object_presence(
                        document.manifest().into(),
                        &model,
                        "sps",
                        None,
                        Default::default(),
                        None,
                        &mut || false,
                    );
                    match (fc, mask) {
                        ("SG" | "SE", 1) | ("SP", 2) => result.unwrap(),
                        ("CF", _) => assert!(matches!(
                            result,
                            Err(NsdSclCdcError::UnsupportedPresence { .. })
                        )),
                        _ => assert!(matches!(
                            result,
                            Err(NsdSclCdcError::PresenceViolation { .. })
                        )),
                    }
                }
            }
        }
    }

    #[test]
    fn service_facts_preserve_unknowns_and_checked_arguments() {
        use NsdPresenceRequirement::{Forbidden, Optional, Required};
        use NsdServiceFact as F;
        for (rule, args, expected, yes, no) in [
            ("MOcond", Some("1"), F::Condition("1"), Required, Optional),
            ("MFcond", Some("1"), F::Condition("1"), Required, Forbidden),
            (
                "OFcond",
                Some("mirror"),
                F::Condition("mirror"),
                Optional,
                Forbidden,
            ),
            (
                "MOoperTm",
                None,
                F::TimeActivatedOperation,
                Required,
                Optional,
            ),
            ("MONamPlt", None, F::DifferentNameplate, Required, Optional),
            ("MORange", None, F::RangeSupervision, Required, Optional),
            ("OMSynPh", None, F::Synchrophasors, Required, Optional),
            ("MFsg", None, F::GroupedSetting, Required, Forbidden),
            ("MFnsg", None, F::UngroupedSetting, Required, Forbidden),
        ] {
            for (known, result) in [
                (Some(true), Some(yes)),
                (Some(false), Some(no)),
                (None, None),
            ] {
                assert_eq!(
                    service_fact_requirement(rule, args, |fact| {
                        assert_eq!(fact, expected);
                        known
                    }),
                    result
                );
            }
            let bad_args = if args.is_some() {
                None
            } else {
                Some("unexpected")
            };
            assert_eq!(service_fact_requirement(rule, bad_args, |_| panic!()), None);
        }
        for (rule, args) in [("MOcond", Some(" ")), ("vendor", None)] {
            assert_eq!(service_fact_requirement(rule, args, |_| panic!()), None);
        }
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        clippy::too_many_lines,
        reason = "Keep error storage inline without adding allocation. Keep the ordered steps together"
    )]
    fn instance_member_service_rules_distinguish_objects_sharing_a_type() {
        use NsdPresenceRequirement::{Forbidden, Required};
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS" presCond="M"/>
        <DataObject name="Second" type="SPS" presCond="Local" dsPresCond="MFcond" dsPresCondArgs="statistics"/></LNClass></LNClasses>
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST" presCond="Local"/></CDC></CDCs>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions>
        <PresenceCondition name="M"/><PresenceCondition name="Local"/><PresenceCondition name="MFcond"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 2,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 1,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 3,
                },
                1,
                2,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid").replace(
            "</LNodeType>",
            r#"<DO name="Second" type="sps"/></LNodeType>"#,
        );
        let model = crate::instance_model::generate(
            source.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let run = |second| {
            bundle.validate_scl_instance_presence_with_policy(
            doc.manifest().into(), &model, 0, Default::default(), None, &|_| None,
            NsdInstanceServicePolicy {
                object: Some(&|o| {assert_eq!(o.name, "Second"); Some(Required)}),
                member: Some(&|owner, member| {
                    assert!(matches!(member, NsdCdcServiceMember::Object("SPS", m) if m.name == "stVal"));
                    if owner == "Second" { second } else { Some(Required) }
                }),
            }, &mut || false)
        };
        assert_eq!(run(Some(Required)), Ok(()));
        assert!(
            matches!(run(Some(Forbidden)), Err(NsdSclTypeError::ObjectTree { object: "Second", error })
            if matches!(*error, NsdSclCdcError::PresenceViolation { member: "stVal", .. }))
        );
        assert!(
            matches!(run(None), Err(NsdSclTypeError::ObjectTree { object: "Second", error })
            if matches!(*error, NsdSclCdcError::UnsupportedPresence { condition: "Local", .. }))
        );

        let template = |scope, second, stop| {
            bundle.validate_scl_type_tree_presence(
                doc.manifest().into(),
                &model.types,
                "ln0",
                scope,
                Default::default(),
                &mut |_| (None, None, Default::default()),
                NsdInstanceServicePolicy {
                    object: Some(&|o| {
                        assert_eq!(o.name, "Second");
                        if scope == NsdObjectPresenceScope::DerivedStatistics {
                            Some(Required)
                        } else {
                            Some(Forbidden)
                        }
                    }),
                    member: Some(&|owner, _| {
                        if owner == "Second" {
                            second
                        } else {
                            Some(Required)
                        }
                    }),
                },
                &mut || stop,
            )
        };
        let stats = NsdObjectPresenceScope::DerivedStatistics;
        assert_eq!(template(stats, Some(Required), false), Ok(()));
        assert!(matches!(template(stats, Some(Forbidden), false),
            Err(NsdSclTypeError::ObjectTree { object: "Second", error })
            if matches!(*error, NsdSclCdcError::PresenceViolation { member: "stVal", .. })));
        assert!(matches!(template(stats, None, false),
            Err(NsdSclTypeError::ObjectTree { object: "Second", error })
            if matches!(*error, NsdSclCdcError::UnsupportedPresence { condition: "Local", .. })));
        assert_eq!(template(stats, None, true), Err(NsdSclTypeError::Cancelled));
        assert!(template(NsdObjectPresenceScope::Ordinary, Some(Required), false).is_err());
        let derived = |object_rule, second_member| {
            bundle.validate_scl_instance_tree_presence(
                doc.manifest().into(),
                &model,
                0,
                NsdObjectPresenceScope::DerivedStatistics,
                Default::default(),
                None,
                &|_| None,
                &|_| Default::default(),
                NsdInstanceServicePolicy {
                    object: Some(&|object| {
                        assert_eq!(
                            (object.name, object.data_set_presence_args),
                            ("Second", Some("statistics"))
                        );
                        object_rule
                    }),
                    member: Some(&|owner, _| {
                        if owner == "Second" {
                            second_member
                        } else {
                            Some(Required)
                        }
                    }),
                },
                &mut || false,
            )
        };
        let with_fact = |known| {
            bundle.validate_scl_instance_tree_presence(
                doc.manifest().into(),
                &model,
                0,
                NsdObjectPresenceScope::DerivedStatistics,
                Default::default(),
                None,
                &|_| None,
                &|_| Default::default(),
                NsdInstanceServicePolicy {
                    object: Some(&|object| {
                        service_fact_requirement(
                            object.data_set_presence?,
                            object.data_set_presence_args,
                            |fact| {
                                assert_eq!(
                                    (object.name, fact),
                                    ("Second", NsdServiceFact::Condition("statistics"))
                                );
                                known
                            },
                        )
                    }),
                    member: Some(&|_, _| Some(Required)),
                },
                &mut || false,
            )
        };
        assert_eq!(with_fact(Some(true)), Ok(()));
        assert!(
            matches!(with_fact(Some(false)), Err(NsdSclTypeError::DerivedPresence { observation: Some(o), .. }) if o.requirement == Forbidden)
        );
        assert!(matches!(
            with_fact(None),
            Err(NsdSclTypeError::DerivedPresence {
                observation: None,
                ..
            })
        ));
        assert_eq!(derived(Some(Required), Some(Required)), Ok(()));
        assert!(matches!(derived(Some(Forbidden), Some(Required)),
            Err(NsdSclTypeError::DerivedPresence { observation: Some(o), .. }) if o.requirement == Forbidden));
        assert!(matches!(
            derived(None, Some(Required)),
            Err(NsdSclTypeError::DerivedPresence {
                observation: None,
                ..
            })
        ));
        assert!(matches!(derived(Some(Required), Some(Forbidden)),
            Err(NsdSclTypeError::ObjectTree { object: "Second", error })
            if matches!(*error, NsdSclCdcError::PresenceViolation { member: "stVal", .. })));
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn substitution_profiles_are_scoped_to_objects_even_with_one_shared_type() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/>
        <DataObject name="Second" type="SPS"/></LNClass></LNClasses>
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/>
        <DataAttribute name="subEna" type="BOOLEAN" fc="SV" presCond="MFsubst"/></CDC></CDCs>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions>
        <PresenceCondition name="MFsubst"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 2,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 2,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 1,
                },
                1,
                2,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid").replace(
            "</LNodeType>",
            r#"<DO name="Second" type="sps"/></LNodeType>"#,
        );
        let model = crate::instance_model::generate(
            source.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let run = |second| {
            bundle.validate_scl_instance_presence_with_object_profiles(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                None,
                &|_| None,
                &|name| NsdPresenceProfile {
                    substitution: if name == "Second" {
                        second
                    } else {
                        Some(false)
                    },
                },
                Default::default(),
                &mut || false,
            )
        };
        assert_eq!(run(Some(false)), Ok(()));
        assert!(
            matches!(run(Some(true)), Err(NsdSclTypeError::ObjectTree { object: "Second", error })
            if matches!(*error, NsdSclCdcError::PresenceViolation { member: "subEna", .. }))
        );
        assert!(
            matches!(run(None), Err(NsdSclTypeError::ObjectTree { object: "Second", error })
            if matches!(*error, NsdSclCdcError::UnsupportedPresence { condition: "MFsubst", .. }))
        );
    }

    #[test]
    #[ignore = "requires OPENIEC61850_GO_MODEL_NSD pointing to go-iec61850-model v0.10.3 testdata/nsd"]
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn external_nsd_catalogs_bind_inherited_and_direct_enums() {
        let directory =
            std::path::PathBuf::from(std::env::var_os("OPENIEC61850_GO_MODEL_NSD").unwrap());
        let bytes = [
            "synthetic-7-2.nsd",
            "synthetic-7-3.nsd",
            "synthetic-7-4.nsd",
        ]
        .map(|name| std::fs::read(directory.join(name)).unwrap());
        let [basic, cdc, ln] = core::array::from_fn(|i| {
            let hash = Sha256::digest(&bytes[i]);
            assert_eq!(
                format!("{hash:x}"),
                [
                    "620a4eee00d660fe079f16ed2ca9e8b16b3e2079eadb17d3b36b925a9d5f6529",
                    "1b0903644744d40719b31adf347c741d28a22d73861d25887b6fb044dab3d5ae",
                    "87d432f6cd59959fb67f3722d83b76693787cf22c201ac24fb90d599d0f947de",
                ][i]
            );
            import(
                &bytes[i],
                NsdManifest {
                    id: ["IEC 61850-7-2", "IEC 61850-7-3", "IEC 61850-7-4"][i],
                    release: Some("1"),
                    ..manifest(&bytes[i])
                },
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap()
        });
        let catalogs = ln
            .validated_dependency_catalogs(
                &[basic, cdc],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 3,
                        max_dependencies: 2,
                        max_classes: 64,
                        max_data_objects: 256,
                    },
                    max_cdcs: 64,
                    max_cdc_members: 256,
                    max_attribute_types: 64,
                    max_attribute_members: 256,
                    max_presence_conditions: 32,
                },
                16,
                64,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace("</LNodeType>", r#"<DO name="Beh" type="sps"/></LNodeType>"#)
            .replace("SPS", "ENS").replace(r#"bType="BOOLEAN""#, r#"bType="Enum" type="behaviour""#)
            .replace("<Val>false</Val>", "<Val>on</Val>")
            .replace("</DOType>", r#"<DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>"#)
            .replace("</DataTypeTemplates>", r#"<EnumType id="behaviour"><EnumVal ord="1">on</EnumVal><EnumVal ord="2">blocked</EnumVal>
                <EnumVal ord="3">test</EnumVal><EnumVal ord="4">test/blocked</EnumVal><EnumVal ord="5">off</EnumVal></EnumType></DataTypeTemplates>"#);
        let ggio = source.replace("</LDevice>", r#"<LN lnClass="GGIO" inst="1" lnType="io"/></LDevice>"#)
            .replace("</DataTypeTemplates>", r#"<LNodeType id="io" lnClass="GGIO"><DO name="Beh" type="sps"/>
                <DO name="Ind1" type="ind"/><DO name="Ind2" type="ind"/><DO name="IntIn1" type="integer"/></LNodeType>
                <DOType id="ind" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType>
                <DOType id="integer" cdc="INS"><DA name="stVal" bType="INT32" fc="ST"/><DA name="q" bType="Quality" fc="ST"/><DA name="t" bType="Timestamp" fc="ST"/></DOType></DataTypeTemplates>"#);
        for (name, ty) in [("Ind2", "ind"), ("Ind2", "integer"), ("Ind02", "ind")] {
            let xml = ggio.replace(
                r#"name="Ind2" type="ind""#,
                &format!(r#"name="{name}" type="{ty}""#),
            );
            let model = crate::instance_model::generate(
                xml.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let result = catalogs.validate_scl_instance_presence(
                ln.manifest().into(),
                &model,
                1,
                Default::default(),
                &mut || false,
            );
            match (name, ty) {
                ("Ind2", "integer") => assert!(
                    matches!(
                        result,
                        Err(NsdSclTypeError::CdcMismatch { object: "Ind2", .. })
                    ),
                    "{result:?}"
                ),
                ("Ind02", _) => assert!(
                    matches!(result, Err(NsdSclTypeError::InstanceNumber("Ind02"))),
                    "{result:?}"
                ),
                _ => result.unwrap(),
            }
        }
        for (original, expected) in [(true, true), (false, false)] {
            let xml = if original {
                source.clone()
            } else {
                source.replace(r#"<DO name="Beh" type="sps"/>"#, "")
            };
            let model = crate::instance_model::generate(
                xml.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let result = catalogs.validate_scl_instance_presence(
                ln.manifest().into(),
                &model,
                0,
                Default::default(),
                &mut || false,
            );
            if expected {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(NsdSclTypeError::PresenceViolation {object, ..}) if object.name == "Beh"),
                    "{result:?}"
                );
            }
        }
    }

    #[test]
    fn numbered_data_set_members_resolve_unique_paths_in_the_selected_node() {
        use crate::engineering::EngineeringDocument;
        use crate::type_model::DataObjectMember;
        let xml = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace(r#"<DO name="Mod" type="sps"/>"#, r#"<DO name="Ind1" type="sps"/><DO name="Ind2" type="sps"/>"#)
            .replace(r#"doName="Mod" daName="stVal""#, r#"doName="Ind1" daName="shape.value""#)
            .replace(r#"<DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"><Val>false</Val></DA>"#, r#"<DA name="shape" bType="Struct" type="nested" fc="ST"/>"#)
            .replace("</DataTypeTemplates>", r#"<DAType id="nested"><BDA name="value" bType="Enum" type="states"/></DAType>
                <EnumType id="states"><EnumVal ord="0">off</EnumVal></EnumType></DataTypeTemplates>"#);
        let kind = crate::model::DocumentKind::Cid;
        let edition =
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1);
        let mut document =
            EngineeringDocument::parse(xml.as_bytes(), kind, edition, Default::default()).unwrap();
        let base =
            crate::type_model::generate(xml.as_bytes(), kind, edition, Default::default()).unwrap();
        let node = document.elements("LN0").next().unwrap().0;
        let rule = DataSetSiblingRule {
            object: "Ind2",
            sibling: "Ind1",
            when_present: NsdPresenceRequirement::Required,
            when_absent: NsdPresenceRequirement::Forbidden,
        };
        let mut second = document.data_sets[0].members[0].clone();
        second.data_object = "Ind2".into();
        second.logical_node = "GGIO1".into();
        document.data_sets[0].members.push(second);
        assert!(matches!(
            validate_data_set_siblings(&document, &base, (0, node), &[rule], &mut || false),
            Err(NsdSclTypeError::DataSetSibling { .. })
        ));
        document.data_sets[0].members[1].logical_node = "LLN0".into();
        validate_data_set_siblings(&document, &base, (0, node), &[rule], &mut || false).unwrap();
        for whole in [false, true] {
            if whole {
                for member in &mut document.data_sets[0].members {
                    member.data_attribute = None;
                }
            }
            for duplicate in ["DOType", "DA", "DA/SDO", "DAType", "BDA", "EnumType"] {
                let mut model = base.clone();
                match duplicate {
                    "DOType" => model
                        .data_object_types
                        .push(model.data_object_types[0].clone()),
                    "DA" => {
                        let members = &mut model.data_object_types[0].members;
                        members.push(members[0].clone());
                    }
                    "DA/SDO" => {
                        let mut child = model.logical_node_types[0].data_objects[0].clone();
                        child.name = "shape".into();
                        model.data_object_types[0]
                            .members
                            .push(DataObjectMember::Structured(child, 0));
                    }
                    "DAType" => model
                        .data_attribute_types
                        .push(model.data_attribute_types[0].clone()),
                    "BDA" => {
                        let members = &mut model.data_attribute_types[0].attributes;
                        members.push(members[0].clone());
                    }
                    _ => model.enum_types.push(model.enum_types[0].clone()),
                }
                let result =
                    validate_data_set_siblings(&document, &model, (0, node), &[rule], &mut || {
                        false
                    });
                if whole && matches!(duplicate, "DAType" | "BDA" | "EnumType") {
                    // A whole DO selects the FC from its DA declarations, without following a BDA path.
                    result.unwrap();
                } else {
                    assert!(
                        matches!(result, Err(NsdSclTypeError::InvalidDataSetMember(_))),
                        "{duplicate}: {result:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[allow(
        clippy::format_push_string,
        reason = "Format generated text in complete fragments"
    )]
    fn numbered_object_presence_checks_ranges_and_siblings() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS" presCond="Mmulti"/>
        <DataObject name="Input" type="SPS" presCond="OmultiRange" presCondArgs="3, 5"/>
        <DataObject name="ExactRef" type="SPS" presCond="MF" presCondArgs="Input03"/>
        <DataObject name="Ref" type="SPS" presCond="MmultiF" presCondArgs="Input"/>
        <DataObject name="Set" type="SPS" presCond="MmultiRange" presCondArgs="1, 2"/></LNClass></LNClasses>
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC></CDCs>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions>
        <PresenceCondition name="Mmulti"/><PresenceCondition name="MF"/><PresenceCondition name="OmultiRange"/><PresenceCondition name="MmultiF"/>
        <PresenceCondition name="MmultiRange"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let catalogs = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 5,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 1,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 5,
                },
                1,
                5,
            )
            .unwrap();
        for (names, expected) in [
            ("Set1", None),
            ("Input03 Input05 Ref1 ExactRef Set2", None),
            ("Input3 Ref1 Set1", None),
            ("Input03 Ref1 Set1", Some("PresenceViolation")),
            ("Input05 Ref1 ExactRef Set1", Some("PresenceViolation")),
            ("Input05 Ref1 Set1", None),
            ("Input3 Ref1 ExactRef Set1", Some("PresenceViolation")),
            ("Input2 Ref1 Set1", Some("InstanceNumber")),
            ("Input6 Set1", Some("InstanceNumber")),
            ("Input3 Input04 Ref1 Set1", Some("InstanceNumber")),
            ("Input3 Set1", Some("PresenceViolation")),
            ("Ref1 Set1", Some("PresenceViolation")),
            ("Input4 Ref1", Some("PresenceViolation")),
            ("Other1 Set1", Some("UnknownObject")),
        ] {
            let mut fields = alloc::string::String::new();
            for name in names.split_whitespace() {
                fields.push_str(&format!(r#"<DO name="{name}" type="sps"/>"#));
            }
            let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
                .replace("</LNodeType>", &format!("{fields}</LNodeType>"));
            let model = crate::instance_model::generate(
                source.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let result = catalogs.validate_scl_instance_presence(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                &mut || false,
            );
            if let Some(error) = expected {
                assert!(
                    format!("{:?}", result.unwrap_err()).contains(error),
                    "{names}"
                );
            } else {
                result.unwrap();
            }
        }
    }

    #[test]
    #[allow(clippy::format_collect, reason = "Collect formatted text fragments")]
    fn numbered_family_with_numeric_stem_resolves_in_both_presence_scopes() {
        let catalog = r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/>
        <DataObject name="Ch" type="SPS" presCond="OmultiRange" presCondArgs="1,9" dsPresCond="OmultiRange" dsPresCondArgs="1,9"/>
        <DataObject name="Ch2" type="SPS" presCond="OmultiRange" presCondArgs="1,3" dsPresCond="OmultiRange" dsPresCondArgs="1,3"/>
        <DataObject name="Flag" type="SPS" presCond="MF" presCondArgs="Ch203" dsPresCond="MF" dsPresCondArgs="Ch203"/>
        </LNClass></LNClasses><CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC></CDCs>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions>
        <PresenceCondition name="OmultiRange"/><PresenceCondition name="MF"/></PresenceConditions></NS>"#;
        for (maximum, names, accepted) in [
            (9, "Ch203 Flag", true),
            (9, "Ch203", false),
            (9, "Ch201", true),
            (9, "Ch2", true),
            (9, "Ch204", false),
            (300, "Ch203 Flag", false),
            (300, "Ch204", false), // Its sibling condition still names the ambiguous Ch203.
        ] {
            let xml = catalog.replace("1,9", &format!("1,{maximum}"));
            let bytes = xml.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            let bundle = doc
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 1,
                            max_data_objects: 4,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 1,
                        max_attribute_types: 1,
                        max_attribute_members: 0,
                        max_presence_conditions: 2,
                    },
                    1,
                    4,
                )
                .unwrap();
            let fields = names
                .split_whitespace()
                .map(|name| format!(r#"<DO name="{name}" type="sps"/>"#))
                .collect::<alloc::string::String>();
            let scl = include_str!("../tests/fixtures/v1/ed2_1.cid")
                .replace("</LNodeType>", &format!("{fields}</LNodeType>"));
            let model = crate::instance_model::generate(
                scl.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let ns = doc.manifest().into();
            let ordinary = bundle.validate_scl_instance_presence(
                ns,
                &model,
                0,
                Default::default(),
                &mut || false,
            );
            let derived = bundle.validate_derived_statistics_instance(
                ns,
                &model,
                0,
                Default::default(),
                None,
                &|_| None,
                &mut || false,
            );
            assert_eq!(
                ordinary.is_ok(),
                accepted,
                "{maximum} {names}: {ordinary:?}"
            );
            assert_eq!(derived.is_ok(), accepted, "{maximum} {names}: {derived:?}");
        }
    }

    #[test]
    fn parameterized_cdc_enums_follow_the_owning_ln_object() {
        let xml = r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="ENS" underlyingType="A" underlyingTypeKind="ENUMERATED"/>
        <DataObject name="Other" type="ENS" underlyingType="B"/></LNClass></LNClasses>
        <DependsOn id="base" version="2007" revision="B"/>
        <Enumerations><Enumeration name="A"><Literal name="first" literalVal="1"/></Enumeration>
        <Enumeration name="B"><Literal name="second" literalVal="2"/></Enumeration></Enumerations></NS>"#;
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace("</LNodeType>", r#"<DO name="Other" type="other"/></LNodeType>"#)
            .replace("SPS", "ENS").replace(r#"bType="BOOLEAN""#, r#"bType="Enum" type="localA""#)
            .replace("<Val>false</Val>", "<Val>first</Val>")
            .replace("</DataTypeTemplates>", r#"<DOType id="other" cdc="ENS"><DA name="stVal" fc="ST" bType="Enum" type="localB"/></DOType>
            <EnumType id="localA"><EnumVal ord="1">first</EnumVal></EnumType>
            <EnumType id="localB"><EnumVal ord="2">second</EnumVal></EnumType></DataTypeTemplates>"#);
        let check = |xml: &str, source: &str| {
            let bytes = xml.as_bytes();
            let doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
                Ok::<_, ()>(())
            })
            .unwrap();
            let base = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="base" version="2007" revision="B"><CDCs><CDC name="ENS" enumParameterized="true"><DataAttribute name="stVal" fc="ST" typeKind="ENUMERATED"/></CDC></CDCs></NS>"#;
            let dependency = import(
                base,
                NsdManifest {
                    id: "base",
                    ..manifest(base)
                },
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
            let bundle = doc
                .validated_dependency_catalogs(
                    &[dependency],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 2,
                            max_dependencies: 1,
                            max_classes: 1,
                            max_data_objects: 2,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 1,
                        max_attribute_types: 2,
                        max_attribute_members: 2,
                        max_presence_conditions: 0,
                    },
                    1,
                    2,
                )
                .unwrap();
            let model = crate::instance_model::generate(
                source.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            bundle
                .validate_scl_instance_presence(
                    doc.manifest().into(),
                    &model,
                    0,
                    Default::default(),
                    &mut || false,
                )
                .map_err(|error| format!("{error:?}"))
        };
        assert_eq!(check(xml, &source), Ok(()));
        assert!(
            check(
                xml,
                &source.replace(r#"name="Other" type="other""#, r#"name="Other" type="sps""#)
            )
            .unwrap_err()
            .contains("Enumeration")
        );
        assert!(
            check(&xml.replace(r#" underlyingType="B""#, ""), &source)
                .unwrap_err()
                .contains("UnboundEnum")
        );
        assert!(
            check(
                &xml.replace(r#"underlyingType="B""#, r#"underlyingType="unknown""#),
                &source
            )
            .unwrap_err()
            .contains("MissingType")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn rms_configuration_uses_each_objects_effective_enum() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/><DataObject name="Other" type="SPS"/></LNClass></LNClasses>
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/>
        <DataAttribute name="hvRef" type="Ref" typeKind="ENUMERATED" fc="CF"/>
        <DataAttribute name="rmsCyc" type="INT16U" fc="CF" presCond="MOrms"/></CDC></CDCs>
        <BasicTypes><BasicType name="BOOLEAN"/><BasicType name="INT16U"/></BasicTypes>
        <Enumerations><Enumeration name="Ref"><Literal name="fundamental" literalVal="1"/>
        <Literal name="rms" literalVal="2"/><Literal name="absolute" literalVal="3"/></Enumeration></Enumerations>
        <PresenceConditions><PresenceCondition name="MOrms"/></PresenceConditions></NS>"#;
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let catalogs = document
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 2,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 3,
                    max_attribute_types: 3,
                    max_attribute_members: 3,
                    max_presence_conditions: 1,
                },
                1,
                2,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace("</LNodeType>", r#"<DO name="Other" type="sps"/></LNodeType>"#)
            .replace("</DOType>", r#"<DA name="hvRef" bType="Enum" type="ref" fc="CF"><Val>fundamental</Val></DA></DOType>"#)
            .replace("</DataTypeTemplates>", r#"<EnumType id="ref"><EnumVal ord="1">fundamental</EnumVal><EnumVal ord="2">rms</EnumVal><EnumVal ord="3">absolute</EnumVal></EnumType></DataTypeTemplates>"#);
        let check = |source: &str| {
            let model = crate::instance_model::generate(
                source.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            catalogs
                .validate_scl_instance_presence(
                    document.manifest().into(),
                    &model,
                    0,
                    Default::default(),
                    &mut || false,
                )
                .map_err(|e| format!("{e:?}"))
        };
        assert_eq!(check(&source), Ok(()));
        let changed = source.replace(
            "</LN0>",
            r#"<DOI name="Other"><DAI name="hvRef"><Val>rms</Val></DAI></DOI></LN0>"#,
        );
        let error = check(&changed).unwrap_err();
        assert!(
            error.contains("Other")
                && error.contains("PresenceViolation")
                && error.contains("rmsCyc"),
            "{error}"
        );
        assert_eq!(
            check(&changed.replace(
                "</DOType>",
                r#"<DA name="rmsCyc" fc="CF" bType="INT16U"/></DOType>"#
            )),
            Ok(())
        );
        assert_eq!(
            check(&changed.replace("<Val>rms</Val>", "<Val>absolute</Val>")),
            Ok(())
        );
        assert!(
            check(&source.replace("<Val>fundamental</Val>", ""))
                .unwrap_err()
                .contains("UnsupportedPresence")
        );
        let mut model = crate::instance_model::generate(
            changed.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let other = model.logical_nodes[0]
            .data_objects
            .iter_mut()
            .find(|o| o.name == "Other")
            .unwrap();
        other.overrides[0].values[0].lexical = "unlisted".into();
        for scope in [
            NsdObjectPresenceScope::Ordinary,
            NsdObjectPresenceScope::DerivedStatistics,
        ] {
            let error = catalogs
                .validate_scl_instance_tree_presence(
                    document.manifest().into(),
                    &model,
                    0,
                    scope,
                    Default::default(),
                    None,
                    &|_| None,
                    &|_| Default::default(),
                    Default::default(),
                    &mut || false,
                )
                .unwrap_err();
            assert!(
                matches!(error, NsdSclTypeError::InstanceHarmonicReference {
                node: 0, object: "Other", error: crate::instance_model::InstanceErrorKind::InvalidValue(ref value)
            } if value == "unlisted"),
                "{error:?}"
            );
        }
    }

    #[test]
    fn object_namespaces_check_declaring_catalog_and_each_shared_type_instance() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/><DataObject name="Other" type="SPS"/><DataObject name="NamPlt" type="LPL"/></LNClass></LNClasses>
          <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/>
          <DataAttribute name="dataNs" type="VisString255" fc="EX" presCond="MOdataNs"/>
          <DataAttribute name="cdcNs" type="VisString255" fc="EX" presCond="MOcdcNs"/></CDC>
          <CDC name="LPL"><DataAttribute name="ldNs" type="VisString255" fc="EX"/></CDC></CDCs>
          <BasicTypes><BasicType name="BOOLEAN"/><BasicType name="VisString255"/></BasicTypes>
          <PresenceConditions><PresenceCondition name="MOdataNs"/><PresenceCondition name="MOcdcNs"/></PresenceConditions></NS>"#;
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let catalogs = document
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 3,
                    },
                    max_cdcs: 2,
                    max_cdc_members: 4,
                    max_attribute_types: 2,
                    max_attribute_members: 0,
                    max_presence_conditions: 2,
                },
                1,
                3,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace("</LNodeType>", r#"<DO name="Other" type="sps"/><DO name="NamPlt" type="plate"/></LNodeType>"#)
            .replace("</DataTypeTemplates>", r#"<DOType id="plate" cdc="LPL"><DA name="ldNs" fc="EX" bType="VisString255"><Val>example:2007B4</Val></DA></DOType></DataTypeTemplates>"#);
        let check = |source: &str| {
            let model = crate::instance_model::generate(
                source.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            catalogs
                .validate_scl_instance_presence(
                    document.manifest().into(),
                    &model,
                    0,
                    Default::default(),
                    &mut || false,
                )
                .map_err(|e| format!("{e:?}"))
        };
        assert_eq!(check(&source), Ok(()));
        let error = check(&source.replace("example:2007B4", "example:2007C")).unwrap_err();
        assert!(
            error.contains("PresenceViolation") && error.contains("dataNs"),
            "{error}"
        );
        let assigned = source
            .replacen(
                "</DA></DOType>",
                r#"</DA><DA name="dataNs" fc="EX" bType="VisString255"/></DOType>"#,
                1,
            )
            .replace(
                "</LN0>",
                r#"<DOI name="Other"><DAI name="dataNs"><Val>other:2007B</Val></DAI></DOI></LN0>"#,
            );
        let error = check(&assigned).unwrap_err();
        assert!(
            error.contains("Other")
                && error.contains("PresenceViolation")
                && error.contains("cdcNs"),
            "{error}"
        );
        assert_eq!(
            check(&assigned.replace("other:2007B", "example:2007B1")),
            Ok(())
        );
    }

    #[test]
    fn nameplate_difference_uses_instance_values_and_falls_back_when_inconclusive() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><LNClasses><LNClass name="GGIO"><DataObject name="NamPlt" type="LPL" presCond="MONamPlt" dsPresCond="MONamPlt"/></LNClass></LNClasses><CDCs><CDC name="LPL"><DataAttribute name="vendor" type="VisString255" fc="DC"/></CDC></CDCs><BasicTypes><BasicType name="VisString255"/></BasicTypes><PresenceConditions><PresenceCondition name="MONamPlt"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 1,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 1,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 1,
                },
                1,
                3,
            )
            .unwrap();
        let base = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace("</LN0>", r#"</LN0><LN lnClass="GGIO" lnType="ggio" inst="1"/>"#)
            .replace("</LNodeType>", r#"<DO name="NamPlt" type="plate"/></LNodeType><LNodeType id="ggio" lnClass="GGIO"><DO name="NamPlt" type="plate"/></LNodeType>"#)
            .replace("</DataTypeTemplates>", r#"<DOType id="plate" cdc="LPL"><DA name="vendor" bType="VisString255" fc="DC"><Val>base</Val></DA></DOType></DataTypeTemplates>"#);
        for (xml, fallback) in [
            (base.clone(), true),
            (base.replace("<Val>base</Val>", ""), true),
            (base.replace(r#"lnType="ggio" inst="1"/>"#, r#"lnType="ggio" inst="1"><DOI name="NamPlt"><DAI name="vendor"><Val>other</Val></DAI></DOI></LN>"#), false),
        ] {
            let model = crate::instance_model::generate(xml.as_bytes(), crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(), Default::default(), Default::default()).unwrap();
            let calls = core::cell::Cell::new(0);
            let resolver = |_: NsdDataObject<'_>| {
                calls.set(calls.get() + 1);
                Some(NsdPresenceRequirement::Optional)
            };
            assert_eq!(bundle.validate_derived_statistics_instance(doc.manifest().into(), &model, 1,
                Default::default(), None, &resolver, &mut || false), Ok(()));
            assert_eq!(bundle.validate_scl_instance_presence_with_policy(doc.manifest().into(), &model, 1,
                Default::default(), None, &|_| None, NsdInstanceServicePolicy {
                    object: Some(&resolver), member: None }, &mut || false), Ok(()));
            assert_eq!(calls.get(), if fallback { 2 } else { 0 });
        }
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        clippy::too_many_lines,
        reason = "Keep error storage inline without adding allocation. Keep the ordered steps together"
    )]
    fn ordinary_instance_namespace_condition_compares_effective_nameplates() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/><DataObject name="NamPlt" type="LPL"/><DataObject name="Extra" type="SPS" presCond="MOlnNs" dsPresCond="MOlnNs"/></LNClass></LNClasses><CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC><CDC name="LPL"><DataAttribute name="lnNs" type="VisString255" fc="EX"/><DataAttribute name="ldNs" type="VisString255" fc="EX"/></CDC></CDCs><BasicTypes><BasicType name="BOOLEAN"/><BasicType name="VisString255"/></BasicTypes><PresenceConditions><PresenceCondition name="MOlnNs"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 3,
                    },
                    max_cdcs: 2,
                    max_cdc_members: 3,
                    max_attribute_types: 2,
                    max_attribute_members: 0,
                    max_presence_conditions: 1,
                },
                1,
                3,
            )
            .unwrap();
        let base = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace("</LNodeType>", r#"<DO name="NamPlt" type="Plate"/></LNodeType>"#)
            .replace("</DataTypeTemplates>", r#"<DOType id="Plate" cdc="LPL"><DA name="lnNs" fc="EX" bType="VisString255"><Val>base</Val></DA><DA name="ldNs" fc="EX" bType="VisString255"><Val>base</Val></DA></DOType></DataTypeTemplates>"#);
        // Move the condition from the LN object to an absent CDC attribute.
        // With the same instance facts, the two scopes must agree.
        let member_xml = core::str::from_utf8(xml).unwrap()
            .replace(r#"<DataObject name="Extra" type="SPS" presCond="MOlnNs" dsPresCond="MOlnNs"/>"#, "")
            .replace(r#"fc="ST"/></CDC>"#, r#"fc="ST"/><DataAttribute name="localFlag" type="BOOLEAN" fc="ST" presCond="MOlnNs"/></CDC>"#);
        let bytes = member_xml.as_bytes();
        let member_doc = import(bytes, manifest(bytes), XmlLimits::default(), |_| {
            Ok::<_, ()>(())
        })
        .unwrap();
        let members = member_doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 3,
                    },
                    max_cdcs: 2,
                    max_cdc_members: 4,
                    max_attribute_types: 2,
                    max_attribute_members: 0,
                    max_presence_conditions: 1,
                },
                1,
                3,
            )
            .unwrap();
        let malformed = base.replace(r#"name="lnNs" fc="EX""#, r#"name="lnNs" fc="DC""#);
        let model = crate::instance_model::generate(
            malformed.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let expected_error = || {
            NsdSclTypeError::InstanceNamespace(
                0,
                crate::information_model::IndicationError::Attribute("lnNs"),
            )
        };
        assert_eq!(
            bundle.validate_scl_instance_presence(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                &mut || false
            ),
            Err(expected_error())
        );
        assert_eq!(
            bundle.validate_derived_statistics_instance(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                None,
                &|_| panic!("built-in rule reached service resolver"),
                &mut || false
            ),
            Err(expected_error())
        );
        assert_eq!(
            members.validate_scl_instance_presence(
                member_doc.manifest().into(),
                &model,
                0,
                Default::default(),
                &mut || false
            ),
            Err(expected_error())
        );
        for (source, expected) in [
            (base.clone(), Some(true)),
            (
                base.replace(
                    "</LN0>",
                    r#"<DOI name="NamPlt"><DAI name="lnNs"><Val>local</Val></DAI></DOI></LN0>"#,
                ),
                Some(false),
            ),
            (base.replace("<Val>base</Val>", ""), None),
        ] {
            let model = crate::instance_model::generate(
                source.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let facts = DerivedStatisticsContext::default()
                .with_instance_namespaces(&model, 0)
                .unwrap();
            for scope in [
                NsdObjectPresenceScope::Ordinary,
                NsdObjectPresenceScope::DerivedStatistics,
            ] {
                for catalogs in [&bundle, &members] {
                    let checked = catalogs.validate_scl_type_tree_presence(
                        doc.manifest().into(),
                        &model.types,
                        "ln0",
                        scope,
                        facts,
                        &mut |_| (None, None, Default::default()),
                        Default::default(),
                        &mut || false,
                    );
                    assert_eq!(
                        checked.is_ok(),
                        expected == Some(true),
                        "{scope:?} {checked:?}"
                    );
                }
            }
            let result = members.validate_scl_instance_presence(
                member_doc.manifest().into(),
                &model,
                0,
                Default::default(),
                &mut || false,
            );
            let calls = core::cell::Cell::new(0);
            let policy_result = members.validate_scl_instance_presence_with_policy(
                member_doc.manifest().into(), &model, 0, Default::default(), None, &|_| None,
                NsdInstanceServicePolicy { object: None, member: Some(&|owner, member| {
                    assert_eq!(owner, "Mod");
                    assert!(matches!(member, NsdCdcServiceMember::Object("SPS", m) if m.name == "localFlag"));
                    calls.set(calls.get() + 1);
                    Some(NsdPresenceRequirement::Optional)
                }) }, &mut || false);
            assert_eq!(calls.get(), usize::from(expected.is_none()));
            assert_eq!(policy_result.is_ok(), expected != Some(false));
            match expected {
                Some(true) => assert_eq!(result, Ok(())),
                Some(false) => assert!(
                    matches!(result, Err(NsdSclTypeError::ObjectTree { error, .. })
                    if matches!(*error, NsdSclCdcError::PresenceViolation {member:"localFlag", ..}))
                ),
                None => assert!(
                    matches!(result, Err(NsdSclTypeError::ObjectTree { error, .. })
                    if matches!(*error, NsdSclCdcError::UnsupportedPresence {condition:"MOlnNs", ..}))
                ),
            }
            if expected == Some(false) {
                let assert_error = |changed: &crate::instance_model::InstanceModel,
                                    duplicate_node| {
                    for result in [
                        bundle.validate_scl_instance_presence(
                            doc.manifest().into(),
                            changed,
                            0,
                            Default::default(),
                            &mut || false,
                        ),
                        bundle.validate_derived_statistics_instance(
                            doc.manifest().into(),
                            changed,
                            0,
                            Default::default(),
                            None,
                            &|_| panic!("unexpected service lookup"),
                            &mut || false,
                        ),
                    ] {
                        if duplicate_node {
                            assert_eq!(result, Err(NsdSclTypeError::InstanceNode(0)));
                        } else {
                            assert_eq!(result, Err(expected_error()));
                        }
                    }
                };
                let mut changed = model.clone();
                changed.logical_nodes.push(changed.logical_nodes[0].clone());
                assert_error(&changed, true);
                // A second owner is ambiguous even if it contains no matching LN.
                let mut changed = model.clone();
                let mut ied = changed.runtime.ieds[0].clone();
                ied.access_points.clear();
                changed.runtime.ieds.push(ied);
                assert_error(&changed, true);
                let mut changed = model.clone();
                let aps = &mut changed.runtime.ieds[0].access_points;
                let mut ap = aps[0].clone();
                ap.logical_devices.clear();
                aps.push(ap);
                assert_error(&changed, true);
                let mut changed = model.clone();
                let devices = &mut changed.runtime.ieds[0].access_points[0].logical_devices;
                let mut ld = devices[0].clone();
                ld.logical_nodes.clear();
                devices.push(ld);
                assert_error(&changed, true);
                let mut changed = model.clone();
                let objects = &mut changed.logical_nodes[0].data_objects;
                let plate = objects.iter().find(|o| o.name == "NamPlt").unwrap().clone();
                objects.push(plate);
                assert_error(&changed, false);
                let mut changed = model.clone();
                let plate = changed.logical_nodes[0]
                    .data_objects
                    .iter_mut()
                    .find(|o| o.name == "NamPlt")
                    .unwrap();
                plate.overrides.push(plate.overrides[0].clone());
                assert_error(&changed, false);
            }
            let check = bundle.validate_scl_instance_presence(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                &mut || false,
            );
            let validate = |index, cancelled: &mut dyn FnMut() -> bool| {
                bundle.validate_derived_statistics_instance(
                    doc.manifest().into(),
                    &model,
                    index,
                    Default::default(),
                    None,
                    &|_| panic!("built-in rule reached service resolver"),
                    cancelled,
                )
            };
            assert_eq!(
                validate(usize::MAX, &mut || false),
                Err(NsdSclTypeError::InstanceNode(usize::MAX))
            );
            assert_eq!(validate(0, &mut || true), Err(NsdSclTypeError::Cancelled));
            match (expected, validate(0, &mut || false)) {
                (
                    Some(false),
                    Err(NsdSclTypeError::DerivedPresence {
                        observation: Some(observation),
                        ..
                    }),
                ) => {
                    assert_eq!(observation.requirement, NsdPresenceRequirement::Required);
                    assert!(!observation.present);
                }
                (Some(true), Ok(()))
                | (
                    None,
                    Err(NsdSclTypeError::DerivedPresence {
                        observation: None, ..
                    }),
                ) => {}
                other => panic!("unexpected derived-statistics result {other:?}"),
            }
            match expected {
                Some(true) => assert_eq!(check, Ok(())),
                Some(false) => assert!(
                    matches!(
                        check,
                        Err(NsdSclTypeError::PresenceViolation {
                            observation: NsdPresenceObservation {
                                requirement: NsdPresenceRequirement::Required,
                                present: false
                            },
                            ..
                        })
                    ),
                    "{check:?}"
                ),
                None => assert!(
                    matches!(check, Err(NsdSclTypeError::UnsupportedPresence(_))),
                    "{check:?}"
                ),
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn ordinary_and_derived_ln_truth_tables_use_model_objects() {
        use crate::model::DocumentKind;
        use crate::version::{CompatibilityPolicy, SclEdition};
        let mut model = crate::type_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let runtime = crate::runtime::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let instance = &runtime.ieds[0].access_points[0].logical_devices[0].logical_nodes[0];
        let sample = model.logical_node_types[0].data_objects[0].clone();
        // Truth-table bits index sibling presence * 2 + target presence.
        for (condition, allowed) in [
            ("MF", 0b1001),
            ("MO", 0b1011),
            ("OF", 0b1101),
            ("OM", 0b1110),
            ("FM", 0b0110),
            ("M", 0b1010),
            ("missing sibling", 0),
            ("self reference", 0),
            ("MFln0", 0b1010),
            ("MOln0", 0b1010),
        ] {
            let (rule, arg) = match condition {
                "M" => ("M", ""),
                "MFln0" | "MOln0" => (condition, ""),
                "self reference" => ("MF", r#"dsPresCondArgs="Mod""#),
                "missing sibling" => ("MF", r#"dsPresCondArgs="missing""#),
                rule => (rule, r#"dsPresCondArgs="Other""#),
            };
            let attr = if condition == "M" {
                alloc::string::String::new()
            } else {
                format!(r#"dsPresCond="{rule}" {arg}"#)
            };
            let ordinary = if condition == "M" {
                r#"presCond="M""#.into()
            } else {
                attr.replace("dsPresCond", "presCond")
            };
            let xml = format!(
                r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS" {ordinary} {attr}/><DataObject name="Other" type="SPS" dsPresCond="O" presCond="O"/></LNClass></LNClasses><CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC></CDCs><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions><PresenceCondition name="{rule}"/><PresenceCondition name="O"/></PresenceConditions></NS>"#
            );
            let xml = xml.as_bytes();
            let doc = import(
                xml,
                manifest(xml),
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
            let bundle = doc
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 1,
                            max_data_objects: 2,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 1,
                        max_attribute_types: 1,
                        max_attribute_members: 0,
                        max_presence_conditions: 2,
                    },
                    1,
                    2,
                )
                .unwrap();
            for mask in 0..4 {
                model.logical_node_types[0].data_objects = ["Mod", "Other"]
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, name)| {
                        let mut o = sample.clone();
                        o.name = (*name).into();
                        o
                    })
                    .collect();
                let result = bundle.validate_derived_statistics_type(
                    doc.manifest().into(),
                    &model,
                    "ln0",
                    Default::default(),
                    &mut || false,
                );
                assert_eq!(
                    result.is_ok(),
                    allowed & (1 << mask) != 0,
                    "{condition} {mask} {result:?}"
                );
                let ordinary = bundle.validate_scl_logical_node_presence(
                    doc.manifest().into(),
                    &model,
                    instance,
                    Default::default(),
                    &mut || false,
                );
                assert_eq!(
                    ordinary.is_ok(),
                    allowed & (1 << mask) != 0,
                    "{condition} {mask} {ordinary:?}"
                );
                if matches!(condition, "missing sibling" | "self reference") {
                    assert!(matches!(
                        ordinary,
                        Err(NsdSclTypeError::UnsupportedPresence(_))
                    ));
                    assert!(matches!(
                        result,
                        Err(NsdSclTypeError::DerivedPresence {
                            observation: None,
                            ..
                        })
                    ));
                }
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn derived_context_uses_concrete_class_and_explicit_device_facts() {
        use crate::model::DocumentKind;
        use crate::version::{CompatibilityPolicy, SclEdition};
        use NsdPresenceRequirement::{Forbidden, Optional, Required};
        let mut model = crate::type_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            DocumentKind::Cid,
            CompatibilityPolicy::Exact(SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let obj = model.logical_node_types[0].data_objects[0].clone();
        for (rule, args, class, root, names, expected) in [
            ("MFln0", "", "LLN0", None, None, Some(Required)),
            ("MFln0", "", "GGIO", None, None, Some(Forbidden)),
            ("MOln0", "", "LLN0", None, None, Some(Required)),
            ("MOln0", "", "GGIO", None, None, Some(Optional)),
            ("MOrootLD", "", "GGIO", Some(true), None, Some(Required)),
            ("MOrootLD", "", "LLN0", Some(false), None, Some(Optional)),
            ("MOrootLD", "", "LLN0", None, None, None),
            (
                "MOlnNs",
                "",
                "LLN0",
                None,
                Some(("example-A", "example-B")),
                Some(Required),
            ),
            (
                "MOlnNs",
                "",
                "GGIO",
                None,
                Some(("example-A", "example-A")),
                Some(Optional),
            ),
            ("MOlnNs", "", "GGIO", None, None, None),
            ("MOlnNs", "", "GGIO", None, Some(("", "example-A")), None),
            (
                "MFln0",
                r#"dsPresCondArgs="Other""#,
                "LLN0",
                None,
                None,
                None,
            ),
            (
                "DeviceService",
                r#"dsPresCondArgs="reporting""#,
                "GGIO",
                None,
                None,
                None,
            ),
        ] {
            let xml = format!(
                r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><LNClasses><AbstractLNClass name="Base"><DataObject name="Mod" type="SPS" dsPresCond="{rule}" {args}/></AbstractLNClass><LNClass name="{class}" base="Base"/></LNClasses><CDCs><CDC name="SPS"/></CDCs><PresenceConditions><PresenceCondition name="{rule}"/></PresenceConditions></NS>"#
            );
            let xml = xml.as_bytes();
            let doc = import(
                xml,
                manifest(xml),
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
            let bundle = doc
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 2,
                            max_data_objects: 1,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 0,
                        max_attribute_types: 0,
                        max_attribute_members: 0,
                        max_presence_conditions: 1,
                    },
                    2,
                    1,
                )
                .unwrap();
            model.logical_node_types[0].class = class.into();
            let ctx = DerivedStatisticsContext {
                presence: Default::default(),
                root_logical_device: root,
                ln_and_ld_namespaces: names,
            };
            for present in [true, false] {
                model.logical_node_types[0].data_objects.clear();
                if present {
                    model.logical_node_types[0].data_objects.push(obj.clone());
                }
                let check = bundle.validate_derived_statistics_with_context(
                    doc.manifest().into(),
                    &model,
                    "ln0",
                    ctx,
                    &mut || false,
                );
                let service_check = bundle.validate_derived_statistics_with_services(
                    doc.manifest().into(),
                    &model,
                    "ln0",
                    ctx,
                    &|object| {
                        assert_eq!(object.name, "Mod");
                        assert_eq!(object.data_set_presence, Some("DeviceService"));
                        assert_eq!(object.data_set_presence_args, Some("reporting"));
                        Some(Required)
                    },
                    &mut || false,
                );
                if rule == "DeviceService" {
                    assert_eq!(service_check.is_ok(), present);
                } else {
                    assert_eq!(service_check, check);
                }
                let observation = expected.map(|requirement| NsdPresenceObservation {
                    requirement,
                    present,
                });
                if observation.is_some_and(NsdPresenceObservation::is_satisfied) {
                    assert_eq!(check, Ok(()));
                } else {
                    assert!(
                        matches!(check,Err(NsdSclTypeError::DerivedPresence{observation:o,..}) if o==observation),
                        "{check:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn sibling_presence_is_scoped_to_cdc_and_constructed_members() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><CDCs><CDC name="SPS"><DataAttribute name="stVal" type="Shape" typeKind="CONSTRUCTED" fc="ST"/><DataAttribute name="extra" type="BOOLEAN" fc="ST" presCond="MO" presCondArgs="stVal"/><DataAttribute name="unused" type="BOOLEAN" fc="ST" presCond="F"/></CDC></CDCs><ConstructedAttributes><ConstructedAttribute name="Shape"><SubDataAttribute name="extra" type="BOOLEAN" presCond="MF" presCondArgs="flag"/><SubDataAttribute name="flag" type="BOOLEAN"/><SubDataAttribute name="unused" type="BOOLEAN" presCond="F"/></ConstructedAttribute></ConstructedAttributes><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions><PresenceCondition name="MO"/><PresenceCondition name="MF"/><PresenceCondition name="F"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 0,
                        max_data_objects: 0,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 3,
                    max_attribute_types: 2,
                    max_attribute_members: 3,
                    max_presence_conditions: 3,
                },
                0,
                0,
            )
            .unwrap();
        for mask in 0..32 {
            let outer = if mask & 1 != 0 {
                r#"<DA name="extra" bType="BOOLEAN" fc="ST"/>"#
            } else {
                ""
            };
            let inner = if mask & 2 != 0 {
                r#"<BDA name="extra" bType="BOOLEAN"/>"#
            } else {
                ""
            };
            let flag = if mask & 4 != 0 {
                r#"<BDA name="flag" bType="BOOLEAN"/>"#
            } else {
                ""
            };
            let prohibited_outer = if mask & 8 == 0 {
                ""
            } else {
                r#"<DA name="unused" bType="BOOLEAN" fc="ST"/>"#
            };
            let prohibited_inner = if mask & 16 == 0 {
                ""
            } else {
                r#"<BDA name="unused" bType="BOOLEAN"/>"#
            };
            let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
                .replace(r#"bType="BOOLEAN""#, r#"bType="Struct" type="S""#)
                .replace("<Val>false</Val>", "")
                .replace("</DOType>", &format!("{outer}{prohibited_outer}</DOType>"))
                .replace(
                    "</DataTypeTemplates>",
                    &format!(r#"<DAType id="S">{inner}{flag}{prohibited_inner}</DAType></DataTypeTemplates>"#),
                );
            let model = crate::type_model::generate(
                source.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
            )
            .unwrap();
            let check = bundle.validate_scl_data_object_tree_presence(
                doc.manifest().into(),
                &model,
                "sps",
                None,
                Default::default(),
                None,
                &mut || false,
            );
            if matches!(mask, 9 | 15 | 25 | 31) {
                assert!(
                    matches!(
                        check,
                        Err(NsdSclCdcError::PresenceViolation {
                            member: "unused",
                            condition: "F",
                            observation: NsdPresenceObservation {
                                requirement: NsdPresenceRequirement::Forbidden,
                                present: true
                            }
                        })
                    ),
                    "{mask} {check:?}"
                );
            }
            if matches!(mask, 17 | 23) {
                assert!(
                    matches!(
                        check,
                        Err(NsdSclCdcError::SubattributePresence {
                            member: "unused",
                            condition: "F",
                            observation: Some(NsdPresenceObservation {
                                requirement: NsdPresenceRequirement::Forbidden,
                                present: true
                            }),
                            ..
                        })
                    ),
                    "{mask} {check:?}"
                );
            }
            assert_eq!(check.is_ok(), matches!(mask, 1 | 7), "{mask} {check:?}");
        }
    }

    #[test]
    fn malformed_group_cannot_conflict_with_a_valid_present_member() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <LNClasses><LNClass name="LLN0">
            <DataObject name="Mod" type="SPS" presCond="AllOnlyOneGroup" presCondArgs="01"/>
            <DataObject name="Other" type="SPS" presCond="AllOnlyOneGroup" presCondArgs="bad"/>
          </LNClass></LNClasses>
          <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC></CDCs>
          <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes>
          <PresenceConditions><PresenceCondition name="AllOnlyOneGroup"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 2,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 1,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 1,
                },
                1,
                2,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid").replace(
            "</LNodeType>",
            r#"<DO name="Other" type="sps"/></LNodeType>"#,
        );
        let model = crate::instance_model::generate(
            source.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let result = bundle.validate_scl_instance_presence(
            doc.manifest().into(),
            &model,
            0,
            Default::default(),
            &mut || false,
        );
        assert!(
            matches!(result, Err(NsdSclTypeError::UnsupportedPresence(object)) if object.name == "Other")
        );
    }

    #[test]
    #[allow(
        clippy::format_push_string,
        reason = "Format generated text in complete fragments"
    )]
    fn scaling_configuration_follows_instantiated_integer_components() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <CDCs><CDC name="SPS">
        <DataAttribute name="stVal" type="AnalogueValue" typeKind="CONSTRUCTED" fc="ST"/>
        <DataAttribute name="vector" type="Vector" typeKind="CONSTRUCTED" fc="ST"/>
        <DataAttribute name="scale" type="T" fc="CF" presCond="MFscaledAV"/>
        <DataAttribute name="magScale" type="T" fc="CF" presCond="MFscaledMagV"/>
        <DataAttribute name="angScale" type="T" fc="CF" presCond="MFscaledAngV"/>
        </CDC></CDCs><ConstructedAttributes><ConstructedAttribute name="AnalogueValue"/>
        <ConstructedAttribute name="Vector"/></ConstructedAttributes><BasicTypes><BasicType name="T"/></BasicTypes>
        <PresenceConditions><PresenceCondition name="MFscaledAV"/><PresenceCondition name="MFscaledMagV"/>
        <PresenceCondition name="MFscaledAngV"/></PresenceConditions></NS>"#;
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = document
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 0,
                        max_data_objects: 0,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 5,
                    max_attribute_types: 3,
                    max_attribute_members: 0,
                    max_presence_conditions: 3,
                },
                0,
                0,
            )
            .unwrap();
        for integer_mask in 0..8 {
            let av = |bit: i32| {
                if integer_mask & bit != 0 {
                    "Int"
                } else {
                    "Float"
                }
            };
            for config_mask in 0..8 {
                let mut fields = format!(
                    r#"<DA name="stVal" bType="Struct" type="{}" fc="ST"/><DA name="vector" bType="Struct" type="V" fc="ST"/>"#,
                    av(1)
                );
                for (idx, name) in ["scale", "magScale", "angScale"].iter().enumerate() {
                    if config_mask & (1 << idx) != 0 {
                        fields.push_str(&format!(r#"<DA name="{name}" bType="INT32" fc="CF"/>"#));
                    }
                }
                let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
                    .replace(r#"<DA name="stVal" bType="BOOLEAN" fc="ST" dchg="true"><Val>false</Val></DA>"#, &fields)
                    .replace("</DataTypeTemplates>", &format!(r#"<DAType id="V"><BDA name="mag" bType="Struct" type="{}"/>
                    <BDA name="ang" bType="Struct" type="{}"/></DAType><DAType id="Int"><BDA name="i" bType="INT32"/></DAType>
                    <DAType id="Float"><BDA name="f" bType="FLOAT32"/></DAType></DataTypeTemplates>"#, av(2), av(4)));
                let model = crate::type_model::generate(
                    source.as_bytes(),
                    crate::model::DocumentKind::Cid,
                    crate::version::CompatibilityPolicy::Exact(
                        crate::version::SclEdition::Edition2_1,
                    ),
                    Default::default(),
                )
                .unwrap();
                let result = bundle.validate_scl_data_object_presence(
                    document.manifest().into(),
                    &model,
                    "sps",
                    None,
                    Default::default(),
                    None,
                    &mut || false,
                );
                if integer_mask == config_mask {
                    result.unwrap();
                } else {
                    assert!(
                        matches!(result, Err(NsdSclCdcError::PresenceViolation { .. })),
                        "{result:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[allow(
        clippy::format_push_string,
        reason = "Format generated text in complete fragments"
    )]
    fn nested_choice_groups_and_individual_enum_defaults_are_checked() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="Shape" typeKind="CONSTRUCTED" fc="ST"/></CDC></CDCs>
        <ConstructedAttributes><ConstructedAttribute name="Shape">
        <SubDataAttribute name="a" type="Choice" typeKind="ENUMERATED" presCond="AllOnlyOneGroup" presCondArgs="1"/>
        <SubDataAttribute name="b" type="Choice" typeKind="ENUMERATED" presCond="AllOnlyOneGroup" presCondArgs="1"/>
        <SubDataAttribute name="c" type="Choice" typeKind="ENUMERATED" presCond="AllOnlyOneGroup" presCondArgs="2"/>
        </ConstructedAttribute></ConstructedAttributes>
        <Enumerations><Enumeration name="Choice"><Literal name="yes" literalVal="7"/></Enumeration></Enumerations>
        <PresenceConditions><PresenceCondition name="AllOnlyOneGroup"/></PresenceConditions></NS>"#;
        for condition in ["AllOnlyOneGroup", "AllAtLeastOneGroup", "AtMostOne"] {
            let xml = core::str::from_utf8(xml)
                .unwrap()
                .replace("AllOnlyOneGroup", condition);
            let xml = if condition == "AtMostOne" {
                xml.replace(r#" presCondArgs="1""#, "")
                    .replace(r#" presCondArgs="2""#, "")
            } else {
                xml
            };
            let xml = xml.as_bytes();
            let document = import(
                xml,
                manifest(xml),
                XmlLimits::default(),
                |_| Ok::<_, ()>(()),
            )
            .unwrap();
            let bundle = document
                .validated_dependency_catalogs(
                    &[],
                    NsdCatalogBundleLimits {
                        nodes: NsdNamespaceCatalogLimits {
                            max_documents: 1,
                            max_dependencies: 0,
                            max_classes: 0,
                            max_data_objects: 0,
                        },
                        max_cdcs: 1,
                        max_cdc_members: 1,
                        max_attribute_types: 2,
                        max_attribute_members: 4,
                        max_presence_conditions: 1,
                    },
                    0,
                    0,
                )
                .unwrap();
            for mask in 0..8 {
                let mut fields = alloc::string::String::new();
                for (index, name) in ["a", "b", "c"].iter().enumerate() {
                    if mask & (1 << index) != 0 {
                        fields.push_str(&format!(
                            r#"<BDA name="{name}" bType="Enum" type="E"><Val>yes</Val></BDA>"#
                        ));
                    }
                }
                let source = include_str!("../tests/fixtures/v1/ed2_1.cid").replace(r#"bType="BOOLEAN""#,r#"bType="Struct" type="S""#).replace("<Val>false</Val>","")
                    .replace("</DataTypeTemplates>", &format!(r#"<DAType id="S">{fields}</DAType><EnumType id="E"><EnumVal ord="7">yes</EnumVal></EnumType></DataTypeTemplates>"#));
                let mut model = crate::type_model::generate(
                    source.as_bytes(),
                    crate::model::DocumentKind::Cid,
                    crate::version::CompatibilityPolicy::Exact(
                        crate::version::SclEdition::Edition2_1,
                    ),
                    Default::default(),
                )
                .unwrap();
                let check = |model: &crate::type_model::TypeModel| {
                    bundle
                        .validate_scl_data_object_tree_presence(
                            document.manifest().into(),
                            model,
                            "sps",
                            None,
                            Default::default(),
                            None,
                            &mut || false,
                        )
                        .map_err(|e| format!("{e:?}"))
                };
                let valid = match condition {
                    "AtMostOne" => matches!(mask, 0 | 1 | 2 | 4),
                    _ => matches!(mask, 3 | 4) || (mask == 7 && condition == "AllAtLeastOneGroup"),
                };
                let result = check(&model);
                if valid {
                    assert_eq!(result, Ok(()));
                } else {
                    assert!(result.unwrap_err().contains("SubattributePresence"));
                }
                if mask == 3 && valid {
                    model.data_attribute_types[0].attributes[1].initial_values[0].lexical =
                        "unknown".into();
                    assert!(check(&model).unwrap_err().contains("InitialValue"));
                }
            }
        }
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        clippy::too_many_lines,
        reason = "Keep error storage inline without adding allocation. Keep the ordered steps together"
    )]
    fn runtime_ln_checks_shared_type_with_each_objects_control_capabilities() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/>
        <DataObject name="Other" type="SPS"/></LNClass></LNClasses>
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/>
        <DataAttribute name="ctlModel" type="Control" typeKind="ENUMERATED" fc="CF"/>
        <DataAttribute name="selected" type="BOOLEAN" fc="ST" presCond="MOsbo"/>
        <DataAttribute name="enhanced" type="BOOLEAN" fc="ST" presCond="MOenhanced"/></CDC></CDCs>
        <Enumerations><Enumeration name="Control"><Literal name="direct" literalVal="1"/><Literal name="sbo" literalVal="2"/><Literal name="enhanced" literalVal="3"/></Enumeration></Enumerations><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions>
        <PresenceCondition name="MOsbo"/><PresenceCondition name="MOenhanced"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 2,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 4,
                    max_attribute_types: 2,
                    max_attribute_members: 3,
                    max_presence_conditions: 2,
                },
                1,
                2,
            )
            .unwrap();
        let bytes = include_bytes!("../tests/fixtures/v1/ed2_1.cid");
        let kind = crate::model::DocumentKind::Cid;
        let edition =
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1);
        let mut model =
            crate::type_model::generate(bytes, kind, edition, Default::default()).unwrap();
        let runtime = crate::runtime::generate(bytes, kind, edition, Default::default()).unwrap();
        let instance = &runtime.ieds[0].access_points[0].logical_devices[0].logical_nodes[0];
        let objects = &mut model.logical_node_types[0].data_objects;
        let mut other = objects[0].clone();
        other.name = "Other".into();
        objects.push(other);
        let direct = ControlPresence {
            select_before_operate: false,
            enhanced_security: false,
        };
        for (second, expected) in [
            (Some(direct), None),
            (
                Some(ControlPresence {
                    select_before_operate: true,
                    ..direct
                }),
                Some("selected"),
            ),
            (
                Some(ControlPresence {
                    enhanced_security: true,
                    ..direct
                }),
                Some("enhanced"),
            ),
            (None, Some("selected")),
        ] {
            let result = bundle.validate_scl_logical_node_control_presence(
                doc.manifest().into(),
                &model,
                instance,
                Default::default(),
                &mut |name| if name == "Mod" { Some(direct) } else { second },
                &mut || false,
            );
            match (result, expected) {
                (Ok(()), None) => {}
                (
                    Err(NsdSclTypeError::ObjectTree {
                        object: "Other",
                        error,
                    }),
                    Some(expected),
                ) => match (*error, second) {
                    (NsdSclCdcError::PresenceViolation { member, .. }, Some(_))
                    | (NsdSclCdcError::UnsupportedPresence { member, .. }, None) => {
                        assert_eq!(member, expected);
                    }
                    outcome => panic!("{outcome:?}"),
                },
                outcome => panic!("{outcome:?}"),
            }
        }
        let source = core::str::from_utf8(bytes).unwrap()
            .replace("</DOType>", r#"<DA name="ctlModel" bType="Enum" type="Control" fc="CF"><Val>direct</Val></DA></DOType>"#)
            .replace("</DataTypeTemplates>", r#"<EnumType id="Control"><EnumVal ord="1">direct</EnumVal><EnumVal ord="2">sbo</EnumVal><EnumVal ord="3">enhanced</EnumVal></EnumType></DataTypeTemplates>"#);
        for invalid in [false, true] {
            let mut instance = crate::instance_model::generate(
                source.as_bytes(),
                kind,
                edition,
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let ctl = instance.types.data_object_types[0]
                .members
                .iter_mut()
                .find_map(|m| match m {
                    crate::type_model::DataObjectMember::Attribute(a) if a.name == "ctlModel" => {
                        Some(a)
                    }
                    _ => None,
                })
                .unwrap();
            if invalid {
                ctl.initial_values[0].lexical = "unknown".into();
            } else {
                ctl.initial_values.clear();
            }
            let result = bundle.validate_scl_instance_presence(
                doc.manifest().into(),
                &instance,
                0,
                Default::default(),
                &mut || false,
            );
            if invalid {
                assert_eq!(
                    result,
                    Err(NsdSclTypeError::InstanceControl {
                        node: 0,
                        object: "Mod",
                        error: crate::information_model::IndicationError::Attribute("ctlModel")
                    })
                );
            } else {
                assert!(
                    matches!(result, Err(NsdSclTypeError::ObjectTree {object: "Mod",error}) if matches!(*error, NsdSclCdcError::UnsupportedPresence {condition: "MOsbo", ..}))
                );
            }
        }
        for (assignment, missing) in [
            ("", None),
            ("sbo", Some("selected")),
            ("enhanced", Some("enhanced")),
        ] {
            let source = if assignment.is_empty() {
                source.clone()
            } else {
                source.replace("</LN0>", &format!(r#"<DOI name="Mod"><DAI name="ctlModel"><Val>{assignment}</Val></DAI></DOI></LN0>"#))
            };
            let model = crate::instance_model::generate(
                source.as_bytes(),
                kind,
                edition,
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let check = |index| {
                bundle.validate_scl_instance_presence(
                    doc.manifest().into(),
                    &model,
                    index,
                    Default::default(),
                    &mut || false,
                )
            };
            assert_eq!(check(1), Err(NsdSclTypeError::InstanceNode(1)));
            match (check(0), missing) {
                (Ok(()), None) => {}
                (
                    Err(NsdSclTypeError::ObjectTree {
                        object: "Mod",
                        error,
                    }),
                    Some(name),
                ) => assert!(
                    matches!(*error, NsdSclCdcError::PresenceViolation {member, ..} if member == name)
                ),
                result => panic!("{result:?}"),
            }
        }
    }

    #[test]
    #[allow(
        clippy::format_push_string,
        reason = "Format generated text in complete fragments"
    )]
    fn wide_cdc_and_constructed_groups_do_not_rescan_declarations_per_field() {
        use alloc::string::String;

        const WIDTH: usize = 128;
        let mut direct = String::new();
        let mut nested = String::new();
        let mut attributes = String::new();
        let mut fields = String::new();
        for i in 0..WIDTH {
            let j = WIDTH - 1 - i;
            direct.push_str(&format!(r#"<DataAttribute name="f{i}" type="BOOLEAN" fc="ST" presCond="AllOrNonePerGroup" presCondArgs="1"/>"#));
            nested.push_str(&format!(r#"<SubDataAttribute name="f{i}" type="BOOLEAN" presCond="AllOrNonePerGroup" presCondArgs="1"/>"#));
            attributes.push_str(&format!(r#"<DA name="f{j}" bType="BOOLEAN" fc="ST"/>"#));
            fields.push_str(&format!(r#"<BDA name="f{j}" bType="BOOLEAN"/>"#));
        }
        let xml = format!(
            r#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="Shape" typeKind="CONSTRUCTED" fc="ST"/>{direct}</CDC></CDCs>
        <ConstructedAttributes><ConstructedAttribute name="Shape">{nested}</ConstructedAttribute></ConstructedAttributes>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions><PresenceCondition name="AllOrNonePerGroup"/></PresenceConditions></NS>"#
        );
        let xml = xml.as_bytes();
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = document
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 0,
                        max_data_objects: 0,
                    },
                    max_cdcs: 1,
                    max_cdc_members: WIDTH + 1,
                    max_attribute_types: 2,
                    max_attribute_members: WIDTH,
                    max_presence_conditions: 1,
                },
                0,
                0,
            )
            .unwrap();
        let source = include_str!("../tests/fixtures/v1/ed2_1.cid")
            .replace(r#"bType="BOOLEAN""#, r#"bType="Struct" type="S""#)
            .replace("<Val>false</Val>", "")
            .replace("</DOType>", &format!("{attributes}</DOType>"))
            .replace(
                "</DataTypeTemplates>",
                &format!(r#"<DAType id="S">{fields}</DAType></DataTypeTemplates>"#),
            );
        let model = crate::type_model::generate(
            source.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let mut polls = 0;
        bundle
            .validate_scl_data_object_tree_presence(
                document.manifest().into(),
                &model,
                "sps",
                None,
                Default::default(),
                None,
                &mut || {
                    polls += 1;
                    polls > 60 * WIDTH
                },
            )
            .unwrap();
        assert!(polls >= WIDTH);
    }

    #[test]
    fn direct_cdc_groups_are_scoped_by_condition_and_argument() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <CDCs><CDC name="SPS">
        <DataAttribute name="stVal" type="BOOLEAN" fc="ST" presCond="AtLeastOne" presCondArgs="1"/>
        <DataAttribute name="other" type="BOOLEAN" fc="ST" presCond="AtLeastOne" presCondArgs="1"/>
        <DataAttribute name="a" type="BOOLEAN" fc="ST" presCond="AllOrNonePerGroup" presCondArgs="1"/>
        <DataAttribute name="b" type="BOOLEAN" fc="ST" presCond="AllOrNonePerGroup" presCondArgs="1"/>
        <DataAttribute name="x" type="BOOLEAN" fc="ST" presCond="AtMostOne"/>
        <DataAttribute name="y" type="BOOLEAN" fc="ST" presCond="AtMostOne"/>
        <DataAttribute name="selected" type="BOOLEAN" fc="ST" presCond="MOsbo"/>
        </CDC></CDCs><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions>
        <PresenceCondition name="AtLeastOne"/><PresenceCondition name="AllOrNonePerGroup"/>
        <PresenceCondition name="AtMostOne"/><PresenceCondition name="MOsbo"/></PresenceConditions></NS>"#;
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = document
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 0,
                        max_data_objects: 0,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 7,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 4,
                },
                0,
                0,
            )
            .unwrap();
        let mut model = crate::type_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let original = model.data_object_types[0].members[0].clone();
        for (names, sbo, expected) in [
            (&["other", "x"][..], false, None),
            (&["other", "x", "y"][..], false, Some("x")),
            (&[][..], false, Some("stVal")),
            (&["other"][..], false, None),
            (&["stVal", "b"][..], false, Some("a")),
            (&["other", "a", "b"][..], true, Some("selected")),
            (&["stVal", "selected"][..], true, None),
            (&["stVal", "selected"][..], false, None),
        ] {
            model.data_object_types[0].members = names
                .iter()
                .map(|name| {
                    let mut member = original.clone();
                    if let crate::type_model::DataObjectMember::Attribute(a) = &mut member {
                        a.name = (*name).into();
                    }
                    member
                })
                .collect();
            let result = bundle.validate_scl_data_object_presence(
                document.manifest().into(),
                &model,
                "sps",
                None,
                Default::default(),
                Some(ControlPresence {
                    select_before_operate: sbo,
                    enhanced_security: false,
                }),
                &mut || false,
            );
            match (result, expected) {
                (Err(NsdSclCdcError::PresenceViolation { member, .. }), Some(name)) => {
                    assert_eq!(member, name);
                }
                (Ok(()), None) => {}
                other => panic!("unexpected outcome {other:?}"),
            }
        }
    }

    #[test]
    #[allow(
        clippy::format_push_string,
        reason = "Format generated text in complete fragments"
    )]
    fn controlled_status_group_requires_all_present_members_or_status_only() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
        <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/></LNClass></LNClasses>
        <CDCs><CDC name="SPS"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/>
        <DataAttribute name="first" type="BOOLEAN" fc="ST" presCond="MAllOrNonePerGroup" presCondArgs="1"/>
        <DataAttribute name="second" type="BOOLEAN" fc="ST" presCond="MAllOrNonePerGroup" presCondArgs="1"/>
        <DataAttribute name="ctlModel" type="Ctl" typeKind="ENUMERATED" fc="CF"/></CDC></CDCs>
        <Enumerations><Enumeration name="Ctl"><Literal name="status-only" literalVal="0"/>
        <Literal name="direct" literalVal="1"/></Enumeration></Enumerations>
        <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions>
        <PresenceCondition name="MAllOrNonePerGroup"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 1,
                    },
                    max_cdcs: 1,
                    max_cdc_members: 4,
                    max_attribute_types: 2,
                    max_attribute_members: 2,
                    max_presence_conditions: 1,
                },
                1,
                2,
            )
            .unwrap();
        for (fields, ctl, valid, fallback) in [
            (0, "direct", true, true),
            (0, "status-only", false, false),
            (1, "direct", false, false),
            (2, "direct", false, false),
            (3, "direct", true, false),
            (3, "status-only", true, false),
        ] {
            let mut members = format!(
                r#"<DA name="ctlModel" fc="CF" bType="Enum" type="Ctl"><Val>{ctl}</Val></DA>"#
            );
            for (bit, field) in [(1, "first"), (2, "second")] {
                if fields & bit != 0 {
                    members.push_str(&format!(r#"<DA name="{field}" fc="ST" bType="BOOLEAN"/>"#));
                }
            }
            let xml = include_str!("../tests/fixtures/v1/ed2_1.cid")
                .replace("</DOType>", &format!("{members}</DOType>"))
                .replace("</DataTypeTemplates>", r#"<EnumType id="Ctl"><EnumVal ord="0">status-only</EnumVal><EnumVal ord="1">direct</EnumVal></EnumType></DataTypeTemplates>"#);
            let model = crate::instance_model::generate(
                xml.as_bytes(),
                crate::model::DocumentKind::Cid,
                crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let called = core::cell::Cell::new(false);
            let result = bundle.validate_scl_instance_presence_with_policy(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                None,
                &|_| None,
                NsdInstanceServicePolicy {
                    object: None,
                    member: Some(&|_, _| {
                        called.set(true);
                        Some(NsdPresenceRequirement::Optional)
                    }),
                },
                &mut || false,
            );
            assert_eq!(called.get(), fallback);
            if valid {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(NsdSclTypeError::ObjectTree {error, ..})
                    if matches!(*error, NsdSclCdcError::PresenceViolation {condition:"MAllOrNonePerGroup", ..}))
                );
            }
        }
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn instance_cdc_variant_uses_the_selected_objects_control_model() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/><DataObject name="Other" type="SPS"/></LNClass></LNClasses>
          <CDCs><CDC name="SPS" variant="Select"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/><DataAttribute name="ctlModel" type="Control" typeKind="ENUMERATED" fc="CF"/><DataAttribute name="selected" type="BOOLEAN" fc="ST" presCond="MOsbo"/></CDC>
          <CDC name="SPS" variant="Basic"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/><DataAttribute name="ctlModel" type="Control" typeKind="ENUMERATED" fc="CF"/></CDC></CDCs>
          <Enumerations><Enumeration name="Control"><Literal name="direct" literalVal="1"/><Literal name="sbo" literalVal="2"/></Enumeration></Enumerations>
          <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes><PresenceConditions><PresenceCondition name="MOsbo"/></PresenceConditions></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs_for_variants(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 2,
                    },
                    max_cdcs: 2,
                    max_cdc_members: 5,
                    max_attribute_types: 2,
                    max_attribute_members: 2,
                    max_presence_conditions: 1,
                },
                1,
                2,
                &mut || false,
            )
            .unwrap();
        let source=include_str!("../tests/fixtures/v1/ed2_1.cid")
          .replace("</LNodeType>", r#"<DO name="Other" type="sps"/></LNodeType>"#)
          .replace("</LN0>",r#"<DOI name="Other"><DAI name="ctlModel"><Val>sbo</Val></DAI></DOI></LN0>"#)
          .replace("</DOType>",r#"<DA name="ctlModel" bType="Enum" type="Control" fc="CF"><Val>direct</Val></DA></DOType>"#)
          .replace("</DataTypeTemplates>",r#"<EnumType id="Control"><EnumVal ord="1">direct</EnumVal><EnumVal ord="2">sbo</EnumVal></EnumType></DataTypeTemplates>"#);
        let model = crate::instance_model::generate(
            source.as_bytes(),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let check = |other| {
            bundle.validate_scl_instance_presence_with_variants(
                doc.manifest().into(),
                &model,
                0,
                Default::default(),
                &|name| if name == "Mod" { Some("Select") } else { other },
                &mut || false,
            )
        };
        assert_eq!(check(Some("Basic")), Ok(()));
        assert!(
            matches!(check(Some("Select")), Err(NsdSclTypeError::ObjectTree {object:"Other",error}) if matches!(*error,NsdSclCdcError::PresenceViolation {member:"selected",condition:"MOsbo",..}))
        );
        assert!(
            matches!(check(None), Err(NsdSclTypeError::ObjectTree {object:"Other",error}) if matches!(*error,NsdSclCdcError::Cdc(NsdCdcReferenceError::Ambiguous("SPS"))))
        );
    }

    #[test]
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn ln_tree_checks_each_top_level_cdc_variant_even_with_a_shared_type() {
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B"><LNClasses><LNClass name="LLN0"><DataObject name="Mod" type="SPS"/><DataObject name="Other" type="SPS"/></LNClass></LNClasses><CDCs><CDC name="SPS" variant="Status"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/></CDC><CDC name="SPS" variant="Other"><DataAttribute name="another" type="BOOLEAN" fc="ST"/></CDC></CDCs><BasicTypes><BasicType name="BOOLEAN"/></BasicTypes></NS>"#;
        let doc = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = doc
            .validated_dependency_catalogs_for_variants(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 1,
                        max_data_objects: 2,
                    },
                    max_cdcs: 2,
                    max_cdc_members: 2,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 0,
                },
                1,
                2,
                &mut || false,
            )
            .unwrap();
        let mut model = crate::type_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            Default::default(),
        )
        .unwrap();
        let objects = &mut model.logical_node_types[0].data_objects;
        let mut other = objects[0].clone();
        other.name = "Other".into();
        objects.push(other);
        let check = |variant: Option<&'static str>| {
            bundle.validate_scl_logical_node_tree_with_variants(
                doc.manifest().into(),
                &model,
                "ln0",
                None,
                Default::default(),
                &|object| {
                    if object == "Mod" {
                        Some("Status")
                    } else {
                        variant
                    }
                },
                &mut || false,
            )
        };
        assert_eq!(check(Some("Status")), Ok(()));
        for variant in [Some("Other"), Some("unknown"), None] {
            let Err(NsdSclTypeError::ObjectTree {
                object: "Other",
                error,
            }) = check(variant)
            else {
                panic!("expected error for {variant:?}")
            };
            match variant {
                Some("Other") => assert!(matches!(*error, NsdSclCdcError::UnknownMember("stVal"))),
                Some(_) => assert!(matches!(
                    *error,
                    NsdSclCdcError::Cdc(NsdCdcReferenceError::Missing { .. })
                )),
                None => assert!(matches!(
                    *error,
                    NsdSclCdcError::Cdc(NsdCdcReferenceError::Ambiguous("SPS"))
                )),
            }
        }
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the related namespace fixtures and their acceptance matrix together"
    )]
    fn validated_nsd_checks_scl_cdc_member_roles_constraints_and_subobjects() {
        use crate::type_model::{DataObjectMember, DataObjectReference, DataObjectType};
        let xml = br#"<NS xmlns="http://www.iec.ch/61850/2016/NSD" id="example" version="2007" revision="B">
          <CDCs><CDC name="SPS" variant="Lab"><DataAttribute name="stVal" type="BOOLEAN" fc="ST"/>
            <SubDataObject name="part" type="INS" presCond="Explicit"/><ServiceParameter name="command" type="BOOLEAN" presCond="Explicit"/>
          </CDC><CDC name="INS"><DataAttribute name="nestedValue" type="BOOLEAN" fc="ST" presCond="Explicit"/></CDC></CDCs>
          <BasicTypes><BasicType name="BOOLEAN"/></BasicTypes>
          <PresenceConditions><PresenceCondition name="Explicit"/></PresenceConditions>
        </NS>"#;
        let document = import(
            xml,
            manifest(xml),
            XmlLimits::default(),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let bundle = document
            .validated_dependency_catalogs(
                &[],
                NsdCatalogBundleLimits {
                    nodes: NsdNamespaceCatalogLimits {
                        max_documents: 1,
                        max_dependencies: 0,
                        max_classes: 0,
                        max_data_objects: 0,
                    },
                    max_cdcs: 2,
                    max_cdc_members: 4,
                    max_attribute_types: 1,
                    max_attribute_members: 0,
                    max_presence_conditions: 1,
                },
                0,
                0,
            )
            .unwrap();
        let mut scl = crate::type_model::generate(
            include_bytes!("../tests/fixtures/v1/ed2_1.cid"),
            crate::model::DocumentKind::Cid,
            crate::version::CompatibilityPolicy::Exact(crate::version::SclEdition::Edition2_1),
            crate::type_model::TypeModelLimits::default(),
        )
        .unwrap();
        let namespace = document.manifest().into();
        let required = |member: NsdCdcMember<'_>| {
            assert_eq!(member.name, "part");
            Some(NsdPresenceRequirement::Required)
        };
        assert_eq!(
            bundle.validate_scl_data_object_type_with_presence(
                namespace,
                &scl,
                "sps",
                Some("Lab"),
                required,
                &mut || false,
            ),
            Err(NsdSclCdcError::PresenceViolation {
                member: "part",
                condition: "Explicit",
                observation: NsdPresenceObservation {
                    requirement: NsdPresenceRequirement::Required,
                    present: false,
                },
            }),
        );
        scl.data_object_types.push(DataObjectType {
            id: "nested".into(),
            cdc: "INS".into(),
            members: Vec::new(),
        });
        scl.data_object_types[0]
            .members
            .push(DataObjectMember::Structured(
                DataObjectReference {
                    name: "part".into(),
                    type_id: "nested".into(),
                    transient: false,
                },
                0,
            ));
        macro_rules! check_tree {
            () => {
                check_tree!(false)
            };
            ($cancelled:expr) => {
                bundle.validate_scl_data_object_tree_with_policy(
                    namespace,
                    &scl,
                    "sps",
                    Some("Lab"),
                    NsdSclCdcPolicy {
                        member_presence: Some(&mut |_| Some(NsdPresenceRequirement::Required)),
                        basic_types: Some(&mut Some),
                        ..NsdSclCdcPolicy::default()
                    },
                    &mut || $cancelled,
                )
            };
        }
        assert!(matches!(
            check_tree!(),
            Err(NsdSclCdcError::PresenceViolation {
                member: "nestedValue",
                ..
            })
        ));
        let DataObjectMember::Attribute(mut nested) = scl.data_object_types[0].members[0].clone()
        else {
            panic!("expected attribute");
        };
        nested.name = "nestedValue".into();
        nested.basic_type = "INT32".into();
        scl.data_object_types[1]
            .members
            .push(DataObjectMember::Attribute(nested));
        assert!(matches!(
            check_tree!(),
            Err(NsdSclCdcError::Mismatch {
                member: "nestedValue",
                field: "bType",
                ..
            })
        ));
        let DataObjectMember::Attribute(nested) = &mut scl.data_object_types[1].members[0] else {
            panic!("expected attribute");
        };
        nested.basic_type = "BOOLEAN".into();
        assert_eq!(check_tree!(), Ok(()));
        let mut checkpoints = 0;
        assert_eq!(
            check_tree!({
                checkpoints += 1;
                false
            }),
            Ok(())
        );
        assert!(checkpoints > 1);
        for stop in 1..=checkpoints {
            let mut checks = 0;
            assert_eq!(
                check_tree!({
                    checks += 1;
                    checks == stop
                }),
                Err(NsdSclCdcError::Cancelled),
                "checkpoint {stop}"
            );
        }
        bundle
            .validate_scl_data_object_type_with_presence(
                namespace,
                &scl,
                "sps",
                Some("Lab"),
                required,
                &mut || false,
            )
            .unwrap();
        assert_eq!(
            bundle.validate_scl_data_object_type_with_presence(
                namespace,
                &scl,
                "sps",
                Some("Lab"),
                |_| Some(NsdPresenceRequirement::Forbidden),
                &mut || false,
            ),
            Err(NsdSclCdcError::PresenceViolation {
                member: "part",
                condition: "Explicit",
                observation: NsdPresenceObservation {
                    requirement: NsdPresenceRequirement::Forbidden,
                    present: true,
                },
            }),
        );
        assert_eq!(
            bundle.validate_scl_data_object_type_with_presence(
                namespace,
                &scl,
                "sps",
                Some("Lab"),
                |_| None,
                &mut || false,
            ),
            Err(NsdSclCdcError::UnsupportedPresence {
                member: "part",
                condition: "Explicit"
            }),
        );
        assert_eq!(
            bundle.validate_scl_data_object_type_with_presence(
                namespace,
                &scl,
                "sps",
                Some("Lab"),
                required,
                &mut || true,
            ),
            Err(NsdSclCdcError::Cancelled),
        );
        bundle
            .validate_scl_data_object_type(namespace, &scl, "sps", Some("Lab"))
            .unwrap();
        scl.data_object_types[1].cdc = "SPS".into();
        assert_eq!(
            bundle.validate_scl_data_object_type(namespace, &scl, "sps", Some("Lab")),
            Err(NsdSclCdcError::Mismatch {
                member: "part",
                field: "CDC",
                expected: "INS",
                actual: Some("SPS")
            })
        );
        let DataObjectMember::Attribute(attribute) = &mut scl.data_object_types[0].members[0]
        else {
            panic!("expected an attribute");
        };
        attribute.functional_constraint = Some("CF".into());
        assert_eq!(
            bundle.validate_scl_data_object_type(namespace, &scl, "sps", Some("Lab")),
            Err(NsdSclCdcError::Mismatch {
                member: "stVal",
                field: "FC",
                expected: "ST",
                actual: Some("CF")
            })
        );
        let DataObjectMember::Attribute(attribute) = &mut scl.data_object_types[0].members[0]
        else {
            panic!("expected an attribute");
        };
        attribute.name = "command".into();
        assert_eq!(
            bundle.validate_scl_data_object_type(namespace, &scl, "sps", Some("Lab")),
            Err(NsdSclCdcError::UnknownMember("command"))
        );
    }
}
