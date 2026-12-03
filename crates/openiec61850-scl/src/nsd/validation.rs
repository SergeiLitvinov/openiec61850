//! Cross-reference validation of caller-selected NSD catalogs.
use super::{
    NsdAttributeType, NsdAttributeTypeIndex, NsdCdc, NsdCdcIndex, NsdCdcReferenceError,
    NsdDependency, NsdDocumentCatalog, NsdInheritanceError, NsdLogicalNodeDeclaration,
    NsdPresenceCondition, NsdPresenceError, NsdPresenceIndex, NsdTypeReferenceError,
    resolve_indexed_logical_node,
};
use crate::namespace::{NamespaceError, check_cancel};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

/// Error validating a dependency-ordered NSD bundle.
#[derive(Debug)]
pub enum NsdBundleValidationError<'a> {
    /// The caller cancelled semantic validation.
    Cancelled,
    /// A document identity occurs twice.
    Duplicate(NsdDependency<'a>),
    /// A dependency is absent or does not precede its dependent.
    Unavailable {
        /// Declaring document.
        document: NsdDependency<'a>,
        /// Unavailable dependency.
        dependency: NsdDependency<'a>,
    },
    /// A logical-node inheritance chain cannot be resolved.
    Inheritance {
        /// Namespace declaring the class.
        document: NsdDependency<'a>,
        /// Class being resolved.
        class: &'a str,
        /// Inheritance failure.
        error: NsdInheritanceError<'a>,
    },
    /// References could not be validated in this document's visible scope.
    Catalog {
        /// Document whose scope failed validation.
        document: NsdDependency<'a>,
        /// Reference or declaration error.
        error: NsdCatalogValidationError<'a>,
    },
}

impl core::fmt::Display for NsdBundleValidationError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("NSD bundle validation cancelled"),
            Self::Duplicate(document) => write!(f, "duplicate NSD document {document:?}"),
            Self::Unavailable {
                document,
                dependency,
            } => {
                write!(
                    f,
                    "NSD {document:?}: dependency {dependency:?} is missing or out of order"
                )
            }
            Self::Catalog { document, error } => write!(f, "NSD {document:?}: {error}"),
            Self::Inheritance {
                document,
                class,
                error,
            } => {
                write!(f, "NSD {document:?}, class {class}: {error}")
            }
        }
    }
}

impl core::error::Error for NsdBundleValidationError<'_> {}

/// Validate the dependency-ordered catalogs returned by
/// [super::ImportedNsd::dependency_catalogs]. Each document sees only itself and
/// its transitive dependencies. The strict profile rejects duplicate names or
/// ambiguous unqualified references within a visible scope, without shadowing.
/// Inheritance limits apply per effective logical-node class, counting the
/// class itself in the depth and including inherited objects in the object count.
///
/// # Errors
/// Duplicate document identities, missing or out-of-order dependencies, or
/// invalid declarations or references within a document's visible scope.
pub fn validate_dependency_catalogs<'a>(
    bundle: &[NsdDocumentCatalog<'a>],
    max_inheritance_depth: usize,
    max_effective_objects: usize,
) -> Result<(), NsdBundleValidationError<'a>> {
    validate_dependency_catalogs_cancellable(
        bundle,
        max_inheritance_depth,
        max_effective_objects,
        &mut || false,
    )
}

/// Validate the same dependency-scoped declarations with cooperative cancellation.
/// Checks run between documents, graph visits and reference checks. Building an
/// individual name index is bounded by the catalog and runs to completion.
///
/// # Errors
/// The same errors as [`validate_dependency_catalogs`], plus cancellation.
pub fn validate_dependency_catalogs_cancellable<'a>(
    bundle: &[NsdDocumentCatalog<'a>],
    max_inheritance_depth: usize,
    max_effective_objects: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdBundleValidationError<'a>> {
    validate_dependency_catalogs_mode(
        bundle,
        max_inheritance_depth,
        max_effective_objects,
        false,
        cancelled,
    )
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
pub(super) fn validate_dependency_catalogs_mode<'a>(
    bundle: &[NsdDocumentCatalog<'a>],
    max_inheritance_depth: usize,
    max_effective_objects: usize,
    defer_object_variants: bool,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdBundleValidationError<'a>> {
    use NsdBundleValidationError as E;
    let checkpoint =
        |cancelled: &mut dyn FnMut() -> bool| check_cancel(cancelled).map_err(|_| E::Cancelled);
    checkpoint(cancelled)?;
    let mut indices = BTreeMap::new();
    for (index, catalog) in bundle.iter().enumerate() {
        checkpoint(cancelled)?;
        let document = catalog.namespace.manifest.into();
        if indices.insert(document, index).is_some() {
            return Err(E::Duplicate(document));
        }
        for &dependency in &catalog.namespace.dependencies {
            checkpoint(cancelled)?;
            if indices.get(&dependency).is_none_or(|&found| found >= index) {
                return Err(E::Unavailable {
                    document,
                    dependency,
                });
            }
        }
    }

    let namespaces = indices
        .iter()
        .map(|(&identity, &index)| (identity, &bundle[index].namespace))
        .collect();
    for (index, catalog) in bundle.iter().enumerate() {
        checkpoint(cancelled)?;
        let document = catalog.namespace.manifest.into();
        for node in &catalog.namespace.logical_nodes {
            let class = node.class.name;
            resolve_indexed_logical_node(
                &namespaces,
                document,
                class,
                max_inheritance_depth,
                max_effective_objects,
                cancelled,
            )
            .map_err(|error| match error {
                NsdInheritanceError::Cancelled => E::Cancelled,
                error => E::Inheritance {
                    document,
                    class,
                    error,
                },
            })?;
        }
        let visible = visible_catalogs(bundle, &indices, index, || checkpoint(cancelled))?;
        let scope = || visible.iter().map(|&index| &bundle[index]);
        let wrap = |error: NsdCatalogValidationError<'a>| {
            if error.is_cancelled() {
                E::Cancelled
            } else {
                E::Catalog { document, error }
            }
        };
        let cdc_index =
            NsdCdcIndex::new_cancellable(scope().flat_map(|source| &source.cdcs), cancelled)
                .map_err(NsdCatalogValidationError::Cdc)
                .map_err(wrap)?;
        validate_object_cdcs(
            &cdc_index,
            &catalog.namespace.logical_nodes,
            defer_object_variants,
            cancelled,
        )
        .map_err(wrap)?;
        // A nested setting may defer its variant only within one declaring namespace.
        let mut deferred = BTreeSet::new();
        if defer_object_variants {
            let mut owners = BTreeMap::new();
            for &index in &visible {
                for cdc in &bundle[index].cdcs {
                    checkpoint(cancelled)?;
                    if super::scl_cdc::setting_value_name(cdc.name).is_some() {
                        let owner = owners.entry(cdc.name).or_insert(Some(index));
                        if *owner != Some(index) {
                            *owner = None;
                        }
                    }
                }
            }
            deferred.extend(
                owners
                    .into_iter()
                    .filter_map(|(name, owner)| owner.map(|_| name)),
            );
        }
        cdc_index
            .validate_subobject_variants(&deferred, cancelled)
            .map_err(NsdCatalogValidationError::Cdc)
            .map_err(wrap)?;
        NsdAttributeTypeIndex::new_cancellable(
            scope().flat_map(|source| &source.attribute_types),
            cancelled,
        )
        .and_then(|index| index.validate_references_cancellable(&catalog.cdcs, cancelled))
        .map_err(NsdCatalogValidationError::AttributeType)
        .map_err(wrap)?;
        NsdPresenceIndex::new_cancellable(
            scope().flat_map(|source| source.presence_conditions.iter().copied()),
            cancelled,
        )
        .and_then(|index| {
            index.validate_references_cancellable(
                &catalog.namespace.logical_nodes,
                &catalog.cdcs,
                &catalog.attribute_types,
                cancelled,
            )
        })
        .map_err(NsdCatalogValidationError::Presence)
        .map_err(wrap)?;
    }
    checkpoint(cancelled)
}

pub(super) fn visible_catalogs<'a, E>(
    bundle: &[NsdDocumentCatalog<'a>],
    indices: &BTreeMap<NsdDependency<'a>, usize>,
    index: usize,
    mut checkpoint: impl FnMut() -> Result<(), E>,
) -> Result<BTreeSet<usize>, E> {
    let mut pending = Vec::from([index]);
    let mut visible = BTreeSet::from([index]);
    while let Some(current) = pending.pop() {
        for dependency in &bundle[current].namespace.dependencies {
            checkpoint()?;
            let child = indices[dependency];
            if visible.insert(child) {
                pending.push(child);
            }
        }
    }
    Ok(visible)
}

/// Failure to validate the selected set of NSD declarations.
#[derive(Debug)]
pub enum NsdCatalogValidationError<'a> {
    /// An attribute type declaration or reference is invalid.
    AttributeType(NsdTypeReferenceError<'a>),
    /// A CDC declaration or subobject reference is invalid.
    Cdc(NsdCdcReferenceError<'a>),
    /// A logical-node data object has no unambiguous CDC declaration.
    LogicalNodeObject {
        /// Declaring logical-node class.
        class: &'a str,
        /// Name of the data object.
        object: &'a str,
        /// CDC lookup failure.
        error: NsdCdcReferenceError<'a>,
    },
    /// A presence condition declaration or reference is invalid.
    Presence(NsdPresenceError<'a>),
}

impl core::fmt::Display for NsdCatalogValidationError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AttributeType(error) => error.fmt(f),
            Self::Cdc(error) => error.fmt(f),
            Self::LogicalNodeObject {
                class,
                object,
                error,
            } => write!(f, "NSD {class}.{object}: {error}"),
            Self::Presence(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for NsdCatalogValidationError<'_> {}

impl NsdCatalogValidationError<'_> {
    /// Whether validation stopped at a cooperative cancellation checkpoint.
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        matches!(
            self,
            Self::Cdc(NsdCdcReferenceError::Cancelled)
                | Self::AttributeType(NsdTypeReferenceError::Cancelled)
                | Self::Presence(NsdPresenceError::Xml(NamespaceError::Cancelled))
        )
    }
}

/// Check data object CDCs, subobjects, attribute types and presence-condition
/// references against the supplied declarations. The caller chooses the catalogs
/// and any CDC variants to include. Conditions are checked by name.
///
/// # Errors
/// A declaration is duplicated or an object, type or condition reference cannot
/// be resolved. Cycles in composed CDCs and constructed types also fail.
pub fn validate_catalogs<'a>(
    logical_nodes: &[NsdLogicalNodeDeclaration<'a>],
    cdcs: &[NsdCdc<'a>],
    types: &[NsdAttributeType<'a>],
    conditions: &[NsdPresenceCondition<'a>],
) -> Result<(), NsdCatalogValidationError<'a>> {
    validate_catalogs_cancellable(logical_nodes, cdcs, types, conditions, &mut || false)
}

/// Validate selected declarations with cancellation during indexing and reference checks.
///
/// # Errors
/// The same errors as [validate_catalogs], plus cancellation.
pub fn validate_catalogs_cancellable<'a>(
    logical_nodes: &[NsdLogicalNodeDeclaration<'a>],
    cdcs: &[NsdCdc<'a>],
    types: &[NsdAttributeType<'a>],
    conditions: &[NsdPresenceCondition<'a>],
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdCatalogValidationError<'a>> {
    use NsdCatalogValidationError as E;
    let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
        check_cancel(cancelled).map_err(|_| E::Cdc(NsdCdcReferenceError::Cancelled))
    };
    checkpoint(cancelled)?;
    let cdc_index = NsdCdcIndex::new_cancellable(cdcs, cancelled).map_err(E::Cdc)?;
    validate_object_cdcs(&cdc_index, logical_nodes, false, cancelled)?;
    cdc_index
        .validate_subobjects_cancellable(cancelled)
        .map_err(E::Cdc)?;
    NsdAttributeTypeIndex::new_cancellable(types, cancelled)
        .map_err(E::AttributeType)?
        .validate_references_cancellable(cdcs, cancelled)
        .map_err(E::AttributeType)?;
    NsdPresenceIndex::new_cancellable(conditions.iter().copied(), cancelled)
        .map_err(E::Presence)?
        .validate_references_cancellable(logical_nodes, cdcs, types, cancelled)
        .map_err(E::Presence)?;
    checkpoint(cancelled)
}

fn validate_object_cdcs<'a>(
    cdc_index: &NsdCdcIndex<'_, 'a>,
    logical_nodes: &[NsdLogicalNodeDeclaration<'a>],
    defer_object_variants: bool,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdCatalogValidationError<'a>> {
    for node in logical_nodes {
        for object in &node.data_objects {
            if cancelled() {
                return Err(NsdCatalogValidationError::Cdc(
                    NsdCdcReferenceError::Cancelled,
                ));
            }
            let resolved = cdc_index.resolve(object.type_name, None);
            if defer_object_variants && matches!(resolved, Err(NsdCdcReferenceError::Ambiguous(_)))
            {
                continue;
            }
            resolved.map_err(|error| NsdCatalogValidationError::LogicalNodeObject {
                class: node.class.name,
                object: object.name,
                error,
            })?;
        }
    }
    Ok(())
}
