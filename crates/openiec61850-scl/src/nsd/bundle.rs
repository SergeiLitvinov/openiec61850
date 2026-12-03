//! Bounded catalog extraction across an admitted dependency closure.
use super::{
    ImportedNsd, NsdAttributeType, NsdAttributeTypeKind, NsdBundleValidationError, NsdCatalogError,
    NsdCdc, NsdDependency, NsdDependencyError, NsdManifest, NsdNamespaceCatalog,
    NsdNamespaceCatalogError, NsdNamespaceCatalogLimits, NsdPresenceCondition, NsdPresenceError,
};
use crate::namespace::{NamespaceError, check_cancel};
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};

/// Shared budgets for all documents reachable from the selected root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdCatalogBundleLimits {
    /// Document, dependency and logical-node budgets.
    pub nodes: NsdNamespaceCatalogLimits,
    /// Total CDC declarations, counting variants separately.
    pub max_cdcs: usize,
    /// Total direct CDC members.
    pub max_cdc_members: usize,
    /// Total attribute type declarations.
    pub max_attribute_types: usize,
    /// Total enumeration literals and constructed subattributes combined.
    pub max_attribute_members: usize,
    /// Total presence-condition declarations.
    pub max_presence_conditions: usize,
}

/// Exact reviewed root or dependency source, including release and digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdSourcePin<'a> {
    /// Identity declared in `DependsOn`.
    pub identity: NsdDependency<'a>,
    /// Exact release, preserving absence.
    pub release: Option<&'a str>,
    /// Digest of the reviewed source bytes.
    pub sha256: [u8; 32],
}

impl<'a> From<NsdManifest<'a>> for NsdSourcePin<'a> {
    fn from(manifest: NsdManifest<'a>) -> Self {
        Self {
            identity: manifest.into(),
            release: manifest.release,
            sha256: manifest.sha256,
        }
    }
}

/// Declarations belonging to one admitted document.
#[derive(Debug)]
pub struct NsdDocumentCatalog<'a> {
    /// Logical nodes, dependency declarations and source provenance.
    pub namespace: NsdNamespaceCatalog<'a>,
    /// Common data classes and variants.
    pub cdcs: Vec<NsdCdc<'a>>,
    /// Basic, enumerated and constructed attribute types.
    pub attribute_types: Vec<NsdAttributeType<'a>>,
    /// Presence-condition declarations.
    pub presence_conditions: Vec<NsdPresenceCondition<'a>>,
}

/// Dependency-first catalogs that passed the supported strict cross-reference checks.
/// The read-only view preserves that validation result. Edition-specific rules and
/// interpretation of presence conditions remain separate.
#[derive(Debug)]
pub struct ValidatedNsdCatalogs<'a> {
    documents: Vec<NsdDocumentCatalog<'a>>,
    pub(super) max_inheritance_depth: usize,
    pub(super) max_effective_objects: usize,
}

impl<'a> ValidatedNsdCatalogs<'a> {
    /// Verified documents in dependency order, with the selected root last.
    #[must_use]
    pub fn documents(&self) -> &[NsdDocumentCatalog<'a>] {
        &self.documents
    }
}

/// Failure before publication of a validated NSD bundle.
#[derive(Debug)]
pub enum NsdCatalogPreparationError<'a> {
    /// The caller cancelled extraction or validation.
    Cancelled,
    /// More than one pin was supplied for the same dependency identity.
    DuplicatePin(NsdDependency<'a>),
    /// The pinned source is absent or occurs more than once.
    PinSource {
        /// Requested release and digest.
        pin: NsdSourcePin<'a>,
        /// Whether multiple candidates matched.
        ambiguous: bool,
    },
    /// The dependency closure could not be extracted.
    Extraction(Box<NsdNamespaceCatalogError<'a>>),
    /// The extracted bundle failed semantic validation.
    Validation(Box<NsdBundleValidationError<'a>>),
}

impl core::fmt::Display for NsdCatalogPreparationError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("NSD catalog preparation cancelled"),
            Self::DuplicatePin(identity) => write!(f, "duplicate NSD source pin {identity:?}"),
            Self::PinSource { pin, ambiguous } => {
                let problem = if *ambiguous { "ambiguous" } else { "missing" };
                write!(f, "{problem} NSD source for pin {pin:?}")
            }
            Self::Extraction(error) => error.fmt(f),
            Self::Validation(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for NsdCatalogPreparationError<'_> {}

impl<'a> ImportedNsd<'a> {
    /// Prepare the dependency bundle from explicitly pinned sources when
    /// multiple releases coexist. Unpinned identities retain normal unique
    /// resolution. A pin for the root identity must match this document itself.
    /// Pinning filters candidates and never changes XML references.
    ///
    /// # Errors
    /// Invalid or repeated pins, failed catalog preparation or cancellation.
    pub fn validated_dependency_catalogs_with_pins(
        &self,
        sources: &[ImportedNsd<'a>],
        pins: &[NsdSourcePin<'a>],
        limits: NsdCatalogBundleLimits,
        max_inheritance_depth: usize,
        max_effective_objects: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ValidatedNsdCatalogs<'a>, NsdCatalogPreparationError<'a>> {
        let selected = self.select_pinned_sources(sources, pins, cancelled)?;
        self.validated_dependency_catalogs_cancellable(
            &selected,
            limits,
            max_inheritance_depth,
            max_effective_objects,
            cancelled,
        )
    }

    /// Select reviewed releases by source pin and defer top-level CDC variant
    /// selection until the SCL tree is checked. Unpinned sources must resolve uniquely.
    ///
    /// # Errors
    /// Invalid or repeated pins, invalid catalogs, exhausted budgets or cancellation.
    pub fn validated_dependency_catalogs_for_variants_with_pins(
        &self,
        sources: &[ImportedNsd<'a>],
        pins: &[NsdSourcePin<'a>],
        limits: NsdCatalogBundleLimits,
        max_inheritance_depth: usize,
        max_effective_objects: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ValidatedNsdCatalogs<'a>, NsdCatalogPreparationError<'a>> {
        let selected = self.select_pinned_sources(sources, pins, cancelled)?;
        self.validated_dependency_catalogs_for_variants(
            &selected,
            limits,
            max_inheritance_depth,
            max_effective_objects,
            cancelled,
        )
    }

    fn select_pinned_sources(
        &self,
        sources: &[ImportedNsd<'a>],
        pins: &[NsdSourcePin<'a>],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<ImportedNsd<'a>>, NsdCatalogPreparationError<'a>> {
        use NsdCatalogPreparationError as E;
        let checkpoint =
            |cancelled: &mut dyn FnMut() -> bool| check_cancel(cancelled).map_err(|_| E::Cancelled);
        checkpoint(cancelled)?;
        let mut choices = BTreeMap::new();
        for &pin in pins {
            checkpoint(cancelled)?;
            if choices.insert(pin.identity, (pin, false)).is_some() {
                return Err(E::DuplicatePin(pin.identity));
            }
        }
        let root_pin = NsdSourcePin::from(self.manifest);
        if let Some((expected, matched)) = choices.get_mut(&root_pin.identity) {
            if *expected != root_pin {
                return Err(E::PinSource {
                    pin: *expected,
                    ambiguous: false,
                });
            }
            *matched = true;
        }
        let mut selected = Vec::new();
        for source in sources {
            checkpoint(cancelled)?;
            let candidate = NsdSourcePin::from(source.manifest);
            if let Some((pin, matched)) = choices.get_mut(&candidate.identity) {
                if *pin != candidate {
                    continue;
                }
                if *matched {
                    return Err(E::PinSource {
                        pin: *pin,
                        ambiguous: true,
                    });
                }
                *matched = true;
            }
            selected.push(ImportedNsd {
                bytes: source.bytes,
                manifest: source.manifest,
                limits: source.limits,
            });
        }
        for (pin, matched) in choices.into_values() {
            checkpoint(cancelled)?;
            if !matched {
                return Err(E::PinSource {
                    pin,
                    ambiguous: false,
                });
            }
        }
        Ok(selected)
    }

    /// Extract and validate the dependency closure before publishing a read-only bundle.
    ///
    /// # Errors
    /// Invalid dependencies, declarations, references or exceeded limits.
    pub fn validated_dependency_catalogs(
        &self,
        sources: &[ImportedNsd<'a>],
        limits: NsdCatalogBundleLimits,
        max_inheritance_depth: usize,
        max_effective_objects: usize,
    ) -> Result<ValidatedNsdCatalogs<'a>, NsdCatalogPreparationError<'a>> {
        self.validated_dependency_catalogs_cancellable(
            sources,
            limits,
            max_inheritance_depth,
            max_effective_objects,
            &mut || false,
        )
    }

    /// Extract and validate using one cancellation callback for both stages.
    ///
    /// # Errors
    /// The same errors as [`Self::validated_dependency_catalogs`], plus cancellation.
    pub fn validated_dependency_catalogs_cancellable(
        &self,
        sources: &[ImportedNsd<'a>],
        limits: NsdCatalogBundleLimits,
        max_inheritance_depth: usize,
        max_effective_objects: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ValidatedNsdCatalogs<'a>, NsdCatalogPreparationError<'a>> {
        self.prepare_dependency_catalogs(
            sources,
            limits,
            max_inheritance_depth,
            max_effective_objects,
            false,
            cancelled,
        )
    }

    /// Prepare a bundle for per-object CDC variant selection during SCL tree checks.
    /// An unqualified LN object may reference multiple visible variants of the same CDC.
    /// Nested settings in one declaring namespace may defer selection to their SCL value FC.
    /// All candidate branches are checked for missing references and cycles.
    ///
    /// # Errors
    /// Invalid catalogs, unresolved references, exhausted budgets or cancellation.
    pub fn validated_dependency_catalogs_for_variants(
        &self,
        sources: &[ImportedNsd<'a>],
        limits: NsdCatalogBundleLimits,
        max_inheritance_depth: usize,
        max_effective_objects: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ValidatedNsdCatalogs<'a>, NsdCatalogPreparationError<'a>> {
        self.prepare_dependency_catalogs(
            sources,
            limits,
            max_inheritance_depth,
            max_effective_objects,
            true,
            cancelled,
        )
    }

    fn prepare_dependency_catalogs(
        &self,
        sources: &[ImportedNsd<'a>],
        limits: NsdCatalogBundleLimits,
        max_inheritance_depth: usize,
        max_effective_objects: usize,
        defer_object_variants: bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ValidatedNsdCatalogs<'a>, NsdCatalogPreparationError<'a>> {
        use NsdCatalogPreparationError as E;
        let documents = self
            .dependency_catalogs_cancellable(sources, limits, cancelled)
            .map_err(|error| match error {
                NsdNamespaceCatalogError::Cancelled => E::Cancelled,
                error => E::Extraction(Box::new(error)),
            })?;
        super::validation::validate_dependency_catalogs_mode(
            &documents,
            max_inheritance_depth,
            max_effective_objects,
            defer_object_variants,
            cancelled,
        )
        .map_err(|error| match error {
            NsdBundleValidationError::Cancelled => E::Cancelled,
            error => E::Validation(Box::new(error)),
        })?;
        Ok(ValidatedNsdCatalogs {
            documents,
            max_inheritance_depth,
            max_effective_objects,
        })
    }

    /// Extract all supported catalogs from the admitted dependency closure.
    /// The root is last, shared dependencies appear once, and same-named
    /// declarations remain separate. Callers select declarations for semantic
    /// validation with [super::validate_catalogs].
    ///
    /// # Errors
    /// Invalid dependencies, malformed declarations or exhausted shared budgets.
    pub fn dependency_catalogs(
        &self,
        sources: &[ImportedNsd<'a>],
        limits: NsdCatalogBundleLimits,
    ) -> Result<Vec<NsdDocumentCatalog<'a>>, NsdNamespaceCatalogError<'a>> {
        self.dependency_catalogs_cancellable(sources, limits, &mut || false)
    }

    /// Extract the complete dependency bundle with cooperative cancellation.
    /// Checks occur between dependency visits, XML events and before returning the bundle.
    ///
    /// # Errors
    /// The same catalog errors as [`Self::dependency_catalogs`], plus cancellation.
    pub fn dependency_catalogs_cancellable(
        &self,
        sources: &[ImportedNsd<'a>],
        mut remaining: NsdCatalogBundleLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdDocumentCatalog<'a>>, NsdNamespaceCatalogError<'a>> {
        use NsdNamespaceCatalogError as E;
        check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        let order = self
            .dependency_graph(
                sources,
                remaining.nodes.max_documents,
                remaining.nodes.max_dependencies,
                cancelled,
                |source, dependencies| (source, dependencies),
            )
            .map_err(|error| match error {
                NsdDependencyError::Xml(NamespaceError::Cancelled) => E::Cancelled,
                error => E::Dependency(error),
            })?;
        let mut catalogs = Vec::with_capacity(order.len());
        for (source, dependencies) in order {
            let namespace =
                source.load_logical_node_catalog(dependencies, &mut remaining.nodes, cancelled)?;
            let identity = namespace.manifest.into();
            let source_pin = namespace.manifest.into();
            let declaration = |error| match error {
                NsdCatalogError::Xml(NamespaceError::Cancelled) => E::Cancelled,
                error => E::Declaration {
                    namespace: identity,
                    source: Box::new(source_pin),
                    error,
                },
            };
            let cdcs = source
                .cdc_catalog_cancellable(remaining.max_cdcs, remaining.max_cdc_members, cancelled)
                .map_err(declaration)?;
            remaining.max_cdcs -= cdcs.len();
            remaining.max_cdc_members -= cdcs.iter().map(|cdc| cdc.members.len()).sum::<usize>();

            let attribute_types = source
                .attribute_type_catalog_cancellable(
                    remaining.max_attribute_types,
                    remaining.max_attribute_members,
                    cancelled,
                )
                .map_err(declaration)?;
            remaining.max_attribute_types -= attribute_types.len();
            remaining.max_attribute_members -= attribute_types
                .iter()
                .map(|ty| match &ty.kind {
                    NsdAttributeTypeKind::Basic => 0,
                    NsdAttributeTypeKind::Enumerated(literals) => literals.len(),
                    NsdAttributeTypeKind::Constructed(members) => members.len(),
                })
                .sum::<usize>();

            let presence_conditions = source
                .presence_conditions_cancellable(remaining.max_presence_conditions, cancelled)
                .map_err(|error| match error {
                    NsdPresenceError::Xml(NamespaceError::Cancelled) => E::Cancelled,
                    error => E::Presence {
                        namespace: identity,
                        source: Box::new(source_pin),
                        error,
                    },
                })?;
            remaining.max_presence_conditions -= presence_conditions.len();
            catalogs.push(NsdDocumentCatalog {
                namespace,
                cdcs,
                attribute_types,
                presence_conditions,
            });
        }
        check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        Ok(catalogs)
    }
}
