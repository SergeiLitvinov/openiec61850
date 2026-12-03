//! Reference validation for service declarations against a selected NSD scope.
use super::{
    AppNsBoundUsage, NsdAttributeTypeIndex, NsdCdcIndex, NsdCdcReferenceError, NsdDependency,
    NsdTypeReferenceError, SnsdAttribute, SnsdCatalog, SnsdCatalogError, SnsdCatalogLimits,
    SnsdConstructedType, ValidatedNsdCatalogs, validation::visible_catalogs,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::fmt;

/// A reference in an SNSD declaration could not be validated.
#[derive(Debug, Eq, PartialEq)]
pub enum SnsdReferenceError<'a> {
    /// The caller cancelled validation.
    Cancelled,
    /// A service constructed type name has multiple declarations.
    DuplicateConstructedType(&'a str),
    /// Service-local constructed type references form a cycle.
    ConstructedCycle(&'a str),
    /// A realization exceeded its depth, type or member budget.
    RealizationLimit,
    /// The selected attribute does not name a service-local constructed type.
    NotServiceConstructed(&'a str),
    /// A parameter placeholder has no explicit usable substitution.
    UnresolvedParameter {
        /// Constructed type containing the placeholder.
        owner: &'a str,
        /// Placeholder member name.
        member: &'a str,
    },
    /// The target CDC is absent or ambiguous in the selected model scope.
    Cdc(NsdCdcReferenceError<'a>),
    /// A member uses a constraint outside both the service and selected model.
    FunctionalConstraint {
        /// CDC or constructed type that declares the member.
        owner: &'a str,
        /// Member carrying the reference.
        member: &'a str,
        /// Unresolved functional constraint.
        constraint: &'a str,
    },
    /// A named member type failed lookup or category validation.
    AttributeType {
        /// CDC or constructed type that declares the member.
        owner: &'a str,
        /// Member carrying the reference.
        member: &'a str,
        /// Whether the reference was the underlying type.
        underlying: bool,
        /// Lookup diagnostic.
        error: NsdTypeReferenceError<'a>,
    },
}

impl fmt::Display for SnsdReferenceError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("SNSD reference validation cancelled"),
            Self::DuplicateConstructedType(name) => {
                write!(f, "duplicate SNSD constructed type {name}")
            }
            Self::ConstructedCycle(name) => write!(f, "cyclic SNSD constructed type {name}"),
            Self::RealizationLimit => f.write_str("SNSD realization limit exceeded"),
            Self::NotServiceConstructed(name) => write!(
                f,
                "SNSD attribute {name} has no service-local constructed type"
            ),
            Self::UnresolvedParameter { owner, member } => write!(
                f,
                "SNSD parameter {owner}.{member} has no usable substitution"
            ),
            Self::Cdc(error) => error.fmt(f),
            Self::FunctionalConstraint {
                owner,
                member,
                constraint,
            } => {
                write!(
                    f,
                    "SNSD {owner}.{member} uses unknown functional constraint {constraint}"
                )
            }
            Self::AttributeType {
                owner,
                member,
                underlying,
                error,
            } => {
                let field = if *underlying {
                    "underlying type"
                } else {
                    "type"
                };
                write!(f, "SNSD {owner}.{member} {field}: {error}")
            }
        }
    }
}

impl core::error::Error for SnsdReferenceError<'_> {}

/// Limits for expanding one service-local constructed type tree.
#[derive(Clone, Copy, Debug)]
pub struct SnsdRealizationLimits {
    /// Maximum depth, counting the root as one.
    pub max_depth: usize,
    /// Maximum constructed instances, including repeated references.
    pub max_types: usize,
    /// Maximum total members across all instances.
    pub max_members: usize,
}

/// One realized type in a flat, parent-first sequence.
#[derive(Debug, Eq, PartialEq)]
pub struct SnsdRealizedType<'a> {
    /// Parent type and member indices, absent on the root.
    pub parent: Option<(usize, usize)>,
    /// Realized member declarations.
    pub ty: SnsdConstructedType<'a>,
}

/// Select a service attribute and the AppNS model target used to realize it.
#[derive(Clone, Copy, Debug)]
pub struct AppNsRealizationRequest<'s> {
    /// Position of the NSD target in the bound AppNS usage.
    pub target_index: usize,
    /// CDC referenced by the service declaration.
    pub cdc: &'s str,
    /// Name of the service attribute.
    pub attribute: &'s str,
    /// Extraction budgets for the service document.
    pub catalog_limits: SnsdCatalogLimits,
    /// Expansion budgets for the selected attribute.
    pub realization_limits: SnsdRealizationLimits,
}

/// A bound AppNS usage could not be checked against a validated NSD bundle.
#[derive(Debug)]
pub enum AppNsModelValidationError<'a> {
    /// The caller cancelled extraction or validation.
    Cancelled,
    /// The selected target position is outside the usage.
    TargetIndex(usize),
    /// The selected service attribute is absent or has multiple realizations.
    ServiceAttribute {
        /// Whether more than one declaration matched the selector.
        ambiguous: bool,
    },
    /// The selected target is absent from the model bundle or its bytes differ.
    TargetSource(NsdDependency<'a>),
    /// The admitted SNSD could not be read.
    Catalog(SnsdCatalogError),
    /// The selected model scope could not be indexed.
    ModelTypes(NsdTypeReferenceError<'a>),
    /// The selected model CDC scope could not be indexed.
    ModelCdcs(NsdCdcReferenceError<'a>),
    /// A target-scoped presence declaration or service reference failed lookup.
    ModelPresence(super::NsdPresenceError<'a>),
    /// A service declaration did not resolve against the selected model.
    Reference(SnsdReferenceError<'a>),
}

impl fmt::Display for AppNsModelValidationError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("AppNS model validation cancelled"),
            Self::TargetIndex(index) => write!(f, "missing AppNS target at index {index}"),
            Self::ServiceAttribute { ambiguous: false } => {
                f.write_str("missing selected SNSD service attribute")
            }
            Self::ServiceAttribute { ambiguous: true } => {
                f.write_str("ambiguous selected SNSD service attribute")
            }
            Self::TargetSource(target) => {
                write!(f, "NSD bundle lacks the exact AppNS target {target:?}")
            }
            Self::Catalog(error) => write!(f, "AppNS service catalog: {error}"),
            Self::ModelTypes(error) => write!(f, "AppNS model types: {error}"),
            Self::ModelCdcs(error) => write!(f, "AppNS model CDCs: {error}"),
            Self::ModelPresence(error) => write!(f, "AppNS model presence: {error}"),
            Self::Reference(error) => write!(f, "AppNS service reference: {error}"),
        }
    }
}

impl core::error::Error for AppNsModelValidationError<'_> {}

impl<'a> AppNsBoundUsage<'_, 'a> {
    /// Extract the service catalog and validate its references in the selected
    /// AppNS target's dependency scope. The model bundle must contain the
    /// exact admitted target source, including its release and digest.
    ///
    /// # Errors
    /// Missing or mismatched target, invalid service catalog or references,
    /// incompatible model indexes or cancellation.
    pub fn validate_model_target(
        &self,
        target_index: usize,
        model: &ValidatedNsdCatalogs<'a>,
        limits: SnsdCatalogLimits,
        model_has_constraint: impl FnMut(&str) -> bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SnsdCatalog<'a>, AppNsModelValidationError<'a>> {
        self.with_model_target(
            target_index,
            model,
            limits,
            false,
            model_has_constraint,
            cancelled,
            |catalog, _, _| Ok(catalog),
        )
    }

    /// Check the model target and resolve every explicit SNSD condition against
    /// presence declarations visible from that target. Select this profile when
    /// the model namespace or its dependencies supply the service's conditions.
    /// # Errors
    /// Target validation failure, unknown condition, ambiguous catalog or cancellation.
    pub fn validate_model_target_with_presence(
        &self,
        target_index: usize,
        model: &ValidatedNsdCatalogs<'a>,
        limits: SnsdCatalogLimits,
        model_has_constraint: impl FnMut(&str) -> bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SnsdCatalog<'a>, AppNsModelValidationError<'a>> {
        self.with_model_target(
            target_index,
            model,
            limits,
            true,
            model_has_constraint,
            cancelled,
            |catalog, _, _| Ok(catalog),
        )
    }

    /// Validate the exact bound NSD target, then realize the selected service
    /// attribute using only that target's dependency scope.
    ///
    /// # Errors
    /// The target or attribute is missing or ambiguous, a reference is
    /// invalid, a budget is exhausted, or the caller cancels.
    pub fn realize_model_attribute(
        &self,
        request: AppNsRealizationRequest<'_>,
        model: &ValidatedNsdCatalogs<'a>,
        model_has_constraint: impl FnMut(&str) -> bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<SnsdRealizedType<'a>>, AppNsModelValidationError<'a>> {
        self.realize_attribute(request, model, false, model_has_constraint, cancelled)
    }

    /// Resolve all service conditions in the target model's dependency scope
    /// before expanding the selected attribute from the same checked catalog.
    ///
    /// # Errors
    /// Target, condition, selection or expansion errors, including cancellation.
    pub fn realize_model_attribute_with_presence(
        &self,
        request: AppNsRealizationRequest<'_>,
        model: &ValidatedNsdCatalogs<'a>,
        model_has_constraint: impl FnMut(&str) -> bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<SnsdRealizedType<'a>>, AppNsModelValidationError<'a>> {
        self.realize_attribute(request, model, true, model_has_constraint, cancelled)
    }

    fn realize_attribute(
        &self,
        request: AppNsRealizationRequest<'_>,
        model: &ValidatedNsdCatalogs<'a>,
        check_presence: bool,
        model_has_constraint: impl FnMut(&str) -> bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<SnsdRealizedType<'a>>, AppNsModelValidationError<'a>> {
        use AppNsModelValidationError as E;
        self.with_model_target(
            request.target_index,
            model,
            request.catalog_limits,
            check_presence,
            model_has_constraint,
            cancelled,
            |catalog, types, cancelled| {
                let mut selected = None;
                for cdc in &catalog.cdcs {
                    crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
                    if cdc.cdc != request.cdc {
                        continue;
                    }
                    for &attribute in &cdc.attributes {
                        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
                        if attribute.name == request.attribute
                            && selected.replace(attribute).is_some()
                        {
                            return Err(E::ServiceAttribute { ambiguous: true });
                        }
                    }
                }
                let attribute = selected.ok_or(E::ServiceAttribute { ambiguous: false })?;
                catalog
                    .realize_constructed_tree(
                        attribute,
                        types,
                        request.realization_limits,
                        cancelled,
                    )
                    .map_err(map_reference_error)
            },
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    fn with_model_target<R>(
        &self,
        target_index: usize,
        model: &ValidatedNsdCatalogs<'a>,
        limits: SnsdCatalogLimits,
        check_presence: bool,
        model_has_constraint: impl FnMut(&str) -> bool,
        cancelled: &mut dyn FnMut() -> bool,
        finish: impl FnOnce(
            SnsdCatalog<'a>,
            &NsdAttributeTypeIndex<'_, 'a>,
            &mut dyn FnMut() -> bool,
        ) -> Result<R, AppNsModelValidationError<'a>>,
    ) -> Result<R, AppNsModelValidationError<'a>> {
        use AppNsModelValidationError as E;
        let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)
        };
        checkpoint(cancelled)?;
        let target = self
            .applies_to
            .get(target_index)
            .ok_or(E::TargetIndex(target_index))?;
        let manifest = target.manifest();
        let identity = NsdDependency::from(manifest);
        let documents = model.documents();
        let mut indices = BTreeMap::new();
        for (index, document) in documents.iter().enumerate() {
            checkpoint(cancelled)?;
            indices.insert(document.namespace.manifest.into(), index);
        }
        let &index = indices.get(&identity).ok_or(E::TargetSource(identity))?;
        let selected = documents[index].namespace.manifest;
        if target.as_nsd().is_none()
            || selected.release != manifest.release
            || selected.sha256 != manifest.sha256
        {
            return Err(E::TargetSource(identity));
        }
        let visible = visible_catalogs(documents, &indices, index, || checkpoint(cancelled))?;
        let scope = || visible.iter().map(|&index| &documents[index]);
        let cdcs =
            NsdCdcIndex::new_cancellable(scope().flat_map(|document| &document.cdcs), cancelled)
                .map_err(|error| match error {
                    NsdCdcReferenceError::Cancelled => E::Cancelled,
                    error => E::ModelCdcs(error),
                })?;
        let types = NsdAttributeTypeIndex::new_cancellable(
            scope().flat_map(|document| &document.attribute_types),
            cancelled,
        )
        .map_err(|error| match error {
            NsdTypeReferenceError::Cancelled => E::Cancelled,
            error => E::ModelTypes(error),
        })?;
        let catalog =
            self.service
                .snsd_catalog(limits, cancelled)
                .map_err(|error| match error {
                    SnsdCatalogError::Cancelled => E::Cancelled,
                    error => E::Catalog(error),
                })?;
        catalog
            .validate_references(&cdcs, &types, model_has_constraint, cancelled)
            .map_err(map_reference_error)?;
        if check_presence {
            super::NsdPresenceIndex::new_cancellable(
                scope().flat_map(|document| document.presence_conditions.iter().copied()),
                cancelled,
            )
            .and_then(|presence| catalog.validate_presence_references(&presence, cancelled))
            .map_err(|error| match error {
                super::NsdPresenceError::Xml(crate::namespace::NamespaceError::Cancelled) => {
                    E::Cancelled
                }
                error => E::ModelPresence(error),
            })?;
        }
        finish(catalog, &types, cancelled)
    }
}

fn map_reference_error(error: SnsdReferenceError<'_>) -> AppNsModelValidationError<'_> {
    match error {
        SnsdReferenceError::Cancelled => AppNsModelValidationError::Cancelled,
        error => AppNsModelValidationError::Reference(error),
    }
}

impl<'a> SnsdCatalog<'a> {
    /// Validate CDC, functional constraint and named type references against
    /// explicitly selected model indexes. Service-local constructed types
    /// resolve before model types for explicit constructed references.
    /// Unnamed parameters are retained for later substitution.
    ///
    /// # Errors
    /// Missing, ambiguous or incompatible reference, duplicate service type or cancellation.
    pub fn validate_references(
        &self,
        model_cdcs: &NsdCdcIndex<'_, '_>,
        model_types: &NsdAttributeTypeIndex<'_, '_>,
        mut model_has_constraint: impl FnMut(&str) -> bool,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), SnsdReferenceError<'a>> {
        use SnsdReferenceError as E;
        let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)
        };
        checkpoint(cancelled)?;
        let mut constraints = BTreeSet::new();
        for &constraint in &self.functional_constraints {
            checkpoint(cancelled)?;
            constraints.insert(constraint);
        }
        let constructed = self.index_constructed(cancelled)?;
        for cdc in &self.cdcs {
            checkpoint(cancelled)?;
            model_cdcs.resolve(cdc.cdc, None).map_err(E::Cdc)?;
        }
        let groups = self
            .constructed_types
            .iter()
            .map(|ty| (ty.name, &ty.attributes))
            .chain(self.cdcs.iter().map(|cdc| (cdc.cdc, &cdc.attributes)));
        for (owner, attributes) in groups {
            for attribute in attributes {
                checkpoint(cancelled)?;
                if let Some(constraint) = attribute.functional_constraint
                    && !constraints.contains(constraint)
                    && !model_has_constraint(constraint)
                {
                    return Err(E::FunctionalConstraint {
                        owner,
                        member: attribute.name,
                        constraint,
                    });
                }
                check_types(owner, attribute, &constructed, model_types)?;
            }
        }
        checkpoint(cancelled)
    }

    /// Instantiate the direct members of a service-local constructed type.
    /// An unnamed `undefined` member of an explicitly parameterized type
    /// takes the selected attribute's underlying model type. Named nested
    /// references are preserved for separate resolution.
    ///
    /// # Errors
    /// Missing local type, invalid parameter binding, cycle or cancellation.
    pub fn realize_constructed_attribute(
        &self,
        attribute: SnsdAttribute<'a>,
        model_types: &NsdAttributeTypeIndex<'_, '_>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SnsdConstructedType<'a>, SnsdReferenceError<'a>> {
        use SnsdReferenceError as E;
        let constructed = self.index_constructed(cancelled)?;
        let template =
            local_type(&attribute, &constructed).ok_or(E::NotServiceConstructed(attribute.name))?;
        let mut attributes = Vec::with_capacity(template.attributes.len());
        for &member in &template.attributes {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
            attributes.push(realize_member(template, attribute, member, model_types)?);
        }
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        Ok(SnsdConstructedType {
            name: template.name,
            parameterized: template.parameterized,
            attributes,
        })
    }

    /// Expand all reachable service-local constructed types. Each nested
    /// declaration supplies its own underlying type. Model types stay as
    /// resolved references, even when a service type has the same name.
    ///
    /// # Errors
    /// Invalid reference or substitution, cycle, exceeded quota or cancellation.
    pub fn realize_constructed_tree(
        &self,
        attribute: SnsdAttribute<'a>,
        model_types: &NsdAttributeTypeIndex<'_, '_>,
        limits: SnsdRealizationLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<SnsdRealizedType<'a>>, SnsdReferenceError<'a>> {
        use SnsdReferenceError as E;
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        if limits.max_depth == 0 || limits.max_types == 0 {
            return Err(E::RealizationLimit);
        }
        let constructed = self.index_constructed(cancelled)?;
        let root =
            local_type(&attribute, &constructed).ok_or(E::NotServiceConstructed(attribute.name))?;
        check_types(root.name, &attribute, &constructed, model_types)?;
        let mut pending = Vec::from([(None, 1, root, attribute)]);
        let mut realized = Vec::new();
        let mut remaining_members = limits.max_members;
        while let Some(&(parent, depth, template, reference)) = pending.get(realized.len()) {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
            remaining_members = remaining_members
                .checked_sub(template.attributes.len())
                .ok_or(E::RealizationLimit)?;
            let mut attributes = Vec::with_capacity(template.attributes.len());
            for (index, &member) in template.attributes.iter().enumerate() {
                crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
                check_types(template.name, &member, &constructed, model_types)?;
                attributes.push(realize_member(template, reference, member, model_types)?);
                if let Some(child) = local_type(&member, &constructed) {
                    if depth == limits.max_depth || pending.len() == limits.max_types {
                        return Err(E::RealizationLimit);
                    }
                    pending.push((Some((realized.len(), index)), depth + 1, child, member));
                }
            }
            realized.push(SnsdRealizedType {
                parent,
                ty: SnsdConstructedType {
                    name: template.name,
                    parameterized: template.parameterized,
                    attributes,
                },
            });
        }
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        Ok(realized)
    }

    fn index_constructed(
        &self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<ConstructedTypes<'_, 'a>, SnsdReferenceError<'a>> {
        use SnsdReferenceError as E;
        let mut types = BTreeMap::new();
        for ty in &self.constructed_types {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
            if types.insert(ty.name, ty).is_some() {
                return Err(E::DuplicateConstructedType(ty.name));
            }
        }
        check_constructed_cycles(&types, cancelled)?;
        Ok(types)
    }
}

type ConstructedTypes<'s, 'a> = BTreeMap<&'a str, &'s SnsdConstructedType<'a>>;

fn realize_member<'a>(
    template: &SnsdConstructedType<'a>,
    reference: SnsdAttribute<'a>,
    member: SnsdAttribute<'a>,
    model_types: &NsdAttributeTypeIndex<'_, '_>,
) -> Result<SnsdAttribute<'a>, SnsdReferenceError<'a>> {
    use SnsdReferenceError as E;
    if member.type_kind != Some("undefined") {
        return Ok(member);
    }
    let Some(name) = reference
        .underlying_type
        .filter(|_| template.parameterized == Some(true) && member.type_name.is_none())
    else {
        return Err(E::UnresolvedParameter {
            owner: template.name,
            member: member.name,
        });
    };
    let kind = reference.underlying_kind.unwrap_or("BASIC");
    model_types
        .resolve(name, Some(kind))
        .map_err(|error| E::AttributeType {
            owner: template.name,
            member: member.name,
            underlying: true,
            error,
        })?;
    Ok(SnsdAttribute {
        type_name: Some(name),
        type_kind: Some(kind),
        ..member
    })
}

fn local_type<'s, 'a>(
    attribute: &SnsdAttribute<'a>,
    types: &ConstructedTypes<'s, 'a>,
) -> Option<&'s SnsdConstructedType<'a>> {
    if attribute.type_kind != Some("CONSTRUCTED") {
        return None;
    }
    types.get(attribute.type_name?).copied()
}

fn check_constructed_cycles<'a>(
    types: &ConstructedTypes<'_, 'a>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), SnsdReferenceError<'a>> {
    use SnsdReferenceError as E;
    let mut active = BTreeSet::new();
    let mut complete = BTreeSet::new();
    let mut stack = Vec::new();
    for root in types.values() {
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        if complete.contains(root.name) {
            continue;
        }
        active.insert(root.name);
        stack.push((root.name, root.attributes.iter()));
        while let Some((name, mut members)) = stack.pop() {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
            let Some(member) = members.next() else {
                active.remove(name);
                complete.insert(name);
                continue;
            };
            stack.push((name, members));
            if let Some(child) = local_type(member, types)
                && !complete.contains(child.name)
            {
                if !active.insert(child.name) {
                    return Err(E::ConstructedCycle(child.name));
                }
                stack.push((child.name, child.attributes.iter()));
            }
        }
    }
    Ok(())
}

fn check_types<'a>(
    owner: &'a str,
    attribute: &SnsdAttribute<'a>,
    constructed: &ConstructedTypes<'_, 'a>,
    model_types: &NsdAttributeTypeIndex<'_, '_>,
) -> Result<(), SnsdReferenceError<'a>> {
    for (name, kind, underlying) in [
        (attribute.type_name, attribute.type_kind, false),
        (attribute.underlying_type, attribute.underlying_kind, true),
    ] {
        let Some(name) = name else { continue };
        if !underlying && local_type(attribute, constructed).is_some() {
            continue;
        }
        model_types
            .resolve(name, kind)
            .map_err(|error| SnsdReferenceError::AttributeType {
                owner,
                member: attribute.name,
                underlying,
                error,
            })?;
    }
    Ok(())
}
