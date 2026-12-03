//! Presence-condition declarations and references from admitted NSD catalogs.
use super::{
    ImportedNsd, NSD_NAMESPACE, NsdAttributeType, NsdAttributeTypeKind, NsdCdc,
    NsdLogicalNodeDeclaration, attribute, required_token,
};
use crate::namespace::{NamespaceError, NamespaceEvent, NamespaceReader};
use alloc::{boxed::Box, collections::BTreeMap, collections::BTreeSet, vec::Vec};

/// A named NSD presence condition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdPresenceCondition<'a> {
    /// Name referenced by a presence condition attribute.
    pub name: &'a str,
    /// Reference to an external description, if declared.
    pub description_id: Option<&'a str>,
}

/// Failure to extract or resolve NSD presence conditions.
#[derive(Debug)]
pub enum NsdPresenceError<'a> {
    /// The bounded XML reader refused the input.
    Xml(NamespaceError),
    /// The supplied declaration limit was exceeded.
    Limit,
    /// A declaration attribute is missing or invalid.
    InvalidAttribute(&'static str),
    /// The same condition was declared more than once.
    Duplicate(&'a str),
    /// The selected catalog does not declare the referenced condition.
    Missing(&'a str),
    /// A catalog reference has no declaration in the selected scope.
    MissingReference(Box<NsdPresenceReference<'a>>),
}

impl core::fmt::Display for NsdPresenceError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Xml(error) => write!(f, "invalid NSD XML: {error}"),
            Self::Limit => f.write_str("NSD exceeds presence condition limit"),
            Self::InvalidAttribute(name) => write!(f, "invalid NSD presence attribute {name}"),
            Self::Duplicate(name) => write!(f, "duplicate NSD presence condition {name}"),
            Self::Missing(name) => write!(f, "missing NSD presence condition {name}"),
            Self::MissingReference(reference) => write!(
                f,
                "missing NSD presence condition {} at {:?}",
                reference.name, reference.target
            ),
        }
    }
}

impl core::error::Error for NsdPresenceError<'_> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Xml(error) => Some(error),
            _ => None,
        }
    }
}

/// The declaration to which a presence condition applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NsdPresenceTarget<'a> {
    /// Logical-node data object or its data-set membership.
    LogicalNode {
        /// Declaring class.
        class: &'a str,
        /// Object name.
        object: &'a str,
        /// True for derived-statistics presence (legacy field name).
        data_set: bool,
    },
    /// Member of a common data class.
    Cdc {
        /// Declaring CDC.
        name: &'a str,
        /// Declaring CDC variant.
        variant: Option<&'a str>,
        /// Member name.
        member: &'a str,
    },
    /// Member of a constructed attribute type.
    ConstructedAttribute {
        /// Declaring type.
        name: &'a str,
        /// Member name.
        member: &'a str,
    },
}

/// A condition reference with its declaration context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdPresenceReference<'a> {
    /// Referenced condition name.
    pub name: &'a str,
    /// Original arguments, where captured by the catalog importer.
    pub arguments: Option<&'a str>,
    /// Declaration to evaluate.
    pub target: NsdPresenceTarget<'a>,
}

pub use crate::information_model::{ControlPresence, NsdPresenceProfile, NsdPresenceRequirement};

/// Service fact requested for the declaration being evaluated. Resolve it in
/// the context of its owner, member and namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NsdServiceFact<'a> {
    /// Condition identifier local to the supplied declaration.
    Condition(&'a str),
    /// The device supports time-activated operation.
    TimeActivatedOperation,
    /// The nameplate differs from that of the logical device.
    DifferentNameplate,
    /// Range supervision is used.
    RangeSupervision,
    /// The logical node provides synchrophasors.
    Synchrophasors,
    /// The data object is a grouped setting.
    GroupedSetting,
    /// The data object is a setting outside a setting group.
    UngroupedSetting,
}

/// Evaluate a service-dependent presence rule with an owner-scoped fact.
/// Returns None for unknown rules, missing facts or invalid arguments.
/// Conditional IDs are passed to the resolver as declared.
pub fn service_fact_requirement<'a>(
    rule: &str,
    args: Option<&'a str>,
    resolve: impl FnOnce(NsdServiceFact<'a>) -> Option<bool>,
) -> Option<NsdPresenceRequirement> {
    use NsdPresenceRequirement::{Forbidden, Optional, Required};
    use NsdServiceFact as F;
    let (fact, yes, no) = match (rule, args) {
        ("MOcond" | "MFcond" | "OFcond", Some(id)) if !id.trim().is_empty() => (
            F::Condition(id),
            if rule == "OFcond" { Optional } else { Required },
            if rule == "MOcond" {
                Optional
            } else {
                Forbidden
            },
        ),
        ("MOoperTm", None) => (F::TimeActivatedOperation, Required, Optional),
        ("MONamPlt", None) => (F::DifferentNameplate, Required, Optional),
        ("MORange", None) => (F::RangeSupervision, Required, Optional),
        ("OMSynPh", None) => (F::Synchrophasors, Required, Optional),
        ("MFsg", None) => (F::GroupedSetting, Required, Forbidden),
        ("MFnsg", None) => (F::UngroupedSetting, Required, Forbidden),
        _ => return None,
    };
    Some(if resolve(fact)? { yes } else { no })
}

/// Resolve a two-letter condition against one declared sibling in the same scope.
pub(super) fn sibling_requirement(
    rule: &str,
    target: &str,
    args: Option<&str>,
    declared: impl FnOnce(&str) -> bool,
    present: impl FnOnce(&str) -> bool,
) -> Option<NsdPresenceRequirement> {
    use NsdPresenceRequirement::{Forbidden, Optional, Required};
    let sibling = args.filter(|name| *name != target && declared(name))?;
    Some(match (rule, present(sibling)) {
        ("MF" | "MO", true) | ("OM" | "FM", false) => Required,
        ("MF" | "OF", false) | ("FM", true) => Forbidden,
        ("MO", false) | ("OF" | "OM", true) => Optional,
        _ => return None,
    })
}

/// Result of evaluating a condition against a concrete model instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdPresenceObservation {
    /// Requirement determined by the selected edition and model context.
    pub requirement: NsdPresenceRequirement,
    /// Whether the target is present in that instance.
    pub present: bool,
}

impl NsdPresenceObservation {
    pub(super) fn is_satisfied(self) -> bool {
        use NsdPresenceRequirement::{Forbidden, Required};
        !matches!(
            (self.requirement, self.present),
            (Required, false) | (Forbidden, true)
        )
    }
}

/// A condition that could not be evaluated or was violated.
#[derive(Debug)]
pub enum NsdPresenceEvaluationError<'a, E> {
    /// The selected catalog does not declare the condition.
    Undeclared(NsdPresenceReference<'a>),
    /// The caller could not evaluate the declared condition.
    Rule {
        /// Reference that triggered evaluation.
        reference: NsdPresenceReference<'a>,
        /// Reason evaluation failed, for example an unsupported rule.
        error: E,
    },
    /// The observed model violates the evaluated requirement.
    Violation {
        /// Reference that was violated.
        reference: NsdPresenceReference<'a>,
        /// Evaluated requirement and actual presence.
        observation: NsdPresenceObservation,
    },
}

impl<E: core::fmt::Display> core::fmt::Display for NsdPresenceEvaluationError<'_, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Undeclared(reference) => write!(
                f,
                "undeclared NSD condition {} at {:?}",
                reference.name, reference.target
            ),
            Self::Rule { reference, error } => write!(
                f,
                "cannot evaluate NSD condition {} at {:?}: {error}",
                reference.name, reference.target
            ),
            Self::Violation {
                reference,
                observation,
            } => write!(
                f,
                "NSD condition {} violated at {:?}: expected {:?}, present={}",
                reference.name, reference.target, observation.requirement, observation.present
            ),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for NsdPresenceEvaluationError<'_, E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Rule { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Iterate over condition references in declaration order without allocating.
/// Callers can resolve each reference and evaluate it with their edition and
/// model context. This iterator does not apply any condition semantics.
pub fn presence_references<'catalog, 'a: 'catalog>(
    nodes: &'catalog [NsdLogicalNodeDeclaration<'a>],
    cdcs: &'catalog [NsdCdc<'a>],
    types: &'catalog [NsdAttributeType<'a>],
) -> impl Iterator<Item = NsdPresenceReference<'a>> + 'catalog {
    presence_slots(nodes, cdcs, types).flatten()
}

fn presence_slots<'catalog, 'a: 'catalog>(
    nodes: &'catalog [NsdLogicalNodeDeclaration<'a>],
    cdcs: &'catalog [NsdCdc<'a>],
    types: &'catalog [NsdAttributeType<'a>],
) -> impl Iterator<Item = Option<NsdPresenceReference<'a>>> + 'catalog {
    let objects = nodes.iter().flat_map(|node| {
        core::iter::once(None).chain(node.data_objects.iter().flat_map(move |object| {
            [(object.presence, false), (object.data_set_presence, true)]
                .into_iter()
                .map(move |(name, data_set)| {
                    Some(NsdPresenceReference {
                        name: name?,
                        arguments: if data_set {
                            object.data_set_presence_args
                        } else {
                            object.presence_args
                        },
                        target: NsdPresenceTarget::LogicalNode {
                            class: node.class.name,
                            object: object.name,
                            data_set,
                        },
                    })
                })
        }))
    });
    let members = cdcs.iter().flat_map(|cdc| {
        core::iter::once(None).chain(cdc.members.iter().map(move |member| {
            Some(NsdPresenceReference {
                name: member.presence?,
                arguments: member.presence_args,
                target: NsdPresenceTarget::Cdc {
                    name: cdc.name,
                    variant: cdc.variant,
                    member: member.name,
                },
            })
        }))
    });
    let subattributes = types.iter().flat_map(|ty| {
        let members = match &ty.kind {
            NsdAttributeTypeKind::Constructed(members) => members.as_slice(),
            _ => &[],
        };
        core::iter::once(None).chain(members.iter().map(move |member| {
            Some(NsdPresenceReference {
                name: member.presence?,
                arguments: member.presence_args,
                target: NsdPresenceTarget::ConstructedAttribute {
                    name: ty.name,
                    member: member.name,
                },
            })
        }))
    });
    objects.chain(members).chain(subattributes)
}

impl<'a> ImportedNsd<'a> {
    /// Extract direct presence-condition declarations in source order.
    ///
    /// # Errors
    /// XML, quota, duplicate name or malformed selected attributes.
    pub fn presence_conditions(
        &self,
        max_conditions: usize,
    ) -> Result<Vec<NsdPresenceCondition<'a>>, NsdPresenceError<'a>> {
        self.presence_conditions_cancellable(max_conditions, &mut || false)
    }

    /// Extract the declarations with cooperative cancellation.
    ///
    /// # Errors
    /// The same errors as [Self::presence_conditions], plus cancellation.
    pub fn presence_conditions_cancellable(
        &self,
        max_conditions: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdPresenceCondition<'a>>, NsdPresenceError<'a>> {
        let declarations = self.scan_presence_conditions(max_conditions, cancelled)?;
        crate::namespace::check_cancel(cancelled).map_err(NsdPresenceError::Xml)?;
        Ok(declarations)
    }

    fn scan_presence_conditions(
        &self,
        max_conditions: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdPresenceCondition<'a>>, NsdPresenceError<'a>> {
        use NsdPresenceError as E;
        let mut reader = NamespaceReader::with_limits(self.bytes, self.limits).map_err(E::Xml)?;
        let mut depth = 0;
        let mut in_conditions = false;
        let mut names = BTreeSet::new();
        let mut conditions = Vec::new();
        while let Some(event) = reader.next_event_cancellable(cancelled).map_err(E::Xml)? {
            let opens = matches!(event, NamespaceEvent::StartElement { .. });
            match event {
                NamespaceEvent::StartElement { name, attributes }
                | NamespaceEvent::EmptyElement { name, attributes } => {
                    if name.namespace_uri == Some(NSD_NAMESPACE) {
                        match (depth, name.local_name) {
                            (1, "PresenceConditions") => in_conditions = opens,
                            (2, "PresenceCondition") if in_conditions => {
                                if conditions.len() == max_conditions {
                                    return Err(E::Limit);
                                }
                                let name = required_token(&attributes, "name")
                                    .map_err(|_| E::InvalidAttribute("name"))?;
                                let description_id = attribute(&attributes, "descID");
                                if description_id.is_some_and(|id| id.trim().is_empty()) {
                                    return Err(E::InvalidAttribute("descID"));
                                }
                                if !names.insert(name) {
                                    return Err(E::Duplicate(name));
                                }
                                conditions.push(NsdPresenceCondition {
                                    name,
                                    description_id,
                                });
                            }
                            _ => {}
                        }
                    }
                    depth += usize::from(opens);
                }
                NamespaceEvent::EndElement { .. } => {
                    depth -= 1;
                    if depth == 1 {
                        in_conditions = false;
                    }
                }
                _ => {}
            }
        }
        Ok(conditions)
    }
}

/// Presence conditions from explicitly selected catalogs, indexed by name.
#[derive(Debug)]
pub struct NsdPresenceIndex<'a> {
    by_name: BTreeMap<&'a str, NsdPresenceCondition<'a>>,
}

impl<'a> NsdPresenceIndex<'a> {
    /// Resolve conditions and check observations from a caller-supplied rule
    /// evaluator. Pass references from the declarations, including targets
    /// absent from the instance, so required targets cannot be skipped.
    ///
    /// The evaluator supplies edition semantics and instance context; no
    /// condition name is treated as optional by default. For a rule involving
    /// several targets, the evaluator can inspect their shared model context.
    ///
    /// # Errors
    /// Returns the first undeclared, unevaluable or violated condition in input order.
    pub fn evaluate<'r, E>(
        &self,
        references: impl IntoIterator<Item = NsdPresenceReference<'r>>,
        mut evaluate: impl FnMut(
            NsdPresenceReference<'r>,
            NsdPresenceCondition<'a>,
        ) -> Result<NsdPresenceObservation, E>,
    ) -> Result<(), NsdPresenceEvaluationError<'r, E>> {
        use NsdPresenceEvaluationError as Error;
        for reference in references {
            let condition = self
                .resolve(reference.name)
                .map_err(|_| Error::Undeclared(reference))?;
            let observation =
                evaluate(reference, condition).map_err(|error| Error::Rule { reference, error })?;
            if !observation.is_satisfied() {
                return Err(Error::Violation {
                    reference,
                    observation,
                });
            }
        }
        Ok(())
    }

    /// Build an index over the selected declarations.
    ///
    /// # Errors
    /// The selected declarations contain duplicate names.
    pub fn new(
        conditions: impl IntoIterator<Item = NsdPresenceCondition<'a>>,
    ) -> Result<Self, NsdPresenceError<'a>> {
        Self::new_cancellable(conditions, &mut || false)
    }

    pub(super) fn new_cancellable(
        conditions: impl IntoIterator<Item = NsdPresenceCondition<'a>>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, NsdPresenceError<'a>> {
        let mut by_name = BTreeMap::new();
        for condition in conditions {
            if cancelled() {
                return Err(NsdPresenceError::Xml(
                    crate::namespace::NamespaceError::Cancelled,
                ));
            }
            if by_name.insert(condition.name, condition).is_some() {
                return Err(NsdPresenceError::Duplicate(condition.name));
            }
        }
        Ok(Self { by_name })
    }

    /// Look up a declared condition by name.
    ///
    /// # Errors
    /// The name is absent from the selected declarations.
    pub fn resolve<'r>(
        &self,
        name: &'r str,
    ) -> Result<NsdPresenceCondition<'a>, NsdPresenceError<'r>> {
        self.by_name
            .get(name)
            .copied()
            .ok_or(NsdPresenceError::Missing(name))
    }

    /// Check references from objects, CDC members and constructed subattributes.
    /// This checks names. Interpretation of condition arguments and applicability
    /// requires the model and edition context.
    ///
    /// # Errors
    /// A referenced condition is missing.
    pub fn validate_references<'r>(
        &self,
        nodes: &[NsdLogicalNodeDeclaration<'r>],
        cdcs: &[NsdCdc<'r>],
        types: &[NsdAttributeType<'r>],
    ) -> Result<(), NsdPresenceError<'r>> {
        self.validate_references_cancellable(nodes, cdcs, types, &mut || false)
    }

    /// Check each catalog owner and member for cancellation while resolving references.
    /// # Errors
    /// A referenced condition is missing or the caller cancelled.
    pub fn validate_references_cancellable<'r>(
        &self,
        nodes: &[NsdLogicalNodeDeclaration<'r>],
        cdcs: &[NsdCdc<'r>],
        types: &[NsdAttributeType<'r>],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdPresenceError<'r>> {
        self.validate_slots(presence_slots(nodes, cdcs, types), cancelled)
    }

    pub(super) fn validate_slots<'r>(
        &self,
        slots: impl Iterator<Item = Option<NsdPresenceReference<'r>>>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdPresenceError<'r>> {
        for slot in slots {
            crate::namespace::check_cancel(cancelled).map_err(NsdPresenceError::Xml)?;
            let Some(reference) = slot else { continue };
            self.resolve(reference.name)
                .map_err(|_| NsdPresenceError::MissingReference(Box::new(reference)))?;
        }
        crate::namespace::check_cancel(cancelled).map_err(NsdPresenceError::Xml)
    }
}
