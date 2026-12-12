//! Explicit NSD preflight for SCL logical-node types.
use super::{
    NsdDataObject, NsdDependency, NsdInheritanceError, NsdPresenceObservation,
    NsdPresenceRequirement, NsdSclCdcError, NsdSclCdcPolicy, ValidatedNsdCatalogs,
    merge_logical_node_chain, resolve_indexed_logical_node, resolve_logical_node_chain,
    validation::visible_catalogs,
};
use crate::type_model::{LogicalNodeType, TypeModel};
use crate::{
    SourceSpan,
    engineering::{DataSetDefinition, EngineeringDocument, Fcda, NodeIdentity, fcda_matches_type},
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
};
use core::fmt;

/// Failure to check a logical-node type against an explicitly selected NSD namespace.
#[derive(Debug, Eq, PartialEq)]
pub enum NsdSclTypeError<'m, 'a> {
    /// The caller cancelled the check.
    Cancelled,
    /// The SCL logical-node type ID is absent or duplicated.
    LogicalNodeType(&'m str),
    /// Instance class differs from the selected type declaration.
    InstanceClassMismatch {
        /// Class declared by the instance.
        instance: &'m str,
        /// Class declared by the template.
        template: &'m str,
    },
    /// NSD inheritance could not be resolved.
    Inheritance(NsdInheritanceError<'a>),
    /// The SCL class has no declaration in the selected namespace.
    UnknownClass(&'m str),
    /// The SCL class names an abstract declaration.
    AbstractClass(&'m str),
    /// The SCL type repeats a direct data object name.
    DuplicateObject(&'m str),
    /// The resolved NSD class does not declare this data object.
    UnknownObject(&'m str),
    /// The numbered object's suffix is outside the declared range or has inconsistent width.
    InstanceNumber(&'m str),
    /// A declared CDC could not be found in the object's declaring scope.
    UnknownObjectCdc(&'m str),
    /// Multiple visible namespaces provide matching CDC declarations for the object.
    AmbiguousObjectCdc(&'m str),
    /// The referenced object tree failed CDC validation.
    ObjectTree {
        /// SCL logical-node object name.
        object: &'m str,
        /// Diagnostic from the CDC check.
        error: Box<NsdSclCdcError<'m, 'a>>,
    },
    /// A referenced SCL data-object type is absent or duplicated.
    DataObjectType(&'m str),
    /// The SCL data-object type has the wrong CDC.
    CdcMismatch {
        /// SCL data object name.
        object: &'m str,
        /// CDC from its resolved NSD declaration.
        expected: &'a str,
        /// CDC from the SCL `DOType`.
        actual: &'m str,
    },
    /// The caller has no rule for a declared presence condition.
    UnsupportedPresence(NsdDataObject<'a>),
    /// A matching FCDA has an invalid path, constraint or array index.
    InvalidDataSetMember(SourceSpan),
    /// The selected server LN instance is missing or inconsistent with the runtime model.
    InstanceNode(usize),
    /// A namespace needed for MOlnNs could not be read from the selected instance.
    InstanceNamespace(usize, crate::information_model::IndicationError),
    /// The local GrRef hierarchy needed for MOrootLD could not be resolved.
    InstanceGrouping(usize, crate::information_model::IndicationError),
    /// Nameplate comparison failed for the selected instance.
    InstanceNameplate(usize, crate::information_model::IndicationError),
    /// A control-dependent CDC member could not be checked because ctlModel is malformed.
    InstanceControl {
        /// Selected logical-node instance index.
        node: usize,
        /// Top-level data object that owns ctlModel.
        object: &'m str,
        /// Invalid declaration, catalog or effective value.
        error: crate::information_model::IndicationError,
    },
    /// The selected object's harmonic reference could not be resolved for MOrms.
    InstanceHarmonicReference {
        /// Selected server LN index.
        node: usize,
        /// Data object that owns hvRef.
        object: &'m str,
        /// Invalid declaration, selection or assigned value.
        error: crate::instance_model::InstanceErrorKind,
    },
    /// No data set exists at the selected engineering-document index.
    DataSetIndex(usize),
    /// The selected engineering node is not a server LN with a matching type.
    DataSetTarget(usize),
    /// The derived-statistics condition is unresolved or violated.
    DerivedPresence {
        /// Object with its original NSD conditions.
        object: NsdDataObject<'a>,
        /// None when the condition or its arguments cannot be resolved.
        observation: Option<NsdPresenceObservation>,
    },
    /// Invalid caller-defined sibling rule or violated membership requirement.
    DataSetSibling {
        /// Index in the caller's rule slice.
        rule: usize,
        /// None for an unknown or self-referencing selector.
        observation: Option<NsdPresenceObservation>,
    },
    /// An explicit data-set condition could not be evaluated or was violated.
    DataSetPresence {
        /// Declared logical-node object and its condition.
        object: NsdDataObject<'a>,
        /// Evaluated rule and observed membership, absent for unsupported rules.
        observation: Option<NsdPresenceObservation>,
    },
    /// The SCL type violates the evaluated presence condition.
    PresenceViolation {
        /// Declared object and condition.
        object: NsdDataObject<'a>,
        /// Required and observed presence.
        observation: NsdPresenceObservation,
    },
}

impl fmt::Display for NsdSclTypeError<'_, '_> {
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("SCL logical-node type check cancelled"),
            Self::LogicalNodeType(id) => write!(f, "missing or duplicate SCL LNodeType {id}"),
            Self::InstanceClassMismatch { instance, template } => write!(
                f,
                "instance class {instance} differs from template class {template}"
            ),
            Self::Inheritance(error) => error.fmt(f),
            Self::UnknownClass(class) => write!(f, "unknown NSD logical-node class {class}"),
            Self::AbstractClass(class) => write!(f, "abstract NSD logical-node class {class}"),
            Self::DuplicateObject(name) => write!(f, "duplicate SCL data object {name}"),
            Self::InstanceNumber(name) => write!(
                f,
                "invalid instance number or inconsistent number width for {name}"
            ),
            Self::UnknownObject(name) => {
                write!(f, "data object {name} is absent from the NSD class")
            }
            Self::DataObjectType(id) => write!(f, "missing or duplicate SCL DOType {id}"),
            Self::UnknownObjectCdc(name) => write!(f, "no CDC in the declaring scope for {name}"),
            Self::AmbiguousObjectCdc(name) => {
                write!(f, "ambiguous CDC across namespaces for {name}")
            }
            Self::ObjectTree { object, error } => write!(f, "data object {object}: {error}"),
            Self::CdcMismatch {
                object,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "data object {object} uses CDC {actual}, expected {expected}"
                )
            }
            Self::UnsupportedPresence(object) => write!(
                f,
                "no rule for NSD condition {:?} on {}",
                object.presence, object.name
            ),
            Self::InvalidDataSetMember(span) => write!(f, "invalid SCL FCDA at {span:?}"),
            Self::DerivedPresence {
                object,
                observation,
            } => write!(
                f,
                "derived-statistics condition {} on {}: {observation:?}",
                object.data_set_presence.unwrap_or("M"),
                object.name
            ),
            Self::DataSetSibling { rule, observation } => {
                write!(f, "DataSet sibling rule {rule}: {observation:?}")
            }
            Self::InstanceNode(index) => {
                write!(f, "unresolved SCL server LN instance at index {index}")
            }
            Self::InstanceNamespace(index, error) => write!(
                f,
                "invalid SCL namespace for LN instance {index}: {error:?}"
            ),
            Self::InstanceNameplate(index, error) => {
                write!(f, "invalid nameplate at LN {index}: {error:?}")
            }
            Self::InstanceGrouping(index, error) => {
                write!(f, "invalid SCL grouping for LN instance {index}: {error:?}")
            }
            Self::InstanceControl {
                node,
                object,
                error,
            } => write!(
                f,
                "invalid ctlModel for LN instance {node}, object {object}: {error:?}"
            ),
            Self::InstanceHarmonicReference {
                node,
                object,
                error,
            } => write!(
                f,
                "invalid hvRef for LN instance {node}, object {object}: {error:?}"
            ),
            Self::DataSetIndex(index) => write!(f, "missing SCL data set at index {index}"),
            Self::DataSetTarget(index) => write!(f, "invalid SCL data-set target node {index}"),
            Self::DataSetPresence {
                object,
                observation,
            } => {
                write!(
                    f,
                    "legacy DataSet mapping of {:?} on {}",
                    object.data_set_presence, object.name
                )?;
                if let Some(observation) = observation {
                    write!(
                        f,
                        " requires {:?}, present={}",
                        observation.requirement, observation.present
                    )
                } else {
                    f.write_str(" has no rule")
                }
            }
            Self::PresenceViolation {
                object,
                observation,
            } => write!(
                f,
                "NSD condition {:?} on {} requires {:?}, present={}",
                object.presence, object.name, observation.requirement, observation.present
            ),
        }
    }
}

impl core::error::Error for NsdSclTypeError<'_, '_> {}

type ObjectOwners<'m, 'a> = BTreeMap<&'m str, (NsdDependency<'a>, NsdDataObject<'a>)>;
type ObjectPresence<'p, 'a> = dyn FnMut(NsdDataObject<'a>) -> Option<NsdPresenceRequirement> + 'p;

/// Instance facts for validating a derived-statistics LN type. Missing facts
/// yield an unevaluable condition only when a declaration requires them.
#[derive(Clone, Copy, Debug, Default)]
pub struct DerivedStatisticsContext<'c> {
    /// Existing capability profile for the selected type.
    pub presence: super::NsdPresenceProfile,
    /// Whether the containing logical device is a root logical device.
    pub root_logical_device: Option<bool>,
    /// Effective IEC model namespace identifiers for (logical node, logical device).
    pub ln_and_ld_namespaces: Option<(&'c str, &'c str)>,
}

#[derive(Clone, Copy)]
enum GroupingError {
    Invalid(crate::information_model::IndicationError),
    Cancelled,
}

impl From<crate::information_model::IndicationError> for GroupingError {
    fn from(error: crate::information_model::IndicationError) -> Self {
        Self::Invalid(error)
    }
}

impl GroupingError {
    fn at<'m, 'a>(self, index: usize) -> NsdSclTypeError<'m, 'a> {
        match self {
            Self::Invalid(error) => NsdSclTypeError::InstanceGrouping(index, error),
            Self::Cancelled => NsdSclTypeError::Cancelled,
        }
    }
}

type GroupingFact = Result<Option<bool>, (usize, GroupingError)>;

// SCL may append a decimal release to the NSD version and revision.
fn matches_namespace(owner: NsdDependency<'_>, value: &str) -> bool {
    value.rsplit_once(':').is_some_and(|(name, version)| {
        name == owner.id
            && version
                .strip_prefix(owner.version)
                .and_then(|suffix| suffix.strip_prefix(owner.revision))
                .is_some_and(|release| release.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn object_namespace_rule(
    model: &crate::instance_model::InstanceModel,
    index: usize,
    object: &str,
    rule: &str,
    owner: NsdDependency<'_>,
    cdc: NsdDependency<'_>,
) -> Result<Option<NsdPresenceRequirement>, crate::information_model::IndicationError> {
    use crate::information_model::{NamespaceField, instance_namespace};
    let (declaration, reference) = if rule == "MOdataNs" {
        let reference = match instance_namespace(model, index, NamespaceField::LogicalNode)? {
            Some(ln) => Some(ln),
            None => instance_namespace(model, index, NamespaceField::LogicalDevice)?,
        };
        (owner, reference)
    } else {
        (
            cdc,
            instance_namespace(model, index, NamespaceField::DataObject(object))?,
        )
    };
    let same = match reference {
        Some(value) if value.is_empty() || value.trim() != value => return Ok(None),
        Some(value) => matches_namespace(declaration, value),
        None if rule == "MOcdcNs" => owner == cdc,
        None => return Ok(None),
    };
    Ok(Some(if same {
        NsdPresenceRequirement::Optional
    } else {
        NsdPresenceRequirement::Required
    }))
}

fn root_fact(
    explicit: Option<bool>,
    instance: Option<(&crate::instance_model::InstanceModel, usize)>,
    cache: &core::cell::OnceCell<GroupingFact>,
    cancelled: &mut dyn FnMut() -> bool,
) -> GroupingFact {
    let Some((model, index)) = instance.filter(|_| explicit.is_none()) else {
        return Ok(explicit);
    };
    *cache.get_or_init(|| {
        let chain = crate::information_model::walk_device_group_chain(model, index, &mut || {
            if cancelled() {
                Err(GroupingError::Cancelled)
            } else {
                Ok(())
            }
        })
        .map_err(|error| (index, error))?;
        Ok(chain.has_resolved_parent().then_some(false))
    })
}

impl<'c> DerivedStatisticsContext<'c> {
    /// Populate the namespace facts for MOlnNs from one SCL instance and its
    /// owning LLN0. An unassigned namespace leaves the pair unavailable.
    ///
    /// # Errors
    /// Unknown instance, ambiguous owner or invalid namespace field.
    pub fn with_instance_namespaces(
        mut self,
        model: &'c crate::instance_model::InstanceModel,
        node_index: usize,
    ) -> Result<Self, crate::information_model::IndicationError> {
        let namespaces = crate::information_model::instance_namespaces(model, node_index)?;
        self.ln_and_ld_namespaces = namespaces.logical_node.zip(namespaces.logical_device);
        Ok(self)
    }

    fn ln_requirement(
        self,
        rule: &str,
        args: Option<&str>,
        class: &str,
    ) -> Option<NsdPresenceRequirement> {
        use NsdPresenceRequirement::{Forbidden, Optional, Required};
        if args.is_some() {
            return None;
        }
        let applies = match rule {
            "MFln0" | "MOln0" => class == "LLN0",
            "MOrootLD" => self.root_logical_device?,
            "MOlnNs" => {
                let (ln, ld) = self.ln_and_ld_namespaces?;
                if [ln, ld].iter().any(|id| id.is_empty() || id.trim() != *id) {
                    return None;
                }
                ln != ld
            }
            _ => return None,
        };
        Some(if applies {
            Required
        } else if rule == "MFln0" {
            Forbidden
        } else {
            Optional
        })
    }
}

type CdcServiceRule<'p, 'a> =
    dyn Fn(&str, super::NsdCdcServiceMember<'_, 'a>) -> Option<NsdPresenceRequirement> + 'p;

/// Application rules for additional NSD conditions on a selected server LN.
#[derive(Clone, Copy, Default)]
pub struct NsdInstanceServicePolicy<'p, 'a> {
    /// Resolve an additional condition on a top-level logical-node object in the selected scope.
    pub object: Option<&'p dyn Fn(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>>,
    /// Resolve a member condition in the context of its top-level DO name.
    pub member: Option<&'p CdcServiceRule<'p, 'a>>,
}

#[derive(Clone, Copy)]
struct InstancePresence<'c, 'a> {
    scope: NsdObjectPresenceScope,
    facts: DerivedStatisticsContext<'c>,
    services: NsdInstanceServicePolicy<'c, 'a>,
    instance: Option<(&'c crate::instance_model::InstanceModel, usize)>,
}

/// Which condition on the LN's data objects applies to this validation.
/// Conditions on members inside a CDC always use the member's presCond.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NsdObjectPresenceScope {
    /// Validate the ordinary object's presCond.
    Ordinary,
    /// Validate dsPresCond for a derived-statistics LN.
    DerivedStatistics,
}

#[derive(Clone, Copy)]
enum LnPresence<'c, 'a> {
    Ordinary(InstancePresence<'c, 'a>),
    Derived(
        DerivedStatisticsContext<'c>,
        Option<(&'c crate::instance_model::InstanceModel, usize)>,
        &'c dyn Fn(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>,
    ),
}

enum DataSetRules<'p, 'a> {
    Custom(&'p mut ObjectPresence<'p, 'a>),
    Builtin(super::NsdPresenceProfile, Option<super::ControlPresence>),
}

/// Caller-defined membership policy for two object names in one static DataSet and LN.
#[derive(Clone, Copy, Debug)]
pub struct DataSetSiblingRule<'a> {
    /// Object whose membership is constrained.
    pub object: &'a str,
    /// Other object in the same target LN.
    pub sibling: &'a str,
    /// Requirement when the sibling is a member of this DataSet.
    pub when_present: NsdPresenceRequirement,
    /// Requirement when the sibling is absent from this DataSet.
    pub when_absent: NsdPresenceRequirement,
}

impl<'a> ValidatedNsdCatalogs<'a> {
    /// Legacy application interpretation of derived-statistics fields for one LN and one
    /// selected static data set. The caller supplies the node's class and the
    /// applicable policy. An FCDA referencing an object or any of its descendants
    /// counts as membership. Entries targeting another node are ignored.
    ///
    /// # Errors
    /// Invalid NSD class, unsupported or violated condition, or cancellation.
    #[deprecated(
        note = "Legacy mapping of derived-statistics metadata to DataSet membership. Use validate_data_set_siblings for application policies or validate_derived_statistics_type for NSD."
    )]
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_data_set_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        class: &'m str,
        data_set: &DataSetDefinition,
        target: &NodeIdentity,
        mut requirement: impl FnMut(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        let present = collect_data_set_members(data_set, target, |_, _| Ok(true), cancelled)?;
        self.check_data_set_presence(
            namespace,
            class,
            &present,
            DataSetRules::Custom(&mut requirement),
            cancelled,
        )
    }

    /// Validate selected FCDA paths against the target's SCL type before
    /// checking data-set presence. Entries for other nodes are outside this check.
    ///
    /// # Errors
    /// Missing or duplicate SCL node type, invalid FCDA, invalid class,
    /// unsupported or violated NSD condition, or cancellation.
    #[deprecated(
        note = "Legacy mapping of derived-statistics metadata to DataSet membership. Use validate_data_set_siblings for application policies or validate_derived_statistics_type for NSD."
    )]
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_data_set_presence_with_types<'m>(
        &self,
        namespace: NsdDependency<'a>,
        (model, type_id): (&'m TypeModel, &'m str),
        data_set: &DataSetDefinition,
        target: &NodeIdentity,
        mut requirement: impl FnMut(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        let node = select_node_type(model, type_id, cancelled)?;
        self.check_typed_data_set_presence(
            namespace,
            (model, node),
            data_set,
            target,
            DataSetRules::Custom(&mut requirement),
            cancelled,
        )
    }

    /// Check data-set presence using a server LN from the engineering document.
    /// The indices select a data set and an original LN or LN0 node respectively.
    /// Supply the type model generated from the same SCL document.
    ///
    /// # Errors
    /// Invalid selection, mismatched or missing node type, invalid FCDA, failed
    /// NSD condition, or cancellation.
    #[deprecated(
        note = "Legacy mapping of derived-statistics metadata to DataSet membership. Use validate_data_set_siblings for application policies or validate_derived_statistics_type for NSD."
    )]
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_document_data_set_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        document: &'m EngineeringDocument,
        model: &'m TypeModel,
        (data_set_index, node_index): (usize, usize),
        mut requirement: impl FnMut(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.check_document_data_set(
            namespace,
            document,
            model,
            (data_set_index, node_index),
            DataSetRules::Custom(&mut requirement),
            cancelled,
        )
    }

    /// Legacy application interpretation of dsPresCond using the effective class and
    /// the FCDA paths of a single target LN. Condition groups belong to this DataSet.
    ///
    /// # Errors
    /// Invalid selection, FCDA, condition, membership or cancellation.
    #[deprecated(
        note = "Legacy mapping of derived-statistics metadata to DataSet membership. Use validate_data_set_siblings for application policies or validate_derived_statistics_type for NSD."
    )]
    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_data_set_groups<'m>(
        &self,
        namespace: NsdDependency<'a>,
        document: &'m EngineeringDocument,
        model: &'m TypeModel,
        selection: (usize, usize),
        profile: super::NsdPresenceProfile,
        control: Option<super::ControlPresence>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.check_document_data_set(
            namespace,
            document,
            model,
            selection,
            DataSetRules::Builtin(profile, control),
            cancelled,
        )
    }

    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn check_document_data_set<'m>(
        &self,
        namespace: NsdDependency<'a>,
        document: &'m EngineeringDocument,
        model: &'m TypeModel,
        (data_set_index, node_index): (usize, usize),
        requirement: DataSetRules<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        let (data_set, target, node) =
            document_selection(document, model, (data_set_index, node_index), cancelled)?;
        self.check_typed_data_set_presence(
            namespace,
            (model, node),
            data_set,
            &target,
            requirement,
            cancelled,
        )
    }

    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn check_typed_data_set_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        (model, node): (&TypeModel, &'m LogicalNodeType),
        data_set: &DataSetDefinition,
        target: &NodeIdentity,
        requirement: DataSetRules<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        let present = collect_data_set_members(
            data_set,
            target,
            |member, cancelled| fcda_matches_type(model, &node.id, member, cancelled),
            cancelled,
        )?;
        self.check_data_set_presence(namespace, &node.class, &present, requirement, cancelled)
    }

    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    fn check_data_set_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        class: &'m str,
        present: &BTreeSet<&str>,
        mut requirement: DataSetRules<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        use NsdSclTypeError as E;
        let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)
        };
        checkpoint(cancelled)?;
        let mut namespaces = BTreeMap::new();
        for document in self.documents() {
            checkpoint(cancelled)?;
            namespaces.insert(document.namespace.manifest.into(), &document.namespace);
        }
        let resolved = resolve_indexed_logical_node(
            &namespaces,
            namespace,
            class,
            self.max_inheritance_depth,
            self.max_effective_objects,
            cancelled,
        )
        .map_err(|error| match error {
            NsdInheritanceError::Cancelled => E::Cancelled,
            error => E::Inheritance(error),
        })?
        .ok_or(E::UnknownClass(class))?;
        if resolved
            .classes
            .last()
            .is_some_and(|class| class.is_abstract)
        {
            return Err(E::AbstractClass(class));
        }
        let mut groups = super::scl_cdc::ActiveGroups::default();
        if matches!(requirement, DataSetRules::Builtin(..)) {
            for object in &resolved.data_objects {
                checkpoint(cancelled)?;
                groups.observe(
                    object.data_set_presence,
                    object.data_set_presence_args,
                    present.contains(object.name),
                );
            }
        }
        for object in resolved.data_objects {
            checkpoint(cancelled)?;
            let Some(condition) = object.data_set_presence else {
                continue;
            };
            let rule = match &mut requirement {
                DataSetRules::Custom(callback) => callback(object),
                DataSetRules::Builtin(profile, control) => groups.requirement(
                    condition,
                    object.data_set_presence_args,
                    (*profile, *control),
                    present.contains(object.name),
                ),
            };
            let observation = rule.map(|requirement| NsdPresenceObservation {
                requirement,
                present: present.contains(object.name),
            });
            if !observation.is_some_and(NsdPresenceObservation::is_satisfied) {
                return Err(E::DataSetPresence {
                    object,
                    observation,
                });
            }
        }
        checkpoint(cancelled)
    }

    /// Check one SCL `LNodeType` against a caller-selected namespace and its bases.
    /// Checks the concrete class, declared object names and CDCs. Required object
    /// presence and edition-specific member rules are outside this check.
    ///
    /// # Errors
    /// Missing or ambiguous declarations, abstract class or mismatched objects/CDC.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_logical_node_type<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_scl_logical_node_type_cancellable(namespace, model, type_id, &mut || false)
    }

    /// Check one SCL type with cancellation during lookup and validation.
    ///
    /// # Errors
    /// The same errors as [`Self::validate_scl_logical_node_type`], plus cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_logical_node_type_cancellable<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.check_scl_type(namespace, model, type_id, cancelled, None, None, |_, _| {
            Ok(())
        })
        .map(|_| ())
    }

    /// Check the SCL type and evaluate each declared object-presence condition.
    /// The callback selects edition and model rules. Return `None` for a rule
    /// that cannot be evaluated. Data-set conditions are outside this check.
    ///
    /// # Errors
    /// Structural mismatch, cancellation, unsupported rule or violated presence.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_logical_node_type_with_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        mut requirement: impl FnMut(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.check_scl_type(
            namespace,
            model,
            type_id,
            cancelled,
            None,
            None,
            |object, present| check_object_presence(object, present, &mut requirement),
        )
        .map(|_| ())
    }

    /// Check objects in the explicitly selected derived-statistics LN context against
    /// dsPresCond. An omitted dsPresCond has the NSD schema default M.
    ///
    /// # Errors
    /// Invalid model, unresolved sibling or condition, failed presence, or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_derived_statistics_type<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        profile: super::NsdPresenceProfile,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_derived_statistics_with_context(
            namespace,
            model,
            type_id,
            DerivedStatisticsContext {
                presence: profile,
                ..Default::default()
            },
            cancelled,
        )
    }

    /// Validate derived-statistics object presence using the resolved LN class
    /// and explicit instance facts for its logical device and model namespaces.
    ///
    /// # Errors
    /// Reports unresolved declarations, missing context, violations or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_derived_statistics_with_context<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        context: DerivedStatisticsContext<'_>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_derived_statistics_with_services(
            namespace,
            model,
            type_id,
            context,
            &|_| None,
            cancelled,
        )
    }

    /// Apply the built-in derived-statistics rules and resolve additional declared
    /// service conditions using the caller's knowledge of the selected instance.
    /// The resolver receives the effective object, including dsPresCond and its
    /// arguments. Returning None leaves that condition unevaluable.
    ///
    /// # Errors
    /// Invalid declaration, unavailable facts, violated presence or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_derived_statistics_with_services<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        context: DerivedStatisticsContext<'_>,
        service: &dyn Fn(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.check_scl_type(
            namespace,
            model,
            type_id,
            cancelled,
            None,
            Some(LnPresence::Derived(context, None, service)),
            |_, _| Ok(()),
        )
        .map(|_| ())
    }

    /// Validate derived-statistics presence for one server LN. Resolve MOlnNs
    /// from its instance nameplate and owning LLN0. Supply the device hierarchy
    /// fact for MOrootLD when known. Additional service rules use the resolver.
    ///
    /// # Errors
    /// Invalid or ambiguous instance, unresolved facts, violated rule or cancellation.
    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_derived_statistics_instance<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m crate::instance_model::InstanceModel,
        node_index: usize,
        profile: super::NsdPresenceProfile,
        root_logical_device: Option<bool>,
        service: &dyn Fn(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        let node = select_instance_node(model, node_index, cancelled)?;
        let context = DerivedStatisticsContext {
            presence: profile,
            root_logical_device,
            ln_and_ld_namespaces: None,
        };
        self.check_scl_type(
            namespace,
            &model.types,
            &node.ln_type,
            cancelled,
            None,
            Some(LnPresence::Derived(
                context,
                Some((model, node_index)),
                service,
            )),
            |_, _| Ok(()),
        )
        .map(|_| ())
    }

    /// Validate a logical-node type and its reachable data-object trees.
    /// Inherited objects resolve their CDCs in their declaring namespace and
    /// dependencies. Optional policies apply to logical-node objects and CDCs.
    ///
    /// # Errors
    /// Invalid logical-node or object type, violated policy, or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_logical_node_tree_with_policy<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        object_presence: Option<&mut ObjectPresence<'_, 'a>>,
        cdc_policy: NsdSclCdcPolicy<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_scl_logical_node_tree_with_variants(
            namespace,
            model,
            type_id,
            object_presence,
            cdc_policy,
            &|_| None,
            cancelled,
        )
    }

    /// Validate the LN tree with an explicit NSD CDC variant for each top-level DO.
    /// Return None to require an unambiguous CDC in its declaring scope.
    /// Nested SDOs retain their own unqualified CDC lookup.
    ///
    /// # Errors
    /// Unknown or ambiguous CDC, incompatible object tree, violated policy or cancellation.
    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_logical_node_tree_with_variants<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        object_presence: Option<&mut ObjectPresence<'_, 'a>>,
        cdc_policy: NsdSclCdcPolicy<'_, 'a>,
        variant_for: &dyn Fn(&str) -> Option<&'m str>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.check_logical_node_tree(
            namespace,
            model,
            type_id,
            object_presence,
            cdc_policy,
            None,
            &mut |object| (variant_for(object), None, None),
            cancelled,
        )
    }

    /// Check an uninstantiated LN template and its reachable CDC trees.
    /// Scope selects the LN object conditions. CDC members always use ordinary
    /// conditions. Supply effective namespace and root facts explicitly.
    /// For each DO, return its CDC variant, control capabilities and substitution
    /// profile. Unknown facts are never inferred from a hypothetical device.
    ///
    /// # Errors
    /// Returns the first unresolved or violated condition, invalid declaration,
    /// incompatible type tree or cancellation.
    #[allow(
        clippy::too_many_arguments,
        clippy::result_large_err,
        clippy::type_complexity,
        reason = "Mirror instance validation with explicit per-object capabilities"
    )]
    pub fn validate_scl_type_tree_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        scope: NsdObjectPresenceScope,
        facts: DerivedStatisticsContext<'_>,
        options_for: &mut dyn FnMut(
            &str,
        ) -> (
            Option<&'m str>,
            Option<super::ControlPresence>,
            super::NsdPresenceProfile,
        ),
        services: NsdInstanceServicePolicy<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.check_logical_node_tree(
            namespace,
            model,
            type_id,
            None,
            Default::default(),
            Some(InstancePresence {
                scope,
                facts,
                services,
                instance: None,
            }),
            &mut |object| {
                let (variant, control, profile) = options_for(object);
                (variant, control, profile.substitution)
            },
            cancelled,
        )
    }

    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::type_complexity,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature. Keep the concrete types visible. Keep the ordered steps together"
    )]
    fn check_logical_node_tree<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        mut object_presence: Option<&mut ObjectPresence<'_, 'a>>,
        mut cdc_policy: NsdSclCdcPolicy<'_, 'a>,
        builtin: Option<InstancePresence<'_, 'a>>,
        options_for: &mut dyn FnMut(
            &str,
        ) -> (
            Option<&'m str>,
            Option<super::ControlPresence>,
            Option<bool>,
        ),
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        use NsdSclTypeError as E;
        let mut owners = BTreeMap::new();
        let node = self.check_scl_type(
            namespace,
            model,
            type_id,
            cancelled,
            Some(&mut owners),
            builtin.map(|context| match context.scope {
                NsdObjectPresenceScope::Ordinary => LnPresence::Ordinary(context),
                NsdObjectPresenceScope::DerivedStatistics => LnPresence::Derived(
                    context.facts,
                    context.instance,
                    context.services.object.unwrap_or(&|_| None),
                ),
            }),
            |object, present| {
                if let Some(rule) = object_presence.as_mut() {
                    check_object_presence(object, present, *rule)?;
                }
                Ok(())
            },
        )?;
        let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)
        };
        let documents = self.documents();
        let mut indices = BTreeMap::new();
        for (index, document) in documents.iter().enumerate() {
            checkpoint(cancelled)?;
            indices.insert(document.namespace.manifest.into(), index);
        }
        let mut checked = BTreeSet::new();
        let mut scopes = BTreeMap::new();
        let member_namespaces = core::cell::OnceCell::new();
        let member_grouping = core::cell::OnceCell::new();
        for object in &node.data_objects {
            checkpoint(cancelled)?;
            let (owner, declaration) = owners[object.name.as_str()];
            let cdc_name = declaration.type_name;
            let scope = match scopes.entry(owner) {
                alloc::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                alloc::collections::btree_map::Entry::Vacant(entry) => entry.insert(
                    visible_catalogs(documents, &indices, indices[&owner], || {
                        checkpoint(cancelled)
                    })?,
                ),
            };
            let (variant, control, substitution) = options_for(&object.name);
            let mut cdc_owner = None;
            let mut object_scoped = false;
            let mut enum_parameterized = false;
            let mut first_owner = None;
            for &index in scope.iter() {
                checkpoint(cancelled)?;
                let owner = NsdDependency::from(documents[index].namespace.manifest);
                for cdc in &documents[index].cdcs {
                    checkpoint(cancelled)?;
                    if cdc.name == cdc_name {
                        first_owner.get_or_insert(owner);
                        if variant.is_none_or(|v| cdc.variant == Some(v)) {
                            enum_parameterized |= cdc.enum_parameterized;
                            object_scoped |= cdc.members.iter().any(|member| {
                                matches!(member.presence, Some("MOdataNs" | "MOcdcNs" | "MOrms"))
                            });
                            if cdc_owner.is_some_and(|previous| previous != owner) {
                                return Err(E::AmbiguousObjectCdc(&object.name));
                            }
                            cdc_owner = Some(owner);
                        }
                    }
                }
            }
            let cdc_owner = cdc_owner
                .or(first_owner)
                .ok_or(E::UnknownObjectCdc(&object.name))?;
            let underlying = if enum_parameterized
                && let Some(name) = declaration.underlying_type
                && declaration
                    .underlying_kind
                    .is_none_or(|kind| kind == "ENUMERATED")
            {
                let types = super::NsdAttributeTypeIndex::new_cancellable(
                    scope
                        .iter()
                        .flat_map(|&index| &documents[index].attribute_types),
                    cancelled,
                )
                .and_then(|types| types.resolve(name, Some("ENUMERATED")))
                .map_err(|error| match error {
                    super::NsdTypeReferenceError::Cancelled => E::Cancelled,
                    error => E::ObjectTree {
                        object: &object.name,
                        error: Box::new(NsdSclCdcError::AttributeType(error)),
                    },
                })?;
                Some(types)
            } else {
                None
            };
            let member_rule = builtin.and_then(|context| context.services.member);
            if object_scoped
                || member_rule.is_some()
                || checked.insert((
                    owner,
                    cdc_owner,
                    object.type_id.as_str(),
                    variant,
                    control,
                    substitution,
                    declaration.underlying_type,
                    declaration.underlying_kind,
                ))
            {
                // Both the CDC walker and its synchronous service resolver poll the same callback.
                let cancellation = core::cell::RefCell::new(&mut *cancelled);
                let poll = || cancellation.borrow_mut()();
                let harmonic_reference = core::cell::OnceCell::new();
                let status_only = core::cell::OnceCell::new();
                let data_namespace = core::cell::OnceCell::new();
                let cdc_namespace = core::cell::OnceCell::new();
                match builtin {
                    Some(context) => self.check_scoped_tree_presence(
                        cdc_owner,
                        model,
                        &object.type_id,
                        variant,
                        super::NsdPresenceProfile { substitution },
                        control,
                        underlying,
                        &|root, member| {
                            let (rule, args) = match member {
                                super::NsdCdcServiceMember::Object(_, m) => {
                                    (m.presence, m.presence_args)
                                }
                                super::NsdCdcServiceMember::Subattribute(_, m) => {
                                    (m.presence, m.presence_args)
                                }
                            };
                            if args.is_some()
                                && matches!(
                                    rule,
                                    Some(
                                        "MFln0"
                                            | "MOln0"
                                            | "MOlnNs"
                                            | "MOrootLD"
                                            | "MOdataNs"
                                            | "MOcdcNs"
                                    )
                                )
                            {
                                return None;
                            }
                            if root && rule == Some("MOrms") {
                                if args.is_some() {
                                    return None;
                                }
                                if let Some((instance, index)) = context.instance {
                                    let fact = harmonic_reference.get_or_init(|| {
                                        use crate::instance_model::{
                                            InstanceErrorKind, PathComponent,
                                        };
                                        let path = [PathComponent {
                                            name: "hvRef".into(),
                                            index: None,
                                        }];
                                        match instance.effective_initial_enum(
                                            index,
                                            &object.name,
                                            &path,
                                            None,
                                        ) {
                                            Ok(value) => Ok(value
                                                .selected
                                                .map(super::super::type_model::EnumValue::label)),
                                            Err(InstanceErrorKind::UnknownPath(name))
                                                if name == "hvRef" =>
                                            {
                                                Ok(None)
                                            }
                                            Err(error) => Err((index, error)),
                                        }
                                    });
                                    match fact {
                                        Ok(Some("rms")) => {
                                            return Some(NsdPresenceRequirement::Required);
                                        }
                                        Ok(Some("fundamental" | "absolute")) => {
                                            return Some(NsdPresenceRequirement::Optional);
                                        }
                                        Ok(None) => {}
                                        Ok(Some(_)) | Err(_) => return None,
                                    }
                                }
                            }
                            if root
                                && rule == Some("MAllOrNonePerGroup")
                                && let Some((model, index)) = context.instance
                            {
                                let status = status_only.get_or_init(|| {
                                    crate::information_model::instance_control_catalog(
                                        model,
                                        index,
                                        &object.name,
                                    )
                                    .map(|catalog| {
                                        catalog.selected.is_some_and(|entry| entry.ordinal == 0)
                                    })
                                    .map_err(|error| (index, error))
                                });
                                match status {
                                    Ok(true) => return Some(NsdPresenceRequirement::Required),
                                    Ok(false)
                                    | Err((
                                        _,
                                        crate::information_model::IndicationError::Presence(
                                            "ctlModel",
                                        ),
                                    )) => {}
                                    Err(_) => return None,
                                }
                            }
                            if root
                                && let Some(rule @ ("MOdataNs" | "MOcdcNs")) = rule
                                && let Some((instance, index)) = context.instance
                            {
                                let cache = if rule == "MOdataNs" {
                                    &data_namespace
                                } else {
                                    &cdc_namespace
                                };
                                let fact = cache.get_or_init(|| {
                                    object_namespace_rule(
                                        instance,
                                        index,
                                        &object.name,
                                        rule,
                                        owner,
                                        cdc_owner,
                                    )
                                    .map_err(|error| (index, error))
                                });
                                return (*fact).ok()?.or_else(|| {
                                    member_rule.and_then(|policy| policy(&object.name, member))
                                });
                            }
                            let mut facts = context.facts;
                            if rule == Some("MOrootLD") {
                                facts.root_logical_device = root_fact(
                                    context.facts.root_logical_device,
                                    context.instance,
                                    &member_grouping,
                                    &mut || poll(),
                                )
                                .ok()?;
                            }
                            if rule == Some("MOlnNs")
                                && let Some((instance, index)) = context.instance
                            {
                                let namespaces = member_namespaces.get_or_init(|| {
                                    DerivedStatisticsContext::default()
                                        .with_instance_namespaces(instance, index)
                                        .map_err(|error| (index, error))
                                });
                                facts.ln_and_ld_namespaces =
                                    namespaces.as_ref().ok()?.ln_and_ld_namespaces;
                            }
                            rule.and_then(|rule| facts.ln_requirement(rule, args, &node.class))
                                .or_else(|| {
                                    member_rule.and_then(|policy| policy(&object.name, member))
                                })
                        },
                        &mut || poll(),
                    ),
                    None => self.check_scl_attribute_types(
                        cdc_owner,
                        model,
                        &object.type_id,
                        variant,
                        underlying,
                        super::scl_cdc::AttributeCheck::Tree(cdc_policy.reborrow()),
                        &mut || poll(),
                    ),
                }
                .map_err(|error| {
                    match (
                        error,
                        harmonic_reference.into_inner(),
                        status_only.into_inner(),
                    ) {
                        (NsdSclCdcError::Cancelled, _, _) => E::Cancelled,
                        (_, Some(Err((node, error))), _) => E::InstanceHarmonicReference {
                            node,
                            object: &object.name,
                            error,
                        },
                        (_, _, Some(Err((node, error))))
                            if error
                                != crate::information_model::IndicationError::Presence(
                                    "ctlModel",
                                ) =>
                        {
                            E::InstanceControl {
                                node,
                                object: &object.name,
                                error,
                            }
                        }
                        (error, _, _) => match (
                            data_namespace
                                .get()
                                .and_then(|r| r.as_ref().err())
                                .or_else(|| cdc_namespace.get().and_then(|r| r.as_ref().err())),
                            member_namespaces.get(),
                            member_grouping.get(),
                        ) {
                            (Some((index, cause)), _, _) => E::InstanceNamespace(*index, *cause),
                            (_, Some(Err((index, cause))), _) => {
                                E::InstanceNamespace(*index, *cause)
                            }
                            (_, _, Some(Err((index, cause)))) => cause.at(*index),
                            _ => E::ObjectTree {
                                object: &object.name,
                                error: Box::new(error),
                            },
                        },
                    }
                })?;
            }
        }
        checkpoint(cancelled)
    }

    /// Validate a runtime LN and its CDC tree using built-in presence rules.
    /// Select a uniform substitution capability or use the policy API for mixed contexts.
    ///
    /// # Errors
    /// Unknown conditions, violated requirements, unresolved declarations or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_logical_node_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        instance: &'m crate::runtime::RuntimeLogicalNode,
        profile: super::NsdPresenceProfile,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_scl_logical_node_control_presence(
            namespace,
            model,
            instance,
            profile,
            &mut |_| None,
            cancelled,
        )
    }

    /// Validate a server LN using the effective CF.ctlModel of each top-level
    /// object. Ungrouped instance assignments take precedence over DA defaults.
    /// A missing setting leaves control-dependent conditions unevaluable. An invalid
    /// control model is reported for the object that depends on it.
    ///
    /// # Errors
    /// Invalid instance selector, class mismatch, unresolved or violated rule, or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_instance_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m crate::instance_model::InstanceModel,
        node_index: usize,
        profile: super::NsdPresenceProfile,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_scl_instance_presence_with_variants(
            namespace,
            model,
            node_index,
            profile,
            &|_| None,
            cancelled,
        )
    }

    /// Check the selected server LN using per-object CDC variants and its effective ctlModel.
    /// The resolver receives the top-level DO name. None requires an unambiguous CDC.
    ///
    /// # Errors
    /// Invalid instance, missing or ambiguous variant, invalid control model, violated rule or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_instance_presence_with_variants<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m crate::instance_model::InstanceModel,
        node_index: usize,
        profile: super::NsdPresenceProfile,
        variant_for: &dyn Fn(&str) -> Option<&'m str>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_scl_instance_presence_with_services(
            namespace,
            model,
            node_index,
            profile,
            None,
            variant_for,
            &|_| None,
            cancelled,
        )
    }

    /// Validate ordinary LN object presence with a known root-device flag and
    /// an application resolver for additional declared service conditions.
    /// Built-in rules retain precedence, even when their inputs are unavailable.
    /// CDC variants and effective control capabilities are evaluated as usual.
    ///
    /// # Errors
    /// Invalid model, unresolved condition, violated presence rule or cancellation.
    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_instance_presence_with_services<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m crate::instance_model::InstanceModel,
        node_index: usize,
        profile: super::NsdPresenceProfile,
        root_logical_device: Option<bool>,
        variant_for: &dyn Fn(&str) -> Option<&'m str>,
        service: &dyn Fn(NsdDataObject<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_scl_instance_presence_with_policy(
            namespace,
            model,
            node_index,
            profile,
            root_logical_device,
            variant_for,
            NsdInstanceServicePolicy {
                object: Some(service),
                member: None,
            },
            cancelled,
        )
    }

    /// Validate the selected LN and its CDC trees with additional object and member rules.
    /// A member resolver is called in the context of each top-level DO, including
    /// objects that share a DOType. Built-in rules take precedence.
    ///
    /// # Errors
    /// Invalid model, violated or unresolved presence rule, or cancellation.
    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_instance_presence_with_policy<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m crate::instance_model::InstanceModel,
        node_index: usize,
        profile: super::NsdPresenceProfile,
        root_logical_device: Option<bool>,
        variant_for: &dyn Fn(&str) -> Option<&'m str>,
        services: NsdInstanceServicePolicy<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_scl_instance_presence_with_object_profiles(
            namespace,
            model,
            node_index,
            profile,
            root_logical_device,
            variant_for,
            &|_| profile,
            services,
            cancelled,
        )
    }

    /// Validate one server LN with separate substitution capabilities for each top-level DO.
    /// The LN profile applies to object presence. Each object's profile applies to its CDC
    /// tree, including nested members. An unknown substitution capability stays unevaluable.
    ///
    /// # Errors
    /// Invalid selector, violated or unresolved presence rule, or cancellation.
    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_instance_presence_with_object_profiles<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m crate::instance_model::InstanceModel,
        node_index: usize,
        profile: super::NsdPresenceProfile,
        root_logical_device: Option<bool>,
        variant_for: &dyn Fn(&str) -> Option<&'m str>,
        profile_for: &dyn Fn(&str) -> super::NsdPresenceProfile,
        services: NsdInstanceServicePolicy<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        self.validate_scl_instance_tree_presence(
            namespace,
            model,
            node_index,
            NsdObjectPresenceScope::Ordinary,
            profile,
            root_logical_device,
            variant_for,
            profile_for,
            services,
            cancelled,
        )
    }

    /// Validate ordinary or derived-statistics LN objects and every reachable CDC tree.
    /// Select CDC variants and substitution capabilities per object. Both scopes use
    /// the selected instance's namespaces, grouping and CF.ctlModel for member rules.
    ///
    /// # Errors
    /// Invalid instance, unresolved or violated condition, invalid CDC tree or cancellation.
    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_instance_tree_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m crate::instance_model::InstanceModel,
        node_index: usize,
        scope: NsdObjectPresenceScope,
        profile: super::NsdPresenceProfile,
        root_logical_device: Option<bool>,
        variant_for: &dyn Fn(&str) -> Option<&'m str>,
        profile_for: &dyn Fn(&str) -> super::NsdPresenceProfile,
        services: NsdInstanceServicePolicy<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        let instance = select_instance_node(model, node_index, cancelled)?;
        self.check_logical_node_tree(
            namespace,
            &model.types,
            &instance.ln_type,
            None,
            Default::default(),
            Some(InstancePresence {
                scope,
                facts: DerivedStatisticsContext {
                    presence: profile,
                    root_logical_device,
                    ..Default::default()
                },
                instance: Some((model, node_index)),
                services,
            }),
            &mut |object| {
                (
                    variant_for(object),
                    crate::information_model::instance_control_presence(model, node_index, object)
                        .ok(),
                    profile_for(object).substitution,
                )
            },
            cancelled,
        )
        .map_err(|failure| {
            if let NsdSclTypeError::ObjectTree { object, error } = &failure {
                let needs_control = matches!(
                    error.as_ref(),
                    NsdSclCdcError::UnsupportedPresence {
                        condition: "MOsbo" | "MOenhanced",
                        ..
                    } | NsdSclCdcError::SubattributePresence {
                        condition: "MOsbo" | "MOenhanced",
                        observation: None,
                        ..
                    }
                );
                if needs_control {
                    match crate::information_model::instance_control_catalog(
                        model, node_index, object,
                    ) {
                        Err(crate::information_model::IndicationError::Presence("ctlModel"))
                        | Ok(_) => (),
                        Err(error) => {
                            return NsdSclTypeError::InstanceControl {
                                node: node_index,
                                object,
                                error,
                            };
                        }
                    }
                }
            }
            failure
        })
    }

    /// Validate a runtime LN with control capabilities selected by top-level DO name.
    /// Each selection applies throughout that object's type tree. Return `None` for
    /// unknown capabilities. A condition requiring an unknown capability is unevaluable.
    ///
    /// # Errors
    /// Unknown conditions, violated requirements, unresolved declarations or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_logical_node_control_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        instance: &'m crate::runtime::RuntimeLogicalNode,
        profile: super::NsdPresenceProfile,
        control_for: &mut dyn FnMut(&str) -> Option<super::ControlPresence>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        check_instance_class(model, instance, cancelled)?;
        self.check_logical_node_tree(
            namespace,
            model,
            &instance.ln_type,
            None,
            Default::default(),
            Some(InstancePresence {
                scope: NsdObjectPresenceScope::Ordinary,
                facts: DerivedStatisticsContext {
                    presence: profile,
                    ..Default::default()
                },
                instance: None,
                services: Default::default(),
            }),
            &mut |object| (None, control_for(object), profile.substitution),
            cancelled,
        )
    }

    /// Check a runtime LN or LN0, its referenced template and the declared CDC trees.
    ///
    /// # Errors
    /// Returns a class mismatch, a template or CDC diagnostic, or cancellation.
    #[allow(
        clippy::result_large_err,
        reason = "Keep error storage inline without adding allocation"
    )]
    pub fn validate_scl_logical_node_instance_with_policy<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        instance: &'m crate::runtime::RuntimeLogicalNode,
        object_presence: Option<&mut ObjectPresence<'_, 'a>>,
        cdc_policy: NsdSclCdcPolicy<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclTypeError<'m, 'a>> {
        check_instance_class(model, instance, cancelled)?;
        self.validate_scl_logical_node_tree_with_policy(
            namespace,
            model,
            &instance.ln_type,
            object_presence,
            cdc_policy,
            cancelled,
        )
    }

    #[allow(
        clippy::result_large_err,
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Keep error storage inline without adding allocation. Keep explicit arguments and the existing call signature. Keep the ordered steps together"
    )]
    fn check_scl_type<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        cancelled: &mut dyn FnMut() -> bool,
        mut owners: Option<&mut ObjectOwners<'m, 'a>>,
        builtin: Option<LnPresence<'_, 'a>>,
        mut check_presence: impl FnMut(NsdDataObject<'a>, bool) -> Result<(), NsdSclTypeError<'m, 'a>>,
    ) -> Result<&'m LogicalNodeType, NsdSclTypeError<'m, 'a>> {
        use NsdSclTypeError as E;
        let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
            if cancelled() {
                Err(E::Cancelled)
            } else {
                Ok(())
            }
        };
        let node = select_node_type(model, type_id, cancelled)?;
        let mut namespaces = BTreeMap::new();
        for document in self.documents() {
            checkpoint(cancelled)?;
            namespaces.insert(document.namespace.manifest.into(), &document.namespace);
        }
        let chain = resolve_logical_node_chain(
            &namespaces,
            namespace,
            &node.class,
            self.max_inheritance_depth,
            cancelled,
        )
        .map_err(|error| match error {
            NsdInheritanceError::Cancelled => E::Cancelled,
            error => E::Inheritance(error),
        })?
        .ok_or(E::UnknownClass(&node.class))?;
        let resolved = merge_logical_node_chain(
            chain.iter().map(|(_, declaration)| *declaration),
            self.max_effective_objects,
            cancelled,
        )
        .map_err(|error| match error {
            NsdInheritanceError::Cancelled => E::Cancelled,
            error => E::Inheritance(error),
        })?;
        let mut declaring_namespaces = BTreeMap::new();
        if owners.is_some() {
            for (owner, declaration) in chain {
                for object in &declaration.data_objects {
                    checkpoint(cancelled)?;
                    declaring_namespaces.insert(object.name, owner);
                }
            }
        }
        if resolved
            .classes
            .last()
            .is_some_and(|class| class.is_abstract)
        {
            return Err(E::AbstractClass(&node.class));
        }
        let mut types = BTreeMap::new();
        for ty in &model.data_object_types {
            checkpoint(cancelled)?;
            if types.insert(ty.id.as_str(), ty).is_some() {
                return Err(E::DataObjectType(&ty.id));
            }
        }
        let condition = |object: NsdDataObject<'a>| {
            if matches!(builtin, Some(LnPresence::Derived(..))) {
                (
                    Some(object.data_set_presence.unwrap_or("M")),
                    object.data_set_presence_args,
                )
            } else {
                (object.presence, object.presence_args)
            }
        };
        let mut expected = BTreeMap::new();
        let mut family_lengths = BTreeSet::new();
        for object in &resolved.data_objects {
            checkpoint(cancelled)?;
            expected.insert(object.name, *object);
            if multi_rule(condition(*object).0) || multi_rule(object.presence) {
                family_lengths.insert(object.name.len());
            }
        }
        let numbered_declaration = |name: &str| {
            let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
            if stem.is_empty() || stem == name {
                return None;
            }
            // A declared family name can itself end in digits. Match only
            // when the concrete name identifies one repeated declaration.
            let mut candidates = family_lengths
                .range(stem.len()..name.len())
                .filter_map(|&end| {
                    let declaration = *expected.get(&name[..end])?;
                    let scoped = condition(declaration);
                    let (rule, args) = if multi_rule(scoped.0) {
                        scoped
                    } else {
                        (declaration.presence, declaration.presence_args)
                    };
                    multi_rule(rule).then_some((declaration, rule, args))
                });
            let first = candidates.next()?;
            let Some(second) = candidates.next() else {
                return Some(first);
            };
            let mut valid =
                [first, second]
                    .into_iter()
                    .chain(candidates)
                    .filter(|(family, rule, args)| {
                        !matches!(rule, Some("MmultiRange" | "OmultiRange"))
                            || instance_range(*args).is_some_and(|range| {
                                name[family.name.len()..]
                                    .parse::<u64>()
                                    .is_ok_and(|n| range.contains(&n))
                            })
                    });
            let selected = valid.next()?;
            valid.next().is_none().then_some(selected)
        };
        let mut instances = BTreeSet::new();
        let mut widths = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for object in &node.data_objects {
            checkpoint(cancelled)?;
            if !instances.insert(object.name.as_str()) {
                return Err(E::DuplicateObject(&object.name));
            }
            let name = object.name.as_str();
            let declaration = if let Some(exact) = expected.get(name) {
                *exact
            } else {
                let (declaration, rule, args) =
                    numbered_declaration(name).ok_or(E::UnknownObject(name))?;
                let digits = &name[declaration.name.len()..];
                if matches!(rule, Some("MmultiRange" | "OmultiRange")) {
                    let range = instance_range(args).ok_or(E::UnsupportedPresence(declaration))?;
                    if !digits.parse::<u64>().is_ok_and(|n| range.contains(&n)) {
                        return Err(E::InstanceNumber(name));
                    }
                }
                if widths
                    .insert(declaration.name, digits.len())
                    .is_some_and(|width| width != digits.len())
                {
                    return Err(E::InstanceNumber(name));
                }
                declaration
            };
            seen.insert(declaration.name);
            if let Some(map) = owners.as_deref_mut() {
                map.insert(name, (declaring_namespaces[declaration.name], declaration));
            }
            let expected = declaration.type_name;
            let actual = &types
                .get(object.type_id.as_str())
                .ok_or(E::DataObjectType(&object.type_id))?
                .cdc;
            if actual != expected {
                return Err(E::CdcMismatch {
                    object: &object.name,
                    expected,
                    actual,
                });
            }
        }
        let mut groups = super::scl_cdc::ActiveGroups::default();
        if builtin.is_some() {
            for &object in &resolved.data_objects {
                checkpoint(cancelled)?;
                let (rule, args) = condition(object);
                groups.observe(rule, args, seen.contains(object.name));
            }
        }
        let namespace_context = core::cell::OnceCell::new();
        let nameplate_difference = core::cell::OnceCell::new();
        let group_context = core::cell::OnceCell::new();
        for object in resolved.data_objects {
            checkpoint(cancelled)?;
            let present = seen.contains(object.name);
            if let Some(mode) = builtin {
                let (facts, instance) = match mode {
                    LnPresence::Ordinary(p) => (p.facts, p.instance),
                    LnPresence::Derived(c, instance, _) => (c, instance),
                };
                let (rule, args) = condition(object);
                let Some(rule) = rule else { continue };
                let value = match rule {
                    "Mmulti" | "Omulti" => args.is_none().then_some(if rule == "Mmulti" {
                        NsdPresenceRequirement::Required
                    } else {
                        NsdPresenceRequirement::Optional
                    }),
                    "MmultiRange" | "OmultiRange" => instance_range(args).map(|_| {
                        if rule == "MmultiRange" {
                            NsdPresenceRequirement::Required
                        } else {
                            NsdPresenceRequirement::Optional
                        }
                    }),
                    "MmultiF" | "MF" | "MO" | "OF" | "OM" | "FM" => {
                        super::presence::sibling_requirement(
                            if rule == "MmultiF" { "MF" } else { rule },
                            object.name,
                            args,
                            |s| {
                                expected.contains_key(s)
                                    || numbered_declaration(s).is_some_and(
                                        |(family, condition, args)| {
                                            if family.name == object.name {
                                                return false;
                                            }
                                            let digits = &s[family.name.len()..];
                                            if matches!(
                                                condition,
                                                Some("MmultiRange" | "OmultiRange")
                                            ) {
                                                return instance_range(args).is_some_and(|range| {
                                                    digits
                                                        .parse::<u64>()
                                                        .is_ok_and(|n| range.contains(&n))
                                                });
                                            }
                                            true
                                        },
                                    )
                            },
                            |s| seen.contains(s) || instances.contains(s),
                        )
                    }
                    "MFln0" | "MOln0" => {
                        DerivedStatisticsContext::default().ln_requirement(rule, args, &node.class)
                    }
                    "MONamPlt" if instance.is_some() => {
                        if args.is_some() {
                            None
                        } else {
                            let (model, index) = instance.unwrap();
                            let difference = (*nameplate_difference.get_or_init(|| {
                                crate::information_model::instance_nameplate_difference(
                                    model, index,
                                )
                            }))
                            .map_err(|error| E::InstanceNameplate(index, error))?;
                            super::service_fact_requirement(rule, None, |_| difference).or_else(
                                || match mode {
                                    LnPresence::Ordinary(p) => {
                                        p.services.object.and_then(|policy| policy(object))
                                    }
                                    LnPresence::Derived(_, _, policy) => policy(object),
                                },
                            )
                        }
                    }
                    "MOlnNs" if args.is_none() => {
                        if let Some((model, index)) = instance {
                            let context = namespace_context.get_or_init(|| {
                                DerivedStatisticsContext::default()
                                    .with_instance_namespaces(model, index)
                            });
                            match context {
                                Ok(ctx) => ctx.ln_requirement(rule, args, &node.class),
                                Err(error) => return Err(E::InstanceNamespace(index, *error)),
                            }
                        } else {
                            facts.ln_requirement(rule, args, &node.class)
                        }
                    }
                    "MOrootLD" | "MOlnNs" => {
                        let mut context = facts;
                        if rule == "MOrootLD" && args.is_none() {
                            context.root_logical_device = root_fact(
                                context.root_logical_device,
                                instance,
                                &group_context,
                                cancelled,
                            )
                            .map_err(|(index, error)| error.at(index))?;
                        }
                        context.ln_requirement(rule, args, &node.class)
                    }
                    "F" | "M" | "O" | "MFsubst" | "AtLeastOne" | "AtMostOne"
                    | "AllOrNonePerGroup" | "AllAtLeastOneGroup" | "AllOnlyOneGroup" => {
                        groups.requirement(rule, args, (facts.presence, None), present)
                    }
                    _ => match mode {
                        LnPresence::Ordinary(p) => p.services.object.and_then(|rule| rule(object)),
                        LnPresence::Derived(_, _, service) => service(object),
                    },
                };
                if matches!(mode, LnPresence::Derived(..)) {
                    let observation = value.map(|requirement| NsdPresenceObservation {
                        requirement,
                        present,
                    });
                    if !observation.is_some_and(NsdPresenceObservation::is_satisfied) {
                        return Err(E::DerivedPresence {
                            object,
                            observation,
                        });
                    }
                    continue;
                }
                let observation = NsdPresenceObservation {
                    requirement: value.ok_or(E::UnsupportedPresence(object))?,
                    present,
                };
                if !observation.is_satisfied() {
                    return Err(E::PresenceViolation {
                        object,
                        observation,
                    });
                }
            } else {
                check_presence(object, present)?;
            }
        }
        checkpoint(cancelled)?;
        Ok(node)
    }
}

fn multi_rule(rule: Option<&str>) -> bool {
    matches!(
        rule,
        Some("Mmulti" | "Omulti" | "MmultiRange" | "OmultiRange" | "MmultiF")
    )
}

fn instance_range(args: Option<&str>) -> Option<core::ops::RangeInclusive<u64>> {
    let (lo, hi) = args?.split_once(',')?;
    let parse = |text: &str| {
        let digits = text.trim_matches(crate::lexical::XML_WHITESPACE);
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse::<u64>().ok())
            .flatten()
    };
    let (lo, hi) = (parse(lo)?, parse(hi)?);
    (lo <= hi).then_some(lo..=hi)
}

#[allow(
    clippy::result_large_err,
    reason = "Keep error storage inline without adding allocation"
)]
fn select_node_type<'m, 'a>(
    model: &'m TypeModel,
    type_id: &'m str,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<&'m LogicalNodeType, NsdSclTypeError<'m, 'a>> {
    use NsdSclTypeError as E;
    crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
    let mut selected = None;
    for ty in &model.logical_node_types {
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        if ty.id == type_id && selected.replace(ty).is_some() {
            return Err(E::LogicalNodeType(type_id));
        }
    }
    selected.ok_or(E::LogicalNodeType(type_id))
}

#[allow(
    clippy::result_large_err,
    reason = "Keep error storage inline without adding allocation"
)]
fn collect_data_set_members<'d, 'm, 'a>(
    data_set: &'d DataSetDefinition,
    target: &NodeIdentity,
    mut valid: impl FnMut(
        &Fcda,
        &mut dyn FnMut() -> bool,
    ) -> Result<bool, crate::namespace::NamespaceError>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<BTreeSet<&'d str>, NsdSclTypeError<'m, 'a>> {
    use NsdSclTypeError as E;
    let mut present = BTreeSet::new();
    crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
    if data_set.owner.ied == target.ied && data_set.owner.access_point == target.access_point {
        for member in &data_set.members {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
            if member.logical_device == target.logical_device
                && member.logical_node == target.logical_node
            {
                let valid_path = valid(member, cancelled).map_err(|_| E::Cancelled)?;
                crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
                if !valid_path {
                    return Err(E::InvalidDataSetMember(member.span));
                }
                let path = member.data_object.as_str();
                present.insert(path.split_once('.').map_or(path, |(root, _)| root));
            }
        }
    }
    crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
    Ok(present)
}

#[allow(
    clippy::result_large_err,
    reason = "Keep error storage inline without adding allocation"
)]
fn document_selection<'m, 'a>(
    document: &'m EngineeringDocument,
    model: &'m TypeModel,
    (data_set_index, node_index): (usize, usize),
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(&'m DataSetDefinition, NodeIdentity, &'m LogicalNodeType), NsdSclTypeError<'m, 'a>> {
    use NsdSclTypeError as E;
    crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
    let data_set = document
        .data_sets
        .get(data_set_index)
        .ok_or(E::DataSetIndex(data_set_index))?;
    let source = document
        .nodes
        .get(node_index)
        .filter(|node| !node.opaque && matches!(node.name.as_str(), "LN" | "LN0"))
        .ok_or(E::DataSetTarget(node_index))?;
    let target = document
        .owner(node_index)
        .ok_or(E::DataSetTarget(node_index))?;
    let type_id = source
        .attribute("lnType")
        .filter(|id| !id.is_empty())
        .ok_or(E::DataSetTarget(node_index))?;
    let node = select_node_type(model, type_id, cancelled)?;
    if source.attribute("lnClass") != Some(node.class.as_str()) {
        return Err(E::DataSetTarget(node_index));
    }
    Ok((data_set, target, node))
}

/// Evaluate explicit application membership policies on the validated FCDA paths of one LN.
/// An FCDA to any descendant counts towards its object. References on other LNs are ignored.
///
/// # Errors
/// Invalid selection or FCDA, unknown or self-referencing rule, failed membership, or cancellation.
#[allow(
    clippy::result_large_err,
    reason = "Keep error storage inline without adding allocation"
)]
pub fn validate_data_set_siblings<'m>(
    document: &'m EngineeringDocument,
    model: &'m TypeModel,
    selection: (usize, usize),
    rules: &[DataSetSiblingRule<'_>],
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdSclTypeError<'m, 'static>> {
    let (data_set, target, node) = document_selection(document, model, selection, cancelled)?;
    let present = collect_data_set_members(
        data_set,
        &target,
        |m, c| fcda_matches_type(model, &node.id, m, c),
        cancelled,
    )?;
    let mut declared = BTreeSet::new();
    for object in &node.data_objects {
        crate::namespace::check_cancel(cancelled).map_err(|_| NsdSclTypeError::Cancelled)?;
        if !declared.insert(object.name.as_str()) {
            return Err(NsdSclTypeError::DuplicateObject(&object.name));
        }
    }
    for (index, rule) in rules.iter().enumerate() {
        crate::namespace::check_cancel(cancelled).map_err(|_| NsdSclTypeError::Cancelled)?;
        if rule.object == rule.sibling
            || !declared.contains(rule.object)
            || !declared.contains(rule.sibling)
        {
            return Err(NsdSclTypeError::DataSetSibling {
                rule: index,
                observation: None,
            });
        }
        let observation = NsdPresenceObservation {
            requirement: if present.contains(rule.sibling) {
                rule.when_present
            } else {
                rule.when_absent
            },
            present: present.contains(rule.object),
        };
        if !observation.is_satisfied() {
            return Err(NsdSclTypeError::DataSetSibling {
                rule: index,
                observation: Some(observation),
            });
        }
    }
    Ok(())
}

#[allow(
    clippy::result_large_err,
    reason = "Keep error storage inline without adding allocation"
)]
fn select_instance_node<'m, 'a>(
    model: &'m crate::instance_model::InstanceModel,
    node_index: usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<&'m crate::runtime::RuntimeLogicalNode, NsdSclTypeError<'m, 'a>> {
    use crate::instance_model::{InstanceLookupError, resolve_runtime_node};
    let instance =
        resolve_runtime_node(model, node_index, cancelled).map_err(|error| match error {
            InstanceLookupError::Cancelled => NsdSclTypeError::Cancelled,
            InstanceLookupError::InvalidNode => NsdSclTypeError::InstanceNode(node_index),
        })?;
    check_instance_class(&model.types, instance, cancelled)?;
    Ok(instance)
}

#[allow(
    clippy::result_large_err,
    reason = "Keep error storage inline without adding allocation"
)]
fn check_instance_class<'m, 'a>(
    model: &'m TypeModel,
    instance: &'m crate::runtime::RuntimeLogicalNode,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdSclTypeError<'m, 'a>> {
    let template = select_node_type(model, &instance.ln_type, cancelled)?;
    if template.class != instance.class {
        return Err(NsdSclTypeError::InstanceClassMismatch {
            instance: &instance.class,
            template: &template.class,
        });
    }
    Ok(())
}

#[allow(
    clippy::result_large_err,
    reason = "Keep error storage inline without adding allocation"
)]
fn check_object_presence<'m, 'a>(
    object: NsdDataObject<'a>,
    present: bool,
    requirement: &mut ObjectPresence<'_, 'a>,
) -> Result<(), NsdSclTypeError<'m, 'a>> {
    if object.presence.is_none() {
        return Ok(());
    }
    let observation = NsdPresenceObservation {
        requirement: requirement(object).ok_or(NsdSclTypeError::UnsupportedPresence(object))?,
        present,
    };
    if observation.is_satisfied() {
        Ok(())
    } else {
        Err(NsdSclTypeError::PresenceViolation {
            object,
            observation,
        })
    }
}
