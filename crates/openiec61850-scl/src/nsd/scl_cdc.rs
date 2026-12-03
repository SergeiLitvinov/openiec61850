//! Check direct SCL data-object members against an explicitly selected CDC.
use super::{
    NsdAttributeType, NsdAttributeTypeIndex, NsdAttributeTypeKind, NsdCdc, NsdCdcIndex,
    NsdCdcMember, NsdCdcMemberKind, NsdCdcReferenceError, NsdDependency, NsdPresenceObservation,
    NsdPresenceRequirement, NsdSclEnumError, NsdSubAttribute, NsdTypeReferenceError,
    ValidatedNsdCatalogs, scl_enum::check_enum_literals, validation::visible_catalogs,
};
use crate::type_model::{
    DataAttribute, DataAttributeType, DataObjectMember, DataObjectType, TypeModel,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::fmt;

/// Failure to check one SCL `DOType` against an NSD CDC.
#[derive(Debug, Eq, PartialEq)]
pub enum NsdSclCdcError<'m, 'a> {
    /// The caller cancelled the check.
    Cancelled,
    /// The selected namespace is absent from the validated bundle.
    Namespace(NsdDependency<'a>),
    /// A referenced SCL type ID is absent or duplicated.
    DataObjectType(&'m str),
    /// The SCL CDC name and selected variant do not resolve uniquely.
    Cdc(NsdCdcReferenceError<'m>),
    /// The selected NSD scope contains conflicting CDC declarations.
    CdcCatalog(NsdCdcReferenceError<'a>),
    /// A direct member name is repeated in the SCL type.
    DuplicateMember(&'m str),
    /// Multiple NSD copies describe the same device attribute and selected FC.
    AmbiguousAttributeView(&'a str),
    /// No NSD member with that name and role exists.
    UnknownMember(&'m str),
    /// An attribute type reference could not be resolved in the NSD scope.
    AttributeType(NsdTypeReferenceError<'a>),
    /// An instantiated enum parameter lacks its LN object's concrete enum.
    UnboundEnum(&'a str),
    /// An enumerated attribute has no SCL type ID.
    MissingEnumType(&'m str),
    /// The selected mapping has no valid SCL scalar type for the NSD basic type.
    UnmappedBasicType {
        /// SCL attribute name.
        member: &'m str,
        /// NSD basic type name.
        nsd_type: &'a str,
    },
    /// A structured attribute has no SCL type ID.
    MissingStructuredType(&'m str),
    /// A subattribute's presence condition failed.
    SubattributePresence {
        /// SCL structured type ID.
        type_id: &'m str,
        /// NSD subattribute name.
        member: &'a str,
        /// NSD condition identifier.
        condition: &'a str,
        /// Evaluated rule and observed presence, absent for unsupported rules.
        observation: Option<NsdPresenceObservation>,
    },
    /// The SCL structured type ID is absent or duplicated.
    StructuredType(&'m str),
    /// A structured type has an undeclared or repeated SCL subattribute.
    StructuredMember {
        /// SCL type ID.
        type_id: &'m str,
        /// SCL member name.
        member: &'m str,
        /// Whether the member was repeated.
        duplicate: bool,
    },
    /// An enumerated attribute differs from its NSD declaration.
    Enumeration {
        /// SCL attribute name.
        member: &'m str,
        /// Enumeration diagnostic.
        error: NsdSclEnumError<'m, 'a>,
    },
    /// A declared presence condition could not be evaluated by the caller.
    UnsupportedPresence {
        /// Declared member name.
        member: &'a str,
        /// Declared condition identifier.
        condition: &'a str,
    },
    /// Required or forbidden member presence differs from the SCL declaration.
    PresenceViolation {
        /// Declared member name.
        member: &'a str,
        /// Declared condition identifier.
        condition: &'a str,
        /// Evaluated rule and observed presence.
        observation: NsdPresenceObservation,
    },
    /// An explicit functional constraint or nested CDC differs.
    Mismatch {
        /// SCL member name.
        member: &'m str,
        /// Field checked.
        field: &'static str,
        /// Value from NSD.
        expected: &'a str,
        /// Value from SCL, if present.
        actual: Option<&'m str>,
    },
}

impl fmt::Display for NsdSclCdcError<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("SCL data-object type check cancelled"),
            Self::Namespace(id) => write!(f, "missing NSD namespace {id:?}"),
            Self::DataObjectType(id) => write!(f, "missing or duplicate SCL DOType {id}"),
            Self::Cdc(error) => error.fmt(f),
            Self::CdcCatalog(error) => write!(f, "NSD CDC scope: {error}"),
            Self::AmbiguousAttributeView(name) => {
                write!(f, "ambiguous NSD functional constraint for {name}")
            }
            Self::DuplicateMember(name) => write!(f, "duplicate SCL member {name}"),
            Self::UnknownMember(name) => write!(f, "unknown NSD CDC member {name}"),
            Self::AttributeType(error) => error.fmt(f),
            Self::UnboundEnum(name) => {
                write!(f, "missing underlying enumeration for NSD member {name}")
            }
            Self::MissingEnumType(name) => write!(f, "missing SCL EnumType reference on {name}"),
            Self::UnmappedBasicType { member, nsd_type } => {
                write!(
                    f,
                    "no valid SCL basic type mapping for {nsd_type} on {member}"
                )
            }
            Self::MissingStructuredType(name) => {
                write!(f, "missing SCL DAType reference on {name}")
            }
            Self::StructuredType(id) => write!(f, "missing or duplicate SCL DAType {id}"),
            Self::SubattributePresence {
                type_id,
                member,
                condition,
                observation,
            } => {
                write!(
                    f,
                    "NSD condition {condition} on SCL DAType {type_id} member {member}"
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
            Self::StructuredMember {
                type_id,
                member,
                duplicate,
            } => {
                let problem = if *duplicate {
                    "duplicate"
                } else {
                    "undeclared"
                };
                write!(f, "SCL DAType {type_id} has {problem} member {member}")
            }
            Self::Enumeration { member, error } => write!(f, "SCL attribute {member}: {error}"),
            Self::UnsupportedPresence { member, condition } => {
                write!(f, "no rule for NSD condition {condition} on {member}")
            }
            Self::PresenceViolation {
                member,
                condition,
                observation,
            } => write!(
                f,
                "NSD condition {condition} on {member} requires {:?}, present={}",
                observation.requirement, observation.present
            ),
            Self::Mismatch {
                member,
                field,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "SCL member {member} has {field} {actual:?}, expected {expected}"
                )
            }
        }
    }
}

impl core::error::Error for NsdSclCdcError<'_, '_> {}

type SubattributePolicy<'p, 'a> =
    dyn FnMut(&'a str, &NsdSubAttribute<'a>) -> Option<NsdPresenceRequirement> + 'p;
type MemberPolicy<'p, 'a> = dyn FnMut(NsdCdcMember<'a>) -> Option<NsdPresenceRequirement> + 'p;
type BasicTypeMapping<'p, 'a> = dyn FnMut(&'a str) -> Option<&'a str> + 'p;

/// Optional rules applied during a structural SCL data-object type check.
#[derive(Default)]
pub struct NsdSclCdcPolicy<'p, 'a> {
    /// Evaluate declared presence conditions on direct data attributes and subobjects.
    pub member_presence: Option<&'p mut MemberPolicy<'p, 'a>>,
    /// Evaluate declared subattribute presence conditions by NSD type and member.
    pub subattribute_presence: Option<&'p mut SubattributePolicy<'p, 'a>>,
    /// Map NSD basic types to SCL scalar names.
    pub basic_types: Option<&'p mut BasicTypeMapping<'p, 'a>>,
}

impl<'a> NsdSclCdcPolicy<'_, 'a> {
    pub(super) fn reborrow(&mut self) -> NsdSclCdcPolicy<'_, 'a> {
        NsdSclCdcPolicy {
            member_presence: self
                .member_presence
                .as_mut()
                .map(|rule| &mut **rule as &mut MemberPolicy<'_, 'a>),
            subattribute_presence: self
                .subattribute_presence
                .as_mut()
                .map(|rule| &mut **rule as &mut SubattributePolicy<'_, 'a>),
            basic_types: self
                .basic_types
                .as_mut()
                .map(|rule| &mut **rule as &mut BasicTypeMapping<'_, 'a>),
        }
    }
}

type Capabilities = (super::NsdPresenceProfile, Option<super::ControlPresence>);

/// Declaration carrying an additional presence condition in a CDC tree.
#[derive(Clone, Copy, Debug)]
pub enum NsdCdcServiceMember<'m, 'a> {
    /// A direct data attribute or subobject, paired with its declaring CDC.
    Object(&'a str, NsdCdcMember<'a>),
    /// A basic or constructed subattribute, paired with its declaring NSD type.
    Subattribute(&'a str, &'m NsdSubAttribute<'a>),
}

#[derive(Clone, Copy)]
pub(super) struct TreePresence<'p, 'a> {
    capabilities: Capabilities,
    root: bool,
    service: &'p dyn Fn(bool, NsdCdcServiceMember<'_, 'a>) -> Option<NsdPresenceRequirement>,
}

#[derive(Default)]
pub(super) struct ActiveGroups<'a> {
    numbered: BTreeMap<&'a str, BTreeSet<&'a str>>,
    exclusive_members_present: usize,
}

fn group_id(argument: Option<&str>) -> Option<&str> {
    argument.filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

impl<'a> ActiveGroups<'a> {
    pub(super) fn observe(
        &mut self,
        condition: Option<&'a str>,
        group: Option<&'a str>,
        present: bool,
    ) {
        if present && condition == Some("AtMostOne") && group.is_none() {
            self.exclusive_members_present += 1;
        }
        if present
            && let (
                Some(
                    rule @ ("AtLeastOne" | "AllOrNonePerGroup" | "MAllOrNonePerGroup"
                    | "AllAtLeastOneGroup" | "AllOnlyOneGroup"),
                ),
                Some(id),
            ) = (condition, group_id(group))
        {
            self.numbered.entry(rule).or_default().insert(id);
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    fn member_requirement(
        &self,
        rule: &str,
        member: &str,
        args: Option<&str>,
        declared: impl FnOnce(&str) -> bool,
        present: &BTreeSet<&str>,
        caps: Capabilities,
        service: impl FnOnce() -> Option<NsdPresenceRequirement>,
    ) -> Option<NsdPresenceRequirement> {
        match rule {
            "MAllOrNonePerGroup" => {
                let id = group_id(args)?;
                if self
                    .numbered
                    .get(rule)
                    .is_some_and(|active| active.contains(id))
                {
                    Some(NsdPresenceRequirement::Required)
                } else {
                    service()
                }
            }
            "MF" | "MO" | "OF" | "OM" | "FM" => {
                super::presence::sibling_requirement(rule, member, args, declared, |s| {
                    present.contains(s)
                })
            }
            "M" | "O" | "F" | "MFsubst" | "MOsbo" | "MOenhanced" | "AtLeastOne" | "AtMostOne"
            | "AllOrNonePerGroup" | "AllAtLeastOneGroup" | "AllOnlyOneGroup" => {
                self.requirement(rule, args, caps, present.contains(member))
            }
            _ => service(),
        }
    }

    pub(super) fn requirement(
        &self,
        rule: &str,
        group: Option<&str>,
        capabilities: Capabilities,
        present: bool,
    ) -> Option<NsdPresenceRequirement> {
        use NsdPresenceRequirement::{Forbidden, Optional, Required};
        if rule == "AtMostOne" {
            return group.is_none().then_some(
                if self.exclusive_members_present > usize::from(present) {
                    Forbidden
                } else {
                    Optional
                },
            );
        }
        if !matches!(
            rule,
            "AtLeastOne" | "AllOrNonePerGroup" | "AllAtLeastOneGroup" | "AllOnlyOneGroup"
        ) {
            if group.is_some() {
                return None;
            }
            return capabilities
                .0
                .requirement(Some(rule))
                .or_else(|| capabilities.1?.requirement(rule));
        }
        let id = group_id(group)?;
        let groups = self.numbered.get(rule);
        let active = groups.is_some_and(|g| g.contains(id));
        if rule == "AllOnlyOneGroup" && groups.is_some_and(|g| g.len() > 1) {
            return Some(Forbidden);
        }
        let required = match rule {
            "AtLeastOne" => !active,
            "AllOrNonePerGroup" => active,
            _ => groups.is_none() || active,
        };
        Some(if required { Required } else { Optional })
    }
}

pub(super) enum AttributeCheck<'p, 'a> {
    Enums,
    Builtin(TreePresence<'p, 'a>),
    Structure(NsdSclCdcPolicy<'p, 'a>),
    Tree(NsdSclCdcPolicy<'p, 'a>),
}

impl<'p, 'a> AttributeCheck<'p, 'a> {
    fn policy(&mut self) -> Option<&mut NsdSclCdcPolicy<'p, 'a>> {
        match self {
            Self::Enums | Self::Builtin(_) => None,
            Self::Structure(policy) | Self::Tree(policy) => Some(policy),
        }
    }
}

struct ObjectTypes<'m> {
    objects: BTreeMap<&'m str, &'m DataObjectType>,
    structures: BTreeMap<&'m str, Option<&'m DataAttributeType>>,
}

impl<'a> ValidatedNsdCatalogs<'a> {
    /// Check one `DOType` against its CDC in the explicitly selected namespace.
    /// Checks member names and roles, explicit FCs and the CDCs of nested object types.
    /// This direct check leaves member presence and attribute type mapping to the caller.
    ///
    /// # Errors
    /// The namespace, SCL type or CDC is absent or ambiguous, or a member differs.
    pub fn validate_scl_data_object_type<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.check_scl_cdc(
            namespace,
            model,
            type_id,
            variant,
            None::<fn(_) -> _>,
            &mut || false,
        )
        .map(|_| ())
    }

    /// Check one `DOType` and evaluate explicit presence conditions on direct
    /// data attributes and subobjects, including members absent from SCL.
    /// The callback supplies the applicable rules. Service parameters are excluded.
    ///
    /// # Errors
    /// Structural mismatch, cancellation, unsupported condition or violated presence.
    pub fn validate_scl_data_object_type_with_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        requirement: impl FnMut(NsdCdcMember<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.check_scl_cdc(
            namespace,
            model,
            type_id,
            variant,
            Some(requirement),
            cancelled,
        )
        .map(|_| ())
    }

    /// Check the direct members of one selected CDC variant. AtLeastOne and
    /// AllOrNonePerGroup are evaluated within this object and condition ID.
    /// The supplied capabilities apply only to this object.
    ///
    /// # Errors
    /// Invalid declarations, unsupported conditions, incomplete groups or cancellation.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_data_object_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        substitution: super::NsdPresenceProfile,
        control: Option<super::ControlPresence>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        let objects = index_object_types(model, cancelled)?;
        let (ty, cdc) = self.select_scl_cdc(namespace, &objects, type_id, variant, cancelled)?;
        check_cdc_members(
            ty,
            cdc,
            &objects,
            None::<fn(_) -> _>,
            Some(TreePresence {
                capabilities: (substitution, control),
                root: true,
                service: &|_, _| None,
            }),
            cancelled,
        )
    }

    /// Check grouped presence within each reachable DOType and DAType and
    /// compare enumerated members with the selected NSD catalog.
    ///
    /// # Errors
    /// Reports a structural, enumeration or presence error, or cancellation.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_data_object_tree_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        substitution: super::NsdPresenceProfile,
        control: Option<super::ControlPresence>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.validate_scl_data_object_tree_presence_with_services(
            namespace,
            model,
            type_id,
            variant,
            substitution,
            control,
            &|_| None,
            cancelled,
        )
    }

    /// Evaluate built-in CDC and constructed-member conditions throughout the
    /// selected object tree. Resolve additional conditions in their declaring
    /// CDC or constructed type using an application-supplied rule.
    ///
    /// # Errors
    /// Invalid structure or enumeration, violated or unresolved condition, or cancellation.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    pub fn validate_scl_data_object_tree_presence_with_services<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        substitution: super::NsdPresenceProfile,
        control: Option<super::ControlPresence>,
        service: &dyn Fn(NsdCdcServiceMember<'_, 'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.check_scoped_tree_presence(
            namespace,
            model,
            type_id,
            variant,
            substitution,
            control,
            None,
            &|_, member| service(member),
            cancelled,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    pub(super) fn check_scoped_tree_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        substitution: super::NsdPresenceProfile,
        control: Option<super::ControlPresence>,
        underlying: Option<&NsdAttributeType<'a>>,
        service: &dyn Fn(bool, NsdCdcServiceMember<'_, 'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.check_scl_attribute_types(
            namespace,
            model,
            type_id,
            variant,
            underlying,
            AttributeCheck::Builtin(TreePresence {
                capabilities: (substitution, control),
                root: true,
                service,
            }),
            cancelled,
        )
    }

    /// Check the CDC structure and require direct enumerated attributes to
    /// match their NSD ordinal/literal pairs exactly. NSD references are
    /// resolved in the selected namespace and its transitive dependencies.
    ///
    /// # Errors
    /// Structural mismatch, cancellation or mismatched enumeration.
    pub fn validate_scl_data_object_type_with_exact_enums<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.check_scl_attribute_types(
            namespace,
            model,
            type_id,
            variant,
            None,
            AttributeCheck::Enums,
            cancelled,
        )
    }

    /// Check CDC structure, declared structured-attribute members and exact
    /// enumeration literals, including nested attributes.
    /// Basic type equivalence and omitted subattribute presence are left to the caller.
    ///
    /// # Errors
    /// Invalid structure, type references or enumeration literals, or cancellation.
    pub fn validate_scl_data_object_type_with_attribute_structure<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.validate_scl_data_object_type_with_policy(
            namespace,
            model,
            type_id,
            variant,
            NsdSclCdcPolicy::default(),
            cancelled,
        )
    }

    /// Check attribute structure and evaluate explicit subattribute presence
    /// conditions, including fields absent from SCL. The callback receives the
    /// NSD constructed type name and member. Return `None` for unsupported rules.
    ///
    /// # Errors
    /// Structural mismatch, cancellation, unsupported or violated condition.
    pub fn validate_scl_data_object_type_with_subattribute_presence<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        mut requirement: impl FnMut(&'a str, &NsdSubAttribute<'a>) -> Option<NsdPresenceRequirement>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.validate_scl_data_object_type_with_policy(
            namespace,
            model,
            type_id,
            variant,
            NsdSclCdcPolicy {
                subattribute_presence: Some(&mut requirement),
                ..NsdSclCdcPolicy::default()
            },
            cancelled,
        )
    }

    /// Check the attribute structure and compare each basic NSD type with
    /// the SCL `bType` selected by the caller's edition or profile mapping.
    /// This applies to direct attributes and nested subattributes.
    ///
    /// # Errors
    /// A missing or invalid mapping, structural or type mismatch, or cancellation.
    pub fn validate_scl_data_object_type_with_basic_types<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        mut map_basic_type: impl FnMut(&'a str) -> Option<&'a str>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.validate_scl_data_object_type_with_policy(
            namespace,
            model,
            type_id,
            variant,
            NsdSclCdcPolicy {
                basic_types: Some(&mut map_basic_type),
                ..NsdSclCdcPolicy::default()
            },
            cancelled,
        )
    }

    /// Check CDC member structure, nested attribute structure and exact
    /// enumeration literals with any combination of caller-provided rules.
    /// An omitted policy skips that rule. A supplied policy returning `None`
    /// reports an unsupported condition or missing type mapping.
    ///
    /// # Errors
    /// Invalid structure, type mapping, presence or enumeration, or cancellation.
    pub fn validate_scl_data_object_type_with_policy<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        policy: NsdSclCdcPolicy<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.check_scl_attribute_types(
            namespace,
            model,
            type_id,
            variant,
            None,
            AttributeCheck::Structure(policy),
            cancelled,
        )
    }

    /// Validate the root and all reachable subobjects and attributes.
    /// The root CDC is selected from the given namespace. Subobject CDCs
    /// resolve without a variant in that namespace and its dependencies.
    /// Each reachable SCL type is checked once.
    ///
    /// # Errors
    /// Invalid object, attribute or reference, violated policy, or cancellation.
    pub fn validate_scl_data_object_tree_with_policy<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        policy: NsdSclCdcPolicy<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        self.check_scl_attribute_types(
            namespace,
            model,
            type_id,
            variant,
            None,
            AttributeCheck::Tree(policy),
            cancelled,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Keep explicit arguments and the existing call signature"
    )]
    pub(super) fn check_scl_attribute_types<'m>(
        &self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        underlying: Option<&NsdAttributeType<'a>>,
        mut check: AttributeCheck<'_, 'a>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclCdcError<'m, 'a>> {
        use NsdSclCdcError as E;
        let builtin = match check {
            AttributeCheck::Builtin(caps) => Some(caps),
            _ => None,
        };
        let include_subobjects = builtin.is_some() || matches!(check, AttributeCheck::Tree(_));
        let mut requirement = check
            .policy()
            .and_then(|policy| policy.member_presence.take());
        let object_types = index_object_types(model, cancelled)?;
        let (ty, cdc) =
            self.select_scl_cdc(namespace, &object_types, type_id, variant, cancelled)?;
        check_cdc_members(
            ty,
            cdc,
            &object_types,
            requirement.as_mut(),
            builtin,
            cancelled,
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
        let visible = visible_catalogs(documents, &indices, indices[&namespace], || {
            checkpoint(cancelled)
        })?;
        let types = NsdAttributeTypeIndex::new_cancellable(
            visible
                .iter()
                .flat_map(|&index| &documents[index].attribute_types),
            cancelled,
        )
        .map_err(|error| match error {
            NsdTypeReferenceError::Cancelled => E::Cancelled,
            error => E::AttributeType(error),
        })?;
        let mut pending = Vec::new();
        if include_subobjects {
            let cdcs = NsdCdcIndex::new_cancellable(
                visible.iter().flat_map(|&index| &documents[index].cdcs),
                cancelled,
            )
            .map_err(|error| match error {
                NsdCdcReferenceError::Cancelled => E::Cancelled,
                error => E::CdcCatalog(error),
            })?;
            collect_subobject_attributes(
                ty,
                cdc,
                &object_types,
                &cdcs,
                &mut requirement,
                builtin,
                &mut pending,
                cancelled,
            )?;
        } else {
            collect_attributes(ty, cdc, &mut pending, cancelled)?;
        }
        let pending = pending
            .into_iter()
            .map(|(attribute, declaration)| {
                checkpoint(cancelled)?;
                let expected = if declaration.type_name.is_empty() {
                    underlying.ok_or(E::UnboundEnum(declaration.name))?
                } else {
                    types
                        .resolve(declaration.type_name, declaration.type_kind)
                        .map_err(E::AttributeType)?
                };
                Ok((attribute, expected))
            })
            .collect::<Result<_, _>>()?;
        check_attribute_graph(model, &types, pending, check, cancelled)
    }

    fn select_scl_cdc<'s, 'm>(
        &'s self,
        namespace: NsdDependency<'a>,
        types: &ObjectTypes<'m>,
        type_id: &'m str,
        variant: Option<&'m str>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(&'m DataObjectType, &'s NsdCdc<'a>), NsdSclCdcError<'m, 'a>> {
        use NsdSclCdcError as E;
        for document in self.documents() {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
            if NsdDependency::from(document.namespace.manifest) == namespace {
                let ty = types
                    .objects
                    .get(type_id)
                    .ok_or(E::DataObjectType(type_id))?;
                let cdc =
                    select_cdc(&document.cdcs, ty, variant, cancelled).map_err(
                        |error| match error {
                            NsdCdcReferenceError::Cancelled => E::Cancelled,
                            error => E::Cdc(error),
                        },
                    )?;
                return Ok((ty, cdc));
            }
        }
        Err(E::Namespace(namespace))
    }

    fn check_scl_cdc<'s, 'm>(
        &'s self,
        namespace: NsdDependency<'a>,
        model: &'m TypeModel,
        type_id: &'m str,
        variant: Option<&'m str>,
        requirement: Option<impl FnMut(NsdCdcMember<'a>) -> Option<NsdPresenceRequirement>>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(&'m DataObjectType, &'s NsdCdc<'a>), NsdSclCdcError<'m, 'a>> {
        let types = index_object_types(model, cancelled)?;
        let (ty, cdc) = self.select_scl_cdc(namespace, &types, type_id, variant, cancelled)?;
        check_cdc_members(ty, cdc, &types, requirement, None, cancelled)?;
        Ok((ty, cdc))
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep explicit arguments and the existing call signature"
)]
fn collect_subobject_attributes<'m, 'a>(
    root: &'m DataObjectType,
    cdc: &NsdCdc<'a>,
    types: &ObjectTypes<'m>,
    cdcs: &NsdCdcIndex<'_, 'a>,
    requirement: &mut Option<&mut MemberPolicy<'_, 'a>>,
    builtin: Option<TreePresence<'_, 'a>>,
    pending: &mut Vec<(&'m DataAttribute, NsdCdcMember<'a>)>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdSclCdcError<'m, 'a>> {
    use NsdSclCdcError as E;
    let mut visited = BTreeSet::from([root.id.as_str()]);
    let mut objects = Vec::from([(root, cdc)]);
    while let Some((ty, cdc)) = objects.pop() {
        let start = pending.len();
        collect_attributes(ty, cdc, pending, cancelled)?;
        if ty.id != root.id
            && let Some((_, member)) = pending[start..]
                .iter()
                .find(|(_, m)| m.type_name.is_empty())
        {
            return Err(E::UnboundEnum(member.name));
        }
        let start = objects.len();
        for member in &ty.members {
            crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
            let DataObjectMember::Structured(object, _) = member else {
                continue;
            };
            let id = object.type_id.as_str();
            if visited.insert(id) {
                let nested = types.objects[id];
                let cdc = select_cdc(cdcs.candidates(&nested.cdc), nested, None, cancelled)
                    .map_err(|error| match error {
                        NsdCdcReferenceError::Cancelled => E::Cancelled,
                        error => E::Cdc(error),
                    })?;
                check_cdc_members(
                    nested,
                    cdc,
                    types,
                    requirement.as_mut(),
                    builtin.map(|caps| TreePresence {
                        root: false,
                        ..caps
                    }),
                    cancelled,
                )?;
                objects.push((nested, cdc));
            }
        }
        objects[start..].reverse();
    }
    Ok(())
}

// A catalog may distinguish FC views of one device attribute by leading
// underscores. Project only families with a declared base and an explicit FC.
fn projected_cdc_members<'s, 'a, 'm>(
    ty: &'m DataObjectType,
    cdc: &'s NsdCdc<'a>,
    checkpoint: &mut impl FnMut() -> Result<(), NsdSclCdcError<'m, 'a>>,
) -> Result<Vec<(&'a str, &'s NsdCdcMember<'a>)>, NsdSclCdcError<'m, 'a>> {
    let mut device = BTreeMap::new();
    for field in &ty.members {
        checkpoint()?;
        if let DataObjectMember::Attribute(a) = field {
            device.insert(a.name.as_str(), a.functional_constraint.as_deref());
        }
    }
    let mut bases = BTreeSet::new();
    let mut alternatives = BTreeSet::new();
    for member in &cdc.members {
        checkpoint()?;
        if member.kind == NsdCdcMemberKind::DataAttribute && member.functional_constraint.is_some()
        {
            let base = member.name.trim_start_matches('_');
            if base == member.name {
                bases.insert(base);
            } else {
                alternatives.insert(base);
            }
        }
    }
    let mut projected = Vec::new();
    let mut selected = BTreeSet::new();
    for member in &cdc.members {
        checkpoint()?;
        let base = member.name.trim_start_matches('_');
        if member.kind == NsdCdcMemberKind::DataAttribute
            && member.functional_constraint.is_some()
            && bases.contains(base)
            && alternatives.contains(base)
            && let Some(&fc) = device.get(base)
        {
            if member.functional_constraint == fc {
                if !selected.insert(base) {
                    return Err(NsdSclCdcError::AmbiguousAttributeView(base));
                }
                projected.push((base, member));
            }
        } else {
            projected.push((member.name, member));
        }
    }
    Ok(projected)
}

fn collect_attributes<'m, 'a>(
    ty: &'m DataObjectType,
    cdc: &NsdCdc<'a>,
    pending: &mut Vec<(&'m DataAttribute, NsdCdcMember<'a>)>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdSclCdcError<'m, 'a>> {
    use NsdSclCdcError as E;
    let mut declarations = BTreeMap::new();
    for (name, member) in projected_cdc_members(ty, cdc, &mut || {
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)
    })? {
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        if member.kind == NsdCdcMemberKind::DataAttribute {
            declarations.entry(name).or_insert(member);
        }
    }
    for member in &ty.members {
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        let DataObjectMember::Attribute(attribute) = member else {
            continue;
        };
        let name = attribute.name.as_str();
        let declaration = declarations[name];
        pending.push((attribute, *declaration));
    }
    Ok(())
}

fn index_object_types<'m, 'a>(
    model: &'m TypeModel,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ObjectTypes<'m>, NsdSclCdcError<'m, 'a>> {
    crate::namespace::check_cancel(cancelled).map_err(|_| NsdSclCdcError::Cancelled)?;
    let mut types = BTreeMap::new();
    for ty in &model.data_object_types {
        crate::namespace::check_cancel(cancelled).map_err(|_| NsdSclCdcError::Cancelled)?;
        if types.insert(ty.id.as_str(), ty).is_some() {
            return Err(NsdSclCdcError::DataObjectType(&ty.id));
        }
    }
    let mut structures = BTreeMap::new();
    for ty in &model.data_attribute_types {
        crate::namespace::check_cancel(cancelled).map_err(|_| NsdSclCdcError::Cancelled)?;
        structures
            .entry(ty.id.as_str())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(ty));
    }
    Ok(ObjectTypes {
        objects: types,
        structures,
    })
}

fn scaling_member<'m, 'a>(
    attribute: &'m DataAttribute,
    name: &str,
    types: &ObjectTypes<'m>,
    checkpoint: &mut impl FnMut() -> Result<(), NsdSclCdcError<'m, 'a>>,
) -> Result<Option<&'m DataAttribute>, NsdSclCdcError<'m, 'a>> {
    use NsdSclCdcError as E;
    if attribute.basic_type != "Struct" {
        return Err(E::Mismatch {
            member: &attribute.name,
            field: "bType",
            expected: "Struct",
            actual: Some(&attribute.basic_type),
        });
    }
    let id = attribute
        .type_id
        .as_deref()
        .ok_or(E::MissingStructuredType(&attribute.name))?;
    let structure = types
        .structures
        .get(id)
        .copied()
        .flatten()
        .ok_or(E::StructuredType(id))?;
    let mut found = None;
    for child in &structure.attributes {
        checkpoint()?;
        if child.name == name && found.replace(child).is_some() {
            return Err(E::StructuredMember {
                type_id: id,
                member: &child.name,
                duplicate: true,
            });
        }
    }
    Ok(found)
}

fn scaling_requirement<'m, 'a>(
    condition: &str,
    ty: &'m DataObjectType,
    declarations: &BTreeMap<(&str, NsdCdcMemberKind), &NsdCdcMember<'a>>,
    types: &ObjectTypes<'m>,
    checkpoint: &mut impl FnMut() -> Result<(), NsdSclCdcError<'m, 'a>>,
) -> Result<NsdPresenceRequirement, NsdSclCdcError<'m, 'a>> {
    use NsdSclCdcError as E;
    let mut integer = false;
    for field in &ty.members {
        checkpoint()?;
        let DataObjectMember::Attribute(field) = field else {
            continue;
        };
        let declaration = declarations[&(field.name.as_str(), NsdCdcMemberKind::DataAttribute)];
        let value = match (condition, declaration.type_name) {
            ("MFscaledAV", "AnalogueValue") => Some(field),
            ("MFscaledMagV", "Vector") => scaling_member(field, "mag", types, checkpoint)?,
            ("MFscaledAngV", "Vector") => scaling_member(field, "ang", types, checkpoint)?,
            _ => None,
        };
        if let Some(value) = value
            && let Some(i) = scaling_member(value, "i", types, checkpoint)?
        {
            if i.basic_type != "INT32" {
                return Err(E::Mismatch {
                    member: &i.name,
                    field: "bType",
                    expected: "INT32",
                    actual: Some(&i.basic_type),
                });
            }
            integer = true;
        }
    }
    Ok(if integer {
        NsdPresenceRequirement::Required
    } else {
        NsdPresenceRequirement::Forbidden
    })
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn check_cdc_members<'m, 'a>(
    ty: &'m DataObjectType,
    cdc: &NsdCdc<'a>,
    types: &ObjectTypes<'m>,
    mut requirement: Option<impl FnMut(NsdCdcMember<'a>) -> Option<NsdPresenceRequirement>>,
    builtin: Option<TreePresence<'_, 'a>>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdSclCdcError<'m, 'a>> {
    use NsdSclCdcError as E;
    let mut checkpoint = || {
        if cancelled() {
            Err(E::Cancelled)
        } else {
            Ok(())
        }
    };
    checkpoint()?;
    let mut declarations = BTreeMap::new();
    let projected = projected_cdc_members(ty, cdc, &mut checkpoint)?;
    for &(name, candidate) in &projected {
        checkpoint()?;
        if candidate.kind != NsdCdcMemberKind::ServiceParameter {
            declarations
                .entry((name, candidate.kind))
                .or_insert(candidate);
        }
    }
    let mut names = BTreeSet::new();
    let setting_value = setting_value_name(&ty.cdc);
    let mut grouped_setting = None;
    for member in &ty.members {
        checkpoint()?;
        let (name, kind) = match member {
            DataObjectMember::Attribute(attribute) => {
                (&attribute.name, NsdCdcMemberKind::DataAttribute)
            }
            DataObjectMember::Structured(object, _) => {
                (&object.name, NsdCdcMemberKind::SubDataObject)
            }
        };
        if !names.insert(name.as_str()) {
            return Err(E::DuplicateMember(name));
        }
        let declared = declarations
            .get(&(name.as_str(), kind))
            .ok_or(E::UnknownMember(name))?;
        let (field, expected, actual) = match member {
            DataObjectMember::Attribute(attribute) => {
                let fc = attribute.functional_constraint.as_deref();
                if setting_value == Some(name.as_str()) {
                    grouped_setting = match fc {
                        Some("SG" | "SE") => Some(true),
                        Some("SP") => Some(false),
                        _ => None,
                    };
                }
                ("FC", declared.functional_constraint, fc)
            }
            DataObjectMember::Structured(object, _) => {
                let nested = types
                    .objects
                    .get(object.type_id.as_str())
                    .ok_or(E::DataObjectType(&object.type_id))?;
                ("CDC", Some(declared.type_name), Some(nested.cdc.as_str()))
            }
        };
        if let Some(expected) = expected
            && Some(expected) != actual
        {
            return Err(E::Mismatch {
                member: name,
                field,
                expected,
                actual,
            });
        }
    }
    if requirement.is_some() || builtin.is_some() {
        let mut groups = ActiveGroups::default();
        if builtin.is_some() {
            for &(name, member) in &projected {
                checkpoint()?;
                if member.kind != NsdCdcMemberKind::ServiceParameter {
                    groups.observe(member.presence, member.presence_args, names.contains(name));
                }
            }
        }
        let mut scaling = BTreeMap::new();
        for &(name, &member) in &projected {
            checkpoint()?;
            let Some(condition) = member
                .presence
                .filter(|_| member.kind != NsdCdcMemberKind::ServiceParameter)
            else {
                continue;
            };
            let observation = NsdPresenceObservation {
                requirement: match builtin {
                    Some(caps) if matches!(condition, "MFsg" | "MFnsg") => {
                        if member.presence_args.is_some() {
                            None
                        } else if let Some(grouped) = grouped_setting {
                            super::service_fact_requirement(condition, None, |fact| {
                                Some(match fact {
                                    super::NsdServiceFact::GroupedSetting => grouped,
                                    super::NsdServiceFact::UngroupedSetting => !grouped,
                                    _ => return None,
                                })
                            })
                        } else {
                            (caps.service)(caps.root, NsdCdcServiceMember::Object(cdc.name, member))
                        }
                    }
                    Some(_)
                        if matches!(condition, "MFscaledAV" | "MFscaledMagV" | "MFscaledAngV") =>
                    {
                        if member.presence_args.is_some() {
                            None
                        } else {
                            let rule = match scaling.entry(condition) {
                                alloc::collections::btree_map::Entry::Occupied(entry) => {
                                    *entry.get()
                                }
                                alloc::collections::btree_map::Entry::Vacant(entry) => *entry
                                    .insert(scaling_requirement(
                                        condition,
                                        ty,
                                        &declarations,
                                        types,
                                        &mut checkpoint,
                                    )?),
                            };
                            Some(rule)
                        }
                    }
                    Some(caps) => groups.member_requirement(
                        condition,
                        name,
                        member.presence_args,
                        |s| {
                            declarations.contains_key(&(s, NsdCdcMemberKind::DataAttribute))
                                || declarations.contains_key(&(s, NsdCdcMemberKind::SubDataObject))
                        },
                        &names,
                        caps.capabilities,
                        || (caps.service)(caps.root, NsdCdcServiceMember::Object(cdc.name, member)),
                    ),
                    None => requirement.as_mut().and_then(|rule| rule(member)),
                }
                .ok_or(E::UnsupportedPresence {
                    member: member.name,
                    condition,
                })?,
                present: names.contains(name),
            };
            if !observation.is_satisfied() {
                return Err(E::PresenceViolation {
                    member: member.name,
                    condition,
                    observation,
                });
            }
        }
    }
    checkpoint()
}

#[allow(
    clippy::too_many_lines,
    reason = "One traversal shares work and cancellation across attribute kinds"
)]
fn check_attribute_graph<'s, 'm, 'a>(
    model: &'m TypeModel,
    types: &NsdAttributeTypeIndex<'s, 'a>,
    mut pending: Vec<(&'m DataAttribute, &'s NsdAttributeType<'a>)>,
    mut check: AttributeCheck<'_, 'a>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdSclCdcError<'m, 'a>> {
    use NsdSclCdcError as E;
    let include_structures = !matches!(check, AttributeCheck::Enums);
    let checkpoint = |cancelled: &mut dyn FnMut() -> bool| {
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)
    };
    let mut structures = BTreeMap::new();
    if include_structures {
        for ty in &model.data_attribute_types {
            checkpoint(cancelled)?;
            if structures.insert(ty.id.as_str(), ty).is_some() {
                return Err(E::StructuredType(&ty.id));
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut enum_labels = BTreeMap::new();
    pending.reverse();
    while let Some((attribute, expected)) = pending.pop() {
        checkpoint(cancelled)?;
        let name = attribute.name.as_str();
        let (basic_type, missing) = match &expected.kind {
            NsdAttributeTypeKind::Enumerated(_) => ("Enum", E::MissingEnumType(name)),
            NsdAttributeTypeKind::Constructed(_) if include_structures => {
                ("Struct", E::MissingStructuredType(name))
            }
            NsdAttributeTypeKind::Basic => {
                if let Some(policy) = check.policy()
                    && let Some(mapping) = &mut policy.basic_types
                {
                    check_basic_type(attribute, expected.name, *mapping)?;
                }
                continue;
            }
            NsdAttributeTypeKind::Constructed(_) => continue,
        };
        check_btype(attribute, basic_type)?;
        let id = attribute.type_id.as_deref().ok_or(missing)?;
        if matches!(check, AttributeCheck::Builtin(_))
            && let NsdAttributeTypeKind::Enumerated(literals) = &expected.kind
            && !attribute.initial_values.is_empty()
        {
            use alloc::collections::btree_map::Entry;
            let labels = match enum_labels.entry(expected.name) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let mut labels = BTreeSet::new();
                    for literal in literals {
                        checkpoint(cancelled)?;
                        labels.insert(literal.name);
                    }
                    entry.insert(labels)
                }
            };
            let mut groups = BTreeSet::new();
            for initial in &attribute.initial_values {
                checkpoint(cancelled)?;
                if !groups.insert(initial.setting_group) {
                    return Err(E::Enumeration {
                        member: name,
                        error: NsdSclEnumError::DuplicateInitialGroup(initial.setting_group),
                    });
                }
                let lexical = crate::lexical::normalize_value("Enum", &initial.lexical);
                if !labels.contains(lexical) {
                    return Err(E::Enumeration {
                        member: name,
                        error: NsdSclEnumError::InitialValue(&initial.lexical),
                    });
                }
            }
        }
        if !seen.insert((id, expected.name)) {
            continue;
        }
        match &expected.kind {
            NsdAttributeTypeKind::Enumerated(literals) => {
                check_enum_literals(model, id, literals, &mut || {
                    crate::namespace::check_cancel(cancelled)
                        .map_err(|_| NsdSclEnumError::Cancelled)
                })
                .map_err(|error| match error {
                    NsdSclEnumError::Cancelled => E::Cancelled,
                    error => E::Enumeration {
                        member: name,
                        error,
                    },
                })?;
            }
            NsdAttributeTypeKind::Constructed(members) => {
                let ty = structures.get(id).ok_or(E::StructuredType(id))?;
                let mut declarations = BTreeMap::new();
                for candidate in members {
                    checkpoint(cancelled)?;
                    declarations.entry(candidate.name).or_insert(candidate);
                }
                let mut names = BTreeSet::new();
                let start = pending.len();
                for child in &ty.attributes {
                    checkpoint(cancelled)?;
                    let member = child.name.as_str();
                    if !names.insert(member) {
                        return Err(E::StructuredMember {
                            type_id: id,
                            member,
                            duplicate: true,
                        });
                    }
                    let declared = declarations.get(member).ok_or(E::StructuredMember {
                        type_id: id,
                        member,
                        duplicate: false,
                    })?;
                    let child_type = types
                        .resolve(declared.type_name, declared.type_kind)
                        .map_err(E::AttributeType)?;
                    pending.push((child, child_type));
                }
                pending[start..].reverse();
                if let AttributeCheck::Builtin(caps) = check {
                    let mut groups = ActiveGroups::default();
                    for member in members {
                        checkpoint(cancelled)?;
                        groups.observe(
                            member.presence,
                            member.presence_args,
                            names.contains(member.name),
                        );
                    }
                    check_subattribute_presence(
                        id,
                        expected.name,
                        members,
                        &names,
                        &mut |_, member| {
                            groups.member_requirement(
                                member.presence?,
                                member.name,
                                member.presence_args,
                                |s| declarations.contains_key(s),
                                &names,
                                caps.capabilities,
                                || {
                                    (caps.service)(
                                        false,
                                        NsdCdcServiceMember::Subattribute(expected.name, member),
                                    )
                                },
                            )
                        },
                        cancelled,
                    )?;
                }
                if let Some(policy) = check.policy()
                    && let Some(requirement) = &mut policy.subattribute_presence
                {
                    check_subattribute_presence(
                        id,
                        expected.name,
                        members,
                        &names,
                        *requirement,
                        cancelled,
                    )?;
                }
            }
            NsdAttributeTypeKind::Basic => {}
        }
    }
    checkpoint(cancelled)
}

fn check_basic_type<'m, 'a>(
    attribute: &'m DataAttribute,
    nsd_type: &'a str,
    mapping: &mut dyn FnMut(&'a str) -> Option<&'a str>,
) -> Result<(), NsdSclCdcError<'m, 'a>> {
    let expected = mapping(nsd_type)
        .filter(|value| {
            !matches!(*value, "Enum" | "Struct")
                && crate::information_model::IEC_61850_6_2009_BASIC_TYPES.contains(value)
        })
        .ok_or(NsdSclCdcError::UnmappedBasicType {
            member: &attribute.name,
            nsd_type,
        })?;
    check_btype(attribute, expected)
}

fn check_btype<'m, 'a>(
    attribute: &'m DataAttribute,
    expected: &'a str,
) -> Result<(), NsdSclCdcError<'m, 'a>> {
    if attribute.basic_type == expected {
        return Ok(());
    }
    Err(NsdSclCdcError::Mismatch {
        member: &attribute.name,
        field: "bType",
        expected,
        actual: Some(&attribute.basic_type),
    })
}

fn check_subattribute_presence<'m, 'a>(
    type_id: &'m str,
    nsd_type: &'a str,
    members: &[NsdSubAttribute<'a>],
    names: &BTreeSet<&str>,
    requirement: &mut SubattributePolicy<'_, 'a>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), NsdSclCdcError<'m, 'a>> {
    use NsdSclCdcError as E;
    for member in members {
        crate::namespace::check_cancel(cancelled).map_err(|_| E::Cancelled)?;
        let Some(condition) = member.presence else {
            continue;
        };
        let observation = requirement(nsd_type, member).map(|requirement| NsdPresenceObservation {
            requirement,
            present: names.contains(member.name),
        });
        if !observation.is_some_and(NsdPresenceObservation::is_satisfied) {
            return Err(E::SubattributePresence {
                type_id,
                member: member.name,
                condition,
                observation,
            });
        }
    }
    Ok(())
}

pub(super) fn setting_value_name(cdc: &str) -> Option<&'static str> {
    match cdc {
        "ASG" => Some("setMag"),
        "ING" | "SPG" | "ENG" | "VSG" => Some("setVal"),
        "ORG" => Some("setSrcRef"),
        "TSG" => Some("setCal"),
        _ => None,
    }
}

fn select_cdc<'c, 'm, 'a: 'c>(
    cdcs: impl IntoIterator<Item = &'c NsdCdc<'a>>,
    ty: &'m DataObjectType,
    variant: Option<&'m str>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<&'c NsdCdc<'a>, NsdCdcReferenceError<'m>> {
    let name = ty.cdc.as_str();
    let setting = setting_value_name(name).and_then(|value| {
        ty.members.iter().find_map(|member| match member {
            DataObjectMember::Attribute(a) if a.name == value => a
                .functional_constraint
                .as_deref()
                .filter(|fc| matches!(*fc, "SP" | "SG" | "SE"))
                .map(|fc| (value, fc)),
            _ => None,
        })
    });
    let mut selected = None;
    let mut multiple = false;
    let mut matching = None;
    let mut multiple_matching = false;
    for cdc in cdcs {
        if cancelled() {
            return Err(NsdCdcReferenceError::Cancelled);
        }
        if cdc.name != name || variant.is_some_and(|v| cdc.variant != Some(v)) {
            continue;
        }
        multiple |= selected.replace(cdc).is_some();
        if let (None, Some((value, fc))) = (variant, setting) {
            for member in &cdc.members {
                if cancelled() {
                    return Err(NsdCdcReferenceError::Cancelled);
                }
                if member.kind == NsdCdcMemberKind::DataAttribute
                    && member.name == value
                    && member.functional_constraint == Some(fc)
                {
                    multiple_matching |= matching.replace(cdc).is_some();
                    break;
                }
            }
        }
    }
    if multiple {
        return matching
            .filter(|_| !multiple_matching)
            .ok_or(NsdCdcReferenceError::Ambiguous(name));
    }
    selected.ok_or(NsdCdcReferenceError::Missing { name, variant })
}
