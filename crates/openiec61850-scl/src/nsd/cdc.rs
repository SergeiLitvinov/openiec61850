//! Direct common data class declarations from an admitted NSD.
use super::{ImportedNsd, NSD_NAMESPACE, NsdCatalogError, required_token, token};
use crate::namespace::{ExpandedAttribute, NamespaceEvent, NamespaceReader};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

/// A common data class declaration and its direct members in source order.
#[derive(Debug, Eq, PartialEq)]
pub struct NsdCdc<'a> {
    /// Common data class name.
    pub name: &'a str,
    /// Explicit variant, if declared.
    pub variant: Option<&'a str>,
    /// Whether an enumerated member may take its type from the LN data object.
    pub enum_parameterized: bool,
    /// Direct members of this declaration.
    pub members: Vec<NsdCdcMember<'a>>,
}

/// Role of a member within a common data class.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NsdCdcMemberKind {
    /// Data attribute.
    DataAttribute,
    /// Nested data object.
    SubDataObject,
    /// Parameter for a control service.
    ServiceParameter,
}

/// Selected fields of a CDC member as declared in NSD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NsdCdcMember<'a> {
    /// Member role.
    pub kind: NsdCdcMemberKind,
    /// Member name.
    pub name: &'a str,
    /// Declared type reference, empty for an unnamed enumerated parameter.
    pub type_name: &'a str,
    /// Explicit type category, if supplied.
    pub type_kind: Option<&'a str>,
    /// Explicit functional constraint, if supplied.
    pub functional_constraint: Option<&'a str>,
    /// Explicit presence condition, if supplied.
    pub presence: Option<&'a str>,
    /// Original presence-condition arguments, if supplied.
    pub presence_args: Option<&'a str>,
}

/// Failure to bind a CDC reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NsdCdcReferenceError<'a> {
    /// The caller cancelled reference validation.
    Cancelled,
    /// The selected catalogs declare the same name and variant more than once.
    Duplicate {
        /// Repeated CDC name.
        name: &'a str,
        /// Repeated variant.
        variant: Option<&'a str>,
    },
    /// The name or explicitly selected variant is absent.
    Missing {
        /// Referenced CDC name.
        name: &'a str,
        /// Explicitly requested variant.
        variant: Option<&'a str>,
    },
    /// An unqualified reference matches multiple declarations.
    Ambiguous(&'a str),
    /// A CDC member has an unresolved subobject reference.
    Subobject(Box<NsdCdcSubobjectError<'a>>),
    /// A subobject chain revisits an active CDC declaration.
    Cycle {
        /// Name of the revisited CDC.
        name: &'a str,
        /// Variant of the revisited CDC.
        variant: Option<&'a str>,
    },
}

/// Context of an unresolved CDC subobject reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NsdCdcSubobjectError<'a> {
    /// Declaring CDC.
    pub owner: &'a str,
    /// Declaring CDC variant.
    pub variant: Option<&'a str>,
    /// Member carrying the reference.
    pub member: &'a str,
    /// Referenced CDC name.
    pub target: &'a str,
    /// True when the target matches multiple variants, false when absent.
    pub ambiguous: bool,
}

impl core::fmt::Display for NsdCdcReferenceError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("NSD CDC reference validation cancelled"),
            Self::Duplicate { name, variant } => {
                write!(f, "duplicate NSD CDC {name} variant {variant:?}")
            }
            Self::Missing { name, variant } => {
                write!(f, "missing NSD CDC {name} variant {variant:?}")
            }
            Self::Ambiguous(name) => write!(f, "ambiguous NSD CDC {name}; select a variant"),
            Self::Subobject(error) => {
                let reason = if error.ambiguous {
                    "ambiguous"
                } else {
                    "missing"
                };
                write!(
                    f,
                    "NSD CDC {} variant {:?}, subobject {}: {reason} CDC {}",
                    error.owner, error.variant, error.member, error.target
                )
            }
            Self::Cycle { name, variant } => {
                write!(f, "cyclic NSD CDC reference to {name} variant {variant:?}")
            }
        }
    }
}

impl core::error::Error for NsdCdcReferenceError<'_> {}

/// CDC declarations from explicitly selected catalogs, indexed by name and variant.
#[derive(Debug)]
pub struct NsdCdcIndex<'s, 'a> {
    by_name: BTreeMap<&'a str, BTreeMap<Option<&'a str>, &'s NsdCdc<'a>>>,
}

impl<'s, 'a> NsdCdcIndex<'s, 'a> {
    /// Build an index without choosing between duplicate declarations.
    ///
    /// # Errors
    /// Two declarations share the same name and variant.
    pub fn new(
        cdcs: impl IntoIterator<Item = &'s NsdCdc<'a>>,
    ) -> Result<Self, NsdCdcReferenceError<'a>> {
        Self::new_cancellable(cdcs, &mut || false)
    }

    pub(super) fn new_cancellable(
        cdcs: impl IntoIterator<Item = &'s NsdCdc<'a>>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, NsdCdcReferenceError<'a>> {
        let mut by_name = BTreeMap::<_, BTreeMap<_, _>>::new();
        for cdc in cdcs {
            if cancelled() {
                return Err(NsdCdcReferenceError::Cancelled);
            }
            if by_name
                .entry(cdc.name)
                .or_default()
                .insert(cdc.variant, cdc)
                .is_some()
            {
                return Err(NsdCdcReferenceError::Duplicate {
                    name: cdc.name,
                    variant: cdc.variant,
                });
            }
        }
        Ok(Self { by_name })
    }

    pub(super) fn candidates(&self, name: &str) -> impl Iterator<Item = &'s NsdCdc<'a>> {
        self.by_name
            .get(name)
            .into_iter()
            .flat_map(|variants| variants.values().copied())
    }

    /// Resolve the type name of a logical-node data object or CDC subobject.
    /// An explicit variant matches exactly. Without one, a single declaration is required.
    ///
    /// # Errors
    /// Missing declaration or multiple candidates for an unqualified name.
    pub fn resolve<'r>(
        &self,
        name: &'r str,
        variant: Option<&'r str>,
    ) -> Result<&'s NsdCdc<'a>, NsdCdcReferenceError<'r>> {
        use NsdCdcReferenceError as E;
        let missing = || E::Missing { name, variant };
        let variants = self.by_name.get(name).ok_or_else(missing)?;
        if let Some(variant) = variant {
            return variants.get(&Some(variant)).copied().ok_or_else(missing);
        }
        if variants.len() > 1 {
            return Err(E::Ambiguous(name));
        }
        variants.values().next().copied().ok_or_else(missing)
    }

    /// Validate subobject references across all indexed declarations. Subobject
    /// references are resolved by name, with multiple candidates reported as ambiguous.
    ///
    /// # Errors
    /// A referenced CDC is missing, ambiguous or part of a cycle.
    pub fn validate_subobjects(&self) -> Result<(), NsdCdcReferenceError<'a>> {
        self.validate_subobjects_cancellable(&mut || false)
    }

    pub(super) fn validate_subobjects_cancellable(
        &self,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdCdcReferenceError<'a>> {
        self.validate_subobject_variants(&BTreeSet::new(), cancelled)
    }

    pub(super) fn validate_subobject_variants(
        &self,
        deferred: &BTreeSet<&str>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdCdcReferenceError<'a>> {
        let mut active = BTreeSet::new();
        let mut completed = BTreeSet::new();
        let mut stack = Vec::new();
        for root in self.by_name.values().flat_map(BTreeMap::values) {
            let frame =
                |node: &'s NsdCdc<'a>| ((node.name, node.variant), node.members.iter(), None);
            stack.push(frame(root));
            active.insert((root.name, root.variant));
            while let Some((identity, mut members, mut targets)) = stack.pop() {
                if cancelled() {
                    return Err(NsdCdcReferenceError::Cancelled);
                }
                if completed.contains(&identity) {
                    active.remove(&identity);
                    continue;
                }
                if let Some(target) = targets.as_mut().and_then(Iterator::next) {
                    let target: &&NsdCdc<'a> = target;
                    stack.push((identity, members, targets));
                    let next = (target.name, target.variant);
                    if !completed.contains(&next) {
                        if !active.insert(next) {
                            return Err(NsdCdcReferenceError::Cycle {
                                name: next.0,
                                variant: next.1,
                            });
                        }
                        stack.push(frame(target));
                    }
                    continue;
                }
                let Some(member) = members.next() else {
                    active.remove(&identity);
                    completed.insert(identity);
                    continue;
                };
                let mut next = None;
                if member.kind == NsdCdcMemberKind::SubDataObject {
                    let variants = self.by_name.get(member.type_name);
                    let ambiguous = variants.is_some_and(|v| v.len() > 1);
                    if variants.is_none() || (ambiguous && !deferred.contains(member.type_name)) {
                        return Err(NsdCdcReferenceError::Subobject(Box::new(
                            NsdCdcSubobjectError {
                                owner: identity.0,
                                variant: identity.1,
                                member: member.name,
                                target: member.type_name,
                                ambiguous,
                            },
                        )));
                    }
                    next = variants.map(BTreeMap::values);
                }
                stack.push((identity, members, next));
            }
        }
        Ok(())
    }
}

impl<'a> ImportedNsd<'a> {
    /// Extract CDC declarations and direct members in source order. Both quotas
    /// count entries across the whole document. Variants are separate declarations.
    ///
    /// # Errors
    /// XML, quota, duplicate CDC identity or malformed selected attributes.
    pub fn cdc_catalog(
        &self,
        max_cdcs: usize,
        max_members: usize,
    ) -> Result<Vec<NsdCdc<'a>>, NsdCatalogError> {
        self.cdc_catalog_cancellable(max_cdcs, max_members, &mut || false)
    }

    /// Extract the declarations with cooperative cancellation.
    ///
    /// # Errors
    /// The same errors as [Self::cdc_catalog], plus cancellation.
    pub fn cdc_catalog_cancellable(
        &self,
        max_cdcs: usize,
        max_members: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdCdc<'a>>, NsdCatalogError> {
        let declarations = self.scan_cdcs(max_cdcs, max_members, cancelled)?;
        crate::namespace::check_cancel(cancelled).map_err(NsdCatalogError::Xml)?;
        Ok(declarations)
    }

    fn scan_cdcs(
        &self,
        max_cdcs: usize,
        mut remaining_members: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdCdc<'a>>, NsdCatalogError> {
        use NsdCatalogError as E;
        let mut reader = NamespaceReader::with_limits(self.bytes, self.limits).map_err(E::Xml)?;
        let mut depth = 0;
        let mut in_section = false;
        let mut in_cdc = false;
        let mut seen = BTreeSet::new();
        let mut catalog = Vec::<NsdCdc<'a>>::new();
        while let Some(event) = reader.next_event_cancellable(cancelled).map_err(E::Xml)? {
            let opens = matches!(event, NamespaceEvent::StartElement { .. });
            match event {
                NamespaceEvent::StartElement { name, attributes }
                | NamespaceEvent::EmptyElement { name, attributes } => {
                    if name.namespace_uri == Some(NSD_NAMESPACE) {
                        match (depth, name.local_name) {
                            (1, "CDCs") => in_section = opens,
                            (2, "CDC") if in_section => {
                                if catalog.len() == max_cdcs {
                                    return Err(E::CdcLimit);
                                }
                                let name = required_token(&attributes, "name")?;
                                let variant = token(&attributes, "variant")?;
                                if !seen.insert((name, variant)) {
                                    return Err(E::DuplicateCdc);
                                }
                                catalog.push(NsdCdc {
                                    name,
                                    variant,
                                    enum_parameterized: match token(
                                        &attributes,
                                        "enumParameterized",
                                    )? {
                                        None | Some("false" | "0") => false,
                                        Some("true" | "1") => true,
                                        _ => return Err(E::InvalidAttribute("enumParameterized")),
                                    },
                                    members: Vec::new(),
                                });
                                in_cdc = opens;
                            }
                            (3, local) if in_cdc => {
                                if let (Some(member), Some(cdc)) =
                                    (member_kind(local), catalog.last_mut())
                                {
                                    remaining_members = remaining_members
                                        .checked_sub(1)
                                        .ok_or(E::CdcMemberLimit)?;
                                    cdc.members.push(cdc_member(
                                        member,
                                        &attributes,
                                        cdc.enum_parameterized,
                                    )?);
                                }
                            }
                            _ => {}
                        }
                    }
                    depth += usize::from(opens);
                }
                NamespaceEvent::EndElement { .. } => {
                    depth -= 1;
                    if depth == 2 {
                        in_cdc = false;
                    }
                    if depth == 1 {
                        in_section = false;
                    }
                }
                _ => {}
            }
        }
        Ok(catalog)
    }
}

fn member_kind(name: &str) -> Option<NsdCdcMemberKind> {
    match name {
        "DataAttribute" => Some(NsdCdcMemberKind::DataAttribute),
        "SubDataObject" => Some(NsdCdcMemberKind::SubDataObject),
        "ServiceParameter" => Some(NsdCdcMemberKind::ServiceParameter),
        _ => None,
    }
}

fn cdc_member<'a>(
    kind: NsdCdcMemberKind,
    attributes: &[ExpandedAttribute<'a>],
    enum_parameterized: bool,
) -> Result<NsdCdcMember<'a>, NsdCatalogError> {
    let type_kind = token(attributes, "typeKind")?;
    Ok(NsdCdcMember {
        kind,
        name: required_token(attributes, "name")?,
        type_name: match token(attributes, "type")? {
            Some(name) => name,
            None if enum_parameterized
                && kind == NsdCdcMemberKind::DataAttribute
                && type_kind == Some("ENUMERATED") =>
            {
                ""
            }
            None => return Err(NsdCatalogError::InvalidAttribute("type")),
        },
        type_kind,
        functional_constraint: token(attributes, "fc")?,
        presence: token(attributes, "presCond")?,
        presence_args: super::presence_args(attributes, "presCond", "presCondArgs")?,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Box, NsdCdc, NsdCdcIndex, NsdCdcMember, NsdCdcMemberKind, NsdCdcReferenceError as E,
        NsdCdcSubobjectError,
    };

    fn declaration(name: &'static str, targets: &[&'static str]) -> NsdCdc<'static> {
        NsdCdc {
            name,
            variant: None,
            enum_parameterized: false,
            members: targets
                .iter()
                .map(|&type_name| NsdCdcMember {
                    kind: NsdCdcMemberKind::SubDataObject,
                    name: type_name,
                    type_name,
                    type_kind: None,
                    functional_constraint: None,
                    presence: None,
                    presence_args: None,
                })
                .collect(),
        }
    }

    #[test]
    fn deferred_variants_check_even_the_last_branch() {
        let root = declaration("A", &["ING"]);
        let plain = declaration("ING", &[]);
        for target in ["A", "absent"] {
            let mut alternate = declaration("ING", &[target]);
            alternate.variant = Some("group");
            let index = NsdCdcIndex::new([&root, &plain, &alternate]).unwrap();
            let result = index.validate_subobject_variants(&["ING"].into(), &mut || false);
            match target {
                "A" => assert_eq!(
                    result,
                    Err(E::Cycle {
                        name: "A",
                        variant: None
                    })
                ),
                _ => assert!(
                    matches!(result, Err(E::Subobject(e)) if e.target == "absent" && e.variant == Some("group"))
                ),
            }
        }
    }

    #[test]
    fn validates_shared_subobjects_and_rejects_cycles_and_ambiguous_targets() {
        let mut catalog = [
            declaration("A", &["B", "C"]),
            declaration("B", &["C"]),
            declaration("C", &[]),
        ];
        assert_eq!(
            NsdCdcIndex::new(&catalog).unwrap().validate_subobjects(),
            Ok(())
        );
        let mut variant = declaration("C", &[]);
        variant.variant = Some("alternate");
        assert_eq!(
            NsdCdcIndex::new(catalog.iter().chain([&variant]))
                .unwrap()
                .validate_subobjects(),
            Err(E::Subobject(Box::new(NsdCdcSubobjectError {
                owner: "B",
                variant: None,
                member: "C",
                target: "C",
                ambiguous: true,
            })))
        );
        for target in ["A", "C"] {
            catalog[2] = declaration("C", &[target]);
            assert_eq!(
                NsdCdcIndex::new(&catalog).unwrap().validate_subobjects(),
                Err(E::Cycle {
                    name: target,
                    variant: None
                })
            );
        }
        catalog[2] = declaration("C", &["Missing"]);
        catalog[2].variant = Some("configured");
        catalog[2].members[0].name = "state";
        assert_eq!(
            NsdCdcIndex::new(&catalog).unwrap().validate_subobjects(),
            Err(E::Subobject(Box::new(NsdCdcSubobjectError {
                owner: "C",
                variant: Some("configured"),
                member: "state",
                target: "Missing",
                ambiguous: false,
            })))
        );
    }
}
