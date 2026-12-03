//! Attribute type declarations from an admitted NSD.
use super::{
    ImportedNsd, NSD_NAMESPACE, NsdCatalogError, NsdCdc, NsdCdcMemberKind, required_token, token,
};
use crate::namespace::{NamespaceEvent, NamespaceReader};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

/// A named NSD attribute type.
#[derive(Debug, Eq, PartialEq)]
pub struct NsdAttributeType<'a> {
    /// Name used by attribute type references.
    pub name: &'a str,
    /// Type category and its direct declarations.
    pub kind: NsdAttributeTypeKind<'a>,
}

/// Category of a named NSD attribute type.
#[derive(Debug, Eq, PartialEq)]
pub enum NsdAttributeTypeKind<'a> {
    /// Basic type.
    Basic,
    /// Enumeration literals in declaration order.
    Enumerated(Vec<NsdLiteral<'a>>),
    /// Subattributes in declaration order.
    Constructed(Vec<NsdSubAttribute<'a>>),
}

/// One named enumeration literal.
#[derive(Debug, Eq, PartialEq)]
pub struct NsdLiteral<'a> {
    /// Literal name.
    pub name: &'a str,
    /// Signed numerical value.
    pub value: i64,
}

/// One direct member of a constructed attribute type.
#[derive(Debug, Eq, PartialEq)]
pub struct NsdSubAttribute<'a> {
    /// Member name.
    pub name: &'a str,
    /// Referenced type name.
    pub type_name: &'a str,
    /// Explicit type category, if present.
    pub type_kind: Option<&'a str>,
    /// Explicit presence condition, if present.
    pub presence: Option<&'a str>,
    /// Original parameters for the nested presence condition.
    pub presence_args: Option<&'a str>,
}

/// Failure to bind an attribute type reference to a selected catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NsdTypeReferenceError<'a> {
    /// The caller cancelled reference validation.
    Cancelled,
    /// Multiple declarations have the same name.
    DuplicateType(&'a str),
    /// The selected catalog has no declaration for the referenced name.
    MissingType(&'a str),
    /// The reference uses an unsupported explicit category.
    UnknownCategory(&'a str),
    /// The named declaration belongs to a different category.
    CategoryMismatch(&'a str),
    /// A constructed type refers back to itself through its members.
    Cycle(&'a str),
    /// A member's type reference failed to resolve.
    Member(Box<NsdTypeMemberError<'a>>),
}

/// Declaration that owns an NSD attribute type reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NsdTypeMemberOwner<'a> {
    /// A CDC attribute or service parameter.
    Cdc {
        /// Declaring CDC name.
        name: &'a str,
        /// Declaring CDC variant, if present.
        variant: Option<&'a str>,
    },
    /// A constructed attribute type's subattribute.
    Constructed(&'a str),
}

/// Context and cause of an unresolved attribute type reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NsdTypeMemberError<'a> {
    /// The declaration containing the member.
    pub owner: NsdTypeMemberOwner<'a>,
    /// The member carrying the reference.
    pub member: &'a str,
    /// The requested type name.
    pub target: &'a str,
    /// The underlying lookup error.
    pub cause: NsdTypeReferenceError<'a>,
}

impl core::fmt::Display for NsdTypeReferenceError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("NSD attribute type validation cancelled"),
            Self::DuplicateType(name) => write!(f, "duplicate NSD attribute type {name}"),
            Self::MissingType(name) => write!(f, "missing NSD attribute type {name}"),
            Self::UnknownCategory(kind) => write!(f, "unknown NSD attribute type category {kind}"),
            Self::CategoryMismatch(name) => {
                write!(f, "NSD attribute type category mismatch for {name}")
            }
            Self::Cycle(name) => write!(f, "cyclic NSD attribute type reference to {name}"),
            Self::Member(error) => write!(
                f,
                "NSD {:?}, member {} references {}: {}",
                error.owner, error.member, error.target, error.cause
            ),
        }
    }
}

impl core::error::Error for NsdTypeReferenceError<'_> {}

/// Name index over an explicitly selected set of attribute type declarations.
#[derive(Debug)]
pub struct NsdAttributeTypeIndex<'s, 'a> {
    by_name: BTreeMap<&'a str, &'s NsdAttributeType<'a>>,
}

impl<'s, 'a> NsdAttributeTypeIndex<'s, 'a> {
    /// Build an index without choosing between duplicate names.
    ///
    /// # Errors
    /// Two declarations share a name.
    pub fn new(
        types: impl IntoIterator<Item = &'s NsdAttributeType<'a>>,
    ) -> Result<Self, NsdTypeReferenceError<'a>> {
        Self::new_cancellable(types, &mut || false)
    }

    pub(super) fn new_cancellable(
        types: impl IntoIterator<Item = &'s NsdAttributeType<'a>>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, NsdTypeReferenceError<'a>> {
        let mut by_name = BTreeMap::new();
        for ty in types {
            if cancelled() {
                return Err(NsdTypeReferenceError::Cancelled);
            }
            if by_name.insert(ty.name, ty).is_some() {
                return Err(NsdTypeReferenceError::DuplicateType(ty.name));
            }
        }
        Ok(Self { by_name })
    }

    /// Resolve a reference against the index. An omitted category denotes a basic type.
    ///
    /// # Errors
    /// Unknown category, missing type or incompatible declaration.
    pub fn resolve<'r>(
        &self,
        name: &'r str,
        category: Option<&'r str>,
    ) -> Result<&'s NsdAttributeType<'a>, NsdTypeReferenceError<'r>> {
        use NsdTypeReferenceError as E;
        let category = match category {
            None => "BASIC",
            Some(category @ ("BASIC" | "ENUMERATED" | "CONSTRUCTED")) => category,
            Some(category) => return Err(E::UnknownCategory(category)),
        };
        let ty = self
            .by_name
            .get(name)
            .copied()
            .ok_or(E::MissingType(name))?;
        if !matches!(
            (category, &ty.kind),
            ("BASIC", NsdAttributeTypeKind::Basic)
                | ("ENUMERATED", NsdAttributeTypeKind::Enumerated(_))
                | ("CONSTRUCTED", NsdAttributeTypeKind::Constructed(_))
        ) {
            return Err(E::CategoryMismatch(name));
        }
        Ok(ty)
    }

    /// Check type references from CDC attributes, service parameters and constructed
    /// subattributes. Subobjects reference CDC declarations and are outside this index.
    ///
    /// # Errors
    /// A selected attribute type reference cannot be resolved or creates a cycle.
    pub fn validate_references(
        &self,
        cdcs: &[NsdCdc<'a>],
    ) -> Result<(), NsdTypeReferenceError<'a>> {
        self.validate_references_cancellable(cdcs, &mut || false)
    }

    pub(super) fn validate_references_cancellable(
        &self,
        cdcs: &[NsdCdc<'a>],
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdTypeReferenceError<'a>> {
        for cdc in cdcs {
            for member in &cdc.members {
                if cancelled() {
                    return Err(NsdTypeReferenceError::Cancelled);
                }
                if cdc.enum_parameterized
                    && member.type_name.is_empty()
                    && member.kind == NsdCdcMemberKind::DataAttribute
                    && member.type_kind == Some("ENUMERATED")
                {
                    continue;
                }
                if member.kind != NsdCdcMemberKind::SubDataObject {
                    self.resolve_member(
                        NsdTypeMemberOwner::Cdc {
                            name: cdc.name,
                            variant: cdc.variant,
                        },
                        member.name,
                        member.type_name,
                        member.type_kind,
                    )?;
                }
            }
        }
        let mut completed = BTreeSet::new();
        let mut active = BTreeSet::new();
        let mut stack = Vec::new();
        for root in self.by_name.values() {
            if cancelled() {
                return Err(NsdTypeReferenceError::Cancelled);
            }
            let NsdAttributeTypeKind::Constructed(members) = &root.kind else {
                continue;
            };
            if completed.contains(root.name) {
                continue;
            }
            active.insert(root.name);
            stack.push((root.name, members.iter()));
            while let Some((name, mut members)) = stack.pop() {
                if cancelled() {
                    return Err(NsdTypeReferenceError::Cancelled);
                }
                let Some(member) = members.next() else {
                    active.remove(name);
                    completed.insert(name);
                    continue;
                };
                stack.push((name, members));
                let target = self.resolve_member(
                    NsdTypeMemberOwner::Constructed(name),
                    member.name,
                    member.type_name,
                    member.type_kind,
                )?;
                if let NsdAttributeTypeKind::Constructed(children) = &target.kind
                    && !completed.contains(target.name)
                {
                    if !active.insert(target.name) {
                        return Err(NsdTypeReferenceError::Cycle(target.name));
                    }
                    stack.push((target.name, children.iter()));
                }
            }
        }
        Ok(())
    }

    fn resolve_member(
        &self,
        owner: NsdTypeMemberOwner<'a>,
        member: &'a str,
        target: &'a str,
        category: Option<&'a str>,
    ) -> Result<&'s NsdAttributeType<'a>, NsdTypeReferenceError<'a>> {
        self.resolve(target, category).map_err(|cause| {
            NsdTypeReferenceError::Member(Box::new(NsdTypeMemberError {
                owner,
                member,
                target,
                cause,
            }))
        })
    }
}

impl<'a> ImportedNsd<'a> {
    /// Extract basic, enumerated and constructed attribute types in source order.
    /// The member quota is shared by all enumeration literals and subattributes.
    ///
    /// # Errors
    /// XML, quota, duplicate names or malformed selected attributes.
    pub fn attribute_type_catalog(
        &self,
        max_types: usize,
        max_members: usize,
    ) -> Result<Vec<NsdAttributeType<'a>>, NsdCatalogError> {
        self.attribute_type_catalog_cancellable(max_types, max_members, &mut || false)
    }

    /// Extract the declarations with cooperative cancellation.
    ///
    /// # Errors
    /// The same errors as [Self::attribute_type_catalog], plus cancellation.
    pub fn attribute_type_catalog_cancellable(
        &self,
        max_types: usize,
        max_members: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdAttributeType<'a>>, NsdCatalogError> {
        let declarations = self.scan_attribute_types(max_types, max_members, cancelled)?;
        crate::namespace::check_cancel(cancelled).map_err(NsdCatalogError::Xml)?;
        Ok(declarations)
    }

    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn scan_attribute_types(
        &self,
        max_types: usize,
        mut remaining_members: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Vec<NsdAttributeType<'a>>, NsdCatalogError> {
        use NsdCatalogError as E;
        let mut reader = NamespaceReader::with_limits(self.bytes, self.limits).map_err(E::Xml)?;
        let mut depth = 0;
        let mut section = "";
        let mut open_type = false;
        let mut names = BTreeSet::new();
        let mut member_names = BTreeSet::new();
        let mut catalog = Vec::<NsdAttributeType<'a>>::new();
        while let Some(event) = reader.next_event_cancellable(cancelled).map_err(E::Xml)? {
            let opens = matches!(event, NamespaceEvent::StartElement { .. });
            match event {
                NamespaceEvent::StartElement { name, attributes }
                | NamespaceEvent::EmptyElement { name, attributes } => {
                    if name.namespace_uri == Some(NSD_NAMESPACE) {
                        match depth {
                            1 if opens => section = name.local_name,
                            2 => {
                                let kind = match (section, name.local_name) {
                                    ("BasicTypes", "BasicType") => {
                                        Some(NsdAttributeTypeKind::Basic)
                                    }
                                    ("Enumerations", "Enumeration") => {
                                        Some(NsdAttributeTypeKind::Enumerated(Vec::new()))
                                    }
                                    ("ConstructedAttributes", "ConstructedAttribute") => {
                                        Some(NsdAttributeTypeKind::Constructed(Vec::new()))
                                    }
                                    _ => None,
                                };
                                if let Some(kind) = kind {
                                    if catalog.len() == max_types {
                                        return Err(E::AttributeTypeLimit);
                                    }
                                    let name = required_token(&attributes, "name")?;
                                    if !names.insert(name) {
                                        return Err(E::DuplicateAttributeTypeName);
                                    }
                                    catalog.push(NsdAttributeType { name, kind });
                                    open_type = opens;
                                    member_names.clear();
                                }
                            }
                            3 if open_type => {
                                if let Some(entry) = catalog.last_mut() {
                                    match (&mut entry.kind, name.local_name) {
                                        (NsdAttributeTypeKind::Enumerated(literals), "Literal") => {
                                            let name = claim_member(
                                                if super::attribute(&attributes, "name") == Some("")
                                                {
                                                    Ok("")
                                                } else {
                                                    required_token(&attributes, "name")
                                                },
                                                &mut remaining_members,
                                                &mut member_names,
                                            )?;
                                            let value = required_token(&attributes, "literalVal")?
                                                .parse()
                                                .map_err(|_| E::InvalidAttribute("literalVal"))?;
                                            literals.push(NsdLiteral { name, value });
                                        }
                                        (
                                            NsdAttributeTypeKind::Constructed(members),
                                            "SubDataAttribute",
                                        ) => {
                                            let name = claim_member(
                                                required_token(&attributes, "name"),
                                                &mut remaining_members,
                                                &mut member_names,
                                            )?;
                                            members.push(NsdSubAttribute {
                                                name,
                                                type_name: required_token(&attributes, "type")?,
                                                type_kind: token(&attributes, "typeKind")?,
                                                presence: token(&attributes, "presCond")?,
                                                presence_args: super::presence_args(
                                                    &attributes,
                                                    "presCond",
                                                    "presCondArgs",
                                                )?,
                                            });
                                        }
                                        _ => {}
                                    }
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
                        open_type = false;
                    }
                    if depth == 1 {
                        section = "";
                    }
                }
                _ => {}
            }
        }
        Ok(catalog)
    }
}

fn claim_member<'a>(
    name: Result<&'a str, NsdCatalogError>,
    remaining: &mut usize,
    names: &mut BTreeSet<&'a str>,
) -> Result<&'a str, NsdCatalogError> {
    *remaining = remaining
        .checked_sub(1)
        .ok_or(NsdCatalogError::AttributeTypeLimit)?;
    let name = name?;
    if !names.insert(name) {
        return Err(NsdCatalogError::DuplicateAttributeTypeName);
    }
    Ok(name)
}
