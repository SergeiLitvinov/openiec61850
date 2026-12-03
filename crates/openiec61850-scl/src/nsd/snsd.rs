//! Typed extraction of declarations from an admitted service namespace.
use super::{ImportedNamespaceDocument, NSD_NAMESPACE, NsdCatalogError, required_token, token};
use crate::namespace::{ExpandedAttribute, NamespaceError, NamespaceEvent, NamespaceReader};
use alloc::vec::Vec;
use core::fmt;

/// Selected fields of a service data attribute or a constructed subattribute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnsdAttribute<'a> {
    /// Declared member name.
    pub name: &'a str,
    /// Named type, if present.
    pub type_name: Option<&'a str>,
    /// Type category, including unresolved parameter categories.
    pub type_kind: Option<&'a str>,
    /// Underlying type, if explicitly specified.
    pub underlying_type: Option<&'a str>,
    /// Explicit underlying type category.
    pub underlying_kind: Option<&'a str>,
    /// Explicit functional constraint.
    pub functional_constraint: Option<&'a str>,
    /// Explicit presence condition.
    pub presence: Option<&'a str>,
    /// Explicit presence condition arguments.
    pub presence_args: Option<&'a str>,
}

/// Service-specific attributes attached to a CDC name.
#[derive(Debug, Eq, PartialEq)]
pub struct SnsdCdc<'a> {
    /// CDC name referenced by the realization.
    pub cdc: &'a str,
    /// Service attributes in declaration order.
    pub attributes: Vec<SnsdAttribute<'a>>,
}

/// One declared service constructed type.
#[derive(Debug, Eq, PartialEq)]
pub struct SnsdConstructedType<'a> {
    /// Declared type name.
    pub name: &'a str,
    /// Whether the declaration explicitly marks its type as parameterized.
    pub parameterized: Option<bool>,
    /// Subattributes in declaration order.
    pub attributes: Vec<SnsdAttribute<'a>>,
}

/// Selected typed declarations from a service namespace.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct SnsdCatalog<'a> {
    /// Declared functional constraint abbreviations.
    pub functional_constraints: Vec<&'a str>,
    /// Declared service constructed types.
    pub constructed_types: Vec<SnsdConstructedType<'a>>,
    /// Declared CDC realizations.
    pub cdcs: Vec<SnsdCdc<'a>>,
}

impl<'a> SnsdCatalog<'a> {
    /// Borrow the explicit presence conditions on service CDC attributes and
    /// constructed subattributes for evaluation by a selected NSD presence index.
    /// CDCs precede constructed types; members retain declaration order.
    /// Includes declarations even if their targets are absent from the instance.
    pub fn presence_references(
        &self,
    ) -> impl Iterator<Item = super::NsdPresenceReference<'a>> + '_ {
        self.presence_slots().flatten()
    }

    /// Resolve service condition names with cancellation at each owner and
    /// member, including members without an explicit condition.
    /// # Errors
    /// Returns the first unresolved reference or a cancellation diagnostic.
    pub fn validate_presence_references(
        &self,
        index: &super::NsdPresenceIndex<'_>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), super::NsdPresenceError<'a>> {
        index.validate_slots(self.presence_slots(), cancelled)
    }

    fn presence_slots(&self) -> impl Iterator<Item = Option<super::NsdPresenceReference<'a>>> + '_ {
        use super::{NsdPresenceReference, NsdPresenceTarget};
        let cdcs = self.cdcs.iter().flat_map(|cdc| {
            core::iter::once(None).chain(cdc.attributes.iter().map(move |member| {
                Some(NsdPresenceReference {
                    name: member.presence?,
                    arguments: member.presence_args,
                    target: NsdPresenceTarget::Cdc {
                        name: cdc.cdc,
                        variant: None,
                        member: member.name,
                    },
                })
            }))
        });
        let constructed = self.constructed_types.iter().flat_map(|ty| {
            core::iter::once(None).chain(ty.attributes.iter().map(move |member| {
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
        cdcs.chain(constructed)
    }
}

/// Shared quotas for the selected SNSD declaration groups.
#[derive(Clone, Copy, Debug)]
pub struct SnsdCatalogLimits {
    /// Total functional constraints, constructed types and CDC realizations.
    pub max_declarations: usize,
    /// Total service attributes and constructed subattributes.
    pub max_members: usize,
}

/// An admitted SNSD document could not be read as a service catalog.
#[derive(Debug)]
pub enum SnsdCatalogError {
    /// The caller cancelled the extraction.
    Cancelled,
    /// The admitted root is not SNSD.
    WrongProfile,
    /// The bounded XML reader refused the input.
    Xml(NamespaceError),
    /// A declaration attribute is missing or malformed.
    Declaration(NsdCatalogError),
    /// A shared declaration or member quota was exhausted.
    Limit,
}

impl fmt::Display for SnsdCatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("SNSD extraction cancelled"),
            Self::WrongProfile => f.write_str("expected an admitted SNSD root"),
            Self::Xml(error) => error.fmt(f),
            Self::Declaration(error) => write!(f, "SNSD declaration: {error}"),
            Self::Limit => f.write_str("SNSD catalog limit exceeded"),
        }
    }
}

impl core::error::Error for SnsdCatalogError {}

enum Section {
    Constraints,
    Constructed,
    Cdc,
}

impl<'a> ImportedNamespaceDocument<'a> {
    /// Extract service functional constraints, constructed types and CDC attributes.
    /// The reviewed schema handles document structure. Cross-catalog reference
    /// resolution and parameter substitution are separate operations.
    ///
    /// # Errors
    /// Wrong root, invalid XML or selected declaration, exhausted quota or cancellation.
    pub fn snsd_catalog(
        &self,
        mut limits: SnsdCatalogLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<SnsdCatalog<'a>, SnsdCatalogError> {
        use SnsdCatalogError as E;
        if self.snsd_identity().is_none() {
            return Err(E::WrongProfile);
        }
        let mut reader = NamespaceReader::with_limits(self.bytes(), self.limits).map_err(E::Xml)?;
        let mut catalog = SnsdCatalog::default();
        let mut section = None;
        let mut depth = 0;
        loop {
            let Some(event) =
                reader
                    .next_event_cancellable(cancelled)
                    .map_err(|error| match error {
                        NamespaceError::Cancelled => E::Cancelled,
                        error => E::Xml(error),
                    })?
            else {
                return Ok(catalog);
            };
            let opens = matches!(event, NamespaceEvent::StartElement { .. });
            match event {
                NamespaceEvent::StartElement { name, attributes }
                | NamespaceEvent::EmptyElement { name, attributes } => {
                    if name.namespace_uri == Some(NSD_NAMESPACE) {
                        match (depth, name.local_name, &section) {
                            (1, "FunctionalConstraints", _) => {
                                section = opens.then_some(Section::Constraints);
                            }
                            (1, "ServiceConstructedAttribute", _) => {
                                charge(&mut limits.max_declarations)?;
                                catalog
                                    .constructed_types
                                    .push(parse_constructed(&attributes).map_err(E::Declaration)?);
                                section = opens.then_some(Section::Constructed);
                            }
                            (1, "ServiceCDC", _) => {
                                charge(&mut limits.max_declarations)?;
                                let cdc =
                                    required_token(&attributes, "cdc").map_err(E::Declaration)?;
                                catalog.cdcs.push(SnsdCdc {
                                    cdc,
                                    attributes: Vec::new(),
                                });
                                section = opens.then_some(Section::Cdc);
                            }
                            (2, "FunctionalConstraint", Some(Section::Constraints)) => {
                                charge(&mut limits.max_declarations)?;
                                let name = required_token(&attributes, "abbreviation")
                                    .map_err(E::Declaration)?;
                                catalog.functional_constraints.push(name);
                            }
                            (2, "SubDataAttribute", Some(Section::Constructed)) => {
                                charge(&mut limits.max_members)?;
                                if let Some(ty) = catalog.constructed_types.last_mut() {
                                    ty.attributes.push(
                                        parse_attribute(&attributes).map_err(E::Declaration)?,
                                    );
                                }
                            }
                            (2, "ServiceDataAttribute", Some(Section::Cdc)) => {
                                charge(&mut limits.max_members)?;
                                if let Some(cdc) = catalog.cdcs.last_mut() {
                                    cdc.attributes.push(
                                        parse_attribute(&attributes).map_err(E::Declaration)?,
                                    );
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
                        section = None;
                    }
                }
                _ => {}
            }
        }
    }
}

fn charge(remaining: &mut usize) -> Result<(), SnsdCatalogError> {
    *remaining = remaining.checked_sub(1).ok_or(SnsdCatalogError::Limit)?;
    Ok(())
}

fn parse_constructed<'a>(
    attributes: &[ExpandedAttribute<'a>],
) -> Result<SnsdConstructedType<'a>, NsdCatalogError> {
    let parameterized = match token(attributes, "typeKindParameterized")? {
        Some("true" | "1") => Some(true),
        Some("false" | "0") => Some(false),
        None => None,
        Some(_) => return Err(NsdCatalogError::InvalidAttribute("typeKindParameterized")),
    };
    Ok(SnsdConstructedType {
        name: required_token(attributes, "name")?,
        parameterized,
        attributes: Vec::new(),
    })
}

fn parse_attribute<'a>(
    attributes: &[ExpandedAttribute<'a>],
) -> Result<SnsdAttribute<'a>, NsdCatalogError> {
    Ok(SnsdAttribute {
        name: required_token(attributes, "name")?,
        type_name: token(attributes, "type")?,
        type_kind: token(attributes, "typeKind")?,
        underlying_type: token(attributes, "underlyingType")?,
        underlying_kind: token(attributes, "underlyingTypeKind")?,
        functional_constraint: token(attributes, "fc")?,
        presence: token(attributes, "presCond")?,
        presence_args: super::presence_args(attributes, "presCond", "presCondArgs")?,
    })
}
