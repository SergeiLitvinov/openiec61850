//! Compare explicitly paired SCL and NSD enumeration declarations.
use super::{NsdAttributeTypeKind, NsdDependency, ValidatedNsdCatalogs};
use crate::type_model::TypeModel;
use alloc::collections::BTreeMap;
use core::fmt;

/// Failure to compare an SCL `EnumType` with a named NSD enumeration.
#[derive(Debug, Eq, PartialEq)]
pub enum NsdSclEnumError<'m, 'a> {
    /// The caller cancelled the check.
    Cancelled,
    /// The selected NSD namespace is missing.
    Namespace(NsdDependency<'a>),
    /// No enumerated type with that name exists in the selected namespace.
    NsdType(&'a str),
    /// The SCL type ID is absent or duplicated.
    SclType(&'m str),
    /// The SCL type repeats this ordinal.
    DuplicateOrdinal(i32),
    /// A DA or BDA default does not name a literal in the paired enumeration.
    InitialValue(&'m str),
    /// More than one Val on this DA or BDA selects the same group or default.
    DuplicateInitialGroup(Option<u32>),
    /// The ordinal has no corresponding literal in SCL.
    MissingOrdinal(i64),
    /// The ordinal has no corresponding literal in NSD.
    UnexpectedOrdinal(i32),
    /// Literal text differs for the same ordinal.
    Literal {
        /// Ordinal shared by both declarations.
        ordinal: i64,
        /// Literal from NSD.
        expected: &'a str,
        /// Literal from SCL.
        actual: &'m str,
    },
}

impl fmt::Display for NsdSclEnumError<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("SCL enumeration check cancelled"),
            Self::Namespace(namespace) => write!(f, "missing NSD namespace {namespace:?}"),
            Self::NsdType(name) => write!(f, "missing NSD enumeration {name}"),
            Self::SclType(id) => write!(f, "missing or duplicate SCL EnumType {id}"),
            Self::InitialValue(value) => write!(f, "unknown enumeration initial value {value:?}"),
            Self::DuplicateInitialGroup(Some(group)) => {
                write!(f, "duplicate enumeration Val for group {group}")
            }
            Self::DuplicateInitialGroup(None) => f.write_str("duplicate ungrouped enumeration Val"),
            Self::DuplicateOrdinal(ordinal) => write!(f, "duplicate SCL ordinal {ordinal}"),
            Self::MissingOrdinal(ordinal) => write!(f, "missing SCL ordinal {ordinal}"),
            Self::UnexpectedOrdinal(ordinal) => write!(f, "unexpected SCL ordinal {ordinal}"),
            Self::Literal {
                ordinal,
                expected,
                actual,
            } => write!(
                f,
                "SCL ordinal {ordinal} has literal {actual:?}, expected {expected:?}"
            ),
        }
    }
}

impl core::error::Error for NsdSclEnumError<'_, '_> {}

impl<'a> ValidatedNsdCatalogs<'a> {
    /// Require an exact match of ordinal and literal pairs, independent of
    /// declaration order. The caller selects the namespace and both type names.
    ///
    /// # Errors
    /// Cancellation, missing or ambiguous types, or different declarations.
    pub fn validate_scl_enum_type<'m>(
        &self,
        namespace: NsdDependency<'a>,
        nsd_name: &'a str,
        model: &'m TypeModel,
        scl_id: &'m str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<(), NsdSclEnumError<'m, 'a>> {
        use NsdSclEnumError as E;
        let mut checkpoint = || {
            if cancelled() {
                Err(E::Cancelled)
            } else {
                Ok(())
            }
        };
        checkpoint()?;
        for document in self.documents() {
            checkpoint()?;
            if NsdDependency::from(document.namespace.manifest) != namespace {
                continue;
            }
            for ty in &document.attribute_types {
                checkpoint()?;
                if ty.name == nsd_name {
                    let NsdAttributeTypeKind::Enumerated(expected) = &ty.kind else {
                        return Err(E::NsdType(nsd_name));
                    };
                    return check_enum_literals(model, scl_id, expected, &mut checkpoint);
                }
            }
            return Err(E::NsdType(nsd_name));
        }
        Err(E::Namespace(namespace))
    }
}

pub(super) fn check_enum_literals<'m, 'a>(
    model: &'m TypeModel,
    scl_id: &'m str,
    expected: &[super::NsdLiteral<'a>],
    checkpoint: &mut impl FnMut() -> Result<(), NsdSclEnumError<'m, 'a>>,
) -> Result<(), NsdSclEnumError<'m, 'a>> {
    use NsdSclEnumError as E;
    let mut selected = None;
    for ty in &model.enum_types {
        checkpoint()?;
        if ty.id == scl_id && selected.replace(ty).is_some() {
            return Err(E::SclType(scl_id));
        }
    }
    let mut values = BTreeMap::new();
    for value in &selected.ok_or(E::SclType(scl_id))?.values {
        checkpoint()?;
        if values.insert(i64::from(value.ordinal), value).is_some() {
            return Err(E::DuplicateOrdinal(value.ordinal));
        }
    }
    for literal in expected {
        checkpoint()?;
        let value = values
            .remove(&literal.value)
            .ok_or(E::MissingOrdinal(literal.value))?;
        if value.label() != literal.name {
            return Err(E::Literal {
                ordinal: literal.value,
                expected: literal.name,
                actual: &value.value,
            });
        }
    }
    if let Some(value) = values.values().next() {
        return Err(E::UnexpectedOrdinal(value.ordinal));
    }
    checkpoint()
}
