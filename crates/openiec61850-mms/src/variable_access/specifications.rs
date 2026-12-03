//! Caller-storage variable specification sequences shared by Read/Write and owned services.
use super::alternate::{decode_alternate, encode_alternate};
use super::{
    ALTERNATE_ACCESS, BorrowedAlternateAccess, LIST_OF_VARIABLE, ObjectName, SEQUENCE,
    VARIABLE_LIST_NAME, VARIABLE_NAME, VariableAccessError, VariableAccessLimits, borrowed,
    decode_object_name,
};
#[cfg(feature = "alloc")]
use super::{VariableAccess, VariableSpecification};
use crate::writer::{Writer, measured};
use core::iter::FusedIterator;
use openiec61850_ber::decode_tlv;
/// Named variable and optional AlternateAccess, borrowing all selection storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedVariableSpecification<'a> {
    /// MMS object name.
    pub name: ObjectName<'a>,
    /// Optional bounded selections.
    pub alternate_access: Option<BorrowedAlternateAccess<'a>>,
}
#[derive(Clone, Copy, Debug)]
pub(super) enum DefinitionProfile {
    Read,
    #[cfg(feature = "alloc")]
    NamedPlain,
    NamedAccess,
}
impl DefinitionProfile {
    const fn rejects_access(self) -> bool {
        match self {
            #[cfg(feature = "alloc")]
            Self::NamedPlain => true,
            _ => false,
        }
    }
}
#[derive(Clone, Copy, Debug)]
enum VariableSource<'a> {
    Generated(&'a dyn GeneratedVariableSource, usize),
    Names(&'a [ObjectName<'a>]),
    Slice(&'a [BorrowedVariableSpecification<'a>]),
    Wire(&'a [u8], DefinitionProfile),
    #[cfg(feature = "alloc")]
    Owned(&'a [VariableSpecification<'a>]),
}
// Immutable original projections only: no application callback can change repeatable traversal.
pub(crate) trait GeneratedVariableSource: core::fmt::Debug + Sync {
    fn get(&self, index: usize) -> BorrowedVariableSpecification<'_>;
}
/// Variable sequence backed by application slices or a completely validated request.
#[derive(Clone, Copy)]
pub struct BorrowedVariables<'a> {
    source: VariableSource<'a>,
    count: usize,
    limits: VariableAccessLimits,
}

impl core::fmt::Debug for BorrowedVariables<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedVariables")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedVariables<'a> {
    pub(crate) fn generated(source: &'a dyn GeneratedVariableSource, count: usize) -> Self {
        Self {
            source: VariableSource::Generated(source, 0),
            count,
            limits: VariableAccessLimits::default(),
        }
    }
    /// Borrow plain object names without additional specification storage.
    pub fn from_names(names: &'a [ObjectName<'a>]) -> Self {
        Self {
            source: VariableSource::Names(names),
            count: names.len(),
            limits: VariableAccessLimits::default(),
        }
    }
    /// Borrow specifications including paths and branches.
    pub fn from_slice(variables: &'a [BorrowedVariableSpecification<'a>]) -> Self {
        Self {
            source: VariableSource::Slice(variables),
            count: variables.len(),
            limits: VariableAccessLimits::default(),
        }
    }
    /// Number of variables.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether there are no variables.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size iterator over validated wire or caller storage.
    pub const fn iter(self) -> BorrowedVariableIter<'a> {
        BorrowedVariableIter {
            source: self.source,
            remaining: self.count,
            limits: self.limits,
        }
    }
}
impl PartialEq for BorrowedVariables<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedVariables<'_> {}
/// Exact-size, fused variable iterator.
#[derive(Clone)]
pub struct BorrowedVariableIter<'a> {
    source: VariableSource<'a>,
    remaining: usize,
    limits: VariableAccessLimits,
}

impl core::fmt::Debug for BorrowedVariableIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedVariableIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedVariableIter<'a> {
    type Item = BorrowedVariableSpecification<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let variable = match self.source {
            VariableSource::Generated(source, index) => {
                self.source = VariableSource::Generated(source, index + 1);
                source.get(index)
            }
            VariableSource::Names(names) => {
                let (name, rest) = names.split_first()?;
                self.source = VariableSource::Names(rest);
                BorrowedVariableSpecification {
                    name: *name,
                    alternate_access: None,
                }
            }
            VariableSource::Slice(variables) => {
                let (variable, rest) = variables.split_first()?;
                self.source = VariableSource::Slice(rest);
                *variable
            }
            VariableSource::Wire(bytes, profile) => {
                let (variable, rest) = decode_variable(bytes, self.limits, profile).ok()?;
                self.source = VariableSource::Wire(rest, profile);
                variable
            }
            #[cfg(feature = "alloc")]
            VariableSource::Owned(variables) => {
                let (variable, rest) = variables.split_first()?;
                self.source = VariableSource::Owned(rest);
                BorrowedVariableSpecification {
                    name: variable.name,
                    alternate_access: variable
                        .alternate_access
                        .as_ref()
                        .map(BorrowedAlternateAccess::from_owned),
                }
            }
        };
        self.remaining -= 1;
        Some(variable)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedVariableIter<'_> {}
impl FusedIterator for BorrowedVariableIter<'_> {}
/// Explicit variable list or previously defined named list.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BorrowedVariableAccess<'a> {
    /// Application or wire-backed specifications.
    ListOfVariables(BorrowedVariables<'a>),
    /// Named variable list; its resolved size is a caller/server concern.
    VariableListName(ObjectName<'a>),
}
impl core::fmt::Debug for BorrowedVariableAccess<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ListOfVariables(variables) => {
                f.debug_tuple("ListOfVariables").field(variables).finish()
            }
            Self::VariableListName(_) => f.write_str("VariableListName(..)"),
        }
    }
}
impl BorrowedVariableAccess<'_> {
    /// Explicit variable count, or None for a named list.
    pub const fn variable_count(self) -> Option<usize> {
        match self {
            Self::ListOfVariables(variables) => Some(variables.len()),
            Self::VariableListName(_) => None,
        }
    }
}
fn decode_variable(
    input: &[u8],
    limits: VariableAccessLimits,
    profile: DefinitionProfile,
) -> Result<(BorrowedVariableSpecification<'_>, &[u8]), VariableAccessError> {
    let (entry, rest) = decode_tlv(input)?;
    if entry.tag != SEQUENCE {
        return Err(VariableAccessError::UnexpectedTag {
            expected: SEQUENCE,
            actual: entry.tag,
        });
    }
    let (name, trailing) = decode_tlv(entry.value)?;
    let read = matches!(profile, DefinitionProfile::Read);
    if name.tag != VARIABLE_NAME || (profile.rejects_access() && !trailing.is_empty()) {
        return Err(VariableAccessError::MissingField(if read {
            "named variable specification"
        } else {
            "named variable definition"
        }));
    }
    // Preserve existing service-specific failure priority: Read checks the name first;
    // named-list definitions with AlternateAccess check the selection first.
    let decoded_name = if read {
        Some(decode_object_name(name.value, limits)?)
    } else {
        None
    };
    let alternate_access = if trailing.is_empty() {
        None
    } else {
        let (access, rest) = decode_tlv(trailing)?;
        if access.tag != ALTERNATE_ACCESS || !rest.is_empty() {
            return Err(VariableAccessError::MissingField("alternate access"));
        }
        Some(decode_alternate(access.value, limits)?)
    };
    Ok((
        BorrowedVariableSpecification {
            name: match decoded_name {
                Some(name) => name,
                None => decode_object_name(name.value, limits)?,
            },
            alternate_access,
        },
        rest,
    ))
}
pub(super) fn decode_access(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(BorrowedVariableAccess<'_>, &[u8]), VariableAccessError> {
    let (access, rest) = decode_tlv(input)?;
    match access.tag {
        LIST_OF_VARIABLE => Ok((
            BorrowedVariableAccess::ListOfVariables(decode_definitions(
                access.value,
                limits,
                DefinitionProfile::Read,
            )?),
            rest,
        )),
        VARIABLE_LIST_NAME => Ok((
            BorrowedVariableAccess::VariableListName(decode_object_name(access.value, limits)?),
            rest,
        )),
        _ => Err(VariableAccessError::UnexpectedTag {
            expected: LIST_OF_VARIABLE,
            actual: access.tag,
        }),
    }
}
pub(super) fn encode_access(
    access: BorrowedVariableAccess<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    match access {
        BorrowedVariableAccess::VariableListName(name) => {
            writer.header(
                VARIABLE_LIST_NAME,
                measured(|writer| borrowed::encode_object_name(name, limits, writer))?,
            )?;
            borrowed::encode_object_name(name, limits, writer)?;
        }
        BorrowedVariableAccess::ListOfVariables(variables) => {
            writer.header(
                LIST_OF_VARIABLE,
                measured(|writer| encode_definitions(variables, limits, "variable count", writer))?,
            )?;
            encode_definitions(variables, limits, "variable count", writer)?;
        }
    }
    Ok(())
}
#[cfg(feature = "alloc")]
impl<'a> BorrowedVariableAccess<'a> {
    pub(super) fn from_owned(access: &'a VariableAccess<'a>) -> Self {
        match access {
            VariableAccess::ListOfVariables(names) => {
                Self::ListOfVariables(BorrowedVariables::from_names(names))
            }
            VariableAccess::ListOfVariableSpecifications(variables) => {
                Self::ListOfVariables(BorrowedVariables {
                    source: VariableSource::Owned(variables),
                    count: variables.len(),
                    limits: VariableAccessLimits::default(),
                })
            }
            VariableAccess::VariableListName(name) => Self::VariableListName(*name),
        }
    }
    pub(super) fn to_owned(self) -> VariableAccess<'a> {
        match self {
            Self::VariableListName(name) => VariableAccess::VariableListName(name),
            Self::ListOfVariables(variables) => {
                if variables
                    .iter()
                    .all(|variable| variable.alternate_access.is_none())
                {
                    VariableAccess::ListOfVariables(
                        variables.iter().map(|variable| variable.name).collect(),
                    )
                } else {
                    VariableAccess::ListOfVariableSpecifications(
                        variables
                            .iter()
                            .map(|variable| VariableSpecification {
                                name: variable.name,
                                alternate_access: variable
                                    .alternate_access
                                    .map(BorrowedAlternateAccess::to_owned),
                            })
                            .collect(),
                    )
                }
            }
        }
    }
}

pub(super) fn decode_definitions(
    input: &[u8],
    limits: VariableAccessLimits,
    profile: DefinitionProfile,
) -> Result<BorrowedVariables<'_>, VariableAccessError> {
    let mut fields = input;
    let mut count = 0;
    while !fields.is_empty() {
        if count >= limits.max_items {
            return Err(VariableAccessError::ResourceLimitExceeded {
                resource: if matches!(profile, DefinitionProfile::Read) {
                    "variable count"
                } else {
                    "named-variable-list item count"
                },
                limit: limits.max_items,
            });
        }
        fields = decode_variable(fields, limits, profile)?.1;
        count += 1;
    }
    Ok(BorrowedVariables {
        source: VariableSource::Wire(input, profile),
        count,
        limits,
    })
}
pub(super) fn encode_definitions(
    variables: BorrowedVariables<'_>,
    limits: VariableAccessLimits,
    resource: &'static str,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    if variables.len() > limits.max_items {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource,
            limit: limits.max_items,
        });
    }
    for variable in variables.iter() {
        let entry = |writer: &mut Writer<'_>| {
            writer.header(
                VARIABLE_NAME,
                measured(|writer| borrowed::encode_object_name(variable.name, limits, writer))?,
            )?;
            borrowed::encode_object_name(variable.name, limits, writer)?;
            if let Some(access) = variable.alternate_access {
                encode_alternate(access, limits, writer)?;
            }
            Ok::<_, VariableAccessError>(())
        };
        writer.tlv_with(SEQUENCE, entry)?;
    }
    Ok(())
}
#[cfg(feature = "alloc")]
impl<'a> BorrowedVariables<'a> {
    /// Borrow existing owned specifications without cloning selections or allocating.
    /// Names and complete access trees are checked by the shared encoder/model consumer.
    pub fn from_owned(variables: &'a [VariableSpecification<'a>]) -> Self {
        Self {
            source: VariableSource::Owned(variables),
            count: variables.len(),
            limits: VariableAccessLimits::default(),
        }
    }
}
