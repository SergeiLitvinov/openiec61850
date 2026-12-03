//! Owned bounded AlternateAccess storage. Same PROVISIONAL baseline as the registry.
use super::DataSetError;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::variable_access::{
    AlternateAccess, AlternateAccessBranch, AlternateAccessStep, ObjectName, ReadRequest,
    VariableAccess, VariableAccessLimits, VariableSpecification, encode_read_request_with_limits,
};

/// One data-set member with an optional owned MMS selection.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DataSetMember {
    /// Base object reference, without encoding the selection into its name.
    pub reference: String,
    pub(super) access: Option<OwnedAccess>,
}

impl DataSetMember {
    /// Owns a member and validates its selection using default MMS codec limits.
    ///
    /// Names, branches and path depth are bounded before any selection is cloned.
    /// Object-reference length and data-set quotas are checked when defining the set.
    ///
    /// # Errors
    ///
    /// Returns invalid selection or resource-limit errors without retaining input.
    pub fn new(
        reference: String,
        access: Option<&AlternateAccess<'_>>,
    ) -> Result<Self, DataSetError> {
        if let Some(access) = access {
            check_shape(access)?;
            let specification = VariableSpecification {
                name: ObjectName::VmdSpecific(b"member"),
                alternate_access: Some(access.clone()),
            };
            encode_read_request_with_limits(
                0,
                &ReadRequest {
                    specification_with_result: false,
                    variables: VariableAccess::ListOfVariableSpecifications(vec![specification]),
                },
                VariableAccessLimits::default(),
                &mut Vec::new(),
            )
            .map_err(DataSetError::AlternateAccess)?;
        }
        Ok(Self {
            reference,
            access: access.map(OwnedAccess::new),
        })
    }

    /// Borrows component names and recreates bounded selection containers.
    pub fn alternate_access(&self) -> Option<AlternateAccess<'_>> {
        self.access.as_ref().map(OwnedAccess::borrowed)
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) enum Step {
    Component(Vec<u8>),
    Index(u32),
    Range(u32, u32),
    All,
}
impl Step {
    fn new(step: AlternateAccessStep<'_>) -> Self {
        match step {
            AlternateAccessStep::Component(name) => Self::Component(name.to_vec()),
            AlternateAccessStep::Index(index) => Self::Index(index),
            AlternateAccessStep::IndexRange {
                low_index,
                number_of_elements,
            } => Self::Range(low_index, number_of_elements),
            AlternateAccessStep::AllElements => Self::All,
        }
    }
    fn borrowed(&self) -> AlternateAccessStep<'_> {
        match self {
            Self::Component(name) => AlternateAccessStep::Component(name),
            Self::Index(index) => AlternateAccessStep::Index(*index),
            Self::Range(low_index, number_of_elements) => AlternateAccessStep::IndexRange {
                low_index: *low_index,
                number_of_elements: *number_of_elements,
            },
            Self::All => AlternateAccessStep::AllElements,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) enum OwnedAccess {
    Single(Step),
    Path(Vec<Step>),
    Branches(Vec<(Option<Vec<u8>>, Vec<Step>)>),
}
impl OwnedAccess {
    fn new(access: &AlternateAccess<'_>) -> Self {
        match access {
            AlternateAccess::Component(name) => Self::Single(Step::Component(name.to_vec())),
            AlternateAccess::Index(index) => Self::Single(Step::Index(*index)),
            AlternateAccess::IndexRange {
                low_index,
                number_of_elements,
            } => Self::Single(Step::Range(*low_index, *number_of_elements)),
            AlternateAccess::AllElements => Self::Single(Step::All),
            AlternateAccess::Path(path) => {
                Self::Path(path.iter().copied().map(Step::new).collect())
            }
            AlternateAccess::Branches(branches) => Self::Branches(
                branches
                    .iter()
                    .map(|branch| match branch {
                        AlternateAccessBranch::Unnamed(path) => {
                            (None, path.iter().copied().map(Step::new).collect())
                        }
                        AlternateAccessBranch::Named {
                            component_name,
                            path,
                        } => (
                            Some(component_name.to_vec()),
                            path.iter().copied().map(Step::new).collect(),
                        ),
                    })
                    .collect(),
            ),
        }
    }
    pub(super) fn borrowed(&self) -> AlternateAccess<'_> {
        match self {
            Self::Single(step) => match step.borrowed() {
                AlternateAccessStep::Component(name) => AlternateAccess::Component(name),
                AlternateAccessStep::Index(index) => AlternateAccess::Index(index),
                AlternateAccessStep::IndexRange {
                    low_index,
                    number_of_elements,
                } => AlternateAccess::IndexRange {
                    low_index,
                    number_of_elements,
                },
                AlternateAccessStep::AllElements => AlternateAccess::AllElements,
            },
            Self::Path(path) => AlternateAccess::Path(path.iter().map(Step::borrowed).collect()),
            Self::Branches(branches) => AlternateAccess::Branches(
                branches
                    .iter()
                    .map(|(name, path)| {
                        let path = path.iter().map(Step::borrowed).collect();
                        match name {
                            None => AlternateAccessBranch::Unnamed(path),
                            Some(component_name) => AlternateAccessBranch::Named {
                                component_name,
                                path,
                            },
                        }
                    })
                    .collect(),
            ),
        }
    }
}

fn check_shape(access: &AlternateAccess<'_>) -> Result<(), DataSetError> {
    let limits = VariableAccessLimits::default();
    let check_name = |name: &[u8]| {
        if name.len() > limits.max_identifier_length {
            Err(DataSetError::InvalidReference)
        } else {
            Ok(())
        }
    };
    let check_path = |path: &[AlternateAccessStep<'_>]| {
        if path.len() > limits.max_alternate_access_depth {
            return Err(DataSetError::ResourceLimit {
                resource: "alternate access depth",
                limit: limits.max_alternate_access_depth,
            });
        }
        for step in path {
            if let AlternateAccessStep::Component(name) = step {
                check_name(name)?;
            }
        }
        Ok(())
    };
    match access {
        AlternateAccess::Component(name) => check_name(name),
        AlternateAccess::Path(path) => check_path(path),
        AlternateAccess::Branches(branches) => {
            if branches.len() > limits.max_items {
                return Err(DataSetError::ResourceLimit {
                    resource: "alternate access branches",
                    limit: limits.max_items,
                });
            }
            for branch in branches {
                match branch {
                    AlternateAccessBranch::Unnamed(path) => check_path(path)?,
                    AlternateAccessBranch::Named {
                        component_name,
                        path,
                    } => {
                        check_name(component_name)?;
                        check_path(path)?;
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
