//! Bounded selected-value checks without materializing a projected type tree.
use super::{BorrowedType, BorrowedTypeDescription, TypeLimits, VariableAccessError};
use crate::{
    data::{BorrowedData, DataLimits},
    variable_access::{AlternateAccessStep, BorrowedAlternateAccess, VariableAccessLimits},
};
impl BorrowedType<'_> {
    /// Borrow the schema at one component/index path. No selection returns the
    /// root. A missing component, invalid index or collection-valued selection
    /// returns None. Arrays are never expanded.
    ///
    /// # Errors
    /// Malformed schema or AlternateAccess, including duplicate names or exceeded limits.
    pub fn selected_node(
        self,
        selection: Option<BorrowedAlternateAccess<'_>>,
        types: TypeLimits,
        access: VariableAccessLimits,
    ) -> Result<Option<Self>, VariableAccessError> {
        super::borrowed::validate_tree(self, types)?;
        let Some(selection) = selection else {
            return Ok(Some(self));
        };
        selection.validate(access)?;
        Ok(match selection {
            BorrowedAlternateAccess::Selection(step) => select_one(self, step),
            BorrowedAlternateAccess::Path(path) => path.iter().try_fold(self, select_one),
            BorrowedAlternateAccess::Branches(_) => None,
        })
    }

    /// Validate a complete root type, selection and returned/proposed selected Data tree.
    /// Then compare the selected shape/precision/range without allocation or expansion of
    /// metadata arrays. Invalid trees/selection/quotas return Err; semantic mismatch returns false.
    /// Branches follow the library's provisional ordered-Structure result profile, including
    /// named branches, not a normative claim about independent-peer multi-branch semantics.
    /// # Errors
    /// Complete type/Data or selection validation, quota excess and encoded size overflow.
    pub fn check_selected_value(
        self,
        selection: Option<BorrowedAlternateAccess<'_>>,
        value: BorrowedData<'_>,
        types: TypeLimits,
        data: DataLimits,
        access: VariableAccessLimits,
    ) -> Result<bool, VariableAccessError> {
        super::borrowed::validate_tree(self, types)?;
        crate::data::validate_borrowed_data(value, data)?;
        let Some(selection) = selection else {
            return Ok(super::value::conforms(self, value));
        };
        selection.validate(access)?;
        Ok(match selection {
            BorrowedAlternateAccess::Selection(step) => {
                matches_path(self, core::iter::once(step), value)
            }
            BorrowedAlternateAccess::Path(path) => matches_path(self, path.iter(), value),
            BorrowedAlternateAccess::Branches(branches) => {
                let BorrowedData::Structure(values) = value else {
                    return Ok(false);
                };
                if values.len() != branches.len() {
                    return Ok(false);
                }
                for (index, branch) in branches.iter().enumerate() {
                    if branch.component_name.is_some_and(|name| {
                        branches
                            .iter()
                            .take(index)
                            .any(|previous| previous.component_name == Some(name))
                    }) {
                        return Ok(false);
                    }
                }
                branches
                    .iter()
                    .zip(values.iter())
                    .all(|(branch, value)| matches_path(self, branch.path.iter(), value))
            }
        })
    }
}
fn select_one<'a>(
    kind: BorrowedType<'a>,
    step: AlternateAccessStep<'_>,
) -> Option<BorrowedType<'a>> {
    match (step, kind.node()) {
        (AlternateAccessStep::Component(name), BorrowedTypeDescription::Structure(fields)) => {
            fields
                .iter()
                .find(|field| field.name == Some(name))
                .map(|field| field.description)
        }
        (AlternateAccessStep::Index(index), BorrowedTypeDescription::Array { count, element })
            if index < count =>
        {
            Some(element)
        }
        _ => None,
    }
}
fn matches_path<'s>(
    kind: BorrowedType<'_>,
    mut steps: impl Iterator<Item = AlternateAccessStep<'s>> + Clone,
    value: BorrowedData<'_>,
) -> bool {
    let Some(step) = steps.next() else {
        return super::value::conforms(kind, value);
    };
    if matches!(
        step,
        AlternateAccessStep::Component(_) | AlternateAccessStep::Index(_)
    ) {
        return select_one(kind, step).is_some_and(|child| matches_path(child, steps, value));
    }
    match (step, kind.node()) {
        (
            AlternateAccessStep::IndexRange {
                low_index,
                number_of_elements,
            },
            BorrowedTypeDescription::Array { count, element },
        ) => {
            let BorrowedData::Array(values) = value else {
                return false;
            };
            number_of_elements != 0
                && low_index
                    .checked_add(number_of_elements)
                    .is_some_and(|end| end <= count)
                && u32::try_from(values.len()) == Ok(number_of_elements)
                && values
                    .iter()
                    .all(|value| matches_path(element, steps.clone(), value))
        }
        (AlternateAccessStep::AllElements, BorrowedTypeDescription::Array { count, element }) => {
            let BorrowedData::Array(values) = value else {
                return false;
            };
            u32::try_from(values.len()) == Ok(count)
                && (count != 0 || path_exists(element, steps.clone()))
                && values
                    .iter()
                    .all(|value| matches_path(element, steps.clone(), value))
        }
        _ => false,
    }
}

// An empty result has no elements to check, but its selection still has to
// resolve against the declared element type.
pub(crate) fn path_exists<'s>(
    mut kind: BorrowedType<'_>,
    steps: impl Iterator<Item = AlternateAccessStep<'s>>,
) -> bool {
    for step in steps {
        kind = match (step, kind.node()) {
            (AlternateAccessStep::Component(name), BorrowedTypeDescription::Structure(fields)) => {
                let Some(field) = fields.iter().find(|field| field.name == Some(name)) else {
                    return false;
                };
                field.description
            }
            (
                AlternateAccessStep::Index(index),
                BorrowedTypeDescription::Array { count, element },
            ) if index < count => element,
            (
                AlternateAccessStep::IndexRange {
                    low_index,
                    number_of_elements,
                },
                BorrowedTypeDescription::Array { count, element },
            ) if number_of_elements != 0
                && low_index
                    .checked_add(number_of_elements)
                    .is_some_and(|end| end <= count) =>
            {
                element
            }
            (AlternateAccessStep::AllElements, BorrowedTypeDescription::Array { element, .. }) => {
                element
            }
            _ => return false,
        };
    }
    true
}
