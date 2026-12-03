//! Execution of AlternateAccess paths and terminal array ranges over retained model values.
use super::{CallerMmsModelError, CallerMmsValue};
use crate::{
    data::BorrowedData,
    variable_access::{
        AlternateAccessStep, BorrowedAlternateAccess,
        type_description::{BorrowedType, BorrowedTypeDescription, path_exists},
    },
};

pub(super) fn validate_empty_continuation<'a>(
    schema: Option<BorrowedType<'_>>,
    steps: impl Iterator<Item = AlternateAccessStep<'a>> + Clone,
    index: usize,
) -> Result<(), CallerMmsModelError> {
    if steps.clone().next().is_none() || schema.is_some_and(|element| path_exists(element, steps)) {
        Ok(())
    } else {
        Err(CallerMmsModelError::UnsupportedSelection(index))
    }
}

/// Why a validated selection cannot be resolved against a model value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsSelectionFailure {
    /// Index/range/AllElements selection requires an array value.
    ExpectedArray,
    /// A range/AllElements replacement must provide an Array of proposed element values.
    ExpectedArrayReplacement,
    /// An experimental branch replacement must provide an ordered Structure.
    ExpectedStructureReplacement,
    /// Component selection requires a structure value.
    ExpectedStructure,
    /// Named component selection requires the retained resolved structure schema.
    MissingSchema,
    /// No schema component has the exact supplied name.
    UnknownComponent,
    /// The selected index does not exist in the retained array.
    IndexOutOfBounds,
    /// The complete selected range does not fit the retained array.
    RangeOutOfBounds,
}
pub(super) fn resolve<'value>(
    retained: &'value CallerMmsValue<'_, '_>,
    selection: Option<BorrowedAlternateAccess<'_>>,
    index: usize,
) -> Result<BorrowedData<'value>, CallerMmsModelError> {
    let mut value = retained
        .value()
        .map_err(|error| CallerMmsModelError::Value { index, error })?;
    let mut schema = retained.schema();
    match selection {
        None => {}
        Some(BorrowedAlternateAccess::Selection(step)) => {
            (value, _) = apply(value, schema, step, index, 0)?;
        }
        Some(BorrowedAlternateAccess::Path(path)) => {
            for (depth, step) in path.iter().enumerate() {
                // A continuation after a range applies to each selected source element.
                // It needs projection storage; never reinterpret it as indexing the result array.
                if depth + 1 < path.len()
                    && matches!(
                        step,
                        AlternateAccessStep::IndexRange { .. } | AlternateAccessStep::AllElements
                    )
                {
                    return Err(CallerMmsModelError::UnsupportedSelection(index));
                }
                (value, schema) = apply(value, schema, step, index, depth)?;
            }
        }
        Some(BorrowedAlternateAccess::Branches(_)) => {
            return Err(CallerMmsModelError::UnsupportedSelection(index));
        }
    }
    Ok(value)
}
pub(super) fn apply<'value, 'schema>(
    value: BorrowedData<'value>,
    schema: Option<BorrowedType<'schema>>,
    selection: AlternateAccessStep<'_>,
    index: usize,
    step: usize,
) -> Result<(BorrowedData<'value>, Option<BorrowedType<'schema>>), CallerMmsModelError> {
    let failure = |reason| CallerMmsModelError::Selection {
        index,
        step,
        reason,
    };
    match selection {
        AlternateAccessStep::Index(position) => {
            let BorrowedData::Array(values) = value else {
                return Err(failure(CallerMmsSelectionFailure::ExpectedArray));
            };
            let position = usize::try_from(position)
                .map_err(|_| failure(CallerMmsSelectionFailure::IndexOutOfBounds))?;
            let selected = values
                .iter()
                .nth(position)
                .ok_or_else(|| failure(CallerMmsSelectionFailure::IndexOutOfBounds))?;
            let child_schema = schema.and_then(|schema| match schema.node() {
                BorrowedTypeDescription::Array { element, .. } => Some(element),
                _ => None,
            });
            Ok((selected, child_schema))
        }
        AlternateAccessStep::Component(name) => {
            let BorrowedData::Structure(values) = value else {
                return Err(failure(CallerMmsSelectionFailure::ExpectedStructure));
            };
            let Some(BorrowedTypeDescription::Structure(components)) =
                schema.map(BorrowedType::node)
            else {
                return Err(failure(CallerMmsSelectionFailure::MissingSchema));
            };
            let (position, component) = components
                .iter()
                .enumerate()
                .find(|(_, component)| component.name == Some(name))
                .ok_or_else(|| failure(CallerMmsSelectionFailure::UnknownComponent))?;
            let selected = values
                .iter()
                .nth(position)
                .ok_or_else(|| failure(CallerMmsSelectionFailure::UnknownComponent))?;
            Ok((selected, Some(component.description)))
        }
        AlternateAccessStep::IndexRange {
            low_index,
            number_of_elements,
        } => {
            let BorrowedData::Array(values) = value else {
                return Err(failure(CallerMmsSelectionFailure::ExpectedArray));
            };
            let start = usize::try_from(low_index)
                .map_err(|_| failure(CallerMmsSelectionFailure::RangeOutOfBounds))?;
            let count = usize::try_from(number_of_elements)
                .map_err(|_| failure(CallerMmsSelectionFailure::RangeOutOfBounds))?;
            let selected = values
                .get_range(start, count)
                .ok_or_else(|| failure(CallerMmsSelectionFailure::RangeOutOfBounds))?;
            Ok((BorrowedData::Array(selected), schema))
        }
        AlternateAccessStep::AllElements => {
            let BorrowedData::Array(_) = value else {
                return Err(failure(CallerMmsSelectionFailure::ExpectedArray));
            };
            Ok((value, schema))
        }
    }
}
