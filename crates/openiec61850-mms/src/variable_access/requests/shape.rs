//! Typed admission policy, separate from faithful wire encode/decode and server-side validation.
use super::{BorrowedWriteRequest, VariableAccessError, VariableAccessLimits, check_write_count};
use crate::{
    data::{BorrowedData, BorrowedDataValues},
    variable_access::{AlternateAccessStep, BorrowedAlternateAccess, BorrowedVariableAccess},
};
impl BorrowedWriteRequest<'_> {
    /// Validate known selected-array shapes before typed request admission. IndexRange keeps
    /// its exact array cardinality; AllElements keeps array shape. Nested ranges are checked
    /// in the declared path order, including component/index steps between range dimensions.
    /// Named-list bindings require retained metadata and remain the caller's responsibility.
    /// Experimental multiple/named branches are not assigned an inferred replacement shape.
    /// This performs no allocation, transport I/O, encoding, mutation or invocation admission.
    /// Raw codecs continue to preserve structurally encodable requests for diagnostics.
    /// # Errors
    /// Explicit variable/value count, shape, path-depth or selected-value work budget failure.
    pub fn validate_selection_shapes(
        self,
        limits: VariableAccessLimits,
    ) -> Result<(), VariableAccessError> {
        check_write_count(self.variables, self.values.len())?;
        let BorrowedVariableAccess::ListOfVariables(variables) = self.variables else {
            return Ok(());
        };
        if variables.len() > limits.max_items {
            return Err(limit("selected Write variables", limits.max_items));
        }
        for (member, (variable, value)) in variables.iter().zip(self.values.iter()).enumerate() {
            let mut visited = 0;
            match variable.alternate_access {
                Some(BorrowedAlternateAccess::Selection(step)) => check(
                    member,
                    value,
                    core::iter::once(step),
                    limits,
                    &mut visited,
                    0,
                )?,
                Some(BorrowedAlternateAccess::Path(path)) => {
                    if path.len() > limits.max_alternate_access_depth {
                        return Err(limit(
                            "alternate access depth",
                            limits.max_alternate_access_depth,
                        ));
                    }
                    check(member, value, path.iter(), limits, &mut visited, 0)?;
                }
                Some(BorrowedAlternateAccess::Branches(branches)) if branches.len() == 1 => {
                    if let Some(branch) = branches
                        .iter()
                        .next()
                        .filter(|branch| branch.component_name.is_none())
                    {
                        if branch.path.len() > limits.max_alternate_access_depth {
                            return Err(limit(
                                "alternate access depth",
                                limits.max_alternate_access_depth,
                            ));
                        }
                        check(member, value, branch.path.iter(), limits, &mut visited, 0)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}
fn limit(resource: &'static str, limit: usize) -> VariableAccessError {
    VariableAccessError::ResourceLimitExceeded { resource, limit }
}
fn check<'a>(
    member: usize,
    value: BorrowedData<'a>,
    mut steps: impl Iterator<Item = AlternateAccessStep<'a>> + Clone,
    limits: VariableAccessLimits,
    visited: &mut usize,
    depth: usize,
) -> Result<(), VariableAccessError> {
    if depth > limits.data.max_depth {
        return Err(limit("selected Write depth", limits.data.max_depth));
    }
    if *visited >= limits.data.max_values {
        return Err(limit("selected Write values", limits.data.max_values));
    }
    *visited += 1;
    while let Some(step) = steps.next() {
        let count = match step {
            AlternateAccessStep::IndexRange {
                number_of_elements, ..
            } => {
                if number_of_elements == 0 {
                    return Err(VariableAccessError::InvalidAlternateAccess);
                }
                Some(
                    usize::try_from(number_of_elements)
                        .map_err(|_| VariableAccessError::InvalidAlternateAccess)?,
                )
            }
            AlternateAccessStep::AllElements => None,
            _ => continue,
        };
        let BorrowedData::Array(children) = value else {
            return Err(VariableAccessError::WriteSelectionShapeMismatch { member });
        };
        if count.is_some_and(|n| n != children.len()) {
            return Err(VariableAccessError::WriteSelectionShapeMismatch { member });
        }
        return check_children(member, children, &steps, limits, visited, depth);
    }
    Ok(())
}
fn check_children<'a>(
    member: usize,
    children: BorrowedDataValues<'a>,
    steps: &(impl Iterator<Item = AlternateAccessStep<'a>> + Clone),
    limits: VariableAccessLimits,
    visited: &mut usize,
    depth: usize,
) -> Result<(), VariableAccessError> {
    if children.len() > limits.data.max_values.saturating_sub(*visited) {
        return Err(limit("selected Write values", limits.data.max_values));
    }
    if (*steps).clone().next().is_some() {
        for child in children.iter() {
            check(member, child, (*steps).clone(), limits, visited, depth + 1)?;
        }
    } else {
        *visited += children.len();
    }
    Ok(())
}

#[cfg(feature = "alloc")]
impl crate::variable_access::WriteRequest<'_> {
    /// Apply the allocation-free typed selected-array admission policy to an owned request.
    /// See [`BorrowedWriteRequest::validate_selection_shapes`]; raw codecs remain unchanged.
    /// # Errors
    /// Explicit variable/value count, shape, path-depth or selected-value work quota failure.
    pub fn validate_selection_shapes(
        &self,
        limits: VariableAccessLimits,
    ) -> Result<(), VariableAccessError> {
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::from_owned(&self.variables),
            values: BorrowedDataValues::from_owned(&self.values),
        }
        .validate_selection_shapes(limits)
    }
}
