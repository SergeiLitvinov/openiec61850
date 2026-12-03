//! Explicit disjoint repeated-parent admission and final-candidate synchronization.
use super::{
    CallerMmsModel, CallerMmsModelError, CallerMmsWriteBuffer, CallerMmsWriteLimits,
    branches::Intersection,
};
use crate::{
    data::BorrowedData,
    variable_access::{
        BorrowedAlternateAccess as A, BorrowedVariables, type_description::BorrowedType,
    },
};
use core::cell::Cell;
impl CallerMmsModel<'_, '_, '_, '_> {
    pub(super) fn audit_repeated(
        &self,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsWriteLimits,
        work: &Cell<usize>,
    ) -> Result<(), CallerMmsModelError> {
        if !limits.allow_repeated_parent {
            return Ok(());
        }
        for (second, variable) in variables.iter().enumerate() {
            let audit = Intersection {
                index: second,
                limits,
                work,
            };
            for (first, other) in variables.iter().take(second).enumerate() {
                audit.charge()?;
                if other.name != variable.name {
                    continue;
                }
                let retained = self.get(variable.name).expect("preflighted target");
                let source = retained
                    .value()
                    .map_err(|error| CallerMmsModelError::Value {
                        index: second,
                        error,
                    })?;
                if overlaps(
                    &audit,
                    source,
                    retained.schema(),
                    other.alternate_access,
                    variable.alternate_access,
                )? {
                    return Err(CallerMmsModelError::Duplicate { first, second });
                }
            }
        }
        Ok(())
    }
    pub(super) fn finish_repeated(
        variables: BorrowedVariables<'_>,
        scratch: &mut [CallerMmsWriteBuffer<'_>],
    ) -> Result<(), CallerMmsModelError> {
        for (index, variable) in variables.iter().enumerate() {
            let last = variables
                .iter()
                .enumerate()
                .filter(|(_, other)| other.name == variable.name)
                .map(|(position, _)| position)
                .last()
                .expect("member exists");
            if last == index {
                continue;
            }
            let (earlier, later) = scratch.split_at_mut(last);
            let destination = &mut earlier[index];
            let source = &later[0];
            if destination.bytes.len() < source.length {
                return Err(CallerMmsModelError::BranchStorage {
                    index,
                    required: source.length,
                });
            }
            destination.bytes[..source.length].copy_from_slice(&source.bytes[..source.length]);
            destination.length = source.length;
        }
        Ok(())
    }
}
pub(super) fn overlaps(
    audit: &Intersection<'_>,
    source: BorrowedData<'_>,
    schema: Option<BorrowedType<'_>>,
    left: Option<A<'_>>,
    right: Option<A<'_>>,
) -> Result<bool, CallerMmsModelError> {
    match (left, right) {
        (Some(A::Branches(branches)), right) => {
            for branch in branches.iter() {
                audit.charge()?;
                if overlaps(audit, source, schema, Some(A::Path(branch.path)), right)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        (left, Some(A::Branches(branches))) => {
            for branch in branches.iter() {
                audit.charge()?;
                if overlaps(audit, source, schema, left, Some(A::Path(branch.path)))? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        (None, _) | (_, None) => Ok(true),
        (Some(A::Selection(left)), Some(A::Selection(right))) => audit.overlaps(
            source,
            schema,
            core::iter::once(left),
            core::iter::once(right),
            0,
        ),
        (Some(A::Selection(left)), Some(A::Path(right))) => {
            audit.overlaps(source, schema, core::iter::once(left), right.iter(), 0)
        }
        (Some(A::Path(left)), Some(A::Selection(right))) => {
            audit.overlaps(source, schema, left.iter(), core::iter::once(right), 0)
        }
        (Some(A::Path(left)), Some(A::Path(right))) => {
            audit.overlaps(source, schema, left.iter(), right.iter(), 0)
        }
    }
}
