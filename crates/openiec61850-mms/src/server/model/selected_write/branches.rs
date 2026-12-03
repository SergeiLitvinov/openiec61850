//! Explicit experimental branch overlays and bounded semantic intersection checks.
use super::{
    CallerMmsModelError, CallerMmsWriteBuffer, CallerMmsWriteLimits, Replacement, selection,
};
use crate::{
    data::{BorrowedData, BorrowedDataValues, decode_data_borrowed_with_limits},
    server::{CallerMmsSelectionFailure, CallerMmsValue},
    variable_access::{
        AlternateAccessStep, BorrowedAccessBranches,
        type_description::{BorrowedType, BorrowedTypeDescription},
    },
    writer::{self, Writer},
};
use core::{cell::Cell, ops::Range};

impl CallerMmsWriteBuffer<'_> {
    pub(super) fn prepare_branches(
        &mut self,
        retained: &CallerMmsValue<'_, '_>,
        branches: BorrowedAccessBranches<'_>,
        original: BorrowedData<'_>,
        replacement: Replacement<'_, '_>,
    ) -> Result<(), CallerMmsModelError> {
        let Replacement {
            index,
            limits,
            proposed,
            work,
        } = replacement;
        if !limits.allow_branch_structure || branches.is_empty() {
            return Err(CallerMmsModelError::UnsupportedSelection(index));
        }
        let BorrowedData::Structure(values) = proposed else {
            return Err(CallerMmsModelError::Selection {
                index,
                step: 0,
                reason: CallerMmsSelectionFailure::ExpectedStructureReplacement,
            });
        };
        if values.len() != branches.len() {
            return Err(CallerMmsModelError::ReplacementCount {
                index,
                step: 0,
                expected: branches.len(),
                actual: values.len(),
            });
        }
        let audit = Intersection {
            index,
            limits,
            work,
        };
        for (second, branch) in branches.iter().enumerate() {
            for (first, other) in branches.iter().take(second).enumerate() {
                audit.charge()?;
                if branch.component_name.is_some() && branch.component_name == other.component_name
                {
                    return Err(CallerMmsModelError::DuplicateBranchName {
                        index,
                        first,
                        second,
                    });
                }
                if audit.overlaps(
                    original,
                    retained.schema(),
                    branch.path.iter(),
                    other.path.iter(),
                    0,
                )? {
                    return Err(CallerMmsModelError::OverlappingBranches {
                        index,
                        first,
                        second,
                    });
                }
            }
        }
        let mut length = 0;
        for (position, (branch, proposed)) in branches.iter().zip(values.iter()).enumerate() {
            let source = if position == 0 {
                original
            } else {
                let alternate = self
                    .branch_scratch
                    .as_deref_mut()
                    .filter(|bytes| bytes.len() >= length)
                    .ok_or(CallerMmsModelError::BranchStorage {
                        index,
                        required: length,
                    })?;
                alternate[..length].copy_from_slice(&self.bytes[..length]);
                decode_data_borrowed_with_limits(&alternate[..length], retained.data_limits())
                    .map_err(|error| CallerMmsModelError::Value {
                        index,
                        error: error.into(),
                    })?
            };
            let encode = |writer: &mut Writer<'_>| {
                Replacement {
                    index,
                    limits,
                    proposed,
                    work,
                }
                .path(source, retained.schema(), branch.path.iter(), 0, writer)
            };
            let required = writer::measured(encode)?;
            if required > limits.max_candidate_bytes {
                return Err(CallerMmsModelError::Limit {
                    resource: "write candidate bytes",
                    maximum: limits.max_candidate_bytes,
                });
            }
            length = writer::encode_into(self.bytes, encode)?;
            retained
                .validate_encoded(&self.bytes[..length])
                .map_err(|error| CallerMmsModelError::Value { index, error })?;
        }
        self.length = length;
        Ok(())
    }
}
pub(super) struct Intersection<'a> {
    pub(super) index: usize,
    pub(super) limits: CallerMmsWriteLimits,
    pub(super) work: &'a Cell<usize>,
}
impl Intersection<'_> {
    pub(super) fn charge(&self) -> Result<(), CallerMmsModelError> {
        let next = self
            .work
            .get()
            .checked_add(1)
            .filter(|next| *next <= self.limits.max_projection_work)
            .ok_or(CallerMmsModelError::Limit {
                resource: "write projection work",
                maximum: self.limits.max_projection_work,
            })?;
        self.work.set(next);
        Ok(())
    }
    pub(super) fn overlaps<'left, 'right>(
        &self,
        value: BorrowedData<'_>,
        schema: Option<BorrowedType<'_>>,
        mut left: impl Iterator<Item = AlternateAccessStep<'left>> + Clone,
        mut right: impl Iterator<Item = AlternateAccessStep<'right>> + Clone,
        depth: usize,
    ) -> Result<bool, CallerMmsModelError> {
        self.charge()?;
        let (Some(a), Some(b)) = (left.next(), right.next()) else {
            return Ok(true);
        };
        let (values, ar, child_schema) = self.children(value, schema, a, depth)?;
        let (_, br, _) = self.children(value, schema, b, depth)?;
        let start = ar.start.max(br.start);
        let end = ar.end.min(br.end);
        for child in values.iter().skip(start).take(end.saturating_sub(start)) {
            if self.overlaps(child, child_schema, left.clone(), right.clone(), depth + 1)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn children<'value, 'schema>(
        &self,
        value: BorrowedData<'value>,
        schema: Option<BorrowedType<'schema>>,
        step: AlternateAccessStep<'_>,
        depth: usize,
    ) -> Result<
        (
            BorrowedDataValues<'value>,
            Range<usize>,
            Option<BorrowedType<'schema>>,
        ),
        CallerMmsModelError,
    > {
        let (_, selected_schema) = selection::apply(value, schema, step, self.index, depth)?;
        let (BorrowedData::Array(values) | BorrowedData::Structure(values)) = value else {
            unreachable!()
        };
        let range = match step {
            AlternateAccessStep::Index(i) => {
                let i = usize::try_from(i).expect("validated index");
                i..i + 1
            }
            AlternateAccessStep::Component(name) => {
                let Some(BorrowedTypeDescription::Structure(components)) =
                    schema.map(BorrowedType::node)
                else {
                    unreachable!()
                };
                let i = components
                    .iter()
                    .position(|component| component.name == Some(name))
                    .expect("validated component");
                i..i + 1
            }
            AlternateAccessStep::IndexRange {
                low_index,
                number_of_elements,
            } => {
                let start = usize::try_from(low_index).expect("validated range");
                start..start + usize::try_from(number_of_elements).expect("validated count")
            }
            AlternateAccessStep::AllElements => 0..values.len(),
        };
        let child_schema = if matches!(
            step,
            AlternateAccessStep::IndexRange { .. } | AlternateAccessStep::AllElements
        ) {
            schema.and_then(|schema| match schema.node() {
                BorrowedTypeDescription::Array { element, .. } => Some(element),
                _ => None,
            })
        } else {
            selected_schema
        };
        Ok((values, range, child_schema))
    }
}
