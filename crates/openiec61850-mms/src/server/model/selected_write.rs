//! Caller-buffer staging for atomic local whole-object, path and projected-range writes.
use super::{CallerMmsModel, CallerMmsModelError, selection};
use crate::{
    data::{self, BorrowedData, BorrowedDataValues, DataLimits},
    variable_access::{
        AlternateAccessStep, BorrowedAlternateAccess, BorrowedVariables,
        type_description::{BorrowedType, BorrowedTypeDescription},
    },
    writer::{self, Writer},
};
use core::cell::Cell;
use openiec61850_ber::Tag;
mod branches;
mod logged;
mod prepared;
mod repeated;
pub use logged::{CallerMmsJournalRecord, CallerMmsLoggedWriteError};
pub use prepared::{
    CallerMmsCandidatePublication, CallerMmsCandidateReportError, CallerMmsCandidateReportPlan,
    CallerMmsEventBinding, CallerMmsEventError, CallerMmsEventTrigger, CallerMmsEventWorkspace,
    CallerMmsReportMemberMapping,
};
pub use prepared::{CallerMmsPreparedWrite, CallerMmsPublicationError, CallerMmsReportPublication};

/// One independent caller scratch buffer for a complete candidate model value.
/// Scratch may change on a failed batch; retained model bytes remain unchanged.
#[derive(Debug)]
pub struct CallerMmsWriteBuffer<'a> {
    bytes: &'a mut [u8],
    length: usize,
    branch_scratch: Option<&'a mut [u8]>,
}
impl<'a> CallerMmsWriteBuffer<'a> {
    /// Start unused without clearing bytes.
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self {
            bytes,
            length: 0,
            branch_scratch: None,
        }
    }
    /// Start unused with a second buffer for sequential experimental branch overlays.
    /// Each buffer must fit a complete intermediate candidate; neither is cleared.
    pub const fn with_branch_scratch(bytes: &'a mut [u8], branch_scratch: &'a mut [u8]) -> Self {
        Self {
            bytes,
            length: 0,
            branch_scratch: Some(branch_scratch),
        }
    }
    /// Recover both buffers and the last fully validated complete candidate length.
    pub fn into_buffers(self) -> (&'a mut [u8], Option<&'a mut [u8]>, usize) {
        (self.bytes, self.branch_scratch, self.length)
    }
    /// Available candidate byte capacity.
    pub const fn capacity(&self) -> usize {
        self.bytes.len()
    }
    /// Last fully validated candidate, independent of request/model storage.
    /// This view is not authorization or a resumable commit token.
    pub fn prepared(&self) -> Option<&[u8]> {
        if self.length == 0 {
            None
        } else {
            Some(&self.bytes[..self.length])
        }
    }
    pub(in crate::server) fn stage<E>(
        &mut self,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<(), E> {
        self.length = 0;
        self.length = encode(self.bytes)?;
        Ok(())
    }
    /// Stage one complete selected replacement using the original model overlay/branch engines.
    /// Validates the whole resulting parent against original retained schema/Data/storage limits.
    /// Scratch may change on refusal; retained bytes never do. This grants no remote authority.
    /// # Errors
    /// Invalid proposed Data, unsupported/overlapping selection, schema/work/quota/capacity refusal.
    pub fn prepare_value(
        &mut self,
        retained: &super::CallerMmsValue<'_, '_>,
        selection: Option<BorrowedAlternateAccess<'_>>,
        proposed: BorrowedData<'_>,
        limits: CallerMmsWriteLimits,
    ) -> Result<(), CallerMmsModelError> {
        writer::measured(|w| data::encode_borrowed_data(proposed, limits.data, w)).map_err(
            |error| CallerMmsModelError::Value {
                index: 0,
                error: error.into(),
            },
        )?;
        let source = retained
            .value()
            .map_err(|error| CallerMmsModelError::Value { index: 0, error })?;
        self.length = 0;
        let work = Cell::new(0);
        let replacement = Replacement {
            index: 0,
            limits,
            proposed,
            work: &work,
        };
        if let Some(BorrowedAlternateAccess::Branches(branches)) = selection {
            return self.prepare_branches(retained, branches, source, replacement);
        }
        let encode = |w: &mut Writer<'_>| {
            let work = Cell::new(0);
            Replacement {
                work: &work,
                ..replacement
            }
            .select(source, retained.schema(), selection, w)
        };
        let required = writer::measured(encode)?;
        if required > limits.max_candidate_bytes {
            return Err(CallerMmsModelError::Limit {
                resource: "write candidate bytes",
                maximum: limits.max_candidate_bytes,
            });
        }
        let length = writer::encode_into(self.bytes, encode)?;
        retained
            .validate_encoded(&self.bytes[..length])
            .map_err(|error| CallerMmsModelError::Value { index: 0, error })?;
        self.length = length;
        Ok(())
    }
    /// Recover scratch bytes and last validated prefix length without clearing them.
    pub fn into_storage(self) -> (&'a mut [u8], usize) {
        (self.bytes, self.length)
    }
}
/// Explicit proposed-value, complete candidate and deterministic traversal limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsWriteLimits {
    /// Complete incoming proposed value validation limits.
    pub data: DataLimits,
    /// Maximum complete staged candidate bytes per target object.
    pub max_candidate_bytes: usize,
    /// Maximum selected path/leaf visits across sizing/emission in one encoder pass.
    /// For branches this also bounds pairwise overlap checks and all sequential overlays together.
    /// Repeated-parent opt-in shares one budget across all overlap audits and overlays.
    /// Retained model Data/schema quotas separately bound complete source/candidate values.
    pub max_projection_work: usize,
    /// Opt in to provisional ordered Structure replacements for AlternateAccess branches.
    /// Labels are metadata; overlapping targets and duplicate labels are rejected.
    pub allow_branch_structure: bool,
    /// Opt in to disjoint ordinary selections of a repeated parent in one local transaction.
    /// Whole-object overlap remains rejected; branches also require branch Structure opt-in.
    /// Each original member needs scratch fitting the complete final parent candidate.
    pub allow_repeated_parent: bool,
}
impl Default for CallerMmsWriteLimits {
    fn default() -> Self {
        Self {
            data: DataLimits::default(),
            max_candidate_bytes: 65_536,
            max_projection_work: 1_000_000,
            allow_branch_structure: false,
            allow_repeated_parent: false,
        }
    }
}
// Only the trusted process entry point may bypass the registered peer writable flag.
#[derive(Clone, Copy)]
enum AssignmentSource {
    Peer,
    Process,
}
impl CallerMmsModel<'_, '_, '_, '_> {
    /// Stage a complete selected Write and require aggregate/member permission before commit.
    /// All request/model/candidate failures precede policy callbacks. Denial preserves retained
    /// model bytes/metadata; scratch and policy effects may change. Defaults are explicit deny.
    /// # Errors
    /// Complete staging failure or aggregate/member access denial.
    /// # Panics
    /// Only if internal immutable staging/model invariants are violated.
    pub fn write_selected_authorized_atomic(
        &mut self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &mut [CallerMmsWriteBuffer<'_>],
        policy: &mut impl super::CallerMmsAccessPolicy,
    ) -> Result<(), CallerMmsModelError> {
        self.prepare_selected_authorized_write(variables, values, limits, scratch, policy)?
            .commit();
        Ok(())
    }
    /// Stage complete candidates in caller buffers, then atomically commit the whole local batch.
    /// Supports whole objects, Index/Component and nested paths, ranges/AllElements and per-element
    /// range continuations. Repeated parent objects require explicit disjoint-selection opt-in.
    /// Experimental branch Structure writes require explicit opt-in and disjoint targets.
    /// Multiple branches require a second caller buffer for sequential overlays.
    /// Every Result failure preserves all retained model bytes/lengths; scratch may change.
    /// Unused scratch slots and committed model tails survive. Scratch bytes beyond every
    /// intermediate encoded/copied prefix are untouched; earlier larger candidates may remain.
    /// This explicit local transaction policy does not establish normative MMS Write atomicity.
    /// No allocator/callback/event hook runs between staging validation and deterministic commit.
    /// # Errors
    /// Full specification/count/quota, scratch slot/byte capacity, duplicate/unknown/read-only targets,
    /// unsupported/invalid selections, proposed Data, candidate schema/model limits or work budget.
    /// # Panics
    /// Only if internal immutable input/model/scratch invariants change between preflight and commit.
    pub fn write_selected_atomic(
        &mut self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &mut [CallerMmsWriteBuffer<'_>],
    ) -> Result<(), CallerMmsModelError> {
        self.prepare_selected(variables, values, limits, scratch)?;
        self.commit_selected(variables, scratch);
        Ok(())
    }
    fn commit_selected(
        &mut self,
        variables: BorrowedVariables<'_>,
        scratch: &[CallerMmsWriteBuffer<'_>],
    ) {
        for (index, (variable, buffer)) in variables.iter().zip(scratch.iter()).enumerate() {
            if variables
                .iter()
                .skip(index + 1)
                .any(|other| other.name == variable.name)
            {
                continue;
            }
            self.rows
                .iter_mut()
                .find(|row| row.name == variable.name)
                .expect("validated selected write target")
                .value
                .set_encoded(&buffer.bytes[..buffer.length])
                .expect("fully staged immutable write candidate");
        }
    }
    fn preflight_selected(
        &self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch_count: usize,
        source: AssignmentSource,
    ) -> Result<(), CallerMmsModelError> {
        self.validate_specifications(variables, self.limits.max_write_items)?;
        if variables.len() != values.len() {
            return Err(CallerMmsModelError::ValueCount {
                expected: variables.len(),
                actual: values.len(),
            });
        }
        if scratch_count < variables.len() {
            return Err(CallerMmsModelError::WriteStorage {
                required: variables.len(),
            });
        }
        for (index, variable) in variables.iter().enumerate() {
            if !limits.allow_repeated_parent
                && let Some(first) = variables
                    .iter()
                    .take(index)
                    .position(|other| other.name == variable.name)
            {
                return Err(CallerMmsModelError::Duplicate {
                    first,
                    second: index,
                });
            }
            let writable = self
                .writable(variable.name)
                .ok_or(CallerMmsModelError::UnknownObject(index))?;
            if matches!(source, AssignmentSource::Peer) && !writable {
                return Err(CallerMmsModelError::ReadOnly(index));
            }
        }
        Ok(())
    }
    fn prepare_selected(
        &self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &mut [CallerMmsWriteBuffer<'_>],
    ) -> Result<(), CallerMmsModelError> {
        self.stage_assignments(variables, values, limits, scratch, AssignmentSource::Peer)
    }
    fn stage_assignments(
        &self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &mut [CallerMmsWriteBuffer<'_>],
        source: AssignmentSource,
    ) -> Result<(), CallerMmsModelError> {
        self.preflight_selected(variables, values, limits, scratch.len(), source)?;
        let shared_work = Cell::new(0);
        self.audit_repeated(variables, limits, &shared_work)?;
        for (index, (variable, proposed)) in variables.iter().zip(values.iter()).enumerate() {
            let previous = variables
                .iter()
                .take(index)
                .enumerate()
                .filter(|(_, other)| other.name == variable.name)
                .map(|(position, _)| position)
                .last();
            let (earlier, current) = scratch.split_at_mut(index);
            let buffer = &mut current[0];
            let retained = self
                .get(variable.name)
                .expect("validated selected write target");
            let source = if let Some(previous) = previous {
                data::decode_data_borrowed_with_limits(
                    earlier[previous]
                        .prepared()
                        .expect("validated prior candidate"),
                    retained.data_limits(),
                )
                .map_err(|error| CallerMmsModelError::Value {
                    index,
                    error: error.into(),
                })?
            } else {
                retained
                    .value()
                    .map_err(|error| CallerMmsModelError::Value { index, error })?
            };
            writer::measured(|writer| data::encode_borrowed_data(proposed, limits.data, writer))
                .map_err(|error| CallerMmsModelError::Value {
                    index,
                    error: error.into(),
                })?;
            buffer.length = 0;
            if let Some(BorrowedAlternateAccess::Branches(branches)) = variable.alternate_access {
                let local_work = Cell::new(0);
                buffer.prepare_branches(
                    retained,
                    branches,
                    source,
                    Replacement {
                        index,
                        limits,
                        proposed,
                        work: if limits.allow_repeated_parent {
                            &shared_work
                        } else {
                            &local_work
                        },
                    },
                )?;
                continue;
            }
            let encode = |writer: &mut Writer<'_>| {
                let local_work = Cell::new(0);
                let work = if limits.allow_repeated_parent {
                    &shared_work
                } else {
                    &local_work
                };
                let replacement = Replacement {
                    index,
                    limits,
                    proposed,
                    work,
                };
                replacement.select(source, retained.schema(), variable.alternate_access, writer)
            };
            let required = writer::measured(encode)?;
            if required > limits.max_candidate_bytes {
                return Err(CallerMmsModelError::Limit {
                    resource: "write candidate bytes",
                    maximum: limits.max_candidate_bytes,
                });
            }
            let length = writer::encode_into(buffer.bytes, encode)?;
            retained
                .validate_encoded(&buffer.bytes[..length])
                .map_err(|error| CallerMmsModelError::Value { index, error })?;
            buffer.length = length;
        }
        if limits.allow_repeated_parent {
            Self::finish_repeated(variables, scratch)?;
        }
        Ok(())
    }
}
#[derive(Clone, Copy)]
struct Replacement<'a, 'value> {
    index: usize,
    limits: CallerMmsWriteLimits,
    proposed: BorrowedData<'value>,
    work: &'a Cell<usize>,
}
#[derive(Clone, Copy)]
struct Range<'a> {
    values: BorrowedDataValues<'a>,
    start: usize,
    count: usize,
}
impl Replacement<'_, '_> {
    fn select(
        &self,
        value: BorrowedData<'_>,
        schema: Option<BorrowedType<'_>>,
        access: Option<BorrowedAlternateAccess<'_>>,
        writer: &mut Writer<'_>,
    ) -> Result<(), CallerMmsModelError> {
        match access {
            None => self.path(value, schema, core::iter::empty(), 0, writer),
            Some(BorrowedAlternateAccess::Selection(step)) => {
                self.path(value, schema, core::iter::once(step), 0, writer)
            }
            Some(BorrowedAlternateAccess::Path(path)) => {
                self.path(value, schema, path.iter(), 0, writer)
            }
            Some(BorrowedAlternateAccess::Branches(_)) => {
                Err(CallerMmsModelError::UnsupportedSelection(self.index))
            }
        }
    }
    fn path<'step>(
        &self,
        value: BorrowedData<'_>,
        schema: Option<BorrowedType<'_>>,
        mut steps: impl Iterator<Item = AlternateAccessStep<'step>> + Clone,
        depth: usize,
        writer: &mut Writer<'_>,
    ) -> Result<(), CallerMmsModelError> {
        let work = self
            .work
            .get()
            .checked_add(1)
            .ok_or(CallerMmsModelError::Limit {
                resource: "write projection work",
                maximum: self.limits.max_projection_work,
            })?;
        if work > self.limits.max_projection_work {
            return Err(CallerMmsModelError::Limit {
                resource: "write projection work",
                maximum: self.limits.max_projection_work,
            });
        }
        self.work.set(work);
        let Some(step) = steps.next() else {
            return data::write_data_fragment(self.proposed, writer)
                .map_err(|error| CallerMmsModelError::Response(error.into()));
        };
        let (selected, selected_schema) = selection::apply(value, schema, step, self.index, depth)?;
        if matches!(
            step,
            AlternateAccessStep::IndexRange { .. } | AlternateAccessStep::AllElements
        ) {
            let (BorrowedData::Array(values), BorrowedData::Array(selected)) = (value, selected)
            else {
                unreachable!()
            };
            let start = match step {
                AlternateAccessStep::IndexRange { low_index, .. } => {
                    usize::try_from(low_index).expect("validated range start")
                }
                _ => 0,
            };
            return self.range(
                Range {
                    values,
                    start,
                    count: selected.len(),
                },
                schema,
                &steps,
                depth,
                writer,
            );
        }
        let (position, tag, values) = match (step, value) {
            (AlternateAccessStep::Index(index), BorrowedData::Array(values)) => (
                usize::try_from(index).expect("validated array index"),
                data::ARRAY,
                values,
            ),
            (AlternateAccessStep::Component(name), BorrowedData::Structure(values)) => {
                let Some(BorrowedTypeDescription::Structure(components)) =
                    schema.map(BorrowedType::node)
                else {
                    unreachable!()
                };
                (
                    components
                        .iter()
                        .position(|component| component.name == Some(name))
                        .expect("validated component"),
                    data::STRUCTURE,
                    values,
                )
            }
            _ => unreachable!(),
        };
        Self::container(tag, writer, |writer| {
            for (index, child) in values.iter().enumerate() {
                if index == position {
                    self.path(selected, selected_schema, steps.clone(), depth + 1, writer)?;
                } else {
                    data::write_data_fragment(child, writer)
                        .map_err(|error| CallerMmsModelError::Response(error.into()))?;
                }
            }
            Ok(())
        })
    }
    fn range<'step>(
        &self,
        range: Range<'_>,
        schema: Option<BorrowedType<'_>>,
        steps: &(impl Iterator<Item = AlternateAccessStep<'step>> + Clone),
        depth: usize,
        writer: &mut Writer<'_>,
    ) -> Result<(), CallerMmsModelError> {
        let BorrowedData::Array(proposed) = self.proposed else {
            return Err(CallerMmsModelError::Selection {
                index: self.index,
                step: depth,
                reason: super::CallerMmsSelectionFailure::ExpectedArrayReplacement,
            });
        };
        if proposed.len() != range.count {
            return Err(CallerMmsModelError::ReplacementCount {
                index: self.index,
                step: depth,
                expected: range.count,
                actual: proposed.len(),
            });
        }
        let element_schema = schema.and_then(|schema| match schema.node() {
            BorrowedTypeDescription::Array { element, .. } => Some(element),
            _ => None,
        });
        if range.count == 0 {
            selection::validate_empty_continuation(element_schema, (*steps).clone(), self.index)?;
        }
        Self::container(data::ARRAY, writer, |writer| {
            let mut replacements = proposed.iter();
            for (index, child) in range.values.iter().enumerate() {
                if (range.start..range.start + range.count).contains(&index) {
                    let replacement = Self {
                        proposed: replacements.next().expect("validated range count"),
                        ..*self
                    };
                    replacement.path(child, element_schema, (*steps).clone(), depth + 1, writer)?;
                } else {
                    data::write_data_fragment(child, writer)
                        .map_err(|error| CallerMmsModelError::Response(error.into()))?;
                }
            }
            Ok(())
        })
    }
    fn container(
        tag: Tag,
        writer: &mut Writer<'_>,
        contents: impl Fn(&mut Writer<'_>) -> Result<(), CallerMmsModelError>,
    ) -> Result<(), CallerMmsModelError> {
        let length = writer::measured(&contents)?;
        writer.header(tag, length)?;
        contents(writer)
    }
}
