//! Bounded projected Read emission over the common two-pass wire engines.
use super::{CallerMmsModel, CallerMmsModelError, selection};
use crate::{
    data::{self, BorrowedData, BorrowedDataValues, DataLimits},
    variable_access::{
        self, AlternateAccessStep, BorrowedAlternateAccess, BorrowedVariables, VariableAccessError,
        VariableAccessLimits,
        type_description::{BorrowedType, BorrowedTypeDescription},
    },
    writer::{self, Writer},
};
use core::cell::Cell;
use openiec61850_ber::{SliceEncodeError, Tag};

/// Output and traversal budgets for projected caller-model Read responses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsReadLimits {
    /// Complete selected Data limits per result, including synthetic containers and repeated branches.
    pub data: DataLimits,
    /// Maximum complete confirmed response bytes.
    pub max_response_bytes: usize,
    /// Maximum path/leaf visits across sizing and emission in one encoder pass.
    /// This is a deterministic traversal budget, not a wall-clock deadline.
    pub max_projection_work: usize,
    /// Opt into the provisional local ordered-Structure interpretation of named/multiple branches.
    /// Branch labels are metadata; result fields retain branch order. Default is false.
    pub allow_branch_structure: bool,
}
impl Default for CallerMmsReadLimits {
    fn default() -> Self {
        Self {
            data: DataLimits::default(),
            max_response_bytes: 65_536,
            max_projection_work: 1_000_000,
            allow_branch_structure: false,
        }
    }
}
impl From<VariableAccessError> for CallerMmsModelError {
    fn from(error: VariableAccessError) -> Self {
        Self::Response(error)
    }
}
impl From<SliceEncodeError> for CallerMmsModelError {
    fn from(error: SliceEncodeError) -> Self {
        Self::Response(error.into())
    }
}
impl CallerMmsModel<'_, '_, '_, '_> {
    /// Encode one retained model projection as standalone MMS Data, without a Write.
    /// Uses the same name/schema/selection and output/Data/work limits as projected Read.
    /// Errors preserve the complete output; success preserves its unused tail. This local
    /// model view does not authorize a remote destination or run an access-policy callback.
    /// # Errors
    /// Invalid specification/unknown object, schema/selection/quota or short output.
    pub fn encode_member_projection_into(
        &self,
        variable: crate::variable_access::BorrowedVariableSpecification<'_>,
        limits: CallerMmsReadLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelError> {
        self.validate_specifications(
            BorrowedVariables::from_slice(&[variable]),
            self.limits.max_read_items,
        )?;
        let retained = self
            .get(variable.name)
            .ok_or(CallerMmsModelError::UnknownObject(0))?;
        let value = retained
            .value()
            .map_err(|error| CallerMmsModelError::Value { index: 0, error })?;
        encode_projection_into(
            value,
            retained.schema(),
            variable.alternate_access,
            0,
            limits,
            output,
        )
    }
    /// Validate projected members and calculate complete response capacity without changing memory.
    /// Supports range continuations; branch aggregation requires explicit provisional opt-in.
    /// # Errors
    /// Full specifications/model lookup/selection, output Data/size/work limits or duplicate branch labels.
    pub fn measure_read_response(
        &self,
        invoke_id: u32,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
    ) -> Result<usize, CallerMmsModelError> {
        self.measure_read_response_fields(invoke_id, variables, limits, None)
    }
    pub(crate) fn measure_read_response_fields(
        &self,
        invoke_id: u32,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
        specification_limits: Option<VariableAccessLimits>,
    ) -> Result<usize, CallerMmsModelError> {
        self.validate_specifications(variables, self.limits.max_read_items)?;
        let required = writer::measured(|writer| {
            self.encode_projected(invoke_id, variables, limits, specification_limits, writer)
        })?;
        limit(required, limits.max_response_bytes, "Read response bytes")?;
        Ok(required)
    }
    /// Encode all selected results straight into caller bytes without temporary Data/result arrays.
    /// Every Result failure preserves all output/model bytes; success preserves the unused output tail.
    /// Sizing and emission use immutable validated inputs and independent deterministic work budgets.
    /// Recursion follows bounded request/output depth; select limits for the target's stack budget.
    /// # Errors
    /// Same full preflight as measure_read_response, or insufficient complete output capacity.
    pub fn encode_read_response_into(
        &self,
        invoke_id: u32,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelError> {
        self.encode_read_response_fields(invoke_id, variables, limits, None, output)
    }
    pub(crate) fn encode_read_response_fields(
        &self,
        invoke_id: u32,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
        specification_limits: Option<VariableAccessLimits>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelError> {
        let required =
            self.measure_read_response_fields(invoke_id, variables, limits, specification_limits)?;
        if output.len() < required {
            return Err(SliceEncodeError::BufferTooSmall { required }.into());
        }
        writer::encode_into(output, |writer| {
            self.encode_projected(invoke_id, variables, limits, specification_limits, writer)
        })
    }
    fn encode_projected(
        &self,
        id: u32,
        variables: BorrowedVariables<'_>,
        limits: CallerMmsReadLimits,
        specification_limits: Option<VariableAccessLimits>,
        writer: &mut Writer<'_>,
    ) -> Result<(), CallerMmsModelError> {
        let work = Cell::new(0);
        let results = |writer: &mut Writer<'_>| {
            for (index, variable) in variables.iter().enumerate() {
                let retained = self
                    .get(variable.name)
                    .ok_or(CallerMmsModelError::UnknownObject(index))?;
                let value = retained
                    .value()
                    .map_err(|error| CallerMmsModelError::Value { index, error })?;
                let projection = Projection {
                    index,
                    limits,
                    work: &work,
                };
                let selected = |writer: &mut Writer<'_>| {
                    projection.select(
                        value,
                        retained.schema(),
                        variable.alternate_access,
                        &mut 0,
                        writer,
                    )
                };
                let size = writer::measured(selected)?;
                limit(size, limits.data.max_encoded_size, "selected Data bytes")?;
                selected(writer)?;
            }
            Ok(())
        };
        variable_access::borrowed::encode_read_response_with(
            id,
            specification_limits
                .map(|_| variable_access::BorrowedVariableAccess::ListOfVariables(variables)),
            variables.len(),
            specification_limits.unwrap_or(VariableAccessLimits {
                max_items: self.limits.max_read_items,
                ..Default::default()
            }),
            results,
            writer,
        )
    }
}
fn limit(value: usize, maximum: usize, resource: &'static str) -> Result<(), CallerMmsModelError> {
    if value > maximum {
        Err(CallerMmsModelError::Limit { resource, maximum })
    } else {
        Ok(())
    }
}
pub(in crate::server) fn encode_projection_into(
    value: BorrowedData<'_>,
    schema: Option<BorrowedType<'_>>,
    selection: Option<BorrowedAlternateAccess<'_>>,
    index: usize,
    limits: CallerMmsReadLimits,
    output: &mut [u8],
) -> Result<usize, CallerMmsModelError> {
    let encode = |writer: &mut Writer<'_>| {
        let work = Cell::new(0);
        Projection {
            index,
            limits,
            work: &work,
        }
        .select(value, schema, selection, &mut 0, writer)
    };
    let required = writer::measured(encode)?;
    limit(
        required,
        limits.data.max_encoded_size,
        "selected Data bytes",
    )?;
    limit(
        required,
        limits.max_response_bytes,
        "selected Data output bytes",
    )?;
    if output.len() < required {
        return Err(SliceEncodeError::BufferTooSmall { required }.into());
    }
    writer::encode_into(output, encode)
}
#[derive(Clone, Copy)]
struct Position {
    step: usize,
    depth: usize,
}
#[derive(Clone, Copy)]
struct Projection<'a> {
    index: usize,
    limits: CallerMmsReadLimits,
    work: &'a Cell<usize>,
}
impl Projection<'_> {
    fn visit(self) -> Result<(), CallerMmsModelError> {
        let next = self
            .work
            .get()
            .checked_add(1)
            .ok_or(CallerMmsModelError::Limit {
                resource: "projection work",
                maximum: self.limits.max_projection_work,
            })?;
        limit(next, self.limits.max_projection_work, "projection work")?;
        self.work.set(next);
        Ok(())
    }
    fn select(
        self,
        value: BorrowedData<'_>,
        schema: Option<BorrowedType<'_>>,
        access: Option<BorrowedAlternateAccess<'_>>,
        count: &mut usize,
        writer: &mut Writer<'_>,
    ) -> Result<(), CallerMmsModelError> {
        let position = Position { step: 0, depth: 0 };
        match access {
            None => self.path(value, schema, core::iter::empty(), position, count, writer),
            Some(BorrowedAlternateAccess::Selection(step)) => self.path(
                value,
                schema,
                core::iter::once(step),
                position,
                count,
                writer,
            ),
            Some(BorrowedAlternateAccess::Path(path)) => {
                self.path(value, schema, path.iter(), position, count, writer)
            }
            Some(BorrowedAlternateAccess::Branches(branches)) => {
                if !self.limits.allow_branch_structure || branches.is_empty() {
                    return Err(CallerMmsModelError::UnsupportedSelection(self.index));
                }
                for (second, branch) in branches.iter().enumerate() {
                    if let Some(name) = branch.component_name
                        && let Some(first) = branches
                            .iter()
                            .take(second)
                            .position(|other| other.component_name == Some(name))
                    {
                        return Err(CallerMmsModelError::DuplicateBranchName {
                            index: self.index,
                            first,
                            second,
                        });
                    }
                }
                self.container(data::STRUCTURE, 0, count, writer, |writer, count| {
                    for branch in branches.iter() {
                        self.path(
                            value,
                            schema,
                            branch.path.iter(),
                            Position { step: 0, depth: 1 },
                            count,
                            writer,
                        )?;
                    }
                    Ok(())
                })
            }
        }
    }
    fn path<'step>(
        self,
        value: BorrowedData<'_>,
        schema: Option<BorrowedType<'_>>,
        mut steps: impl Iterator<Item = AlternateAccessStep<'step>> + Clone,
        position: Position,
        count: &mut usize,
        writer: &mut Writer<'_>,
    ) -> Result<(), CallerMmsModelError> {
        self.visit()?;
        let Some(step) = steps.next() else {
            data::validate_data_fragment(value, position.depth, count, self.limits.data)
                .map_err(|error| CallerMmsModelError::Response(error.into()))?;
            return data::write_data_fragment(value, writer)
                .map_err(|error| CallerMmsModelError::Response(error.into()));
        };
        let (selected, child_schema) =
            selection::apply(value, schema, step, self.index, position.step)?;
        let next = Position {
            step: position.step + 1,
            depth: position.depth,
        };
        if matches!(
            step,
            AlternateAccessStep::IndexRange { .. } | AlternateAccessStep::AllElements
        ) {
            let BorrowedData::Array(values) = selected else {
                unreachable!()
            };
            let element_schema = schema.and_then(|schema| match schema.node() {
                BorrowedTypeDescription::Array { element, .. } => Some(element),
                _ => None,
            });
            if values.is_empty() {
                selection::validate_empty_continuation(element_schema, steps.clone(), self.index)?;
            }
            self.container(
                data::ARRAY,
                position.depth,
                count,
                writer,
                |writer, count| {
                    for element in values.iter() {
                        self.path(
                            element,
                            element_schema,
                            steps.clone(),
                            Position {
                                depth: next.depth + 1,
                                ..next
                            },
                            count,
                            writer,
                        )?;
                    }
                    Ok(())
                },
            )
        } else {
            self.path(selected, child_schema, steps, next, count, writer)
        }
    }
    fn container(
        self,
        tag: Tag,
        depth: usize,
        count: &mut usize,
        writer: &mut Writer<'_>,
        contents: impl Fn(&mut Writer<'_>, &mut usize) -> Result<(), CallerMmsModelError>,
    ) -> Result<(), CallerMmsModelError> {
        data::validate_data_fragment(
            BorrowedData::Array(BorrowedDataValues::from_slice(&[])),
            depth,
            count,
            self.limits.data,
        )
        .map_err(|error| CallerMmsModelError::Response(error.into()))?;
        let mut sizing_count = *count;
        let size = writer::measured(|writer| contents(writer, &mut sizing_count))?;
        writer.header(tag, size)?;
        contents(writer, count)
    }
}
