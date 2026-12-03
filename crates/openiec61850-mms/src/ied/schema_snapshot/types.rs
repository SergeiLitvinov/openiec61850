//! One column-type capture/verification engine for DataSet and report-binding observers.
use super::columns::{self, Column};
use crate::{
    client::DataSetAttributes,
    ied::scl_values::{ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as Stage},
    variable_access::{
        ObjectName,
        type_description::{TypeDescription, TypeLimits, encode_type},
    },
};
use alloc::vec::Vec;

pub(crate) struct ColumnSchemas {
    columns: Vec<Column>,
    schemas: Vec<TypeDescription>,
    shapes: Vec<Vec<(usize, u32)>>,
    types: TypeLimits,
    maximum_octets: usize,
    octets: usize,
    cursor: usize,
    verifying: bool,
    complete: bool,
}
impl ColumnSchemas {
    pub(crate) fn new(
        directory: &DataSetAttributes,
        types: TypeLimits,
        maximum_octets: usize,
    ) -> Result<Self, D> {
        let columns = columns::capture(directory)?;
        if columns.is_empty() {
            return Err(D::new(
                Stage::MembersBefore,
                R::MemberCountMismatch,
                "empty observed DataSet",
            ));
        }
        Ok(Self {
            columns,
            schemas: Vec::new(),
            shapes: Vec::new(),
            types,
            maximum_octets,
            octets: 0,
            cursor: 0,
            verifying: false,
            complete: false,
        })
    }
    pub(crate) fn stage(&self) -> Stage {
        if self.verifying {
            Stage::MemberTypeAfter
        } else {
            Stage::MemberType
        }
    }
    pub(crate) fn member(&self) -> Option<usize> {
        (!self.complete).then_some(self.cursor)
    }
    pub(crate) fn name(&self) -> Option<ObjectName<'_>> {
        self.member()
            .and_then(|i| self.columns.get(i))
            .map(Column::name)
    }
    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }
    pub(crate) fn schemas(&self) -> &[TypeDescription] {
        &self.schemas
    }
    pub(crate) fn into_parts(self) -> (Vec<TypeDescription>, Vec<Option<u32>>) {
        (
            self.schemas,
            self.shapes
                .into_iter()
                .map(|shape| shape.last().map(|(_, n)| *n))
                .collect(),
        )
    }
    /// The internal hook preserves service-specific first-pass SCL cardinality admission before
    /// retaining/charging a schema. It is never called on repeated verification or after failure.
    pub(crate) fn accept(
        &mut self,
        description: &TypeDescription,
        check: impl FnOnce(usize, Option<u32>) -> Result<(), D>,
    ) -> Result<(), D> {
        let index = self.member().ok_or_else(|| {
            D::new(
                Stage::Admission,
                R::InvalidState,
                "completed column schemas",
            )
        })?;
        let stage = self.stage();
        let (kind, shape) = self.columns[index]
            .selected_type_shape(description)
            .map_err(|mut d| {
                d.stage = stage;
                d.at_member(index)
            })?;
        if self.verifying {
            if kind != &self.schemas[index] {
                return Err(D::new(
                    stage,
                    R::SchemaMismatch,
                    "DataSet column type changed during observation",
                )
                .at_member(index));
            }
            if shape != self.shapes[index] {
                let mut d = D::new(
                    stage,
                    R::ArrayCardinality,
                    "DataSet selected array shape changed during observation",
                )
                .at_member(index);
                if let Some(((selection, before), (_, after))) =
                    self.shapes[index].iter().zip(&shape).find(|(a, b)| a != b)
                {
                    d = d.at_selection(*selection);
                    d.detail.expected_count = Some(*before as usize);
                    d.detail.observed_count = Some(*after as usize);
                }
                return Err(d);
            }
        } else {
            check(index, shape.last().map(|(_, n)| *n))?;
            let mut encoded = Vec::new();
            encode_type(kind, self.types, &mut encoded).map_err(|_| {
                D::new(stage, R::Quota, "DataSet schema type limits").at_member(index)
            })?;
            self.octets = self
                .octets
                .checked_add(encoded.len())
                .filter(|n| *n <= self.maximum_octets)
                .ok_or_else(|| {
                    D::new(stage, R::Quota, "DataSet aggregate schema bytes").at_member(index)
                })?;
            self.schemas.push(kind.clone());
            self.shapes.push(shape);
        }
        self.cursor += 1;
        if self.cursor == self.columns.len() {
            if self.verifying {
                self.complete = true;
            } else {
                self.verifying = true;
                self.cursor = 0;
            }
        }
        Ok(())
    }
}
