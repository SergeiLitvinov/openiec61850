//! Explicit numeric source binding; no conventional field names or IEC unit codes are inferred.
use super::{EngineeringWork, SclPhysicalDefinition, SclPhysicalError, SourceSpan};
use alloc::vec::Vec;
use openiec61850_mms::iec_values::measurement::IntegerPolicy;
use openiec61850_scl::engineering::inspection::{
    InspectionDocument, InspectionTypeView, InstanceArraySelection, InstanceNumericValue,
    InstanceValueOrigin, InstanceValueSelection,
};

/// Caller-selected meaning of a numeric engineering parameter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SclPhysicalParameterField {
    /// Replace the positive finite multiplicative scale.
    Scale,
    /// Replace the finite additive offset.
    Offset,
    /// Replace the positive finite per-unit base.
    Base,
}
/// Explicit parameter selection in the original immutable mapping source.
#[derive(Clone, Copy, Debug)]
pub struct SclPhysicalParameter<'a> {
    /// Index in the supplied measurement specifications.
    pub measurement: usize,
    /// Explicit destination field; duplicate destinations refuse the whole preparation.
    pub field: SclPhysicalParameterField,
    /// Original FCDA node index in this source's document.
    pub fcda: usize,
    /// Explicit intermediate array selections, never inferred from neighboring members.
    pub choices: &'a [InstanceArraySelection],
    /// Exact instance/default and setting-group policy.
    pub selection: InstanceValueSelection,
}
/// Immutable historical source evidence; meaningful only with mapping.document().
#[derive(Clone, Copy, Debug)]
pub struct SclPhysicalParameterProvenance {
    /// Original measurement index.
    pub measurement: usize,
    /// Explicit assigned meaning.
    pub field: SclPhysicalParameterField,
    /// Original FCDA node index; usize::MAX for an explicit ObjRef parameter.
    pub fcda: usize,
    /// Original scalar DA/BDA declaration.
    pub declaration: usize,
    /// Original selected Val node.
    pub value_node: usize,
    /// Original lexical content span, including XML syntax.
    pub source: SourceSpan,
    /// Instance or explicitly allowed template origin.
    pub origin: InstanceValueOrigin,
    /// Exact setting-group selection.
    pub setting_group: Option<u32>,
    /// Original typed number, before conversion to mapping binary64.
    pub number: InstanceNumericValue,
    /// Integer conversion rounded, only under the explicit AllowRounding policy.
    pub rounded: bool,
}
pub(super) fn apply(
    parameters: &[SclPhysicalParameter<'_>],
    definitions: &mut [SclPhysicalDefinition],
    original: &InspectionDocument,
    view: InspectionTypeView<'_>,
    work: &mut EngineeringWork<'_>,
) -> Result<Vec<SclPhysicalParameterProvenance>, SclPhysicalError> {
    let mut retained = Vec::new();
    for (index, parameter) in parameters.iter().enumerate() {
        let definition = definitions
            .get_mut(parameter.measurement)
            .ok_or(SclPhysicalError::Argument("parameter measurement"))?;
        for prior in &parameters[..index] {
            work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
            if prior.measurement == parameter.measurement && prior.field == parameter.field {
                return Err(SclPhysicalError::Conflict(parameter.measurement));
            }
        }
        let id = original
            .node_id(parameter.fcda)
            .ok_or(SclPhysicalError::Argument("parameter FCDA"))?;
        let node = original.node(id)?;
        work.checkpoint(
            node.opening,
            core::mem::size_of::<SclPhysicalParameterProvenance>().saturating_add(
                parameter
                    .choices
                    .len()
                    .saturating_mul(core::mem::size_of::<InstanceArraySelection>()),
            ),
        )?;
        let result =
            view.fcda_numeric_metadata_with_work(id, parameter.choices, parameter.selection, work)?;
        let number = result
            .number
            .map_err(|_| SclPhysicalError::Unsupported(parameter.fcda))?;
        let ln = result
            .source
            .logical_node
            .ok_or(SclPhysicalError::Unsupported(parameter.fcda))?;
        if ln.index() != definition.value.logical_node {
            return Err(SclPhysicalError::Conflict(parameter.measurement));
        }
        let row = &result.source.rows[0];
        let value = row
            .value
            .as_ref()
            .ok_or(SclPhysicalError::Unsupported(parameter.fcda))?;
        let rounded = assign(definition, parameter.field, number)?;
        retained.push(SclPhysicalParameterProvenance {
            measurement: parameter.measurement,
            field: parameter.field,
            fcda: parameter.fcda,
            declaration: row.declaration.index(),
            value_node: value.node.index(),
            source: value.source,
            origin: row.value_origin,
            setting_group: value.setting_group,
            number,
            rounded,
        });
    }
    Ok(retained)
}
pub(super) fn assign(
    definition: &mut SclPhysicalDefinition,
    field: SclPhysicalParameterField,
    number: InstanceNumericValue,
) -> Result<bool, SclPhysicalError> {
    let (converted, rounded) = numeric(number);
    if rounded && definition.mapping.integers != IntegerPolicy::AllowRounding {
        return Err(SclPhysicalError::Argument("inexact numeric parameter"));
    }
    match field {
        SclPhysicalParameterField::Scale => definition.mapping.scale = converted,
        SclPhysicalParameterField::Offset => definition.mapping.offset = converted,
        SclPhysicalParameterField::Base => definition.mapping.base = Some(converted),
    }
    definition
        .mapping
        .validate()
        .map_err(|_| SclPhysicalError::Argument("invalid numeric parameter"))?;
    Ok(rounded)
}
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "wide integer round trip detects every binary64 conversion loss including saturating i64/u64 endpoints"
)]
fn numeric(value: InstanceNumericValue) -> (f64, bool) {
    match value {
        InstanceNumericValue::Signed(value) => {
            let number = value as f64;
            (number, number as i128 != i128::from(value))
        }
        InstanceNumericValue::Unsigned(value) => {
            let number = value as f64;
            (number, number as u128 != u128::from(value))
        }
        InstanceNumericValue::Float32(value) => (f64::from(value), false),
        InstanceNumericValue::Float64(value) => (value, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn integer_parameter_rounding_detects_saturating_endpoints_and_precision_loss() {
        for (value, rounded) in [
            (InstanceNumericValue::Unsigned(u64::MAX), true),
            (InstanceNumericValue::Signed(i64::MAX), true),
            (InstanceNumericValue::Signed(i64::MIN), false),
            (InstanceNumericValue::Signed(9_007_199_254_740_993), true),
            (InstanceNumericValue::Unsigned(42), false),
        ] {
            assert_eq!(numeric(value).1, rounded);
        }
    }
}
