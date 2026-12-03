//! Explicit numeric source parameters; no unit enumeration, CDC or live authority inference.
use super::{
    EngineeringError, EngineeringWork, InspectionNodeId, InspectionTypeView,
    InstanceArraySelection, InstancePage, InstanceRow, InstanceState, InstanceValueOrigin,
    InstanceValueSelection,
};

/// Original numeric representation, without integer-to-float rounding.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum InstanceNumericValue {
    /// Original signed integer.
    Signed(i64),
    /// Original unsigned integer.
    Unsigned(u64),
    /// Parsed original FLOAT32, retaining signed zero.
    Float32(f32),
    /// Parsed original FLOAT64, retaining signed zero.
    Float64(f64),
}
/// Numeric extraction refusal; original inspection evidence remains available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstanceNumericRefusal {
    /// Unresolved source or declaration path.
    Path,
    /// Not exactly one explicitly scoped primitive.
    Scope,
    /// Original instance path is not uniquely present/absent.
    Instance(InstanceState),
    /// No valid exact instance/default value was selected.
    Origin(InstanceValueOrigin),
    /// Enum, Boolean, string, legacy wide integer or other unsupported numeric type.
    UnsupportedType,
    /// Nonfinite, invalid or underflowed numeric input.
    InvalidNumber,
}
/// Complete bounded source query and its independent numeric interpretation.
/// Neither success nor field names grant physical/source/standard authority.
#[derive(Debug)]
pub struct InstanceNumericMetadata<'a> {
    /// Original declaration, trace, lexical bytes, spans and exact value origin.
    pub source: InstancePage<'a>,
    /// Parsed number or explicit refusal; no fallback on an invalid instance.
    pub number: Result<InstanceNumericValue, InstanceNumericRefusal>,
}
impl<'a> InspectionTypeView<'a> {
    /// Extract one explicitly selected numeric engineering parameter through the original
    /// instance/default resolver. Units, multiplier enum codes, scale/base roles and physical
    /// validity are not inferred. Integers remain integers; FLOAT32 is parsed at its own width.
    /// # Errors
    /// Original query argument, quota or cancellation refusal; no partial result is published.
    pub fn fcda_numeric_metadata_with_work(
        &self,
        declaration: InspectionNodeId<'_>,
        choices: &[InstanceArraySelection],
        selection: InstanceValueSelection,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InstanceNumericMetadata<'a>, EngineeringError> {
        let source = self.fcda_instances_with_work(declaration, choices, selection, 0, 2, work)?;
        let number = self.number_from_page(&source, work)?;
        Ok(InstanceNumericMetadata { source, number })
    }
    pub(super) fn number_from_page(
        &self,
        source: &InstancePage<'a>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Result<InstanceNumericValue, InstanceNumericRefusal>, EngineeringError> {
        let number = if source.logical_node.is_none() || source.path_diagnostic != 0 {
            Err(InstanceNumericRefusal::Path)
        } else if source.total != 1 || source.rows.len() != 1 || source.rows[0].whole_array_scope {
            Err(InstanceNumericRefusal::Scope)
        } else {
            let row = &source.rows[0];
            let node = self.document.node(row.declaration)?;
            work.checkpoint(
                node.opening,
                row.value.as_ref().map_or(1, |v| v.lexical.len()),
            )?;
            interpret(row, node.attribute("bType").unwrap_or(""))
        };
        Ok(number)
    }
}
fn interpret(
    row: &InstanceRow<'_>,
    kind: &str,
) -> Result<InstanceNumericValue, InstanceNumericRefusal> {
    use InstanceNumericRefusal as R;
    use InstanceNumericValue as N;
    if !matches!(row.state, InstanceState::Present | InstanceState::Absent) {
        return Err(R::Instance(row.state));
    }
    if !matches!(
        row.value_origin,
        InstanceValueOrigin::Instance | InstanceValueOrigin::TemplateDefault
    ) {
        return Err(R::Origin(row.value_origin));
    }
    let text =
        crate::lexical::normalize_value(kind, &row.value.as_ref().ok_or(R::InvalidNumber)?.lexical);
    match kind {
        "INT8" | "INT16" | "INT24" | "INT32" | "INT64" => {
            text.parse().map(N::Signed).map_err(|_| R::InvalidNumber)
        }
        "INT8U" | "INT16U" | "INT24U" | "INT32U" | "INT64U" => {
            text.parse().map(N::Unsigned).map_err(|_| R::InvalidNumber)
        }
        "FLOAT32" => crate::lexical::decode_float32(text)
            .map(N::Float32)
            .ok_or(R::InvalidNumber),
        "FLOAT64" => crate::lexical::decode_float64(text)
            .map(N::Float64)
            .ok_or(R::InvalidNumber),
        _ => Err(R::UnsupportedType),
    }
}
