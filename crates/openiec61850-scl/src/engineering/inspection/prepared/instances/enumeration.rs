//! Original enum label/ordinal evidence; no built-in IEC unit or multiplier code table.
use super::super::{ObjRefProfile, ObjRefRequest, ObjRefResult};
use super::{
    Budget, EngineeringError, EngineeringWork, InspectionNodeId, InspectionTypeView, InstancePage,
    InstanceRow, InstanceState, InstanceValueOrigin, InstanceValueSelection,
};

/// One unique original enum definition. Its ordinal is data, not a physical-unit interpretation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstanceEnumValue<'a> {
    /// Original referenced EnumType node in this document.
    pub enum_type: InspectionNodeId<'a>,
    /// Original selected EnumVal node, including its exact ord attribute and label source.
    pub enum_value: InspectionNodeId<'a>,
    /// Original signed 32-bit ordinal; never inferred from label spelling or a global code list.
    pub ordinal: i32,
}
/// One choice for display or selection, linked to its exact source declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectionEnumChoice<'a> {
    /// Original type, value node and signed ordinal.
    pub declaration: InstanceEnumValue<'a>,
    /// XML-decoded label with surrounding XML whitespace removed.
    pub label: alloc::string::String,
}

/// Explicit selected-enum refusal without replacing the original source evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstanceEnumRefusal {
    /// Declaration/scalar scope did not resolve.
    Path,
    /// Original instance scope refused.
    Instance(InstanceState),
    /// No valid exact instance/default value was selected.
    Origin(InstanceValueOrigin),
    /// Selected declaration is not an Enum.
    UnsupportedType,
    /// Invalid/ambiguous/unmatched original enum definition.
    Definition,
}
/// Original declared reference and instance/default evidence with a unique enum label/ordinal.
#[derive(Debug)]
pub struct ObjRefEnumMetadata<'a> {
    /// Existing original reference targets and qualified refusals.
    pub reference: ObjRefResult<'a>,
    /// Original instance page; no synthetic FCDA or runtime value is created.
    pub source: Option<InstancePage<'a>>,
    /// Exact enum definition or an explicit refusal; no unit/multiplier semantics are granted.
    pub value: Result<InstanceEnumValue<'a>, InstanceEnumRefusal>,
}
impl<'a> InspectionTypeView<'a> {
    /// Select original EnumVal/ordinal evidence by an explicit declared path. Retains labels,
    /// spans, instance/default/group provenance and original enum identities. Duplicate ordinals
    /// or labels in the referenced definition refuse positive interpretation in this profile.
    /// # Errors
    /// Existing argument, cancellation/work/deadline or aggregate query byte/record refusal.
    pub fn objref_enum_metadata_with_work(
        &self,
        profile: ObjRefProfile,
        request: ObjRefRequest<'_, '_>,
        selection: InstanceValueSelection,
        work: &mut EngineeringWork<'_>,
    ) -> Result<ObjRefEnumMetadata<'a>, EngineeringError> {
        let result = self.objref_numeric_metadata_with_work(profile, request, selection, work)?;
        let value = match result.source.as_ref().and_then(|p| p.rows.first()) {
            None => Err(InstanceEnumRefusal::Path),
            Some(row) => self.enum_from_row(row, &result.reference, work)?,
        };
        Ok(ObjRefEnumMetadata {
            reference: result.reference,
            source: result.source,
            value,
        })
    }
    fn enum_from_row(
        &self,
        row: &InstanceRow<'a>,
        reference: &ObjRefResult<'a>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Result<InstanceEnumValue<'a>, InstanceEnumRefusal>, EngineeringError> {
        if !matches!(row.state, InstanceState::Present | InstanceState::Absent) {
            return Ok(Err(InstanceEnumRefusal::Instance(row.state)));
        }
        if !matches!(
            row.value_origin,
            InstanceValueOrigin::Instance | InstanceValueOrigin::TemplateDefault
        ) {
            return Ok(Err(InstanceEnumRefusal::Origin(row.value_origin)));
        }
        let node = self.document.node(row.declaration)?;
        if node.attribute("bType") != Some("Enum") {
            return Ok(Err(InstanceEnumRefusal::UnsupportedType));
        }
        let Some(value) = &row.value else {
            return Ok(Err(InstanceEnumRefusal::Definition));
        };
        let mut budget = Budget {
            records: 0,
            bytes: 0,
            max_records: self.data.limits.max_query_records,
            max_bytes: self.data.limits.max_query_bytes,
        };
        budget.charge(
            node.opening,
            reference
                .targets
                .len()
                .saturating_add(row.trace.len())
                .saturating_add(row.candidates.len())
                .saturating_add(1),
            core::mem::size_of::<ObjRefEnumMetadata<'_>>()
                .saturating_add(
                    reference
                        .targets
                        .len()
                        .saturating_mul(core::mem::size_of::<super::super::ObjRefTarget<'_>>()),
                )
                .saturating_add(core::mem::size_of::<InstanceRow<'_>>())
                .saturating_add(
                    row.trace
                        .len()
                        .saturating_mul(core::mem::size_of::<super::InstanceTraceStep<'_>>()),
                )
                .saturating_add(
                    row.candidates
                        .len()
                        .saturating_mul(core::mem::size_of::<InspectionNodeId<'_>>()),
                )
                .saturating_add(value.lexical.len()),
            work,
        )?;
        let mut normalized = None;
        for (index, original) in self.data.originals.iter().enumerate() {
            work.checkpoint(node.opening, 1)?;
            if *original == row.declaration.index() {
                normalized = Some(index);
                break;
            }
        }
        let Some(normalized) = normalized else {
            return Ok(Err(InstanceEnumRefusal::Definition));
        };
        let selected = self.enum_value(normalized, &value.lexical, &mut budget, work)?;
        work.checkpoint(node.opening, 1)?;
        Ok(selected.ok_or(InstanceEnumRefusal::Definition))
    }
}
