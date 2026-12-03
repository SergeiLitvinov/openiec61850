//! Original ObjRef parameters reuse declaration/instance resolution without adding DataSet rows.
use super::{
    EngineeringWork, SclPhysicalDefinition, SclPhysicalError, SclPhysicalParameterField,
    SclPhysicalParameterProvenance, SourceSpan, parameters,
};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use openiec61850_scl::engineering::inspection::{
    InspectionDocument, InspectionNodeId, InspectionTypeView, InstanceValueSelection,
    ObjRefProfile, ObjRefRequest,
};

/// Explicit numeric parameter path in the mapping's immutable original source document.
#[derive(Clone, Copy, Debug)]
pub struct SclPhysicalPathParameter<'a> {
    /// Destination measurement index.
    pub measurement: usize,
    /// Explicit scale/offset/base destination; no name-based semantic inference.
    pub field: SclPhysicalParameterField,
    /// Exact DeclaredDataV1 ObjRef, with explicit indices on every selected array.
    pub reference: &'a str,
    /// Optional original AccessPoint index in this source, not another inspection graph.
    pub access_point: Option<usize>,
    /// Exact group/default policy; never active-device readback.
    pub selection: InstanceValueSelection,
}
/// Copied historical parameter path; selectors and source evidence survive request destruction.
#[derive(Clone, Debug)]
pub struct SclPhysicalPathProvenance {
    /// Index in the owner's parameters() slice.
    pub parameter: usize,
    /// Exact caller-selected path, including all array indices.
    pub reference: String,
    /// Exact caller-selected original AP scope, None means the resolver searched all APs.
    pub access_point: Option<usize>,
}
pub(super) fn apply(
    paths: &[SclPhysicalPathParameter<'_>],
    definitions: &mut [SclPhysicalDefinition],
    retained: &mut Vec<SclPhysicalParameterProvenance>,
    original: &InspectionDocument,
    view: InspectionTypeView<'_>,
    work: &mut EngineeringWork<'_>,
) -> Result<Vec<SclPhysicalPathProvenance>, SclPhysicalError> {
    let mut selections = Vec::new();
    for path in paths {
        work.checkpoint(SourceSpan { start: 0, end: 0 }, path.reference.len())?;
        let definition = definitions
            .get_mut(path.measurement)
            .ok_or(SclPhysicalError::Argument("parameter measurement"))?;
        for prior in &*retained {
            work.checkpoint(SourceSpan { start: 0, end: 0 }, 1)?;
            if prior.measurement == path.measurement && prior.field == path.field {
                return Err(SclPhysicalError::Conflict(path.measurement));
            }
        }
        let access_point = path
            .access_point
            .map(|id| {
                original
                    .node_id(id)
                    .ok_or(SclPhysicalError::Argument("parameter AP"))
            })
            .transpose()?;
        let result = view.objref_numeric_metadata_with_work(
            ObjRefProfile::DeclaredDataV1,
            ObjRefRequest {
                lexical: path.reference,
                access_point,
            },
            path.selection,
            work,
        )?;
        let refused = result
            .reference
            .targets
            .first()
            .map_or(usize::MAX, |t| t.node.index());
        let number = result
            .number
            .map_err(|_| SclPhysicalError::Unsupported(refused))?;
        let source = result
            .source
            .ok_or(SclPhysicalError::Unsupported(refused))?;
        if source.logical_node.map(InspectionNodeId::index) != Some(definition.value.logical_node) {
            return Err(SclPhysicalError::Conflict(path.measurement));
        }
        let row = &source.rows[0];
        let value = row
            .value
            .as_ref()
            .ok_or(SclPhysicalError::Unsupported(refused))?;
        let rounded = parameters::assign(definition, path.field, number)?;
        let parameter = retained.len();
        retained.push(SclPhysicalParameterProvenance {
            measurement: path.measurement,
            field: path.field,
            fcda: usize::MAX,
            declaration: row.declaration.index(),
            value_node: value.node.index(),
            source: value.source,
            origin: row.value_origin,
            setting_group: value.setting_group,
            number,
            rounded,
        });
        work.checkpoint(value.source, path.reference.len())?;
        selections.push(SclPhysicalPathProvenance {
            parameter,
            reference: path.reference.to_string(),
            access_point: path.access_point,
        });
    }
    Ok(selections)
}
