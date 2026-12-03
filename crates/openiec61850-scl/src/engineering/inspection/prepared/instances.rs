//! Source-instance/default navigation uses the original normalized path/projection engine.
use super::super::{InspectionLinkState, InspectionNodeId};
use super::{EngineeringError, EngineeringWork, InspectionTypeView, error};
use crate::{
    SourceSpan,
    type_model::{
        ValueKind,
        navigation::{self, ProjectionRow, Terminal},
    },
};
use alloc::{string::String, vec::Vec};
mod matching;
mod numeric;
mod reference;
pub use reference::ObjRefNumericMetadata;
mod enumeration;
mod path;
mod reverse;
mod values;
pub use enumeration::{
    InspectionEnumChoice, InstanceEnumRefusal, InstanceEnumValue, ObjRefEnumMetadata,
};
pub use numeric::{InstanceNumericMetadata, InstanceNumericRefusal, InstanceNumericValue};

/// Explicit intermediate array index in doName followed by daName, split on dots.
#[derive(Clone, Copy, Debug)]
pub struct InstanceArraySelection {
    /// Zero-based component; terminal selection comes exclusively from FCDA ix.
    pub component: usize,
    /// Zero-based selected element, checked against the original declaration.
    pub index: u32,
}
/// Explicit intermediate selections for one original FCDA in a reverse query.
/// References not listed retain their unresolved scope; no selection is inferred from a target.
#[derive(Clone, Copy, Debug)]
pub struct InstanceReferenceScope<'a, 's> {
    /// Original FCDA in this immutable document; duplicates and foreign IDs are rejected.
    pub declaration: InspectionNodeId<'a>,
    /// Same component numbering and bounds as the forward query.
    pub choices: &'s [InstanceArraySelection],
}
/// Explicit engineering value selection; no implicit setting-group or physical interpretation.
#[derive(Clone, Copy, Debug)]
pub struct InstanceValueSelection {
    /// Exact Val sGroup to select; None selects only Val without sGroup.
    pub setting_group: Option<u32>,
    /// Inspect a template default only when no instance Val exists. Other-group instance values,
    /// duplicate/malformed instance values and ambiguous instance paths never fall back.
    pub allow_template_defaults: bool,
}
/// Original-instance path availability, independent of value/default availability.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstanceState {
    /// Exactly one original instance path.
    Present = 0,
    /// No explicit original override; no node is synthesized.
    Absent = 1,
    /// Duplicate original path candidates; no first match/default is selected.
    Ambiguous = 2,
    /// Original instance ix is malformed, scalar or out of bounds.
    InvalidIndex = 3,
    /// Required instance identity/metadata is unavailable.
    Unavailable = 4,
    /// Unsupported original instance shape/markup.
    Unsupported = 5,
    /// Invalid valKind/valImport or other selected source metadata.
    InvalidMetadata = 6,
}
/// Value origin/refusal. Path presence and lexical validity remain separate.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstanceValueOrigin {
    /// No selected explicit/default Val.
    Absent = 0,
    /// One exact original instance Val.
    Instance = 1,
    /// One exact original template Val, enabled by explicit caller selection.
    TemplateDefault = 2,
    /// Duplicate/malformed value ownership; no scalar/default is selected.
    Ambiguous = 3,
    /// Values exist only for other groups; no cross-group/default substitution.
    GroupUnavailable = 4,
    /// Unsupported lexical/markup representation; raw source remains inspectable.
    Unsupported = 5,
    /// Selected lexical value or value metadata is invalid.
    Invalid = 6,
}
/// One declared component linked to its original DOI/SDI/DAI, when uniquely present.
#[derive(Clone, Copy, Debug)]
pub struct InstanceTraceStep<'a> {
    /// Original DO/SDO/DA/BDA declaration.
    pub declaration: InspectionNodeId<'a>,
    /// Original DOI/SDI/DAI; None when absent or the path is ambiguous.
    pub instance: Option<InspectionNodeId<'a>>,
    /// Unexpanded declared cardinality; zero means scalar.
    pub count: u32,
    /// Explicit FCDA/caller or actual original instance index; never a synthesized array slot.
    pub index: Option<u32>,
}
/// Original selected lexical value, preserving exact source provenance.
#[derive(Debug)]
pub struct InstanceValue<'a> {
    /// Original Val node, never an owned runtime value or synthetic source.
    pub node: InspectionNodeId<'a>,
    /// Raw inner source bytes, including entity/CDATA syntax when present.
    pub source: SourceSpan,
    /// Native decoded XML text/CDATA, without a guessed default/setting group.
    pub lexical: String,
    /// Exact selected original group; None is distinct from every numeric group.
    pub setting_group: Option<u32>,
}
/// One primitive declaration/actual array-instance branch. Uninstantiated arrays are not expanded.
#[derive(Debug)]
pub struct InstanceRow<'a> {
    /// Original selected leaf DA/BDA declaration.
    pub declaration: InspectionNodeId<'a>,
    /// Original DA supplying inherited FC.
    pub fc_source: Option<InspectionNodeId<'a>>,
    /// Complete original declaration/instance trace from DOI, including absent components.
    pub trace: Vec<InstanceTraceStep<'a>>,
    /// Typed original-instance availability.
    pub state: InstanceState,
    /// Original candidates at the first ambiguity/index/metadata refusal; never a chosen prefix.
    pub candidates: Vec<InspectionNodeId<'a>>,
    /// Original declaration at which ambiguity/refusal occurred, when applicable.
    pub failed_declaration: Option<InspectionNodeId<'a>>,
    /// Selected source/default availability, separate from path presence.
    pub value_origin: InstanceValueOrigin,
    /// Unique original Val even when its markup/lexical representation is unsupported or invalid.
    pub selected_value: Option<InspectionNodeId<'a>>,
    /// One decoded original lexical value, also retained for explicit Invalid/Unsupported inspection.
    /// Its presence never overrides value_origin or creates runtime/physical admission.
    pub value: Option<InstanceValue<'a>>,
    /// Explicit original template valKind, None when absent (not a fabricated Spec default).
    pub declaration_val_kind: Option<ValueKind>,
    /// Explicit original DAI valKind, None when absent or no unique original DAI exists.
    pub instance_val_kind: Option<ValueKind>,
    /// Explicit original template valImport, preserving absence separately from false.
    pub declaration_val_import: Option<bool>,
    /// Explicit original DAI valImport, preserving absence separately from false.
    pub instance_val_import: Option<bool>,
    /// Some projected array scope was selected whole; only actual original slots are enumerated.
    pub whole_array_scope: bool,
}
/// Complete source/path outcome plus a bounded deterministic instance page.
#[derive(Debug)]
pub struct InstancePage<'a> {
    /// Original FCDA declaration, or original target declaration for an ObjRef query.
    pub declaration: InspectionNodeId<'a>,
    /// Original LN/LN0 when source lookup is uniquely resolved.
    pub logical_node: Option<InspectionNodeId<'a>>,
    /// Original source-link outcome, independent of DO/DA/FC/array validity.
    pub source_state: InspectionLinkState,
    /// Shared path diagnostic 0..11; no partial typed result on nonzero.
    pub path_diagnostic: u32,
    /// Failed shared path component, or usize::MAX on success/source-level refusal.
    pub failed_component: usize,
    /// Complete instance branch count before pagination, without expanding missing array slots.
    pub total: usize,
    /// Bounded selected rows in declaration/document order; offset counts complete branches.
    pub rows: Vec<InstanceRow<'a>>,
}
/// One reverse FCDA reference into original DOI/SDI/DAI/Val source.
#[derive(Clone, Copy, Debug)]
pub struct InstanceReference<'a> {
    /// Original FCDA declaration.
    pub declaration: InspectionNodeId<'a>,
    /// Number of selected branches containing the original instance/value/candidate.
    pub matched_rows: usize,
    /// At least one matching branch is ambiguous/invalid rather than uniquely present.
    pub has_refusal: bool,
    /// Original forward source outcome; unresolved source is never reported as proven absence.
    pub source_state: InspectionLinkState,
    /// Shared path diagnostic for a reference whose model/array scope could not be resolved.
    pub path_diagnostic: u32,
}
/// Bounded reverse source references; no XML resolver is required in a caller.
#[derive(Debug)]
pub struct InstanceReferencePage<'a> {
    /// Complete matching or unresolved FCDA count. Unresolved rows explicitly qualify coverage.
    pub total: usize,
    /// Matching references among total; unresolved references never become fabricated matches.
    pub matched_references: usize,
    /// References that could not be excluded/resolved; zero matches alone then proves no absence.
    pub unresolved_references: usize,
    /// Matching declarations in document order, with bounded copied metadata.
    pub references: Vec<InstanceReference<'a>>,
}
struct Budget {
    records: usize,
    bytes: usize,
    max_records: usize,
    max_bytes: usize,
}
impl Budget {
    fn charge(
        &mut self,
        span: SourceSpan,
        records: usize,
        bytes: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        self.records = self
            .records
            .checked_add(records)
            .filter(|count| *count <= self.max_records)
            .ok_or_else(|| error(span, "SCL_LIMIT", "instance query records"))?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|count| *count <= self.max_bytes)
            .ok_or_else(|| error(span, "SCL_LIMIT", "instance query bytes"))?;
        work.checkpoint(span, bytes.max(records))
    }
}
#[derive(Clone, Copy)]
struct Component {
    row: usize,
    index: Option<u32>,
}
impl<'a> InspectionTypeView<'a> {
    /// Inspect FCDA original instance/default branches using prepared shared type/path evidence.
    /// Whole DO/structured scopes use the shared FC-filtered projection. Arrays enumerate only
    /// actual original indexed branches, never uninstantiated/synthetic slots. Exact caller group
    /// selection never borrows another group's value or a default through ambiguity.
    /// Work/retained-byte/record/cancellation refusal publishes no positive partial result/cache.
    /// # Errors
    /// SCL_ARGUMENT for foreign/non-FCDA IDs or invalid choices; SCL_LIMIT/SCL_CANCELLED globally.
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered source/path/projection/instance transaction publishes only complete staged rows"
    )]
    pub fn fcda_instances_with_work(
        &self,
        declaration: InspectionNodeId<'_>,
        choices: &[InstanceArraySelection],
        selection: InstanceValueSelection,
        offset: usize,
        capacity: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InstancePage<'a>, EngineeringError> {
        let index = self.document.index(declaration)?;
        let node = &self.document.nodes[index];
        if node.opaque || node.name != "FCDA" {
            return Err(error(node.opening, "SCL_ARGUMENT", "not an original FCDA"));
        }
        let source = self
            .document
            .source_links_with_work(declaration, 0, 0, work)?;
        let mut page = InstancePage {
            declaration: self
                .document
                .node_id(index)
                .ok_or_else(|| error(node.opening, "SCL_MODEL", "missing original FCDA"))?,
            logical_node: source.logical_node,
            source_state: source.state,
            path_diagnostic: 0,
            failed_component: usize::MAX,
            total: 0,
            rows: Vec::new(),
        };
        let Some(logical_node) = source.logical_node else {
            return Ok(page);
        };
        let Some((start, components)) = self.path(logical_node, index, choices, &mut page, work)?
        else {
            return Ok(page);
        };
        let path = components.path();
        let count = path.len();
        let mut trace = [usize::MAX; 64];
        let mut projection = Vec::new();
        let fc = node.attribute("fc").unwrap_or("");
        let result =
            navigation::resolve_fcda_projected(
                self.data,
                start,
                path,
                components.object_count(),
                &mut trace,
                &mut || work.poll(),
                Terminal {
                    fc: Some(fc),
                    rows: Some(&mut projection),
                    maximum_rows: self.data.limits.max_query_records.min(
                        self.data.limits.max_query_bytes / core::mem::size_of::<ProjectionRow>(),
                    ),
                },
            );
        page.path_diagnostic = if result.diagnostic == 14 {
            10
        } else {
            result.diagnostic
        };
        page.failed_component = result.failed_component;
        if result.diagnostic == 11 {
            return Err(work
                .failure(node.opening)
                .unwrap_or_else(|| error(node.opening, "SCL_LIMIT", "instance projection quota")));
        }
        if result.diagnostic != 0 {
            return Ok(page);
        }
        let mut budget = Budget {
            records: 0,
            bytes: 0,
            max_records: self.data.limits.max_query_records,
            max_bytes: self.data.limits.max_query_bytes,
        };
        budget.charge(
            node.opening,
            projection.len(),
            projection
                .len()
                .saturating_mul(core::mem::size_of::<ProjectionRow>()),
            work,
        )?;
        let mut all = Vec::new();
        for (position, projected) in projection.iter().enumerate() {
            let row = &self.data.rows[projected.row];
            work.checkpoint(node.opening, 1)?;
            if !matches!(row.node.kind, 7 | 8) || row.fields[1] == "Struct" {
                continue;
            }
            let components = self.components(&trace[..count], path, &projection, position, work)?;
            self.match_instances(
                logical_node,
                &components,
                projected.fc_owner,
                selection,
                &mut budget,
                &mut all,
                work,
            )?;
        }
        page.total = all.len();
        page.rows = all.into_iter().skip(offset).take(capacity).collect();
        work.checkpoint(node.opening, 1)?;
        Ok(page)
    }
    fn components(
        &self,
        trace: &[usize],
        path: &[(&str, u32, u32)],
        projection: &[ProjectionRow],
        position: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Vec<Component>, EngineeringError> {
        let mut result = Vec::new();
        for (row, selection) in trace.iter().zip(path) {
            work.checkpoint(
                self.document.nodes[self.data.originals[*row]].opening,
                core::mem::size_of::<Component>(),
            )?;
            result.push(Component {
                row: *row,
                index: (selection.2 == 1).then_some(selection.1),
            });
        }
        let mut branch = [usize::MAX; 64];
        let mut count = 0;
        let mut current = position;
        while projection[current].parent != usize::MAX {
            if count == branch.len() {
                return Err(error(
                    SourceSpan { start: 0, end: 0 },
                    "SCL_LIMIT",
                    "instance projection depth",
                ));
            }
            branch[count] = projection[current].row;
            count += 1;
            current = projection[current].parent;
        }
        for row in branch[..count].iter().rev() {
            work.checkpoint(
                self.document.nodes[self.data.originals[*row]].opening,
                core::mem::size_of::<Component>(),
            )?;
            result.push(Component {
                row: *row,
                index: None,
            });
        }
        if result.len() > 64 {
            return Err(error(
                SourceSpan { start: 0, end: 0 },
                "SCL_LIMIT",
                "instance path depth",
            ));
        }
        Ok(result)
    }
}
