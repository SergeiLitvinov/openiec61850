//! Bounded copied original instance traces, candidates and lexical text; no Rust ABI layouts.
use super::{
    ARGUMENT, EngineeringError, InspectionNodeId, OpenIec61850SclEngineeringOperation,
    OpenIec61850SclInspectionGraphInfo, OpenIec61850SclInspectionNodeId,
    OpenIec61850SclInspectionTypes, SourceSpan, boundary, id, key, query, region,
};
use crate::{OpenIec61850FrameSpan, OpenIec61850SclFcdaArraySelection};
use openiec61850_scl::{
    engineering::inspection::{
        InstanceArraySelection, InstanceReferenceScope, InstanceValueSelection,
    },
    type_model::ValueKind,
};
use std::{ptr, slice};
/// Explicit source-instance scope and deterministic page. No group/default/array inference.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInstanceQuery {
    /// Matching branch offset, not an XML node index.
    pub offset: usize,
    /// Maximum returned branches; zero counts without copied rows.
    pub limit: usize,
    /// Exact selected Val group; zero when has_setting_group=0.
    pub setting_group: u32,
    /// Zero/one; absent group selects only Val without sGroup.
    pub has_setting_group: u32,
    /// Zero/one; defaults only when no instance Val exists. Never substitutes through ambiguity,
    /// malformed values or values belonging only to another group.
    pub allow_template_defaults: u32,
    /// Optional explicit intermediate indices. Terminal selection belongs only to original FCDA ix.
    pub choices: *const OpenIec61850SclFcdaArraySelection,
    /// 0..64; choices and their IDs are not retained.
    pub choice_count: usize,
}
/// One source declaration/instance trace component; no synthetic original nodes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInstanceTrace {
    /// Original DO/SDO/DA/BDA.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Unique original DOI/SDI/DAI, index=SIZE_MAX when absent/ambiguous.
    pub instance: OpenIec61850SclInspectionNodeId,
    /// Declared array count, zero for scalar.
    pub count: u32,
    /// Selected explicit/actual index; zero when absent.
    pub index: u32,
    /// Zero/one; absent is independent of numeric zero.
    pub has_index: u32,
}
/// One original primitive declaration/actual source branch, with native value/source outcomes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInstanceRow {
    /// Original selected leaf DA/BDA.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Original DA supplying inherited FC; index=SIZE_MAX when unavailable.
    pub fc_source: OpenIec61850SclInspectionNodeId,
    /// Unique original selected Val, including unsupported/invalid raw inspection; SIZE_MAX absent.
    pub selected_value: OpenIec61850SclInspectionNodeId,
    /// Original declaration at the first ambiguous/index/shape refusal; SIZE_MAX absent.
    pub failed_declaration: OpenIec61850SclInspectionNodeId,
    /// 0 present,1 absent override,2 ambiguous,3 invalid ix,4 unavailable,5 unsupported,6 metadata.
    pub state: u32,
    /// 0 absent,1 instance,2 explicit template default,3 ambiguous,4 group unavailable,
    /// 5 unsupported,6 invalid. Lexical presence never overrides this outcome or grants admission.
    pub value_origin: u32,
    /// bit0 decoded lexical present,1 whole-array scope,2 value group present,
    /// 3 declaration valImport present,4 declaration valImport true,
    /// 5 instance valImport present,6 instance valImport true. Other bits zero.
    pub flags: u32,
    /// Exact original selected group when flags bit2 is set; never a fallback group.
    pub setting_group: u32,
    /// 0 absent,1 Spec,2 Conf,3 RO,4 Set from original template only.
    pub declaration_val_kind: u32,
    /// Same values from original unique DAI only; no invented/default ownership.
    pub instance_val_kind: u32,
    /// Offset/count into copied trace rows, local to this output page.
    pub trace: OpenIec61850FrameSpan,
    /// Offset/count into copied original candidate IDs at the first refusal.
    pub candidates: OpenIec61850FrameSpan,
    /// Offset/length into copied decoded lexical bytes; no terminator.
    pub lexical: OpenIec61850FrameSpan,
    /// Raw original inner Val range, including entity/CDATA syntax; zero when unavailable.
    pub lexical_source: OpenIec61850FrameSpan,
}
/// Complete required output counts for one requested page, never inferred from byte capacities.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInstanceSizes {
    /// Complete branch rows in the requested page.
    pub rows: usize,
    /// Complete associated trace rows.
    pub traces: usize,
    /// Complete associated original candidate IDs.
    pub candidates: usize,
    /// Complete decoded lexical bytes, without terminators.
    pub text: usize,
}
/// Complete forward source/path summary, independent of page capacity.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInstanceResult {
    /// Original FCDA.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Unique original LN/LN0, SIZE_MAX when unavailable.
    pub logical_node: OpenIec61850SclInspectionNodeId,
    /// Source states 0 resolved,1 unbound,2 missing,3 ambiguous,4 unsupported,5 unavailable.
    pub source_state: u32,
    /// Shared path diagnostics 0..11; no partial typed rows when nonzero.
    pub path_diagnostic: u32,
    /// Failed component, or SIZE_MAX on success/source-level refusal.
    pub failed_component: usize,
    /// Complete actual branch count before pagination; absent array slots are never expanded.
    pub total_rows: usize,
}
/// Caller-owned complete page buffers. SMALL writes only required; execution failure only info.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInstanceOutput {
    /// Writable primitive rows, NULL only with zero capacity.
    pub rows: *mut OpenIec61850SclInstanceRow,
    /// Row capacity, independent of query.limit.
    pub row_capacity: usize,
    /// Writable traces, NULL only with zero capacity.
    pub traces: *mut OpenIec61850SclInstanceTrace,
    /// Trace row capacity.
    pub trace_capacity: usize,
    /// Writable original candidates, NULL only with zero capacity.
    pub candidates: *mut OpenIec61850SclInspectionNodeId,
    /// Candidate ID capacity.
    pub candidate_capacity: usize,
    /// Writable decoded lexical bytes, NULL only with zero capacity.
    pub text: *mut u8,
    /// Byte capacity, without terminators.
    pub text_capacity: usize,
    /// Complete sizing result. Only this struct changes on SMALL.
    pub required: *mut OpenIec61850SclInstanceSizes,
    /// Complete source/path summary, unchanged on SMALL/global refusal.
    pub result: *mut OpenIec61850SclInstanceResult,
    /// Only this output changes on quota/cancel/deadline; invalid arguments change nothing.
    pub info: *mut OpenIec61850SclInspectionGraphInfo,
}
/// Qualified reverse FCDA link; unresolved scopes never silently become "no reference".
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInstanceReference {
    /// Original FCDA.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Matching original/potential branches; zero for an unresolved source/type/array scope.
    pub matched_rows: usize,
    /// Zero/one; ambiguity/invalid or unresolved scope prevents unique admission.
    pub has_refusal: u32,
    /// Original source outcome 0..5.
    pub source_state: u32,
    /// Original shared path diagnostic 0..11.
    pub path_diagnostic: u32,
}
/// Complete reverse summary. Unresolved scopes explicitly qualify whether absence is proven.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850SclInstanceReferenceResult {
    /// Complete matching or unresolved FCDA rows before pagination.
    pub total: usize,
    /// Matching references, including qualified ambiguous candidates.
    pub matched: usize,
    /// References that cannot be resolved/excluded in the supported explicit scope.
    pub unresolved: usize,
    /// Copied page rows.
    pub copied: usize,
}
/// Caller-owned reverse page, with explicit separate sizing and source outcome.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInstanceReferenceOutput {
    /// Writable copied rows, NULL only with zero capacity.
    pub rows: *mut OpenIec61850SclInstanceReference,
    /// Complete row capacity, independent of requested page limit.
    pub capacity: usize,
    /// Required page count; SMALL changes only required.
    pub required: *mut usize,
    /// Complete qualified summary, unchanged on failure.
    pub result: *mut OpenIec61850SclInstanceReferenceResult,
    /// Execution diagnostic; invalid arguments preserve all outputs.
    pub info: *mut OpenIec61850SclInspectionGraphInfo,
}
/// One explicit intermediate array choice for one original reverse FCDA reference.
/// Multiple rows for a reference select different components; duplicate components are invalid.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclInstanceReferenceSelection {
    /// Original FCDA in this prepared document.
    pub declaration: OpenIec61850SclInspectionNodeId,
    /// Zero-based doName/daName component, excluding the terminal FCDA ix.
    pub component: usize,
    /// Zero-based element checked against its original declaration.
    pub index: u32,
}
pub(super) fn argument() -> EngineeringError {
    EngineeringError {
        span: SourceSpan { start: 0, end: 0 },
        code: "SCL_ARGUMENT",
        detail: String::from("instance query argument"),
    }
}
fn short() -> EngineeringError {
    EngineeringError {
        span: SourceSpan { start: 0, end: 0 },
        code: "SCL_SHORT",
        detail: String::new(),
    }
}
pub(super) fn selection(
    input: OpenIec61850SclInstanceQuery,
) -> Result<InstanceValueSelection, EngineeringError> {
    if input.has_setting_group > 1
        || input.allow_template_defaults > 1
        || input.has_setting_group == 0 && input.setting_group != 0
    {
        return Err(argument());
    }
    Ok(InstanceValueSelection {
        setting_group: (input.has_setting_group == 1).then_some(input.setting_group),
        allow_template_defaults: input.allow_template_defaults == 1,
    })
}
pub(super) unsafe fn copy_choices<'a>(
    input: OpenIec61850SclInstanceQuery,
    copied: &'a mut [InstanceArraySelection; 64],
    work: &mut openiec61850_scl::engineering::EngineeringWork<'_>,
) -> Result<&'a [InstanceArraySelection], EngineeringError> {
    if input.choice_count > 64 {
        return Err(argument());
    }
    let choices = if input.choice_count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input.choices, input.choice_count) }
    };

    work.checkpoint(
        SourceSpan { start: 0, end: 0 },
        choices
            .len()
            .saturating_mul(core::mem::size_of::<InstanceArraySelection>()),
    )?;
    for (target, source) in copied.iter_mut().zip(choices) {
        *target = InstanceArraySelection {
            component: source.component,
            index: source.index,
        };
    }
    Ok(&copied[..choices.len()])
}
pub(super) fn optional_id(
    owner: &OpenIec61850SclInspectionTypes,
    node: Option<InspectionNodeId<'_>>,
) -> OpenIec61850SclInspectionNodeId {
    id(owner, node.map_or(usize::MAX, InspectionNodeId::index))
}
fn kind(value: Option<ValueKind>) -> u32 {
    match value {
        None => 0,
        Some(ValueKind::Spec) => 1,
        Some(ValueKind::Conf) => 2,
        Some(ValueKind::ReadOnly) => 3,
        Some(ValueKind::Set) => 4,
    }
}

/// Inspect original FCDA→DOI/SDI/DAI/Val/default branches with one prepared shared type engine.
/// Whole DO/struct scopes are FC-filtered; arrays enumerate actual original indices only. Missing
/// overrides, ambiguity, invalid indices/metadata, unsupported shape and exact-group/default states
/// remain separate. Original IDs and raw/decoded lexical provenance do not grant runtime authority.
/// All internal scans, staging and copied bytes share operation work/token/deadline. Global refusal
/// publishes no partial rows/cache. A final admitted copy loop is not individually interruptible.
/// SMALL writes only required after complete bounded resolution. OK writes complete page/result/
/// required and zero info; extra buffer elements remain unchanged. Prepared ownership keeps the
/// original document alive even if its initial graph handle is released.
/// # Safety
/// Live owner/token; readable choices and aligned writable output regions, all mutually disjoint
/// and outside owned allocations. NULL buffers only with zero capacity; no concurrent destruction.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "one reviewed transaction validates and atomically copies four related caller-owned buffers"
)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_fcda_instances(
    owner: *const OpenIec61850SclInspectionTypes,
    declaration: OpenIec61850SclInspectionNodeId,
    input: OpenIec61850SclInstanceQuery,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInstanceOutput,
) -> i32 {
    boundary(|| {
        let regions = [
            region(input.choices, input.choice_count).ok_or(ARGUMENT)?,
            region(output.rows, output.row_capacity).ok_or(ARGUMENT)?,
            region(output.traces, output.trace_capacity).ok_or(ARGUMENT)?,
            region(output.candidates, output.candidate_capacity).ok_or(ARGUMENT)?,
            region(output.text, output.text_capacity).ok_or(ARGUMENT)?,
            region(output.required, 1).ok_or(ARGUMENT)?,
            region(output.result, 1).ok_or(ARGUMENT)?,
        ];
        unsafe {
            query(owner, control, &regions, output.info, |owner, work| {
                let selected = selection(input)?;
                let mut buffer = [InstanceArraySelection {
                    component: 0,
                    index: 0,
                }; 64];
                let choices = copy_choices(input, &mut buffer, work)?;
                let page = owner.shared.view().fcda_instances_with_work(
                    key(owner, declaration)?,
                    choices,
                    selected,
                    input.offset,
                    input.limit,
                    work,
                )?;
                let mut sizes = OpenIec61850SclInstanceSizes {
                    rows: page.rows.len(),
                    ..Default::default()
                };
                for row in &page.rows {
                    sizes.traces += row.trace.len();
                    sizes.candidates += row.candidates.len();
                    sizes.text += row.value.as_ref().map_or(0, |value| value.lexical.len());
                }
                let bytes =
                    sizes
                        .rows
                        .saturating_mul(core::mem::size_of::<OpenIec61850SclInstanceRow>())
                        .saturating_add(
                            sizes.traces.saturating_mul(core::mem::size_of::<
                                OpenIec61850SclInstanceTrace,
                            >()),
                        )
                        .saturating_add(
                            sizes.candidates.saturating_mul(core::mem::size_of::<
                                OpenIec61850SclInspectionNodeId,
                            >()),
                        )
                        .saturating_add(sizes.text);
                if bytes > owner.shared.limits().max_query_bytes {
                    return Err(EngineeringError {
                        span: SourceSpan { start: 0, end: 0 },
                        code: "SCL_LIMIT",
                        detail: String::from("copied instance bytes"),
                    });
                }
                work.checkpoint(SourceSpan { start: 0, end: 0 }, bytes)?;
                if output.row_capacity < sizes.rows
                    || output.trace_capacity < sizes.traces
                    || output.candidate_capacity < sizes.candidates
                    || output.text_capacity < sizes.text
                {
                    output.required.write(sizes);
                    return Err(short());
                }
                let mut trace_at = 0;
                let mut candidate_at = 0;
                let mut text_at = 0;
                for (index, row) in page.rows.iter().enumerate() {
                    let text = row
                        .value
                        .as_ref()
                        .map_or(&[][..], |value| value.lexical.as_bytes());
                    let copied = OpenIec61850SclInstanceRow {
                        declaration: id(owner, row.declaration.index()),
                        fc_source: optional_id(owner, row.fc_source),
                        selected_value: optional_id(owner, row.selected_value),
                        failed_declaration: optional_id(owner, row.failed_declaration),
                        state: row.state as u32,
                        value_origin: row.value_origin as u32,
                        flags: u32::from(row.value.is_some())
                            | u32::from(row.whole_array_scope) << 1
                            | u32::from(
                                row.value
                                    .as_ref()
                                    .is_some_and(|value| value.setting_group.is_some()),
                            ) << 2
                            | u32::from(row.declaration_val_import.is_some()) << 3
                            | u32::from(row.declaration_val_import == Some(true)) << 4
                            | u32::from(row.instance_val_import.is_some()) << 5
                            | u32::from(row.instance_val_import == Some(true)) << 6,
                        setting_group: row
                            .value
                            .as_ref()
                            .and_then(|value| value.setting_group)
                            .unwrap_or(0),
                        declaration_val_kind: kind(row.declaration_val_kind),
                        instance_val_kind: kind(row.instance_val_kind),
                        trace: OpenIec61850FrameSpan {
                            offset: trace_at,
                            length: row.trace.len(),
                        },
                        candidates: OpenIec61850FrameSpan {
                            offset: candidate_at,
                            length: row.candidates.len(),
                        },
                        lexical: OpenIec61850FrameSpan {
                            offset: text_at,
                            length: text.len(),
                        },
                        lexical_source: row
                            .value
                            .as_ref()
                            .map_or(OpenIec61850FrameSpan::default(), |value| {
                                crate::scl_engineering::span(value.source)
                            }),
                    };
                    for step in &row.trace {
                        output
                            .traces
                            .add(trace_at)
                            .write(OpenIec61850SclInstanceTrace {
                                declaration: id(owner, step.declaration.index()),
                                instance: optional_id(owner, step.instance),
                                count: step.count,
                                index: step.index.unwrap_or(0),
                                has_index: u32::from(step.index.is_some()),
                            });
                        trace_at += 1;
                    }
                    for candidate in &row.candidates {
                        output
                            .candidates
                            .add(candidate_at)
                            .write(id(owner, candidate.index()));
                        candidate_at += 1;
                    }
                    if !text.is_empty() {
                        ptr::copy_nonoverlapping(
                            text.as_ptr(),
                            output.text.add(text_at),
                            text.len(),
                        );
                    }
                    text_at += text.len();
                    output.rows.add(index).write(copied);
                }
                output.result.write(OpenIec61850SclInstanceResult {
                    declaration,
                    logical_node: optional_id(owner, page.logical_node),
                    source_state: page.source_state as u32,
                    path_diagnostic: page.path_diagnostic,
                    failed_component: page.failed_component,
                    total_rows: page.total,
                });
                output.required.write(sizes);
                Ok(())
            })
        }
    })
}
/// Query original instance/default→FCDA links using the same prepared declarations. Ambiguous
/// ancestors are qualified potential links. Unresolved source/type/array scopes are included with
/// zero matched_rows and counted explicitly; zero matches then does not prove global absence.
/// Reverse queries do not accept per-FCDA intermediate choices; such unresolved scopes stay explicit.
/// Same common-control, atomicity, ownership and output sizing rules as fcda_instances.
/// # Safety
/// Live owner/token and aligned writable mutually disjoint buffers outside owned allocations.
/// No choices are used (choices=NULL/choice_count=0); no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_instance_references(
    owner: *const OpenIec61850SclInspectionTypes,
    instance: OpenIec61850SclInspectionNodeId,
    input: OpenIec61850SclInstanceQuery,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInstanceReferenceOutput,
) -> i32 {
    unsafe { references(owner, instance, input, ptr::null(), 0, control, output) }
}
/// Reverse original-instance links with explicit per-reference intermediate array choices.
/// Unlisted scopes remain unresolved when an intermediate index is required. Never infers choices
/// from the searched target. Input query.choices must be NULL/zero; use selections instead.
/// Same atomic sizing, common control and ownership rules as instance_references.
/// # Safety
/// Live owner/token, readable selections and writable outputs, mutually disjoint and aligned;
/// no concurrent mutation/destruction. NULL selections only with zero selection_count.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_inspection_types_instance_references_scoped(
    owner: *const OpenIec61850SclInspectionTypes,
    instance: OpenIec61850SclInspectionNodeId,
    input: OpenIec61850SclInstanceQuery,
    selections: *const OpenIec61850SclInstanceReferenceSelection,
    selection_count: usize,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInstanceReferenceOutput,
) -> i32 {
    unsafe {
        references(
            owner,
            instance,
            input,
            selections,
            selection_count,
            control,
            output,
        )
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "one bounded transaction validates scoped inputs and atomically publishes the reverse page"
)]
unsafe fn references(
    owner: *const OpenIec61850SclInspectionTypes,
    instance: OpenIec61850SclInspectionNodeId,
    input: OpenIec61850SclInstanceQuery,
    selections: *const OpenIec61850SclInstanceReferenceSelection,
    selection_count: usize,
    control: OpenIec61850SclEngineeringOperation,
    output: OpenIec61850SclInstanceReferenceOutput,
) -> i32 {
    boundary(|| {
        if input.choice_count != 0 || !input.choices.is_null() {
            return Err(ARGUMENT);
        }
        let regions = [
            region(selections, selection_count).ok_or(ARGUMENT)?,
            region(output.rows, output.capacity).ok_or(ARGUMENT)?,
            region(output.required, 1).ok_or(ARGUMENT)?,
            region(output.result, 1).ok_or(ARGUMENT)?,
        ];
        unsafe {
            query(owner, control, &regions, output.info, |owner, work| {
                let selected = selection(input)?;
                let span = SourceSpan { start: 0, end: 0 };
                let limits = owner.shared.limits();
                // Admit the maximum grouped staging payload before allocation or reading choices.
                let bytes = selection_count.saturating_mul(
                    core::mem::size_of::<(InspectionNodeId<'_>, Vec<InstanceArraySelection>)>()
                        + core::mem::size_of::<InstanceReferenceScope<'_, '_>>()
                        + core::mem::size_of::<InstanceArraySelection>(),
                );
                if selection_count > limits.max_query_records || bytes > limits.max_query_bytes {
                    return Err(EngineeringError {
                        span,
                        code: "SCL_LIMIT",
                        detail: String::from("reverse selection staging"),
                    });
                }
                work.checkpoint(span, bytes)?;
                let choices = if selection_count == 0 {
                    &[]
                } else {
                    slice::from_raw_parts(selections, selection_count)
                };
                let mut grouped: Vec<(InspectionNodeId<'_>, Vec<InstanceArraySelection>)> =
                    Vec::new();
                for choice in choices {
                    let declaration = key(owner, choice.declaration)?;
                    let mut found = None;
                    for (at, (prior, _)) in grouped.iter().enumerate() {
                        work.checkpoint(span, 1)?;
                        if *prior == declaration {
                            found = Some(at);
                            break;
                        }
                    }
                    let at = if let Some(at) = found {
                        at
                    } else {
                        grouped.push((declaration, Vec::new()));
                        grouped.len() - 1
                    };
                    grouped[at].1.push(InstanceArraySelection {
                        component: choice.component,
                        index: choice.index,
                    });
                }
                let scopes: Vec<_> = grouped
                    .iter()
                    .map(|(declaration, choices)| InstanceReferenceScope {
                        declaration: *declaration,
                        choices,
                    })
                    .collect();
                let page = owner.shared.view().instance_references_scoped_with_work(
                    key(owner, instance)?,
                    &scopes,
                    selected,
                    input.offset,
                    input.limit,
                    work,
                )?;
                work.checkpoint(
                    SourceSpan { start: 0, end: 0 },
                    page.references
                        .len()
                        .saturating_mul(core::mem::size_of::<OpenIec61850SclInstanceReference>()),
                )?;
                if output.capacity < page.references.len() {
                    output.required.write(page.references.len());
                    return Err(short());
                }
                for (index, row) in page.references.iter().enumerate() {
                    output
                        .rows
                        .add(index)
                        .write(OpenIec61850SclInstanceReference {
                            declaration: id(owner, row.declaration.index()),
                            matched_rows: row.matched_rows,
                            has_refusal: u32::from(row.has_refusal),
                            source_state: row.source_state as u32,
                            path_diagnostic: row.path_diagnostic,
                        });
                }
                output.required.write(page.references.len());
                output.result.write(OpenIec61850SclInstanceReferenceResult {
                    total: page.total,
                    matched: page.matched_references,
                    unresolved: page.unresolved_references,
                    copied: page.references.len(),
                });
                Ok(())
            })
        }
    })
}
