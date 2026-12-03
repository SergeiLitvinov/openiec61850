//! SCL plan admission is separate from live reads and acknowledged activation.
use super::SclReportPlanError;
use super::{
    BrcbReference, ControlBlockKind, DataSetReference, EngineeringDocument, InputArraySelection,
    PublisherBindingLimits, PublisherInput, SclReportInputs, SclReportReference, UrcbReference,
    Vec, format,
};
use crate::ied::scl_members::ordered_members;
use alloc::collections::BTreeSet;
use alloc::string::String;
use openiec61850_scl::{SourceSpan, engineering::EngineeringError};
fn checkpoint(
    span: SourceSpan,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(), SclReportPlanError> {
    if cancelled() {
        Err(EngineeringError {
            span,
            code: "SCL_CANCELLED",
            detail: String::from("operation cancelled"),
        }
        .into())
    } else {
        Ok(())
    }
}
fn row_span(graph: &EngineeringDocument, row: usize) -> SourceSpan {
    graph
        .inputs
        .get(row)
        .and_then(|input| graph.nodes.get(input.node))
        .map_or(SourceSpan { start: 0, end: 0 }, |node| node.span)
}

pub(super) fn build(
    graph: &EngineeringDocument,
    rows: &[usize],
    selections: &[InputArraySelection],
    instance: Option<u16>,
    limits: PublisherBindingLimits,
) -> Result<SclReportInputs, &'static str> {
    build_cancellable(graph, rows, selections, instance, limits, &mut || false).map_err(|error| {
        match error {
            SclReportPlanError::Configuration(detail) | SclReportPlanError::Resource(detail) => {
                detail
            }
            SclReportPlanError::Engineering(_) => "SCL input binding failed",
        }
    })
}
pub(super) fn build_cancellable(
    graph: &EngineeringDocument,
    rows: &[usize],
    selections: &[InputArraySelection],
    instance: Option<u16>,
    limits: PublisherBindingLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<SclReportInputs, SclReportPlanError> {
    checkpoint(SourceSpan { start: 0, end: 0 }, cancelled)?;
    if rows.is_empty() {
        return Err("SCL report input row limit".into());
    }
    if rows.len() > limits.inputs.max_inputs {
        return Err(SclReportPlanError::Resource("SCL report input row limit"));
    }
    let bindings =
        graph.resolve_publisher_bindings_selected_cancellable(limits, selections, cancelled)?;
    admitted(graph, rows, &bindings, instance, limits, cancelled)
}
pub(super) fn build_paths(
    graph: &EngineeringDocument,
    rows: &[usize],
    selections: &[super::InputPathArraySelection],
    instance: Option<u16>,
    limits: PublisherBindingLimits,
) -> Result<SclReportInputs, &'static str> {
    build_paths_cancellable(graph, rows, selections, instance, limits, &mut || false).map_err(
        |error| match error {
            SclReportPlanError::Configuration(detail) | SclReportPlanError::Resource(detail) => {
                detail
            }
            SclReportPlanError::Engineering(_) => "SCL input path binding failed",
        },
    )
}
pub(super) fn build_paths_cancellable(
    graph: &EngineeringDocument,
    rows: &[usize],
    selections: &[super::InputPathArraySelection],
    instance: Option<u16>,
    limits: PublisherBindingLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<SclReportInputs, SclReportPlanError> {
    checkpoint(SourceSpan { start: 0, end: 0 }, cancelled)?;
    if rows.is_empty() {
        return Err("SCL report input row limit".into());
    }
    if rows.len() > limits.inputs.max_inputs {
        return Err(SclReportPlanError::Resource("SCL report input row limit"));
    }
    let bindings =
        graph.resolve_publisher_bindings_paths_cancellable(limits, selections, cancelled)?;
    admitted(graph, rows, &bindings, instance, limits, cancelled)
}
fn admitted(
    graph: &EngineeringDocument,
    rows: &[usize],
    bindings: &[PublisherInput],
    instance: Option<u16>,
    limits: PublisherBindingLimits,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<SclReportInputs, SclReportPlanError> {
    let mut seen = BTreeSet::new();
    let mut inputs = Vec::new();
    for row in rows {
        checkpoint(row_span(graph, *row), cancelled)?;
        if !seen.insert(*row) {
            return Err("duplicate SCL report input row".into());
        }
        let Some(PublisherInput::Publisher(binding)) = bindings.get(*row) else {
            return Err("input requires an explicit publisher".into());
        };
        inputs.push(binding.clone());
    }
    let first = &inputs[0];
    let control = first.input.control.ok_or("missing report publisher")?;
    if inputs
        .iter()
        .any(|input| input.input.control != Some(control) || input.data_set != first.data_set)
    {
        return Err("inputs use different report publishers".into());
    }
    let control = graph
        .controls
        .get(control)
        .ok_or("invalid report control index")?;
    if control.kind != ControlBlockKind::Report {
        return Err("input publisher is not MMS reporting".into());
    }
    let node = graph
        .nodes
        .get(control.node)
        .ok_or("invalid report control node")?;
    let indexed = control
        .report_is_indexed(graph)
        .map_err(|_| "invalid report indexed flag")?;
    let name = report_name(graph, node, &control.name, indexed, instance, cancelled)?;
    let domain = control.owner.domain();
    let reference = if control.buffered {
        SclReportReference::Buffered(
            BrcbReference::new(&domain, &control.owner.logical_node, &name)
                .map_err(|_| "invalid buffered report reference")?,
        )
    } else {
        SclReportReference::Unbuffered(
            UrcbReference::new(&domain, &control.owner.logical_node, &name)
                .map_err(|_| "invalid unbuffered report reference")?,
        )
    };
    let revision = node
        .unsigned_attribute("confRev")
        .map_err(|_| "invalid report ConfRev")?
        .ok_or("missing report ConfRev")?;
    let set = graph
        .data_sets
        .get(first.data_set)
        .ok_or("invalid data set index")?;
    let domain = set.owner.domain();
    let wire_data_set = format!("{domain}/{}${}", set.owner.logical_node, set.name);
    let data_set =
        DataSetReference::parse(&format!("{domain}/{}.{}", set.owner.logical_node, set.name))
            .map_err(|_| "invalid report data set reference")?;
    if set.members.is_empty() {
        return Err("report data set size limit".into());
    }
    if set.members.len() > 4096 {
        return Err(SclReportPlanError::Resource("report data set size limit"));
    }
    let members = ordered_members(
        graph,
        set,
        limits.max_member_checks,
        "SCL report membership work limit",
        cancelled,
    )?;
    checkpoint(node.span, cancelled)?;
    Ok(SclReportInputs {
        reference,
        data_set,
        wire_data_set,
        revision,
        members,
        inputs,
    })
}

fn report_name(
    graph: &EngineeringDocument,
    node: &openiec61850_scl::engineering::EngineeringNode,
    name: &str,
    indexed: bool,
    instance: Option<u16>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<String, SclReportPlanError> {
    let mut count = 1u16;
    let mut enabled = false;
    for index in &node.children {
        checkpoint(
            graph
                .nodes
                .get(*index)
                .map_or(node.span, |child| child.span),
            cancelled,
        )?;
        let child = graph
            .nodes
            .get(*index)
            .ok_or("invalid report child index")?;
        if child.opaque || child.name != "RptEnabled" {
            continue;
        }
        if enabled {
            return Err("duplicate RptEnabled declaration".into());
        }
        enabled = true;
        count = child
            .unsigned_attribute("max")
            .map_err(|_| "invalid RptEnabled count")?
            .map(u16::try_from)
            .transpose()
            .map_err(|_| "invalid RptEnabled count")?
            .unwrap_or(1);
    }
    if count == 0 || count > 16 || (!indexed && count != 1) {
        return Err("unsupported report instance count".into());
    }
    let name = match (indexed, instance) {
        (true, Some(value)) if value > 0 && value <= count => format!("{name}{value:02}"),
        (false, None) => String::from(name),
        _ => return Err("choose an explicit valid report instance".into()),
    };
    Ok(name)
}
