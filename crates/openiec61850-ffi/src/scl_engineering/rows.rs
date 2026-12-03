//! Precomputed source-ID relations over the one shared original graph.
use super::{
    BTreeMap, ControlBlockKind, EngineeringDocument, OpenIec61850SclEngineering,
    OpenIec61850SclEngineeringNode, span,
};
use openiec61850_scl::{
    SourceSpan,
    engineering::{AccessPointLookupError, EngineeringError, EngineeringWork, InputOwner},
};
fn malformed() -> EngineeringError {
    EngineeringError {
        span: SourceSpan { start: 0, end: 0 },
        code: "SCL_MODEL",
        detail: String::from("invalid engineering relation"),
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "one ordered graph-to-ID conversion retains all relation tables and refuses invalid internal indices"
)]
pub(super) fn build(
    document: EngineeringDocument,
    work: &mut EngineeringWork<'_>,
    max_depth: usize,
) -> Result<OpenIec61850SclEngineering, EngineeringError> {
    let zero = SourceSpan { start: 0, end: 0 };
    work.checkpoint(
        zero,
        document
            .nodes
            .len()
            .saturating_mul(core::mem::size_of::<OpenIec61850SclEngineeringNode>()),
    )?;
    let mut nodes: Vec<OpenIec61850SclEngineeringNode> = Vec::with_capacity(document.nodes.len());
    let mut starts = BTreeMap::new();
    let access_points = document
        .access_point_index_cancellable(&mut || work.poll())
        .map_err(|error| work.failure(error.span).unwrap_or(error))?;
    for (index, node) in document.nodes.iter().enumerate() {
        work.checkpoint(node.span, 1)?;
        if !node.opaque && matches!(node.name.as_str(), "LN" | "LN0") {
            work.checkpoint(node.span, max_depth.min(document.nodes.len()))?;
        }
        starts.insert(node.span.start, index);
        let kind = if node.opaque {
            0
        } else {
            match node.name.as_str() {
                "IED" => 1,
                "AccessPoint" => 2,
                "LN0" | "LN" => match document.input_owner(index) {
                    Some(InputOwner::Server(_)) => 3,
                    Some(InputOwner::Client(_)) => 4,
                    None => 0,
                },
                _ => 0,
            }
        };
        let owner_node = if node.opaque {
            usize::MAX
        } else if kind == 3 || kind == 4 {
            index
        } else {
            node.parent
                .and_then(|p| nodes.get(p))
                .map_or(usize::MAX, |p| p.owner_node)
        };
        nodes.push(OpenIec61850SclEngineeringNode {
            kind,
            flags: u32::from(node.opaque),
            parent: node.parent.unwrap_or(usize::MAX),
            owner_node,
            input: usize::MAX,
            control: usize::MAX,
            data_set: usize::MAX,
            endpoint: usize::MAX,
            related_node: usize::MAX,
            source: span(node.span),
            opening: span(node.opening),
            children: node.children.len(),
            attributes: node.attributes.len(),
            ..Default::default()
        });
    }
    let mut inputs = Vec::with_capacity(document.inputs.len());
    for (index, input) in document.inputs.iter().enumerate() {
        work.checkpoint(
            document
                .nodes
                .get(input.node)
                .map_or(zero, |node| node.span),
            1,
        )?;
        let row = nodes.get_mut(input.node).ok_or_else(malformed)?;
        row.kind = 5;
        row.input = index;
        row.input_state = if input.ied.is_some() { 2 } else { 1 };
        inputs.push(input.node);
    }
    let mut sets = Vec::with_capacity(document.data_sets.len());
    let mut named_sets = BTreeMap::new();
    for (index, set) in document.data_sets.iter().enumerate() {
        work.checkpoint(
            set.span,
            set.members
                .len()
                .saturating_mul(core::mem::size_of::<usize>()),
        )?;
        let node = *starts.get(&set.span.start).ok_or_else(malformed)?;
        nodes[node].kind = 6;
        nodes[node].data_set = index;
        nodes[node].members = set.members.len();
        if named_sets
            .insert((set.owner.clone(), set.name.clone()), node)
            .is_some()
        {
            return Err(malformed());
        }
        let mut members = Vec::with_capacity(set.members.len());
        for member in &set.members {
            work.checkpoint(member.span, 1)?;
            let id = *starts.get(&member.span.start).ok_or_else(malformed)?;
            nodes[id].kind = 7;
            nodes[id].data_set = index;
            nodes[id].related_node = node;
            members.push(id);
        }
        sets.push((node, members));
    }
    let mut controls = Vec::with_capacity(document.controls.len());
    for (index, control) in document.controls.iter().enumerate() {
        work.checkpoint(
            document
                .nodes
                .get(control.node)
                .map_or(zero, |node| node.span),
            1,
        )?;
        let row = nodes.get_mut(control.node).ok_or_else(malformed)?;
        row.kind = match control.kind {
            ControlBlockKind::Report => 8,
            ControlBlockKind::Log => 9,
            ControlBlockKind::Goose => 10,
            ControlBlockKind::SampledValue => 11,
            ControlBlockKind::SettingGroup => 12,
        };
        row.control = index;
        if control.kind == ControlBlockKind::Report && control.buffered {
            row.flags |= 8;
        }
        row.related_node = control
            .data_set
            .as_ref()
            .and_then(|name| named_sets.get(&(control.owner.clone(), name.clone())))
            .copied()
            .unwrap_or(usize::MAX);
        if control.data_set.is_some() && row.related_node == usize::MAX {
            row.flags |= 2;
        }
        controls.push(control.node);
    }
    let mut endpoints = Vec::with_capacity(document.communication.len());
    for (index, endpoint) in document.communication.iter().enumerate() {
        work.checkpoint(
            endpoint.span,
            endpoint
                .controls
                .len()
                .saturating_mul(core::mem::size_of::<usize>()),
        )?;
        let node = *starts.get(&endpoint.span.start).ok_or_else(malformed)?;
        nodes[node].kind = 13;
        nodes[node].endpoint = index;
        nodes[node].members = endpoint.controls.len();
        match access_points.resolve(&endpoint.ied, &endpoint.access_point) {
            Ok(target) => nodes[node].related_node = target,
            Err(AccessPointLookupError::Ambiguous) => nodes[node].flags |= 4,
            Err(AccessPointLookupError::Missing) => nodes[node].flags |= 2,
        }
        let mut members = Vec::with_capacity(endpoint.controls.len());
        for control in &endpoint.controls {
            work.checkpoint(
                document
                    .nodes
                    .get(control.node)
                    .map_or(endpoint.span, |node| node.span),
                1,
            )?;
            let row = nodes.get_mut(control.node).ok_or_else(malformed)?;
            row.kind = match control.kind {
                ControlBlockKind::Goose => 14,
                ControlBlockKind::SampledValue => 15,
                _ => return Err(malformed()),
            };
            row.endpoint = index;
            row.control = control.control;
            row.related_node = document
                .controls
                .get(control.control)
                .ok_or_else(malformed)?
                .node;
            members.push(control.node);
        }
        endpoints.push((node, members));
    }
    work.checkpoint(zero, 1)?;
    Ok(OpenIec61850SclEngineering {
        fcda_types: std::sync::OnceLock::new(),
        prepared_model: std::sync::OnceLock::new(),
        origin: std::sync::Arc::new(()),
        document,
        access_points,
        nodes,
        inputs,
        controls,
        sets,
        endpoints,
    })
}
