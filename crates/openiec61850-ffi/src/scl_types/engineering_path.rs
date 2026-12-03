//! Compose existing inspection/path rules with original graph identities; no second resolver.
use super::{BuildOptions, INVALID, OpenIec61850SclInspectionConfig, TypeModelLimits};
use crate::{
    OpenIec61850SclFcdaArraySelection, OpenIec61850SclFcdaPathResult, OpenIec61850SclFcdaPathStep,
    OpenIec61850SclFcdaProjectionNode,
};
use openiec61850_scl::{
    SourceSpan,
    engineering::{
        EngineeringDocument, EngineeringError, EngineeringWork, FcdaComponentsError as E,
    },
};
use std::{
    collections::BTreeMap,
    mem,
    sync::{Arc, OnceLock},
};

pub(crate) fn validate_engineering_inspection(
    graph: &EngineeringDocument,
    config: OpenIec61850SclInspectionConfig,
) -> Result<(), i32> {
    if !super::valid_config(config.types)
        || config.max_diagnostics == 0
        || config.max_work == 0
        || crate::scl::document_kind(config.types.document_kind) != Some(graph.kind)
        || crate::scl::compatibility_policy(
            config.types.core.compatibility_policy,
            config.types.core.edition,
        ) != Some(graph.compatibility_policy())
    {
        return Err(INVALID);
    }
    Ok(())
}
fn failure(span: SourceSpan, code: &'static str, detail: &str) -> EngineeringError {
    EngineeringError {
        span,
        code,
        detail: detail.into(),
    }
}
type Output = (
    OpenIec61850SclFcdaPathResult,
    Vec<OpenIec61850SclFcdaPathStep>,
    Vec<OpenIec61850SclFcdaProjectionNode>,
);

/// One reusable type inspection per immutable engineering graph.
pub(crate) struct CachedFcdaTypes {
    key: (TypeModelLimits, usize, usize),
    work: usize,
    prepared: Arc<PreparedFcdaTypes>,
}

struct PreparedFcdaTypes {
    model: super::OpenIec61850SclTypes,
    logical_node_rows: BTreeMap<(usize, usize), usize>,
}

fn inspect_types(
    graph: &EngineeringDocument,
    config: OpenIec61850SclInspectionConfig,
    source: SourceSpan,
    work: &mut EngineeringWork<'_>,
    cache: Option<&OnceLock<CachedFcdaTypes>>,
) -> Result<Arc<PreparedFcdaTypes>, EngineeringError> {
    let limits = TypeModelLimits {
        validation: crate::scl::validation_limits(config.types.core),
        max_types_per_kind: config.types.max_types_per_kind,
        max_members: config.types.max_members,
        max_array_count: config.types.max_array_count,
        max_initial_values: config.types.max_initial_values,
    };
    let key = (limits, config.max_diagnostics, config.max_work);
    if let Some(entry) = cache
        .and_then(OnceLock::get)
        .filter(|entry| entry.key == key)
    {
        work.checkpoint(source, entry.work)?;
        return Ok(Arc::clone(&entry.prepared));
    }
    let before = work.used();
    let model = super::inspection::build(
        graph.original(),
        Some(graph.kind),
        Some(graph.compatibility_policy()),
        limits,
        BuildOptions {
            inspection: Some((config.max_diagnostics, config.max_work)),
            ..Default::default()
        },
        &mut || work.poll(),
    )
    .map_err(|error| {
        work.failure(error.span).unwrap_or_else(|| {
            let status = super::failure(&error).0;
            failure(
                error.span,
                if status == super::LIMIT {
                    "SCL_LIMIT"
                } else {
                    "SCL_TYPE"
                },
                "FCDA template inspection failed",
            )
        })
    })?;
    let mut logical_node_rows = BTreeMap::new();
    for (row, span) in model.sources.iter().enumerate() {
        work.checkpoint(source, 1)?;
        if model.rows[row].node.kind == 1 {
            work.checkpoint(*span, mem::size_of::<(SourceSpan, usize)>())?;
            logical_node_rows
                .entry((span.start, span.end))
                .or_insert(row);
        }
    }
    let prepared = Arc::new(PreparedFcdaTypes {
        model,
        logical_node_rows,
    });
    if let Some(cache) = cache {
        let _ = cache.set(CachedFcdaTypes {
            key,
            work: work.used() - before,
            prepared: Arc::clone(&prepared),
        });
    }
    Ok(prepared)
}

#[cfg(test)]
pub(crate) fn engineering_path(
    graph: &EngineeringDocument,
    result: OpenIec61850SclFcdaPathResult,
    config: OpenIec61850SclInspectionConfig,
    choices: &[OpenIec61850SclFcdaArraySelection],
    work: &mut EngineeringWork<'_>,
) -> Result<
    (
        OpenIec61850SclFcdaPathResult,
        Vec<OpenIec61850SclFcdaPathStep>,
    ),
    EngineeringError,
> {
    engineering_projection(graph, result, config, choices, work, false)
        .map(|(result, steps, _)| (result, steps))
}

#[cfg(test)]
pub(crate) fn engineering_projection(
    graph: &EngineeringDocument,
    result: OpenIec61850SclFcdaPathResult,
    config: OpenIec61850SclInspectionConfig,
    choices: &[OpenIec61850SclFcdaArraySelection],
    work: &mut EngineeringWork<'_>,
    projection: bool,
) -> Result<Output, EngineeringError> {
    engineering_projection_cached(graph, result, config, choices, work, projection, None)
}

#[allow(
    clippy::too_many_lines,
    reason = "bounded composition preserves original source and resolver diagnostics"
)]
pub(crate) fn engineering_projection_cached(
    graph: &EngineeringDocument,
    mut result: OpenIec61850SclFcdaPathResult,
    config: OpenIec61850SclInspectionConfig,
    choices: &[OpenIec61850SclFcdaArraySelection],
    work: &mut EngineeringWork<'_>,
    projection: bool,
    cache: Option<&OnceLock<CachedFcdaTypes>>,
) -> Result<Output, EngineeringError> {
    let node = &graph.nodes[result.declaration];
    let source = node.opening;
    let components = match node.fcda_components(
        choices
            .iter()
            .map(|choice| (choice.component, choice.index)),
        work,
    ) {
        Ok(components) => components,
        Err(E::Operation(error)) => return Err(error),
        Err(error) => {
            (result.diagnostic, result.failed_component) = match error {
                E::Component(component) => (14, component),
                E::Choice(component) => (15, component),
                E::Index(component) => (3, component),
                E::Operation(_) => unreachable!(),
            };
            return Ok((result, Vec::new(), Vec::new()));
        }
    };
    let path = components.path();
    let count = path.len();
    let ln = &graph.nodes[result.logical_node];
    let ln_type = ln.attribute("lnType").unwrap_or("");
    result.diagnostic = 6;
    let mut root = None;
    if let Some(scl) = graph
        .nodes
        .first()
        .filter(|node| node.name == "SCL" && node.parent.is_none())
    {
        for &container_id in &scl.children {
            let container = &graph.nodes[container_id];
            work.checkpoint(container.opening, 1)?;
            if container.opaque || container.name != "DataTypeTemplates" {
                continue;
            }
            for &id in &container.children {
                let template = &graph.nodes[id];
                work.checkpoint(template.opening, 1)?;
                if template.opaque || template.name != "LNodeType" {
                    continue;
                }
                let Some(candidate) = template.attribute("id") else {
                    continue;
                };
                work.checkpoint(
                    template.opening,
                    candidate.len().saturating_add(ln_type.len()),
                )?;
                if candidate == ln_type && root.replace(id).is_some() {
                    result.diagnostic = 7;
                    return Ok((result, Vec::new(), Vec::new()));
                }
            }
        }
    }
    let Some(root) = root else {
        return Ok((result, Vec::new(), Vec::new()));
    };
    result.logical_node_type = root;
    work.checkpoint(source, graph.original().len())?;
    let prepared = inspect_types(graph, config, source, work, cache)?;
    let model = &prepared.model;
    result.diagnostic = 10;
    let span = graph.nodes[root].opening;
    work.checkpoint(span, 1)?;
    let Some(&start) = prepared.logical_node_rows.get(&(span.start, span.end)) else {
        return Ok((result, Vec::new(), Vec::new()));
    };
    let class = if ln.name == "LN0" {
        "LLN0"
    } else {
        ln.attribute("lnClass").unwrap_or("")
    };
    if model.rows[start].fields[1] != class {
        return Ok((result, Vec::new(), Vec::new()));
    }
    let mut trace = [usize::MAX; 64];
    let mut tree = Vec::new();
    let requested_fc = node.attribute("fc").unwrap_or("");
    let resolved = super::resolve::resolve_fcda_projected(
        model,
        start,
        path,
        components.object_count(),
        &mut trace,
        &mut || work.poll(),
        super::projection::Terminal {
            fc: Some(requested_fc),
            rows: projection.then_some(&mut tree),
            maximum_rows: usize::MAX,
        },
    );
    if resolved.diagnostic == 11 {
        return Err(work
            .failure(source)
            .unwrap_or_else(|| failure(source, "SCL_LIMIT", "FCDA resolver work/depth quota")));
    }
    result.diagnostic = resolved.diagnostic;
    result.failed_component = resolved.failed_component;
    if result.diagnostic != 0 {
        return Ok((result, Vec::new(), Vec::new()));
    }
    work.checkpoint(
        source,
        count.saturating_mul(mem::size_of::<OpenIec61850SclFcdaPathStep>()),
    )?;
    let mut steps = Vec::with_capacity(count);
    for (row, component) in trace[..count].iter().zip(&path[..count]) {
        work.checkpoint(source, 1)?;
        let node = model.rows[*row].node;
        steps.push(OpenIec61850SclFcdaPathStep {
            declaration: original_node(graph, model, *row, source, work)?,
            owner_type: original_node(graph, model, node.parent, source, work)?,
            referenced_type: original_node(graph, model, node.reference, source, work)?,
            kind: node.kind,
            count: node.count,
            index: component.1,
            has_index: component.2,
        });
    }
    result.terminal = original_node(graph, model, resolved.node_index, source, work)?;
    result.fc_source = original_node(graph, model, resolved.fc_node_index, source, work)?;
    work.checkpoint(
        source,
        tree.len()
            .saturating_mul(mem::size_of::<OpenIec61850SclFcdaProjectionNode>()),
    )?;
    let mut projected = Vec::with_capacity(tree.len());
    for row in tree {
        work.checkpoint(source, 1)?;
        let node = model.rows[row.row].node;
        projected.push(OpenIec61850SclFcdaProjectionNode {
            declaration: original_node(graph, model, row.row, source, work)?,
            parent: row.parent,
            owner_type: original_node(graph, model, node.parent, source, work)?,
            referenced_type: original_node(graph, model, node.reference, source, work)?,
            fc_source: original_node(graph, model, row.fc_owner, source, work)?,
            kind: node.kind,
            count: node.count,
            index: if row.parent == usize::MAX {
                resolved.index
            } else {
                0
            },
            has_index: if row.parent == usize::MAX {
                resolved.has_index
            } else {
                0
            },
        });
    }
    work.checkpoint(source, 1)?;
    Ok((result, steps, projected))
}

fn original_node(
    graph: &EngineeringDocument,
    model: &super::OpenIec61850SclTypes,
    row: usize,
    source: SourceSpan,
    work: &mut EngineeringWork<'_>,
) -> Result<usize, EngineeringError> {
    if row == usize::MAX {
        return Ok(usize::MAX);
    }
    let span = model
        .sources
        .get(row)
        .copied()
        .ok_or_else(|| failure(source, "SCL_MODEL", "missing declaration source"))?;
    // The native handle owns an immutable graph in opening-tag order.
    let mut start = 0;
    let mut end = graph.nodes.len();
    while start < end {
        work.checkpoint(span, 1)?;
        let middle = start + (end - start) / 2;
        let candidate = &graph.nodes[middle];
        match candidate.opening.start.cmp(&span.start) {
            core::cmp::Ordering::Less => start = middle + 1,
            core::cmp::Ordering::Greater => end = middle,
            core::cmp::Ordering::Equal => {
                if candidate.opening == span && !candidate.opaque {
                    return Ok(middle);
                }
                break;
            }
        }
    }
    Err(failure(span, "SCL_MODEL", "foreign declaration source"))
}
