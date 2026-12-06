//! Shared original declaration-path engine; no C-specific layout or XML parsing.
use super::{DeclarationGraph, DeclarationRow, PathResult, local};
/// Resolve 1..64 exact member components with optional row tracing and cooperative checkpoints.
/// Names total at most 4096 bytes; selectors are zero/one and index zero when not selected.
/// No allocation or XML parsing. Discard scratch trace contents on a nonzero diagnostic.
#[allow(
    clippy::too_many_lines,
    reason = "one ordered resolution retains all original failure positions"
)]
pub fn resolve_traced<G: DeclarationGraph + ?Sized>(
    model: &G,
    start: usize,
    path: &[(&str, u32, u32)],
    trace: &mut [usize],
    cancelled: &mut dyn FnMut() -> bool,
) -> PathResult {
    resolve_projected(
        model,
        start,
        path,
        trace,
        cancelled,
        super::projection::Terminal::complete(),
    )
}
/// Resolve using the same path engine and optional FC-filtered terminal collector.
/// Projection validation shares cycle/depth/scan limits with member lookup. No XML parsing.
/// Scratch trace/collector may contain a visited prefix on refusal and must then be discarded.
#[allow(
    clippy::too_many_lines,
    reason = "one ordered resolution retains all original failure positions"
)]
pub fn resolve_projected<G: DeclarationGraph + ?Sized>(
    model: &G,
    start: usize,
    path: &[(&str, u32, u32)],
    trace: &mut [usize],
    cancelled: &mut dyn FnMut() -> bool,
    projection: super::projection::Terminal<'_>,
) -> PathResult {
    resolve_with_roles(model, start, path, trace, cancelled, projection, None)
}

/// Resolve an FCDA path with DO, SDO, DA and BDA roles checked at lookup.
/// The first `do_count` components come from doName; the remainder come from daName.
/// Diagnostic 14 denotes a component whose declaration role differs from its FCDA field.
pub fn resolve_fcda_projected<G: DeclarationGraph + ?Sized>(
    model: &G,
    start: usize,
    path: &[(&str, u32, u32)],
    do_count: usize,
    trace: &mut [usize],
    cancelled: &mut dyn FnMut() -> bool,
    projection: super::projection::Terminal<'_>,
) -> PathResult {
    resolve_with_roles(
        model,
        start,
        path,
        trace,
        cancelled,
        projection,
        Some(do_count),
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "ordered lookup and terminal validation share work and cycle state"
)]
fn resolve_with_roles<G: DeclarationGraph + ?Sized>(
    model: &G,
    start: usize,
    path: &[(&str, u32, u32)],
    trace: &mut [usize],
    cancelled: &mut dyn FnMut() -> bool,
    mut projection: super::projection::Terminal<'_>,
    do_count: Option<usize>,
) -> PathResult {
    let mut result = empty_result();
    if path.len() > 64
        || path
            .iter()
            .fold(0usize, |sum, row| sum.saturating_add(row.0.len()))
            > 4096
    {
        result.diagnostic = 11;
        return result;
    }
    if path.is_empty()
        || do_count.is_some_and(|count| count == 0 || count > path.len())
        || start >= model.rows().len()
        || path.iter().any(|(name, index, selected)| {
            name.is_empty() || *selected > 1 || (*selected == 0 && *index != 0)
        })
    {
        result.diagnostic = 10;
        return result;
    }
    let mut work = model.maximum_work();
    let mut ancestors = [usize::MAX; 65];
    let mut depth = 1;
    ancestors[0] = start;
    let mut parent = start;
    if model.inspection()
        && let Err(error) = local(&model.rows()[start])
    {
        result.diagnostic = error;
        result.failed_component = 0;
        return result;
    }
    let mut fc = usize::MAX;
    for (position, (name, index, has_index)) in path.iter().enumerate() {
        if cancelled() {
            result.diagnostic = 11;
            result.failed_component = position;
            return result;
        }
        let matched = match member(model, parent, name, &mut work, cancelled) {
            Ok(v) => v,
            Err(error) => {
                result.diagnostic = error;
                result.failed_component = position;
                return result;
            }
        };
        let Some((row_index, row)) = matched else {
            result.diagnostic = 1;
            result.failed_component = position;
            return result;
        };
        if model.inspection()
            && let Err(error) = local(row)
        {
            result.diagnostic = error;
            result.failed_component = position;
            return result;
        }
        if let Some(do_count) = do_count {
            let expected = match position {
                0 => 5,
                position if position < do_count => 6,
                position if position == do_count => 7,
                _ => 8,
            };
            // Without daName some publishers put the entire member path in
            // doName. Parent/type traversal still constrains every transition.
            let compact =
                do_count == path.len() && position > 0 && matches!(row.path_node().kind, 7 | 8);
            if row.path_node().kind != expected && !compact {
                result.diagnostic = 14;
                result.failed_component = position;
                return result;
            }
        }
        let terminal = position + 1 == path.len();
        let error = if *has_index == 1 && row.path_node().count == 0 {
            2
        } else if *has_index == 1 && *index >= row.path_node().count {
            3
        } else if !terminal && row.path_node().count != 0 && *has_index == 0 {
            4
        } else {
            0
        };
        if error != 0 {
            result.diagnostic = error;
            result.failed_component = position;
            return result;
        }
        if row.path_node().kind == 7 {
            fc = row_index;
            if model.inspection()
                && !crate::type_model::accepts_functional_constraint(row.field(3), model.edition())
            {
                result.diagnostic = 9;
                result.failed_component = position;
                return result;
            }
        }
        if let Some(slot) = trace.get_mut(position) {
            *slot = row_index;
        }
        if terminal {
            if model.inspection()
                && let Err(error) = super::projection::validate(
                    model,
                    row_index,
                    &mut ancestors,
                    depth,
                    &mut work,
                    cancelled,
                    &mut projection,
                    fc,
                )
            {
                result.diagnostic = error;
                result.failed_component = position;
                return result;
            }
            result.node_index = row_index;
            result.fc_node_index = fc;
            result.index = *index;
            result.has_index = *has_index;
            return result;
        }
        if !(matches!(row.path_node().kind, 5 | 6) || row.field(1) == "Struct") {
            result.diagnostic = 5;
            result.failed_component = position;
            return result;
        }
        if model.inspection() {
            if row.path_node().reference == usize::MAX {
                result.diagnostic = 6;
                result.failed_component = position;
                return result;
            }
            if ancestors[..depth].contains(&row.path_node().reference) {
                result.diagnostic = 8;
                result.failed_component = position;
                return result;
            }
            ancestors[depth] = row.path_node().reference;
            depth += 1;
        }
        parent = row.path_node().reference;
    }
    result
}

/// Require an exact terminal inherited FC after successful path resolution.
/// Does not invent an FC for DO/SDO or mutate declarations.
pub fn require_fc<G: DeclarationGraph + ?Sized>(
    model: &G,
    result: &mut PathResult,
    expected_fc: Option<&str>,
    count: usize,
) {
    if result.diagnostic == 0
        && expected_fc.is_some_and(|fc| {
            model
                .rows()
                .get(result.fc_node_index)
                .is_none_or(|row| row.field(3) != fc)
        })
    {
        *result = PathResult {
            diagnostic: 9,
            failed_component: count.saturating_sub(1),
            node_index: usize::MAX,
            fc_node_index: usize::MAX,
            ..Default::default()
        };
    }
}

fn empty_result() -> PathResult {
    PathResult {
        failed_component: usize::MAX,
        node_index: usize::MAX,
        fc_node_index: usize::MAX,
        ..Default::default()
    }
}
fn member<'a, G: DeclarationGraph + ?Sized>(
    model: &'a G,
    parent: usize,
    name: &str,
    work: &mut usize,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Option<(usize, &'a G::Row)>, u32> {
    let mut matched = None;
    for (i, row) in model.rows().iter().enumerate() {
        if cancelled() {
            return Err(11);
        }
        if model.inspection() {
            if *work == 0 {
                return Err(11);
            }
            *work -= 1;
        }
        if row.path_node().parent == parent
            && matches!(row.path_node().kind, 5..=8)
            && row.field(0) == name
        {
            if matched.is_some() && model.inspection() {
                return Err(7);
            }
            if matched.is_none() {
                matched = Some((i, row));
            }
            if !model.inspection() {
                break;
            }
        }
    }
    Ok(matched)
}
