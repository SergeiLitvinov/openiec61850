//! One terminal validation walk, optionally retaining an FC-filtered declaration tree.
use super::{DeclarationGraph, DeclarationRow};
use alloc::vec::Vec;
/// One selected declaration in a bounded terminal subtree; arrays are represented once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionRow {
    /// Original normalized declaration row.
    pub row: usize,
    /// Projection-local parent, or usize::MAX for the selected root.
    pub parent: usize,
    /// DA supplying inherited FC, or usize::MAX for DO/SDO.
    pub fc_owner: usize,
}
/// Terminal validation scope and optional scratch collector. Discard trace/collector contents
/// on any nonzero PathResult diagnostic; scratch can contain a traversed prefix on refusal.
pub struct Terminal<'a> {
    /// Optional exact FC. Whole DO/SDO projection excludes known other-FC branches;
    /// DA/BDA projection requires the inherited FC before traversing descendants.
    pub fc: Option<&'a str>,
    /// Optional caller-owned declaration collector; not a runtime value tree or array expansion.
    pub rows: Option<&'a mut Vec<ProjectionRow>>,
    /// Maximum retained terminal declarations; overflow uses the same resource diagnostic 11.
    pub maximum_rows: usize,
}
impl Terminal<'_> {
    /// Validate the complete terminal declaration without filtering or retaining a tree.
    pub fn complete() -> Self {
        Self {
            fc: None,
            rows: None,
            maximum_rows: usize::MAX,
        }
    }
}
struct Walker<'m, 'w, G: DeclarationGraph + ?Sized> {
    model: &'m G,
    ancestors: &'w mut [usize; 65],
    work: &'w mut usize,
    cancelled: &'w mut dyn FnMut() -> bool,
    rows: Option<&'w mut Vec<ProjectionRow>>,
    maximum_rows: usize,
}
impl<G: DeclarationGraph + ?Sized> Walker<'_, '_, G> {
    #[allow(
        clippy::too_many_lines,
        reason = "one recursive validation/selection walk shares cycle, FC and source topology"
    )]
    fn visit(
        &mut self,
        index: usize,
        depth: usize,
        parent: usize,
        fc_owner: usize,
        filter: Option<&str>,
    ) -> Result<bool, u32> {
        if (self.cancelled)() {
            return Err(11);
        }
        let model = self.model;
        let row = model.rows().get(index).ok_or(6u32)?;
        // A known different FC is outside this projection. Missing/invalid FC cannot prove
        // exclusion and is refused. Once a DA is selected, all of its BDAs inherit that FC.
        if row.path_node().kind == 7
            && let Some(fc) = filter
        {
            if row.issue() == 204
                || !crate::type_model::accepts_functional_constraint(row.field(3), model.edition())
            {
                return Err(9);
            }
            if row.field(3) != fc {
                return Ok(false);
            }
        }
        super::local(row)?;
        if row.path_node().kind == 7
            && !crate::type_model::accepts_functional_constraint(row.field(3), model.edition())
        {
            return Err(9);
        }
        let fc_owner = if row.path_node().kind == 7 {
            index
        } else {
            fc_owner
        };
        let retain = matches!(row.path_node().kind, 5..=8);
        if retain && depth > 64 {
            return Err(11);
        }
        let full = retain
            && self
                .rows
                .as_ref()
                .is_some_and(|rows| rows.len() >= self.maximum_rows);
        let filtered_object = filter.is_some() && matches!(row.path_node().kind, 5 | 6);
        if full && !filtered_object {
            return Err(11);
        }
        // A filtered object may contribute no rows. With a full collector we
        // still validate its subtree; the first selected DA will refuse.
        let position = if retain && !full {
            self.rows.as_mut().map(|rows| {
                let position = rows.len();
                rows.push(ProjectionRow {
                    row: index,
                    parent,
                    fc_owner,
                });
                position
            })
        } else {
            None
        };
        let referenced = matches!(row.path_node().kind, 5 | 6)
            || (matches!(row.path_node().kind, 7 | 8) && matches!(row.field(1), "Struct" | "Enum"));
        if !referenced {
            return Ok(true);
        }
        let target = row.path_node().reference;
        if target == usize::MAX {
            return Err(6);
        }
        if self.ancestors[..depth].contains(&target) {
            return Err(8);
        }
        self.ancestors[depth] = target;
        let template = model.rows().get(target).ok_or(6u32)?;
        super::local(template)?;
        // Omitted members cannot prove exclusion from the requested FC.
        if template.incomplete() {
            return Err(10);
        }
        let child_filter = if row.path_node().kind == 7 {
            None
        } else {
            filter
        };
        let mut included = filter.is_none() || !matches!(row.path_node().kind, 5 | 6);
        for (child, member) in model.rows().iter().enumerate() {
            if (self.cancelled)() || *self.work == 0 {
                return Err(11);
            }
            *self.work -= 1;
            if member.path_node().parent == target {
                included |= self.visit(
                    child,
                    depth + 1,
                    position.unwrap_or(parent),
                    fc_owner,
                    child_filter,
                )?;
            }
        }
        if !included && let (Some(position), Some(rows)) = (position, self.rows.as_mut()) {
            rows.truncate(position);
        }
        Ok(included)
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "borrow original resolver cycle/work state and optional output collector"
)]
pub(super) fn validate<G: DeclarationGraph + ?Sized>(
    model: &G,
    index: usize,
    ancestors: &mut [usize; 65],
    depth: usize,
    work: &mut usize,
    cancelled: &mut dyn FnMut() -> bool,
    terminal: &mut Terminal<'_>,
    fc_owner: usize,
) -> Result<(), u32> {
    let kind = model.rows()[index].path_node().kind;
    if let Some(fc) = terminal.fc {
        if !crate::type_model::accepts_functional_constraint(fc, model.edition()) {
            return Err(9);
        }
        if matches!(kind, 7 | 8)
            && model
                .rows()
                .get(fc_owner)
                .is_none_or(|owner| owner.field(3) != fc)
        {
            return Err(9);
        }
    }
    let filter = terminal.fc.filter(|_| matches!(kind, 5 | 6));
    let included = Walker {
        model,
        ancestors,
        work,
        cancelled,
        rows: terminal.rows.as_deref_mut(),
        maximum_rows: terminal.maximum_rows,
    }
    .visit(index, depth, usize::MAX, fc_owner, filter)?;
    if included { Ok(()) } else { Err(9) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_model::navigation::{DeclarationNode, OwnedDeclarationRow};
    use alloc::string::String;

    struct Graph(Vec<OwnedDeclarationRow>);

    impl DeclarationGraph for Graph {
        type Row = OwnedDeclarationRow;

        fn rows(&self) -> &[Self::Row] {
            &self.0
        }

        fn inspection(&self) -> bool {
            true
        }

        fn maximum_work(&self) -> usize {
            32_000
        }
    }

    #[test]
    fn explicit_path_and_terminal_members_share_the_component_limit() {
        const NONE: usize = usize::MAX;
        let mut graph = Graph(Vec::new());
        let row =
            |kind, parent, reference, name: &str, basic: &str, fc: &str| OwnedDeclarationRow {
                node: DeclarationNode {
                    kind,
                    parent,
                    reference,
                    ..DeclarationNode::default()
                },
                fields: [name.into(), basic.into(), String::new(), fc.into()],
                issue: 0,
                incomplete: false,
            };
        graph.0.push(row(1, NONE, NONE, "LN", "", ""));
        for component in 0..63 {
            let template = component * 2;
            graph.0.push(row(
                if component == 0 { 5 } else { 6 },
                template,
                template + 2,
                "obj",
                "",
                "",
            ));
            graph.0.push(row(2, NONE, NONE, "DOType", "", ""));
        }
        graph.0.push(row(7, 126, 128, "value", "Enum", "ST"));
        graph.0.push(row(4, NONE, NONE, "EnumType", "", ""));
        graph.0.push(row(9, 128, NONE, "on", "", ""));

        let mut path = [("obj", 0, 0); 64];
        path[63] = ("value", 0, 0);
        let resolve = |graph: &Graph, path: &[(&str, u32, u32)]| {
            crate::type_model::navigation::resolve_traced(graph, 0, path, &mut [], &mut || false)
        };
        assert_eq!(resolve(&graph, &path).diagnostic, 0);
        assert_eq!(resolve(&graph, &path[..63]).diagnostic, 0);

        graph.0[127].fields[1] = "Struct".into();
        graph.0[128].node.kind = 3;
        graph.0[129] = row(8, 128, NONE, "nested", "BOOLEAN", "");
        for path in [&path[..], &path[..63]] {
            let result = resolve(&graph, path);
            assert_eq!(result.diagnostic, 11);
            assert_eq!(result.failed_component, path.len() - 1);
        }
        let mut rows = Vec::new();
        let result = crate::type_model::navigation::resolve_projected(
            &graph,
            0,
            &path,
            &mut [],
            &mut || false,
            Terminal {
                fc: Some("MX"),
                rows: Some(&mut rows),
                maximum_rows: 0,
            },
        );
        assert_eq!(result.diagnostic, 9);
        assert_eq!(result.failed_component, 63);
        assert_eq!(rows.len(), 0);
        let result = crate::type_model::navigation::resolve_fcda_projected(
            &graph,
            0,
            &path,
            path.len(), // Compact doName is accepted, but MX conflicts with ST.
            &mut [],
            &mut || false,
            Terminal {
                fc: Some("MX"),
                rows: Some(&mut rows),
                maximum_rows: 0,
            },
        );
        assert_eq!(result.diagnostic, 9);
        assert_eq!(result.failed_component, 63);
        assert_eq!(rows.len(), 0);
        let result = crate::type_model::navigation::resolve_fcda_projected(
            &graph,
            0,
            &path,
            62, // Explicit daName starts with an SDO.
            &mut [],
            &mut || false,
            Terminal {
                fc: Some("ST"),
                rows: Some(&mut rows),
                maximum_rows: 0,
            },
        );
        assert_eq!(result.diagnostic, 14);
        assert_eq!(result.failed_component, 62);
        assert_eq!(rows.len(), 0);
    }

    #[test]
    fn exact_fc_row_quota_excludes_pruned_nested_objects() {
        const NONE: usize = usize::MAX;
        let row = |kind, parent, reference, fc: &str| OwnedDeclarationRow {
            node: DeclarationNode {
                kind,
                parent,
                reference,
                ..DeclarationNode::default()
            },
            fields: [String::new(), "BOOLEAN".into(), String::new(), fc.into()],
            issue: 0,
            incomplete: false,
        };
        let mut graph = Graph(alloc::vec![
            row(5, NONE, 1, ""),
            row(2, NONE, NONE, ""),
            row(7, 1, NONE, "ST"),
            row(6, 1, 4, ""),
            row(2, NONE, NONE, ""),
            row(6, 4, 6, ""),
            row(2, NONE, NONE, ""),
            row(7, 6, NONE, "MX"),
        ]);
        let project = |graph: &Graph, maximum_rows| {
            let mut rows = Vec::new();
            let result = validate(
                graph,
                0,
                &mut [NONE; 65],
                0,
                &mut 1000,
                &mut || false,
                &mut Terminal {
                    fc: Some("ST"),
                    rows: Some(&mut rows),
                    maximum_rows,
                },
                NONE,
            );
            (result, rows)
        };
        let (result, rows) = project(&graph, 2);
        assert_eq!(result, Ok(()));
        assert_eq!(
            rows.iter()
                .map(|row| (row.row, row.parent))
                .collect::<Vec<_>>(),
            [(0, NONE), (2, 0)]
        );
        assert_eq!(project(&graph, 1).0, Err(11));
        graph.0[7].fields[3] = "ST".into();
        assert_eq!(project(&graph, 2).0, Err(11));
        assert_eq!(project(&graph, 5).0, Ok(()));
        graph.0[7].fields[3].clear();
        assert_eq!(project(&graph, 2).0, Err(9));
    }
}
