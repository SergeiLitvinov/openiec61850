//! Match only original instance nodes; whole arrays enumerate original slots without synthesis.
use super::{
    Budget, Component, EngineeringError, EngineeringWork, InspectionNodeId, InspectionTypeView,
    InstanceRow, InstanceState as S, InstanceTraceStep, InstanceValueOrigin,
    InstanceValueSelection, error,
};
use crate::SourceSpan;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
#[derive(Clone, Copy)]
struct Match<'a> {
    id: InspectionNodeId<'a>,
    index: Option<u32>,
    state: S,
}
struct Walker<'a, 'p, 'w, 'c> {
    view: InspectionTypeView<'a>,
    components: &'p [Component],
    fc_owner: usize,
    selection: InstanceValueSelection,
    budget: &'w mut Budget,
    rows: &'w mut Vec<InstanceRow<'a>>,
    work: &'w mut EngineeringWork<'c>,
    trace: Vec<InstanceTraceStep<'a>>,
}
impl<'a> Walker<'a, '_, '_, '_> {
    fn walk(
        &mut self,
        parent: Option<InspectionNodeId<'a>>,
        position: usize,
        whole: bool,
    ) -> Result<(), EngineeringError> {
        if position == self.components.len() {
            return self.emit(S::Present, None, &[], whole);
        }
        let component = self.components[position];
        let declared = &self.view.data.rows[component.row];
        let definition = self
            .view
            .document
            .node_id(self.view.data.originals[component.row])
            .expect("original declaration");
        let span = self.view.document.node(definition)?.opening;
        self.work
            .checkpoint(span, core::mem::size_of::<InstanceTraceStep<'_>>())?;
        let whole = whole || declared.node.count != 0 && component.index.is_none();
        let Some(parent) = parent else {
            return self.absent(position, whole);
        };
        // Detach the borrowed candidate vector from the mutable walk state before descending.
        let found = self.collect(parent, position)?;
        if found.is_empty() {
            return self.absent(position, whole);
        }
        if let Some(invalid) = found.iter().find(|entry| entry.state != S::Present) {
            let state = invalid.state;
            let candidates: Vec<_> = found.iter().map(|entry| entry.id).collect();
            return self.refused(position, state, &candidates, whole);
        }
        if declared.node.count == 0 || component.index.is_some() {
            if found.len() != 1 {
                let candidates: Vec<_> = found.iter().map(|entry| entry.id).collect();
                return self.refused(position, S::Ambiguous, &candidates, whole);
            }
            let found = found[0];
            self.trace.push(InstanceTraceStep {
                declaration: definition,
                instance: Some(found.id),
                count: declared.node.count,
                index: found.index,
            });
            let result = self.walk(Some(found.id), position + 1, whole);
            self.trace.pop();
            return result;
        }
        let mut groups: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (index, entry) in found.iter().enumerate() {
            self.budget
                .charge(span, 1, core::mem::size_of::<usize>(), self.work)?;
            groups
                .entry(entry.index.expect("validated array ix"))
                .or_default()
                .push(index);
        }
        let mut seen = BTreeSet::new();
        for entry in &found {
            self.work.checkpoint(span, 1)?;
            let index = entry.index.expect("validated array ix");
            if !seen.insert(index) {
                continue;
            }
            let group = &groups[&index];
            if group.len() > 1 {
                let candidates: Vec<_> = group.iter().map(|index| found[*index].id).collect();
                self.refused(position, S::Ambiguous, &candidates, whole)?;
                continue;
            }
            self.trace.push(InstanceTraceStep {
                declaration: definition,
                instance: Some(entry.id),
                count: declared.node.count,
                index: Some(index),
            });
            self.walk(Some(entry.id), position + 1, whole)?;
            self.trace.pop();
        }
        Ok(())
    }
    fn collect(
        &mut self,
        parent: InspectionNodeId<'a>,
        position: usize,
    ) -> Result<Vec<Match<'a>>, EngineeringError> {
        let component = self.components[position];
        let declared = &self.view.data.rows[component.row];
        let node = self.view.document.node(parent)?;
        let expected = if position == 0 {
            "DOI"
        } else if matches!(declared.node.kind, 5 | 6) || declared.fields[1] == "Struct" {
            "SDI"
        } else {
            "DAI"
        };
        let mut result = Vec::new();
        for child_id in &node.children {
            let child = &self.view.document.nodes[*child_id];
            self.work.checkpoint(
                child.opening,
                (child.opening.end - child.opening.start).saturating_add(declared.fields[0].len()),
            )?;
            if child.opaque || !matches!(child.name.as_str(), "DOI" | "SDI" | "DAI") {
                continue;
            }
            let name = child.attribute("name");
            if name.is_some_and(|name| !name.is_empty() && name != declared.fields[0]) {
                continue;
            }
            let mut state = if name.is_none_or(str::is_empty) {
                S::Unavailable
            } else if child.name != expected {
                S::Unsupported
            } else {
                S::Present
            };
            let index = if let Ok(index) = child
                .attribute("ix")
                .map(crate::lexical::unsigned_int_attribute)
                .transpose()
            {
                index
            } else {
                state = S::InvalidIndex;
                None
            };
            if declared.node.count == 0 && index.is_some()
                || declared.node.count != 0
                    && index.is_none_or(|index| index >= declared.node.count)
            {
                state = S::InvalidIndex;
            }
            if state == S::Present
                && component
                    .index
                    .is_some_and(|selected| index != Some(selected))
            {
                continue;
            }
            self.budget.charge(
                child.opening,
                1,
                core::mem::size_of::<Match<'_>>(),
                self.work,
            )?;
            result.push(Match {
                id: self
                    .view
                    .document
                    .node_id(*child_id)
                    .expect("original child"),
                index,
                state,
            });
        }
        Ok(result)
    }
    fn absent(&mut self, position: usize, whole: bool) -> Result<(), EngineeringError> {
        let length = self.trace.len();
        self.suffix(position)?;
        let whole = whole
            || self.components[position..]
                .iter()
                .any(|step| self.view.data.rows[step.row].node.count != 0 && step.index.is_none());
        let result = self.emit(S::Absent, None, &[], whole);
        self.trace.truncate(length);
        result
    }
    fn refused(
        &mut self,
        position: usize,
        state: S,
        candidates: &[InspectionNodeId<'a>],
        whole: bool,
    ) -> Result<(), EngineeringError> {
        let length = self.trace.len();
        self.suffix(position)?;
        let failed = self
            .view
            .document
            .node_id(self.view.data.originals[self.components[position].row]);
        let result = self.emit(state, failed, candidates, whole);
        self.trace.truncate(length);
        result
    }
    fn suffix(&mut self, position: usize) -> Result<(), EngineeringError> {
        for step in &self.components[position..] {
            let definition = self
                .view
                .document
                .node_id(self.view.data.originals[step.row])
                .expect("original declaration");
            self.work.checkpoint(
                self.view.document.node(definition)?.opening,
                core::mem::size_of::<InstanceTraceStep<'_>>(),
            )?;
            self.trace.push(InstanceTraceStep {
                declaration: definition,
                instance: None,
                count: self.view.data.rows[step.row].node.count,
                index: step.index,
            });
        }
        Ok(())
    }
    fn emit(
        &mut self,
        state: S,
        failed: Option<InspectionNodeId<'a>>,
        candidates: &[InspectionNodeId<'a>],
        whole: bool,
    ) -> Result<(), EngineeringError> {
        let leaf = self.components.last().expect("nonempty typed path").row;
        let declaration = self
            .view
            .document
            .node_id(self.view.data.originals[leaf])
            .expect("original leaf");
        let span = self.view.document.node(declaration)?.opening;
        let records = 1usize
            .saturating_add(self.trace.len())
            .saturating_add(candidates.len());
        let bytes = core::mem::size_of::<InstanceRow<'_>>()
            .saturating_add(
                self.trace
                    .len()
                    .saturating_mul(core::mem::size_of::<InstanceTraceStep<'_>>()),
            )
            .saturating_add(
                candidates
                    .len()
                    .saturating_mul(core::mem::size_of::<InspectionNodeId<'_>>()),
            );
        self.budget.charge(span, records, bytes, self.work)?;
        let instance = self.trace.last().and_then(|step| step.instance);
        let mut row = InstanceRow {
            declaration,
            fc_source: (self.fc_owner != usize::MAX).then(|| {
                self.view
                    .document
                    .node_id(self.view.data.originals[self.fc_owner])
                    .expect("original FC")
            }),
            trace: self.trace.clone(),
            state,
            candidates: candidates.to_vec(),
            failed_declaration: failed,
            value_origin: InstanceValueOrigin::Absent,
            selected_value: None,
            value: None,
            declaration_val_kind: None,
            instance_val_kind: None,
            declaration_val_import: None,
            instance_val_import: None,
            whole_array_scope: whole,
        };
        self.view.select_value(
            leaf,
            instance,
            self.selection,
            &mut row,
            self.budget,
            self.work,
        )?;
        self.rows.push(row);
        Ok(())
    }
}
impl<'a> InspectionTypeView<'a> {
    #[allow(
        clippy::too_many_arguments,
        reason = "one bounded walker shares original source, selection, staging and work state"
    )]
    pub(super) fn match_instances(
        &self,
        logical_node: InspectionNodeId<'a>,
        components: &[Component],
        fc_owner: usize,
        selection: InstanceValueSelection,
        budget: &mut Budget,
        rows: &mut Vec<InstanceRow<'a>>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        if components.is_empty() {
            return Err(error(
                SourceSpan { start: 0, end: 0 },
                "SCL_MODEL",
                "empty instance path",
            ));
        }
        let mut walker = Walker {
            view: *self,
            components,
            fc_owner,
            selection,
            budget,
            rows,
            work,
            trace: Vec::new(),
        };
        walker.walk(Some(logical_node), 0, false)
    }
}
