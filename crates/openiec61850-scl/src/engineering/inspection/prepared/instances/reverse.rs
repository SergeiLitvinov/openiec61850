//! Reverse instance/default links retain unresolved source/type scope instead of claiming absence.
use super::{
    EngineeringError, EngineeringWork, InspectionNodeId, InspectionTypeView, InstanceReference,
    InstanceReferencePage, InstanceReferenceScope, InstanceRow, InstanceState, InstanceValueOrigin,
    InstanceValueSelection, error,
};
use alloc::vec::Vec;
impl<'a> InspectionTypeView<'a> {
    /// Find original FCDA references into DOI/SDI/DAI/Val, including an explicitly selected template
    /// default Val. Ambiguous ancestor candidates produce qualified potential links, never unique
    /// instance admission. Source/type/array scopes that cannot be resolved are returned explicitly
    /// with zero matched_rows; they never disappear into a fabricated "no references" result.
    /// No per-reference XML/type rebuild or unbounded caller-side resolver is required.
    /// # Errors
    /// Foreign/non-instance IDs (SCL_ARGUMENT), aggregate quota/deadline/cancellation refusal.
    pub fn instance_references_with_work(
        &self,
        instance: InspectionNodeId<'_>,
        selection: InstanceValueSelection,
        offset: usize,
        capacity: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InstanceReferencePage<'a>, EngineeringError> {
        self.instance_references_scoped_with_work(instance, &[], selection, offset, capacity, work)
    }
    /// Reverse navigation with explicit per-reference intermediate array selections.
    /// All supplied scopes are validated before traversal, including those outside the output page.
    /// Unlisted references use their original FCDA scope; no target-derived index is invented.
    /// # Errors
    /// Foreign/non-FCDA/duplicate scopes or invalid choices (SCL_ARGUMENT), aggregate quotas,
    /// cancellation/deadline. Bounds and unsupported model paths remain qualified path outcomes.
    pub fn instance_references_scoped_with_work(
        &self,
        instance: InspectionNodeId<'_>,
        scopes: &[InstanceReferenceScope<'_, '_>],
        selection: InstanceValueSelection,
        offset: usize,
        capacity: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InstanceReferencePage<'a>, EngineeringError> {
        let index = self.document.index(instance)?;
        let node = &self.document.nodes[index];
        if node.opaque || !matches!(node.name.as_str(), "DOI" | "SDI" | "DAI" | "Val") {
            return Err(error(
                node.opening,
                "SCL_ARGUMENT",
                "not an original instance/value node",
            ));
        }
        let (scope_records, scope_bytes) = self.validate_reference_scopes(scopes, work)?;
        let mut result = InstanceReferencePage {
            total: 0,
            matched_references: 0,
            unresolved_references: 0,
            references: Vec::new(),
        };
        for (declaration, node) in self.document.nodes.iter().enumerate() {
            work.checkpoint(node.opening, 1)?;
            if node.opaque || node.name != "FCDA" {
                continue;
            }
            let id = self
                .document
                .node_id(declaration)
                .ok_or_else(|| error(node.opening, "SCL_MODEL", "missing original FCDA"))?;
            let mut choices = &[][..];
            for scope in scopes {
                work.checkpoint(node.opening, 1)?;
                if scope.declaration == id {
                    choices = scope.choices;
                }
            }
            let forward = self.fcda_instances_with_work(
                id,
                choices,
                selection,
                0,
                self.data.limits.max_query_records,
                work,
            )?;
            let unresolved = forward.logical_node.is_none() || forward.path_diagnostic != 0;
            let mut count = 0;
            let mut refusal = false;
            for row in &forward.rows {
                if self.contains_instance(row, index, work)? {
                    count += 1;
                    refusal |= !matches!(row.state, InstanceState::Present | InstanceState::Absent)
                        || matches!(
                            row.value_origin,
                            InstanceValueOrigin::Ambiguous
                                | InstanceValueOrigin::Invalid
                                | InstanceValueOrigin::Unsupported
                        );
                }
            }
            if count == 0 && !unresolved {
                continue;
            }
            if result.total.saturating_add(scope_records) >= self.data.limits.max_query_records {
                return Err(error(
                    node.opening,
                    "SCL_LIMIT",
                    "reverse instance references",
                ));
            }
            result.matched_references += usize::from(count != 0);
            result.unresolved_references += usize::from(unresolved);
            if result.total >= offset && result.references.len() < capacity {
                let bytes = result
                    .references
                    .len()
                    .saturating_add(1)
                    .saturating_mul(core::mem::size_of::<InstanceReference<'_>>());
                if bytes.saturating_add(scope_bytes) > self.data.limits.max_query_bytes {
                    return Err(error(node.opening, "SCL_LIMIT", "reverse instance bytes"));
                }
                work.checkpoint(node.opening, core::mem::size_of::<InstanceReference<'_>>())?;
                result.references.push(InstanceReference {
                    declaration: id,
                    matched_rows: count,
                    has_refusal: refusal || unresolved,
                    source_state: forward.source_state,
                    path_diagnostic: forward.path_diagnostic,
                });
            }
            result.total += 1;
        }
        work.checkpoint(self.document.nodes[index].opening, 1)?;
        Ok(result)
    }
    fn validate_reference_scopes(
        &self,
        scopes: &[InstanceReferenceScope<'_, '_>],
        work: &mut EngineeringWork<'_>,
    ) -> Result<(usize, usize), EngineeringError> {
        let mut records = scopes.len();
        let mut bytes = core::mem::size_of_val(scopes);
        for (position, scope) in scopes.iter().enumerate() {
            let original = self.document.index(scope.declaration)?;
            let source = &self.document.nodes[original];
            work.checkpoint(source.opening, 1)?;
            if source.opaque || source.name != "FCDA" || scope.choices.len() > 64 {
                return Err(error(source.opening, "SCL_ARGUMENT", "reverse scope"));
            }
            for prior in &scopes[..position] {
                work.checkpoint(source.opening, 1)?;
                if prior.declaration == scope.declaration {
                    return Err(error(
                        source.opening,
                        "SCL_ARGUMENT",
                        "duplicate reverse scope",
                    ));
                }
            }
            records = records.saturating_add(scope.choices.len());
            bytes = bytes.saturating_add(core::mem::size_of_val(scope.choices));
            if records > self.data.limits.max_query_records
                || bytes > self.data.limits.max_query_bytes
            {
                return Err(error(source.opening, "SCL_LIMIT", "reverse scope quota"));
            }
            for (at, choice) in scope.choices.iter().enumerate() {
                work.checkpoint(source.opening, at.saturating_add(1))?;
                if choice.component >= 63
                    || scope.choices[..at]
                        .iter()
                        .any(|prior| prior.component == choice.component)
                {
                    return Err(error(
                        source.opening,
                        "SCL_ARGUMENT",
                        "reverse array choice",
                    ));
                }
            }
        }
        Ok((records, bytes))
    }
    fn contains_instance(
        &self,
        row: &InstanceRow<'_>,
        target: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<bool, EngineeringError> {
        if row.selected_value.is_some_and(|id| id.index() == target) {
            return Ok(true);
        }
        for step in &row.trace {
            work.checkpoint(self.document.nodes[target].opening, 1)?;
            if step.instance.is_some_and(|id| id.index() == target) {
                return Ok(true);
            }
        }
        let mut current = Some(target);
        for _ in 0..self.document.depth {
            let Some(index) = current else {
                break;
            };
            work.checkpoint(self.document.nodes[index].opening, row.candidates.len())?;
            if row
                .candidates
                .iter()
                .any(|candidate| candidate.index() == index)
            {
                return Ok(true);
            }
            current = self.document.nodes[index].parent;
        }
        Ok(false)
    }
}
