//! Original scalar paths without synthetic FCDA nodes; common resolver and instance walker.
use super::super::super::InspectionLinkState;
use super::super::objref::{self, ObjRefProfile, ObjRefRequest, ObjRefResult, ObjRefState};
use super::{
    Budget, Component, EngineeringError, EngineeringWork, InspectionTypeView,
    InstanceNumericRefusal, InstanceNumericValue, InstancePage, InstanceValueSelection, error,
};
use crate::{SourceSpan, type_model::navigation};
use alloc::vec::Vec;

/// Original declaration resolution, optional scalar instance evidence and numeric outcome.
/// No FCDA, instance, unit meaning or runtime authority is synthesized.
#[derive(Debug)]
pub struct ObjRefNumericMetadata<'a> {
    /// Full original target/refusal candidates from the existing declared-reference resolver.
    pub reference: ObjRefResult<'a>,
    /// Original scalar instance/default page; absent when declaration/scalar scope was refused.
    pub source: Option<InstancePage<'a>>,
    /// Exact original numeric representation or an explicit refusal.
    pub number: Result<InstanceNumericValue, InstanceNumericRefusal>,
}
impl<'a> InspectionTypeView<'a> {
    /// Resolve an explicit original scalar path and select its exact instance/default value.
    /// Uses the existing ObjRef grammar, declaration navigation, instance walker and numeric
    /// interpretation. Parameters need not be DataSet members. Every array index is explicit;
    /// aggregate/whole-array, unit/CDC interpretation and source/live authority stay separate.
    /// # Errors
    /// Original argument, cumulative work/cancellation/deadline or aggregate query quota refusal.
    #[allow(
        clippy::too_many_lines,
        reason = "one bounded reference/trace/instance transaction publishes no partial scalar evidence"
    )]
    pub fn objref_numeric_metadata_with_work(
        &self,
        profile: ObjRefProfile,
        request: ObjRefRequest<'_, '_>,
        selection: InstanceValueSelection,
        work: &mut EngineeringWork<'_>,
    ) -> Result<ObjRefNumericMetadata<'a>, EngineeringError> {
        let reference = self.resolve_objref_with_work(profile, request, work)?;
        if reference.state != ObjRefState::Resolved || reference.targets.len() != 1 {
            return Ok(ObjRefNumericMetadata {
                reference,
                source: None,
                number: Err(InstanceNumericRefusal::Path),
            });
        }
        let target = reference.targets[0];
        if !matches!(target.kind, 7 | 8)
            || (target.count != 0 && target.index.is_none())
            || self.document.node(target.node)?.attribute("bType") == Some("Struct")
        {
            return Ok(ObjRefNumericMetadata {
                reference,
                source: None,
                number: Err(InstanceNumericRefusal::Scope),
            });
        }
        let Some(ln) = target.logical_node else {
            return Ok(ObjRefNumericMetadata {
                reference,
                source: None,
                number: Err(InstanceNumericRefusal::Path),
            });
        };
        let span = self.document.node(ln)?.opening;
        let components = request.lexical.bytes().filter(|b| *b == b'.').count();
        let mut budget = Budget {
            records: 0,
            bytes: 0,
            max_records: self.data.limits.max_query_records,
            max_bytes: self.data.limits.max_query_bytes,
        };
        budget.charge(
            span,
            1usize
                .saturating_add(reference.targets.len())
                .saturating_add(components.saturating_mul(2)),
            core::mem::size_of::<ObjRefNumericMetadata<'_>>()
                .saturating_add(
                    reference
                        .targets
                        .len()
                        .saturating_mul(core::mem::size_of::<super::super::ObjRefTarget<'_>>()),
                )
                .saturating_add(components.saturating_mul(
                    core::mem::size_of::<(&str, u32, u32)>() + core::mem::size_of::<Component>(),
                )),
            work,
        )?;
        work.checkpoint(span, request.lexical.len())?;
        let (_, _, path) = objref::parse(request.lexical)
            .map_err(|_| error(span, "SCL_MODEL", "resolved reference syntax changed"))?;
        let type_id = self.document.node(ln)?.attribute("lnType").unwrap_or("");
        let mut start = None;
        for (index, row) in self.data.rows.iter().enumerate() {
            work.checkpoint(span, row.fields[0].len().saturating_add(type_id.len()))?;
            if row.node.kind == 1 && row.fields[0] == type_id && start.replace(index).is_some() {
                return Err(error(span, "SCL_MODEL", "resolved LN type changed"));
            }
        }
        let start = start.ok_or_else(|| error(span, "SCL_MODEL", "resolved LN type absent"))?;
        let mut trace = [usize::MAX; 64];
        let resolved =
            navigation::resolve_traced(self.data, start, &path, &mut trace, &mut || work.poll());
        if let Some(failure) = work.failure(span) {
            return Err(failure);
        }
        if resolved.diagnostic == 11 {
            return Err(error(span, "SCL_LIMIT", "numeric reference trace"));
        }
        if resolved.diagnostic != 0
            || self.data.originals[resolved.node_index] != target.node.index()
        {
            return Err(error(span, "SCL_MODEL", "resolved reference trace changed"));
        }
        let mut selected = Vec::new();
        for (row, part) in trace[..path.len()].iter().zip(&path) {
            work.checkpoint(span, 1)?;
            selected.push(Component {
                row: *row,
                index: (part.2 == 1).then_some(part.1),
            });
        }
        let mut rows = Vec::new();
        self.match_instances(
            ln,
            &selected,
            resolved.fc_node_index,
            selection,
            &mut budget,
            &mut rows,
            work,
        )?;
        let source = InstancePage {
            declaration: target.node,
            logical_node: Some(ln),
            source_state: InspectionLinkState::Resolved,
            path_diagnostic: 0,
            failed_component: usize::MAX,
            total: rows.len(),
            rows,
        };
        let number = self.number_from_page(&source, work)?;
        work.checkpoint(
            SourceSpan {
                start: span.start,
                end: span.end,
            },
            1,
        )?;
        Ok(ObjRefNumericMetadata {
            reference,
            source: Some(source),
            number,
        })
    }
}
