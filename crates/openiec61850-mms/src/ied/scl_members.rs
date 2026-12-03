//! Full ordered FCDA membership shared by report and multicast admission.
use super::ClientIdentity;
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use openiec61850_scl::{
    SourceSpan,
    engineering::{EngineeringDocument, EngineeringError},
};
mod matching;
use crate::{
    client::DataSetAttributes,
    ied::scl_values::{ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as Stage},
};

/// Prepared full ordered FCDA identity; construction grants no peer or source-lifetime authority.
/// Clones share immutable membership storage. All members, including unselected columns, are checked.
#[derive(Clone, Debug)]
pub struct SclDataSetMembership {
    members: ClientIdentity<Vec<Member>>,
}
impl SclDataSetMembership {
    /// Resolve exact member owners/names/terminal indices under a bounded graph traversal.
    /// # Errors
    /// Missing/ambiguous sources, empty/excessive lists, work quota or original SCL cancellation.
    pub fn from_document(
        graph: &EngineeringDocument,
        data_set: usize,
        limits: openiec61850_scl::engineering::PublisherBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, SclPlanError> {
        let set = graph
            .data_sets
            .get(data_set)
            .ok_or("invalid data set index")?;
        checkpoint(set.span, cancelled)?;
        if set.members.is_empty() {
            return Err("data set size limit".into());
        }
        if set.members.len() > 4096 {
            return Err(SclPlanError::Resource("data set size limit"));
        }
        Ok(Self {
            members: ClientIdentity::new(ordered_members(
                graph,
                set,
                limits.max_member_checks,
                "SCL membership work limit",
                cancelled,
            )?),
        })
    }
    /// Complete expected column count.
    pub fn len(&self) -> usize {
        self.members.len()
    }
    /// Whether the prepared list has no columns (successful construction always returns false).
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
    /// Compare actual full ordered membership with canonical paths and terminal index selection.
    /// Named-parent component/index encodings may match the same logical FCDA. No ancestor guess.
    /// # Errors
    /// Count, order, path, index, scope or unsupported selection mismatch, with actual member position.
    pub fn check(&self, attributes: &DataSetAttributes, stage: Stage) -> Result<(), D> {
        check_members(
            &self.members,
            attributes,
            stage,
            "live data set differs from SCL",
        )
    }
}
pub(crate) fn check_members(
    members: &[Member],
    attributes: &DataSetAttributes,
    stage: Stage,
    message: &'static str,
) -> Result<(), D> {
    let attributes = attributes.as_borrowed();
    if attributes.variables.len() != members.len() {
        return Err(D::new(stage, R::MemberCountMismatch, message)
            .counts(members.len(), attributes.variables.len()));
    }
    for (index, (actual, expected)) in attributes.variables.iter().zip(members).enumerate() {
        if !matching::matches(actual, expected) {
            let observed = match actual.name {
                crate::variable_access::ObjectName::DomainSpecific { item_id, .. } => item_id,
                _ => &[],
            };
            return Err(D::new(
                stage,
                matching::representation_reason(actual).unwrap_or(R::MemberMismatch),
                message,
            )
            .at_member(index)
            .counts(members.len(), attributes.variables.len())
            .names(expected.item.as_bytes(), observed));
        }
    }
    Ok(())
}

/// Preparation refuses globally on source/cancellation errors, without partial plans.
#[derive(Debug)]
pub enum SclPlanError {
    /// Exact original engineering diagnostic, including cooperative cancellation.
    Engineering(openiec61850_scl::engineering::EngineeringError),
    /// Unsupported or inconsistent input-plan configuration.
    Configuration(&'static str),
    /// Explicit row/member/comparison quota exceeded.
    Resource(&'static str),
}
impl From<&'static str> for SclPlanError {
    fn from(value: &'static str) -> Self {
        Self::Configuration(value)
    }
}
impl From<openiec61850_scl::engineering::EngineeringError> for SclPlanError {
    fn from(value: openiec61850_scl::engineering::EngineeringError) -> Self {
        Self::Engineering(value)
    }
}
impl core::fmt::Display for SclPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Engineering(error) => error.fmt(f),
            Self::Configuration(detail) | Self::Resource(detail) => f.write_str(detail),
        }
    }
}
impl core::error::Error for SclPlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Engineering(error) => Some(error),
            Self::Configuration(_) | Self::Resource(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Member {
    pub(crate) domain: String,
    pub(crate) item: String,
    pub(crate) index: Option<u32>,
    component_after_index: Option<String>,
}

fn checkpoint(span: SourceSpan, cancelled: &mut dyn FnMut() -> bool) -> Result<(), SclPlanError> {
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

pub(crate) fn ordered_members(
    graph: &EngineeringDocument,
    set: &openiec61850_scl::engineering::DataSetDefinition,
    max_checks: usize,
    quota_detail: &'static str,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Vec<Member>, SclPlanError> {
    let mut remaining = max_checks;
    let mut charge = |span| {
        checkpoint(span, cancelled)?;
        remaining = remaining
            .checked_sub(1)
            .ok_or(SclPlanError::Resource(quota_detail))?;
        Ok::<(), SclPlanError>(())
    };
    let mut sources = Vec::new();
    for (index, node) in graph.nodes.iter().enumerate() {
        charge(node.span)?;
        if matches!(node.name.as_str(), "LN0" | "LN")
            && let Some(owner) = graph.owner(index)
            && owner.ied == set.owner.ied
            && owner.access_point == set.owner.access_point
        {
            sources.push((owner, node.span));
        }
    }
    let mut source_index = BTreeMap::new();
    for (source, span) in &sources {
        charge(*span)?;
        source_index
            .entry((source.logical_device.as_str(), source.logical_node.as_str()))
            .and_modify(|entry| *entry = None)
            .or_insert(Some(source));
    }
    let mut members = Vec::new();
    for member in &set.members {
        charge(member.span)?;
        let source = match source_index
            .get(&(member.logical_device.as_str(), member.logical_node.as_str()))
        {
            Some(Some(source)) => source,
            Some(None) => return Err("ambiguous publisher member source".into()),
            None => return Err("missing publisher member source".into()),
        };
        let mut item = format!(
            "{}${}${}",
            member.logical_node,
            member.functional_constraint,
            member.data_object.replace('.', "$")
        );
        let indexed = member.indexed_attribute_path()?;
        if let Some(attribute) = indexed
            .map(|(root, _)| root)
            .or(member.data_attribute.as_deref())
        {
            item.push('$');
            item.push_str(&attribute.replace('.', "$"));
        }
        members.push(Member {
            domain: source.domain(),
            item,
            index: member.index,
            component_after_index: indexed
                .and_then(|(_, suffix)| suffix)
                .map(|s| s.replace('.', "$")),
        });
    }
    Ok(members)
}
