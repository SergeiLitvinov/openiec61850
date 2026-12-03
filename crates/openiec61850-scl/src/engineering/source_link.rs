//! Declaration navigation uses original graph IDs, never runtime rows or MMS domains.
use super::{
    EngineeringDocument, EngineeringError, EngineeringWork, NodeIdentity, SourceSpan, error,
};
use alloc::vec::Vec;

/// Outcome of locating a source server logical node; not type/path or service admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceLogicalNodeState {
    /// One original LN/LN0 and one declared access point match.
    Resolved,
    /// A Substation LNode intentionally has no source IED.
    Unbound,
    /// The declared server logical node or access point is absent.
    Missing,
    /// The declared logical node or access-point identity is not unique.
    Ambiguous,
    /// This node is opaque or is not a supported LNode/FCDA declaration.
    Unsupported,
}
/// Immutable copied link into the same original engineering document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceLogicalNodeLink {
    /// Original source declaration node ID passed to the query.
    pub declaration: usize,
    /// Original server LN/LN0 node ID, present only for Resolved.
    pub logical_node: Option<usize>,
    /// Explicit resolution outcome.
    pub state: SourceLogicalNodeState,
}
/// Bounded original-node candidates in document order; no candidate grants resolution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceLogicalNodePage {
    /// Same outcome as the singleton query, independent of the requested page.
    pub link: SourceLogicalNodeLink,
    /// Original LN/LN0 IDs from the requested candidate offset.
    pub candidates: Vec<usize>,
    /// Complete candidate count, including candidates outside this page.
    pub total: usize,
}
fn identity_units(identity: &NodeIdentity) -> usize {
    identity
        .ied
        .len()
        .saturating_add(identity.access_point.len())
        .saturating_add(identity.logical_device.len())
        .saturating_add(identity.logical_node.len())
        .saturating_add(
            identity
                .logical_device_name
                .as_ref()
                .map_or(0, alloc::string::String::len),
        )
}
impl EngineeringDocument {
    /// Locate the source LN/LN0 of a parsed Substation LNode or DataSet FCDA.
    /// FCDA lookup stays within its owning IED/access point, including when ldName is absent.
    /// The result uses original graph IDs and does not resolve DO/DA paths, FC or array indices.
    /// No XML reparsing, runtime model construction or inferred MMS domain is involved.
    /// Work is charged before graph scans, owner traversal and identity copies; publication is
    /// atomic. A single admitted comparison/allocation is not individually interruptible.
    /// # Errors
    /// SCL_ARGUMENT for an out-of-range node; SCL_CANCELLED/SCL_LIMIT for operation refusal.
    pub fn source_logical_node_with_work(
        &self,
        declaration: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<SourceLogicalNodeLink, EngineeringError> {
        Ok(self
            .source_logical_node_candidates_with_work(declaration, 0, 0, work)?
            .link)
    }

    /// Inspect a bounded page of original source LN/LN0 candidates without first-match fallback.
    /// Offset counts matching nodes, not graph rows. Zero capacity counts without retaining IDs;
    /// an offset past the end returns an empty page with the complete count. Ambiguous access
    /// points remain ambiguous even if they contain only one matching LN. Missing, unbound and
    /// opaque declarations return no candidates. IDs belong only to this original graph.
    /// One cumulative budget covers lookup, comparisons, identity copies and retained ID bytes.
    /// Scans finish before publication; cancellation/resource refusal returns no partial page.
    /// This is declaration navigation, never type/path, runtime or normative admission.
    /// # Errors
    /// SCL_ARGUMENT for an invalid declaration; SCL_CANCELLED/SCL_LIMIT on operation refusal.
    pub fn source_logical_node_candidates_with_work(
        &self,
        declaration: usize,
        offset: usize,
        capacity: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<SourceLogicalNodePage, EngineeringError> {
        let zero = SourceSpan { start: 0, end: 0 };
        work.checkpoint(zero, 1)?;
        let node = self.nodes.get(declaration).ok_or_else(|| {
            error(
                zero,
                "SCL_ARGUMENT",
                "source declaration node is out of range",
            )
        })?;
        let mut link = SourceLogicalNodeLink {
            declaration,
            logical_node: None,
            state: SourceLogicalNodeState::Unsupported,
        };
        let target = if node.opaque {
            None
        } else if node.name == "LNode" {
            let mut target = None;
            for reference in &self.substation_nodes {
                work.checkpoint(node.opening, 1)?;
                if reference.node == declaration {
                    work.checkpoint(
                        node.opening,
                        reference.target.as_ref().map_or(1, identity_units),
                    )?;
                    target.clone_from(&reference.target);
                    if target.is_none() {
                        link.state = SourceLogicalNodeState::Unbound;
                    }
                    break;
                }
            }
            target
        } else if node.name == "FCDA" {
            let mut target = None;
            for data_set in &self.data_sets {
                for member in &data_set.members {
                    work.checkpoint(node.opening, 1)?;
                    if member.span == node.span {
                        if target.is_some() {
                            link.state = SourceLogicalNodeState::Ambiguous;
                            work.checkpoint(node.opening, 1)?;
                            return Ok(SourceLogicalNodePage {
                                link,
                                candidates: Vec::new(),
                                total: 0,
                            });
                        }
                        work.checkpoint(
                            node.opening,
                            identity_units(&data_set.owner)
                                .saturating_add(member.logical_device.len())
                                .saturating_add(member.logical_node.len()),
                        )?;
                        let mut owner = data_set.owner.clone();
                        owner.logical_device.clone_from(&member.logical_device);
                        owner.logical_node.clone_from(&member.logical_node);
                        target = Some(owner);
                    }
                }
            }
            target
        } else {
            None
        };
        let mut page = SourceLogicalNodePage {
            link,
            candidates: Vec::new(),
            total: 0,
        };
        if let Some(target) = target {
            self.locate_source_nodes(&mut page, &target, offset, capacity, work)?;
        }
        work.checkpoint(node.opening, 1)?;
        Ok(page)
    }

    fn locate_source_nodes(
        &self,
        page: &mut SourceLogicalNodePage,
        target: &NodeIdentity,
        offset: usize,
        capacity: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        let span = self.nodes[page.link.declaration].opening;
        // Scan borrowed AP identities: do not allocate an unrelated whole-document index.
        let mut points = 0usize;
        for node in &self.nodes {
            work.checkpoint(node.opening, 1)?;
            if node.opaque || node.name != "AccessPoint" {
                continue;
            }
            let Some(parent) = node
                .parent
                .and_then(|id| self.nodes.get(id))
                .filter(|parent| !parent.opaque && parent.name == "IED")
            else {
                continue;
            };
            work.checkpoint(
                node.opening,
                (node.opening.end - node.opening.start)
                    .saturating_add(parent.opening.end - parent.opening.start)
                    .saturating_add(identity_units(target)),
            )?;
            if node.attribute("name") == Some(target.access_point.as_str())
                && parent.attribute("name") == Some(target.ied.as_str())
            {
                points = points.saturating_add(1);
            }
        }
        page.link.state = if points > 1 {
            SourceLogicalNodeState::Ambiguous
        } else {
            SourceLogicalNodeState::Missing
        };
        if points == 0 {
            return Ok(());
        }
        for (index, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.opening, 1)?;
            if node.opaque || !matches!(node.name.as_str(), "LN" | "LN0") {
                continue;
            }
            // Charge ancestor traversal and copied/comparable identity bytes before owner().
            let mut ancestor = Some(index);
            for _ in 0..self.owner_depth.min(self.nodes.len()) {
                let Some(parent) = ancestor.and_then(|parent| self.nodes.get(parent)) else {
                    break;
                };
                work.checkpoint(
                    parent.opening,
                    (parent.opening.end - parent.opening.start).saturating_mul(2),
                )?;
                ancestor = parent.parent;
            }
            work.checkpoint(span, identity_units(target))?;
            let Some(owner) = self.owner(index) else {
                continue;
            };
            if owner.ied != target.ied
                || owner.access_point != target.access_point
                || owner.logical_device != target.logical_device
                || owner.logical_node != target.logical_node
            {
                continue;
            }
            if page.total >= offset && page.candidates.len() < capacity {
                work.checkpoint(node.opening, core::mem::size_of::<usize>())?;
                page.candidates.push(index);
            }
            page.total += 1;
            if points == 1 && page.total == 1 {
                page.link.logical_node = Some(index);
                page.link.state = SourceLogicalNodeState::Resolved;
            } else {
                page.link.logical_node = None;
                page.link.state = SourceLogicalNodeState::Ambiguous;
            }
        }
        Ok(())
    }
}
