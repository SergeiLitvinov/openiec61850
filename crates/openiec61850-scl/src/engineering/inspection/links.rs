//! Borrowed declaration matching without synthetic instances or first-candidate fallback.
use super::{
    InspectionDiagnosticKind, InspectionDocument, InspectionGraphLimits, InspectionNodeId,
};
use crate::engineering::{EngineeringError, EngineeringNode, EngineeringWork};
use alloc::vec::Vec;

/// Static source-link outcome, separate from all runtime/type/path admission.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectionLinkState {
    /// Exactly one candidate and unique containing hierarchy.
    Resolved = 0,
    /// Explicit iedName="None" on a Substation LNode.
    Unbound = 1,
    /// A complete supported reference has no original target.
    Missing = 2,
    /// Candidate or containing declaration identity is not unique.
    Ambiguous = 3,
    /// Opaque or unsupported declaration/placement.
    Unsupported = 4,
    /// Required source identity is incomplete; absence is not a proven missing target.
    Unavailable = 5,
}
/// Qualified reason for the source-link outcome.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectionLinkReason {
    /// No local refusal (Resolved or explicit Unbound).
    None = 0,
    /// Private/foreign namespace subtree is opaque.
    Opaque = 1,
    /// Unsupported declaration kind or hierarchy placement.
    Placement = 2,
    /// Required source-reference/owner identity attribute is absent or empty.
    Attribute = 3,
    /// Complete reference has no original LN/LN0.
    TargetMissing = 4,
    /// Duplicate source or containing IED/AP/LD identity; no first match chosen.
    DuplicateIdentity = 5,
}
/// Complete outcome and bounded original candidates. Empty pages do not erase ambiguity.
#[derive(Debug)]
pub struct InspectionLinkPage<'a> {
    /// Original source declaration, bound to the document used by this query.
    pub declaration: InspectionNodeId<'a>,
    /// Present only for Resolved, independently of page offset/capacity.
    pub logical_node: Option<InspectionNodeId<'a>>,
    /// Typed static source outcome.
    pub state: InspectionLinkState,
    /// Qualified refusal/availability reason.
    pub reason: InspectionLinkReason,
    /// Complete candidate count before pagination.
    pub total: usize,
    /// Original LN/LN0 nodes in document order; no candidate grants resolution.
    pub candidates: Vec<InspectionNodeId<'a>>,
}
/// One reverse declaration link, including ambiguous links containing the selected candidate.
#[derive(Clone, Copy, Debug)]
pub struct InspectionReference<'a> {
    /// Original LNode/FCDA declaration.
    pub declaration: InspectionNodeId<'a>,
    /// Full forward outcome, not a claim that this particular candidate is uniquely resolved.
    pub state: InspectionLinkState,
}
/// Bounded reverse-reference page. Only original LNode/FCDA declarations are returned.
#[derive(Debug)]
pub struct InspectionReferencePage<'a> {
    /// Complete count of references whose candidate set contains this original LN/LN0.
    pub total: usize,
    /// Copied declaration keys and their qualified forward state, in document order.
    pub references: Vec<InspectionReference<'a>>,
}
#[derive(Clone, Copy)]
struct Identity<'a> {
    ied: &'a str,
    ap: &'a str,
    ld: &'a str,
    prefix: &'a str,
    class: &'a str,
    inst: &'a str,
}
struct Target<'a> {
    ied: &'a str,
    ap: Option<&'a str>,
    ld: &'a str,
    prefix: &'a str,
    class: &'a str,
    inst: &'a str,
}
impl Target<'_> {
    fn matches(&self, owner: Identity<'_>) -> bool {
        self.ied == owner.ied
            && self.ap.is_none_or(|ap| ap == owner.ap)
            && self.ld == owner.ld
            && self.prefix == owner.prefix
            && self.class == owner.class
            && self.inst == owner.inst
    }
}
impl InspectionDocument {
    fn key(&self, index: usize) -> InspectionNodeId<'_> {
        InspectionNodeId {
            document: self,
            index,
        }
    }
    fn named(&self, index: usize, name: &str) -> Option<&EngineeringNode> {
        self.nodes
            .get(index)
            .filter(|node| !node.opaque && node.name == name)
    }
    fn ied(&self, index: usize) -> Option<&str> {
        let node = self.named(index, "IED")?;
        self.named(node.parent?, "SCL")?;
        nonempty(node.attribute("name"))
    }
    fn point(&self, index: usize) -> Option<(&str, &str)> {
        let node = self.named(index, "AccessPoint")?;
        Some((self.ied(node.parent?)?, nonempty(node.attribute("name"))?))
    }
    fn device(&self, index: usize) -> Option<(&str, &str, &str)> {
        let node = self.named(index, "LDevice")?;
        let server = self.named(node.parent?, "Server")?;
        let (ied, ap) = self.point(server.parent?)?;
        Some((ied, ap, nonempty(node.attribute("inst"))?))
    }
    fn identity(
        &self,
        index: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Option<Identity<'_>>, EngineeringError> {
        let node = &self.nodes[index];
        let mut parent = Some(index);
        for _ in 0..6 {
            let Some(row) = parent.and_then(|id| self.nodes.get(id)) else {
                break;
            };
            work.checkpoint(row.opening, row.opening.end - row.opening.start)?;
            parent = row.parent;
        }
        if node.opaque || !matches!(node.name.as_str(), "LN" | "LN0") {
            return Ok(None);
        }
        let Some((ied, ap, ld)) = node.parent.and_then(|id| self.device(id)) else {
            return Ok(None);
        };
        let (prefix, class, inst) = if node.name == "LN0" {
            ("", "LLN0", "")
        } else {
            let Some(class) = nonempty(node.attribute("lnClass")) else {
                return Ok(None);
            };
            (
                node.attribute("prefix").unwrap_or(""),
                class,
                node.attribute("inst").unwrap_or(""),
            )
        };
        Ok(Some(Identity {
            ied,
            ap,
            ld,
            prefix,
            class,
            inst,
        }))
    }
    fn source_target(
        &self,
        index: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Result<Target<'_>, (InspectionLinkState, InspectionLinkReason)>, EngineeringError>
    {
        use InspectionLinkReason as R;
        use InspectionLinkState as S;
        let node = &self.nodes[index];
        work.checkpoint(node.opening, node.opening.end - node.opening.start)?;
        if node.opaque {
            return Ok(Err((S::Unsupported, R::Opaque)));
        }
        let (ied, ap, ld, inst) = if node.name == "LNode" {
            let mut parent = node.parent;
            let mut substation = false;
            for _ in 0..self.depth {
                let Some(row) = parent.and_then(|id| self.nodes.get(id)) else {
                    break;
                };
                work.checkpoint(row.opening, 1)?;
                substation |= !row.opaque && row.name == "Substation";
                parent = row.parent;
            }
            if !substation {
                return Ok(Err((S::Unsupported, R::Placement)));
            }
            if node.attribute("iedName") == Some("None") {
                return Ok(Err((S::Unbound, R::None)));
            }
            let Some(ied) = nonempty(node.attribute("iedName")) else {
                return Ok(Err((S::Unavailable, R::Attribute)));
            };
            let Some(ld) = nonempty(node.attribute("ldInst")) else {
                return Ok(Err((S::Unavailable, R::Attribute)));
            };
            (ied, None, ld, node.attribute("lnInst").unwrap_or(""))
        } else if node.name == "FCDA" {
            let Some(set) = node.parent.and_then(|id| self.named(id, "DataSet")) else {
                return Ok(Err((S::Unsupported, R::Placement)));
            };
            let Some(owner) = set.parent else {
                return Ok(Err((S::Unsupported, R::Placement)));
            };
            let Some(owner) = self.identity(owner, work)? else {
                return Ok(Err((S::Unavailable, R::Attribute)));
            };
            let ld = node.attribute("ldInst").unwrap_or(owner.ld);
            if ld.is_empty() {
                return Ok(Err((S::Unavailable, R::Attribute)));
            }
            (
                owner.ied,
                Some(owner.ap),
                ld,
                node.attribute("lnInst").unwrap_or(""),
            )
        } else {
            return Ok(Err((S::Unsupported, R::Placement)));
        };
        let Some(class) = nonempty(node.attribute("lnClass")) else {
            return Ok(Err((S::Unavailable, R::Attribute)));
        };
        Ok(Ok(Target {
            ied,
            ap,
            ld,
            prefix: node.attribute("prefix").unwrap_or(""),
            class,
            inst,
        }))
    }
    fn unique_hierarchy(
        &self,
        owner: Identity<'_>,
        work: &mut EngineeringWork<'_>,
    ) -> Result<bool, EngineeringError> {
        let mut counts = [0usize; 3];
        for (id, node) in self.nodes.iter().enumerate() {
            // Covers attribute scans, direct ancestor comparisons and borrowed identity bytes.
            work.checkpoint(
                node.opening,
                (node.opening.end - node.opening.start)
                    .saturating_mul(6)
                    .saturating_add(owner.ied.len())
                    .saturating_add(owner.ap.len())
                    .saturating_add(owner.ld.len()),
            )?;
            if self.ied(id) == Some(owner.ied) {
                counts[0] += 1;
            }
            if self.point(id) == Some((owner.ied, owner.ap)) {
                counts[1] += 1;
            }
            if self.device(id) == Some((owner.ied, owner.ap, owner.ld)) {
                counts[2] += 1;
            }
        }
        Ok(counts == [1, 1, 1])
    }
    /// Inspect original source candidates despite missing/ambiguous source declarations.
    /// LNode references search declared IED/LD/LN across APs; FCDA stays in its owning IED/AP.
    /// Missing mandatory source attributes are Unavailable. No MMS domain or source node is invented.
    /// Offset counts candidates; capacity zero counts only. A page past total is empty. The complete
    /// outcome is independent of paging. All scans/copies share work; no partial page on refusal.
    /// # Errors
    /// Foreign-document ID (SCL_ARGUMENT), or SCL_CANCELLED/SCL_LIMIT.
    pub fn source_links_with_work<'a>(
        &'a self,
        declaration: InspectionNodeId<'_>,
        offset: usize,
        capacity: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InspectionLinkPage<'a>, EngineeringError> {
        use InspectionLinkReason as R;
        use InspectionLinkState as S;
        let index = self.index(declaration)?;
        let span = self.nodes[index].opening;
        work.checkpoint(span, 1)?;
        let mut page = InspectionLinkPage {
            declaration: self.key(index),
            logical_node: None,
            state: S::Unsupported,
            reason: R::Placement,
            total: 0,
            candidates: Vec::new(),
        };
        let target = match self.source_target(index, work)? {
            Ok(target) => target,
            Err((state, reason)) => {
                page.state = state;
                page.reason = reason;
                work.checkpoint(span, 1)?;
                return Ok(page);
            }
        };
        let mut ambiguous = false;
        let mut first = None;
        for (id, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.opening, 1)?;
            if node.opaque || !matches!(node.name.as_str(), "LN" | "LN0") {
                continue;
            }
            let Some(owner) = self.identity(id, work)? else {
                continue;
            };
            work.checkpoint(
                node.opening,
                target
                    .ied
                    .len()
                    .saturating_add(target.ld.len())
                    .saturating_add(target.ap.map_or(0, str::len))
                    .saturating_add(target.prefix.len())
                    .saturating_add(target.class.len())
                    .saturating_add(target.inst.len()),
            )?;
            if !target.matches(owner) {
                continue;
            }
            ambiguous |= !self.unique_hierarchy(owner, work)?;
            first.get_or_insert(id);
            if page.total >= offset && page.candidates.len() < capacity {
                work.checkpoint(node.opening, core::mem::size_of::<InspectionNodeId<'_>>())?;
                page.candidates.push(self.key(id));
            }
            page.total += 1;
        }
        (page.state, page.reason) = if ambiguous || page.total > 1 {
            (S::Ambiguous, R::DuplicateIdentity)
        } else if page.total == 0 {
            (S::Missing, R::TargetMissing)
        } else {
            page.logical_node = first.map(|id| self.key(id));
            (S::Resolved, R::None)
        };
        work.checkpoint(span, 1)?;
        Ok(page)
    }
    /// Inspect reverse original LNode/FCDA declarations containing this LN/LN0 as a candidate.
    /// Ambiguous forward links are included with their explicit state, never promoted to Resolved.
    /// Every bounded forward scan and retained row shares the caller's original work control.
    /// No XML reparsing, synthetic nodes or positive partial result/cache on refusal.
    /// # Errors
    /// SCL_ARGUMENT for a foreign/nonserver node; SCL_CANCELLED/SCL_LIMIT on global refusal.
    pub fn source_references_with_work<'a>(
        &'a self,
        logical_node: InspectionNodeId<'_>,
        offset: usize,
        capacity: usize,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InspectionReferencePage<'a>, EngineeringError> {
        let index = self.index(logical_node)?;
        if self.identity(index, work)?.is_none() {
            return Err(super::error(
                self.nodes[index].opening,
                "SCL_ARGUMENT",
                "not an original server logical node",
            ));
        }
        let mut result = InspectionReferencePage {
            total: 0,
            references: Vec::new(),
        };
        for (id, node) in self.nodes.iter().enumerate() {
            work.checkpoint(node.opening, 1)?;
            if node.opaque || !matches!(node.name.as_str(), "LNode" | "FCDA") {
                continue;
            }
            let Ok(target) = self.source_target(id, work)? else {
                continue;
            };
            let Some(owner) = self.identity(index, work)? else {
                continue;
            };
            work.checkpoint(
                node.opening,
                self.nodes[index].opening.end - self.nodes[index].opening.start,
            )?;
            if !target.matches(owner) {
                continue;
            }
            let forward = self.source_links_with_work(self.key(id), 0, 0, work)?;
            if result.total >= offset && result.references.len() < capacity {
                work.checkpoint(
                    node.opening,
                    core::mem::size_of::<InspectionReference<'_>>(),
                )?;
                result.references.push(InspectionReference {
                    declaration: self.key(id),
                    state: forward.state,
                });
            }
            result.total += 1;
        }
        work.checkpoint(self.nodes[index].opening, 1)?;
        Ok(result)
    }
    pub(super) fn reference_diagnostics(
        &mut self,
        limits: InspectionGraphLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        for index in 0..self.nodes.len() {
            let node = &self.nodes[index];
            work.checkpoint(node.opening, 1)?;
            if node.opaque || !matches!(node.name.as_str(), "LNode" | "FCDA") {
                continue;
            }
            let page = self.source_links_with_work(self.key(index), 0, 0, work)?;
            let kind = match page.state {
                InspectionLinkState::Missing => InspectionDiagnosticKind::SourceMissing,
                InspectionLinkState::Ambiguous => InspectionDiagnosticKind::SourceAmbiguous,
                InspectionLinkState::Unavailable => InspectionDiagnosticKind::SourceUnavailable,
                InspectionLinkState::Unsupported => InspectionDiagnosticKind::SourceUnsupported,
                _ => continue,
            };
            let span = self.nodes[index].opening;
            self.record(Some(index), span, kind, limits, work)?;
        }
        Ok(())
    }
}
fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}
