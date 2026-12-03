//! Explicitly unverified original graph. No conversion to strict/runtime source authority exists.
use super::{EngineeringError, EngineeringLimits, EngineeringNode, EngineeringWork, error, raw};
use crate::{
    SourceSpan,
    type_model::{
        self, TypeInspectionLimits, TypeInspectionProfile, TypeInspectionSource, TypeModelErrorKind,
    },
    version::{CompatibilityPolicy, SCL_NAMESPACE},
};
use alloc::{borrow::ToOwned, string::String, vec::Vec};
mod links;
mod prepared;
pub use links::{
    InspectionLinkPage, InspectionLinkReason, InspectionLinkState, InspectionReference,
    InspectionReferencePage,
};
#[cfg(target_has_atomic = "ptr")]
pub use prepared::SharedInspectionTypes;
pub use prepared::{
    InspectionEnumChoice, InspectionTypeLimits, InspectionTypeView, InspectionTypes,
    InstanceArraySelection, InstanceEnumRefusal, InstanceEnumValue, InstanceNumericMetadata,
    InstanceNumericRefusal, InstanceNumericValue, InstancePage, InstanceReference,
    InstanceReferencePage, InstanceReferenceScope, InstanceRow, InstanceState, InstanceTraceStep,
    InstanceValue, InstanceValueOrigin, InstanceValueSelection, ObjRefEnumMetadata,
    ObjRefNumericMetadata, ObjRefProfile, ObjRefReason, ObjRefRequest, ObjRefResult, ObjRefState,
    ObjRefTarget,
};

/// Construction bounds in addition to one caller-owned cumulative work/cancellation budget.
#[derive(Clone, Copy, Debug)]
pub struct InspectionGraphLimits {
    /// Existing bounded semantic declaration inspector; temporary storage follows these bounds.
    pub types: TypeInspectionLimits,
    /// Maximum original elements, including opaque extensions and incomplete declarations.
    pub max_nodes: usize,
    /// Retained logical payload: source, graph structs/strings/edges, evidence and diagnostics.
    /// Allocator bookkeeping/spare capacity and temporary parser/type-inspector storage are excluded.
    pub max_retained_bytes: usize,
}
/// Stable semantic diagnostic category, not an exhaustive normative conformance rule set.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectionDiagnosticKind {
    /// Core-model validation failed while XML remained inspectable.
    CoreModel = 1,
    /// Missing/invalid required declaration attribute.
    Attribute = 2,
    /// Invalid declaration placement.
    Placement = 3,
    /// Duplicate declaration identifier.
    Duplicate = 4,
    /// Invalid/unsupported basic type or explicit legacy type policy required.
    BasicType = 5,
    /// Invalid or unavailable declaration/type reference.
    TypeReference = 6,
    /// Invalid functional constraint.
    FunctionalConstraint = 7,
    /// Invalid/unsupported initial or enumeration value.
    Value = 8,
    /// Explicit no-namespace inspection; no edition authority.
    UnverifiedNamespace = 9,
    /// Source LN/LN0 target not found.
    SourceMissing = 10,
    /// Source hierarchy/target identity is ambiguous.
    SourceAmbiguous = 11,
    /// Source lookup unavailable because required attributes are absent.
    SourceUnavailable = 12,
    /// Source declaration is placed outside the supported hierarchy.
    SourceUnsupported = 13,
}
#[derive(Debug)]
struct DiagnosticRecord {
    node: Option<usize>,
    span: SourceSpan,
    kind: InspectionDiagnosticKind,
}

/// Read-only original XML, including semantic failures. Cannot serve as an EngineeringDocument.
#[derive(Debug)]
pub struct InspectionDocument {
    source: String,
    evidence: TypeInspectionSource,
    nodes: Vec<EngineeringNode>,
    diagnostics: Vec<DiagnosticRecord>,
    depth: usize,
    payload: usize,
    type_limits: TypeInspectionLimits,
}
/// A node key borrowed from one immutable document. Foreign keys are rejected by every query;
/// the borrow prevents a key from outliving or moving its document. No runtime identity is implied.
#[derive(Clone, Copy, Debug)]
pub struct InspectionNodeId<'a> {
    document: &'a InspectionDocument,
    index: usize,
}
impl PartialEq for InspectionNodeId<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.document, other.document) && self.index == other.index
    }
}
impl Eq for InspectionNodeId<'_> {}
impl InspectionNodeId<'_> {
    /// Original preorder XML index; meaningful only together with this document identity.
    pub const fn index(self) -> usize {
        self.index
    }
}
/// One copied diagnostic with original source coordinates and an optional document-bound node.
#[derive(Clone, Copy, Debug)]
pub struct InspectionDiagnostic<'a> {
    /// Deepest original containing node, when its location is known.
    pub node: Option<InspectionNodeId<'a>>,
    /// Original error span, never a rewritten source location.
    pub source: SourceSpan,
    /// Stable local semantic category.
    pub kind: InspectionDiagnosticKind,
}
impl InspectionDocument {
    /// Original bounded type-inspection configuration; source syntax/edition remains separate.
    pub const fn type_inspection_limits(&self) -> TypeInspectionLimits {
        self.type_limits
    }
    /// Retain syntactically readable source through diagnosed semantic failures. Uses the same
    /// namespace/event reader as strict engineering construction and existing type inspection.
    /// Namespace admission requires Some(policy); legacy no-namespace requires None and never
    /// infers an edition from version attributes. Private/foreign descendants stay opaque.
    /// One work budget covers all passes and retained-copy work; failure publishes no document.
    /// Semantic diagnostics are bounded and not exhaustive. Temporary type parsing is independently
    /// bounded by types; retained-byte accounting describes logical payload, not peak allocator use.
    /// # Errors
    /// SCL_ARGUMENT for invalid limits, SCL_XML/SCL_TYPE for fatal source admission, or
    /// SCL_LIMIT/SCL_CANCELLED for global refusal; never a partial positive graph.
    pub fn parse_with_work(
        input: &[u8],
        policy: Option<CompatibilityPolicy>,
        profile: TypeInspectionProfile,
        limits: InspectionGraphLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Self, EngineeringError> {
        let zero = SourceSpan { start: 0, end: 0 };
        if limits.max_nodes == 0 || limits.max_retained_bytes == 0 {
            return Err(error(zero, "SCL_ARGUMENT", "inspection graph limits"));
        }
        work.checkpoint(zero, input.len())?;
        let inspected = type_model::inspect_with_profile_cancellable(
            input,
            policy,
            profile,
            limits.types,
            &mut || work.poll(),
        )
        .map_err(|failure| {
            work.failure(failure.span).unwrap_or_else(|| {
                let limited = match &failure.kind {
                    TypeModelErrorKind::ResourceLimit(..) => true,
                    TypeModelErrorKind::Namespace(error) => super::namespace_limit(error),
                    TypeModelErrorKind::Model(error) => {
                        super::model_failure(failure.span, error).code == "SCL_LIMIT"
                    }
                    _ => false,
                };
                if limited {
                    error(failure.span, "SCL_LIMIT", "type inspection limit")
                } else {
                    super::type_failure(&failure)
                }
            })
        })?;
        let evidence = inspected.source;
        let semantic = inspected.diagnostics;
        // Drop parsed type ownership: this graph retains original declarations, not a second model.
        drop(inspected.declarations);
        drop(inspected.sources);
        drop(inspected.incomplete_templates);
        let evidence_bytes = evidence
            .version
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(evidence.revision.as_ref().map_or(0, String::len))
            .saturating_add(evidence.release.as_ref().map_or(0, String::len));
        let mut retained = 0;
        raw::charge(
            &mut retained,
            limits.max_retained_bytes,
            zero,
            input
                .len()
                .saturating_add(evidence_bytes)
                .saturating_add(core::mem::size_of::<Self>()),
        )?;
        let namespace = match profile {
            TypeInspectionProfile::SclNamespace => Some(SCL_NAMESPACE),
            TypeInspectionProfile::LegacyNoNamespace => None,
        };
        let (nodes, graph_bytes) = raw::nodes(
            input,
            EngineeringLimits {
                xml: limits.types.types.validation.xml,
                nodes: limits.max_nodes,
            },
            namespace,
            limits.max_retained_bytes - retained,
            work,
        )?;
        retained += graph_bytes;
        work.checkpoint(zero, input.len().saturating_add(evidence_bytes))?;
        let source = core::str::from_utf8(input)
            .map_err(|_| error(zero, "SCL_XML", "non-UTF-8 source"))?
            .to_owned();
        let mut result = Self {
            source,
            evidence,
            nodes,
            diagnostics: Vec::new(),
            depth: limits.types.types.validation.xml.max_depth,
            payload: retained,
            type_limits: limits.types,
        };
        for diagnostic in semantic {
            let kind = diagnostic_kind(&diagnostic.kind);
            let mut node_id = None;
            for (id, node) in result.nodes.iter().enumerate() {
                work.checkpoint(node.opening, 1)?;
                if node.span.start <= diagnostic.span.start && node.span.end >= diagnostic.span.end
                {
                    node_id = Some(id);
                }
            }
            result.record(node_id, diagnostic.span, kind, limits, work)?;
        }
        result.reference_diagnostics(limits, work)?;
        work.checkpoint(zero, 1)?;
        Ok(result)
    }
    fn record(
        &mut self,
        node: Option<usize>,
        span: SourceSpan,
        kind: InspectionDiagnosticKind,
        limits: InspectionGraphLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<(), EngineeringError> {
        if self.diagnostics.len() >= limits.types.max_diagnostics {
            return Err(error(span, "SCL_LIMIT", "inspection diagnostics"));
        }
        raw::charge(
            &mut self.payload,
            limits.max_retained_bytes,
            span,
            core::mem::size_of::<DiagnosticRecord>(),
        )?;
        work.checkpoint(span, core::mem::size_of::<DiagnosticRecord>())?;
        self.diagnostics.push(DiagnosticRecord { node, span, kind });
        Ok(())
    }
    /// Byte-exact original source, including comments, prefixes and opaque subtrees.
    pub fn original(&self) -> &str {
        &self.source
    }
    /// Explicit unverified namespace/edition evidence, never strict source authority.
    pub fn evidence(&self) -> &TypeInspectionSource {
        &self.evidence
    }
    /// Retained logical payload accounted against max_retained_bytes.
    pub const fn retained_bytes(&self) -> usize {
        self.payload
    }
    /// Number of original nodes, including malformed semantic declarations and opaque nodes.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
    /// Bind an original index to this document; no foreign/runtime ID is accepted implicitly.
    pub fn node_id(&self, index: usize) -> Option<InspectionNodeId<'_>> {
        self.nodes.get(index).map(|_| InspectionNodeId {
            document: self,
            index,
        })
    }
    fn index(&self, id: InspectionNodeId<'_>) -> Result<usize, EngineeringError> {
        if !core::ptr::eq(self, id.document) || id.index >= self.nodes.len() {
            return Err(error(
                SourceSpan { start: 0, end: 0 },
                "SCL_ARGUMENT",
                "foreign inspection node",
            ));
        }
        Ok(id.index)
    }
    /// Borrow an immutable original node. Parent/child indices belong only to this document.
    /// # Errors
    /// SCL_ARGUMENT for a node from another document.
    pub fn node(&self, id: InspectionNodeId<'_>) -> Result<&EngineeringNode, EngineeringError> {
        Ok(&self.nodes[self.index(id)?])
    }
    /// Original qualified element name, preserving its lexical prefix.
    /// # Errors
    /// SCL_ARGUMENT for a foreign node; SCL_XML if original coordinates cannot describe a tag.
    pub fn qualified_name(&self, id: InspectionNodeId<'_>) -> Result<&str, EngineeringError> {
        let node = self.node(id)?;
        self.source
            .get(node.opening.start + 1..node.opening.end)
            .and_then(|tag| {
                tag.split(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
                    .next()
            })
            .ok_or_else(|| error(node.opening, "SCL_XML", "original tag coordinates"))
    }
    /// Number of retained local semantic diagnostics; not a conformance coverage count.
    pub fn diagnostic_count(&self) -> usize {
        self.diagnostics.len()
    }
    /// Borrow one local diagnostic without allocation, reparsing or scanning.
    pub fn diagnostic(&self, index: usize) -> Option<InspectionDiagnostic<'_>> {
        self.diagnostics.get(index).map(|row| InspectionDiagnostic {
            node: row.node.and_then(|id| self.node_id(id)),
            source: row.span,
            kind: row.kind,
        })
    }
}
fn diagnostic_kind(kind: &TypeModelErrorKind) -> InspectionDiagnosticKind {
    use InspectionDiagnosticKind as K;
    match kind {
        TypeModelErrorKind::InvalidAttribute(_) => K::Attribute,
        TypeModelErrorKind::InvalidPlacement(_) => K::Placement,
        TypeModelErrorKind::DuplicateIdentifier(..) => K::Duplicate,
        TypeModelErrorKind::InvalidBasicType(_)
        | TypeModelErrorKind::LegacyTypeRequiresProfile(_) => K::BasicType,
        TypeModelErrorKind::InvalidReference { .. }
        | TypeModelErrorKind::InvalidTypeReference { .. } => K::TypeReference,
        TypeModelErrorKind::InvalidFunctionalConstraint(_) => K::FunctionalConstraint,
        TypeModelErrorKind::UnsupportedInitialValue(_)
        | TypeModelErrorKind::InvalidEnumValue
        | TypeModelErrorKind::InvalidInitialValue { .. } => K::Value,
        TypeModelErrorKind::UnverifiedInspectionNamespace => K::UnverifiedNamespace,
        _ => K::CoreModel,
    }
}
