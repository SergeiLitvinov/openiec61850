//! Original-document prepared declarations; one shared resolver and no source authority promotion.
use super::{EngineeringError, EngineeringWork, InspectionDocument, error, raw};
use crate::{
    SourceSpan,
    type_model::{
        self, TypeInspectionLimits, TypeProfile,
        navigation::{self, AttachmentFailure, DeclarationGraph, OwnedDeclarationRow},
    },
    version::CompatibilityPolicy,
};
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
use alloc::{collections::BTreeMap, vec::Vec};
mod instances;
pub use instances::*;
mod objref;
pub use objref::*;

/// Preparation/query bounds; one original caller work control covers every admitted pass/copy.
#[derive(Clone, Copy, Debug)]
pub struct InspectionTypeLimits {
    /// Existing declaration inspector's XML/type/value/diagnostic/scan bounds.
    pub types: TypeInspectionLimits,
    /// Explicit Supported or LegacyInt128 engineering declaration policy, never a wire capability.
    pub declarations: TypeProfile,
    /// Retained logical prepared payload; parser temporaries/allocator spare capacity are excluded.
    pub max_retained_bytes: usize,
    /// Maximum retained query rows and associated trace/candidate records before pagination.
    pub max_query_records: usize,
    /// Retained logical query bytes before pagination, including decoded lexical strings.
    pub max_query_bytes: usize,
}
struct Data {
    edition: Option<crate::version::SclEdition>,
    rows: Vec<OwnedDeclarationRow>,
    originals: Vec<usize>,
    limits: InspectionTypeLimits,
    payload: usize,
}
impl DeclarationGraph for Data {
    type Row = OwnedDeclarationRow;
    fn rows(&self) -> &[OwnedDeclarationRow] {
        &self.rows
    }
    fn edition(&self) -> Option<crate::version::SclEdition> {
        self.edition
    }
    fn inspection(&self) -> bool {
        true
    }
    fn maximum_work(&self) -> usize {
        self.limits.types.max_work
    }
}
/// Prepared original declarations borrowing one immutable document. Cannot outlive the document.
pub struct InspectionTypes<'a> {
    document: &'a InspectionDocument,
    data: Data,
}
/// A nonowning query view; prepared normalized-row indices never escape as original graph IDs.
#[derive(Clone, Copy)]
pub struct InspectionTypeView<'a> {
    document: &'a InspectionDocument,
    data: &'a Data,
}
impl InspectionTypes<'_> {
    /// Explicit frozen preparation/query bounds.
    pub const fn limits(&self) -> InspectionTypeLimits {
        self.data.limits
    }
    /// Original immutable document borrowed by this prepared context.
    pub fn document(&self) -> &InspectionDocument {
        self.document
    }
    /// Query original nodes through the same frozen document and prepared declarations.
    pub fn view(&self) -> InspectionTypeView<'_> {
        InspectionTypeView {
            document: self.document,
            data: &self.data,
        }
    }
    /// Retained logical prepared payload, separate from the original document's storage.
    pub const fn retained_bytes(&self) -> usize {
        self.data.payload
    }
}
/// Owned shared preparation on targets supporting pointer atomics; no self-referential Rust data.
/// C/host consumers keep the original document alive without copying it or granting source authority.
#[cfg(target_has_atomic = "ptr")]
pub struct SharedInspectionTypes {
    document: Arc<InspectionDocument>,
    data: Data,
}
#[cfg(target_has_atomic = "ptr")]
impl SharedInspectionTypes {
    /// Explicit frozen preparation/query bounds, independent of original graph ownership.
    pub const fn limits(&self) -> InspectionTypeLimits {
        self.data.limits
    }
    /// Prepare once against the original immutable document using common quotas/cancellation.
    /// # Errors
    /// Source/type resource/cancellation refusal or inconsistent original source mapping.
    pub fn prepare(
        document: Arc<InspectionDocument>,
        limits: InspectionTypeLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<Self, EngineeringError> {
        let data = prepare(&document, limits, work)?;
        Ok(Self { document, data })
    }
    /// Original immutable document retained by this owner; never a strict EngineeringDocument.
    pub fn document(&self) -> &InspectionDocument {
        &self.document
    }
    /// Clone ownership of this same immutable original document, preserving original node IDs.
    pub fn document_owner(&self) -> Arc<InspectionDocument> {
        Arc::clone(&self.document)
    }
    /// Read-only bounded query view through this independently owned preparation.
    pub fn view(&self) -> InspectionTypeView<'_> {
        InspectionTypeView {
            document: &self.document,
            data: &self.data,
        }
    }
    /// Retained logical prepared payload, excluding shared original document storage.
    pub const fn retained_bytes(&self) -> usize {
        self.data.payload
    }
}
impl InspectionDocument {
    /// Prepare the original declaration/type evidence once for a related query/batch sequence.
    /// Source syntax/edition comes only from this immutable document. No XML is rewritten and
    /// source IDs cannot be applied to another document. Omitted/duplicate declarations retain
    /// existing conservative inspection rules through the same normalized engine as the C inspector.
    /// # Errors
    /// Source admission, resource/cancellation refusal or inconsistent original source evidence.
    pub fn prepare_types_with_work(
        &self,
        limits: InspectionTypeLimits,
        work: &mut EngineeringWork<'_>,
    ) -> Result<InspectionTypes<'_>, EngineeringError> {
        Ok(InspectionTypes {
            document: self,
            data: prepare(self, limits, work)?,
        })
    }
}
fn prepare(
    document: &InspectionDocument,
    limits: InspectionTypeLimits,
    work: &mut EngineeringWork<'_>,
) -> Result<Data, EngineeringError> {
    let zero = SourceSpan { start: 0, end: 0 };
    if limits.max_retained_bytes == 0
        || limits.max_query_records == 0
        || limits.max_query_bytes == 0
    {
        return Err(error(zero, "SCL_ARGUMENT", "prepared inspection limits"));
    }
    work.checkpoint(zero, document.original().len())?;
    let inspection = type_model::inspect_with_profiles_cancellable(
        document.original().as_bytes(),
        document.evidence.edition.map(CompatibilityPolicy::Exact),
        document.evidence.profile,
        limits.declarations,
        limits.types,
        &mut || work.poll(),
    )
    .map_err(|failure| {
        work.failure(failure.span).unwrap_or_else(|| {
            if matches!(
                failure.kind,
                type_model::TypeModelErrorKind::ResourceLimit(..)
            ) {
                error(failure.span, "SCL_LIMIT", "prepared type inspection quota")
            } else {
                super::super::type_failure(&failure)
            }
        })
    })?;
    let mut rows = navigation::flatten(inspection.declarations, &mut || work.poll(), true)
        .ok_or_else(|| {
            work.failure(zero)
                .unwrap_or_else(|| error(zero, "SCL_MODEL", "declaration normalization"))
        })?;
    navigation::attach(
        &mut rows,
        &inspection.diagnostics,
        &inspection.sources,
        &inspection.incomplete_templates,
        limits.types.max_work,
        &mut || work.poll(),
        navigation::issue_code,
    )
    .map_err(|failure| {
        work.failure(zero).unwrap_or_else(|| {
            error(
                zero,
                if failure == AttachmentFailure::Limit {
                    "SCL_LIMIT"
                } else {
                    "SCL_MODEL"
                },
                "declaration source attachment",
            )
        })
    })?;
    let mut payload = core::mem::size_of::<Data>();
    raw::charge(&mut payload, limits.max_retained_bytes, zero, 0)?;
    for row in &rows {
        let bytes = row.fields.iter().fold(
            core::mem::size_of::<OwnedDeclarationRow>() + core::mem::size_of::<usize>(),
            |sum, text| sum.saturating_add(text.len()),
        );
        raw::charge(&mut payload, limits.max_retained_bytes, zero, bytes)?;
        work.checkpoint(zero, bytes)?;
    }
    let mut source_index = BTreeMap::new();
    for (id, node) in document.nodes.iter().enumerate() {
        work.checkpoint(node.opening, core::mem::size_of::<(SourceSpan, usize)>())?;
        if !node.opaque {
            source_index.insert((node.opening.start, node.opening.end), id);
        }
    }
    let mut originals = Vec::with_capacity(rows.len());
    for source in inspection.sources {
        work.checkpoint(source, core::mem::size_of::<usize>())?;
        originals.push(
            source_index
                .get(&(source.start, source.end))
                .copied()
                .ok_or_else(|| error(source, "SCL_MODEL", "missing original declaration source"))?,
        );
    }
    work.checkpoint(zero, 1)?;
    Ok(Data {
        edition: document.evidence.edition,
        rows,
        originals,
        limits,
        payload,
    })
}
