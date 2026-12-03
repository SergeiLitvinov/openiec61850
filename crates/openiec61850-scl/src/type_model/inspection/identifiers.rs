//! Retain declaration identity even when required metadata prevents an owned row.
use super::super::{
    ExpandedAttribute, SourceSpan, TypeModelError, TypeModelErrorKind, TypeModelLimits, attribute,
    fail,
};
use alloc::{borrow::ToOwned, collections::BTreeSet, string::String};

pub(in crate::type_model) struct DeclarationIds {
    ids: [BTreeSet<String>; 4],
    counts: [usize; 4],
}
impl DeclarationIds {
    pub(in crate::type_model) fn new() -> Self {
        Self {
            ids: core::array::from_fn(|_| BTreeSet::new()),
            counts: [0; 4],
        }
    }
    /// Called only for active direct DataTypeTemplates children, before required-field parsing.
    /// Count every declaration attempt, including missing/empty IDs and omitted declarations.
    pub(in crate::type_model) fn observe(
        &mut self,
        name: &str,
        attributes: &[ExpandedAttribute<'_>],
        span: SourceSpan,
        limits: TypeModelLimits,
    ) -> Result<Option<TypeModelError>, TypeModelError> {
        let (index, kind) = match name {
            "LNodeType" => (0, "LNodeType"),
            "DOType" => (1, "DOType"),
            "DAType" => (2, "DAType"),
            "EnumType" => (3, "EnumType"),
            _ => return Ok(None),
        };
        if self.counts[index] >= limits.max_types_per_kind {
            return Err(fail(
                span,
                TypeModelErrorKind::ResourceLimit("type declarations", limits.max_types_per_kind),
            ));
        }
        self.counts[index] += 1;
        Ok(attribute(attributes, "id")
            .filter(|id| !id.is_empty())
            .filter(|id| !self.ids[index].insert((*id).to_owned()))
            .map(|id| {
                fail(
                    span,
                    TypeModelErrorKind::DuplicateIdentifier(kind, id.to_owned()),
                )
            }))
    }
}
