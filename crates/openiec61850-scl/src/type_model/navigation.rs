//! Shared bounded declaration navigation, independent of C layouts and source/runtime authority.
//! The original C inspector and original-source queries use this same path/projection engine.
use alloc::{string::String, vec::Vec};
mod attachment;
mod owned;
mod projection;
mod resolve;
pub use attachment::{AttachedDiagnostic, AttachmentFailure, attach, issue_code};
pub use owned::flatten;
pub use projection::{ProjectionRow, Terminal};
pub use resolve::{require_fc, resolve_fcda_projected, resolve_projected, resolve_traced};

/// Read-only path-relevant metadata. Indices belong only to its containing declaration graph.
#[derive(Clone, Copy, Debug)]
pub struct PathNode {
    /// 1..4 templates,5 DO,6 SDO,7 DA,8 BDA,9 EnumVal,10 Val.
    pub kind: u32,
    /// Containing template/member index, or usize::MAX for a template.
    pub parent: usize,
    /// Referenced template, or usize::MAX if absent/unresolved.
    pub reference: usize,
    /// Zero for scalar, otherwise unexpanded array cardinality.
    pub count: u32,
}
/// One read-only row view; methods must consistently describe the same immutable declaration.
pub trait DeclarationRow {
    /// Path/containment/reference metadata in the original row space.
    fn path_node(&self) -> PathNode;
    /// Four fields: name/id, basic type/class/CDC, referenced type ID, FC.
    fn field(&self, index: usize) -> &str;
    /// Existing local inspection issue:0 healthy,202 ambiguous,204 FC,205/206 reference,
    /// other nonzero values denote an invalid/incomplete declaration.
    fn issue(&self) -> u32;
    /// Whole-template validity cannot be proven because malformed members were omitted.
    fn incomplete(&self) -> bool;
}
/// Mutable construction-only adapter. Prepared graphs remain immutable during every query.
pub trait DeclarationRowMut: DeclarationRow {
    /// Set the existing local issue code during bounded inspection attachment.
    fn set_issue(&mut self, issue: u32);
    /// Mark whole-template incompleteness without removing original member identities.
    fn set_incomplete(&mut self, incomplete: bool);
    /// Refuse a previously linked ambiguous template without inventing a replacement.
    fn set_reference(&mut self, reference: usize);
}
/// An immutable declaration-row source; successful navigation is not document/runtime admission.
pub trait DeclarationGraph {
    /// Row representation, borrowed without allocation by the shared engine.
    type Row: DeclarationRow;
    /// Immutable original row space.
    fn rows(&self) -> &[Self::Row];
    /// Explicit local inspection uses full ambiguity/whole-subtree validation.
    fn inspection(&self) -> bool;
    /// Actual source edition, when available.
    fn edition(&self) -> Option<crate::version::SclEdition> {
        None
    }
    /// Common deterministic scan bound for one path/projection operation.
    fn maximum_work(&self) -> usize;
}
/// Bounded path result, preserving the existing native inspector's diagnostic vocabulary.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PathResult {
    /// 0 success,1 missing member,2 index on scalar,3 bounds,4 intermediate index required,
    /// 5 nonstructure,6 reference unavailable,7 ambiguity,8 cycle,9 FC,10 incomplete,11 limit,14 wrong FCDA component role.
    pub diagnostic: u32,
    /// Failed component, or usize::MAX for a completed path.
    pub failed_component: usize,
    /// Terminal row, or usize::MAX on refusal.
    pub node_index: usize,
    /// DA supplying inherited FC, or usize::MAX for DO/SDO/refusal.
    pub fc_node_index: usize,
    /// Terminal selected index; zero when not selected.
    pub index: u32,
    /// Zero/one terminal element selector; arrays are not expanded.
    pub has_index: u32,
}
/// Complete normalized declaration metadata, owning no source/runtime identity.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeclarationNode {
    /// Same row-kind vocabulary as PathNode.
    pub kind: u32,
    /// bit0 transient,1 dchg,2 qchg,3 dupd,4 valImport,5 sGroup present,6 type present,7 FC present.
    pub flags: u32,
    /// Original normalized row parent; usize::MAX for template declarations.
    pub parent: usize,
    /// Unique referenced normalized template, or usize::MAX.
    pub reference: usize,
    /// Unexpanded array count, zero for scalar.
    pub count: u32,
    /// 0 not applicable,1 Spec,2 Conf,3 RO,4 Set.
    pub value_kind: u32,
    /// Signed enumeration ordinal, zero for other kinds.
    pub ordinal: i32,
    /// Val setting group; presence is separately flagged.
    pub setting_group: u32,
}
/// Owned normalized declaration row shared by source inspection and native row conversion.
#[derive(Clone, Debug)]
pub struct OwnedDeclarationRow {
    /// Normalized declaration metadata; all indices belong to this one row vector.
    pub node: DeclarationNode,
    /// Name/id, basic type/class/CDC, referenced type ID and FC (lexical text for Val rows).
    pub fields: [String; 4],
    /// Existing local inspection issue, not proof of full validity when zero.
    pub issue: u32,
    /// A complete template cannot be admitted because original members were omitted.
    pub incomplete: bool,
}
impl DeclarationRow for OwnedDeclarationRow {
    fn path_node(&self) -> PathNode {
        PathNode {
            kind: self.node.kind,
            parent: self.node.parent,
            reference: self.node.reference,
            count: self.node.count,
        }
    }
    fn field(&self, index: usize) -> &str {
        &self.fields[index]
    }
    fn issue(&self) -> u32 {
        self.issue
    }
    fn incomplete(&self) -> bool {
        self.incomplete
    }
}
impl DeclarationRowMut for OwnedDeclarationRow {
    fn set_issue(&mut self, issue: u32) {
        self.issue = issue;
    }
    fn set_incomplete(&mut self, incomplete: bool) {
        self.incomplete = incomplete;
    }
    fn set_reference(&mut self, reference: usize) {
        self.node.reference = reference;
    }
}
pub(super) fn local(row: &impl DeclarationRow) -> Result<(), u32> {
    match row.issue() {
        0 => Ok(()),
        202 => Err(7),
        204 => Err(9),
        205 | 206 => Err(6),
        _ => Err(10),
    }
}
