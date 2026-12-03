//! Zero-allocation adapter to the shared Rust-core declaration resolver.
use super::{OpenIec61850SclPathResult, OpenIec61850SclTypes, Row};
use openiec61850_scl::type_model::navigation::{
    DeclarationGraph, DeclarationRow, DeclarationRowMut, PathNode, PathResult,
};
impl DeclarationRow for Row {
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
impl DeclarationRowMut for Row {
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
pub(super) struct Adapter<'a>(pub(super) &'a OpenIec61850SclTypes);
impl DeclarationGraph for Adapter<'_> {
    type Row = Row;
    fn rows(&self) -> &[Row] {
        &self.0.rows
    }
    fn edition(&self) -> Option<openiec61850_scl::version::SclEdition> {
        self.0.edition
    }
    fn inspection(&self) -> bool {
        self.0.inspection
    }
    fn maximum_work(&self) -> usize {
        self.0.maximum_work
    }
}
impl From<PathResult> for OpenIec61850SclPathResult {
    fn from(value: PathResult) -> Self {
        Self {
            diagnostic: value.diagnostic,
            failed_component: value.failed_component,
            node_index: value.node_index,
            fc_node_index: value.fc_node_index,
            index: value.index,
            has_index: value.has_index,
        }
    }
}
impl From<OpenIec61850SclPathResult> for PathResult {
    fn from(value: OpenIec61850SclPathResult) -> Self {
        Self {
            diagnostic: value.diagnostic,
            failed_component: value.failed_component,
            node_index: value.node_index,
            fc_node_index: value.fc_node_index,
            index: value.index,
            has_index: value.has_index,
        }
    }
}
