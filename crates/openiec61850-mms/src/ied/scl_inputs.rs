//! SCL external report inputs over the existing acknowledged IED report lifecycle.
use super::{DataSetReference, brcb::BrcbReference};
use crate::client::rcb::UrcbReference;
use alloc::{format, string::String, vec::Vec};
use openiec61850_scl::engineering::{
    ControlBlockKind, EngineeringDocument, InputArraySelection, InputPathArraySelection,
    PublisherBinding, PublisherBindingLimits, PublisherInput,
};

#[cfg(feature = "std")]
mod activation;
mod snapshot;
pub use snapshot::{SclInputProjectionEvent, SclInputProjectionSnapshot};
mod plan;
mod preflight;
#[cfg(feature = "std")]
pub use activation::SclReportSubscription;
pub use preflight::{SclReportPreflight, SclReportPreflightEvent};

use crate::ied::scl_members::Member;
pub use crate::ied::scl_members::SclPlanError as SclReportPlanError;

/// Checked URCB/BRCB identity; no instance is inferred for indexed controls.
#[derive(Clone, Debug)]
pub enum SclReportReference {
    /// Unbuffered report instance.
    Unbuffered(UrcbReference),
    /// Buffered report instance.
    Buffered(BrcbReference),
}
/// Owned report input plan. Preparation performs no transport or device I/O.
#[derive(Clone, Debug)]
pub struct SclReportInputs {
    reference: SclReportReference,
    data_set: DataSetReference,
    wire_data_set: String,
    revision: u32,
    members: Vec<Member>,
    inputs: Vec<PublisherBinding>,
}
impl SclReportInputs {
    /// Prepare ordinary report inputs with common type/binding/plan cancellation.
    /// The original document and previously published plans remain unchanged on refusal.
    /// # Errors
    /// Exact engineering failure/cancellation or the normal report configuration refusal.
    pub fn from_document_cancellable(
        graph: &EngineeringDocument,
        rows: &[usize],
        selections: &[InputArraySelection],
        instance: Option<u16>,
        limits: PublisherBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, SclReportPlanError> {
        plan::build_cancellable(graph, rows, selections, instance, limits, cancelled)
    }
    /// Prepare all explicit source-array dimensions using the same cancellation operation.
    /// # Errors
    /// Exact engineering failure/cancellation or the normal report configuration refusal.
    pub fn from_document_paths_cancellable(
        graph: &EngineeringDocument,
        rows: &[usize],
        selections: &[InputPathArraySelection],
        instance: Option<u16>,
        limits: PublisherBindingLimits,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Self, SclReportPlanError> {
        plan::build_paths_cancellable(graph, rows, selections, instance, limits, cancelled)
    }
    /// Resolve selected ExtRef rows belonging to one explicit MMS report publisher.
    /// For indexed ReportControl, instance must be 1..RptEnabled/max (current cap 16).
    /// For nonindexed controls it must be None. Rows cannot duplicate or cross publisher sets.
    /// # Errors
    /// Binding, index, class, source, quota or unsupported model/reference profile failure.
    pub fn from_document(
        graph: &EngineeringDocument,
        rows: &[usize],
        selections: &[InputArraySelection],
        instance: Option<u16>,
        limits: PublisherBindingLimits,
    ) -> Result<Self, &'static str> {
        plan::build(graph, rows, selections, instance, limits)
    }
    /// Prepare report inputs with explicit intermediate/terminal source-array choices.
    /// The resulting plan uses the same membership/ConfRev/type observation and report lifecycle.
    /// # Errors
    /// Missing/invalid dimensions, publisher ambiguity or the normal report-plan limits.
    pub fn from_document_paths(
        graph: &EngineeringDocument,
        rows: &[usize],
        selections: &[InputPathArraySelection],
        instance: Option<u16>,
        limits: PublisherBindingLimits,
    ) -> Result<Self, &'static str> {
        plan::build_paths(graph, rows, selections, instance, limits)
    }
    /// Exact configured wire data-set name.
    #[must_use]
    pub fn data_set(&self) -> &str {
        &self.wire_data_set
    }
    /// Expected source ConfRev; live preflight checks it before ownership mutation.
    #[must_use]
    pub const fn configuration_revision(&self) -> u32 {
        self.revision
    }
    /// Full publisher data-set size, including columns not selected by these inputs.
    #[must_use]
    pub fn members(&self) -> usize {
        self.members.len()
    }
    /// Checked input column/component/array projections in requested input order.
    #[must_use]
    pub fn inputs(&self) -> &[PublisherBinding] {
        &self.inputs
    }
    /// Explicit buffered/unbuffered instance address.
    #[must_use]
    pub fn reference(&self) -> &SclReportReference {
        &self.reference
    }
}
