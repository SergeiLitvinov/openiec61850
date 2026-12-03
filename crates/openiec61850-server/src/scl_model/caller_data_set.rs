//! Resolve FCDA through the existing complete source/type/instance construction path.
use super::{SclBuildError, SclBuildLimits, SclServerSelection, fixed_model_from_document};
use crate::fixed_model::{CallerDataSetPlan, CallerDataSetPlanError, CallerDataSetPlanLimits};
use openiec61850_scl::{model::DocumentKind, version::CompatibilityPolicy};

/// Offline source selection and bounded export; contains no target-runtime pointers or owners.
#[derive(Clone, Copy, Debug)]
pub struct SclCallerDataSetPlanRequest<'a> {
    /// Declared SCL document kind.
    pub kind: DocumentKind,
    /// Explicit edition compatibility policy.
    pub policy: CompatibilityPolicy,
    /// Exact IED/AP owning the static dataset.
    pub selection: SclServerSelection<'a>,
    /// Exact mapped domain/LN$dataset reference, including any SCL ldName override.
    pub reference: &'a str,
    /// Vendor for the temporary checked model construction; never exported by this plan.
    pub vendor: &'a [u8],
    /// Model identity for construction, not a target-model identity assertion.
    pub model: &'a [u8],
    /// Construction revision; never treated as an IEC ConfRev or source fingerprint.
    pub revision: &'a [u8],
    /// Original XML/engineering/type/instance/materialization bounds.
    pub build_limits: SclBuildLimits,
    /// Definition/type/aggregate encoded export bounds.
    pub plan_limits: CallerDataSetPlanLimits,
}
/// Failure publishes neither a partial plan nor any runtime registry/control mutation.
#[derive(Debug)]
pub enum SclCallerDataSetPlanError {
    /// Existing SCL parser/materialization/reference diagnostic.
    Build(SclBuildError),
    /// Exact static definition/type export rejected.
    Plan(CallerDataSetPlanError),
}
impl core::fmt::Display for SclCallerDataSetPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Build(e) => e.fmt(f),
            Self::Plan(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for SclCallerDataSetPlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Build(e) => e,
            Self::Plan(e) => e,
        })
    }
}
/// Build an immutable owned caller-dataset plan from one complete SCL input and exact selection.
/// Reuses `fixed_model_from_document`, including ldName, instances, nested BDA/array selections,
/// declaration-derived types and checked engineering references. No second FCDA mapper, I/O,
/// runtime values/control state or automatic registration is introduced. Unrelated invalid
/// declarations rejected by the existing constructor remain errors; nothing is silently skipped.
/// This establishes structural correspondence at construction, not normative IEC certification,
/// authenticity, source-file identity or later automatic engineering revision management.
/// # Errors
/// Existing source construction diagnostic or exact static dataset/type/export quota failure.
pub fn caller_data_set_plan_from_document(
    input: &[u8],
    request: SclCallerDataSetPlanRequest<'_>,
) -> Result<CallerDataSetPlan, SclCallerDataSetPlanError> {
    let model = fixed_model_from_document(
        input,
        request.kind,
        request.policy,
        request.selection,
        request.vendor,
        request.model,
        request.revision,
        request.build_limits,
    )
    .map_err(SclCallerDataSetPlanError::Build)?;
    model
        .caller_data_set_plan(request.reference, request.plan_limits)
        .map_err(SclCallerDataSetPlanError::Plan)
}

/// Export one exact static DataSet from the supplied engineering graph, without rebuilding
/// its inventory. Original policy/types/instances and complete ordered definitions are checked.
/// Offline generation allocates; installation into caller memory remains a separate operation.
/// # Errors
/// Shared construction or bounded definition/schema export failed; no partial plan is returned.
pub fn caller_data_set_plan_from_engineering(
    graph: &openiec61850_scl::engineering::EngineeringDocument,
    request: super::SclEngineeringBuildRequest<'_>,
    reference: &str,
    limits: CallerDataSetPlanLimits,
) -> Result<CallerDataSetPlan, SclCallerDataSetPlanError> {
    request
        .build(graph)
        .map_err(SclCallerDataSetPlanError::Build)?
        .caller_data_set_plan(reference, limits)
        .map_err(SclCallerDataSetPlanError::Plan)
}
#[cfg(test)]
mod tests;
