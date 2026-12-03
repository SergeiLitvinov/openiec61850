//! One original SCL materialization followed by complete caller startup export.
use super::{SclBuildError, SclBuildLimits, SclServerSelection, fixed_model_from_document};
use crate::fixed_model::{CallerIedPlan, CallerIedPlanError, CallerIedPlanLimits};
use openiec61850_mms::variable_access::ObjectName;
use openiec61850_scl::{model::DocumentKind, version::CompatibilityPolicy};
/// Explicit source selection and independent bounded engineering/export profiles.
#[derive(Clone, Copy, Debug)]
pub struct SclCallerIedPlanRequest<'a> {
    /// Source kind.
    pub kind: DocumentKind,
    /// Explicit edition acceptance policy.
    pub policy: CompatibilityPolicy,
    /// Exact original IED/AP selection.
    pub selection: SclServerSelection<'a>,
    /// Temporary source model identity, not an authentication claim.
    pub vendor: &'a [u8],
    /// Temporary model identity.
    pub model: &'a [u8],
    /// Temporary revision, not an IEC ConfRev.
    pub revision: &'a [u8],
    /// Original XML/type/instance/materialization quotas.
    pub build_limits: SclBuildLimits,
    /// Caller process/service export quotas.
    pub plan_limits: CallerIedPlanLimits,
}
/// No partial artifact is returned on any construction refusal.
#[derive(Debug)]
pub enum SclCallerIedPlanError {
    /// Original source diagnostic.
    Build(SclBuildError),
    /// Complete caller startup export failure.
    Plan(CallerIedPlanError),
}
impl core::fmt::Display for SclCallerIedPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Build(e) => e.fmt(f),
            Self::Plan(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for SclCallerIedPlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Build(e) => e,
            Self::Plan(e) => e,
        })
    }
}
/// Materialize once using the original checked SCL path, then export process initial values,
/// complete schemas, discovered supported controls and all original static dataset definitions.
/// Names include source ldName/prefix, values include template/instance overrides and arrays.
/// Selecting a ServerAt alias exports the original server declarations and identities.
/// XML/owned-model allocation occurs offline only. Generated runtime uses original caller rows,
/// registry and shared CO lifecycle; it is not another library/server implementation.
/// Raw rights are an explicit application policy. Remaining service counts require separate
/// installation; no normative certification, live-state migration or source authenticity implied.
/// # Errors
/// Original source construction, protected control permission or complete export refusal.
pub fn caller_ied_plan_from_document(
    input: &[u8],
    request: SclCallerIedPlanRequest<'_>,
    writable: impl FnMut(ObjectName<'_>) -> bool,
) -> Result<CallerIedPlan, SclCallerIedPlanError> {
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
    .map_err(SclCallerIedPlanError::Build)?;
    model
        .caller_ied_plan(request.plan_limits, writable)
        .map_err(SclCallerIedPlanError::Plan)
}

/// Export the caller-memory IED startup plan from the supplied graph's configuration.
/// Offline materialization allocates; the generated target remains caller-memory based.
/// Graph kind/policy are authoritative; no XML inventory is rebuilt and no I/O is started.
/// # Errors
/// Shared model construction, protected permissions or bounded complete-plan export failed.
pub fn caller_ied_plan_from_engineering(
    graph: &openiec61850_scl::engineering::EngineeringDocument,
    request: super::SclEngineeringBuildRequest<'_>,
    limits: CallerIedPlanLimits,
    writable: impl FnMut(ObjectName<'_>) -> bool,
) -> Result<CallerIedPlan, SclCallerIedPlanError> {
    request
        .build(graph)
        .map_err(SclCallerIedPlanError::Build)?
        .caller_ied_plan(limits, writable)
        .map_err(SclCallerIedPlanError::Plan)
}
#[cfg(test)]
mod tests;
