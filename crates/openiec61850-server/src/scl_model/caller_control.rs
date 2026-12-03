//! Checked source selection through the existing SCL materializer and common caller CO resolver.
use super::{SclBuildError, SclBuildLimits, SclServerSelection, fixed_model_from_document};
use crate::fixed_model::{CallerControlPlan, CallerControlPlanError, CallerControlPlanLimits};
use openiec61850_scl::{model::DocumentKind, version::CompatibilityPolicy};
/// Offline source selection and bounded configuration export; contains no target owners.
#[derive(Clone, Copy, Debug)]
pub struct SclCallerControlPlanRequest<'a> {
    /// Declared SCL document kind.
    pub kind: DocumentKind,
    /// Explicit edition compatibility policy.
    pub policy: CompatibilityPolicy,
    /// Exact original IED/access-point selection.
    pub selection: SclServerSelection<'a>,
    /// Exact mapped domain/LN$CO$object$Oper, including original ldName.
    pub reference: &'a str,
    /// Temporary construction vendor, not exported as engineering identity.
    pub vendor: &'a [u8],
    /// Temporary construction model, not a target-model identity assertion.
    pub model: &'a [u8],
    /// Temporary construction revision, not a source fingerprint or IEC ConfRev.
    pub revision: &'a [u8],
    /// Original parsing/type/instance/engineering bounds.
    pub build_limits: SclBuildLimits,
    /// Original snapshot and shared control export bounds.
    pub plan_limits: CallerControlPlanLimits,
}
/// Failure returns no partial plan or live target/control mutation.
#[derive(Debug)]
pub enum SclCallerControlPlanError {
    /// Existing complete source diagnostic.
    Build(SclBuildError),
    /// Original control/type/export validation failed.
    Plan(CallerControlPlanError),
}
impl core::fmt::Display for SclCallerControlPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Build(e) => e.fmt(f),
            Self::Plan(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for SclCallerControlPlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Build(e) => e,
            Self::Plan(e) => e,
        })
    }
}
/// Parse/check the complete original source, materialize types/instances and export only the
/// selected control declarations and configured mode. Reuses the existing IED/AP/ldName/type/
/// instance/engineering construction and original caller CO resolver. No XML/parser/owned-model
/// dependency is required by the resulting generated no-heap target declarations. Source
/// permissions, values, handlers and session/command state are not installed or certified.
/// # Errors
/// Existing source diagnostic, unknown control or bounded configuration/type/export refusal.
pub fn caller_control_plan_from_document(
    input: &[u8],
    request: SclCallerControlPlanRequest<'_>,
) -> Result<CallerControlPlan, SclCallerControlPlanError> {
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
    .map_err(SclCallerControlPlanError::Build)?;
    model
        .caller_control_plan(request.reference, request.plan_limits)
        .map_err(SclCallerControlPlanError::Plan)
}

/// Export an exact caller CO plan using this graph's original policy and checked model path.
/// Materialization is offline and allocating; no caller runtime/control state is installed.
/// # Errors
/// Shared model construction or exact bounded control/type export failed.
pub fn caller_control_plan_from_engineering(
    graph: &openiec61850_scl::engineering::EngineeringDocument,
    request: super::SclEngineeringBuildRequest<'_>,
    reference: &str,
    limits: CallerControlPlanLimits,
) -> Result<CallerControlPlan, SclCallerControlPlanError> {
    request
        .build(graph)
        .map_err(SclCallerControlPlanError::Build)?
        .caller_control_plan(reference, limits)
        .map_err(SclCallerControlPlanError::Plan)
}
