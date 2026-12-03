//! Joint caller-owned model, CO and SGCB engineering; no public unchecked commit capability.
use super::{
    CallerMmsModel, CallerMmsModelConsumer, CallerMmsModelPublicationError, CallerMmsModelVersion,
    control_service::{CallerMmsControlGroup, ControlServiceError},
    setting_group::{CallerMmsSettingServiceGroup, CallerSettingServiceGroupError},
};
use crate::{runner::CallerMmsEngineeringLease, variable_access::type_description::TypeLimits};
mod control_bindings;
mod service_declarations;
pub use service_declarations::publish_caller_model_service_declarations_drained;
mod producers;
pub use control_bindings::publish_caller_model_control_bindings_drained;
pub use producers::{
    CallerMmsBrcbHistoryReconfiguration, CallerMmsModelProducerEngineering,
    CallerMmsModelProducerError, CallerMmsModelProducerPublication,
    publish_caller_model_data_producers_drained, publish_caller_model_declarations_drained,
    publish_caller_model_producers_control_bindings_drained,
    publish_caller_model_producers_drained, publish_caller_model_producers_history_drained,
};

/// Joint engineering refusal. No model rows, bindings, lifecycle or settings change on error.
#[derive(Debug)]
pub enum CallerMmsModelServicesError {
    /// Empty original transport leases, zero owner maximum or too many supplied sources.
    Sources,
    /// Model lineage, quotas or original consumer quiescence refused publication.
    Publication(CallerMmsModelPublicationError),
    /// Original CO table, binding, lineage or retained work refused engineering.
    Control(ControlServiceError),
    /// Original SGCB table, active image, lineage or edit authority refused engineering.
    Settings(CallerSettingServiceGroupError),
    /// One SGCB name also belongs to an original CO binding or its virtual container.
    Overlap {
        /// Original setting endpoint table position.
        endpoint: usize,
        /// Original endpoint name position, including its metadata parent if present.
        name: usize,
    },
}
impl core::fmt::Display for CallerMmsModelServicesError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "model services engineering: {self:?}")
    }
}
impl core::error::Error for CallerMmsModelServicesError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Publication(error) => Some(error),
            Self::Control(error) => Some(error),
            Self::Settings(error) => Some(error),
            Self::Sources | Self::Overlap { .. } => None,
        }
    }
}
fn sources(
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    maximum: usize,
) -> Result<(), CallerMmsModelServicesError> {
    if maximum == 0 || transports.is_empty() || transports.len() > maximum {
        return Err(CallerMmsModelServicesError::Sources);
    }
    Ok(())
}
fn preflight(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    identity: super::model::ModelStorageIdentity,
    controls: &CallerMmsControlGroup<'_, '_, '_>,
    settings: &CallerMmsSettingServiceGroup<'_, '_>,
    types: TypeLimits,
) -> Result<(), CallerMmsModelServicesError> {
    controls
        .preflight_rebind_to(model, identity)
        .map_err(CallerMmsModelServicesError::Control)?;
    settings
        .preflight_rebind_to(model, types, identity)
        .map_err(CallerMmsModelServicesError::Settings)?;
    if let Some((endpoint, name)) = settings.control_overlap(controls) {
        return Err(CallerMmsModelServicesError::Overlap { endpoint, name });
    }
    Ok(())
}
/// Rebind both original service tables to an already published compatible model atomically.
/// All CO/SGCB singleton/group lineage, idle/output/edit and current-image rules apply.
/// Cross-family name ownership must be unambiguous. Every fallible check precedes any binding
/// change. Preserves replay guards, output sequences, settings, activation history and cursors.
/// Hold actual leases for every affected source through the call. Complete source mapping,
/// device/kernel/peer drain, datasets and other service/producer engineering remain external.
/// No callbacks, allocation, actuation, I/O, reservation expiry or output discard occurs.
/// # Errors
/// Source bounds, any service's preflight or conflicting original CO/SGCB ownership.
pub fn rebind_caller_model_services_drained(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    maximum_sources: usize,
    types: TypeLimits,
) -> Result<(), CallerMmsModelServicesError> {
    sources(transports, maximum_sources)?;
    preflight(model, model.storage_identity(), controls, settings, types)?;
    controls.commit_rebind(model);
    settings.commit_rebind(model);
    Ok(())
}
/// Publish an unversioned candidate and rebind the original CO/SGCB tables in one transaction.
/// Prospective local generation is checked without temporarily mutating either model. Every
/// service preflight uses the candidate's exact rows and future lineage; original row quotas,
/// consumer quiescence and source bounds are checked by the shared publish_drained path before
/// its first mutation. After publication only infallible private binding commits remain.
/// Retired rows/lineage are returned in candidate exactly as for ordinary model publication.
/// No heap, callbacks, actuation, I/O, report/history purge or reservation expiry occurs.
/// Include all original report/LogControl/outbox/BRCB consumers. The caller must separately
/// validate datasets and other dependent services and establish complete source coverage and
/// physical drain. This transaction coordinates CO/SGCB only, not the complete IED graph.
/// # Errors
/// Source/service/ownership checks or ordinary model publication refusal; both model stores
/// and every endpoint/consumer remain unchanged on error.
#[allow(
    clippy::too_many_arguments,
    reason = "Each original model, service table, source and consumer remains explicitly caller-owned"
)]
pub fn publish_caller_model_services_drained<'r, 'n, 's, 'm>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
    maximum_owners: usize,
    types: TypeLimits,
) -> Result<CallerMmsModelVersion, CallerMmsModelServicesError> {
    sources(transports, maximum_owners)?;
    let version = model
        .next_publication_version(candidate)
        .map_err(CallerMmsModelServicesError::Publication)?;
    preflight(
        candidate,
        candidate.storage_identity().with_version(Some(version)),
        controls,
        settings,
        types,
    )?;
    let published = model
        .publish_drained(candidate, transports, consumers, maximum_owners)
        .map_err(CallerMmsModelServicesError::Publication)?;
    controls.commit_rebind(model);
    settings.commit_rebind(model);
    Ok(published)
}
