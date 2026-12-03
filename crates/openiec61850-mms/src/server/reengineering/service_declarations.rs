//! Exact service declaration publication over original CO and heterogeneous SGCB owners.
use super::{CallerMmsModelServicesError as Error, sources};
use crate::{
    runner::CallerMmsEngineeringLease,
    server::{
        CallerMmsModel, CallerMmsModelConsumer, CallerMmsModelVersion,
        control_service::{CallerMmsControlGroup, ControlBinding},
        setting_group::CallerMmsSettingServiceGroup,
    },
    variable_access::type_description::TypeLimits,
};
/// Publish candidate rows with explicitly staged original SGCB declarations and optional complete
/// CO binding replacement. Original settings/activation/edit and control/replay/output state are
/// retained. Every final endpoint schema, current active image, parent/name ownership and quota
/// is checked before the single row swap; a late consumer refusal preserves all owners/stage.
/// Staged declarations are consumed only on success. Strings/types must outlive runtime use.
/// No allocation, callback, activation, actuation, I/O, expiry, implicit purge or automatic mapping.
/// Declare every affected source/consumer and establish physical drain externally.
/// # Errors
/// Source/model/consumer, final service declarations/schema/image, overlap or quota refusal.
#[allow(
    clippy::too_many_arguments,
    reason = "Every original owner and transport bound is explicit"
)]
pub fn publish_caller_model_service_declarations_drained<'r, 'n, 's, 'm, 'control>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    controls: &mut CallerMmsControlGroup<'_, 'control, '_>,
    bindings: Option<&[ControlBinding<'control>]>,
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
    maximum: usize,
    types: TypeLimits,
) -> Result<CallerMmsModelVersion, Error> {
    publish_mode(
        model, candidate, controls, bindings, settings, transports, consumers, maximum, types, true,
    )
}
#[allow(
    clippy::too_many_arguments,
    reason = "One original coordinator shares compatible and staged declaration profiles"
)]
pub(super) fn publish_mode<'r, 'n, 's, 'm, 'control>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    controls: &mut CallerMmsControlGroup<'_, 'control, '_>,
    bindings: Option<&[ControlBinding<'control>]>,
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
    maximum: usize,
    types: TypeLimits,
    staged: bool,
) -> Result<CallerMmsModelVersion, Error> {
    sources(transports, maximum)?;
    let version = model
        .next_publication_version(candidate)
        .map_err(Error::Publication)?;
    let identity = candidate.storage_identity().with_version(Some(version));
    if let Some(bindings) = bindings {
        controls.preflight_reengineer_to(candidate, identity, bindings)
    } else {
        controls.preflight_rebind_to(candidate, identity)
    }
    .map_err(Error::Control)?;
    if staged {
        settings.preflight_declarations_to(candidate, types, identity)
    } else {
        settings.preflight_rebind_to(candidate, types, identity)
    }
    .map_err(Error::Settings)?;
    let overlap = if staged {
        settings.planned_control_overlap(controls, bindings)
    } else {
        bindings.map_or_else(
            || settings.control_overlap(controls),
            |b| settings.control_binding_overlap(b),
        )
    };
    if let Some((endpoint, name)) = overlap {
        return Err(Error::Overlap { endpoint, name });
    }
    let version = model
        .publish_drained(candidate, transports, consumers, maximum)
        .map_err(Error::Publication)?;
    if let Some(bindings) = bindings {
        controls.commit_reengineer(model, bindings);
    } else {
        controls.commit_rebind(model);
    }
    if staged {
        settings.commit_declarations(model);
    } else {
        settings.commit_rebind(model);
    }
    Ok(version)
}
