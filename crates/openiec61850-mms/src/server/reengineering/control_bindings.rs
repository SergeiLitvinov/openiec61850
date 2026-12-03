//! Explicit complete CO binding table composed with the original model and SGCB owners.
use super::CallerMmsModelServicesError as Error;
use crate::{
    runner::CallerMmsEngineeringLease,
    server::{
        CallerMmsModel, CallerMmsModelConsumer, CallerMmsModelVersion,
        control_service::{CallerMmsControlGroup, ControlBinding},
        setting_group::CallerMmsSettingServiceGroup,
    },
    variable_access::type_description::TypeLimits,
};

/// Publish model rows, explicitly replace the complete original CO binding table and rebind
/// original compatible SGCB endpoints in one transaction. New binding strings/tokens are retained
/// for the endpoint lifetime. Endpoint order and each original control policy are unchanged.
/// All old lifecycle/lineage, final schemas, unique Oper and CO/SGCB name-overlap checks precede
/// the row swap. Refusal preserves both models, all endpoints and the proposed binding table.
/// Replay guards, original association owners, output sequences and fair cursors survive.
/// No allocation, I/O, callback, expiry, actuation, automatic mapping or history/output discard.
/// Declare every affected source/consumer and establish physical drain externally.
/// # Errors
/// Model/source/consumer, proposed CO table, compatible settings or final cross-service overlap.
#[allow(
    clippy::too_many_arguments,
    reason = "all original owners and source bounds are explicit"
)]
pub fn publish_caller_model_control_bindings_drained<'r, 'n, 's, 'm, 'control>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    controls: &mut CallerMmsControlGroup<'_, 'control, '_>,
    bindings: &[ControlBinding<'control>],
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
    maximum: usize,
    types: TypeLimits,
) -> Result<CallerMmsModelVersion, Error> {
    super::service_declarations::publish_mode(
        model,
        candidate,
        controls,
        Some(bindings),
        settings,
        transports,
        consumers,
        maximum,
        types,
        false,
    )
}
