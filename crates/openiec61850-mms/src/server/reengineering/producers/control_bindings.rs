//! Proposed CO names use the same model/producer/history coordinator as unchanged bindings.
use super::{
    CallerMmsBrcbHistoryReconfiguration, CallerMmsControlGroup, CallerMmsEngineeringLease,
    CallerMmsLcbReconfiguration, CallerMmsModel, CallerMmsModelConsumer,
    CallerMmsModelProducerEngineering, CallerMmsModelProducerError,
    CallerMmsModelProducerPublication, CallerMmsModelServicesError, CallerMmsModelVersion,
    CallerMmsProducerReconfigurationWorkspace, CallerMmsRcbReconfiguration,
    CallerMmsSettingServiceGroup, CallerNamedListRegistry, CallerNamedListUpdate,
    CallerNamedListUpdateSlot, ModelServices, TypeLimits, publish_with_services,
};
use crate::server::control_service::ControlBinding;
impl<'name> ModelServices
    for (
        &mut CallerMmsControlGroup<'_, 'name, '_>,
        &[ControlBinding<'name>],
        &mut CallerMmsSettingServiceGroup<'_, '_>,
    )
{
    fn publish<'r, 'n, 's, 'm>(
        &mut self,
        model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
        candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
        maximum: usize,
        types: TypeLimits,
    ) -> Result<CallerMmsModelVersion, CallerMmsModelServicesError> {
        super::super::publish_caller_model_control_bindings_drained(
            model, candidate, self.0, self.1, self.2, transports, consumers, maximum, types,
        )
    }
}
/// Publish complete model, explicit replacement CO bindings, compatible SGCB, final DataSets,
/// RCB/LCB engineering and optional original BRCB capture epochs through the original coordinator.
/// The binding table is complete and in original endpoint order; no endpoint is replaced and
/// each original control policy/lifecycle/replay/output lineage is preserved. All ordinary
/// source, consumer, projection, producer, history and service admission precedes mutation.
/// The supplied CO names/reference/token strings outlive the original endpoints. No allocation,
/// callbacks, actuation, I/O, automatic mapping, ConfRev inference or implicit history purge.
/// Complete owner/source mapping and physical drain remain application responsibilities.
/// # Errors
/// Any original graph transaction refusal, proposed CO table/schema or final CO/SGCB overlap.
/// Live/staged models, original owners and identity outputs are preserved on refusal.
/// # Panics
/// Only if private exclusive preparation contradicts its infallible commit payload.
#[allow(
    clippy::too_many_arguments,
    reason = "every original caller owner remains explicit"
)]
pub fn publish_caller_model_producers_control_bindings_drained<'r, 'n, 's, 'm, 'control>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    controls: &mut CallerMmsControlGroup<'_, 'control, '_>,
    bindings: &[ControlBinding<'control>],
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    registry: &mut CallerNamedListRegistry<'_, '_>,
    updates: &[CallerNamedListUpdate<'_>],
    staging: &mut [CallerNamedListUpdateSlot<'_>],
    logs: &mut [CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
    reports: &mut [CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>],
    histories: &mut [CallerMmsBrcbHistoryReconfiguration<'_, '_, '_>],
    workspace: CallerMmsProducerReconfigurationWorkspace<'_>,
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
    engineering: CallerMmsModelProducerEngineering,
) -> Result<CallerMmsModelProducerPublication, CallerMmsModelProducerError> {
    publish_with_services(
        model,
        candidate,
        &mut (controls, bindings, settings),
        registry,
        updates,
        staging,
        logs,
        reports,
        histories,
        workspace,
        transports,
        consumers,
        engineering,
    )
}
