//! Staged heterogeneous SGCB declarations share the original model/producer/history commit.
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
struct Declarations;
impl<'name> ModelServices
    for (
        &mut CallerMmsControlGroup<'_, 'name, '_>,
        Option<&[ControlBinding<'name>]>,
        &mut CallerMmsSettingServiceGroup<'_, '_>,
        Declarations,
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
        super::super::publish_caller_model_service_declarations_drained(
            model, candidate, self.0, self.1, self.2, transports, consumers, maximum, types,
        )
    }
}
/// Publish original model, staged SGCB declarations, optional complete CO replacement, final
/// DataSets, RCB/LCB engineering and optional BRCB capture epochs in one checked transaction.
/// Every original settings/control lifecycle and retained storage survives. Explicit staged
/// declarations are consumed only after all service/producer/source/consumer admission succeeds.
/// No callbacks, activation, allocation, I/O, automatic mapping, ConfRev inference or purge.
/// Include every affected owner/source and establish physical drain externally.
/// # Errors
/// Any original graph or final service declaration/schema/image/ownership/quota refusal.
/// Live/staged models, all original owners and identity outputs survive refusal.
/// # Panics
/// Only on contradiction of privately prepared exclusive commit invariants.
#[allow(
    clippy::too_many_arguments,
    reason = "every original caller owner remains explicit"
)]
pub fn publish_caller_model_declarations_drained<'r, 'n, 's, 'm, 'control>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    controls: &mut CallerMmsControlGroup<'_, 'control, '_>,
    bindings: Option<&[ControlBinding<'control>]>,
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
        &mut (controls, bindings, settings, Declarations),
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
