//! Private preparation releases candidate-model borrows only inside this synchronous owner scope.
use super::{CallerMmsModelServicesError, publish_caller_model_services_drained};
use crate::{
    runner::CallerMmsEngineeringLease,
    server::{
        CallerMmsLcbReconfiguration, CallerMmsModel, CallerMmsModelConsumer, CallerMmsModelVersion,
        CallerMmsProducerReconfigurationError, CallerMmsProducerReconfigurationWorkspace,
        CallerMmsRcbReconfiguration, CallerMmsReadLimits, CallerNamedListBatchError,
        CallerNamedListRegistry, CallerNamedListUpdate, CallerNamedListUpdateSlot,
        control_service::CallerMmsControlGroup,
        log_control::{commit_lcbs, prepare_lcbs},
        producer_reconfiguration::{ProducerCandidates, commit_reports, prepare_reports},
        setting_group::CallerMmsSettingServiceGroup,
    },
    variable_access::type_description::TypeLimits,
};
mod control_bindings;
mod declarations;
pub use declarations::publish_caller_model_declarations_drained;
mod history;
pub use control_bindings::publish_caller_model_producers_control_bindings_drained;
pub use history::CallerMmsBrcbHistoryReconfiguration;
trait ModelServices {
    #[allow(
        clippy::too_many_arguments,
        reason = "original row owners, source leases and consumer bounds remain explicit"
    )]
    fn publish<'r, 'n, 's, 'm>(
        &mut self,
        model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
        candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
        maximum: usize,
        types: TypeLimits,
    ) -> Result<CallerMmsModelVersion, CallerMmsModelServicesError>;
}
impl ModelServices for () {
    fn publish<'r, 'n, 's, 'm>(
        &mut self,
        model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
        candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
        maximum: usize,
        _types: TypeLimits,
    ) -> Result<CallerMmsModelVersion, CallerMmsModelServicesError> {
        model
            .publish_drained(candidate, transports, consumers, maximum)
            .map_err(CallerMmsModelServicesError::Publication)
    }
}
impl ModelServices
    for (
        &mut CallerMmsControlGroup<'_, '_, '_>,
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
        publish_caller_model_services_drained(
            model, candidate, self.0, self.1, transports, consumers, maximum, types,
        )
    }
}
/// Explicit local bounds and original monotonic producer time for one graph transaction.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsModelProducerEngineering {
    /// Original producer monotonic time; no wall/UTC conversion is inferred.
    pub now: u64,
    /// Positive common bound on definition operations, producer/source/consumer arrays and commands.
    pub maximum_owners: usize,
    /// Complete final dataset projection quotas and explicit branch policy.
    pub projection: CallerMmsReadLimits,
    /// SGCB type validation quotas; CO retains each original endpoint's limits.
    pub types: TypeLimits,
}
/// Committed model generation and number of definition identity outputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsModelProducerPublication {
    /// New local structural lineage; unrelated to wire ConfRev.
    pub version: CallerMmsModelVersion,
    /// Number of committed definition operations; output tail is preserved.
    pub definitions: usize,
}
/// No live model, service, definition, producer, queue or identity output changes on refusal.
#[derive(Debug)]
pub enum CallerMmsModelProducerError {
    /// Original model/CO/SGCB/source/consumer transaction refused.
    Services(CallerMmsModelServicesError),
    /// Final registry, complete projection or definition output admission refused.
    Definitions(CallerNamedListBatchError),
    /// Original RCB/LCB engineering, history, queue, workspace or owner admission refused.
    Producers(CallerMmsProducerReconfigurationError),
    /// Original retained history, exact ingress source, report mapping or capacity refused.
    History {
        /// Position in the explicit history target array.
        index: usize,
        /// Original history refusal; no retained record or ingress changed.
        error: crate::server::CallerBrcbHistoryError,
    },
}
impl core::fmt::Display for CallerMmsModelProducerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "model producer engineering: {self:?}")
    }
}
impl core::error::Error for CallerMmsModelProducerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Services(e) => Some(e),
            Self::Definitions(e) => Some(e),
            Self::Producers(e) => Some(e),
            Self::History { error, .. } => Some(error),
        }
    }
}
/// Atomically publish model rows, CO/SGCB bindings, final named datasets and original RCB/LCB
/// engineering. Uses the same definition, producer and model transactions; no second protocol
/// runtime or allocator. Every final definition is projected against the candidate, including
/// unchanged lists with no supplied producer. Original dataset versions, journal/history
/// profiles, report reservation/BufTm/outbox state, source drain and commands are admitted
/// before the first live mutation. Explicit commands may enable producers only at final commit.
/// Original counters/history/storage survive; replacement buffers use the existing swap profile.
/// No callbacks, actuation, I/O, expiry, implicit queue/history purge or automatic ConfRev occurs.
///
/// Include every affected original producer in logs/reports, and supply all OTHER consumers
/// (especially retained BRCB history) separately; represented mutable producers are admitted by
/// the shared producer preflight. Dedicated retained-history BRCB reengineering is not supplied
/// by the RCB descriptor. Complete source/destination mapping, physical drain, source-plan/catalog
/// reengineering beyond these explicit targets and administrative authority remain external.
/// # Errors
/// Any definition/projection/producer/service/model/source refusal. Temporary staging bytes may
/// change, but staged metadata is cleared; live owners and identity output remain unchanged.
/// # Panics
/// Only if private exclusive preparation invariants contradict their infallible commit payloads.
#[allow(
    clippy::too_many_arguments,
    reason = "Both models and every original service, registry, producer, source and workspace remain explicitly caller-owned"
)]
pub fn publish_caller_model_producers_drained<'r, 'n, 's, 'm>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    registry: &mut CallerNamedListRegistry<'_, '_>,
    updates: &[CallerNamedListUpdate<'_>],
    staging: &mut [CallerNamedListUpdateSlot<'_>],
    logs: &mut [CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
    reports: &mut [CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>],
    workspace: CallerMmsProducerReconfigurationWorkspace<'_>,
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
    engineering: CallerMmsModelProducerEngineering,
) -> Result<CallerMmsModelProducerPublication, CallerMmsModelProducerError> {
    publish_with_services(
        model,
        candidate,
        &mut (controls, settings),
        registry,
        updates,
        staging,
        logs,
        reports,
        &mut [],
        workspace,
        transports,
        consumers,
        engineering,
    )
}
/// Publish the same complete model/service/producer transaction and explicitly admit new
/// capture epochs for the supplied original disabled BRCB histories. Targets map to report
/// transaction positions. Old records, proofs, EntryIDs, cursors and control state survive.
/// Nonempty unqualified histories, stale ingress, duplicate targets and inadequate member
/// capacity refuse atomically. All other consumers and affected sources remain explicit.
/// No allocation, implicit purge, clock advance, enable or automatic ConfRev occurs.
/// # Errors
/// The ordinary graph transaction errors or retained-history epoch admission refusal.
/// # Panics
/// Only if private exclusive preparation contradicts its infallible commit payload.
#[allow(
    clippy::too_many_arguments,
    reason = "original owners and bounded staging remain explicit"
)]
pub fn publish_caller_model_producers_history_drained<'r, 'n, 's, 'm>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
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
        &mut (controls, settings),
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
/// Publish model rows, final datasets and original RCB/LCB engineering in one transaction.
/// Uses the same checked coordinator as publish_caller_model_producers_drained. CO/SGCB
/// bindings remain external and become stale; reengineer them before resuming those services.
/// Supply every affected original transport and all other consumers. No allocation, callback,
/// I/O, implicit history purge or automatic ConfRev. All live owners/outputs survive refusal.
/// # Errors
/// Any model/source/consumer, definition/projection or producer/retained-history refusal.
/// # Panics
/// Only on contradiction of privately prepared exclusive commit invariants.
#[allow(
    clippy::too_many_arguments,
    reason = "all original caller owners remain explicit"
)]
pub fn publish_caller_model_data_producers_drained<'r, 'n, 's, 'm>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    registry: &mut CallerNamedListRegistry<'_, '_>,
    updates: &[CallerNamedListUpdate<'_>],
    staging: &mut [CallerNamedListUpdateSlot<'_>],
    logs: &mut [CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
    reports: &mut [CallerMmsRcbReconfiguration<'_, '_, '_, '_, '_, '_, '_, '_>],
    workspace: CallerMmsProducerReconfigurationWorkspace<'_>,
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    consumers: &[CallerMmsModelConsumer<'_, '_, '_, '_>],
    engineering: CallerMmsModelProducerEngineering,
) -> Result<CallerMmsModelProducerPublication, CallerMmsModelProducerError> {
    publish_with_services(
        model,
        candidate,
        &mut (),
        registry,
        updates,
        staging,
        logs,
        reports,
        &mut [],
        workspace,
        transports,
        consumers,
        engineering,
    )
}
#[allow(
    clippy::too_many_arguments,
    reason = "one private coordinator shared by both service profiles"
)]
fn publish_with_services<'r, 'n, 's, 'm>(
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    candidate: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    services: &mut impl ModelServices,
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
    use CallerMmsModelProducerError as Error;
    super::sources(transports, engineering.maximum_owners).map_err(Error::Services)?;
    let next = if histories.is_empty() {
        None
    } else {
        Some(
            model
                .next_publication_version(candidate)
                .map_err(|e| Error::Services(CallerMmsModelServicesError::Publication(e)))?,
        )
    };
    let mut histories = history::Histories(histories);
    let definitions = registry
        .prepare_update_batch(
            candidate,
            updates,
            engineering.projection,
            engineering.maximum_owners,
            staging,
        )
        .map_err(Error::Definitions)?;
    let CallerMmsProducerReconfigurationWorkspace {
        logs: log_candidates,
        reports: report_candidates,
        identities,
    } = workspace;
    if identities.len() < definitions.len() {
        return Err(Error::Definitions(CallerNamedListBatchError::Workspace {
            required: definitions.len(),
        }));
    }
    let candidates = ProducerCandidates {
        logs: log_candidates,
        reports: report_candidates,
    };
    definitions
        .validate_all_projections()
        .map_err(Error::Definitions)?;
    prepare_reports(
        &definitions,
        engineering.now,
        reports,
        engineering.maximum_owners,
        candidates.reports,
    )
    .map_err(Error::Producers)?;
    prepare_lcbs(
        &definitions,
        engineering.now,
        logs,
        engineering.maximum_owners,
        candidates.logs,
    )
    .map_err(|e| Error::Producers(CallerMmsProducerReconfigurationError::Logs(e)))?;
    if let Some(next) = next {
        histories.prepare(
            model.version().expect("admitted model lineage"),
            next,
            &definitions,
            reports,
            engineering.maximum_owners,
        )?;
    }
    // This private payload has no candidate-model reference. Public preparation still pins it.
    let definitions = definitions.detach();
    let version = services
        .publish(
            model,
            candidate,
            transports,
            consumers,
            engineering.maximum_owners,
            engineering.types,
        )
        .map_err(Error::Services)?;
    let definitions = definitions.commit(identities);
    commit_lcbs(logs, candidates.logs);
    commit_reports(engineering.now, reports, candidates.reports);
    histories.commit();
    Ok(CallerMmsModelProducerPublication {
        version,
        definitions,
    })
}
