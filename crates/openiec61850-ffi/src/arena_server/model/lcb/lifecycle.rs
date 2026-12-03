//! Administrative disabled-LCB rebinding through the original Rust lifecycle.
use super::super::{OpenIec61850ArenaModelPolicy, journal};
use super::{
    ARGUMENT, OpenIec61850ArenaLcbEndpoint, OpenIec61850ArenaLcbMetadataConfig, STATE, binding,
    dispatch::Permissions, snapshots, state,
};
use crate::{
    OpenIec61850ArenaJournalBinding,
    arena_server::{log_control, rcb},
};
use openiec61850_mms::server::{
    CallerMmsLcbMetadata, CallerMmsLcbService, CallerMmsLcbServiceContext,
    CallerMmsLcbServiceWorkspace, ServerServiceLimits,
};

/// Replace a disabled original LCB's member bound, engineered binding and declared history profile.
/// Requires the endpoint configuration-lease bit throughout return. Counters/triggers/period and
/// both original journals survive; there is no history migration or named-list rewrite. The caller
/// adopts the replacement endpoint/journal descriptors and updates all producers before enabling.
/// Text spans are not retained: supply the same engineered identity on subsequent dispatches.
/// Active controls, regressing time, incompatible history, missing lease or overlap refuse atomically.
/// Connection teardown itself never invokes this administrative action or disables server logging.
/// # Safety
/// Four original exclusive stable pairwise-disjoint complete regions: LG/control/event/journal.
/// All engineering, record/tag, event descriptor and callback spans are external to every region.
/// Hold external producer/engineering quiescence; no concurrent views, reentry or input mutation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_service_rebind(
    endpoint: OpenIec61850ArenaLcbEndpoint,
    destination: OpenIec61850ArenaJournalBinding,
    now: u64,
    members: usize,
    metadata: OpenIec61850ArenaLcbMetadataConfig,
) -> i32 {
    let regions = [
        (endpoint.arena, endpoint.length),
        (endpoint.log.arena, endpoint.log.length),
        (endpoint.log.events.arena, endpoint.log.events.length),
        (destination.arena, destination.length),
    ];
    let policy = OpenIec61850ArenaModelPolicy {
        association: endpoint.policy.association.id,
        ..Default::default()
    };
    if members > 1024
        || !snapshots::regions_valid(&regions)
        || !rcb::valid_policy(endpoint.policy)
        || !journal::valid_dispatch_regions(&regions, policy, destination.read)
        || !unsafe { rcb::events::validate(&regions, endpoint.log.events) }
        || i32::try_from(metadata.maximum_entry_id).is_err()
        || metadata.includes_date > 1
        || metadata.permissions & !3 != 0
        || (metadata.maximum_entry_id == 0
            && (metadata.includes_date != 0 || metadata.permissions != 0))
    {
        return ARGUMENT;
    }
    let Some(binding) = binding(&regions, endpoint) else {
        return ARGUMENT;
    };
    let Some(workspace) = (unsafe { state(endpoint.arena, endpoint.length) }) else {
        return STATE;
    };
    let Some(store) = (unsafe { journal::state(destination.arena, destination.length) }) else {
        return STATE;
    };
    if store.owner.is_some_and(|owner| owner != policy.association)
        || !journal::valid_record(&regions, store.config, destination.record)
    {
        return ARGUMENT;
    }
    let Ok(control) = (unsafe { log_control::control(endpoint.log.arena, endpoint.log.length) })
    else {
        return STATE;
    };
    let profile = (metadata.maximum_entry_id != 0).then_some(CallerMmsLcbMetadata {
        maximum_entry_id: metadata.maximum_entry_id,
        includes_date: metadata.includes_date != 0,
    });
    let mut permissions = Permissions(endpoint.policy, metadata.permissions, 0);
    let result = CallerMmsLcbService::new(
        control,
        &store.store,
        binding,
        CallerMmsLcbServiceContext {
            association: endpoint.policy.association.into(),
            now,
        },
        CallerMmsLcbServiceWorkspace {
            attributes: workspace.attributes,
            commands: workspace.commands,
            results: workspace.results,
        },
        &mut permissions,
        ServerServiceLimits::default(),
    )
    .and_then(|mut service| service.rebind(binding, &store.store, members, profile));
    if result.is_err() {
        return STATE;
    }
    workspace.metadata = profile;
    workspace.metadata_permissions = metadata.permissions;
    0
}
