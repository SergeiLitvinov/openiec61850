//! Explicit per-SGCB routing through the same installed LCB/catalog/history owners.
use super::{ARG, OpenIec61850ArenaIedLogs, Region, Source, slice, snapshots, with_log_owners};
use crate::{
    OpenIec61850ArenaIedSettingReports, OpenIec61850ArenaIedSettings, OpenIec61850ArenaModelPolicy,
    OpenIec61850ArenaServerRcbAssociation,
};
use openiec61850_mms::server::{
    CallerMmsModel, CallerMmsRcbAccessPolicy, CallerMmsRcbGroupService, CallerMmsRcbService,
    CallerMmsRoutedLogSource, CallerMmsSettingWrite, CallerMmsWriteBuffer,
    CallerNamedListBindingError,
    setting_group::{
        CallerMmsSettingGroup, CallerSettingActivationError, CallerSettingActivationRequest,
        CallerSettingBindingError, CallerSettingGroupHandler, CallerSettingServiceError,
        CallerSettingServiceLimits, CallerSettingValues,
    },
};
/// Explicit common-IED SGCB publication into installed reports and routed LCB journals.
/// No mappings, UTC, identities, events, eviction or history delivery are inferred.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedSettingLogs {
    /// Queried setting_reports scratch is mandatory, with capacity at least max(count, reports.count).
    /// Streams are SGCB-major in installed RCB order. With no installed reports use NULL/0 streams,
    /// retaining the original initialized scratch for source keys and scoped target storage.
    pub reports: OpenIec61850ArenaIedSettingReports,
    /// Exactly one original LCB group/catalog projection per installed SGCB, in setting-table order.
    /// Keep original group/service/control/catalog/journal identities and permissions; only event
    /// staging and explicit records vary by source. Catalog inputs retain their original ordering.
    /// Each row has NULL/0 report streams; actual reports use the installed service loan above.
    pub logs: *const OpenIec61850ArenaIedLogs,
    /// Exactly settings.count, nonzero, at most 64. No descriptor/reference survives the call.
    pub count: usize,
}
fn binding_error() -> CallerSettingActivationError<u16> {
    CallerSettingActivationError::Binding(CallerSettingBindingError::Configuration)
}
pub(super) fn write<
    R: CallerMmsRcbAccessPolicy + ?Sized,
    F: FnMut(&mut [Region]) -> Result<usize, i32>,
>(
    source: &mut Source<'_, '_, F>,
    reports: &mut CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>>,
    member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
) -> Result<(), CallerSettingServiceError> {
    let data_sets = member.data_sets();
    let (coordinator, rows, identities, qualify_logs) = source
        .publication
        .as_mut()
        .ok_or(CallerSettingServiceError::Profile)?;
    let mut publication =
        |runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
         model: &mut CallerMmsModel<'_, '_, '_, '_>,
         request: CallerSettingActivationRequest,
         limits: &CallerSettingServiceLimits,
         candidates: &mut [CallerMmsWriteBuffer<'_>],
         encoded: &mut [u8],
         handler: &mut dyn CallerSettingGroupHandler<Error = u16>| {
            let index = coordinator.source_index(runtime.parent_name())?;
            let row = *rows.get(index).ok_or_else(binding_error)?;
            // Earlier MMS views have ended. This is the only mutable history/control loan.
            unsafe {
                with_log_owners(
                    source.controls,
                    source.model,
                    source.policy,
                    row,
                    source.association,
                    &mut source.foreign,
                    |_| Ok(()),
                    |frame| {
                        if runtime.activation_assignment_count() > frame.maximum_batch() {
                            return Ok(Err(binding_error()));
                        }
                        Ok(super::super::frame::with_publication(
                            frame,
                            |_unused, logs, bindings| {
                                coordinator
                                    .with_targets(index, reports, |targets| {
                                        let mut admit =
                                            |group, values: CallerSettingValues<'_, '_, '_>| {
                                                handler.activate(group, values)
                                            };
                                        if let Some(identities) = identities {
                                            runtime
                                                .activate_named_routed_logs_with_source_iter(
                                                    model,
                                                    request.group,
                                                    request.context.now,
                                                    request.context.activation_utc,
                                                    limits.types,
                                                    limits.write,
                                                    candidates,
                                                    encoded,
                                                    &mut admit,
                                                    targets,
                                                    identities.iter().map(|identity| {
                                                        data_sets.bind((*identity).into())
                                                    }),
                                                    logs,
                                                    qualify_logs.then(|| bindings.iter().map(|binding| {
                                                        let binding = binding.copied().ok_or(CallerNamedListBindingError::Reference)?;
                                                        let dataset = data_sets.bind_mapped_reference(binding.data_set)?;
                                                        Ok(CallerMmsRoutedLogSource { dataset, binding })
                                                    })),
                                                )
                                                .map(|_| ())
                                        } else {
                                            runtime
                                                .activate_routed_logs_with_candidates(
                                                    model,
                                                    request.group,
                                                    request.context.now,
                                                    request.context.activation_utc,
                                                    limits.types,
                                                    limits.write,
                                                    candidates,
                                                    encoded,
                                                    &mut admit,
                                                    targets,
                                                    logs,
                                                )
                                                .map(|_| ())
                                        }
                                    })
                                    .and_then(core::convert::identity)
                            },
                        ))
                    },
                )
            }
            .map_err(|_| binding_error())?
        };
    member.dispatch(&mut publication)
}
/// Admit every source row before any common model/settings loan or physical operation.
#[allow(
    clippy::too_many_arguments,
    reason = "Complete source-specific native owner admission"
)]
pub(in crate::arena_server) unsafe fn check_setting_logs(
    input: OpenIec61850ArenaIedSettingLogs,
    installed: OpenIec61850ArenaIedLogs,
    settings: Option<OpenIec61850ArenaIedSettings>,
    controls: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    association: OpenIec61850ArenaServerRcbAssociation,
    mut foreign: impl FnMut(&mut [Region]) -> Result<usize, i32>,
) -> Result<(), i32> {
    let settings = settings.ok_or(ARG)?;
    if input.count != settings.count
        || input.count == 0
        || input.count > 64
        || !snapshots::array(&[], input.logs, input.count)
    {
        return Err(ARG);
    }
    let rows = unsafe { slice::from_raw_parts(input.logs, input.count) };
    for row in core::iter::once(&installed).chain(rows) {
        unsafe {
            with_log_owners(
                controls,
                model,
                policy,
                *row,
                association,
                &mut foreign,
                |regions| {
                    for plan in core::iter::once(&installed).chain(rows) {
                        external(regions, *plan)?;
                    }
                    if input.reports.count != 0 {
                        for stream in
                            slice::from_raw_parts(input.reports.streams, input.reports.count)
                        {
                            if !crate::arena_server::rcb::events::validate(regions, stream.events) {
                                return Err(ARG);
                            }
                        }
                    }
                    Ok(())
                },
                |_| Ok(()),
            )
        }?;
    }
    // Every source's external metadata is now outside every possible original mutable owner.
    for row in rows {
        unsafe { same_owners(installed, *row) }?;
    }
    Ok(())
}
unsafe fn same_owners(a: OpenIec61850ArenaIedLogs, b: OpenIec61850ArenaIedLogs) -> Result<(), i32> {
    let a_group = a.group;
    let b_group = b.group;
    if a_group.arena != b_group.arena
        || a_group.length != b_group.length
        || a_group.count != b_group.count
        || a.catalogs.is_null() != b.catalogs.is_null()
    {
        return Err(ARG);
    }
    for (a, b) in unsafe { slice::from_raw_parts(a_group.endpoints, a_group.count) }
        .iter()
        .zip(unsafe { slice::from_raw_parts(b_group.endpoints, b_group.count) })
    {
        let x = a.endpoint;
        let y = b.endpoint;
        if x.arena != y.arena
            || x.length != y.length
            || x.log.arena != y.log.arena
            || x.log.length != y.log.length
            || x.policy.permissions != y.policy.permissions
            || !equal(x.domain, y.domain)
            || !equal(x.logical_node, y.logical_node)
            || !equal(x.name, y.name)
        {
            return Err(ARG);
        }
        if a.journal.arena != b.journal.arena
            || a.journal.length != b.journal.length
            || !super::super::journal::same_read_policy(a.journal.read, b.journal.read)
        {
            return Err(ARG);
        }
    }
    if a.catalogs.is_null() {
        for (x, y) in unsafe { slice::from_raw_parts(a_group.endpoints, a_group.count) }
            .iter()
            .zip(unsafe { slice::from_raw_parts(b_group.endpoints, b_group.count) })
        {
            if !equal(x.endpoint.data_set, y.endpoint.data_set)
                || !equal(x.endpoint.log_reference, y.endpoint.log_reference)
            {
                return Err(ARG);
            }
        }
    } else {
        for (a, b) in unsafe { slice::from_raw_parts(a.catalogs, a_group.count) }
            .iter()
            .zip(unsafe { slice::from_raw_parts(b.catalogs, b_group.count) })
        {
            if a.arena != b.arena || a.length != b.length || a.count != b.count {
                return Err(ARG);
            }
            for (a, b) in unsafe { slice::from_raw_parts(a.inputs, a.count) }
                .iter()
                .zip(unsafe { slice::from_raw_parts(b.inputs, b.count) })
            {
                if a.journal.arena != b.journal.arena
                    || a.journal.length != b.journal.length
                    || !super::super::journal::same_read_policy(a.journal.read, b.journal.read)
                {
                    return Err(ARG);
                }
            }
        }
    }
    Ok(())
}
fn equal(a: crate::OpenIec61850Bytes, b: crate::OpenIec61850Bytes) -> bool {
    a.length == b.length
        && (a.length == 0
            || unsafe {
                slice::from_raw_parts(a.data, a.length) == slice::from_raw_parts(b.data, b.length)
            })
}
/// Check all readonly descriptors/bytes against one source's complete mutable owner union.
fn external(regions: &[Region], input: OpenIec61850ArenaIedLogs) -> Result<(), i32> {
    if input.group.count == 0
        || input.group.count > 64
        || input.group.stream_count != 0
        || !input.group.streams.is_null()
        || !snapshots::array(regions, input.group.endpoints, input.group.count)
        || (!input.catalogs.is_null()
            && !snapshots::array(regions, input.catalogs, input.group.count))
    {
        return Err(ARG);
    }
    for e in unsafe { slice::from_raw_parts(input.group.endpoints, input.group.count) } {
        let b = e.endpoint;
        for text in [
            b.domain,
            b.logical_node,
            b.name,
            b.data_set,
            b.log_reference,
        ] {
            if !snapshots::array(regions, text.data, text.length) {
                return Err(ARG);
            }
        }
        record(regions, e.journal.record)?;
        if !unsafe { crate::arena_server::rcb::events::validate(regions, b.log.events) } {
            return Err(ARG);
        }
    }
    if !input.catalogs.is_null() {
        for c in unsafe { slice::from_raw_parts(input.catalogs, input.group.count) } {
            if c.count == 0 || c.count > 4096 || !snapshots::array(regions, c.inputs, c.count) {
                return Err(ARG);
            }
            for e in unsafe { slice::from_raw_parts(c.inputs, c.count) } {
                record(regions, e.journal.record)?;
                if !unsafe { crate::arena_server::rcb::events::validate(regions, e.events) } {
                    return Err(ARG);
                }
            }
        }
    }
    Ok(())
}
fn record(regions: &[Region], r: crate::OpenIec61850ArenaJournalRecordInput) -> Result<(), i32> {
    if r.count > 4096
        || !snapshots::array(regions, r.entry_id.data, r.entry_id.length)
        || !snapshots::array(regions, r.time.data, r.time.length)
        || !snapshots::array(regions, r.tags, r.count)
    {
        return Err(ARG);
    }
    if r.count != 0 {
        for t in unsafe { slice::from_raw_parts(r.tags, r.count) } {
            if !snapshots::array(regions, t.data, t.length) {
                return Err(ARG);
            }
        }
    }
    Ok(())
}
