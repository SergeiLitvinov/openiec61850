//! Original native LCB/catalog/journal services lent to the existing common IED engine.
use super::{
    ARGUMENT as ARG, Region, STATE, StateData, build_extended, frame, ptr, routing, slice,
    snapshots, valid_byte_range,
};
use crate::{
    OpenIec61850ArenaLcbCatalog, OpenIec61850ArenaLcbGroup, OpenIec61850ArenaLcbGroupConfig,
    OpenIec61850ArenaModelPolicy, OpenIec61850ArenaReportOutboxLayout,
    OpenIec61850ArenaServerRcbAssociation,
};
use core::ffi::c_void;
mod publication;
use openiec61850_mms::{
    journal::JournalLimits,
    runner::BorrowedMmsRequest,
    server::{
        CallerMmsIedLogSource, CallerMmsLcbGroupService, CallerMmsLcbService,
        CallerMmsLcbServiceError, CallerMmsRcbAccessPolicy, ServerServiceLimits,
        decode_server_request,
    },
};
pub use publication::OpenIec61850ArenaIedSettingLogs;
pub(in crate::arena_server) type SettingPublication<'p, 'f> = (
    &'p mut crate::arena_server::rcb::setting_publication::Frame<'f>,
    &'p [OpenIec61850ArenaIedLogs],
    Option<&'p [crate::OpenIec61850ArenaNamedListIdentity]>,
    bool,
);
pub(in crate::arena_server) use publication::check_setting_logs;
/// Temporary original LCB group and optional per-producer catalogs for common IED dispatch.
/// No source/model/owner identity grants access. Source checkpoints remain independently checked.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedLogs {
    /// Original group with queried IED foreign-region capacity; count is nonzero.
    /// Report streams must be NULL/0: installed RCBs have their own service ownership.
    pub group: OpenIec61850ArenaLcbGroup,
    /// NULL for plain endpoints; otherwise exactly group.count original catalog descriptors.
    /// Shared journals keep the original deduplication and independent ReadJournal policy.
    pub catalogs: *const OpenIec61850ArenaLcbCatalog,
}
/// Query an LCB group with explicit capacity for all additional IED owner regions.
/// maximum_destinations=0 selects a plain group; otherwise original catalog bounds apply.
/// maximum_foreign_regions is 1..=512 and covers independent IED workspace/request/reply,
/// report/checkpoint/history/principal and setting/workspace/callback regions, not model/CO.
/// Old plain/catalog layout APIs keep their original capacity profile. No endpoint is retained.
/// # Safety
/// Aligned writable output, unchanged on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_ied_group_layout(
    config: OpenIec61850ArenaLcbGroupConfig,
    maximum_destinations: usize,
    maximum_foreign_regions: usize,
    out: *mut OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    if !snapshots::array(&[], out, 1) {
        return ARG;
    }
    let Some((l, _)) = (unsafe {
        build_extended(
            ptr::null_mut(),
            0,
            config,
            false,
            maximum_destinations,
            maximum_foreign_regions,
        )
    }) else {
        return ARG;
    };
    unsafe {
        out.write(l);
    }
    0
}
/// Initialize queried IED/LCB scratch without changing any original service/history owner.
/// Teardown uses arena_lcb_group_deinit. Only the first eight bytes must be zero.
/// # Safety
/// Exclusive original stable queried/aligned writable region, serialized until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_lcb_ied_group_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaLcbGroupConfig,
    maximum_destinations: usize,
    maximum_foreign_regions: usize,
) -> i32 {
    let Some((l, _)) = (unsafe {
        build_extended(
            ptr::null_mut(),
            0,
            config,
            false,
            maximum_destinations,
            maximum_foreign_regions,
        )
    }) else {
        return ARG;
    };
    if length < l.bytes
        || !valid_byte_range(arena.cast(), length)
        || !arena.addr().is_multiple_of(l.alignment)
    {
        return ARG;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let Some((_, Some(s))) = (unsafe {
        build_extended(
            arena,
            length,
            config,
            true,
            maximum_destinations,
            maximum_foreign_regions,
        )
    }) else {
        return ARG;
    };
    unsafe {
        arena.cast::<StateData>().write(s);
    }
    0
}
/// Complete native owner union is built before model/control/report/settings are lent.
#[allow(
    clippy::too_many_arguments,
    reason = "Original independent owner union and shared IED service callback"
)]
pub(in crate::arena_server) unsafe fn with_ied_logs<
    'p,
    'f,
    F: FnMut(&mut [Region]) -> Result<usize, i32>,
>(
    controls: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    input: OpenIec61850ArenaIedLogs,
    association: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    maximum_pdu: usize,
    publication: Option<SettingPublication<'p, 'f>>,
    mut foreign: F,
    validate: impl FnOnce(&[Region]) -> Result<(), i32>,
    request: &[u8],
    output: &mut [u8],
    call: impl FnOnce(&mut super::super::ModelState, Source<'p, 'f, F>, &mut [u8]) -> Result<usize, i32>,
) -> Result<usize, i32> {
    let ready = unsafe {
        with_ied_owners(
            controls,
            model,
            policy,
            input,
            association,
            &mut foreign,
            validate,
            |frame, model| {
                let mut limits = model.wire_limits(
                    model.config.maximum_pdu.min(maximum_pdu),
                    JournalLimits::default(),
                );
                limits.services.variables.max_items = limits
                    .services
                    .variables
                    .max_items
                    .min(frame.state.config.maximum_batch);
                let capacity = output.len().min(limits.max_pdu_size);
                let output = &mut output[..capacity];
                let decoded = decode_server_request(request, &limits)
                    .map_err(|_| crate::OPENIEC61850_STATUS_MALFORMED_INPUT)?;
                if let BorrowedMmsRequest::ReadJournal { query, .. } = decoded.value {
                    return routing::Context {
                        frame,
                        model,
                        policy,
                        now,
                    }
                    .read_journal(query.name, request, output)
                    .map(Ready::Journal)
                    .map_err(|()| STATE);
                }
                Ok(Ready::Ied(limits))
            },
        )
    }?;
    match ready {
        Ready::Journal(n) => Ok(n),
        Ready::Ied(limits) => {
            // The admission frame and all its temporary views have ended. The shared engine
            // now has the sole model loan; Source only protects its raw region against aliases.
            let state = unsafe { super::super::model_state(model.0, model.1) }.ok_or(STATE)?;
            let capacity = output.len().min(limits.max_pdu_size);
            call(
                state,
                Source {
                    controls,
                    model,
                    policy,
                    input,
                    association,
                    now,
                    limits,
                    foreign,
                    publication,
                },
                &mut output[..capacity],
            )
        }
    }
}
#[allow(
    clippy::large_enum_variant,
    reason = "Finite copied wire limits stay on the stack without allocation or retained owner loans"
)]
enum Ready {
    Journal(usize),
    Ied(ServerServiceLimits),
}
/// Raw descriptors are admitted before the common model loan. Rebuild only log views per
/// operation, and retire every service/catalog/history reference before publication can run.
pub(in crate::arena_server) struct Source<'p, 'f, F> {
    controls: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    input: OpenIec61850ArenaIedLogs,
    association: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    limits: ServerServiceLimits,
    foreign: F,
    publication: Option<SettingPublication<'p, 'f>>,
}
impl<R: CallerMmsRcbAccessPolicy + ?Sized, F: FnMut(&mut [Region]) -> Result<usize, i32>>
    CallerMmsIedLogSource<R> for Source<'_, '_, F>
{
    type Policy = super::lcb::dispatch::Permissions;
    fn coordinates_process(&self) -> bool {
        true
    }
    fn write_process(
        &mut self,
        prepared: openiec61850_mms::server::CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(), CallerMmsLcbServiceError> {
        unsafe {
            with_log_owners(
                self.controls,
                self.model,
                self.policy,
                self.input,
                self.association,
                &mut self.foreign,
                |_| Ok(()),
                |frame| {
                    Ok(frame::with_publication(frame, |_, logs, _| {
                        prepared
                            .stage_report_events_routed_logs(
                                self.now,
                                &mut [],
                                logs.destinations,
                                logs.logs,
                                logs.pending,
                            )
                            .map(|_| ())
                            .map_err(|_| CallerMmsLcbServiceError::Binding)
                    }))
                },
            )
        }
        .map_err(|_| CallerMmsLcbServiceError::Binding)?
    }
    fn with_logs<T>(
        &mut self,
        call: impl FnOnce(
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Self::Policy>,
            >,
        ) -> Result<T, CallerMmsLcbServiceError>,
    ) -> Result<T, CallerMmsLcbServiceError> {
        unsafe {
            with_log_owners(
                self.controls,
                self.model,
                self.policy,
                self.input,
                self.association,
                &mut self.foreign,
                |_| Ok(()),
                |frame| {
                    routing::with_services(frame, self.now, &self.limits, |logs, _| Ok(call(logs)))
                        .map_err(|_| STATE)
                },
            )
        }
        .map_err(|status| {
            if status == crate::OPENIEC61850_STATUS_RESOURCE_LIMIT {
                CallerMmsLcbServiceError::Workspace
            } else {
                CallerMmsLcbServiceError::Binding
            }
        })?
    }
    fn coordinates_settings(&self) -> bool {
        self.publication.is_some()
    }
    fn write_setting(
        &mut self,
        reports: &mut openiec61850_mms::server::CallerMmsRcbGroupService<
            '_,
            '_,
            openiec61850_mms::server::CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        member: openiec61850_mms::server::CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(), openiec61850_mms::server::setting_group::CallerSettingServiceError> {
        publication::write(self, reports, member)
    }
}

/// Preflight the union including the original live server before server_dispatch lends it.
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit original owner preflight without protocol dispatch"
)]
pub(in crate::arena_server) unsafe fn check_ied_logs(
    controls: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    input: OpenIec61850ArenaIedLogs,
    association: OpenIec61850ArenaServerRcbAssociation,
    foreign: impl FnOnce(&mut [Region]) -> Result<usize, i32>,
) -> Result<(), i32> {
    unsafe {
        with_ied_owners(
            controls,
            model,
            policy,
            input,
            association,
            foreign,
            |_| Ok(()),
            |_, _| Ok(()),
        )
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Original complete IED/LCB owner union"
)]
unsafe fn with_ied_owners<T>(
    controls: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    input: OpenIec61850ArenaIedLogs,
    association: OpenIec61850ArenaServerRcbAssociation,
    foreign: impl FnOnce(&mut [Region]) -> Result<usize, i32>,
    validate: impl FnOnce(&[Region]) -> Result<(), i32>,
    call: impl FnOnce(&mut frame::Frame<'_>, &mut super::super::ModelState) -> Result<T, i32>,
) -> Result<T, i32> {
    unsafe {
        with_log_owners(
            controls,
            model,
            policy,
            input,
            association,
            foreign,
            validate,
            |frame| {
                let state = super::super::model_state(model.0, model.1).ok_or(STATE)?;
                call(frame, state)
            },
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original native owner admission without borrowing the shared model"
)]
unsafe fn with_log_owners<T>(
    controls: Region,
    model: Region,
    policy: OpenIec61850ArenaModelPolicy,
    input: OpenIec61850ArenaIedLogs,
    association: OpenIec61850ArenaServerRcbAssociation,
    foreign: impl FnOnce(&mut [Region]) -> Result<usize, i32>,
    validate: impl FnOnce(&[Region]) -> Result<(), i32>,
    call: impl FnOnce(&mut frame::Frame<'_>) -> Result<T, i32>,
) -> Result<T, i32> {
    let g = input.group;
    let base = [controls, model, (g.arena, g.length)];
    if g.count == 0
        || g.stream_count != 0
        || !g.streams.is_null()
        || (!input.catalogs.is_null() && !snapshots::array(&base, input.catalogs, g.count))
    {
        return Err(ARG);
    }
    let catalogs = if input.catalogs.is_null() {
        None
    } else {
        Some(unsafe { slice::from_raw_parts(input.catalogs, g.count) })
    };
    unsafe {
        frame::with_owner_frame(
            controls,
            model,
            policy,
            g,
            catalogs,
            foreign,
            validate,
            |frame| {
                if frame.inputs.iter().any(|i| {
                    i.endpoint.policy.association.id != association.id
                        || i.endpoint.policy.association.generation != association.generation
                }) {
                    return Err(STATE);
                }
                call(frame)
            },
        )
    }
}
