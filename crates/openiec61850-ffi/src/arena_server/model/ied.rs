//! Native composition through the original five-family IED router and configured CO/RCB/SGCB owners.
use super::{
    model_state,
    policy::{CONTROL_SCHEMA, Permissions},
    type_limits,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OpenIec61850ArenaServerIedPolicy,
};
use core::ffi::c_void;
use openiec61850_mms::{
    error_pdu::ErrorClass,
    journal::JournalLimits,
    server::{
        BorrowedServerRequest, CallerConfirmedPduHandler, CallerMmsDataServiceBuffers,
        CallerMmsDirectoryLimits, CallerMmsErrorResponder, CallerMmsIedDirectoryError,
        CallerMmsIedLogSource, CallerMmsLcbAccessPolicy, CallerMmsLcbGroupService,
        CallerMmsLcbGroupTarget, CallerMmsLcbGroupWorkspace, CallerMmsLcbService,
        CallerMmsLocalDataServices, CallerMmsProducerDataWorkspace, CallerMmsRcbAccessPolicy,
        CallerMmsRcbDataError, CallerMmsRcbDataFailure, CallerMmsRcbDataWorkspace,
        CallerMmsRcbGroupService, CallerMmsRcbService, CallerMmsServiceHandler,
        TypedMmsHandlerError,
        control_service::{
            CallerControlGroupHandler, CallerMmsControlGroup, ControlDispatch, ControlServicePolicy,
        },
        setting_group::{CallerSettingFailureProfile, CallerSettingServiceLimits},
    },
};
pub(in crate::arena_server) fn valid_ied_policy(policy: OpenIec61850ArenaServerIedPolicy) -> bool {
    super::policy::valid_policy(policy.data)
        && policy.composition & !31 == 0
        && policy.data.association == policy.controls.association.id
}
struct NoLog;
impl CallerMmsLcbAccessPolicy for NoLog {}
/// Keep source model/list/scratch borrows together for the original common router and discovery.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One scoped borrow of independent original service owners and explicit native workspaces"
)]
pub(in crate::arena_server) unsafe fn dispatch_ied<
    C: ControlServicePolicy,
    H: CallerControlGroupHandler<Error = u16>,
    R: CallerMmsRcbAccessPolicy,
>(
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaServerIedPolicy,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    dispatch: &mut ControlDispatch<'_, '_, C, H>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
    reports: &mut CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>>,
    publication: Option<&mut crate::arena_server::rcb::setting_publication::Frame<'_>>,
    workspace: &mut CallerMmsRcbDataWorkspace<'_, '_>,
    log_targets: &mut [Option<CallerMmsLcbGroupTarget>],
    reply: &mut [u8],
    request: &[u8],
    output: &mut [u8],
) -> Result<usize, i32> {
    let s = unsafe { model_state(model, model_length) }.ok_or(STATE)?;
    let mut log_endpoints: [CallerMmsLcbService<'_, '_, '_, '_, '_, '_, NoLog>; 0] = [];
    let mut logs = CallerMmsLcbGroupService {
        endpoints: &mut log_endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut [],
            values: &mut [],
            candidates: &mut [],
            results: &mut [],
        },
    };
    unsafe {
        dispatch_ied_in_model(
            s,
            policy,
            controls,
            dispatch,
            settings,
            reports,
            &mut logs,
            publication,
            workspace,
            log_targets,
            reply,
            request,
            output,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One original common IED engine over scoped native service owners"
)]
pub(in crate::arena_server) unsafe fn dispatch_ied_in_model<C, H, R, L>(
    s: &mut super::ModelState,
    policy: OpenIec61850ArenaServerIedPolicy,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    dispatch: &mut ControlDispatch<'_, '_, C, H>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
    reports: &mut CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>>,
    logs: &mut CallerMmsLcbGroupService<'_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>>,
    publication: Option<&mut crate::arena_server::rcb::setting_publication::Frame<'_>>,
    workspace: &mut CallerMmsRcbDataWorkspace<'_, '_>,
    log_targets: &mut [Option<CallerMmsLcbGroupTarget>],
    reply: &mut [u8],
    request: &[u8],
    output: &mut [u8],
) -> Result<usize, i32>
where
    C: ControlServicePolicy,
    H: CallerControlGroupHandler<Error = u16>,
    R: CallerMmsRcbAccessPolicy,
    L: CallerMmsLcbAccessPolicy,
{
    unsafe {
        dispatch_profile::<C, H, R, L, NoSource>(
            s,
            policy,
            controls,
            dispatch,
            settings,
            reports,
            LogProfile::Concrete(logs, publication),
            workspace,
            log_targets,
            reply,
            request,
            output,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One original common IED engine over scoped native service owners"
)]
pub(in crate::arena_server) unsafe fn dispatch_ied_source_in_model<C, H, R, A>(
    s: &mut super::ModelState,
    policy: OpenIec61850ArenaServerIedPolicy,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    dispatch: &mut ControlDispatch<'_, '_, C, H>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
    reports: &mut CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>>,
    source: A,
    workspace: &mut CallerMmsRcbDataWorkspace<'_, '_>,
    log_targets: &mut [Option<CallerMmsLcbGroupTarget>],
    reply: &mut [u8],
    request: &[u8],
    output: &mut [u8],
) -> Result<usize, i32>
where
    C: ControlServicePolicy,
    H: CallerControlGroupHandler<Error = u16>,
    R: CallerMmsRcbAccessPolicy,
    A: CallerMmsIedLogSource<R>,
{
    unsafe {
        dispatch_profile::<C, H, R, NoLog, A>(
            s,
            policy,
            controls,
            dispatch,
            settings,
            reports,
            LogProfile::Source(source),
            workspace,
            log_targets,
            reply,
            request,
            output,
        )
    }
}
enum LogProfile<G, A, P> {
    Concrete(G, P),
    Source(A),
}
// A concrete-group profile never contains a factory. This uninhabited type keeps the
// shared setup generic without constructing fake log services or a second dispatch engine.
enum NoSource {}
impl<R: CallerMmsRcbAccessPolicy + ?Sized> CallerMmsIedLogSource<R> for NoSource {
    type Policy = NoLog;
    fn with_logs<T>(
        &mut self,
        _call: impl FnOnce(
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, NoLog>,
            >,
        ) -> Result<T, openiec61850_mms::server::CallerMmsLcbServiceError>,
    ) -> Result<T, openiec61850_mms::server::CallerMmsLcbServiceError> {
        match *self {}
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One original common IED engine over scoped native service owners"
)]
unsafe fn dispatch_profile<C, H, R, L, A>(
    s: &mut super::ModelState,
    policy: OpenIec61850ArenaServerIedPolicy,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    dispatch: &mut ControlDispatch<'_, '_, C, H>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
    reports: &mut CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>>,
    profile: LogProfile<
        &mut CallerMmsLcbGroupService<'_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>>,
        A,
        Option<&mut crate::arena_server::rcb::setting_publication::Frame<'_>>,
    >,
    workspace: &mut CallerMmsRcbDataWorkspace<'_, '_>,
    log_targets: &mut [Option<CallerMmsLcbGroupTarget>],
    reply: &mut [u8],
    request: &[u8],
    output: &mut [u8],
) -> Result<usize, i32>
where
    C: ControlServicePolicy,
    H: CallerControlGroupHandler<Error = u16>,
    R: CallerMmsRcbAccessPolicy,
    L: CallerMmsLcbAccessPolicy,
    A: CallerMmsIedLogSource<R>,
{
    let c = s.config;
    let (maximum, setting_members) = unsafe {
        super::settings_ied::limits(
            settings,
            dispatch.max_response_bytes.min(c.maximum_pdu),
            workspace.targets.len(),
        )
    }?;
    let mut wire = s.wire_limits(maximum, JournalLimits::default());
    wire.services.variables.max_items = wire.services.variables.max_items.min(setting_members);
    let mut limits = s.data_service_limits(policy.data, maximum, JournalLimits::default());
    limits.variables.max_items = limits.variables.max_items.min(setting_members);
    let mut permission = Permissions(
        policy.data.permissions
            | if policy.controls.permissions & 16 != 0 {
                CONTROL_SCHEMA
            } else {
                0
            },
    );
    let setting_limits = CallerSettingServiceLimits {
        metadata: true,
        services: wire,
        read: limits.read,
        write: limits.write,
        types: type_limits(c),
    };
    let setting_failures = settings.map(|s| CallerSettingFailureProfile::from(s.failures));
    unsafe {
        super::settings_ied::with_settings(
            settings,
            &mut s.model,
            policy.controls.association,
            dispatch.now,
            setting_limits,
            policy.controls.member_error,
            |model, settings, setting_dispatch| {
                let directory = CallerMmsDirectoryLimits {
                    page: openiec61850_mms::services::NameListLimits {
                        max_identifiers: c.maximum_variables.max(c.maximum_lists),
                        max_identifier_length: c.maximum_identifier_bytes,
                    },
                    max_response_bytes: maximum,
                    max_name_comparisons: c.maximum_work,
                };
                let mut service = CallerMmsLocalDataServices::new(
                    model,
                    &mut s.lists,
                    policy.data.association,
                    &mut permission,
                    CallerMmsDataServiceBuffers {
                        write_scratch: s.scratch,
                        write_results: s.results,
                    },
                    limits,
                )
                .map_err(|_| STATE)?;
                let mut errors = |failure: CallerMmsRcbDataFailure<'_>| {
                    if let (Some(profile), CallerMmsRcbDataError::Setting(error)) =
                        (setting_failures, failure.error)
                    {
                        profile.code_for(error)
                    } else {
                        policy.controls.member_error
                    }
                };
                let mut producer = CallerMmsProducerDataWorkspace {
                    data: CallerMmsRcbDataWorkspace {
                        targets: workspace.targets,
                        reads: workspace.reads,
                        results: workspace.results,
                    },
                    logs: log_targets,
                };
                let (logs, publication) = match profile {
                    LogProfile::Concrete(logs, publication) => (logs, publication),
                    LogProfile::Source(source) => {
                        let mut discovery = service
                            .with_ied_discovery_source(
                                s.directory,
                                directory,
                                reports,
                                source,
                                settings,
                                setting_dispatch,
                                controls,
                                dispatch,
                                reply,
                                &mut producer,
                                &mut errors,
                            )
                            .with_type_limits(type_limits(c));
                        return serve(&mut discovery, policy.data, &wire, request, output);
                    }
                };
                if let Some(coordinator) = publication {
                    let mut discovery = service
                        .with_ied_discovery_coordinated(
                            s.directory,
                            directory,
                            reports,
                            logs,
                            settings,
                            setting_dispatch,
                            controls,
                            dispatch,
                            reply,
                            &mut producer,
                            coordinator,
                            &mut errors,
                        )
                        .with_type_limits(type_limits(c));
                    return serve(&mut discovery, policy.data, &wire, request, output);
                }
                let mut discovery = service
                    .with_ied_discovery(
                        s.directory,
                        directory,
                        reports,
                        logs,
                        settings,
                        setting_dispatch,
                        controls,
                        dispatch,
                        reply,
                        &mut producer,
                        &mut errors,
                    )
                    .with_type_limits(type_limits(c));
                serve(&mut discovery, policy.data, &wire, request, output)
            },
        )
    }
}

fn serve<H: CallerMmsServiceHandler<Error = CallerMmsIedDirectoryError>>(
    handler: &mut openiec61850_mms::server::CallerMmsDirectoryDataServices<H>,
    policy: crate::OpenIec61850ArenaModelPolicy,
    wire: &openiec61850_mms::server::ServerServiceLimits,
    request: &[u8],
    output: &mut [u8],
) -> Result<usize, i32> {
    if policy.has_error == 0 {
        return handler
            .adapter()
            .handle_pdu(request, output)
            .map_err(|e| match e {
                TypedMmsHandlerError::Validation(_) => MALFORMED,
                TypedMmsHandlerError::Handler(_) => STATE,
            });
    }
    let classes = [ErrorClass {
        class: u8::try_from(policy.error_class).map_err(|_| STATE)?,
        value: policy.error_value,
    }];
    let mut mapping = |_: BorrowedServerRequest<'_>, _: &CallerMmsIedDirectoryError| Some(0);
    let mut negative =
        CallerMmsErrorResponder::new(handler, &mut mapping, &classes, *wire).map_err(|_| STATE)?;
    negative
        .adapter()
        .handle_pdu(request, output)
        .map_err(|e| match e {
            TypedMmsHandlerError::Validation(_) => MALFORMED,
            TypedMmsHandlerError::Handler(_) => STATE,
        })
}
