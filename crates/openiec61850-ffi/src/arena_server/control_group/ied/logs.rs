//! Common IED entry point with original LCB/catalog/journal owners and independent permissions.
use super::{
    ARG, CallerMmsRcbDataWorkspace, Commands, ControlDispatch, Handler,
    OpenIec61850ArenaServerIedPolicy, OpenIec61850Bytes, Policy, boundary, c_void, ied_workspace,
    model, optional_reports, ptr, read, region, separate, slice, validate,
};
use crate::arena_server::rcb;
mod publication;
use crate::{
    OpenIec61850ArenaIedLogs, OpenIec61850ArenaIedReports, OpenIec61850ArenaIedSettingLogs,
    OpenIec61850ArenaIedSettings,
};
pub use publication::*;

fn optional_settings(
    s: OpenIec61850ArenaIedSettings,
) -> Result<Option<OpenIec61850ArenaIedSettings>, i32> {
    if s.count != 0 {
        return Ok(Some(s));
    }
    if !s.workspace.is_null()
        || s.workspace_length != 0
        || !s.endpoints.is_null()
        || s.permissions != 0
    {
        return Err(ARG);
    }
    Ok(None)
}
/// Handle a complete PDU using original CO/RCB/SGCB/model/list services and installed LCB/journals.
/// All-zero report/settings tables omit those families. Logs use explicit queried IED foreign
/// region capacity; report streams are NULL/0, catalogs optional. Shared journals preserve the
/// original unique store and independently protected ReadJournal. Mixed Write remains sequential.
/// Ordinary peer Writes publish through the installed explicit LCB event plans and record inputs.
/// Pure ordinary batches are atomic; mixed Write members retain their sequential outcomes.
/// No RCB/SGCB event mapping, history capture, timers, physical action or I/O is inferred.
/// Existing explicit physical SGCB/CO callbacks remain subject to original admission and policy.
/// Group/checkpoint identity grants no authority; check source-qualified LCB receipts independently.
/// # Safety
/// All original owners/descriptors/nested spans/callback contexts/request/reply/used are stable,
/// initialized, disjoint and exclusively serialized, except journal sharing admitted by catalogs.
/// Bind association/generation to the actual connection. No reentry or concurrent teardown.
/// No temporary reference survives return; save completed replies before transport retry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_handle_logs(
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: OpenIec61850ArenaIedReports,
    settings: OpenIec61850ArenaIedSettings,
    logs: OpenIec61850ArenaIedLogs,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    boundary(|| unsafe {
        handle(
            model,
            model_length,
            controls,
            controls_length,
            workspace,
            workspace_length,
            optional_reports(reports)?,
            optional_settings(settings)?,
            logs,
            None,
            policy,
            now,
            request,
            response,
            capacity,
            used,
        )
    })
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One complete C owner union before scoped common IED service dispatch"
)]
pub(super) unsafe fn handle(
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: Option<OpenIec61850ArenaIedReports>,
    settings: Option<OpenIec61850ArenaIedSettings>,
    logs: OpenIec61850ArenaIedLogs,
    publication: Option<publication::Publication>,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> Result<(), i32> {
    validate(policy)?;
    let context = if policy.controls.operate.is_some() || policy.controls.activation_time.is_some()
    {
        region(
            policy.controls.context.cast::<u8>(),
            usize::from(!policy.controls.context.is_null()),
        )
        .ok_or(ARG)?
    } else {
        (ptr::null(), 0)
    };
    let outer = [
        region(model.cast::<u8>(), model_length).ok_or(ARG)?,
        region(controls.cast::<u8>(), controls_length).ok_or(ARG)?,
        region(workspace.cast::<u8>(), workspace_length).ok_or(ARG)?,
        region(logs.group.arena.cast::<u8>(), logs.group.length).ok_or(ARG)?,
        region(request.data, request.length).ok_or(ARG)?,
        region(response, capacity).ok_or(ARG)?,
        region(used, 1).ok_or(ARG)?,
        context,
    ];
    if !separate(&outer) {
        return Err(ARG);
    }
    unsafe { rcb::validate_ied_reports(reports, model, model_length, &outer) }?;
    unsafe { model::settings_ied::validate(settings, model, model_length, &outer, reports) }?;
    if let Some(p) = publication {
        unsafe {
            rcb::setting_publication::validate_logs(
                p.reports,
                reports,
                settings,
                &outer[..7],
                outer[7],
            )
        }?;
        unsafe {
            model::check_setting_logs(
                *p,
                logs,
                settings,
                (controls, controls_length),
                (model, model_length),
                policy.data,
                policy.controls.association,
                |slots| {
                    foreign_regions(
                        slots,
                        &[outer[2], outer[4], outer[5], outer[6], outer[7]],
                        reports,
                        settings,
                        publication,
                    )
                },
            )
        }?;
    }
    let named_sources = publication
        .and_then(|p| p.named)
        .map(|named| unsafe { slice::from_raw_parts(named.data_sets, named.count) });
    // Read limits and source/version before the model is exclusively lent by the LCB frame.
    let maximum = {
        let s = unsafe { read(controls, controls_length) }?;
        s.owner(model, model_length)?;
        let w = unsafe { ied_workspace::read(workspace, workspace_length) }?;
        s.config.endpoint.maximum_pdu.min(w.config.maximum_pdu)
    };
    let maximum = unsafe { model::settings_ied::limits(settings, maximum, usize::MAX) }?.0;
    let input = if request.length == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(request.data, request.length) }
    };
    let output = if capacity == 0 {
        &mut [][..]
    } else {
        unsafe { slice::from_raw_parts_mut(response, capacity) }
    };
    let length = unsafe {
        rcb::setting_publication::with_frame(
            publication.map(|p| p.reports),
            settings,
            policy.controls.association,
            now,
            |coordinator| {
                let rows = publication.map(|p| slice::from_raw_parts(p.logs, p.count));
                model::with_ied_logs(
                    (controls, controls_length),
                    (model, model_length),
                    policy.data,
                    logs,
                    policy.controls.association,
                    now,
                    maximum,
                    coordinator.zip(rows).map(|(coordinator, rows)| {
                        (
                            coordinator,
                            rows,
                            named_sources,
                            publication.is_some_and(|p| p.qualify_logs),
                        )
                    }),
                    |slots| {
                        foreign_regions(
                            slots,
                            &[outer[2], outer[4], outer[5], outer[6], outer[7]],
                            reports,
                            settings,
                            publication,
                        )
                    },
                    |_| Ok(()),
                    input,
                    output,
                    |state, logs, output| {
                        let s = read(controls, controls_length)?;
                        s.owner_version(model, model_length, state.current_version())?;
                        let scratch = ied_workspace::read(workspace, workspace_length)?;
                        s.clock(now)?;
                        let mut commands = Commands {
                            base: Policy(policy.controls),
                            flags: policy.composition,
                        };
                        let mut actuator = Handler {
                            policy: policy.controls,
                            value: s.callback_value,
                        };
                        let mut dispatch = ControlDispatch {
                            association: policy.controls.association.into(),
                            now,
                            max_response_bytes: s
                                .config
                                .endpoint
                                .maximum_pdu
                                .min(scratch.config.maximum_pdu),
                            policy: &mut commands,
                            handler: &mut actuator,
                            value: s.value,
                            candidates: &mut [],
                        };
                        rcb::with_ied_reports(
                            reports,
                            policy.controls.association,
                            now,
                            |reports| {
                                model::dispatch_ied_source_in_model(
                                    state,
                                    policy,
                                    &mut s.runtime,
                                    &mut dispatch,
                                    settings,
                                    reports,
                                    logs,
                                    &mut CallerMmsRcbDataWorkspace {
                                        targets: scratch.targets,
                                        reads: scratch.reads,
                                        results: scratch.results,
                                    },
                                    scratch.logs,
                                    scratch.reply,
                                    input,
                                    output,
                                )
                            },
                        )
                    },
                )
            },
        )
    }?;
    unsafe {
        used.write(length);
    }
    Ok(())
}

/// Fill queried scratch directly, without maximum-sized stack metadata.
unsafe fn foreign_regions(
    slots: &mut [(*mut c_void, usize)],
    additional: &[(*const u8, usize)],
    reports: Option<OpenIec61850ArenaIedReports>,
    settings: Option<OpenIec61850ArenaIedSettings>,
    publication: Option<publication::Publication>,
) -> Result<usize, i32> {
    let mut n = 0;
    let mut append = |r: (*const u8, usize)| {
        if r.1 == 0 {
            return Ok(());
        }
        *slots
            .get_mut(n)
            .ok_or(crate::OPENIEC61850_STATUS_RESOURCE_LIMIT)? = (r.0.cast_mut().cast(), r.1);
        n += 1;
        Ok(())
    };
    for &r in additional {
        append(r)?;
    }
    unsafe { rcb::visit_ied_regions(reports, &mut append) }?;
    if let Some(s) = settings {
        unsafe { model::settings_ied::ranges(s, &mut append) }?;
    }
    if let Some(p) = publication {
        if let Some(named) = p.named {
            if named.count == 0
                || named.count > 64
                || named.count != reports.map_or(0, |r| r.count)
                || named.data_sets.is_null()
                || !named.data_sets.is_aligned()
            {
                return Err(ARG);
            }
            append(region(named.data_sets, named.count).ok_or(ARG)?)?;
        }
        append(region(p.reports.workspace.cast::<u8>(), p.reports.workspace_length).ok_or(ARG)?)?;
        append(region(p.logs, p.count).ok_or(ARG)?)?;
        append(region(p.reports.streams, p.reports.count).ok_or(ARG)?)?;
        if p.reports.count != 0 {
            for stream in unsafe { slice::from_raw_parts(p.reports.streams, p.reports.count) } {
                append(region(stream.events.arena.cast::<u8>(), stream.events.length).ok_or(ARG)?)?;
            }
        }
    }
    Ok(n)
}
struct Context {
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: Option<OpenIec61850ArenaIedReports>,
    settings: Option<OpenIec61850ArenaIedSettings>,
    logs: OpenIec61850ArenaIedLogs,
    publication: Option<publication::Publication>,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
}
unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    boundary(|| {
        let c = unsafe { &*context.cast::<Context>() };
        unsafe {
            handle(
                c.model,
                c.model_length,
                c.controls,
                c.controls_length,
                c.workspace,
                c.workspace_length,
                c.reports,
                c.settings,
                c.logs,
                c.publication,
                c.policy,
                c.now,
                OpenIec61850Bytes {
                    data: request,
                    length,
                },
                response,
                capacity,
                used,
            )
        }
    })
}
/// Dispatch original retained DATA through the same installed LCB/journal/common IED engine.
/// Complete foreign-region preflight includes the live server. Saved reply/backpressure semantics
/// preserve actual mixed outcomes without replaying physical callbacks. Publication remains explicit.
/// # Safety
/// Same original exclusive/disjoint owner/descriptor/callback contract as ied_handle_logs,
/// additionally including the complete original live server region. No temporary pointer retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_ied_logs(
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: OpenIec61850ArenaIedReports,
    settings: OpenIec61850ArenaIedSettings,
    logs: OpenIec61850ArenaIedLogs,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
) -> i32 {
    unsafe {
        dispatch_profile(
            server,
            server_length,
            model,
            model_length,
            controls,
            controls_length,
            workspace,
            workspace_length,
            reports,
            settings,
            logs,
            None,
            policy,
            now,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Complete native DATA owner admission and one original saved-reply dispatcher"
)]
unsafe fn dispatch_profile(
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: OpenIec61850ArenaIedReports,
    settings: OpenIec61850ArenaIedSettings,
    logs: OpenIec61850ArenaIedLogs,
    publication: Option<publication::Publication>,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
) -> i32 {
    boundary(|| {
        validate(policy)?;
        let reports = optional_reports(reports)?;
        let settings = optional_settings(settings)?;
        let callback =
            if policy.controls.operate.is_some() || policy.controls.activation_time.is_some() {
                region(
                    policy.controls.context.cast::<u8>(),
                    usize::from(!policy.controls.context.is_null()),
                )
                .ok_or(ARG)?
            } else {
                (ptr::null(), 0)
            };
        let outer = [
            region(server.cast::<u8>(), server_length).ok_or(ARG)?,
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(controls.cast::<u8>(), controls_length).ok_or(ARG)?,
            region(workspace.cast::<u8>(), workspace_length).ok_or(ARG)?,
            region(logs.group.arena.cast::<u8>(), logs.group.length).ok_or(ARG)?,
            callback,
        ];
        if !separate(&outer) {
            return Err(ARG);
        }
        unsafe {
            crate::arena_server::check_ied_owner(server, server_length, policy.controls.association)
        }?;
        unsafe { rcb::validate_ied_reports(reports, model, model_length, &outer) }?;
        unsafe { model::settings_ied::validate(settings, model, model_length, &outer, reports) }?;
        {
            let s = unsafe { read(controls, controls_length) }?;
            s.owner(model, model_length)?;
            unsafe { ied_workspace::read(workspace, workspace_length) }?;
        }
        if let Some(p) = publication {
            unsafe {
                rcb::setting_publication::validate_logs(
                    p.reports,
                    reports,
                    settings,
                    &outer[..5],
                    outer[5],
                )
            }?;
            unsafe {
                model::check_setting_logs(
                    *p,
                    logs,
                    settings,
                    (controls, controls_length),
                    (model, model_length),
                    policy.data,
                    policy.controls.association,
                    |slots| {
                        foreign_regions(
                            slots,
                            &[outer[0], outer[3], outer[5]],
                            reports,
                            settings,
                            publication,
                        )
                    },
                )
            }?;
        }
        unsafe {
            model::check_ied_logs(
                (controls, controls_length),
                (model, model_length),
                policy.data,
                logs,
                policy.controls.association,
                |slots| {
                    foreign_regions(
                        slots,
                        &[outer[0], outer[3], outer[5]],
                        reports,
                        settings,
                        publication,
                    )
                },
            )
        }?;
        let mut c = Context {
            model,
            model_length,
            controls,
            controls_length,
            workspace,
            workspace_length,
            reports,
            settings,
            logs,
            publication,
            policy,
            now,
        };
        let status = unsafe {
            crate::arena_server::service_composition::dispatch(
                server,
                server_length,
                now,
                Some(dispatch),
                ptr::from_mut(&mut c).cast(),
            )
        };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}
