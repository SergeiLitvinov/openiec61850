//! Native common IED entry point over original model/lists and retained CO runtime.
use super::dispatch::{Handler, Policy, valid_policy};
use super::ied_workspace;
use super::{
    ARG, CallerMmsReportAssociation, ControlAccessRequest, ControlServicePolicy,
    OpenIec61850ArenaServerControlGroupPolicy, OpenIec61850Bytes, boundary, c_void, ptr, read,
    region, separate, slice,
};
use crate::{OpenIec61850ArenaModelPolicy, arena_server::model};
use openiec61850_mms::{
    data::BorrowedData,
    server::{CallerMmsRcbDataWorkspace, CallerNamedList, control_service::ControlDispatch},
    variable_access::BorrowedVariableSpecification,
};
mod logs;
pub use logs::*;
/// Temporary independent data/command authority and explicit shared-router opt-ins.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerIedPolicy {
    /// Existing ordinary Read/Write/list/discovery/schema and declared whole-error profile.
    pub data: OpenIec61850ArenaModelPolicy,
    /// Existing command/actuator policy. Its association id must equal data.association.
    pub controls: OpenIec61850ArenaServerControlGroupPolicy,
    /// Explicit gates: 1 expanded CO Read batch, 2 CO Write batch, 4 CO named Read,
    /// 8 CO named Write, 16 retained Oper/SBOw/Cancel Read snapshots. Unknown bits reject.
    /// Ordinary data permission and original per-command permission remain independently required.
    pub composition: u32,
}
struct Commands {
    base: Policy,
    flags: u32,
}
impl ControlServicePolicy for Commands {
    fn authorize(&mut self, r: ControlAccessRequest<'_>) -> bool {
        self.base.authorize(r)
    }
    fn activation_time(&mut self, utc: [u8; 8], now: u64) -> Option<u64> {
        self.base.activation_time(utc, now)
    }
    fn authorize_ied_read(
        &mut self,
        _: CallerMmsReportAssociation,
        _: usize,
        _: BorrowedVariableSpecification<'_>,
        _: BorrowedData<'_>,
    ) -> bool {
        self.flags & 16 != 0
    }
    fn authorize_ied_batch(
        &mut self,
        _: CallerMmsReportAssociation,
        write: bool,
        _: usize,
    ) -> bool {
        self.flags & if write { 2 } else { 1 } != 0
    }
    fn authorize_ied_named_list(
        &mut self,
        _: CallerMmsReportAssociation,
        write: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        self.flags & if write { 8 } else { 4 } != 0
    }
}
fn validate(policy: OpenIec61850ArenaServerIedPolicy) -> Result<(), i32> {
    valid_policy(policy.controls)?;
    if model::valid_ied_policy(policy) {
        Ok(())
    } else {
        Err(ARG)
    }
}
/// Handle one complete confirmed PDU through protected discovery, ordinary data and the common
/// IED router with the original CO group. Expands retained lists in the original association.
/// Complete Read snapshots/permissions/reply preflight precede any selection; mixed Write is
/// sequential per member, while ordinary-only Write retains its existing atomic semantics.
/// Unbound CO/RCB/LCB/SGCB names do not fall back to raw process cache. RCB/LCB/SGCB runtimes
/// are not installed by this profile. Explicit data.has_error maps whole-service errors;
/// controls.member_error maps indexed refusals. Success publishes used; errors preserve it.
/// No allocator, timer, feedback/event publication or I/O runs implicitly. Save a completed
/// response before transport retry, never redispatch selection/actuation to retry admission.
/// # Safety
/// Original exclusive model/group/workspace plus request/response/used are mutually disjoint,
/// initialized and stable. External temporary callbacks follow group_handle's contract. Bind
/// trusted association/generation to the actual connection. Serialize all related operations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_handle(
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    unsafe {
        handle(
            model,
            model_length,
            group,
            group_length,
            workspace,
            workspace_length,
            policy,
            now,
            request,
            response,
            capacity,
            used,
            None,
            None,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original independent C owner regions and optional source-qualified report table"
)]
pub(in crate::arena_server) unsafe fn handle(
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
    reports: Option<crate::OpenIec61850ArenaIedReports>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
) -> i32 {
    unsafe {
        handle_profile(
            model,
            model_length,
            group,
            group_length,
            workspace,
            workspace_length,
            policy,
            now,
            request,
            response,
            capacity,
            used,
            reports,
            settings,
            None,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Independent native owner regions and explicit publication opt-in"
)]
#[allow(
    clippy::too_many_lines,
    reason = "One complete owner preflight and scoped service/publication loan, including indexed response ownership"
)]
pub(in crate::arena_server) unsafe fn handle_profile(
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
    reports: Option<crate::OpenIec61850ArenaIedReports>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
    publication: Option<crate::OpenIec61850ArenaIedSettingReports>,
) -> i32 {
    boundary(|| {
        validate(policy)?;
        let regions = [
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(group.cast::<u8>(), group_length).ok_or(ARG)?,
            region(workspace.cast::<u8>(), workspace_length).ok_or(ARG)?,
            region(request.data, request.length).ok_or(ARG)?,
            region(response, capacity).ok_or(ARG)?,
            region(used, 1).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        // Validate every external report owner before borrowing any model/control/workspace.
        unsafe {
            crate::arena_server::rcb::validate_ied_reports(reports, model, model_length, &regions)
        }?;
        unsafe { model::settings_ied::validate(settings, model, model_length, &regions, reports) }?;
        if settings.is_some() {
            let context =
                if policy.controls.operate.is_some() || policy.controls.activation_time.is_some() {
                    region(
                        policy.controls.context.cast::<u8>(),
                        usize::from(!policy.controls.context.is_null()),
                    )
                    .ok_or(ARG)?
                } else {
                    (ptr::null(), 0)
                };
            unsafe {
                model::settings_ied::validate(settings, model, model_length, &[context], reports)
            }?;
        }
        let active_context =
            if policy.controls.operate.is_some() || policy.controls.activation_time.is_some() {
                region(
                    policy.controls.context.cast::<u8>(),
                    usize::from(!policy.controls.context.is_null()),
                )
                .ok_or(ARG)?
            } else {
                (ptr::null(), 0)
            };
        unsafe {
            crate::arena_server::rcb::setting_publication::validate(
                publication,
                reports,
                settings,
                &regions,
                active_context,
            )
        }?;
        let s = unsafe { read(group, group_length)? };
        s.owner(model, model_length)?;
        let scratch = unsafe { ied_workspace::read(workspace, workspace_length)? };
        s.clock(now)?;
        let input = if request.length == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(request.data, request.length) }
        };
        let output = if capacity == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(response, capacity) }
        };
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
        let length = unsafe {
            crate::arena_server::rcb::with_ied_reports(
                reports,
                policy.controls.association,
                now,
                |reports| {
                    crate::arena_server::rcb::setting_publication::with_frame(
                        publication,
                        settings,
                        policy.controls.association,
                        now,
                        |publication| {
                            model::dispatch_ied(
                                model,
                                model_length,
                                policy,
                                &mut s.runtime,
                                &mut dispatch,
                                settings,
                                reports,
                                publication,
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
        }?;
        unsafe { used.write(length) };
        Ok(())
    })
}
struct Context {
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    reports: Option<crate::OpenIec61850ArenaIedReports>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
    publication: Option<crate::OpenIec61850ArenaIedSettingReports>,
}
unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let s = unsafe { &*context.cast::<Context>() };
    unsafe {
        handle_profile(
            s.model,
            s.model_length,
            s.group,
            s.group_length,
            s.workspace,
            s.workspace_length,
            s.policy,
            s.now,
            OpenIec61850Bytes {
                data: request,
                length,
            },
            response,
            capacity,
            used,
            s.reports,
            s.settings,
            s.publication,
        )
    }
}
/// Dispatch the native server's original retained DATA request through the same IED entry point.
/// Uses the negotiated reply capacity and the original saved-reply/no-callback-replay contract.
/// Callback failure stops the connection as in arena_server_dispatch, preserving runtime owners.
/// # Safety
/// Original live server/model/group/workspace, mutually disjoint and exclusively serialized.
/// Same temporary policy/callback contract as ied_handle; no ownership transfers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_ied(
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
) -> i32 {
    unsafe {
        dispatch_optional(
            server,
            server_length,
            model,
            model_length,
            group,
            group_length,
            workspace,
            workspace_length,
            policy,
            now,
            None,
            None,
        )
    }
}
/// Dispatch original retained native DATA with installed source-qualified RCBs through the
/// common router. Uses the existing saved reply/backpressure contract; never redispatch a
/// committed command to retry queue admission. Report descriptors are temporary.
/// # Safety
/// Same stable, exclusive and disjoint owner/descriptor/principal/callback contract as
/// ied_handle_reports, additionally including the original live server region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_ied_reports(
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: crate::OpenIec61850ArenaIedReports,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
) -> i32 {
    unsafe {
        dispatch_optional(
            server,
            server_length,
            model,
            model_length,
            group,
            group_length,
            workspace,
            workspace_length,
            policy,
            now,
            Some(reports),
            None,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original retained server and independent C owner regions"
)]
unsafe fn dispatch_optional(
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    reports: Option<crate::OpenIec61850ArenaIedReports>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
) -> i32 {
    unsafe {
        dispatch_optional_profile(
            server,
            server_length,
            model,
            model_length,
            group,
            group_length,
            workspace,
            workspace_length,
            policy,
            now,
            reports,
            settings,
            None,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Independent native owner regions and explicit publication opt-in"
)]
unsafe fn dispatch_optional_profile(
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    reports: Option<crate::OpenIec61850ArenaIedReports>,
    settings: Option<crate::OpenIec61850ArenaIedSettings>,
    publication: Option<crate::OpenIec61850ArenaIedSettingReports>,
) -> i32 {
    boundary(|| {
        validate(policy)?;
        let regions = [
            region(server.cast::<u8>(), server_length).ok_or(ARG)?,
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(group.cast::<u8>(), group_length).ok_or(ARG)?,
            region(workspace.cast::<u8>(), workspace_length).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        unsafe {
            crate::arena_server::check_ied_owner(server, server_length, policy.controls.association)
        }?;
        unsafe {
            crate::arena_server::rcb::validate_ied_reports(reports, model, model_length, &regions)
        }?;
        unsafe { model::settings_ied::validate(settings, model, model_length, &regions, reports) }?;
        if settings.is_some() {
            let context =
                if policy.controls.operate.is_some() || policy.controls.activation_time.is_some() {
                    region(
                        policy.controls.context.cast::<u8>(),
                        usize::from(!policy.controls.context.is_null()),
                    )
                    .ok_or(ARG)?
                } else {
                    (ptr::null(), 0)
                };
            unsafe {
                model::settings_ied::validate(settings, model, model_length, &[context], reports)
            }?;
        }
        let active_context =
            if policy.controls.operate.is_some() || policy.controls.activation_time.is_some() {
                region(
                    policy.controls.context.cast::<u8>(),
                    usize::from(!policy.controls.context.is_null()),
                )
                .ok_or(ARG)?
            } else {
                (ptr::null(), 0)
            };
        unsafe {
            crate::arena_server::rcb::setting_publication::validate(
                publication,
                reports,
                settings,
                &regions,
                active_context,
            )
        }?;
        let s = unsafe { read(group, group_length)? };
        s.owner(model, model_length)?;
        unsafe { ied_workspace::read(workspace, workspace_length)? };
        let mut context = Context {
            model,
            model_length,
            group,
            group_length,
            workspace,
            workspace_length,
            policy,
            now,
            reports,
            settings,
            publication,
        };
        let status = unsafe {
            crate::arena_server::service_composition::dispatch(
                server,
                server_length,
                now,
                Some(dispatch),
                ptr::from_mut(&mut context).cast(),
            )
        };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}

fn optional_reports(
    r: crate::OpenIec61850ArenaIedReports,
) -> Result<Option<crate::OpenIec61850ArenaIedReports>, i32> {
    if r.count != 0 {
        return Ok(Some(r));
    }
    if !r.workspace.is_null() || r.workspace_length != 0 || !r.endpoints.is_null() {
        return Err(ARG);
    }
    Ok(None)
}
/// Common native IED dispatch with original installed SGCBs and optional installed RCBs.
/// Zero/null report fields select no RCBs. Settings endpoints use the same Rust group engine,
/// full source/model guards, independent explicit permissions and application activation gate.
/// CO/process/named-list/discovery routing and sequential mixed Write semantics are unchanged.
/// No allocator, I/O, report/history publication or implicit activation callback is installed.
/// Successful responses must be saved before retrying transport admission.
/// # Safety
/// Original exclusive stable model/CO/IED/settings/report owners and full descriptor/input/
/// output/used/callback spans are disjoint. Bind policy association/generation to the actual
/// connection. Callbacks obey setting_activate's transient/refusal/no-reentry contract. The
/// model outlives each original settings runtime; serialize all access and teardown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_handle_settings(
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: crate::OpenIec61850ArenaIedReports,
    settings: crate::OpenIec61850ArenaIedSettings,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    boundary(|| {
        let reports = optional_reports(reports)?;
        let status = unsafe {
            handle(
                model,
                model_length,
                group,
                group_length,
                workspace,
                workspace_length,
                policy,
                now,
                request,
                response,
                capacity,
                used,
                reports,
                Some(settings),
            )
        };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}
/// Dispatch retained native DATA through the same configured SGCB/RCB/common IED path.
/// Uses the original saved-reply/backpressure contract; drain saved replies without replaying
/// physical activation. No temporary descriptor or callback reference is retained after return.
/// # Safety
/// Same contract as ied_handle_settings, additionally including the original live server region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_ied_settings(
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: crate::OpenIec61850ArenaIedReports,
    settings: crate::OpenIec61850ArenaIedSettings,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
) -> i32 {
    boundary(|| {
        let reports = optional_reports(reports)?;
        let status = unsafe {
            dispatch_optional(
                server,
                server_length,
                model,
                model_length,
                group,
                group_length,
                workspace,
                workspace_length,
                policy,
                now,
                reports,
                Some(settings),
            )
        };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}

/// Common IED settings dispatch with explicit publication into the same installed RCB windows.
/// Streams match the report table exactly and describe each activation's original assignment
/// order. Whole-reply/member/publication admission precedes physical activation. No LCB/journal
/// delivery, BRCB history capture, timer or I/O is implicit. Save replies before transport retry.
/// # Safety
/// Same original exclusive/disjoint owner and callback contract as ied_handle_settings,
/// additionally including queried publication/event workspaces and complete declaration spans.
/// No reentry, relocation or concurrent access; no temporary reference is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_handle_settings_reports(
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: crate::OpenIec61850ArenaIedReports,
    settings: crate::OpenIec61850ArenaIedSettings,
    publication: crate::OpenIec61850ArenaIedSettingReports,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    boundary(|| {
        let reports = optional_reports(reports)?;
        let status = unsafe {
            handle_profile(
                model,
                model_length,
                group,
                group_length,
                workspace,
                workspace_length,
                policy,
                now,
                request,
                response,
                capacity,
                used,
                reports,
                Some(settings),
                Some(publication),
            )
        };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}

/// Common IED settings dispatch with explicit publication into the same installed RCB windows.
/// Streams match the report table exactly and describe each activation's original assignment
/// order. Whole-reply/member/publication admission precedes physical activation. No LCB/journal
/// delivery, BRCB history capture, timer or I/O is implicit. Save replies before transport retry.
/// # Safety
/// Same original exclusive/disjoint owner and callback contract as ied_handle_settings,
/// additionally including queried publication/event workspaces and complete declaration spans.
/// No reentry, relocation or concurrent access; no temporary reference is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_ied_settings_reports(
    server: *mut c_void,
    server_length: usize,
    model: *mut c_void,
    model_length: usize,
    group: *mut c_void,
    group_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: crate::OpenIec61850ArenaIedReports,
    settings: crate::OpenIec61850ArenaIedSettings,
    publication: crate::OpenIec61850ArenaIedSettingReports,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
) -> i32 {
    boundary(|| {
        let reports = optional_reports(reports)?;
        let status = unsafe {
            dispatch_optional_profile(
                server,
                server_length,
                model,
                model_length,
                group,
                group_length,
                workspace,
                workspace_length,
                policy,
                now,
                reports,
                Some(settings),
                Some(publication),
            )
        };
        if status == 0 { Ok(()) } else { Err(status) }
    })
}
