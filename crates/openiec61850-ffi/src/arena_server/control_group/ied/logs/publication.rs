//! Explicit common IED publication into installed RCBs and source-specific routed log owners.
use super::{
    OpenIec61850ArenaIedLogs, OpenIec61850ArenaIedReports, OpenIec61850ArenaIedSettingLogs,
    OpenIec61850ArenaIedSettings, OpenIec61850ArenaServerIedPolicy, OpenIec61850Bytes, boundary,
    c_void, dispatch_profile, handle, optional_reports, optional_settings,
};
/// Explicit original DataSet identities for source-qualified SGCB/report/log publication.
/// One identity per installed report in report-table order, not per SGCB. Every source uses
/// the current original registry and copied installed RCB metadata; no proof is accepted as input.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedNamedSettingLogs {
    /// Original admitted source-specific staging, settings, reports and log owners.
    pub publication: OpenIec61850ArenaIedSettingLogs,
    /// Immutable external original definition identities, exactly reports.count elements.
    pub data_sets: *const crate::OpenIec61850ArenaNamedListIdentity,
    /// Nonzero, at most 64; exactly installed reports.count.
    pub count: usize,
}
#[derive(Clone, Copy)]
pub(in crate::arena_server) struct NamedSources {
    pub data_sets: *const crate::OpenIec61850ArenaNamedListIdentity,
    pub count: usize,
}
#[derive(Clone, Copy)]
pub(in crate::arena_server) struct Publication {
    legacy: OpenIec61850ArenaIedSettingLogs,
    pub named: Option<NamedSources>,
    pub qualify_logs: bool,
}
impl core::ops::Deref for Publication {
    type Target = OpenIec61850ArenaIedSettingLogs;
    fn deref(&self) -> &Self::Target {
        &self.legacy
    }
}
impl From<OpenIec61850ArenaIedSettingLogs> for Publication {
    fn from(legacy: OpenIec61850ArenaIedSettingLogs) -> Self {
        Self {
            legacy,
            named: None,
            qualify_logs: false,
        }
    }
}
impl From<OpenIec61850ArenaIedNamedSettingLogs> for Publication {
    fn from(input: OpenIec61850ArenaIedNamedSettingLogs) -> Self {
        Self {
            legacy: input.publication,
            named: Some(NamedSources {
                data_sets: input.data_sets,
                count: input.count,
            }),
            qualify_logs: false,
        }
    }
}
/// Handle an original common-IED PDU with explicit per-SGCB RCB/LCB/journal publication.
/// Source plans match setting-table order and retain installed control/catalog/history identities.
/// All sources are admitted before commands. Earlier successful mixed members remain committed;
/// a publication/physical refusal preserves that SGCB member's original participants.
/// No event, identity, UTC, eviction or transport action is inferred; save completed replies.
/// # Safety
/// Same exclusive original owner and immutable nested-span contract as ied_handle_logs,
/// extended to every source row, publication workspace and report event workspace. No reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_handle_settings_logs(
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: OpenIec61850ArenaIedReports,
    settings: OpenIec61850ArenaIedSettings,
    logs: OpenIec61850ArenaIedLogs,
    publication: OpenIec61850ArenaIedSettingLogs,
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
            Some(publication.into()),
            policy,
            now,
            request,
            response,
            capacity,
            used,
        )
    })
}
/// Dispatch original retained DATA with the same explicit source-specific publication profile.
/// Completed replies are copied by the original server; blocked output never replays activation.
/// # Safety
/// Same contract as ied_handle_settings_logs, including the complete original live server region.
/// Keep original owners live until dispatch returns; retire them only after saving the reply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_ied_settings_logs(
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
    publication: OpenIec61850ArenaIedSettingLogs,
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
            Some(publication.into()),
            policy,
            now,
        )
    }
}

/// Require current named DataSet mappings for routed LCBs before SG activation.
/// # Safety
/// Same exclusive owner and immutable inputs contract as the named variant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_ied_qualified_settings_logs(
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
    publication: OpenIec61850ArenaIedNamedSettingLogs,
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
            Some(Publication {
                qualify_logs: true,
                ..publication.into()
            }),
            policy,
            now,
        )
    }
}

/// Require current named DataSet mappings for routed LCBs before SG activation.
/// # Safety
/// Same exclusive owner and immutable inputs contract as the named variant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_handle_qualified_settings_logs(
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: OpenIec61850ArenaIedReports,
    settings: OpenIec61850ArenaIedSettings,
    logs: OpenIec61850ArenaIedLogs,
    publication: OpenIec61850ArenaIedNamedSettingLogs,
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
            Some(Publication {
                qualify_logs: true,
                ..publication.into()
            }),
            policy,
            now,
            request,
            response,
            capacity,
            used,
        )
    })
}

/// Handle a common-IED PDU with original-registry-qualified SGCB report windows and routed logs.
/// Exact definition/model/revision and prepared assignment membership are checked before actuation.
/// Source plans match setting-table order and retain installed control/catalog/history identities.
/// All sources are admitted before commands. Earlier successful mixed members remain committed;
/// a publication/physical refusal preserves that SGCB member's original participants.
/// No event, identity, UTC, eviction or transport action is inferred; save completed replies.
/// # Safety
/// Same exclusive original owner contract as ied_handle_settings_logs. Identity arrays are
/// immutable, aligned and external to every complete owner, descriptor and request/reply extent,
/// extended to every source row, publication workspace and report event workspace. No reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_handle_named_settings_logs(
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: OpenIec61850ArenaIedReports,
    settings: OpenIec61850ArenaIedSettings,
    logs: OpenIec61850ArenaIedLogs,
    publication: OpenIec61850ArenaIedNamedSettingLogs,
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
            Some(publication.into()),
            policy,
            now,
            request,
            response,
            capacity,
            used,
        )
    })
}
/// Dispatch original retained DATA with the same explicit source-specific publication profile.
/// Completed replies are copied by the original server; blocked output never replays activation.
/// # Safety
/// Same contract as ied_handle_named_settings_logs, including the complete live server region.
/// Keep original owners live until dispatch returns; retire them only after saving the reply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_ied_named_settings_logs(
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
    publication: OpenIec61850ArenaIedNamedSettingLogs,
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
            Some(publication.into()),
            policy,
            now,
        )
    }
}
