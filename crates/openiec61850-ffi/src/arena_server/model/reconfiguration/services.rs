//! Scoped original CO/SGCB owners for the existing joint Rust publication coordinator.
use super::{ARGUMENT, Region};
use crate::{
    OpenIec61850ArenaIedSettings, OpenIec61850ArenaServerRcbAssociation,
    arena_server::{control_group, model::scl_settings},
};
use core::{ffi::c_void, slice};
use openiec61850_mms::server::{
    CallerMmsModel,
    control_service::CallerMmsControlGroup,
    setting_group::{CallerMmsSettingServiceGroup, CallerSettingServiceLimits},
};

/// Publish staged original SGCB declarations with model/producer engineering and compatible CO.
/// Endpoints without a proposal keep their original declarations. All final schema, retained
/// image, ownership, source/consumer and producer checks precede publication. Refusal preserves
/// proposals and all live owners; success switches internal banks and exact source proofs.
/// No allocation, proof destruction, callback, activation, expiry or I/O occurs. Zero report/log
/// targets are supported. This entry does not refresh separate report/log source receipts.
/// # Safety
/// Original queried, live, exclusive serialized owners and disjoint immutable inputs/writable
/// outputs. Declare all original affected transports/consumers and establish physical drain.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_setting_declarations(
    workspace: *mut c_void,
    workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    services: OpenIec61850ArenaModelServiceOwners,
    catalog_counts: *const usize,
) -> i32 {
    let mut publication = super::publication::Admission::new(request.publication, request.version);
    publication.services = Some(services);
    publication.setting_declarations = true;
    unsafe {
        super::reports::commit_mode(
            (workspace, workspace_length),
            (model, model_length),
            now,
            request.producers,
            catalog_counts,
            &[],
            &mut super::reports::NoGuard,
            Some(&mut publication),
        )
    }
}

/// Original installed CO group and optional installed heterogeneous SGCB table.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaModelServiceOwners {
    /// Original installed control group, including a valid zero-control group.
    pub controls: *mut c_void,
    /// Exact initialized extent. Registration, replay guards and output counters survive.
    pub controls_length: usize,
    /// Original queried settings workspace and installed endpoint array; all-zero omits SGCB.
    /// Permissions must be zero and callbacks/context absent: publication never actuates.
    /// The existing runtime's bindings, committed/private bytes and activation history survive.
    pub settings: OpenIec61850ArenaIedSettings,
}
impl OpenIec61850ArenaModelServiceOwners {
    /// Descriptor/complete-owner admission is performed by the common publication guard first.
    pub(super) unsafe fn validate(&self, model: Region) -> Result<(), i32> {
        let settings = self.settings;
        if settings.permissions != 0 || settings.count > 64 {
            return Err(ARGUMENT);
        }
        if settings.count == 0 {
            if !settings.workspace.is_null()
                || settings.workspace_length != 0
                || !settings.endpoints.is_null()
            {
                return Err(ARGUMENT);
            }
        } else {
            for endpoint in unsafe { slice::from_raw_parts(settings.endpoints, settings.count) } {
                if endpoint.activate.is_some() || !endpoint.context.is_null() {
                    return Err(ARGUMENT);
                }
            }
            unsafe { scl_settings::ied::validate(Some(settings), model.0, model.1, &[], None) }?;
        }
        unsafe {
            control_group::validate_publication_owner(
                self.controls,
                self.controls_length,
                model.0,
                model.1,
            )
        }
    }
    /// Original model is already exclusively lent. Every transient endpoint loan ends before
    /// updating wrapper lineage; the core transaction has already rebound the original runtimes.
    pub(super) unsafe fn with_services<'r, 'n, 's, 'm, T>(
        &self,
        model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
        now: u64,
        declarations: bool,
        call: impl FnOnce(
            &mut CallerMmsModel<'r, 'n, 's, 'm>,
            &mut CallerMmsControlGroup<'_, '_, '_>,
            &mut CallerMmsSettingServiceGroup<'_, '_>,
        ) -> Result<T, i32>,
    ) -> Result<T, i32> {
        let settings = (self.settings.count != 0).then_some(self.settings);
        let result = unsafe {
            scl_settings::ied::with_settings_declarations(
                settings,
                model,
                OpenIec61850ArenaServerRcbAssociation {
                    id: 0,
                    generation: 0,
                },
                now,
                CallerSettingServiceLimits::default(),
                0,
                declarations,
                |model, settings, _| {
                    control_group::with_publication_owner(
                        self.controls,
                        self.controls_length,
                        model,
                        |model, controls| call(model, controls, settings),
                    )
                },
            )
        }?;
        let version = model.version().expect("published original model lineage");
        // No new validation or failure is allowed after the core has committed. These are the
        // same admitted original owners; runtime lineage was changed inside the core transaction.
        if let Some(settings) = settings {
            unsafe { scl_settings::ied::finish_publication(settings, version, declarations) };
        }
        Ok(result)
    }
}
/// Publish staged model/producer engineering with an explicit complete SCL CO binding map
/// and original compatible SGCB owners. Works with zero RCB/LCB targets; no placeholder service
/// is required. Supplied SCL plan and candidate must agree exactly; count/policy/lifecycle of
/// original controls is preserved. Names are copied to an inactive original group bank.
/// No allocation, callback, actuation, I/O, implicit enable or history/output discard occurs.
/// This entry does not refresh separate report/log source receipts; use control_graph for those.
/// # Safety
/// Original serialized/exclusive queried owners, live immutable plan/index inputs and disjoint
/// writable outputs. Declare all affected drained sources/other consumers and establish physical
/// drain. Query group storage from the current binary; retain source plan through the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_control_bindings(
    workspace: *mut c_void,
    workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    services: OpenIec61850ArenaModelServiceOwners,
    catalog_counts: *const usize,
    controls: crate::OpenIec61850ArenaSclControlRebindings,
) -> i32 {
    let mut publication = super::publication::Admission::new(request.publication, request.version);
    publication.services = Some(services);
    publication.controls = Some(controls.into());
    unsafe {
        super::reports::commit_mode(
            (workspace, workspace_length),
            (model, model_length),
            now,
            request.producers,
            catalog_counts,
            &[],
            &mut super::reports::NoGuard,
            Some(&mut publication),
        )
    }
}

/// Publish copied CO binding plans with staged model/producers and optional staged SGCB declarations.
/// Plans are in original endpoint order; every original lifecycle, replay guard and output counter
/// survives. Complete types/protection/modes and final duplicate names are checked by the shared
/// engine. Zero report/log/CO counts are supported with their original queried owners.
/// CO plans assert no source graph identity. SGCB proof follows the explicit staged-declaration
/// rules. No handler, live command, clock, I/O or implicit activation is imported.
/// This operation does not refresh separate report/log source receipts.
/// # Safety
/// Original live exclusive owners, all affected locally drained transports/consumers, readable
/// serialized plans/attributes/bytes external to every owner/output; source may be freed after
/// return. Query current build-specific region capacities. Establish physical drain externally.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_reconfiguration_publish_control_plans(
    workspace: *mut c_void,
    workspace_length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    request: crate::OpenIec61850ArenaModelProducerReconfiguration,
    services: OpenIec61850ArenaModelServiceOwners,
    catalog_counts: *const usize,
    controls: crate::OpenIec61850ArenaControlRebindings,
    publish_setting_declarations: u32,
) -> i32 {
    if publish_setting_declarations > 1 {
        return ARGUMENT;
    }
    let mut publication = super::publication::Admission::new(request.publication, request.version);
    publication.services = Some(services);
    publication.controls = Some(control_group::BindingSource::Native(controls));
    publication.setting_declarations = publish_setting_declarations == 1;
    unsafe {
        super::reports::commit_mode(
            (workspace, workspace_length),
            (model, model_length),
            now,
            request.producers,
            catalog_counts,
            &[],
            &mut super::reports::NoGuard,
            Some(&mut publication),
        )
    }
}
