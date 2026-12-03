//! Source-qualified temporary SGCB endpoints for the original native common IED router.
use super::{ARG, LIMIT, STATE, State, activation, boundary, c_void, current, region, separate};
use crate::{OpenIec61850ArenaIedReports, OpenIec61850ArenaServerRcbAssociation};
use core::slice;
use openiec61850_mms::{
    server::{
        CallerMmsModel,
        setting_group::{
            CallerMmsSettingEndpoint, CallerMmsSettingServiceGroup,
            CallerSettingCandidateActivation, CallerSettingFailureProfile,
            CallerSettingGroupDispatch, CallerSettingGroupWorkspace, CallerSettingRuntimeEndpoint,
            CallerSettingServiceAccess, CallerSettingServiceContext,
            CallerSettingServiceGroupLimits, CallerSettingServiceLimits,
            CallerSettingServicePolicy, CallerSettingServiceWorkspace,
        },
    },
    variable_access::ObjectName,
};
mod workspace;
pub use workspace::*;
/// One original installed SGCB; no handler/context ownership is transferred.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedSettingEndpoint {
    /// Original fixed settings arena, from arena_scl_setting_init.
    pub arena: *mut c_void,
    /// Exact initialized extent.
    pub length: usize,
    /// Required for successful ActSG; absent refuses actuation without changing the model.
    pub activate: super::OpenIec61850ArenaSettingActivate,
    /// Used only when activate is present; active context is exclusive and outside every
    /// owner/descriptor/input/output. An absent callback's opaque token is not inspected.
    pub context: *mut c_void,
}
/// Explicit finite per-member MMS Write failure mapping, as supplied to the original engine.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSettingFailureProfile {
    /// Original authorization refusal.
    pub denied: i64,
    /// Invalid request/type/selection or lifecycle refusal.
    pub invalid: i64,
    /// Unavailable/unbound target.
    pub unavailable: i64,
    /// Physical activation refusal.
    pub application: i64,
}
impl From<OpenIec61850ArenaSettingFailureProfile> for CallerSettingFailureProfile {
    fn from(v: OpenIec61850ArenaSettingFailureProfile) -> Self {
        Self {
            denied: v.denied,
            invalid: v.invalid,
            unavailable: v.unavailable,
            application: v.application,
        }
    }
}
/// Temporary source-qualified settings table for a common IED dispatch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedSettings {
    /// Original queried settings routing workspace, never retained by endpoints.
    pub workspace: *mut c_void,
    /// Exact initialized workspace extent.
    pub workspace_length: usize,
    /// Immutable endpoint descriptors outside every participating owner.
    pub endpoints: *const OpenIec61850ArenaIedSettingEndpoint,
    /// Installed endpoints, 1..=64; heterogeneous setting/group counts are supported.
    pub count: usize,
    /// Bits 1 Read,2 Write,4 named Read,8 named Write,16 parent Read,32 parent Write,
    /// 64 schema disclosure. Zero denies. Ordinary data/CO/RCB authority remains independent.
    pub permissions: u32,
    /// Exact caller UTC, including quality, used only by successful activation.
    pub activation_utc: [u8; 8],
    /// Explicit mapping, not a guessed normative failure-code policy.
    pub failures: OpenIec61850ArenaSettingFailureProfile,
}
pub(in crate::arena_server) struct Policy(u32);
impl CallerSettingServicePolicy for Policy {
    fn authorize_batch(&mut self, _: CallerSettingServiceContext, write: bool, _: usize) -> bool {
        self.0 & if write { 2 } else { 1 } != 0
    }
    fn authorize_member(&mut self, a: CallerSettingServiceAccess<'_>) -> bool {
        self.0 & if a.write { 2 } else { 1 } != 0
    }
    fn authorize_named_list(
        &mut self,
        _: CallerSettingServiceContext,
        write: bool,
        _: openiec61850_mms::server::CallerNamedList<'_>,
    ) -> bool {
        self.0 & if write { 8 } else { 4 } != 0
    }
    fn authorize_parent(&mut self, a: CallerSettingServiceAccess<'_>) -> bool {
        self.0 & if a.write { 32 } else { 16 } != 0
    }
    fn authorize_metadata(&mut self, _: CallerSettingServiceContext, _: ObjectName<'_>) -> bool {
        self.0 & 64 != 0
    }
}
type Endpoint = CallerSettingRuntimeEndpoint<
    'static,
    'static,
    'static,
    'static,
    'static,
    activation::Handler,
    CallerSettingCandidateActivation<'static, 'static>,
>;
type Range = (*const u8, usize);
pub(in crate::arena_server) unsafe fn ranges(
    input: OpenIec61850ArenaIedSettings,
    mut call: impl FnMut(Range) -> Result<(), i32>,
) -> Result<(), i32> {
    call(region(input.workspace.cast::<u8>(), input.workspace_length).ok_or(ARG)?)?;
    call(region(input.endpoints, input.count).ok_or(ARG)?)?;
    for e in unsafe { slice::from_raw_parts(input.endpoints, input.count) } {
        call(region(e.arena.cast::<u8>(), e.length).ok_or(ARG)?)?;
        call(if e.activate.is_some() {
            region(e.context.cast::<u8>(), usize::from(!e.context.is_null())).ok_or(ARG)?
        } else {
            (core::ptr::null(), 0)
        })?;
    }
    Ok(())
}
/// All extents are checked before any model/runtime/workspace mutable references are formed.
pub(in crate::arena_server) unsafe fn validate(
    input: Option<OpenIec61850ArenaIedSettings>,
    model: *mut c_void,
    model_length: usize,
    outer: &[Range],
    reports: Option<OpenIec61850ArenaIedReports>,
) -> Result<(), i32> {
    let Some(input) = input else {
        return Ok(());
    };
    if input.count == 0 || input.count > 64 || input.permissions & !127 != 0 {
        return Err(ARG);
    }
    let mut index = 0;
    unsafe {
        ranges(input, |r| {
            if outer.iter().any(|&other| !separate(&[r, other])) {
                return Err(ARG);
            }
            if crate::arena_server::rcb::ied_reports_overlap(reports, r)? {
                return Err(ARG);
            }
            let mut previous = 0;
            ranges(input, |other| {
                if previous < index && !separate(&[r, other]) {
                    return Err(ARG);
                }
                previous += 1;
                Ok(())
            })?;
            index += 1;
            Ok(())
        })
    }?;
    let w = unsafe { workspace::read(input.workspace, input.workspace_length)? };
    if input.count > w.config.maximum_endpoints {
        return Err(LIMIT);
    }
    for e in unsafe { slice::from_raw_parts(input.endpoints, input.count) } {
        let s = unsafe { current(e.arena, e.length)? };
        if s.model != model.addr() || s.model_length != model_length {
            return Err(STATE);
        }
    }
    Ok(())
}
pub(in crate::arena_server) unsafe fn limits(
    input: Option<OpenIec61850ArenaIedSettings>,
    pdu: usize,
    members: usize,
) -> Result<(usize, usize), i32> {
    if let Some(input) = input {
        let w = unsafe { workspace::read(input.workspace, input.workspace_length)? };
        Ok((
            pdu.min(w.config.maximum_pdu),
            members.min(w.config.maximum_members),
        ))
    } else {
        Ok((pdu, members))
    }
}
/// Only validated descriptors may enter; every erased reference is scoped to the frame.
#[allow(
    clippy::large_types_passed_by_value,
    reason = "Preserve the existing owned per-dispatch profile when forwarding to the shared frame"
)]
pub(in crate::arena_server) unsafe fn with_settings<'r, 'n, 's, 'm, T>(
    input: Option<OpenIec61850ArenaIedSettings>,
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    association: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    limits: CallerSettingServiceLimits,
    fallback: i64,
    call: impl FnOnce(
        &mut CallerMmsModel<'r, 'n, 's, 'm>,
        &mut CallerMmsSettingServiceGroup<'_, '_>,
        &mut CallerSettingGroupDispatch<'_, '_, Policy>,
    ) -> Result<T, i32>,
) -> Result<T, i32> {
    unsafe {
        with_settings_declarations(
            input,
            model,
            association,
            now,
            limits,
            fallback,
            false,
            call,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one scoped original endpoint frame with explicit staged-declaration admission"
)]
pub(in crate::arena_server) unsafe fn with_settings_declarations<'r, 'n, 's, 'm, T>(
    input: Option<OpenIec61850ArenaIedSettings>,
    model: &mut CallerMmsModel<'r, 'n, 's, 'm>,
    association: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    mut limits: CallerSettingServiceLimits,
    fallback: i64,
    declarations: bool,
    call: impl FnOnce(
        &mut CallerMmsModel<'r, 'n, 's, 'm>,
        &mut CallerMmsSettingServiceGroup<'_, '_>,
        &mut CallerSettingGroupDispatch<'_, '_, Policy>,
    ) -> Result<T, i32>,
) -> Result<T, i32> {
    let mut policy = Policy(input.map_or(0, |i| i.permissions));
    let context = CallerSettingServiceContext {
        association: association.into(),
        now,
        activation_utc: input.map_or([0; 8], |i| i.activation_utc),
    };
    let failures = input.map_or(
        CallerSettingFailureProfile {
            denied: fallback,
            invalid: fallback,
            unavailable: fallback,
            application: fallback,
        },
        |i| i.failures.into(),
    );
    let Some(input) = input else {
        let mut endpoints = [];
        let mut group = CallerMmsSettingServiceGroup::new(
            model,
            &mut endpoints,
            CallerSettingServiceGroupLimits::default(),
            limits.types,
        )
        .map_err(|_| STATE)?;
        return call(
            model,
            &mut group,
            &mut CallerSettingGroupDispatch {
                context,
                policy: &mut policy,
                limits: CallerSettingServiceLimits::default(),
                failures,
                workspace: CallerSettingGroupWorkspace {
                    owners: &mut [],
                    service: CallerSettingServiceWorkspace {
                        targets: &mut [],
                        reads: &mut [],
                        candidates: &mut [],
                        results: &mut [],
                    },
                },
            },
        );
    };
    let mut frame = workspace::Frame {
        state: unsafe { workspace::read(input.workspace, input.workspace_length)? },
        initialized: 0,
    };
    for (i, e) in unsafe { slice::from_raw_parts(input.endpoints, input.count) }
        .iter()
        .enumerate()
    {
        let s: &'static mut State = unsafe { super::state(e.arena, e.length)? };
        frame.state.frames[i].write(unsafe { activation::prepare(s.activation) });
        frame.state.strategies[i].write(unsafe { activation::strategy(s.activation) });
        frame.state.handlers[i].write(activation::Handler {
            callback: e.activate,
            context: e.context,
            values: s.activation.values,
            capacity: s.activation.count - 2,
        });
        // The addresses are caller-queried and exclusive; frame teardown ends every borrow.
        let handler = unsafe { &mut *frame.state.handlers[i].as_mut_ptr() };
        let strategy = unsafe { &mut *frame.state.strategies[i].as_mut_ptr() };
        let proposal = if declarations {
            unsafe { s.declarations.pending() }
        } else {
            None
        };
        let endpoint = Endpoint::new(&mut s.runtime, handler, strategy);
        frame.state.endpoints[i].write(if let Some(proposal) = proposal {
            endpoint.with_declaration(proposal)
        } else {
            endpoint
        });
        let endpoint = unsafe { &mut *frame.state.endpoints[i].as_mut_ptr() };
        frame.state.references[i].write(endpoint);
        frame.initialized = i + 1;
    }
    let endpoints = unsafe {
        slice::from_raw_parts_mut(
            frame
                .state
                .references
                .as_mut_ptr()
                .cast::<&mut dyn CallerMmsSettingEndpoint>(),
            input.count,
        )
    };
    let mut group = CallerMmsSettingServiceGroup::new(
        model,
        endpoints,
        CallerSettingServiceGroupLimits {
            maximum_endpoints: frame.state.config.maximum_endpoints,
            maximum_names: model.len().checked_add(input.count).ok_or(LIMIT)?,
        },
        limits.types,
    )
    .map_err(|_| STATE)?;
    limits.services.services.variables.max_items = limits
        .services
        .services
        .variables
        .max_items
        .min(frame.state.config.maximum_members);
    call(
        model,
        &mut group,
        &mut CallerSettingGroupDispatch {
            context,
            policy: &mut policy,
            limits,
            failures,
            workspace: CallerSettingGroupWorkspace {
                owners: frame.state.owners,
                service: CallerSettingServiceWorkspace {
                    targets: frame.state.targets,
                    reads: frame.state.reads,
                    candidates: frame.state.candidates,
                    results: frame.state.results,
                },
            },
        },
    )
}

/// Same admitted owners after scoped endpoint teardown and successful core publication.
pub(in crate::arena_server) unsafe fn finish_publication(
    input: OpenIec61850ArenaIedSettings,
    version: openiec61850_mms::server::CallerMmsModelVersion,
    declarations: bool,
) {
    for endpoint in unsafe { slice::from_raw_parts(input.endpoints, input.count) } {
        let state = unsafe { super::state(endpoint.arena, endpoint.length) }
            .expect("admitted original setting owner");
        state.version = version;
        if declarations {
            state.declarations.committed();
        }
    }
}

/// Original canonical SP parent, borrowed before the scoped runtime endpoint loans exist.
pub(in crate::arena_server) unsafe fn publication_key(
    arena: *mut c_void,
    length: usize,
) -> Result<ObjectName<'static>, i32> {
    unsafe { current(arena, length) }?
        .runtime
        .parent_name()
        .ok_or(STATE)
}
