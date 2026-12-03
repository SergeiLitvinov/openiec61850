//! Scoped caller-memory RCB services for the original common IED router.
use super::{
    ARGUMENT, CallerMmsReportCommand, CallerRcbAttribute, CallerRcbReference,
    OpenIec61850ArenaServerRcbAssociation, OpenIec61850Bytes, RcbState, STATE, UrcbAttribute,
    WriteResult, c_void, limits, mem, openiec61850_arena_scl_report_check, ptr, read_state, slice,
    state,
};
use crate::{
    OpenIec61850ArenaBrcbHistoryRef, OpenIec61850ArenaServerIedPolicy,
    abi_support::boundary,
    abi_support::{region, separate},
};
use core::mem::MaybeUninit;
use openiec61850_mms::data::BorrowedData;
use openiec61850_mms::server::{
    CallerBrcbPrincipal, CallerMmsRcbAccessPolicy, CallerMmsRcbGroupCandidate,
    CallerMmsRcbGroupService, CallerMmsRcbGroupTarget, CallerMmsRcbGroupWorkspace,
    CallerMmsRcbService, CallerMmsRcbServiceContext, CallerMmsRcbServiceWorkspace, CallerNamedList,
};
pub(in crate::arena_server) mod publication;
mod workspace;
pub use publication::*;
use workspace::Frame;
pub use workspace::*;
/// Temporary installed original RCB and source checkpoint; no ownership transfers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedReportEndpoint {
    /// Original live RCB region.
    pub rcb: *mut c_void,
    /// Exact initialized RCB extent.
    pub rcb_length: usize,
    /// Original live source checkpoint from arena_scl_report_init.
    pub source: *const c_void,
    /// Exact initialized source checkpoint extent.
    pub source_length: usize,
    /// Bits 1 Read, 2 Write, 4 external configuration quiescence, 8 named Read, 16 named Write.
    /// Ordinary model permissions remain independently required. Unknown bits reject.
    pub permissions: u32,
    /// Optional original BRCB history; NULL/0 means absent, never synthesized.
    pub history: OpenIec61850ArenaBrcbHistoryRef,
    /// Stable authenticated principal for attached history; empty when history is absent.
    pub principal: OpenIec61850Bytes,
}
/// Temporary report table and independent queried scratch for a synchronous IED dispatch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedReports {
    /// Live arena_ied_reports_workspace region, distinct from ordinary IED workspace.
    pub workspace: *mut c_void,
    /// Exact initialized workspace extent.
    pub workspace_length: usize,
    /// Temporary immutable original endpoints; no pointer retained after return.
    pub endpoints: *const OpenIec61850ArenaIedReportEndpoint,
    /// Endpoints, 1..=configured maximum_reports.
    pub count: usize,
}
pub(in crate::arena_server) struct Permissions {
    flags: u32,
}
impl CallerMmsRcbAccessPolicy for Permissions {
    fn authorize_read_control(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbReference<'_>,
    ) -> bool {
        self.flags & 1 != 0
    }
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, write: bool, _: usize) -> bool {
        self.flags & if write { 2 } else { 1 } != 0
    }
    fn authorize_attribute(
        &mut self,
        c: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbAttribute,
        value: Option<BorrowedData<'_>>,
    ) -> bool {
        self.authorize_batch(c, value.is_some(), 1)
    }
    fn authorize_configuration(&mut self, _: CallerMmsRcbServiceContext) -> bool {
        self.flags & 4 != 0
    }
    fn authorize_named_list(
        &mut self,
        _: CallerMmsRcbServiceContext,
        write: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        self.flags & if write { 16 } else { 8 } != 0
    }
}
pub(in crate::arena_server) type Service =
    CallerMmsRcbService<'static, 'static, 'static, 'static, 'static, 'static, Permissions>;
pub(in crate::arena_server) type Group<'a> = CallerMmsRcbGroupService<'a, 'a, Service>;
type Range = (*const u8, usize);
/// Enumerate validated original regions without lending any mutable service owner.
pub(in crate::arena_server) unsafe fn visit_ied_regions(
    input: Option<OpenIec61850ArenaIedReports>,
    mut call: impl FnMut(Range) -> Result<(), i32>,
) -> Result<(), i32> {
    let Some(input) = input else {
        return Ok(());
    };
    call(region(input.workspace.cast::<u8>(), input.workspace_length).ok_or(ARGUMENT)?)?;
    call(region(input.endpoints, input.count).ok_or(ARGUMENT)?)?;
    for e in unsafe { slice::from_raw_parts(input.endpoints, input.count) } {
        for r in [
            region(e.rcb.cast::<u8>(), e.rcb_length),
            region(e.source.cast::<u8>(), e.source_length),
            region(e.history.arena.cast::<u8>(), e.history.length),
            region(e.principal.data, e.principal.length),
        ] {
            call(r.ok_or(ARGUMENT)?)?;
        }
    }
    Ok(())
}
/// Read-only overlap check after validate_ied_reports has admitted the descriptors.
pub(in crate::arena_server) unsafe fn ied_reports_overlap(
    input: Option<OpenIec61850ArenaIedReports>,
    r: Range,
) -> Result<bool, i32> {
    let Some(input) = input else {
        return Ok(false);
    };
    for other in [
        region(input.workspace.cast::<u8>(), input.workspace_length).ok_or(ARGUMENT)?,
        region(input.endpoints, input.count).ok_or(ARGUMENT)?,
    ] {
        if !crate::abi_support::separate(&[r, other]) {
            return Ok(true);
        }
    }
    for e in unsafe { slice::from_raw_parts(input.endpoints, input.count) } {
        for other in [
            region(e.rcb.cast::<u8>(), e.rcb_length).ok_or(ARGUMENT)?,
            region(e.source.cast::<u8>(), e.source_length).ok_or(ARGUMENT)?,
            region(e.history.arena.cast::<u8>(), e.history.length).ok_or(ARGUMENT)?,
            region(e.principal.data, e.principal.length).ok_or(ARGUMENT)?,
        ] {
            if !crate::abi_support::separate(&[r, other]) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
pub(in crate::arena_server) unsafe fn validate_ied_reports(
    input: Option<OpenIec61850ArenaIedReports>,
    model: *mut c_void,
    model_length: usize,
    outer: &[Range],
) -> Result<(), i32> {
    let Some(input) = input else {
        return Ok(());
    };
    if input.count == 0 || input.count > 64 || outer.len() > 8 {
        return Err(ARGUMENT);
    }
    let mut regions = [(ptr::null(), 0); 266];
    regions[..outer.len()].copy_from_slice(outer);
    let mut count = outer.len();
    for r in [
        region(input.workspace.cast::<u8>(), input.workspace_length).ok_or(ARGUMENT)?,
        region(input.endpoints, input.count).ok_or(ARGUMENT)?,
    ] {
        regions[count] = r;
        count += 1;
    }
    // Validate complete regions before forming any mutable service references.
    let endpoints = unsafe { slice::from_raw_parts(input.endpoints, input.count) };
    for e in endpoints {
        for r in [
            region(e.rcb.cast::<u8>(), e.rcb_length).ok_or(ARGUMENT)?,
            region(e.source.cast::<u8>(), e.source_length).ok_or(ARGUMENT)?,
            region(e.history.arena.cast::<u8>(), e.history.length).ok_or(ARGUMENT)?,
            region(e.principal.data, e.principal.length).ok_or(ARGUMENT)?,
        ] {
            regions[count] = r;
            count += 1;
        }
        if e.permissions & !31 != 0
            || e.history.arena.is_null() != (e.history.length == 0)
            || (e.history.length == 0 && e.principal.length != 0)
            || (e.history.length != 0 && !(1..=64).contains(&e.principal.length))
        {
            return Err(ARGUMENT);
        }
    }
    if !separate(&regions[..count]) {
        return Err(ARGUMENT);
    }
    let w = unsafe { workspace::read(input.workspace, input.workspace_length) }?;
    if input.count > w.config.maximum_reports {
        return Err(super::super::OPENIEC61850_STATUS_RESOURCE_LIMIT);
    }
    for (index, e) in endpoints.iter().enumerate() {
        let status = unsafe {
            openiec61850_arena_scl_report_check(
                e.source,
                e.source_length,
                e.rcb,
                e.rcb_length,
                model,
                model_length,
                ptr::null(),
            )
        };
        if status != 0 {
            return Err(status);
        }
        let s = unsafe { read_state(e.rcb, e.rcb_length) }.ok_or(STATE)?;
        for old in &endpoints[..index] {
            let other = unsafe { read_state(old.rcb, old.rcb_length) }.ok_or(STATE)?;
            if other.binding.reference == s.binding.reference {
                return Err(ARGUMENT);
            }
        }
        if e.history.length != 0 {
            if s.config.class_ != 2 {
                return Err(ARGUMENT);
            }
            unsafe { super::super::brcb_history::state(e.history) }.ok_or(STATE)?;
        }
    }
    Ok(())
}
/// All temporary references are retired by Frame, including on refused dispatch.
pub(in crate::arena_server) unsafe fn with_ied_reports<T>(
    input: Option<OpenIec61850ArenaIedReports>,
    association: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    call: impl FnOnce(&mut Group<'_>) -> Result<T, i32>,
) -> Result<T, i32> {
    let Some(input) = input else {
        return call(&mut CallerMmsRcbGroupService {
            endpoints: &mut [],
            workspace: CallerMmsRcbGroupWorkspace {
                targets: &mut [],
                commands: &mut [],
                candidates: &mut [],
                results: &mut [],
            },
        });
    };
    let w = unsafe { workspace::read(input.workspace, input.workspace_length) }?;
    let endpoints = unsafe { slice::from_raw_parts(input.endpoints, input.count) };
    let mut frame = Frame {
        state: w,
        initialized: 0,
    };
    let mut common = limits(
        unsafe { read_state(endpoints[0].rcb, endpoints[0].rcb_length) }
            .ok_or(STATE)?
            .config,
    );
    common.services.variables.max_items = common
        .services
        .variables
        .max_items
        .min(frame.state.config.maximum_members);
    for e in endpoints {
        let c = limits(
            unsafe { read_state(e.rcb, e.rcb_length) }
                .ok_or(STATE)?
                .config,
        );
        common.max_pdu_size = common.max_pdu_size.min(c.max_pdu_size);
        common.negative.max_pdu_size = common.max_pdu_size;
        common.services.variables.max_items = common
            .services
            .variables
            .max_items
            .min(c.services.variables.max_items);
        let a = &mut common.services.variables.data;
        let b = c.services.variables.data;
        a.max_encoded_size = a.max_encoded_size.min(b.max_encoded_size);
        a.max_value_octets = a.max_value_octets.min(b.max_value_octets);
        a.max_depth = a.max_depth.min(b.max_depth);
        a.max_values = a.max_values.min(b.max_values);
    }
    for (index, e) in endpoints.iter().enumerate() {
        // References are scoped to Frame despite the opaque storage's erased static lifetimes.
        let s: &'static mut RcbState = unsafe { state(e.rcb, e.rcb_length) }.ok_or(STATE)?;
        frame.state.policies[index] = Permissions {
            flags: e.permissions,
        };
        let policy: &'static mut Permissions =
            unsafe { &mut *frame.state.policies.as_mut_ptr().add(index) };
        let mut service = CallerMmsRcbService::new(
            &mut s.runtime,
            s.binding,
            CallerMmsRcbServiceContext {
                association: association.into(),
                now,
            },
            CallerMmsRcbServiceWorkspace {
                attributes: s.attributes,
                commands: s.commands,
                results: s.results,
            },
            policy,
            common,
        )
        .map_err(|_| STATE)?;
        if e.history.length != 0 {
            let h = unsafe { super::super::brcb_history::state(e.history) }.ok_or(STATE)?;
            let principal = CallerBrcbPrincipal::new(unsafe {
                slice::from_raw_parts(e.principal.data, e.principal.length)
            })
            .map_err(|_| ARGUMENT)?;
            service = service
                .with_brcb_history(&mut h.runtime, principal)
                .map_err(|_| STATE)?;
        }
        frame.state.services[index].write(service);
        frame.initialized += 1;
    }
    let services = unsafe {
        slice::from_raw_parts_mut(
            frame.state.services.as_mut_ptr().cast::<Service>(),
            frame.initialized,
        )
    };
    let mut group = CallerMmsRcbGroupService {
        endpoints: services,
        workspace: CallerMmsRcbGroupWorkspace {
            targets: frame.state.targets,
            commands: frame.state.commands,
            candidates: frame.state.candidates,
            results: frame.state.results,
        },
    };
    group.service_limits().map_err(|_| STATE)?;
    call(&mut group)
}
/// Common IED Read/Write/discovery with original CO/process/static lists and installed RCBs.
/// Each source checkpoint is checked against this model before dispatch. Per-RCB permissions
/// are independent of ordinary data/CO gates; optional history is explicit and original.
/// No heap, publication, timer or I/O is implied. Save successful responses before retrying.
/// # Safety
/// Original exclusive stable model/CO/IED/report workspaces and endpoint/checkpoint/history
/// regions, request/response/used/descriptor/principal spans are pairwise disjoint. All live
/// owners and temporary callbacks obey ied_handle's contract; no reentry or concurrent teardown.
/// Attached history and authenticated principal must belong to the original RCB's engineering;
/// source/model checkpoints do not independently attest history contents or authentication.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_handle_reports(
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    workspace: *mut c_void,
    workspace_length: usize,
    reports: OpenIec61850ArenaIedReports,
    policy: OpenIec61850ArenaServerIedPolicy,
    now: u64,
    request: OpenIec61850Bytes,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    unsafe {
        super::super::control_group::handle_ied_reports(
            model,
            model_length,
            controls,
            controls_length,
            workspace,
            workspace_length,
            policy,
            now,
            request,
            response,
            capacity,
            used,
            Some(reports),
            None,
        )
    }
}
