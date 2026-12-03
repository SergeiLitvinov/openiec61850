//! Queried initialized enum scratch; scoped endpoints never survive a call.
use super::{
    ARGUMENT, CallerMmsRcbGroupCandidate, CallerMmsRcbGroupTarget, CallerMmsReportCommand,
    CallerRcbAttribute, MaybeUninit, Permissions, STATE, Service, UrcbAttribute, WriteResult,
    boundary, c_void, mem, ptr, region, slice,
};
use crate::OpenIec61850ArenaServerIedWorkspaceLayout;
use crate::arena_server::reports::outbox::Regions;
const MAGIC: u64 = 0x6185_0a00_1ed2_0001;
/// Independent limits for temporary original RCB services and expanded request members.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedReportsWorkspaceConfig {
    /// Installed report endpoints per call, 1..=64.
    pub maximum_reports: usize,
    /// Expanded request/control scratch, 1..=1024.
    pub maximum_members: usize,
}
#[repr(C)]
pub(super) struct Workspace {
    magic: u64,
    length: usize,
    pub(super) config: OpenIec61850ArenaIedReportsWorkspaceConfig,
    pub(super) services: &'static mut [MaybeUninit<Service>],
    pub(super) policies: &'static mut [Permissions],
    pub(super) targets: &'static mut [CallerMmsRcbGroupTarget],
    pub(super) commands: &'static mut [CallerMmsReportCommand],
    pub(super) candidates: &'static mut [Option<CallerMmsRcbGroupCandidate>],
    pub(super) results: &'static mut [WriteResult],
}
fn layout(
    config: OpenIec61850ArenaIedReportsWorkspaceConfig,
) -> Option<(OpenIec61850ArenaServerIedWorkspaceLayout, [usize; 6])> {
    if !(1..=64).contains(&config.maximum_reports) || !(1..=1024).contains(&config.maximum_members)
    {
        return None;
    }
    let mut r = Regions::new::<Workspace>();
    let offsets = [
        r.reserve::<MaybeUninit<Service>>(config.maximum_reports)?,
        r.reserve::<Permissions>(config.maximum_reports)?,
        r.reserve::<CallerMmsRcbGroupTarget>(config.maximum_members)?,
        r.reserve::<CallerMmsReportCommand>(config.maximum_members)?,
        r.reserve::<Option<CallerMmsRcbGroupCandidate>>(config.maximum_reports)?,
        r.reserve::<WriteResult>(config.maximum_members)?,
    ];
    let required = r.layout();
    Some((
        OpenIec61850ArenaServerIedWorkspaceLayout {
            bytes: required.bytes,
            alignment: required.alignment,
        },
        offsets,
    ))
}
pub(super) unsafe fn read<'a>(arena: *mut c_void, length: usize) -> Result<&'a mut Workspace, i32> {
    if length < mem::size_of::<Workspace>()
        || !arena.addr().is_multiple_of(mem::align_of::<Workspace>())
        || region(arena.cast::<u8>(), length).is_none()
    {
        return Err(ARGUMENT);
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let w = unsafe { &mut *arena.cast::<Workspace>() };
    if w.length != length {
        return Err(STATE);
    }
    Ok(w)
}
pub(super) struct Frame<'a> {
    pub(super) state: &'a mut Workspace,
    pub(super) initialized: usize,
}
impl Drop for Frame<'_> {
    fn drop(&mut self) {
        for slot in &mut self.state.services[..self.initialized] {
            unsafe {
                slot.assume_init_drop();
            }
            *slot = MaybeUninit::uninit();
        }
        for config in self.state.candidates.iter_mut() {
            *config = None;
        }
        for arena in self.state.policies.iter_mut() {
            arena.flags = 0;
        }
    }
}
/// Query independent report-routing scratch; endpoint regions are not included or retained.
/// # Safety
/// Aligned writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_ied_reports_workspace_layout(
    config: OpenIec61850ArenaIedReportsWorkspaceConfig,
    out: *mut OpenIec61850ArenaServerIedWorkspaceLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARGUMENT)?;
        let (required, _) = layout(config).ok_or(ARGUMENT)?;
        unsafe {
            out.write(required);
        }
        Ok(())
    })
}
/// Initialize original-service scratch. Only the first eight bytes must be zero.
/// No heap, source owner, callback or endpoint pointer is retained.
/// # Safety
/// Exclusive queried stable aligned writable region, serialized through deinit.
#[unsafe(no_mangle)]
#[allow(
    clippy::cast_ptr_alignment,
    reason = "Queried region and typed reserve offsets establish alignment"
)]
pub unsafe extern "C" fn openiec61850_arena_ied_reports_workspace_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaIedReportsWorkspaceConfig,
) -> i32 {
    boundary(|| {
        let (required, offsets) = layout(config).ok_or(ARGUMENT)?;
        if length < required.bytes
            || !arena.addr().is_multiple_of(required.alignment)
            || region(arena.cast::<u8>(), length).is_none()
        {
            return Err(ARGUMENT);
        }
        if unsafe { arena.cast::<u64>().read() } != 0 {
            return Err(STATE);
        }
        let base = arena.cast::<u8>();
        let services = unsafe { base.add(offsets[0]).cast::<MaybeUninit<Service>>() };
        let policies = unsafe { base.add(offsets[1]).cast::<Permissions>() };
        let targets = unsafe { base.add(offsets[2]).cast::<CallerMmsRcbGroupTarget>() };
        let commands = unsafe { base.add(offsets[3]).cast::<CallerMmsReportCommand>() };
        let candidates = unsafe {
            base.add(offsets[4])
                .cast::<Option<CallerMmsRcbGroupCandidate>>()
        };
        let results = unsafe { base.add(offsets[5]).cast::<WriteResult>() };
        for i in 0..config.maximum_reports {
            unsafe {
                services.add(i).write(MaybeUninit::uninit());
                policies.add(i).write(Permissions { flags: 0 });
                candidates.add(i).write(None);
            }
        }
        for i in 0..config.maximum_members {
            unsafe {
                targets.add(i).write(CallerMmsRcbGroupTarget {
                    endpoint: 0,
                    target: openiec61850_mms::server::CallerMmsRcbReadTarget::Attribute(
                        CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportId),
                    ),
                });
                commands.add(i).write(CallerMmsReportCommand::Enable(false));
                results.add(i).write(WriteResult::Success);
            }
        }
        unsafe {
            arena.cast::<Workspace>().write(Workspace {
                magic: MAGIC,
                length,
                config,
                services: slice::from_raw_parts_mut(services, config.maximum_reports),
                policies: slice::from_raw_parts_mut(policies, config.maximum_reports),
                targets: slice::from_raw_parts_mut(targets, config.maximum_members),
                commands: slice::from_raw_parts_mut(commands, config.maximum_members),
                candidates: slice::from_raw_parts_mut(candidates, config.maximum_reports),
                results: slice::from_raw_parts_mut(results, config.maximum_members),
            });
        }
        Ok(())
    })
}
/// Retire independent scratch; no endpoint or model is destroyed.
/// # Safety
/// Original exclusive live region exactly once; no call using this workspace in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_ied_reports_workspace_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        let w = unsafe { read(arena, length) }?;
        w.magic = 0;
        unsafe {
            ptr::drop_in_place(w);
        }
        Ok(())
    })
}
