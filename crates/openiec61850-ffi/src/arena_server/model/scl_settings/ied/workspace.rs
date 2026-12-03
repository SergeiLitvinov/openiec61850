//! Queried native settings routing/snapshot storage; transient endpoint references are cleared.
use super::{ARG, Endpoint, STATE, activation, boundary, region};
use crate::arena_server::reports::outbox::Regions;
use core::{
    ffi::c_void,
    mem::{self, MaybeUninit},
    ptr, slice,
};
use openiec61850_mms::server::setting_group::{
    CallerMmsSettingEndpoint, CallerSettingCandidateActivation, CallerSettingTarget,
};
use openiec61850_mms::{server::CallerMmsWriteBuffer, variable_access::WriteResult};
const MAGIC: u64 = 0x6185_0a00_5e70_0001;
/// Explicit limits for the temporary settings table and complete MMS projections.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIedSettingsWorkspaceConfig {
    /// Original installed endpoints, 1..=64.
    pub maximum_endpoints: usize,
    /// Expanded request members, 1..=1024.
    pub maximum_members: usize,
    /// Bytes per complete staged Read/private Write/branch candidate, 3..=1048576.
    pub maximum_value_bytes: usize,
    /// Complete PDU bound, 256..=1048576, intersected with model/control/IED bounds.
    pub maximum_pdu: usize,
}
#[repr(C)]
pub(super) struct Workspace {
    magic: u64,
    length: usize,
    pub config: OpenIec61850ArenaIedSettingsWorkspaceConfig,
    pub endpoints: &'static mut [MaybeUninit<Endpoint>],
    pub references: &'static mut [MaybeUninit<&'static mut dyn CallerMmsSettingEndpoint>],
    pub handlers: &'static mut [MaybeUninit<activation::Handler>],
    pub strategies:
        &'static mut [MaybeUninit<CallerSettingCandidateActivation<'static, 'static>>],
    pub frames: &'static mut [MaybeUninit<activation::Frame>],
    pub owners: &'static mut [Option<usize>],
    pub targets: &'static mut [CallerSettingTarget],
    pub reads: &'static mut [CallerMmsWriteBuffer<'static>],
    pub candidates: &'static mut [CallerMmsWriteBuffer<'static>],
    pub results: &'static mut [WriteResult],
}
fn layout(
    config: OpenIec61850ArenaIedSettingsWorkspaceConfig,
) -> Option<(crate::OpenIec61850ArenaReportOutboxLayout, [usize; 11])> {
    if !(1..=64).contains(&config.maximum_endpoints)
        || !(1..=1024).contains(&config.maximum_members)
        || !(3..=1_048_576).contains(&config.maximum_value_bytes)
        || !(256..=1_048_576).contains(&config.maximum_pdu)
    {
        return None;
    }
    let mut regions = Regions::new::<Workspace>();
    let endpoints = config.maximum_endpoints;
    let members = config.maximum_members;
    let offsets = [
        regions.reserve::<MaybeUninit<Endpoint>>(endpoints)?,
        regions.reserve::<MaybeUninit<&mut dyn CallerMmsSettingEndpoint>>(endpoints)?,
        regions.reserve::<MaybeUninit<activation::Handler>>(endpoints)?,
        regions.reserve::<MaybeUninit<CallerSettingCandidateActivation<'static, 'static>>>(
            endpoints,
        )?,
        regions.reserve::<MaybeUninit<activation::Frame>>(endpoints)?,
        regions.reserve::<Option<usize>>(members)?,
        regions.reserve::<CallerSettingTarget>(members)?,
        regions.reserve::<CallerMmsWriteBuffer<'static>>(members)?,
        regions.reserve::<CallerMmsWriteBuffer<'static>>(members)?,
        regions.reserve::<WriteResult>(members)?,
        regions.reserve::<u8>(
            members
                .checked_mul(config.maximum_value_bytes)?
                .checked_mul(3)?,
        )?,
    ];
    let required = regions.layout();
    isize::try_from(required.bytes).ok()?;
    Some((required, offsets))
}
pub(super) unsafe fn read<'a>(arena: *mut c_void, length: usize) -> Result<&'a mut Workspace, i32> {
    if length < mem::size_of::<Workspace>()
        || !arena.addr().is_multiple_of(mem::align_of::<Workspace>())
        || region(arena.cast::<u8>(), length).is_none()
    {
        return Err(ARG);
    }
    if unsafe { arena.cast::<u64>().read() } != MAGIC {
        return Err(STATE);
    }
    let state = unsafe { &mut *arena.cast::<Workspace>() };
    if state.length != length {
        return Err(STATE);
    }
    Ok(state)
}
pub(super) struct Frame<'a> {
    pub state: &'a mut Workspace,
    pub initialized: usize,
}
impl Drop for Frame<'_> {
    fn drop(&mut self) {
        for i in 0..self.initialized {
            // End endpoint/strategy borrows before clearing their original arena candidate views.
            unsafe {
                self.state.endpoints[i].assume_init_drop();
            }
            self.state.endpoints[i] = MaybeUninit::zeroed();
            self.state.references[i] = MaybeUninit::zeroed();
            self.state.strategies[i] = MaybeUninit::zeroed();
            self.state.handlers[i] = MaybeUninit::zeroed();
            unsafe {
                self.state.frames[i].assume_init_drop();
            }
            self.state.frames[i] = MaybeUninit::zeroed();
        }
        self.state.owners.fill(None);
        self.state.targets.fill(CallerSettingTarget::Unknown);
    }
}
/// Query settings table/snapshot scratch without retaining any runtime or callback.
/// # Safety
/// Aligned writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_ied_settings_workspace_layout(
    config: OpenIec61850ArenaIedSettingsWorkspaceConfig,
    out: *mut crate::OpenIec61850ArenaReportOutboxLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARG)?;
        let (required, _) = layout(config).ok_or(ARG)?;
        unsafe {
            out.write(required);
        }
        Ok(())
    })
}
/// Initialize queried, fixed, aligned caller scratch. Only the first u64 prefix must be zero.
/// Poisoned inactive bytes are supported. No runtime, source or callback pointer is retained.
/// # Safety
/// Original exclusive writable queried region, fixed and serialized through retirement.
#[unsafe(no_mangle)]
#[allow(
    clippy::cast_ptr_alignment,
    clippy::too_many_lines,
    reason = "Typed reserve offsets prove alignment; initialize every enum before publishing the header"
)]
pub unsafe extern "C" fn openiec61850_arena_ied_settings_workspace_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaIedSettingsWorkspaceConfig,
) -> i32 {
    boundary(|| {
        let (required, offsets) = layout(config).ok_or(ARG)?;
        if length < required.bytes
            || !arena.addr().is_multiple_of(required.alignment)
            || region(arena.cast::<u8>(), length).is_none()
        {
            return Err(ARG);
        }
        if unsafe { arena.cast::<u64>().read() } != 0 {
            return Err(STATE);
        }
        let base = arena.cast::<u8>();
        let endpoints = unsafe { base.add(offsets[0]).cast::<MaybeUninit<Endpoint>>() };
        let references = unsafe {
            base.add(offsets[1])
                .cast::<MaybeUninit<&mut dyn CallerMmsSettingEndpoint>>()
        };
        let handlers = unsafe {
            base.add(offsets[2])
                .cast::<MaybeUninit<activation::Handler>>()
        };
        let strategies = unsafe {
            base.add(offsets[3])
                .cast::<MaybeUninit<CallerSettingCandidateActivation<'static, 'static>>>()
        };
        let frames = unsafe {
            base.add(offsets[4])
                .cast::<MaybeUninit<activation::Frame>>()
        };
        let owners = unsafe { base.add(offsets[5]).cast::<Option<usize>>() };
        let targets = unsafe { base.add(offsets[6]).cast::<CallerSettingTarget>() };
        let reads = unsafe { base.add(offsets[7]).cast::<CallerMmsWriteBuffer<'static>>() };
        let candidates = unsafe { base.add(offsets[8]).cast::<CallerMmsWriteBuffer<'static>>() };
        let results = unsafe { base.add(offsets[9]).cast::<WriteResult>() };
        for i in 0..config.maximum_endpoints {
            unsafe {
                endpoints.add(i).write(MaybeUninit::uninit());
                references.add(i).write(MaybeUninit::uninit());
                handlers.add(i).write(MaybeUninit::uninit());
                strategies.add(i).write(MaybeUninit::uninit());
                frames.add(i).write(MaybeUninit::uninit());
            }
        }
        for i in 0..config.maximum_members {
            unsafe {
                let bank = base.add(offsets[10] + i * 3 * config.maximum_value_bytes);
                let read_bytes = slice::from_raw_parts_mut(bank, config.maximum_value_bytes);
                let candidate_bytes = slice::from_raw_parts_mut(
                    bank.add(config.maximum_value_bytes),
                    config.maximum_value_bytes,
                );
                let branch = slice::from_raw_parts_mut(
                    bank.add(2 * config.maximum_value_bytes),
                    config.maximum_value_bytes,
                );
                reads.add(i).write(CallerMmsWriteBuffer::new(read_bytes));
                candidates
                    .add(i)
                    .write(CallerMmsWriteBuffer::with_branch_scratch(
                        candidate_bytes,
                        branch,
                    ));
                owners.add(i).write(None);
                targets.add(i).write(CallerSettingTarget::Unknown);
                results.add(i).write(WriteResult::Success);
            }
        }
        unsafe {
            arena.cast::<Workspace>().write(Workspace {
                magic: MAGIC,
                length,
                config,
                endpoints: slice::from_raw_parts_mut(endpoints, config.maximum_endpoints),
                references: slice::from_raw_parts_mut(references, config.maximum_endpoints),
                handlers: slice::from_raw_parts_mut(handlers, config.maximum_endpoints),
                strategies: slice::from_raw_parts_mut(strategies, config.maximum_endpoints),
                frames: slice::from_raw_parts_mut(frames, config.maximum_endpoints),
                owners: slice::from_raw_parts_mut(owners, config.maximum_members),
                targets: slice::from_raw_parts_mut(targets, config.maximum_members),
                reads: slice::from_raw_parts_mut(reads, config.maximum_members),
                candidates: slice::from_raw_parts_mut(candidates, config.maximum_members),
                results: slice::from_raw_parts_mut(results, config.maximum_members),
            });
        }
        Ok(())
    })
}
/// Retire only routing scratch; original SGCBs, model and caller bytes remain owned separately.
/// # Safety
/// Original live fixed region exactly once, serialized with no in-progress dispatch.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_ied_settings_workspace_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        let state = unsafe { read(arena, length)? };
        state.magic = 0;
        unsafe {
            ptr::drop_in_place(state);
        }
        Ok(())
    })
}
