//! Independent copied Read/result storage for the native shared IED router.
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    abi_support::boundary, abi_support::region,
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::{
    server::{CallerMmsLcbGroupTarget, CallerMmsRcbGroupTarget, CallerMmsWriteBuffer},
    variable_access::WriteResult,
};
const MAGIC: u64 = 0x6185_0a00_1ed0_0001;
/// Independent request workspace capacities; no model, producer or callback is retained.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaServerIedWorkspaceConfig {
    /// Expanded request member capacity, 1..=1024.
    pub maximum_members: usize,
    /// Complete staged Data bytes per Read member, 3..=1048576; no truncation.
    pub maximum_value_bytes: usize,
    /// Complete singleton reply workspace and per-call PDU bound, 256..=1048576.
    pub maximum_pdu: usize,
}
/// Binary-specific stable caller region.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerIedWorkspaceLayout {
    /// Minimum extent.
    pub bytes: usize,
    /// Required base alignment.
    pub alignment: usize,
}
#[repr(C)]
pub(super) struct Workspace {
    magic: u64,
    pub(super) length: usize,
    pub(super) config: OpenIec61850ArenaServerIedWorkspaceConfig,
    pub(super) targets: &'static mut [Option<CallerMmsRcbGroupTarget>],
    pub(super) logs: &'static mut [Option<CallerMmsLcbGroupTarget>],
    pub(super) reads: &'static mut [CallerMmsWriteBuffer<'static>],
    pub(super) results: &'static mut [WriteResult],
    pub(super) reply: &'static mut [u8],
}
struct Layout {
    public: OpenIec61850ArenaServerIedWorkspaceLayout,
    targets: usize,
    logs: usize,
    reads: usize,
    results: usize,
    tail: usize,
}
fn layout(c: OpenIec61850ArenaServerIedWorkspaceConfig) -> Option<Layout> {
    if !(1..=1024).contains(&c.maximum_members)
        || !(3..=1_048_576).contains(&c.maximum_value_bytes)
        || !(256..=1_048_576).contains(&c.maximum_pdu)
    {
        return None;
    }
    let mut offset = mem::size_of::<Workspace>();
    let targets =
        super::reserve::<Option<CallerMmsRcbGroupTarget>>(&mut offset, c.maximum_members)?;
    let reads = super::reserve::<CallerMmsWriteBuffer<'static>>(&mut offset, c.maximum_members)?;
    let logs = super::reserve::<Option<CallerMmsLcbGroupTarget>>(&mut offset, c.maximum_members)?;
    let results = super::reserve::<WriteResult>(&mut offset, c.maximum_members)?;
    let tail = offset;
    offset = offset
        .checked_add(c.maximum_value_bytes.checked_mul(c.maximum_members)?)?
        .checked_add(c.maximum_pdu)?;
    isize::try_from(offset).ok()?;
    let alignment = mem::align_of::<Workspace>()
        .max(mem::align_of::<Option<CallerMmsRcbGroupTarget>>())
        .max(mem::align_of::<Option<CallerMmsLcbGroupTarget>>())
        .max(mem::align_of::<CallerMmsWriteBuffer<'static>>())
        .max(mem::align_of::<WriteResult>());
    Some(Layout {
        public: OpenIec61850ArenaServerIedWorkspaceLayout {
            bytes: offset,
            alignment,
        },
        targets,
        logs,
        reads,
        results,
        tail,
    })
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
    let s = unsafe { &mut *arena.cast::<Workspace>() };
    if s.length != length {
        return Err(STATE);
    }
    Ok(s)
}
/// Query independent IED scratch without allocation or retained source/model state.
/// # Safety
/// Aligned writable out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_workspace_layout(
    config: OpenIec61850ArenaServerIedWorkspaceConfig,
    out: *mut OpenIec61850ArenaServerIedWorkspaceLayout,
) -> i32 {
    boundary(|| {
        region(out, 1).ok_or(ARG)?;
        let l = layout(config).ok_or(ARG)?;
        unsafe { out.write(l.public) };
        Ok(())
    })
}
/// Initialize copied Read/result/reply scratch. Only the initial u64 prefix must be zero.
/// No callbacks, model changes, heap allocation or source pointer retention.
/// # Safety
/// Exclusive queried stable aligned writable region, serialized through deinit.
#[unsafe(no_mangle)]
#[allow(
    clippy::cast_ptr_alignment,
    reason = "Queried base alignment and typed reserve offsets prove internal casts"
)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_workspace_init(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerIedWorkspaceConfig,
) -> i32 {
    boundary(|| {
        let l = layout(config).ok_or(ARG)?;
        if length < l.public.bytes
            || !arena.addr().is_multiple_of(l.public.alignment)
            || region(arena.cast::<u8>(), length).is_none()
        {
            return Err(ARG);
        }
        if unsafe { arena.cast::<u64>().read() } != 0 {
            return Err(STATE);
        }
        let base = arena.cast::<u8>();
        let targets = unsafe {
            base.add(l.targets)
                .cast::<Option<CallerMmsRcbGroupTarget>>()
        };
        let reads = unsafe { base.add(l.reads).cast::<CallerMmsWriteBuffer<'static>>() };
        let logs = unsafe { base.add(l.logs).cast::<Option<CallerMmsLcbGroupTarget>>() };
        let results = unsafe { base.add(l.results).cast::<WriteResult>() };
        let mut tail =
            unsafe { slice::from_raw_parts_mut(base.add(l.tail), l.public.bytes - l.tail) };
        for index in 0..config.maximum_members {
            let bytes = super::take(&mut tail, config.maximum_value_bytes);
            unsafe {
                targets.add(index).write(None);
                logs.add(index).write(None);
                reads.add(index).write(CallerMmsWriteBuffer::new(bytes));
                results.add(index).write(WriteResult::Success);
            };
        }
        let reply = super::take(&mut tail, config.maximum_pdu);
        unsafe {
            arena.cast::<Workspace>().write(Workspace {
                magic: MAGIC,
                length,
                config,
                targets: slice::from_raw_parts_mut(targets, config.maximum_members),
                logs: slice::from_raw_parts_mut(logs, config.maximum_members),
                reads: slice::from_raw_parts_mut(reads, config.maximum_members),
                results: slice::from_raw_parts_mut(results, config.maximum_members),
                reply,
            });
        };
        Ok(())
    })
}
/// Retire this independent workspace. Does not scrub bytes or affect any model/control owner.
/// # Safety
/// Exclusive original live region exactly once, no synchronous dispatch in progress.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_ied_workspace_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        unsafe { read(arena, length)? };
        unsafe {
            (*arena.cast::<Workspace>()).magic = 0;
            ptr::drop_in_place(arena.cast::<Workspace>());
        };
        Ok(())
    })
}
