//! Fixed caller memory for parked original RCB owners; no protocol or metadata cloning.
use super::{
    ArenaState, CallerRcbPhase, OpenIec61850ArenaRcbProgress, RcbSession, c_void, checkpoint,
    output, rcb_idle, session_current, state,
};
use crate::arena_client::OpenIec61850ArenaClientLayout;
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    ranges_overlap, valid_byte_range,
};
use core::{mem, ptr, slice};
const MAGIC: u64 = 0x6185_0a00_c11e_0004;

#[derive(Clone, Copy)]
pub(crate) struct RcbPoolRef {
    arena: *mut c_void,
    length: usize,
}
struct Slot {
    generation: u64,
    session: Option<RcbSession>,
}
#[repr(C)]
struct Pool {
    magic: u64,
    length: usize,
    count: usize,
    alignment: usize,
    client: *mut c_void,
    client_length: usize,
    slots: &'static mut [Slot],
}
fn layout(count: usize) -> Option<(OpenIec61850ArenaClientLayout, usize)> {
    if !(1..=64).contains(&count) {
        return None;
    }
    let alignment = mem::align_of::<Pool>().max(mem::align_of::<Slot>());
    let offset = mem::size_of::<Pool>().checked_add(alignment - 1)? / alignment * alignment;
    let bytes = offset.checked_add(count.checked_mul(mem::size_of::<Slot>())?)?;
    Some((OpenIec61850ArenaClientLayout { bytes, alignment }, offset))
}
// SAFETY: all original parent/pool regions are stable, private and externally serialized.
unsafe fn owner<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut Pool> {
    if arena.is_null()
        || !arena.addr().is_multiple_of(mem::align_of::<Pool>())
        || length < mem::size_of::<Pool>()
        || !valid_byte_range(arena.cast(), length)
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let p = unsafe { &mut *arena.cast::<Pool>() };
    (p.length == length && p.count == p.slots.len()).then_some(p)
}
fn out<T>(p: &Pool, arena: *mut c_void, length: usize, target: *mut T) -> bool {
    output(arena, length, target) && output(p.client, p.client_length, target)
}
fn attached(p: &Pool, arena: *mut c_void, length: usize) -> bool {
    let Some(client) = (unsafe { state(p.client, p.client_length) }) else {
        return false;
    };
    client
        .rcb_pool
        .is_some_and(|r| r.arena == arena && r.length == length)
}
pub(super) fn unique(client: &ArenaState, candidate: &RcbSession) -> bool {
    let Some(reference) = client.rcb_pool else {
        return true;
    };
    // SAFETY: attach/deinit fences retain this original bank until detach.
    let Some(p) = (unsafe { owner(reference.arena, reference.length) }) else {
        return false;
    };
    p.slots
        .iter()
        .filter_map(|slot| slot.session.as_ref())
        .all(|r| {
            r.report.text() != candidate.report.text()
                && !(r.class == candidate.class
                    && r.domain.text() == candidate.domain.text()
                    && r.node.text() == candidate.node.text()
                    && r.instance.text() == candidate.instance.text())
        })
}
pub(super) fn parked_source_current(
    client: &mut ArenaState,
    epoch: u64,
    model: u64,
    generation: u64,
) -> bool {
    let Some(reference) = client.rcb_pool else {
        return false;
    };
    // SAFETY: the original attached bank remains allocated/exclusive.
    let Some(p) = (unsafe { owner(reference.arena, reference.length) }) else {
        return false;
    };
    p.slots
        .iter_mut()
        .find(|slot| slot.generation == generation)
        .and_then(|slot| slot.session.as_mut())
        .is_some_and(|r| super::metadata::session_source_current(r, client.last_now, epoch, model))
}
/// Query storage for 1..64 parked RCB owners, in addition to the original active command slot.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_rcb_pool_layout(
    count: usize,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    if !output(ptr::null_mut(), 0, out) {
        return ARG;
    }
    let Some((layout, _)) = layout(count) else {
        return ARG;
    };
    unsafe { out.write(layout) };
    0
}
/// Initialize zeroed caller memory. No parent association, allocation or I/O is created.
/// # Safety
/// Zeroed aligned writable stable private region matching the queried layout, until deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_rcb_pool_init(
    arena: *mut c_void,
    length: usize,
    count: usize,
) -> i32 {
    let Some((required, offset)) = layout(count) else {
        return ARG;
    };
    if arena.is_null()
        || !arena.addr().is_multiple_of(required.alignment)
        || length < required.bytes
        || !valid_byte_range(arena.cast(), length)
    {
        return ARG;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let slots = unsafe { arena.byte_add(offset).cast::<Slot>() };
    for index in 0..count {
        unsafe {
            slots.add(index).write(Slot {
                generation: 0,
                session: None,
            });
        };
    }
    unsafe {
        arena.cast::<Pool>().write(Pool {
            magic: MAGIC,
            length,
            count,
            alignment: 0,
            client: ptr::null_mut(),
            client_length: 0,
            slots: slice::from_raw_parts_mut(slots, count),
        });
    };
    0
}
/// Attach a fixed empty bank to one original client. Parent deinit refuses until detach.
/// # Safety
/// Both entire initialized regions are disjoint/private/stable, serialized until detach.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_pool_attach(
    client: *mut c_void,
    client_length: usize,
    arena: *mut c_void,
    length: usize,
) -> i32 {
    if ranges_overlap(client.cast(), client_length, arena.cast(), length) {
        return ARG;
    }
    let Some(c) = (unsafe { state(client, client_length) }) else {
        return STATE;
    };
    let Some(p) = (unsafe { owner(arena, length) }) else {
        return STATE;
    };
    if c.rcb_pool.is_some()
        || c.terminal != 0
        || !p.client.is_null()
        || p.slots.iter().any(|s| s.session.is_some())
    {
        return STATE;
    }
    c.rcb_pool = Some(RcbPoolRef { arena, length });
    p.client = client;
    p.client_length = client_length;
    0
}
/// Move the active ready RCB into an empty slot without disabling it or changing its generation.
/// Only Active, no pending request and Ready metadata are admitted. No I/O occurs.
/// # Safety
/// Original attached client/bank and aligned output outside both regions; serialized owners.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_park(
    client: *mut c_void,
    length: usize,
    now_ms: u64,
    index: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some(c) = (unsafe { state(client, length) }) else {
        return STATE;
    };
    let Some(reference) = c.rcb_pool else {
        return STATE;
    };
    let Some(p) = (unsafe { owner(reference.arena, reference.length) }) else {
        return STATE;
    };
    if !self::out(p, reference.arena, reference.length, out) {
        return ARG;
    }
    let Some(slot) = p.slots.get_mut(index) else {
        return ARG;
    };
    if slot.session.is_some() || c.rcb_generation == 0 {
        return STATE;
    }
    if checkpoint(c, now_ms, 0) != 0 {
        return c.terminal;
    }
    let Some(r) = c.rcb.as_mut() else {
        return STATE;
    };
    if !session_current(r, now_ms)
        || r.lifecycle.phase() != CallerRcbPhase::Active
        || r.lifecycle.pending().is_some()
        || !r.metadata.as_ref().is_some_and(|m| {
            m.phase() == openiec61850_mms::caller_ied::rcb::CallerRcbMetadataPhase::Ready
                && m.pending().is_none()
        })
    {
        return STATE;
    }
    let progress = r.progress();
    slot.session = c.rcb.take();
    slot.generation = c.rcb_generation;
    c.rcb_generation = 0;
    unsafe { out.write(progress) };
    0
}
/// Move one parked original owner back into an idle command slot. No metadata requery,
/// request replay, allocation or I/O occurs; other parked sources/queues remain independent.
/// # Safety
/// Original attached owners; aligned output disjoint from both regions, external serialization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_activate(
    client: *mut c_void,
    length: usize,
    now_ms: u64,
    index: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some(c) = (unsafe { state(client, length) }) else {
        return STATE;
    };
    let Some(reference) = c.rcb_pool else {
        return STATE;
    };
    let Some(p) = (unsafe { owner(reference.arena, reference.length) }) else {
        return STATE;
    };
    if !self::out(p, reference.arena, reference.length, out) {
        return ARG;
    }
    let Some(slot) = p.slots.get_mut(index) else {
        return ARG;
    };
    if slot.session.is_none() || !rcb_idle(c) {
        return STATE;
    }
    if checkpoint(c, now_ms, 0) != 0 {
        return c.terminal;
    }
    let Some(mut r) = slot.session.take() else {
        return STATE;
    };
    session_current(&mut r, now_ms);
    let progress = r.progress();
    c.rcb = Some(r);
    c.rcb_generation = slot.generation;
    slot.generation = 0;
    unsafe { out.write(progress) };
    0
}
/// Swap one active/ready original owner with an occupied parked slot. This supports
/// switching when all parked slots are full, without an extra slot or metadata requery.
/// The selected owner may be failed: returned recovery then requires explicit cleanup.
/// Original generations, callbacks and queues follow their owners. No allocation or I/O.
/// # Safety
/// Original attached stable regions, external serialization and aligned output outside both.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_swap(
    client: *mut c_void,
    length: usize,
    now_ms: u64,
    index: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some(c) = (unsafe { state(client, length) }) else {
        return STATE;
    };
    let Some(reference) = c.rcb_pool else {
        return STATE;
    };
    let Some(p) = (unsafe { owner(reference.arena, reference.length) }) else {
        return STATE;
    };
    if !self::out(p, reference.arena, reference.length, out) {
        return ARG;
    }
    let Some(slot) = p.slots.get_mut(index) else {
        return ARG;
    };
    if slot.session.is_none() || slot.generation == 0 || c.rcb_generation == 0 {
        return STATE;
    }
    if checkpoint(c, now_ms, 0) != 0 {
        return c.terminal;
    }
    let Some(current) = c.rcb.as_mut() else {
        return STATE;
    };
    if !session_current(current, now_ms)
        || current.lifecycle.phase() != CallerRcbPhase::Active
        || current.lifecycle.pending().is_some()
        || !current.metadata.as_ref().is_some_and(|m| {
            m.phase() == openiec61850_mms::caller_ied::rcb::CallerRcbMetadataPhase::Ready
                && m.pending().is_none()
        })
    {
        return STATE;
    }
    mem::swap(&mut c.rcb, &mut slot.session);
    mem::swap(&mut c.rcb_generation, &mut slot.generation);
    let Some(selected) = c.rcb.as_mut() else {
        return STATE;
    };
    session_current(selected, now_ms);
    unsafe { out.write(selected.progress()) };
    0
}
/// Inspect retained source/recovery metadata of an occupied slot. Source failure is local
/// to that owner; progress alone does not establish a live remote subscription.
/// # Safety
/// Attached stable bank and original client; aligned writable output outside both regions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_rcb_pool_inspect(
    arena: *mut c_void,
    length: usize,
    index: usize,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some(p) = (unsafe { owner(arena, length) }) else {
        return STATE;
    };
    if !self::out(p, arena, length, out) {
        return ARG;
    }
    if !attached(p, arena, length) {
        return STATE;
    }
    let Some(slot) = p.slots.get_mut(index) else {
        return ARG;
    };
    let Some(r) = slot.session.as_mut() else {
        return STATE;
    };
    let Some(c) = (unsafe { state(p.client, p.client_length) }) else {
        return STATE;
    };
    session_current(r, c.last_now);
    unsafe { out.write(r.progress()) };
    0
}
/// Explicitly abandon one parked owner only with abandon=1. Returns its final uncertainty;
/// no remote disable/release, rollback, wire cancellation, replay or I/O occurs.
/// # Safety
/// Attached serialized owners and aligned writable output outside both entire regions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_rcb_pool_discard(
    arena: *mut c_void,
    length: usize,
    index: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaRcbProgress,
) -> i32 {
    let Some(p) = (unsafe { owner(arena, length) }) else {
        return STATE;
    };
    if abandon > 1 || !self::out(p, arena, length, out) {
        return ARG;
    }
    if !attached(p, arena, length) {
        return STATE;
    }
    let Some(slot) = p.slots.get_mut(index) else {
        return ARG;
    };
    let Some(r) = slot.session.as_mut() else {
        return STATE;
    };
    if abandon == 0 {
        unsafe { out.write(r.progress()) };
        return STATE;
    }
    if r.lifecycle.pending().is_some() || r.metadata.as_ref().is_some_and(|m| m.pending().is_some())
    {
        return STATE;
    }
    if r.failure == 0 {
        r.failure = 5;
    }
    r.lifecycle.fail();
    if let Some(m) = &mut r.metadata {
        m.fail();
    }
    unsafe { out.write(r.progress()) };
    slot.session = None;
    slot.generation = 0;
    0
}
/// Detach an empty bank. An active owner already moved back to the client stays there.
/// # Safety
/// Original attached disjoint regions, exclusive access; no parked owners may remain.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_rcb_pool_detach(
    client: *mut c_void,
    length: usize,
) -> i32 {
    let Some(c) = (unsafe { state(client, length) }) else {
        return STATE;
    };
    let Some(reference) = c.rcb_pool else {
        return STATE;
    };
    let Some(p) = (unsafe { owner(reference.arena, reference.length) }) else {
        return STATE;
    };
    if p.client != client
        || p.client_length != length
        || p.slots.iter().any(|s| s.session.is_some())
    {
        return STATE;
    }
    c.rcb_pool = None;
    p.client = ptr::null_mut();
    p.client_length = 0;
    0
}
/// Drop only an empty detached bank; application storage is not freed/scrubbed.
/// # Safety
/// Live exclusive original region; reclaim only after success, never mix memory owners.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_rcb_pool_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(p) = (unsafe { owner(arena, length) }) else {
        return STATE;
    };
    if !p.client.is_null() || p.slots.iter().any(|s| s.session.is_some()) {
        return STATE;
    }
    for slot in p.slots.iter_mut() {
        unsafe { ptr::drop_in_place(slot) };
    }
    p.magic = 0;
    unsafe { ptr::drop_in_place(arena.cast::<Pool>()) };
    0
}
/// Copied private owner metadata; never holds a Rust reference across an arena operation.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) struct ManagedRcbPoolParts {
    pub arena: *mut c_void,
    pub length: usize,
    pub alignment: usize,
    pub client: *mut c_void,
    pub client_length: usize,
}
// SAFETY: live managed pool handle, fixed original parent/bank until destruction.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) unsafe fn managed_rcb_pool_parts(
    arena: *mut c_void,
) -> Option<ManagedRcbPoolParts> {
    if arena.is_null()
        || !arena.addr().is_multiple_of(mem::align_of::<Pool>())
        || !valid_byte_range(arena.cast(), mem::size_of::<Pool>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let length = unsafe { ptr::addr_of!((*arena.cast::<Pool>()).length).read() };
    let p = unsafe { owner(arena, length) }?;
    if p.alignment == 0 || p.client.is_null() {
        return None;
    }
    Some(ManagedRcbPoolParts {
        arena,
        length,
        alignment: p.alignment,
        client: p.client,
        client_length: p.client_length,
    })
}
// SAFETY: exact fresh allocation after original init/attach; never called on application memory.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) unsafe fn mark_managed_rcb_pool(
    arena: *mut c_void,
    length: usize,
    alignment: usize,
) {
    let p = unsafe { owner(arena, length) }.expect("fresh original RCB bank");
    p.alignment = alignment;
}
