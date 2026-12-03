//! Fixed reference table over independent source-bound queues on one original association.
use super::{
    OpenIec61850ArenaClientLayout, OpenIec61850ArenaReportInfo, OpenIec61850ArenaReportMember,
    OpenIec61850ArenaReportRouteEvent, RouterState, c_void, checkpoint, empty, mem,
    openiec61850_arena_report_router_expire_partials, openiec61850_arena_report_router_inspect,
    openiec61850_arena_report_router_partial_deadline, openiec61850_arena_report_router_release,
    openiec61850_arena_report_router_take, output, owner, ptr, ranges_overlap,
    retained_source_current, route_client, slice, state, valid_byte_range, valid_outputs,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE,
};
use openiec61850_mms::{
    caller_ied::report::report_routing_id, runner::MmsPhase,
    variable_access::information_report::InformationReportLimits,
};
const MAGIC: u64 = 0x6185_0a00_c11e_0005;
/// One stable initialized single-stream source-bound queue region; copied at attachment.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportQueueRef {
    /// Stable original single-stream queue region.
    pub arena: *mut c_void,
    /// Entire initialized region extent.
    pub length: usize,
}
const NONE: OpenIec61850ArenaReportQueueRef = OpenIec61850ArenaReportQueueRef {
    arena: ptr::null_mut(),
    length: 0,
};
/// Earliest valid timed partial. SIZE_MAX/zero denotes no outstanding deadline.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportGroupDeadline {
    /// Fixed slot, or SIZE_MAX if no timed partial exists.
    pub stream: usize,
    /// Original fixed whole-report deadline; zero when none exists.
    pub deadline_ms: u64,
}
#[repr(C)]
struct Group {
    magic: u64,
    length: usize,
    alignment: usize,
    client: *mut c_void,
    client_length: usize,
    epoch: u64,
    limits: InformationReportLimits,
    cursor: usize,
    queues: &'static mut [OpenIec61850ArenaReportQueueRef],
}
fn layout(count: usize) -> Option<(OpenIec61850ArenaClientLayout, usize)> {
    if !(1..=64).contains(&count) {
        return None;
    }
    let alignment =
        mem::align_of::<Group>().max(mem::align_of::<OpenIec61850ArenaReportQueueRef>());
    let offset = mem::size_of::<Group>().checked_add(alignment - 1)? / alignment * alignment;
    let bytes = offset
        .checked_add(count.checked_mul(mem::size_of::<OpenIec61850ArenaReportQueueRef>())?)?;
    Some((OpenIec61850ArenaClientLayout { bytes, alignment }, offset))
}
// SAFETY: original fixed private group and every attached original queue remain live/serialized.
unsafe fn group<'a>(arena: *mut c_void, length: usize) -> Option<&'a mut Group> {
    if arena.is_null()
        || !arena.addr().is_multiple_of(mem::align_of::<Group>())
        || length < mem::size_of::<Group>()
        || !valid_byte_range(arena.cast(), length)
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let g = unsafe { &mut *arena.cast::<Group>() };
    (g.length == length).then_some(g)
}
fn bank_ok(g: &Group, arena: *mut c_void, length: usize, bytes: *const u8, count: usize) -> bool {
    valid_byte_range(bytes, count)
        && !ranges_overlap(arena.cast(), length, bytes, count)
        && !ranges_overlap(g.client.cast(), g.client_length, bytes, count)
        && g.queues
            .iter()
            .filter(|q| !q.arena.is_null())
            .all(|q| !ranges_overlap(q.arena.cast(), q.length, bytes, count))
}
fn out<T>(g: &Group, arena: *mut c_void, length: usize, value: *mut T) -> bool {
    output(arena, length, value) && bank_ok(g, arena, length, value.cast(), mem::size_of::<T>())
}
fn usable(g: &Group) -> bool {
    // SAFETY: group attachment fences parent deinit until group deinit.
    unsafe { state(g.client, g.client_length) }
        .is_some_and(|c| c.terminal == 0 && c.runner.phase() == MmsPhase::Associated)
}
fn selected(g: &Group, index: usize) -> Result<OpenIec61850ArenaReportQueueRef, i32> {
    let q = *g.queues.get(index).ok_or(ARG)?;
    if q.arena.is_null() { Err(STATE) } else { Ok(q) }
}
// SAFETY: refs were validated as stable nonoverlapping initialized private queue banks.
unsafe fn shape(
    r: OpenIec61850ArenaReportQueueRef,
    client: *mut c_void,
    client_length: usize,
    epoch: u64,
    limits: InformationReportLimits,
) -> Result<(), i32> {
    let q = unsafe { owner(r.arena, r.length) }.ok_or(STATE)?;
    let source = q.source.ok_or(STATE)?;
    let queue = q.router.queue(0).ok_or(STATE)?;
    if q.router.streams() != 1
        || source.client != client
        || source.length != client_length
        || source.evidence.association_epoch != epoch
        || q.router.epoch() != epoch
        || queue.envelope_limits() != limits
    {
        return Err(ARG);
    }
    if q.references == usize::MAX {
        return Err(RESOURCE);
    }
    Ok(())
}
// SAFETY: attachment holds queue ownership; no borrow survives an original arena operation.
unsafe fn compatible(
    a: OpenIec61850ArenaReportQueueRef,
    b: OpenIec61850ArenaReportQueueRef,
) -> bool {
    if ranges_overlap(a.arena.cast(), a.length, b.arena.cast(), b.length) {
        return false;
    }
    let Some(a) = (unsafe { owner(a.arena, a.length) }) else {
        return false;
    };
    let Some(b) = (unsafe { owner(b.arena, b.length) }) else {
        return false;
    };
    a.router
        .queue(0)
        .zip(b.router.queue(0))
        .is_some_and(|(a, b)| a.binding().report_id != b.binding().report_id)
}
// SAFETY: nonempty copied table; all banks already checked disjoint from parent/group/input.
unsafe fn table_profile(
    refs: &[OpenIec61850ArenaReportQueueRef],
    client: *mut c_void,
    client_length: usize,
) -> Result<(u64, InformationReportLimits), i32> {
    let first = unsafe { owner(refs[0].arena, refs[0].length) }.ok_or(STATE)?;
    let Some(source) = first.source else {
        return Err(STATE);
    };
    let epoch = source.evidence.association_epoch;
    let Some(first) = first.router.queue(0) else {
        return Err(STATE);
    };
    let limits = first.envelope_limits();
    for (i, r) in refs.iter().enumerate() {
        unsafe { shape(*r, client, client_length, epoch, limits) }?;
        if refs[..i]
            .iter()
            .any(|previous| !unsafe { compatible(*previous, *r) })
        {
            return Err(ARG);
        }
    }
    Ok((epoch, limits))
}
/// Query fixed reference-table storage for 1..64 independent original-source queues.
/// # Safety
/// Writable aligned layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_layout(
    count: usize,
    value: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    if !output(ptr::null_mut(), 0, value) {
        return ARG;
    }
    let Some((l, _)) = layout(count) else {
        return ARG;
    };
    unsafe { value.write(l) };
    0
}
/// Borrow distinct ready queues on the same original client/epoch with equal envelope quotas.
/// Entire bindings are preflighted before counters change. No data transfer, allocation or I/O.
/// Group deinit releases references, never destroys queues or performs remote cleanup.
/// # Safety
/// Zeroed aligned stable group, live original client/queues and readable aligned input records
/// are all disjoint/private. Serialize all owners and retain source contexts until cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_report_group_init(
    client: *mut c_void,
    client_length: usize,
    now_ms: u64,
    arena: *mut c_void,
    length: usize,
    input: *const OpenIec61850ArenaReportQueueRef,
    count: usize,
) -> i32 {
    let Some((required, offset)) = layout(count) else {
        return ARG;
    };
    if arena.is_null()
        || length < required.bytes
        || !arena.addr().is_multiple_of(required.alignment)
        || !valid_byte_range(arena.cast(), length)
        || ranges_overlap(arena.cast(), length, client.cast(), client_length)
        || input.is_null()
        || !input.is_aligned()
        || !valid_byte_range(
            input.cast(),
            count * mem::size_of::<OpenIec61850ArenaReportQueueRef>(),
        )
    {
        return ARG;
    }
    if unsafe { arena.cast::<u64>().read() } != 0 {
        return STATE;
    }
    let input_bytes = count * mem::size_of::<OpenIec61850ArenaReportQueueRef>();
    if ranges_overlap(arena.cast(), length, input.cast(), input_bytes)
        || ranges_overlap(client.cast(), client_length, input.cast(), input_bytes)
    {
        return ARG;
    }
    let mut refs = [NONE; 64];
    refs[..count].copy_from_slice(unsafe { slice::from_raw_parts(input, count) });
    for r in &refs[..count] {
        if ranges_overlap(arena.cast(), length, r.arena.cast(), r.length)
            || ranges_overlap(client.cast(), client_length, r.arena.cast(), r.length)
            || ranges_overlap(r.arena.cast(), r.length, input.cast(), input_bytes)
        {
            return ARG;
        }
    }
    let (epoch, limits) = match unsafe { table_profile(&refs[..count], client, client_length) } {
        Ok(p) => p,
        Err(s) => return s,
    };
    let next = {
        let Some(c) = (unsafe { state(client, client_length) }) else {
            return STATE;
        };
        let Some(next) = c.managed_reports.checked_add(1) else {
            return RESOURCE;
        };
        if checkpoint(c, now_ms, 0) != 0 {
            return c.terminal;
        }
        if c.runner.phase() != MmsPhase::Associated {
            return STATE;
        }
        next
    };
    for r in &refs[..count] {
        let Some(q) = (unsafe { owner(r.arena, r.length) }) else {
            return STATE;
        };
        if !unsafe { retained_source_current(q) } {
            return STATE;
        }
    }
    for r in &refs[..count] {
        unsafe { (*r.arena.cast::<RouterState>()).references += 1 };
    }
    unsafe { (*client.cast::<crate::arena_client::ArenaState>()).managed_reports = next };
    let entries = unsafe {
        arena
            .byte_add(offset)
            .cast::<OpenIec61850ArenaReportQueueRef>()
    };
    unsafe {
        ptr::copy_nonoverlapping(refs.as_ptr(), entries, count);
        arena.cast::<Group>().write(Group {
            magic: MAGIC,
            length,
            alignment: 0,
            client,
            client_length,
            epoch,
            limits,
            cursor: 0,
            queues: slice::from_raw_parts_mut(entries, count),
        });
    }
    0
}
unsafe fn route(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    timing: Option<u64>,
    value: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    if !out(g, arena, length, value) {
        return ARG;
    }
    let selected = (|| {
        let c = unsafe { state(g.client, g.client_length) }.ok_or(STATE)?;
        if checkpoint(c, now_ms, 0) != 0 {
            return Err(c.terminal);
        }
        if c.runner.phase() != MmsPhase::Associated || !c.awaiting_data {
            return Err(STATE);
        }
        let pdu = c.runner.runner().received_payload().ok_or(STATE)?;
        let id = report_routing_id(pdu, g.limits).map_err(|_| STATE)?;
        for (index, r) in g
            .queues
            .iter()
            .enumerate()
            .filter(|(_, r)| !r.arena.is_null())
        {
            let q = unsafe { owner(r.arena, r.length) }.ok_or(STATE)?;
            if q.router
                .queue(0)
                .is_some_and(|q| q.binding().report_id == id)
            {
                return Ok(index);
            }
        }
        Err(STATE)
    })();
    let mut event = empty(g.epoch);
    let index = match selected {
        Ok(i) => i,
        Err(status) => {
            unsafe { value.write(event) };
            return status;
        }
    };
    let r = g.queues[index];
    let status = unsafe {
        route_client(
            g.client,
            g.client_length,
            now_ms,
            r.arena,
            r.length,
            g.epoch,
            &raw mut event,
            timing.map(|deadline| (now_ms, deadline)),
            true,
        )
    };
    event.stream = index;
    unsafe { value.write(event) };
    status
}
/// Route held original-client DATA by validated RptID, checking only the selected source.
/// Success consumes DATA once; unknown/malformed/full/revoked admission retains DATA/IDs.
/// Selected failure reports its group slot with delivery zero; unknown selection is SIZE_MAX.
/// # Safety
/// Original serialized group/parent/queues; aligned event outside all entire private regions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_route(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    value: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    unsafe { route(arena, length, now_ms, None, value) }
}
/// Route with the selected queue's original fixed whole-report deadline.
/// # Safety
/// Same original region, source, output and serialization requirements as group_route.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_route_with_deadline(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    value: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    unsafe { route(arena, length, now_ms, Some(deadline_ms), value) }
}
/// Select the next valid nonempty queue fairly, without popping or network I/O.
/// Revoked queues are skipped; stopped original associations refuse publication.
/// # Safety
/// Live serialized original owners; writable aligned output outside every private region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_next(
    arena: *mut c_void,
    length: usize,
    value: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    if !out(g, arena, length, value) {
        return ARG;
    }
    if !usable(g) {
        return STATE;
    }
    for offset in 0..g.queues.len() {
        let index = (g.cursor + offset) % g.queues.len();
        let r = g.queues[index];
        if r.arena.is_null() {
            continue;
        }
        let mut e = empty(g.epoch);
        let status =
            unsafe { openiec61850_arena_report_router_inspect(r.arena, r.length, 0, &raw mut e) };
        if status == STATE {
            continue;
        }
        if status != 0 {
            return status;
        }
        if e.delivery == 2 {
            e.stream = index;
            g.cursor = (index + 1) % g.queues.len();
            unsafe { value.write(e) };
            return 0;
        }
    }
    unsafe { value.write(empty(g.epoch)) };
    0
}
unsafe fn event(
    arena: *mut c_void,
    length: usize,
    index: usize,
    action: Option<u32>,
    value: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    if !out(g, arena, length, value) {
        return ARG;
    }
    let r = match selected(g, index) {
        Ok(r) => r,
        Err(s) => return s,
    };
    let mut e = empty(g.epoch);
    let status = if let Some(action) = action {
        unsafe {
            openiec61850_arena_report_router_release(r.arena, r.length, 0, action, &raw mut e)
        }
    } else {
        unsafe { openiec61850_arena_report_router_inspect(r.arena, r.length, 0, &raw mut e) }
    };
    if status == 0 {
        e.stream = index;
        unsafe { value.write(e) };
    }
    status
}
/// Inspect a selected original queue; a detached slot refuses unchanged.
/// # Safety
/// Serialized group/parent/queues and aligned writable output outside all private regions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_inspect(
    arena: *mut c_void,
    length: usize,
    index: usize,
    value: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    unsafe { event(arena, length, index, None, value) }
}
/// Pop oldest complete (action 0) or discard only partial tail (1); continuity is retained.
/// # Safety
/// Same bank/output/source/serialization requirements as group_inspect.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_release(
    arena: *mut c_void,
    length: usize,
    index: usize,
    action: u32,
    value: *mut OpenIec61850ArenaReportRouteEvent,
) -> i32 {
    unsafe { event(arena, length, index, Some(action), value) }
}
/// Copy the selected queue's oldest complete report without popping; short banks allow retry.
/// # Safety
/// All writable banks are aligned, mutually disjoint and outside group, parent and every queue.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_take(
    arena: *mut c_void,
    length: usize,
    index: usize,
    members: *mut OpenIec61850ArenaReportMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    value: *mut OpenIec61850ArenaReportInfo,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    if !valid_outputs(
        arena,
        length,
        members,
        member_capacity,
        bytes,
        byte_capacity,
        value,
    ) || !valid_outputs(
        g.client,
        g.client_length,
        members,
        member_capacity,
        bytes,
        byte_capacity,
        value,
    ) || g.queues.iter().filter(|r| !r.arena.is_null()).any(|r| {
        !valid_outputs(
            r.arena,
            r.length,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            value,
        )
    }) {
        return ARG;
    }
    let r = match selected(g, index) {
        Ok(r) => r,
        Err(s) => return s,
    };
    unsafe {
        openiec61850_arena_report_router_take(
            r.arena,
            r.length,
            0,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            value,
        )
    }
}
/// Find the earliest positive partial deadline among current attached sources; no timer runs.
/// # Safety
/// Serialized original owners and writable aligned output outside all private banks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_next_deadline(
    arena: *mut c_void,
    length: usize,
    value: *mut OpenIec61850ArenaReportGroupDeadline,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    if !out(g, arena, length, value) {
        return ARG;
    }
    if !usable(g) {
        return STATE;
    }
    let mut found = OpenIec61850ArenaReportGroupDeadline {
        stream: usize::MAX,
        deadline_ms: 0,
    };
    for (i, r) in g
        .queues
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.arena.is_null())
    {
        let mut deadline = 0;
        let status = unsafe {
            openiec61850_arena_report_router_partial_deadline(
                r.arena,
                r.length,
                0,
                &raw mut deadline,
            )
        };
        if status == STATE {
            continue;
        }
        if status != 0 {
            return status;
        }
        if deadline != 0 && (found.deadline_ms == 0 || deadline < found.deadline_ms) {
            found.stream = i;
            found.deadline_ms = deadline;
        }
    }
    unsafe { value.write(found) };
    0
}
/// Explicitly expire only one selected queue's timed partial; complete reports remain.
/// # Safety
/// Original serialized owners; writable aligned count outside all private banks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_expire_partial(
    arena: *mut c_void,
    length: usize,
    index: usize,
    now_ms: u64,
    value: *mut usize,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    if !out(g, arena, length, value) {
        return ARG;
    }
    let r = match selected(g, index) {
        Ok(r) => r,
        Err(s) => return s,
    };
    unsafe { openiec61850_arena_report_router_expire_partials(r.arena, r.length, now_ms, value) }
}
/// Detach a route without destroying/consuming its queue; slot indices never shift.
/// Works after source/transport loss. Reattach through replace. No I/O or remote cleanup.
/// # Safety
/// Exclusive group and all original queues/parent remain allocated and serialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_detach(
    arena: *mut c_void,
    length: usize,
    index: usize,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    let Some(r) = g.queues.get_mut(index) else {
        return ARG;
    };
    if r.arena.is_null() {
        return 0;
    }
    let Some(q) = (unsafe { owner(r.arena, r.length) }) else {
        return STATE;
    };
    if q.references == 0 {
        return STATE;
    }
    q.references -= 1;
    *r = NONE;
    0
}
/// Replace/reattach one route with another ready original-source queue. Existing queued data
/// stays in its original owner; other slots/cursor remain unchanged. No allocation or I/O.
/// # Safety
/// Stable serialized disjoint original regions and immutable source contexts through cleanup.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_replace(
    arena: *mut c_void,
    length: usize,
    index: usize,
    new: OpenIec61850ArenaReportQueueRef,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    let Some(old) = g.queues.get(index).copied() else {
        return ARG;
    };
    if ranges_overlap(arena.cast(), length, new.arena.cast(), new.length)
        || ranges_overlap(
            g.client.cast(),
            g.client_length,
            new.arena.cast(),
            new.length,
        )
    {
        return ARG;
    }
    if !(old.arena.is_null() || old.arena == new.arena && old.length == new.length)
        && ranges_overlap(old.arena.cast(), old.length, new.arena.cast(), new.length)
    {
        return ARG;
    }
    if let Err(status) = unsafe { shape(new, g.client, g.client_length, g.epoch, g.limits) } {
        return status;
    }
    for (i, r) in g
        .queues
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.arena.is_null())
    {
        if i != index && !unsafe { compatible(*r, new) } {
            return ARG;
        }
    }
    let Some(q) = (unsafe { owner(new.arena, new.length) }) else {
        return STATE;
    };
    if !usable(g) || !unsafe { retained_source_current(q) } {
        return STATE;
    }
    if old.arena == new.arena && old.length == new.length {
        return 0;
    }
    if !old.arena.is_null() {
        let Some(old) = (unsafe { owner(old.arena, old.length) }) else {
            return STATE;
        };
        if old.references == 0 {
            return STATE;
        }
        old.references -= 1;
    }
    q.references += 1;
    g.queues[index] = new;
    0
}
/// Release every queue reference and the parent-memory lease; does not consume queues or I/O.
/// Source/transport loss never prevents destruction. Caller storage is not freed/scrubbed.
/// # Safety
/// Live exclusive fixed original regions and no concurrent access; reclaim after success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_report_group_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    let Some(g) = (unsafe { group(arena, length) }) else {
        return STATE;
    };
    let Some(c) = (unsafe { state(g.client, g.client_length) }) else {
        return STATE;
    };
    if c.managed_reports == 0 {
        return STATE;
    }
    for r in g.queues.iter().filter(|r| !r.arena.is_null()) {
        if unsafe { owner(r.arena, r.length) }.is_none_or(|q| q.references == 0) {
            return STATE;
        }
    }
    for r in g.queues.iter().filter(|r| !r.arena.is_null()) {
        unsafe { (*r.arena.cast::<RouterState>()).references -= 1 };
    }
    c.managed_reports -= 1;
    g.magic = 0;
    unsafe { ptr::drop_in_place(arena.cast::<Group>()) };
    0
}
#[cfg(feature = "hosted")]
pub(in crate::arena_client) struct ManagedReportGroupParts {
    pub arena: *mut c_void,
    pub length: usize,
    pub alignment: usize,
}
// SAFETY: caller supplies an original live managed group; copy before invoking original APIs.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) unsafe fn managed_report_group_parts(
    arena: *mut c_void,
) -> Option<ManagedReportGroupParts> {
    if arena.is_null()
        || !arena.addr().is_multiple_of(mem::align_of::<Group>())
        || !valid_byte_range(arena.cast(), mem::size_of::<Group>())
        || unsafe { arena.cast::<u64>().read() } != MAGIC
    {
        return None;
    }
    let length = unsafe { ptr::addr_of!((*arena.cast::<Group>()).length).read() };
    let g = unsafe { group(arena, length) }?;
    if g.alignment == 0 {
        return None;
    }
    Some(ManagedReportGroupParts {
        arena,
        length,
        alignment: g.alignment,
    })
}
// SAFETY: exact newly allocated stable region after successful original group initialization.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) unsafe fn mark_managed_report_group(
    arena: *mut c_void,
    length: usize,
    alignment: usize,
) {
    let g = unsafe { group(arena, length) }.expect("fresh original report group");
    g.alignment = alignment;
}
