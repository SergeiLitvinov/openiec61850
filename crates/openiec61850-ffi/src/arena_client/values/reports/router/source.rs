//! Optional original-RCB provenance for the same caller-owned router engine.
#[cfg(feature = "hosted")]
use super::super::stream::ManagedReportParts;
use super::super::stream::ReportSource;
#[cfg(feature = "hosted")]
use super::{ROUTER_MAGIC, mem, ptr, valid_byte_range};
use super::{RouterState, c_void, output, owner, state};
use crate::arena_client::ArenaState;

pub(super) fn source_output<T>(s: &RouterState, out: *mut T) -> bool {
    s.source
        .as_ref()
        .is_none_or(|source| output(source.client, source.length, out))
}
// SAFETY: the bound source allocation is kept live/exclusive until router deinit.
pub(super) unsafe fn source_current(s: &mut RouterState, client: &mut ArenaState) -> bool {
    if s.source_failed {
        return false;
    }
    let Some(source) = s.source else {
        return true;
    };
    if super::super::super::source_current(
        client,
        source.evidence.association_epoch,
        source.evidence.model_version,
        source.generation,
    ) {
        return true;
    }
    s.source_failed = true;
    false
}
// SAFETY: original-source lifetime/serialization contract, including revoked sources.
pub(super) unsafe fn retained_source_current(s: &mut RouterState) -> bool {
    if s.source_failed {
        return false;
    }
    let Some(source) = s.source else {
        return true;
    };
    let Some(client) = (unsafe { state(source.client, source.length) }) else {
        s.source_failed = true;
        return false;
    };
    unsafe { source_current(s, client) }
}
// SAFETY: freshly initialized disjoint router and original client allocations.
pub(in crate::arena_client) unsafe fn bind_router_source(
    arena: *mut c_void,
    length: usize,
    source: ReportSource,
) {
    let s = unsafe { owner(arena, length) }.expect("fresh initialized router");
    s.source = Some(source);
}
// SAFETY: live exclusive router pointer; copy metadata before calling an arena API.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) unsafe fn managed_queue_parts(
    arena: *mut c_void,
) -> Option<ManagedReportParts> {
    if arena.is_null()
        || !arena.addr().is_multiple_of(mem::align_of::<RouterState>())
        || !valid_byte_range(arena.cast(), mem::size_of::<RouterState>())
        || unsafe { arena.cast::<u64>().read() } != ROUTER_MAGIC
    {
        return None;
    }
    let length = unsafe { ptr::addr_of!((*arena.cast::<RouterState>()).length).read() };
    let s = unsafe { owner(arena, length) }?;
    let source = s.source?;
    if s.allocation_alignment == 0 {
        return None;
    }
    Some(ManagedReportParts {
        arena,
        length,
        alignment: s.allocation_alignment,
        client: source.client,
        client_length: source.length,
        epoch: source.evidence.association_epoch,
    })
}
// SAFETY: exact fresh allocation, after successful original-source router initialization.
#[cfg(feature = "hosted")]
pub(in crate::arena_client) unsafe fn mark_managed_queue(
    arena: *mut c_void,
    length: usize,
    alignment: usize,
) {
    let s = unsafe { owner(arena, length) }.expect("fresh original-source queue");
    s.allocation_alignment = alignment;
}
