//! Whole-native-group validation before original sampling/history lifecycle commits.
use super::{ARGUMENT, STATE, c_void, ranges_overlap, slice, valid_byte_range};
use crate::arena_server::reports::outbox::snapshots;
use crate::{
    OpenIec61850ArenaBrcbHistoryRef, OpenIec61850ArenaServerRcbAssociation, OpenIec61850Bytes,
};
/// One original BR sampling/history pair. No pointer survives a synchronous lifecycle call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbLifecycleTarget {
    /// Original initialized BR sampling runtime.
    pub rcb: *mut c_void,
    /// Exact initialized RCB extent.
    pub rcb_length: usize,
    /// Its original retained history, distinct from every other participating owner.
    pub history: OpenIec61850ArenaBrcbHistoryRef,
}
impl OpenIec61850ArenaBrcbLifecycleTarget {
    fn regions(self) -> [(*mut c_void, usize); 2] {
        [
            (self.rcb, self.rcb_length),
            (self.history.arena, self.history.length),
        ]
    }
}
/// Atomically disconnect 0..=64 original BR sampling/history pairs for this exact association.
/// Complete-region/descriptor/principal checks and every original endpoint/clock/reservation
/// preflight precede all retained mutations. A late refusal preserves the whole group. Stale
/// generation callbacks observe no time. Histories, copied values, source proofs, EntryIDs and
/// stable-principal reservation deadlines retain their original lifecycle rules. No allocation,
/// callback, I/O, implicit purge, source migration or OS socket action occurs. Empty groups succeed.
/// # Safety
/// All original RCB/history regions are live, stable, exclusive, pairwise disjoint and correctly
/// paired by the caller. The aligned readable target array and nonempty 1..=64-byte principal are
/// outside every complete region and remain immutable through return. Association/generation and
/// principal are trusted local lifecycle context. No concurrent access, callback reentry or
/// retained native views; external transport shutdown/drain remains application-owned.
/// # Panics
/// Only if private exclusive preflight/commit invariants are contradicted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_history_group_disconnect(
    targets: *const OpenIec61850ArenaBrcbLifecycleTarget,
    count: usize,
    principal: OpenIec61850Bytes,
    association: OpenIec61850ArenaServerRcbAssociation,
    now_ms: u64,
) -> i32 {
    if count > 64
        || !snapshots::array(&[], targets, count)
        || !(1..=64).contains(&principal.length)
        || !valid_byte_range(principal.data, principal.length)
    {
        return ARGUMENT;
    }
    let targets_slice = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(targets, count) }
    };
    for (index, target) in targets_slice.iter().enumerate() {
        let regions = target.regions();
        if !snapshots::regions_valid(&regions)
            || !snapshots::array(&regions, targets, count)
            || regions.iter().any(|&(base, length)| {
                ranges_overlap(base.cast(), length, principal.data, principal.length)
            })
            || targets_slice[..index].iter().any(|other| {
                regions.iter().any(|&(base, length)| {
                    other.regions().iter().any(|&(prior, size)| {
                        ranges_overlap(base.cast(), length, prior.cast(), size)
                    })
                })
            })
        {
            return ARGUMENT;
        }
    }
    for target in targets_slice {
        let status = unsafe {
            super::dispatch::history_disconnect(
                target.rcb,
                target.rcb_length,
                target.history,
                principal,
                association,
                now_ms,
                false,
            )
        };
        if status != 0 {
            return if status == ARGUMENT { ARGUMENT } else { STATE };
        }
    }
    for target in targets_slice {
        // Every original owner is distinct and exclusively held. No external action can change
        // a later pair between validation and its original endpoint's infallible commit.
        let status = unsafe {
            super::dispatch::history_disconnect(
                target.rcb,
                target.rcb_length,
                target.history,
                principal,
                association,
                now_ms,
                true,
            )
        };
        assert_eq!(
            status, 0,
            "exclusive original lifecycle group was completely preflighted"
        );
    }
    0
}
