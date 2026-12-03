//! Trusted local periodic LCB snapshot over the original model and journal.
use super::{journal, with_model};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE as STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaJournalBinding,
    OpenIec61850ArenaSnapshotMember,
    arena_server::{log_control, reports::outbox::snapshots},
};
use core::ffi::c_void;
use openiec61850_mms::server::CallerMmsLogSnapshot;
/// Full ordered dataset and fixed existing snapshot workspace for one LCB integrity poll.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaLogSnapshot {
    /// Original initialized snapshot-report workspace; no outbox is used.
    pub arena: *mut c_void,
    /// Exact initialized workspace extent.
    pub length: usize,
    /// Immutable external complete ordered dataset descriptors.
    pub members: *const OpenIec61850ArenaSnapshotMember,
    /// Exactly the original LCB member count.
    pub count: usize,
    /// Original journal and explicit record metadata. Read callbacks are not used.
    pub journal: OpenIec61850ArenaJournalBinding,
}
/// Poll one periodic full-dataset entry without synthetic Write, report, allocation or driver I/O.
/// Success writes zero for idle or one for a committed entry. Refusal preserves output, retained
/// history and original LCB time/deadline/counter; temporary workspace/private spare bytes may change.
/// This trusted local engineering API bypasses remote access policy and scope-owner authorization.
/// Bind authenticated process ownership outside this call; MMS LG attributes remain separate.
/// # Safety
/// All four complete owner/workspace regions are exclusive, live, stable and disjoint. Every
/// immutable descriptor/span and aligned writable output is external to all complete regions.
/// No concurrent access, reentry or application views retained during the synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_log_control_poll_snapshot(
    model: *mut c_void,
    model_length: usize,
    log: *mut c_void,
    log_length: usize,
    now: u64,
    snapshot: OpenIec61850ArenaLogSnapshot,
    out: *mut u32,
) -> i32 {
    let j = snapshot.journal;
    let regions = [
        (model, model_length),
        (log, log_length),
        (snapshot.arena, snapshot.length),
        (j.arena, j.length),
    ];
    if !snapshots::regions_valid(&regions) || !snapshots::array(&regions, out, 1) {
        return ARGUMENT;
    }
    let control = match unsafe { log_control::control(log, log_length) } {
        Ok(c) => c,
        Err(e) => return e,
    };
    let Some(store) = (unsafe { journal::state(j.arena, j.length) }) else {
        return STATE;
    };
    if !journal::valid_record(&regions, store.config, j.record) {
        return ARGUMENT;
    }
    let Some(prepared) = (unsafe { store.prepare(j.record, j.read) }) else {
        return ARGUMENT;
    };
    let Some(record) = prepared.record else {
        return ARGUMENT;
    };
    let result = unsafe {
        with_model(model, model_length, |model| {
            snapshots::with_log_members(
                &regions,
                snapshot.arena,
                snapshot.length,
                snapshot.members,
                snapshot.count,
                |members, projection, values| {
                    control
                        .poll_snapshot(
                            now,
                            model,
                            prepared.store,
                            CallerMmsLogSnapshot {
                                members,
                                projection,
                                values,
                                record,
                            },
                        )
                        .map_err(|_| RESOURCE)
                },
            )
        })
    };
    match result {
        Ok(Ok(Ok(committed))) => {
            unsafe {
                out.write(u32::from(committed));
            }
            0
        }
        Ok(Ok(Err(e)) | Err(e)) | Err(e) => e,
    }
}
