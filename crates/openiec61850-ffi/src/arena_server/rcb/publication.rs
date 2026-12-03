//! Original-owner native periodic/GI snapshots using the same fair Rust runtime.
mod history;
mod named;
use super::{ARGUMENT, OpenIec61850ArenaServerRcbAssociation, STATE, c_void, state};
use crate::{
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850ArenaReportOutboxBatch,
    OpenIec61850ArenaSnapshotPublication,
    arena_server::{model, reports::outbox::snapshots},
};
pub use history::*;
pub use named::*;
use openiec61850_mms::server::{
    CallerMmsReportRuntimeWork, CallerMmsSnapshotMember, CallerMmsSnapshotReportPlan,
};
fn configure(
    s: &mut super::RcbState,
    plan: &mut CallerMmsSnapshotReportPlan<'static>,
    members: &mut [CallerMmsSnapshotMember<'static>],
) -> Result<(), i32> {
    let h = &mut plan.header;
    h.report_id = s.binding.report_id;
    h.data_set = Some(s.binding.data_set);
    h.configuration_revision = Some(s.binding.configuration_revision);
    h.options = s
        .runtime
        .clock()
        .report_options()
        .unwrap_or(s.binding.options)
        .wire_bytes();
    h.member_count = s.config.members;
    h.class = s.runtime.clock().config().class;
    h.sequence = Some(s.runtime.clock().sequence());
    // Scalar native descriptors have no optional SubSqNum tag. Presence follows effective OptFlds.
    if h.options[1] & 0x40 == 0 {
        h.subsequence = None;
    }
    for member in members {
        if member.index >= s.config.members {
            return Err(ARGUMENT);
        }
        member.reference = s.runtime.changes().member_reference(member.index);
    }
    Ok(())
}
/// Validate complete engineered coverage and all global spans without consuming causes/time.
/// Only transient original snapshot workspace views are changed and cleared on return.
pub(in crate::arena_server) unsafe fn validate_sampling(
    regions: &[(*mut c_void, usize)],
    arena: *mut c_void,
    length: usize,
    now: u64,
    publication: OpenIec61850ArenaSnapshotPublication,
) -> Result<(), i32> {
    if !unsafe { snapshots::validate(regions, publication) } {
        return Err(ARGUMENT);
    }
    let s = unsafe { state(arena, length) }.ok_or(STATE)?;
    unsafe {
        snapshots::with_plans_context(regions, publication, now, s, configure, |s, plans, _| {
            if plans.is_empty() {
                return Err(ARGUMENT);
            }
            let mut expected = 0;
            for plan in plans {
                for member in plan.members {
                    if member.index != expected {
                        return Err(ARGUMENT);
                    }
                    expected += 1;
                }
            }
            if expected != s.config.members {
                return Err(ARGUMENT);
            }
            Ok(())
        })
    }??;
    Ok(())
}
/// Result of one original-owner sampling attempt; an idle turn admits no packets.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaServerRcbSample {
    /// 0 idle, 1 current-model logical snapshot, 2 original BufTm event committed.
    pub kind: u32,
    /// 4 GI/8 integrity for kind=1; union of copied change reasons for kind=2; zero for idle.
    pub reason: u32,
    /// Atomic local outbox receipt, not a remote ACK.
    pub batch: OpenIec61850ArenaReportOutboxBatch,
}
/// Admit at most one fair due BufTm/integrity/GI event for the exact original owner.
/// Uses copied RCB RptID/DatSet/ConfRev/member references, effective OptFlds and shared
/// sequence; caller headers provide timestamp/EntryID/overflow/segmentation and timing.
/// Complete ordered data-set coverage is mandatory; no guessed member-to-model binding.
/// For BufTm, member indices partition the complete data set into ranges; only copied dirty
/// values are emitted, without reading current model values. Empty dirty segments refuse.
/// Refusal retains cause/sequence/queue metadata/output; valid time/fairness may advance.
/// No driver I/O occurs. Caller gates later delivery to this same association/generation
/// and drains/discards its original queue before replacing engineering or destination.
/// # Safety
/// Serialized original exclusive stable pairwise-disjoint RCB/model/workspace/outbox regions.
/// Readable immutable plans/spans and writable aligned output outside all complete regions.
/// This trusted local operation bypasses remote Read policy; use engineered data-set members.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_sample(
    arena: *mut c_void,
    length: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    model_arena: *mut c_void,
    model_length: usize,
    publication: OpenIec61850ArenaSnapshotPublication,
    out: *mut OpenIec61850ArenaServerRcbSample,
) -> i32 {
    let regions = [
        (arena, length),
        (model_arena, model_length),
        (publication.arena, publication.length),
        (publication.outbox.arena, publication.outbox.length),
    ];
    if !snapshots::regions_valid(&regions)
        || !snapshots::array(&regions, out, 1)
        || !unsafe { snapshots::validate(&regions, publication) }
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if s.runtime.owner() != Some(owner.into()) {
        return STATE;
    }
    let result = unsafe {
        model::with_model(model_arena, model_length, |model| {
            snapshots::with_plans_context(
                &regions,
                publication,
                now,
                s,
                configure,
                |s, plans, buffers| sample(s, owner, now, model, plans, buffers),
            )
        })
    };
    let value = match result {
        Ok(Ok(Ok(value))) => value,
        Err(e) | Ok(Err(e) | Ok(Err(e))) => return e,
    };
    unsafe {
        out.write(value);
    }
    0
}

fn sample(
    s: &mut super::RcbState,
    owner: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    model: &openiec61850_mms::server::CallerMmsModel<'_, '_, '_, '_>,
    plans: &mut [CallerMmsSnapshotReportPlan<'static>],
    buffers: snapshots::SnapshotBuffers<'_>,
) -> Result<OpenIec61850ArenaServerRcbSample, i32> {
    match s
        .runtime
        .prepare_next(owner.into(), now)
        .map_err(|_| STATE)?
    {
        CallerMmsReportRuntimeWork::Idle { .. } => Ok(OpenIec61850ArenaServerRcbSample::default()),
        CallerMmsReportRuntimeWork::Buffered(turn) => {
            let reason = u32::from(turn.changes().reason_bits());
            for plan in plans.iter_mut() {
                plan.header = turn.header(plan.header);
            }
            let batch = turn
                .publish(buffers.bind_buffered(plans)?)
                .map_err(|_| RESOURCE)?;
            Ok(match batch {
                Some(batch) => OpenIec61850ArenaServerRcbSample {
                    kind: 2,
                    reason,
                    batch: snapshots::receipt(batch),
                },
                None => OpenIec61850ArenaServerRcbSample::default(),
            })
        }
        CallerMmsReportRuntimeWork::Snapshot(turn) => {
            let reason = turn.reason();
            for plan in plans.iter_mut() {
                plan.header = turn.header(plan.header);
                plan.reason = reason;
            }
            let batch = turn
                .publish_snapshot_reports(model, buffers.bind(plans))
                .map_err(|_| RESOURCE)?;
            Ok(OpenIec61850ArenaServerRcbSample {
                kind: 1,
                reason: u32::from(reason),
                batch: snapshots::receipt(batch),
            })
        }
    }
}
