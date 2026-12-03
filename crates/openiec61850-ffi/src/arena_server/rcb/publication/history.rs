//! Original RCB due cause -> original BufTm values or immutable model -> retained BRCB history.
mod named;
use super::{ARGUMENT, RESOURCE, STATE, c_void, state};
use crate::{
    OpenIec61850ArenaBrcbHistoryRef, OpenIec61850ArenaServerRcbAssociation,
    OpenIec61850ArenaSnapshotMember,
    arena_server::{brcb_history, model, reports::outbox::snapshots},
};
pub use named::*;
use openiec61850_mms::{
    caller_ied::report::{CallerIedReportHeader, ReportClass},
    server::{CallerMmsReportRuntimeWork, CallerMmsSnapshotReportPlan},
};
/// One complete engineered dataset and explicit event time for original-runtime history capture.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbCapturePlan {
    /// Original immutable model region for GI/integrity projections.
    pub model: *mut c_void,
    /// Exact original model extent.
    pub model_length: usize,
    /// Live snapshot-report workspace supplying copied projection buffers and quotas.
    pub workspace: *mut c_void,
    /// Exact original workspace extent.
    pub workspace_length: usize,
    /// Complete ordered dataset projection descriptors; original RCB references override theirs.
    pub members: *const OpenIec61850ArenaSnapshotMember,
    /// Must equal the original RCB's configured dataset count.
    pub count: usize,
    /// Explicit original event time; never inferred from the monotonic polling clock.
    pub time: [u8; 6],
}
/// One commit-gated original cause captured in retained logical history.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBrcbCapture {
    /// 0 idle, 1 GI/integrity snapshot, 2 original copied BufTm event.
    pub kind: u32,
    /// 4 GI, 8 integrity, or union of original buffered reasons; zero when idle.
    pub reason: u32,
    /// Original newly retained logical EntryID; zero when idle.
    pub entry_id: [u8; 8],
}
/// Capture at most one due original BR event using the existing fair cause selection and
/// history encoder. Current-model GI/integrity is projected under one immutable model borrow;
/// BufTm captures its original copied values, without rereading current process values. Only
/// successful history admission consumes a cause/window/counter. No outbox, I/O, allocation
/// or per-member stack array is involved. Capture clock ownership remains explicit; automatic
/// disconnected device sampling and continuous dataset identity/provenance are not inferred.
/// Complete ordered coverage, original references and RCB metadata are required. Failed input/
/// projection/history admission preserves output, causes, windows, counter and old history;
/// scratch and valid original polling/fairness observations may change.
/// # Safety
/// Original exclusive live stable RCB/history/model/workspace regions, pairwise disjoint.
/// Readable member descriptors/spans and writable output outside every complete region and each
/// other. Original owner/generation and source authorization/quiescence remain caller-owned.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep every original model/history/workspace borrow in one scoped capture transaction"
)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_capture_history(
    rcb: *mut c_void,
    rcb_length: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    plan: OpenIec61850ArenaBrcbCapturePlan,
    out: *mut OpenIec61850ArenaBrcbCapture,
) -> i32 {
    unsafe { capture_selected(rcb, rcb_length, Some(owner), now, history, plan, out) }
}

/// Capture one local persistent BRCB cause without an MMS owner, using explicit legacy
/// engineered member descriptors. Requires `arena_server_rcb_set_buffering`; does not enable
/// delivery, claim a peer, allocate, poll I/O or install a source-proof stamp. Original copied
/// BufTm values survive disable/disconnect and are never reread from the current model.
/// All ordered coverage, region, clock, projection and history admission checks match
/// `arena_server_rcb_capture_history`. Refusal preserves output, causes and retained history.
/// For version-qualified source validation use `arena_server_rcb_capture_buffered_named_history`.
/// # Safety
/// Original exclusive live stable RCB/history/model/workspace regions, pairwise disjoint.
/// Readable complete member descriptors/spans and aligned writable output are external to all
/// regions and each other. Serialized trusted local calls without reentry. The application
/// preserves engineering/source authority; this entry point cannot establish named provenance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_capture_buffered_history(
    rcb: *mut c_void,
    rcb_length: usize,
    now: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    plan: OpenIec61850ArenaBrcbCapturePlan,
    out: *mut OpenIec61850ArenaBrcbCapture,
) -> i32 {
    unsafe { capture_selected(rcb, rcb_length, None, now, history, plan, out) }
}

#[allow(
    clippy::too_many_lines,
    reason = "All original owner loans end within this capture transaction"
)]
unsafe fn capture_selected(
    rcb: *mut c_void,
    rcb_length: usize,
    owner: Option<OpenIec61850ArenaServerRcbAssociation>,
    now: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    plan: OpenIec61850ArenaBrcbCapturePlan,
    out: *mut OpenIec61850ArenaBrcbCapture,
) -> i32 {
    let regions = [
        (rcb, rcb_length),
        (history.arena, history.length),
        (plan.model, plan.model_length),
        (plan.workspace, plan.workspace_length),
    ];
    if !snapshots::regions_valid(&regions)
        || !snapshots::array(&regions, out, 1)
        || !snapshots::array(&regions, plan.members, plan.count)
        || crate::ranges_overlap(
            out.cast(),
            core::mem::size_of::<OpenIec61850ArenaBrcbCapture>(),
            plan.members.cast(),
            plan.count
                .saturating_mul(core::mem::size_of::<OpenIec61850ArenaSnapshotMember>()),
        )
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(rcb, rcb_length) }) else {
        return STATE;
    };
    let Some(h) = (unsafe { brcb_history::state(history) }) else {
        return STATE;
    };
    if s.config.class_ != 2 || plan.count != s.config.members || plan.count == 0 {
        return ARGUMENT;
    }
    if owner.is_some_and(|owner| s.runtime.owner() != Some(owner.into())) {
        return STATE;
    }
    let input_regions = [
        (rcb, rcb_length),
        (history.arena, history.length),
        (plan.model, plan.model_length),
        (plan.workspace, plan.workspace_length),
        (
            out.cast(),
            core::mem::size_of::<OpenIec61850ArenaBrcbCapture>(),
        ),
    ];
    let result = unsafe {
        model::with_model(plan.model, plan.model_length, |model| {
            snapshots::with_log_members_configured(
                &input_regions,
                plan.workspace,
                plan.workspace_length,
                plan.members,
                plan.count,
                s,
                |s, members| {
                    for (i, member) in members.iter_mut().enumerate() {
                        if member.index != i {
                            return Err(ARGUMENT);
                        }
                        member.reference = s.runtime.changes().member_reference(i);
                    }
                    Ok(())
                },
                |s, members, projection, values| {
                    let header = CallerIedReportHeader {
                        report_id: s.binding.report_id,
                        class: ReportClass::Buffered,
                        options: s
                            .runtime
                            .clock()
                            .report_options()
                            .unwrap_or(s.binding.options)
                            .wire_bytes(),
                        sequence: Some(s.runtime.clock().sequence()),
                        timestamp: Some(&plan.time),
                        data_set: Some(s.binding.data_set),
                        buffer_overflow: Some(false),
                        entry_id: None,
                        configuration_revision: Some(s.binding.configuration_revision),
                        subsequence: None,
                        more_segments: false,
                        member_count: s.config.members,
                    };
                    let base = history.arena.cast::<u8>();
                    let inclusion = core::slice::from_raw_parts_mut(
                        base.add(h.inclusion_offset),
                        h.config.encoding.maximum_members.div_ceil(8),
                    );
                    let work = match owner {
                        Some(owner) => s.runtime.prepare_next(owner.into(), now),
                        None => s.runtime.prepare_buffered_history(now),
                    }
                    .map_err(|_| STATE)?;
                    let (kind, reason, entry_id) = match work {
                        CallerMmsReportRuntimeWork::Idle { .. } => {
                            return Ok(OpenIec61850ArenaBrcbCapture::default());
                        }
                        CallerMmsReportRuntimeWork::Buffered(turn) => {
                            let reason = turn.changes().reason_bits();
                            let id = turn
                                .capture_history_bounded(
                                    &mut h.runtime,
                                    header,
                                    &plan.time,
                                    inclusion,
                                )
                                .map_err(|_| RESOURCE)?;
                            (2, reason, id)
                        }
                        CallerMmsReportRuntimeWork::Snapshot(turn) => {
                            let reason = turn.reason();
                            let p = CallerMmsSnapshotReportPlan {
                                header,
                                members,
                                reason,
                                not_before: 0,
                                deadline: 0,
                            };
                            let id = turn
                                .capture_model_history(
                                    model,
                                    &mut h.runtime,
                                    p,
                                    &plan.time,
                                    projection,
                                    values,
                                    inclusion,
                                )
                                .map_err(|_| RESOURCE)?;
                            (1, reason, id)
                        }
                    };
                    Ok(OpenIec61850ArenaBrcbCapture {
                        kind,
                        reason: u32::from(reason),
                        entry_id,
                    })
                },
            )
        })
    };
    match result {
        Ok(Ok(Ok(value))) => {
            unsafe {
                out.write(value);
            }
            0
        }
        Err(e) | Ok(Err(e) | Ok(Err(e))) => e,
    }
}
