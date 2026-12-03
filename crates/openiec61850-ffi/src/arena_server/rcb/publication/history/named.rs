//! Actual retained-definition membership and version-qualified frozen history capture.
use super::{
    ARGUMENT, OpenIec61850ArenaBrcbCapture, OpenIec61850ArenaBrcbCapturePlan,
    OpenIec61850ArenaBrcbHistoryRef, OpenIec61850ArenaServerRcbAssociation, RESOURCE, STATE,
    brcb_history, c_void, model, snapshots, state,
};
use crate::OpenIec61850ArenaNamedListIdentity;
use openiec61850_mms::server::{
    CallerBrcbHistoryError, CallerMmsHistoryCaptureKind, CallerMmsNamedHistoryError,
    CallerMmsNamedHistoryWorkspace,
};
/// Capture one original BR cause using the current expected retained definition. Plan members
/// and count are ignored: the pinned definition supplies complete ordered names/AlternateAccess;
/// original RCB metadata/references remain authoritative. Requires explicitly versioned model.
/// Pending BufTm must carry the same model/definition/revision proof from named buffered staging;
/// legacy/stale/different-source windows refuse before clock/cause observation. Nonempty retained
/// history must have the same proof, preventing mixed records after same-name redefinition.
/// Refusal preserves output, model/history/window/counters; scratch/valid polling may change.
/// No allocator, I/O, callback, implicit purge/relabel or normative ConfRev inference occurs.
/// # Safety
/// Original exclusive stable disjoint RCB/history/model/snapshot-workspace regions, writable
/// aligned output outside every complete region; explicit trusted owner/generation. Keep source
/// namespace/model versions and engineering authority valid; serialize calls without reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_capture_named_history(
    rcb: *mut c_void,
    rcb_length: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    plan: OpenIec61850ArenaBrcbCapturePlan,
    identity: OpenIec61850ArenaNamedListIdentity,
    out: *mut OpenIec61850ArenaBrcbCapture,
) -> i32 {
    unsafe {
        capture_named(
            rcb,
            rcb_length,
            Some(owner),
            now,
            history,
            plan,
            identity,
            out,
            false,
        )
    }
}
/// Capture one local persistent BRCB cause without an MMS owner. Requires local buffering,
/// an association-independent retained definition and the same complete original provenance
/// and admission checks as capture_named_history. Plan members/count are ignored. No local
/// source state, history output or delivery authority is inferred from a disconnected peer.
/// # Safety
/// Same original exclusive disjoint live regions and external aligned output as
/// openiec61850_arena_server_rcb_capture_named_history; trusted serialized local invocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_rcb_capture_buffered_named_history(
    rcb: *mut c_void,
    rcb_length: usize,
    now: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    plan: OpenIec61850ArenaBrcbCapturePlan,
    identity: OpenIec61850ArenaNamedListIdentity,
    out: *mut OpenIec61850ArenaBrcbCapture,
) -> i32 {
    unsafe {
        capture_named(
            rcb, rcb_length, None, now, history, plan, identity, out, false,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Shared native transaction keeps original independent regions explicit"
)]
unsafe fn capture_named(
    rcb: *mut c_void,
    rcb_length: usize,
    owner: Option<OpenIec61850ArenaServerRcbAssociation>,
    now: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    plan: OpenIec61850ArenaBrcbCapturePlan,
    identity: OpenIec61850ArenaNamedListIdentity,
    out: *mut OpenIec61850ArenaBrcbCapture,
    validate_only: bool,
) -> i32 {
    let regions = [
        (rcb, rcb_length),
        (history.arena, history.length),
        (plan.model, plan.model_length),
        (plan.workspace, plan.workspace_length),
    ];
    if !snapshots::regions_valid(&regions) || !snapshots::array(&regions, out, 1) {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(rcb, rcb_length) }) else {
        return STATE;
    };
    let Some(h) = (unsafe { brcb_history::state(history) }) else {
        return STATE;
    };
    if s.config.class_ != 2 {
        return ARGUMENT;
    }
    let result = unsafe {
        model::with_named_model(
            plan.model,
            plan.model_length,
            identity.into(),
            owner.map_or(0, |owner| owner.id),
            |model, dataset| {
                // All provenance/visibility/shape checks happen again in the common Rust capture
                // under this same immutable original registry/model scope.
                snapshots::with_named_log_members_configured(
                    plan.workspace,
                    plan.workspace_length,
                    dataset,
                    s,
                    |s, members| {
                        for (i, member) in members.iter_mut().enumerate() {
                            member.reference = s.runtime.changes().member_reference(i);
                        }
                        Ok(())
                    },
                    |s, members, projection, values| {
                        let inclusion = core::slice::from_raw_parts_mut(
                            history.arena.cast::<u8>().add(h.inclusion_offset),
                            h.config.encoding.maximum_members.div_ceil(8),
                        );
                        let workspace = CallerMmsNamedHistoryWorkspace {
                            members,
                            projection,
                            values,
                            inclusion,
                            time: plan.time,
                        };
                        let captured = if validate_only {
                            dataset
                                .validate_buffered_report_history(
                                    model, &s.runtime, &h.runtime, now, s.binding, members,
                                    projection,
                                )
                                .map(|()| openiec61850_mms::server::CallerMmsHistoryCapture {
                                    kind: CallerMmsHistoryCaptureKind::Idle,
                                    reason: 0,
                                    entry_id: [0; 8],
                                })
                        } else {
                            match owner {
                                Some(owner) => dataset.capture_report_history(
                                    model,
                                    &mut s.runtime,
                                    &mut h.runtime,
                                    owner.into(),
                                    now,
                                    s.binding,
                                    workspace,
                                ),
                                None => dataset.capture_buffered_report_history(
                                    model,
                                    &mut s.runtime,
                                    &mut h.runtime,
                                    now,
                                    s.binding,
                                    workspace,
                                ),
                            }
                        };
                        captured.map_err(|error| capture_status(&error))
                    },
                )
            },
        )
    };
    match result {
        Ok(Ok(Ok(value))) => {
            if !validate_only {
                unsafe {
                    out.write(capture_receipt(value));
                }
            }
            0
        }
        Err(e) | Ok(Err(e) | Ok(Err(e))) => e,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Original distinct owners remain explicit during read-only group preflight"
)]
pub(in crate::arena_server) unsafe fn validate_buffered_named_history(
    rcb: *mut c_void,
    rcb_length: usize,
    now: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    plan: OpenIec61850ArenaBrcbCapturePlan,
    identity: OpenIec61850ArenaNamedListIdentity,
) -> i32 {
    let mut scratch = OpenIec61850ArenaBrcbCapture::default();
    unsafe {
        capture_named(
            rcb,
            rcb_length,
            None,
            now,
            history,
            plan,
            identity,
            &raw mut scratch,
            true,
        )
    }
}

pub(in crate::arena_server) fn capture_status(error: &CallerMmsNamedHistoryError) -> i32 {
    match error {
        CallerMmsNamedHistoryError::Provenance(_)
        | CallerMmsNamedHistoryError::Runtime(_)
        | CallerMmsNamedHistoryError::History(CallerBrcbHistoryError::Provenance) => STATE,
        _ => RESOURCE,
    }
}
pub(in crate::arena_server) fn capture_receipt(
    value: openiec61850_mms::server::CallerMmsHistoryCapture,
) -> OpenIec61850ArenaBrcbCapture {
    OpenIec61850ArenaBrcbCapture {
        kind: match value.kind {
            CallerMmsHistoryCaptureKind::Idle => 0,
            CallerMmsHistoryCaptureKind::Snapshot => 1,
            CallerMmsHistoryCaptureKind::Buffered => 2,
        },
        reason: u32::from(value.reason),
        entry_id: value.entry_id,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Native preparation returns only original exclusive owners and packet staging"
)]
pub(in crate::arena_server) unsafe fn prepare_buffered_named_history<'turn>(
    rcb: *mut c_void,
    rcb_length: usize,
    now: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    plan: OpenIec61850ArenaBrcbCapturePlan,
    identity: OpenIec61850ArenaNamedListIdentity,
    packet: &mut [u8],
) -> Result<
    openiec61850_mms::server::CallerMmsPreparedBufferedHistory<
        'turn,
        'static,
        'static,
        'static,
        'static,
        'static,
        '_,
    >,
    i32,
> {
    let s = unsafe { state(rcb, rcb_length) }.ok_or(STATE)?;
    let h = unsafe { brcb_history::state(history) }.ok_or(STATE)?;
    if s.config.class_ != 2 {
        return Err(ARGUMENT);
    }
    let inclusion = unsafe {
        core::slice::from_raw_parts_mut(
            history.arena.cast::<u8>().add(h.inclusion_offset),
            h.config.encoding.maximum_members.div_ceil(8),
        )
    };
    let mut context = (Some(&mut s.runtime), s.binding);
    let result = unsafe {
        model::with_named_model(
            plan.model,
            plan.model_length,
            identity.into(),
            0,
            |model, dataset| {
                snapshots::with_named_log_members_configured(
                    plan.workspace,
                    plan.workspace_length,
                    dataset,
                    &mut context,
                    |context, members| {
                        let runtime = context
                            .0
                            .as_ref()
                            .expect("original runtime not moved before member configuration");
                        for (i, member) in members.iter_mut().enumerate() {
                            member.reference = runtime.changes().member_reference(i);
                        }
                        Ok(())
                    },
                    |context, members, projection, values| {
                        let runtime = context
                            .0
                            .take()
                            .expect("original exclusive runtime moved exactly once");
                        dataset
                            .prepare_buffered_report_history(
                                model,
                                runtime,
                                &mut h.runtime,
                                now,
                                context.1,
                                CallerMmsNamedHistoryWorkspace {
                                    members,
                                    projection,
                                    values,
                                    inclusion,
                                    time: plan.time,
                                },
                                packet,
                            )
                            .map_err(|error| capture_status(&error))
                    },
                )
            },
        )
    };
    match result {
        Ok(Ok(value)) => value,
        Err(error) | Ok(Err(error)) => Err(error),
    }
}
