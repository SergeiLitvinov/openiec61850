//! Fair local retained capture through the original publication cursor and qualified engine.
use super::{ARGUMENT, STATE, StateData, state};
use crate::{
    OpenIec61850ArenaBrcbCapture, OpenIec61850ArenaBrcbCapturePlan,
    OpenIec61850ArenaBrcbHistoryRef, OpenIec61850ArenaNamedListIdentity,
    arena_server::{model::schedule_regions::append, rcb, reports::outbox::snapshots},
};
use core::{ffi::c_void, mem, ptr, slice};
use openiec61850_mms::server::CallerMmsPublicationSource;

/// One persistent local BR source, with its original retained definition and history.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaBrcbCaptureTarget {
    /// Original BR runtime; local buffering must be active, remote RptEna may be false.
    pub rcb: *mut c_void,
    /// Exact initialized extent.
    pub rcb_length: usize,
    /// Distinct original retained destination history.
    pub history: OpenIec61850ArenaBrcbHistoryRef,
    /// Original model, reusable snapshot workspace and event time; members/count ignored.
    pub plan: OpenIec61850ArenaBrcbCapturePlan,
    /// Current expected association-independent retained definition.
    pub identity: OpenIec61850ArenaNamedListIdentity,
}

/// One bounded local capture attempt, not delivery or acknowledgement.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBrcbCaptureSchedule {
    /// 0 idle, 1 retained event, 2 selected source refused and yielded its turn.
    pub kind: u32,
    /// Original stable input position; zero for idle.
    pub index: usize,
    /// Selected capture refusal for kind=2; zero otherwise.
    pub status: i32,
    /// Original successful capture receipt; zero for idle/refusal.
    pub capture: OpenIec61850ArenaBrcbCapture,
}

fn regions(
    s: &mut StateData,
    targets: &[OpenIec61850ArenaBrcbCaptureTarget],
) -> Result<usize, i32> {
    let mut count = 2;
    for target in targets {
        // RCB/history owners are exclusive. Only exactly shared models and serial scratch
        // of the same kind are allowed. Cross-kind and partial aliases always refuse.
        for (region, kind) in [
            ((target.rcb, target.rcb_length), 1),
            ((target.history.arena, target.history.length), 1),
            ((target.plan.model, target.plan.model_length), 2),
            ((target.plan.workspace, target.plan.workspace_length), 3),
        ] {
            append(&mut s.regions, &mut s.kinds, &mut count, region, kind)?;
        }
    }
    Ok(count)
}

/// Capture at most one local BR event through the original fair publication scheduler.
/// All original regions, source definitions/model/window/history proofs and sample clocks
/// are preflighted before fairness changes. Exactly shared models and serial snapshot scratch
/// are permitted; repeated RCB/history owners refuse. Capacity/encoding admission is attempted
/// only for the selected source. Its refusal writes kind=2 with the returned status and yields
/// fairness, preserving original history/cause/window/counter. Other preflight errors preserve
/// output and fairness. Scheduler time commits only for success/idle. Keep positions stable.
/// Initialize/deinitialize the scheduler with the existing publication_scheduler APIs.
/// No allocation, worker, I/O, remote owner synthesis or per-member stack array is used.
/// # Safety
/// Original live stable exclusive scheduler/RCB/history regions, valid immutable model and
/// exclusively reusable snapshot regions, serialized without reentry or retained views. Models
/// and scratch may share exact same-kind regions; all other complete regions are disjoint.
/// Readable aligned targets and writable aligned output are outside every original region and
/// each other. Trusted local engineering/source mapping, time and authorization remain external.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_publication_scheduler_capture_brcb(
    arena: *mut c_void,
    length: usize,
    now: u64,
    targets: *const OpenIec61850ArenaBrcbCaptureTarget,
    count: usize,
    out: *mut OpenIec61850ArenaBrcbCaptureSchedule,
) -> i32 {
    let base = [
        (arena, length),
        (
            out.cast(),
            mem::size_of::<OpenIec61850ArenaBrcbCaptureSchedule>(),
        ),
    ];
    if count > 64
        || !snapshots::regions_valid(&base)
        || !snapshots::array(&base, targets, count)
        || !snapshots::array(&[(arena, length)], out, 1)
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if count > s.maximum {
        return ARGUMENT;
    }
    let targets = if count == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(targets, count) }
    };
    s.regions[..2].copy_from_slice(&base);
    let result = (|| {
        let used = regions(s, targets)?;
        if !snapshots::regions_valid(&s.regions[..used])
            || !snapshots::array(&s.regions[..used], targets.as_ptr(), count)
        {
            return Err(ARGUMENT);
        }
        for target in targets {
            let status = unsafe {
                rcb::validate_buffered_named_history(
                    target.rcb,
                    target.rcb_length,
                    now,
                    target.history,
                    target.plan,
                    target.identity,
                )
            };
            if status != 0 {
                return Err(status);
            }
        }
        let mut sources = [None; 64];
        for (index, target) in targets.iter().enumerate() {
            sources[index] = Some(CallerMmsPublicationSource::BufferedHistory(unsafe {
                rcb::read_runtime(target.rcb, target.rcb_length)
            }?));
        }
        let turn = s
            .scheduler
            .prepare_selection(now, sources[..count].iter().flatten().copied())
            .map_err(|_| STATE)?;
        sources.fill(None); // End original shared owner borrows before selected mutable capture.
        let mut result = OpenIec61850ArenaBrcbCaptureSchedule::default();
        if let Some(index) = turn.index() {
            let target = targets[index];
            let status = unsafe {
                rcb::openiec61850_arena_server_rcb_capture_buffered_named_history(
                    target.rcb,
                    target.rcb_length,
                    now,
                    target.history,
                    target.plan,
                    target.identity,
                    &raw mut result.capture,
                )
            };
            if status != 0 {
                result.kind = 2;
                result.index = index;
                result.status = status;
                return Ok(result);
            }
            if result.capture.kind != 0 {
                result.kind = 1;
                result.index = index;
            }
        }
        turn.commit();
        Ok(result)
    })();
    s.regions.fill((ptr::null_mut(), 0));
    s.kinds.fill(0);
    match result {
        Ok(result) => {
            let status = result.status;
            unsafe {
                out.write(result);
            }
            status
        }
        Err(status) => status,
    }
}
