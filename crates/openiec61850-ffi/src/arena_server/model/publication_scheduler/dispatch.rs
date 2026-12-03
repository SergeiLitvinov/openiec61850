//! Global preflight precedes common selection and existing original native publication.
use super::{
    ARGUMENT, OpenIec61850ArenaPublicationPollResult as ResultData,
    OpenIec61850ArenaPublicationTarget as Target, Region, STATE, StateData, state,
};
use crate::arena_server::{
    log_control,
    model::{self, journal, schedule_regions::append},
    rcb,
    reports::outbox::snapshots,
};
use core::{ffi::c_void, ptr, slice};
use openiec61850_mms::server::CallerMmsPublicationSource as Source;

fn regions(s: &mut StateData, targets: &[Target]) -> Result<usize, i32> {
    let mut count = 2;
    for target in targets {
        let (workspace, destination, kind) = match target.kind {
            1 => (
                (target.log.arena, target.log.length),
                (target.log.journal.arena, target.log.journal.length),
                3,
            ),
            2 => (
                (target.report.arena, target.report.length),
                (target.report.outbox.arena, target.report.outbox.length),
                4,
            ),
            _ => return Err(ARGUMENT),
        };
        append(
            &mut s.regions,
            &mut s.kinds,
            &mut count,
            (target.control, target.control_length),
            1,
        )?;
        append(&mut s.regions, &mut s.kinds, &mut count, workspace, 2)?;
        append(&mut s.regions, &mut s.kinds, &mut count, destination, kind)?;
    }
    Ok(count)
}
unsafe fn validate(regions: &[Region], now: u64, targets: &[Target]) -> Result<(), i32> {
    for target in targets {
        if target.kind == 1 {
            let input = target.log;
            let j = input.journal;
            let store = unsafe { journal::read_state(j.arena, j.length) }.ok_or(STATE)?;
            if j.record.present != 1 || !journal::valid_record(regions, store.config, j.record) {
                return Err(ARGUMENT);
            }
            unsafe {
                snapshots::with_log_members(
                    regions,
                    input.arena,
                    input.length,
                    input.members,
                    input.count,
                    |_, _, _| (),
                )
            }?;
        } else {
            unsafe {
                rcb::validate_sampling(
                    regions,
                    target.control,
                    target.control_length,
                    now,
                    target.report,
                )
            }?;
        }
    }
    Ok(())
}
unsafe fn source<'a>(target: Target) -> Result<Source<'a, 'static, 'static, 'static>, i32> {
    match target.kind {
        1 => Ok(Source::Log(unsafe {
            log_control::read_control(target.control, target.control_length)
        }?)),
        2 => Ok(Source::Report {
            association: target.owner.into(),
            runtime: unsafe { rcb::read_runtime(target.control, target.control_length) }?,
        }),
        _ => Err(ARGUMENT),
    }
}
unsafe fn publish(
    model: Region,
    now: u64,
    target: Target,
    index: usize,
) -> Result<ResultData, i32> {
    let mut result = ResultData {
        index,
        ..ResultData::default()
    };
    let status = if target.kind == 1 {
        let mut committed = 0;
        let status = unsafe {
            model::openiec61850_arena_log_control_poll_snapshot(
                model.0,
                model.1,
                target.control,
                target.control_length,
                now,
                target.log,
                &raw mut committed,
            )
        };
        result.kind = committed;
        status
    } else {
        let status = unsafe {
            rcb::openiec61850_arena_server_rcb_sample(
                target.control,
                target.control_length,
                target.owner,
                now,
                model.0,
                model.1,
                target.report,
                &raw mut result.report,
            )
        };
        result.kind = if result.report.kind == 0 { 0 } else { 2 };
        status
    };
    if status != 0 {
        return Err(status);
    }
    if result.kind == 0 {
        result.index = 0;
    }
    Ok(result)
}
/// Publish at most one original periodic LCB or RCB BufTm/integrity/GI turn in round-robin order.
/// All complete regions, global spans, inactive headers and RCB ordered dataset coverage are
/// validated before selection. Every original clock and RCB owner/generation is preflighted by
/// the common Rust scheduler. Selection yields fairness on a publication refusal; original
/// history, deadlines, counters, causes and queued packets remain commit-gated. Report preparation
/// may observe valid time as usual. Success writes idle or one original receipt; errors preserve
/// output. No allocation, driver I/O, synthetic Write or alternative publication engine.
/// This trusted local API requires engineered dataset/model bindings and process authorization.
/// Gate delivery of each queued receipt to the original input's report owner/generation.
/// # Safety
/// Live exclusive stable complete scheduler/model/control/workspace/journal/outbox regions.
/// Identical same-kind workspaces/journals/outboxes may be shared serially; controls are distinct.
/// All immutable arrays/spans and writable output are aligned and external to every full region.
/// Serialized calls, no concurrent application views or reentry. Keep positions stable while live;
/// quiesce and replace the scheduler before regrouping. Only the indicated kind's descriptor is read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_publication_scheduler_poll(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    now: u64,
    targets: *const super::OpenIec61850ArenaPublicationTarget,
    count: usize,
    out: *mut super::OpenIec61850ArenaPublicationPollResult,
) -> i32 {
    let base = [(arena, length), (model, model_length)];
    if !snapshots::regions_valid(&base) || !snapshots::array(&base, targets, count) {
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
        let regions = &s.regions[..used];
        if !snapshots::regions_valid(regions)
            || !snapshots::array(regions, targets.as_ptr(), count)
            || !snapshots::array(regions, out, 1)
        {
            return Err(ARGUMENT);
        }
        if (unsafe { model::model_state(model, model_length) }).is_none() {
            return Err(STATE);
        }
        unsafe { validate(regions, now, targets) }?;
        let mut sources = [None; 64];
        for (index, target) in targets.iter().enumerate() {
            sources[index] = Some(unsafe { source(*target) }?);
        }
        let turn = s
            .scheduler
            .prepare_selection(now, sources[..count].iter().flatten().copied())
            .map_err(|_| STATE)?;
        sources.fill(None); // End all shared original owner views before exclusive publication.
        let result = match turn.index() {
            Some(index) => unsafe { publish((model, model_length), now, targets[index], index) }?,
            None => ResultData::default(),
        };
        turn.commit();
        Ok(result)
    })();
    s.regions.fill((ptr::null_mut(), 0));
    s.kinds.fill(0);
    match result {
        Ok(value) => {
            unsafe {
                out.write(value);
            }
            0
        }
        Err(status) => status,
    }
}
