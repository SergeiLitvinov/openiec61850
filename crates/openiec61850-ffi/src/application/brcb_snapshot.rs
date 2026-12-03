//! Explicit bounded buffered GI snapshot.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, OpenIec61850ReportMonitor, boundary, deadline, handle, mem, output,
    ranges_overlap, text,
};
use openiec61850_mms::ied::{report_data::ReportClass, report_monitor::ReportMonitorConfig};
/// Local snapshot budgets, not standard limits.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850BrcbSnapshotLimits {
    /// Exact expected data-set size, 1..1024.
    pub members: usize,
    /// Segments per full report, 1..64.
    pub max_segments: usize,
    /// Retained encoded report bytes, 1..1 MiB.
    pub max_bytes: usize,
    /// Total explicit GI attempts, 1..32.
    pub max_recoveries: usize,
}
/// Queue explicit GI without I/O, operation=16, on the retained active BRCB session.
/// Subscription must provide managed(true) equivalent options and GI trigger. Matching
/// reports are captured, unrelated reports routed; early full GI is retained until ACK.
/// No reconnect/purge/replay. Invalid matching data may require bounded additional GI.
/// Completion restores session ownership and exposes only a complete detached snapshot.
/// Failure disconnects with uncertain remote state; buffered reservation may remain.
/// # Safety
/// Exclusive live client and readable exact data-set wire reference, copied before return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_brcb_snapshot(
    client: *mut OpenIec61850IedClient,
    dataset: OpenIec61850Bytes,
    limits: OpenIec61850BrcbSnapshotLimits,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let dataset = unsafe { text(dataset, 129)? };
        validate_limits(&dataset, limits)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        if client.report.is_none() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let session = client
            .brcb_session
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let config = ReportMonitorConfig {
            report_id: session.report_id().into(),
            data_set: dataset,
            class: ReportClass::Buffered,
            members: limits.members,
            max_segments: limits.max_segments,
            max_bytes: limits.max_bytes,
            max_recoveries: limits.max_recoveries,
        };
        let snapshot = session
            .begin_snapshot(&mut client.client, config, end)
            .map_err(|error| client.failure.record(error))?;
        client.brcb_session = None;
        super::polling::register(client, 16, snapshot.initial_invoke_id(), end);
        client.brcb_snapshot = Some(snapshot);
        Ok(())
    })
}
/// Restore a fresh acknowledged-resume session's continuity baseline without I/O.
/// previous must retain the last consumed complete buffered report; accepted subscription
/// EntryID must match it exactly. Reconcile peer ownership/configuration beforehand.
/// No blind continuity claim: gap/changed ConfRev/overflow will require GI. Wrong bounds,
/// identity or resume leaves session usable; an established monitor cannot be rewound.
/// # Safety
/// Exclusive live client and previous report handle, disjoint; readable dataset span.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_restore_brcb_report_baseline(
    client: *mut OpenIec61850IedClient,
    previous: *mut OpenIec61850ReportMonitor,
    dataset: OpenIec61850Bytes,
    limits: OpenIec61850BrcbSnapshotLimits,
) -> i32 {
    boundary(|| {
        let dataset = unsafe { text(dataset, 129)? };
        validate_limits(&dataset, limits)?;
        if ranges_overlap(
            client.cast(),
            mem::size_of::<OpenIec61850IedClient>(),
            previous.cast(),
            mem::size_of::<OpenIec61850ReportMonitor>(),
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let previous = unsafe { handle(previous)? };
        let report = super::typed_reports::retained_report(previous)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let session = client
            .brcb_session
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let config = ReportMonitorConfig {
            report_id: session.report_id().into(),
            data_set: dataset,
            class: ReportClass::Buffered,
            members: limits.members,
            max_segments: limits.max_segments,
            max_bytes: limits.max_bytes,
            max_recoveries: limits.max_recoveries,
        };
        session
            .restore_report_baseline(&mut client.client, config, report)
            .map_err(|error| client.failure.record(error))?;
        Ok(())
    })
}
fn validate_limits(dataset: &str, limits: OpenIec61850BrcbSnapshotLimits) -> Result<(), i32> {
    if dataset.is_empty()
        || !(1..=1024).contains(&limits.members)
        || !(1..=64).contains(&limits.max_segments)
        || !(1..=1024 * 1024).contains(&limits.max_bytes)
        || !(1..=32).contains(&limits.max_recoveries)
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
/// Queue a bounded next-report wait, operation=17, without I/O. Requires a successful
/// GI snapshot on this session first. Retains continuity across polling operations;
/// gap/overflow/invalid matching data triggers bounded GI under this original deadline.
/// Matching reports are captured; unrelated reports use the installed sink. Complete
/// returns session ownership and the existing take_brcb_snapshot detaches the report.
/// No automatic reconnect, purge or EntryID replay. Failure disconnects uncertain state.
/// # Safety
/// Exclusive live client and existing callback lifetimes; no simultaneous operation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_brcb_next_report(
    client: *mut OpenIec61850IedClient,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        if client.report.is_none() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let session = client
            .brcb_session
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let next = session
            .begin_next_report(&mut client.client, end)
            .map_err(|error| client.failure.record(error))?;
        client.brcb_session = None;
        super::polling::register(client, 17, next.initial_invoke_id(), end);
        client.brcb_snapshot = Some(next);
        Ok(())
    })
}
/// Detach the complete operation-16/17 report once, without I/O. Existing
/// report_monitor_metadata/member/consume/destroy APIs apply; views survive client
/// destruction until feed/reset/consume/destroy. Accepted polling begins clear untaken
/// snapshots. Pending/failed/already-taken calls leave out untouched.
/// # Safety
/// Live exclusive client and aligned writable out disjoint from the client allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_brcb_snapshot(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850ReportMonitor,
) -> i32 {
    unsafe { take_report(client, out, None) }
}
/// Detach the completed operation-16/17 report and explicit resynchronization flag once,
/// without I/O. resynchronized=1 means a full GI replaced the baseline,0 means a continuous
/// report. All output guards are checked before transfer; failures leave both outputs untouched.
/// Ownership/view lifetimes match take_brcb_snapshot and report_monitor_destroy.
/// # Safety
/// Exclusive live client, aligned writable out and writable resynchronized byte, all disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_take_brcb_report(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850ReportMonitor,
    resynchronized: *mut u8,
) -> i32 {
    unsafe { take_report(client, out, Some(resynchronized)) }
}
unsafe fn take_report(
    client: *mut OpenIec61850IedClient,
    out: *mut *mut OpenIec61850ReportMonitor,
    flag: Option<*mut u8>,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                mem::size_of::<*mut OpenIec61850ReportMonitor>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        if let Some(flag) = flag
            && (flag.is_null()
                || ranges_overlap(
                    flag.cast(),
                    1,
                    client.cast(),
                    mem::size_of::<OpenIec61850IedClient>(),
                )
                || ranges_overlap(
                    flag.cast(),
                    1,
                    out.cast(),
                    mem::size_of::<*mut OpenIec61850ReportMonitor>(),
                ))
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let snapshot = client
            .brcb_snapshot_result
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        if let Some(flag) = flag {
            unsafe { flag.write(u8::from(client.brcb_report_resynchronized)) };
        }
        unsafe { output(out, snapshot) }
    })
}
