//! C delta state over the same Rust typed cache and original monitor decisions.
use super::{
    OpenIec61850Bytes, OpenIec61850ProjectedValues, OpenIec61850ReportMonitor,
    OpenIec61850SclReportInputs, Source, disjoint_output, prepare_report, publish,
};
use crate::application::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT, boundary, handle,
    output, typed_reports,
};
use openiec61850_mms::ied::scl_values::InputReportState;
#[cfg(test)]
mod tests;
/// Owned typed report cache for one explicitly admitted stream and association.
/// No transport/queue/GI request or automatic binding to a client. Reset both this state
/// and its report monitor on reconnect, rebinding, expiry or application-detected loss.
pub struct OpenIec61850SclReportState {
    state: InputReportState,
    last_slot: Option<std::sync::Arc<()>>,
}
/// Transfer an owned compiled report projection (manual or live-observed) into an empty
/// report-delta state without copying its schemas. After validated admission the input
/// handle is consumed and its pointer set to NULL; the new state requires a complete GI.
/// Invalid arguments/non-report source/identity preserve input and output. This does not
/// bind/authenticate a client, perform I/O or replace the required source/freshness admission.
/// # Safety
/// Initialized writable projection-holder and output, both aligned and mutually disjoint
/// from each other and the exclusive compiled allocation. Destroy the transferred state once;
/// never use the consumed projection's old address. No concurrent/reentrant access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_state_take_projection(
    projection: *mut *mut super::OpenIec61850SclValueProjection,
    out: *mut *mut OpenIec61850SclReportState,
) -> i32 {
    boundary(|| {
        if projection.is_null() || !projection.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let pointer = unsafe { projection.read() };
        unsafe { disjoint_output(pointer, out)? };
        if crate::ranges_overlap(
            projection.cast(),
            std::mem::size_of_val(&pointer),
            out.cast(),
            std::mem::size_of::<*mut OpenIec61850SclReportState>(),
        ) || crate::ranges_overlap(
            pointer.cast(),
            std::mem::size_of::<super::OpenIec61850SclValueProjection>(),
            projection.cast(),
            std::mem::size_of_val(&pointer),
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let prepared = unsafe { handle(pointer)? };
        let Source::Report { id, data_set, .. } = &prepared.source else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        if id.is_empty() || id.len() > 129 || data_set.is_empty() || data_set.len() > 129 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        // No callbacks/I/O between validation and ownership transfer. Clear the holder
        // before any fallible internal construction so a failure cannot leave a dangling pointer.
        let prepared = unsafe { *Box::from_raw(pointer) };
        unsafe {
            projection.write(std::ptr::null_mut());
        }
        let Source::Report {
            id,
            data_set,
            revision,
            class,
        } = prepared.source
        else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        let state = InputReportState::new(prepared.projection, &id, &data_set, revision, class)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            output(
                out,
                OpenIec61850SclReportState {
                    state,
                    last_slot: None,
                },
            )
        }
    })
}
/// Compile report identity/output schemas and create an empty typed state requiring GI.
/// Uses the same constructor/profile/bounds as report_value_projection_create; inputs are
/// copied, no source queries/I/O occur. Failure leaves output untouched.
/// # Safety
/// Exclusive live plan, readable initialized schemas/ID, aligned writable disjoint output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_state_create(
    plan: *mut OpenIec61850SclReportInputs,
    report_id: OpenIec61850Bytes,
    schemas: *const OpenIec61850Bytes,
    count: usize,
    out: *mut *mut OpenIec61850SclReportState,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(plan, out)? };
        let prepared = unsafe { prepare_report(plan, report_id, schemas, count)? };
        let Source::Report {
            id,
            data_set,
            revision,
            class,
        } = prepared.source
        else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        let state = InputReportState::new(prepared.projection, &id, &data_set, revision, class)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            output(
                out,
                OpenIec61850SclReportState {
                    state,
                    last_slot: None,
                },
            )
        }
    })
}
/// Apply the current assembled report without consuming its monitor slot. Resynchronization
/// comes from the original monitor/session update, not a caller-supplied Boolean. The Rust
/// cache validates metadata/continuity and every candidate column before copying any tree.
/// Missing/recovery-required report or any rejected update invalidates state freshness.
/// Consume the monitor slot after success; replaying an update is not an acknowledgement.
/// Obtain a full GI after loss/failure; no automatic request is issued here.
/// # Safety
/// Two distinct exclusive live handles from the same admitted association/stream. Neither
/// may alias the other or be used concurrently/reentrantly. Monitor remains unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_state_apply(
    state: *mut OpenIec61850SclReportState,
    monitor: *mut OpenIec61850ReportMonitor,
) -> i32 {
    boundary(|| {
        if crate::ranges_overlap(
            state.cast(),
            std::mem::size_of::<OpenIec61850SclReportState>(),
            monitor.cast(),
            std::mem::size_of::<OpenIec61850ReportMonitor>(),
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let monitor = unsafe { handle(monitor)? };
        let state = unsafe { handle(state)? };
        let (report, resynchronized, slot) = match typed_reports::retained_update(monitor) {
            Ok(update) => update,
            Err(error) => {
                state.state.reset();
                return Err(error);
            }
        };
        if state
            .last_slot
            .as_ref()
            .is_some_and(|last| std::sync::Arc::ptr_eq(last, &slot))
        {
            state.state.reset();
            return Err(crate::application::OPENIEC61850_STATUS_INVALID_STATE);
        }
        state
            .state
            .apply_report(report, resynchronized)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        state.last_slot = Some(slot);
        Ok(())
    })
}
/// Copy 0 when GI is required or 1 when the full typed cache is fresh.
/// # Safety
/// Exclusive live state and aligned writable output disjoint from its owned allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_state_ready(
    state: *mut OpenIec61850SclReportState,
    out: *mut u8,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || crate::ranges_overlap(
                state.cast(),
                std::mem::size_of::<OpenIec61850SclReportState>(),
                out.cast(),
                1,
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let ready = u8::from(unsafe { handle(state)? }.state.is_ready());
        unsafe {
            out.write(ready);
        };
        Ok(())
    })
}
/// Publish detached selected values from a fresh full cache. Uses the existing typed result
/// get/copy/count/destroy API; output remains untouched on rejection. Result lifetime is
/// independent of subsequent updates/reset/destruction. Copy quotas apply before encoding.
/// # Safety
/// Exclusive live state and aligned writable output disjoint from all owned state storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_state_values(
    state: *mut OpenIec61850SclReportState,
    out: *mut *mut OpenIec61850ProjectedValues,
) -> i32 {
    boundary(|| {
        unsafe { disjoint_output(state, out)? };
        let selected = unsafe { handle(state)? }
            .state
            .project()
            .map_err(|_| crate::application::OPENIEC61850_STATUS_INVALID_STATE)?;
        publish(selected, out)
    })
}
/// Invalidate freshness and release retained values; the next accepted update must be full GI.
/// Also reset the original report monitor when replacing association or detecting data loss.
/// # Safety
/// Exclusive live state, no concurrent/reentrant access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_state_reset(
    state: *mut OpenIec61850SclReportState,
) -> i32 {
    boundary(|| {
        let state = unsafe { handle(state)? };
        state.state.reset();
        state.last_slot = None;
        Ok(())
    })
}
/// Destroy a typed report state. Detached selected results remain valid; NULL is harmless.
/// # Safety
/// NULL or exclusive unique live state, destroyed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_report_state_destroy(
    state: *mut OpenIec61850SclReportState,
) {
    if !state.is_null() && state.is_aligned() {
        unsafe {
            drop(Box::from_raw(state));
        }
    }
}
