//! One C turn with original per-client clocks/tokens and common typed delivery.
use super::super::stream::{OpenIec61850SclMulticastDelivery, deliver, invoke};
use super::{
    ARG, Diagnostic, OpenIec61850Bytes, OpenIec61850Cancellation, OpenIec61850SclMulticastGroup,
    OperationContext, ProjectionReason, ProjectionStage, STATE, boundary, distinct, handle, scalar,
};
use openiec61850_mms::client::MmsClientError;
use openiec61850_platform::OperationStop;
use openiec61850_server::multicast::SclMulticastGroupError;
use std::ffi::c_void;
/// Group callback: tag belongs to a stream for kinds1/2/3 or connection for kind4. Tags are
/// copied correlation only; opaque keys are required for management. Row lifetime/acceptance is
/// identical to SclMulticastCallback. Return1 accepts, other values apply isolated backpressure.
/// Never retain/free/modify borrowed spans or reenter group/transferred-client handles.
pub type OpenIec61850SclMulticastGroupCallback = Option<
    unsafe extern "C" fn(
        *mut c_void,
        u64,
        OpenIec61850SclMulticastDelivery,
        *const OpenIec61850Bytes,
        usize,
    ) -> u8,
>;
type Callback = unsafe extern "C" fn(
    *mut c_void,
    u64,
    OpenIec61850SclMulticastDelivery,
    *const OpenIec61850Bytes,
    usize,
) -> u8;
struct Bridge {
    callback: Callback,
    context: *mut c_void,
    tag: u64,
}
unsafe extern "C" fn forward(
    context: *mut c_void,
    info: OpenIec61850SclMulticastDelivery,
    rows: *const OpenIec61850Bytes,
    count: usize,
) -> u8 {
    // SAFETY: synchronous shared encoder invocation; bridge lives across this call only.
    let bridge = unsafe { &*context.cast::<Bridge>() };
    unsafe { (bridge.callback)(bridge.context, bridge.tag, info, rows, count) }
}
/// Snapshot of one bounded turn. On error output is untouched; already accepted callbacks are
/// committed and never automatically replayed. Connection failures are isolated and queried
/// separately even when poll returns OK. No active/eligible source means no Ethernet read.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastGroupPoll {
    ///1 if one frame was consumed (possibly unmatched/refused).
    pub received: u8,
    /// Applicable streams after this turn.
    pub active_streams: usize,
    /// Newly invalidated installations, with history retained.
    pub newly_invalidated: usize,
    /// Connections retaining a refused report.
    pub paused_connections: usize,
}
/// Drive shared Rust group once: each applicable original client at most one idle MMS poll,
/// then at most one Ethernet receive. Every client uses its preserved original clock/token;
/// global frame clock/group cancellation are separate. Original per-client cancellation while
/// report-paused invalidates only its own connection and preserves the undelivered report.
/// No writes, enable, clock epoch conversion, inferred raw mapping, reconnect or replay.
/// Post-expiry gating prevents reads after last-source retirement or all-report backpressure.
/// Fatal receiver callback marks the C group terminal; release clients for explicit recovery.
/// # Safety
/// Exclusive live group; callback/clock/receiver/original client contexts alive, bounded,
/// serialized and non-unwinding. Aligned writable out disjoint from all owned/callback storage.
/// Never access aliases of consumed clients or reenter group/keys from callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_poll(
    group: *mut OpenIec61850SclMulticastGroup,
    timeout_ms: u32,
    callback: OpenIec61850SclMulticastGroupCallback,
    context: *mut c_void,
    out: *mut OpenIec61850SclMulticastGroupPoll,
) -> i32 {
    boundary(|| {
        scalar(group, out)?;
        let callback = callback.ok_or(ARG)?;
        if !(1..=60000).contains(&timeout_ms) {
            return Err(ARG);
        }
        let group = unsafe { handle(group)? };
        if group.terminal {
            return Err(STATE);
        }
        let end = crate::application::deadline(&group.clock, timeout_ms)?;
        let turn = OperationContext::new(end, &group.clock, group.cancellation.as_ref());
        let leases = &group.leases;
        let routes = &group.routes;
        let failure = std::cell::Cell::new(None);
        let result = group.core.poll_with_contexts(
            turn,
            |key| {
                let lease = leases
                    .iter()
                    .flatten()
                    .find(|lease| &lease.key == key)
                    .ok_or(MmsClientError::AlreadyFailed)?;
                let end = crate::application::deadline(&lease.facade.clock, timeout_ms)
                    .map_err(|_| MmsClientError::Stopped(OperationStop::DeadlineElapsed))?;
                Ok(OperationContext::new(
                    end,
                    &lease.facade.clock,
                    lease.facade.cancellation.as_ref(),
                ))
            },
            |key, batch| {
                let Some(route) = routes.iter().flatten().find(|route| &route.key == key) else {
                    failure.set(Some(STATE));
                    return false;
                };
                let mut bridge = Bridge {
                    callback,
                    context,
                    tag: route.tag,
                };
                let mut error = None;
                let accepted = deliver(
                    batch,
                    route.limits,
                    forward,
                    (&raw mut bridge).cast(),
                    &mut error,
                );
                if error.is_some() {
                    failure.set(error);
                }
                accepted
            },
            |key, report| {
                let Some(lease) = leases.iter().flatten().find(|lease| &lease.key == key) else {
                    failure.set(Some(STATE));
                    return false;
                };
                let mut bridge = Bridge {
                    callback,
                    context,
                    tag: lease.tag,
                };
                let bytes = report.encoded();
                invoke(
                    forward,
                    (&raw mut bridge).cast(),
                    OpenIec61850SclMulticastDelivery {
                        kind: 4,
                        ..Default::default()
                    },
                    &[OpenIec61850Bytes {
                        data: bytes.as_ptr(),
                        length: bytes.len(),
                    }],
                )
            },
        );
        group.collect_failures();
        let result = group.finish_turn(&result, failure.get())?;
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}
/// Replace the shared group-turn cancellation token; NULL installs a fresh token. Does not
/// reset failed original connections or change their separately preserved tokens.
/// # Safety
/// Exclusive live group; null/live disjoint token, no concurrent destruction/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_cancellation(
    group: *mut OpenIec61850SclMulticastGroup,
    token: *const OpenIec61850Cancellation,
) -> i32 {
    boundary(|| {
        distinct(group, token.cast_mut())?;
        let shared = unsafe { crate::application::cancellation::shared(token)? };
        unsafe { handle(group)? }.cancellation = shared;
        Ok(())
    })
}

impl OpenIec61850SclMulticastGroup {
    fn finish_turn(
        &mut self,
        result: &Result<
            openiec61850_server::multicast::SclMulticastGroupPoll,
            SclMulticastGroupError<std::io::Error>,
        >,
        failure: Option<i32>,
    ) -> Result<OpenIec61850SclMulticastGroupPoll, i32> {
        let result = match result {
            Ok(result) => result,
            Err(SclMulticastGroupError::Stopped(stop)) => {
                return Err(self.record(Diagnostic::new(
                    ProjectionStage::Admission,
                    match stop {
                        OperationStop::Cancelled => ProjectionReason::Cancelled,
                        OperationStop::DeadlineElapsed => ProjectionReason::Deadline,
                    },
                    "multicast group turn stopped",
                )));
            }
            Err(SclMulticastGroupError::Runtime(_)) => {
                return Err(self.record(Diagnostic::new(
                    ProjectionStage::Admission,
                    ProjectionReason::InvalidState,
                    "multicast frame runtime/clock failure",
                )));
            }
            Err(SclMulticastGroupError::Port(_)) => {
                self.terminal = true;
                self.diagnostic = Some(Diagnostic::new(
                    ProjectionStage::Admission,
                    ProjectionReason::Transport,
                    "multicast receiver failure",
                ));
                return Err(crate::OPENIEC61850_STATUS_OPERATION_FAILED);
            }
        };
        if let Some(status) = failure {
            self.diagnostic = Some(Diagnostic::new(
                ProjectionStage::Compile,
                ProjectionReason::InvalidState,
                "multicast callback route/output refusal",
            ));
            return Err(status);
        }

        Ok(OpenIec61850SclMulticastGroupPoll {
            received: u8::from(result.received),
            active_streams: result.active_streams,
            newly_invalidated: result.newly_invalidated,
            paused_connections: result.paused_connections,
        })
    }
}
