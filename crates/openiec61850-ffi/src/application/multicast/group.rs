//! Owned C group: real MMS clients move into the shared Rust group; C facades stay owned.
use super::stream::{
    OpenIec61850EthernetReceiver, OpenIec61850SclMulticastStreamConfig, Options, Port, options,
};
use super::{
    ARG, Diagnostic, OpenIec61850IedClient, OpenIec61850SclMulticastAdmission, ProjectionReason,
    ProjectionStage, STATE, boundary, copy_result, distinct, handle, output, scalar,
};
use crate::application::{
    OpenIec61850Bytes, OpenIec61850Cancellation, OpenIec61850ClientError, OpenIec61850Clock,
    OpenIec61850SclProjectionDiagnostic, runtime::ApplicationClock, transport::OwnedTransport,
};
use openiec61850_mms::{
    client::MmsClient,
    ied::IedClient,
    variable_access::{VariableAccessLimits, information_report::OwnedInformationReport},
};
use openiec61850_platform::{
    CancellationToken, MonotonicClock, OperationContext, SystemMonotonicClock,
};
use openiec61850_server::multicast::{
    SclMulticastConnectionId as ConnectionId, SclMulticastGroup as RustGroup,
    SclMulticastGroupLimits as RustLimits, SclMulticastStreamId as StreamId,
    SclMulticastStreamState,
};
use std::{ptr, sync::Arc};
mod lifecycle;
mod live;
mod query;
pub use lifecycle::*;
pub use live::*;
pub use query::*;
#[cfg(test)]
mod tests;
type Core = RustGroup<OwnedTransport, Port>;
struct Lease {
    key: ConnectionId,
    facade: Box<OpenIec61850IedClient>,
    tag: u64,
    failed: bool,
}
struct Route {
    key: StreamId,
    tag: u64,
    limits: openiec61850_mms::ied::scl_values::InputProjectionLimits,
}
/// Owns a shared receiver and transferred clients, including their original clock/token/result
/// facades. No caller client pointer is retained. Destroy drops remaining clients abruptly.
pub struct OpenIec61850SclMulticastGroup {
    core: Core,
    leases: Vec<Option<Lease>>,
    routes: Vec<Option<Route>>,
    clock: ApplicationClock,
    cancellation: Arc<CancellationToken>,
    diagnostic: Option<Diagnostic>,
    terminal: bool,
}
/// Owned opaque connection capability. Releasing/reusing a slot never revives an old key.
/// Destroying a key does not release the client; release explicitly before key destruction.
pub struct OpenIec61850SclMulticastConnectionKey {
    key: ConnectionId,
}
/// Owned opaque stream capability. Destroying it does not remove the installation/history.
pub struct OpenIec61850SclMulticastStreamKey {
    key: StreamId,
}
/// One retained undelivered generic MMS report transferred at connection release.
pub struct OpenIec61850SclMulticastPendingReport {
    report: OwnedInformationReport,
}
/// Shared C group quotas, equivalent to the Rust profile. Initialize with group_limits_default.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastGroupLimits {
    /// Owned clients,1..1024.
    pub maximum_connections: usize,
    /// Stream/history installations,1..1024.
    pub maximum_streams: usize,
    /// Shared receive buffer,64..65535 octets.
    pub maximum_frame: usize,
    /// Retained XML octets charged conservatively per installation.
    pub maximum_source_octets: usize,
    /// Retained canonical complete column schemas.
    pub maximum_schema_octets: usize,
    /// Retained DataSet directory-response octets.
    pub maximum_directory_octets: usize,
    /// Selected rows including invalidated history.
    pub maximum_inputs: usize,
}
impl From<RustLimits> for OpenIec61850SclMulticastGroupLimits {
    fn from(v: RustLimits) -> Self {
        Self {
            maximum_connections: v.maximum_connections,
            maximum_streams: v.maximum_streams,
            maximum_frame: v.maximum_frame,
            maximum_source_octets: v.maximum_source_octets,
            maximum_schema_octets: v.maximum_schema_octets,
            maximum_directory_octets: v.maximum_directory_octets,
            maximum_inputs: v.maximum_inputs,
        }
    }
}
impl From<OpenIec61850SclMulticastGroupLimits> for RustLimits {
    fn from(v: OpenIec61850SclMulticastGroupLimits) -> Self {
        Self {
            maximum_connections: v.maximum_connections,
            maximum_streams: v.maximum_streams,
            maximum_frame: v.maximum_frame,
            maximum_source_octets: v.maximum_source_octets,
            maximum_schema_octets: v.maximum_schema_octets,
            maximum_directory_octets: v.maximum_directory_octets,
            maximum_inputs: v.maximum_inputs,
        }
    }
}
impl OpenIec61850SclMulticastGroup {
    fn record(&mut self, diagnostic: Diagnostic) -> i32 {
        let status = match diagnostic.reason {
            ProjectionReason::Quota | ProjectionReason::Deadline => {
                crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
            }
            ProjectionReason::Cancelled => crate::OPENIEC61850_STATUS_CANCELLED,
            ProjectionReason::InvalidArgument => ARG,
            _ => STATE,
        };
        self.diagnostic = Some(diagnostic);
        status
    }
    fn lease(&self, key: &ConnectionId) -> Result<&Lease, i32> {
        self.leases
            .iter()
            .flatten()
            .find(|lease| &lease.key == key)
            .ok_or(ARG)
    }
    fn collect_failures(&mut self) {
        for lease in self.leases.iter_mut().flatten() {
            if let Ok(Some(error)) = self.core.take_connection_failure(&lease.key) {
                lease.failed = true;
                lease.facade.failure.record(error.into());
            }
        }
    }
}
/// Copy shared group defaults. No I/O; invalid output untouched.
/// # Safety
/// Writable aligned output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_limits_default(
    out: *mut OpenIec61850SclMulticastGroupLimits,
) -> i32 {
    boundary(|| {
        scalar::<u8, _>(ptr::null_mut(), out)?;
        unsafe {
            out.write(RustLimits::default().into());
        }
        Ok(())
    })
}
/// Create a bounded shared receive group. NULL clock callback selects a new system monotonic
/// frame clock; otherwise clock/context remain borrowed until destruction. Each transferred
/// client still uses its original own clock/token, never a converted/guessed common epoch.
/// Receiver/context remain application-owned and live until group destruction. No backend opens,
/// transmit, writes or control enable. Optional shared token controls the whole group turn.
/// Failure preserves output. This owned profile allocates; quotas are not heap reservations.
/// # Safety
/// Live bounded non-reentrant/non-unwinding callbacks/contexts; optional live token; writable
/// aligned out disjoint from token and all callback-owned storage. Serialize all group access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_create(
    receiver: OpenIec61850EthernetReceiver,
    limits: OpenIec61850SclMulticastGroupLimits,
    clock: OpenIec61850Clock,
    token: *const OpenIec61850Cancellation,
    out: *mut *mut OpenIec61850SclMulticastGroup,
) -> i32 {
    boundary(|| {
        scalar::<u8, _>(ptr::null_mut(), out)?;
        distinct(token.cast_mut(), out)?;
        if receiver.receive.is_none() {
            return Err(ARG);
        }
        let clock = if clock.now_ms.is_some() {
            ApplicationClock::external(clock)?
        } else {
            ApplicationClock::from(SystemMonotonicClock::new())
        };
        let cancellation = unsafe { crate::application::cancellation::shared(token)? };
        OperationContext::new(u64::MAX, &clock, cancellation.as_ref())
            .checkpoint()
            .map_err(|stop| match stop {
                openiec61850_platform::OperationStop::Cancelled => {
                    crate::OPENIEC61850_STATUS_CANCELLED
                }
                openiec61850_platform::OperationStop::DeadlineElapsed => {
                    crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
                }
            })?;
        let core =
            Core::with_limits(Port(receiver), limits.into(), clock.now_ms()).map_err(|_| ARG)?;
        let leases = (0..limits.maximum_connections).map(|_| None).collect();
        let routes = (0..limits.maximum_streams).map(|_| None).collect();
        unsafe {
            output(
                out,
                OpenIec61850SclMulticastGroup {
                    core,
                    leases,
                    routes,
                    clock,
                    cancellation,
                    diagnostic: None,
                    terminal: false,
                },
            )
        }
    })
}
/// Destroy group/remaining clients and release receive storage. No receiver close/destroy is
/// invoked; remaining MMS clients disconnect on drop. Release clients first for orderly close.
/// # Safety
/// Null or exclusive unique live group, never from any callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_destroy(
    group: *mut OpenIec61850SclMulticastGroup,
) {
    if !group.is_null() && group.is_aligned() {
        drop(unsafe { Box::from_raw(group) });
    }
}
/// Destroy only a connection key, not its group-owned client. Null permitted.
/// # Safety
/// Null or exclusive unreleased key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_connection_key_destroy(
    key: *mut OpenIec61850SclMulticastConnectionKey,
) {
    if !key.is_null() && key.is_aligned() {
        drop(unsafe { Box::from_raw(key) });
    }
}
/// Destroy only a stream key, not its installation/history. Null permitted.
/// # Safety
/// Null or exclusive unreleased key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_stream_key_destroy(
    key: *mut OpenIec61850SclMulticastStreamKey,
) {
    if !key.is_null() && key.is_aligned() {
        drop(unsafe { Box::from_raw(key) });
    }
}
