//! Copied group diagnostics and historical metadata. Queries never drive network I/O.
use super::super::{OpenIec61850SclMulticastAdmissionInfo, info_for_client};
use super::{
    ARG, OpenIec61850ClientError, OpenIec61850SclMulticastConnectionKey,
    OpenIec61850SclMulticastGroup, OpenIec61850SclMulticastPendingReport,
    OpenIec61850SclMulticastStreamKey, OpenIec61850SclProjectionDiagnostic, STATE,
    SclMulticastStreamState, boundary, copy_result, distinct, handle, scalar,
};

/// Group-owned client/history counts, conservative retained protocol usage and raw counters.
/// Invalidated history stays charged until explicit removal. Counts are local, not freshness.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastGroupInfo {
    /// Registered owned clients, including failed clients awaiting release.
    pub connections: usize,
    /// Retained installations, including invalidated history.
    pub streams: usize,
    /// Currently applicable installations; zero after fatal receiver failure.
    pub active_streams: usize,
    /// Clients retaining a refused report.
    pub paused_connections: usize,
    /// Conservative XML octets charged per retained installation.
    pub source_octets: usize,
    /// Retained complete canonical column schemas.
    pub schema_octets: usize,
    /// Retained DataSet directory octets.
    pub directory_octets: usize,
    /// Retained selected ExtRef rows.
    pub inputs: usize,
    /// Raw frames consumed, including unmatched/refused frames.
    pub received: u64,
    /// Accepted raw GOOSE/SV deliveries; expiry has a separate counter.
    pub delivered: u64,
    /// Malformed/unsupported frames.
    pub malformed: u64,
    /// Rejected metadata/partition values.
    pub rejected: u64,
    /// Duplicate/out-of-order values.
    pub stale: u64,
    /// Refused runtime delivery callbacks.
    pub backpressure: u64,
    /// Accepted expiry callbacks.
    pub expired: u64,
    /// One after fatal receiver failure; clients remain releasable.
    pub terminal: u8,
}
/// Installed or historical stream metadata and counters. Raw decode counts are group-wide.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastGroupStreamInfo {
    /// Historical metadata plus current source/original registered association applicability.
    pub admission: OpenIec61850SclMulticastAdmissionInfo,
    /// Copied user correlation tag; never authority.
    pub tag: u64,
    /// 1 active, 3 invalidated. No automatic reactivation/replay.
    pub state: u32,
    /// Accepted typed GOOSE/SV batches.
    pub delivered: u64,
    /// Accepted GOOSE expiry callbacks.
    pub expired: u64,
    /// Refused typed/application delivery callbacks.
    pub backpressure: u64,
    /// Identity/schema/raw-conversion refusals before application callbacks.
    pub schema_rejected: u64,
}
/// Local status of exactly one still-owned connection. Release invalidates its key.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastGroupConnectionInfo {
    /// Copied user correlation tag.
    pub tag: u64,
    /// Original MMS association is Ready and no isolated failure was recorded.
    pub ready: u8,
    /// Original context/MMS failure recorded; use connection_error/bytes for details.
    pub failed: u8,
    /// An undelivered report is retained.
    pub paused: u8,
}
/// Copy local group state. Output is untouched on refusal. No I/O.
/// # Safety
/// Exclusive live group; aligned writable out disjoint from all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_info(
    group: *mut OpenIec61850SclMulticastGroup,
    out: *mut OpenIec61850SclMulticastGroupInfo,
) -> i32 {
    boundary(|| {
        scalar(group, out)?;
        let g = unsafe { handle(group)? };
        let u = g.core.usage();
        let s = g.core.statistics();
        let value = OpenIec61850SclMulticastGroupInfo {
            connections: g.leases.iter().flatten().count(),
            streams: g.routes.iter().flatten().count(),
            active_streams: if g.terminal {
                0
            } else {
                g.routes
                    .iter()
                    .flatten()
                    .filter(|r| matches!(g.core.state(&r.key), Ok(SclMulticastStreamState::Active)))
                    .count()
            },
            paused_connections: g
                .leases
                .iter()
                .flatten()
                .filter(|l| g.core.connection_paused(&l.key).unwrap_or(false))
                .count(),
            source_octets: u.source_octets,
            schema_octets: u.schema_octets,
            directory_octets: u.directory_octets,
            inputs: u.inputs,
            received: s.received,
            delivered: s.delivered,
            malformed: s.malformed,
            rejected: s.rejected,
            stale: s.stale,
            backpressure: s.backpressure,
            expired: s.expired,
            terminal: u8::from(g.terminal),
        };
        unsafe { out.write(value) };
        Ok(())
    })
}
/// Copy exact stream history/counters. Foreign, removed or stale keys refuse without output.
/// # Safety
/// Distinct exclusive live group/key; aligned writable out disjoint from both/all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_stream_info(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastStreamKey,
    out: *mut OpenIec61850SclMulticastGroupStreamInfo,
) -> i32 {
    boundary(|| {
        distinct(group, key)?;
        scalar(group, out)?;
        scalar(key, out)?;
        let key = &unsafe { handle(key)? }.key;
        let g = unsafe { handle(group)? };
        let admission = g.core.admission(key).map_err(|_| ARG)?;
        let client = g
            .core
            .stream_connection(key)
            .ok()
            .and_then(|k| g.core.client(k).ok());
        let route = g
            .routes
            .iter()
            .flatten()
            .find(|r| &r.key == key)
            .ok_or(ARG)?;
        let stats = g.core.stream_statistics(key).map_err(|_| ARG)?;
        let value = OpenIec61850SclMulticastGroupStreamInfo {
            admission: info_for_client(admission, client),
            tag: route.tag,
            state: if !g.terminal
                && matches!(g.core.state(key), Ok(SclMulticastStreamState::Active))
            {
                1
            } else {
                3
            },
            delivered: stats.delivered,
            expired: stats.expired,
            backpressure: stats.backpressure,
            schema_rejected: stats.schema_rejected,
        };
        unsafe { out.write(value) };
        Ok(())
    })
}
/// Copy exact connection local state. Stale/released/foreign keys leave output untouched.
/// # Safety
/// Distinct exclusive live group/key; aligned writable out disjoint from both/all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_connection_info(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastConnectionKey,
    out: *mut OpenIec61850SclMulticastGroupConnectionInfo,
) -> i32 {
    boundary(|| {
        distinct(group, key)?;
        scalar(group, out)?;
        scalar(key, out)?;
        let key = &unsafe { handle(key)? }.key;
        let g = unsafe { handle(group)? };
        let lease = g.lease(key)?;
        let value = OpenIec61850SclMulticastGroupConnectionInfo {
            tag: lease.tag,
            ready: u8::from(
                !lease.failed
                    && g.core.client(key).is_ok_and(|c| {
                        c.state() == openiec61850_mms::client::MmsClientState::Ready
                    }),
            ),
            failed: u8::from(lease.failed),
            paused: u8::from(g.core.connection_paused(key).map_err(|_| ARG)?),
        };
        unsafe { out.write(value) };
        Ok(())
    })
}
/// Copy the isolated connection failure; kind=0 if none in this group. Earlier saved facade
/// errors are preserved for release but never misreported as new group failures. No I/O.
/// # Safety
/// Distinct exclusive live group/key; aligned writable out disjoint from both/all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_connection_error(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastConnectionKey,
    out: *mut OpenIec61850ClientError,
) -> i32 {
    boundary(|| {
        distinct(group, key)?;
        scalar(group, out)?;
        scalar(key, out)?;
        let key = &unsafe { handle(key)? }.key;
        let g = unsafe { handle(group)? };
        let lease = g.lease(key)?;
        unsafe {
            out.write(if lease.failed {
                lease.facade.failure.info
            } else {
                OpenIec61850ClientError::default()
            });
        };
        Ok(())
    })
}
fn bytes_key<K>(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut K,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> Result<(), i32> {
    distinct(group, key)?;
    scalar(key, required)?;
    if crate::ranges_overlap(key.cast(), std::mem::size_of::<K>(), buffer, capacity) {
        return Err(ARG);
    }
    Ok(())
}
/// Copy isolated error bytes: 0 additional description,1 service-specific bytes. INVALID_STATE
/// if no group failure. Short buffers write required only; invalid field/key changes nothing.
/// # Safety
/// Exclusive live group/key, mutually disjoint writable buffer/required and all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_connection_error_bytes(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastConnectionKey,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        bytes_key(group, key, buffer, capacity, required)?;
        let k = &unsafe { handle(key)? }.key;
        let g = unsafe { handle(group)? };
        let lease = g.lease(k)?;
        if !lease.failed {
            return Err(STATE);
        }
        let data = lease.facade.failure.bytes(field).ok_or(ARG)?;
        unsafe { copy_result(group, data, buffer, capacity, required) }
    })
}
/// Copy historical complete canonical output-column TypeDescription BER by exact stream key.
/// Source retirement or client release keeps it readable until removal. Short writes required only.
/// # Safety
/// Exclusive live group/key, mutually disjoint writable buffer/required and all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_stream_schema(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastStreamKey,
    member: usize,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        bytes_key(group, key, buffer, capacity, required)?;
        let k = &unsafe { handle(key)? }.key;
        let g = unsafe { handle(group)? };
        let data = g
            .core
            .admission(k)
            .map_err(|_| ARG)?
            .projection()
            .schema(member)
            .ok_or(ARG)?;
        unsafe { copy_result(group, data, buffer, capacity, required) }
    })
}
/// Copy historical identity UTF-8 without NUL:0 actual GoID/MsvID,1 actual DataSet. Short buffers
/// write required only. No inferred identifiers or fresh peer reads.
/// # Safety
/// Exclusive live group/key, mutually disjoint writable buffer/required and all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_stream_identity(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastStreamKey,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        bytes_key(group, key, buffer, capacity, required)?;
        let k = &unsafe { handle(key)? }.key;
        let g = unsafe { handle(group)? };
        let b = g
            .core
            .admission(k)
            .map_err(|_| ARG)?
            .observation()
            .binding();
        let data = match field {
            0 => b.identifier(),
            1 => b.data_set(),
            _ => return Err(ARG),
        };
        unsafe { copy_result(group, data.as_bytes(), buffer, capacity, required) }
    })
}
/// Copy the latest typed-payload refusal for an exact stream, without NUL; INVALID_STATE if
/// none in the latest turn. This is separate from group admission and connection diagnostics.
/// # Safety
/// Exclusive live group/key, mutually disjoint writable buffer/required and all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_stream_projection_error(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastStreamKey,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        bytes_key(group, key, buffer, capacity, required)?;
        let k = &unsafe { handle(key)? }.key;
        let g = unsafe { handle(group)? };
        let data = g.core.projection_error(k).map_err(|_| ARG)?.ok_or(STATE)?;
        unsafe { copy_result(group, data.as_bytes(), buffer, capacity, required) }
    })
}
/// Copy last group-level admission/runtime refusal. Isolated MMS failures use connection_error.
/// INVALID_STATE if no refusal; failure leaves out untouched. No I/O.
/// # Safety
/// Exclusive live group; aligned writable out disjoint from all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_diagnostic(
    group: *mut OpenIec61850SclMulticastGroup,
    out: *mut OpenIec61850SclProjectionDiagnostic,
) -> i32 {
    boundary(|| {
        scalar(group, out)?;
        let g = unsafe { handle(group)? };
        let d = g.diagnostic.as_ref().ok_or(STATE)?;
        unsafe { out.write(d.into()) };
        Ok(())
    })
}
/// Copy group diagnostic bytes:0 message,1 expected-name prefix,2 observed-name prefix. Names
/// retain the shared diagnostic presence/truncation contract. Short writes required only.
/// # Safety
/// Exclusive live group; mutually disjoint writable buffer/required and all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_diagnostic_bytes(
    group: *mut OpenIec61850SclMulticastGroup,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let g = unsafe { handle(group)? };
        let d = g.diagnostic.as_ref().ok_or(STATE)?;
        let data = match field {
            0 => d.message.as_bytes(),
            1 => &d.detail.expected_name,
            2 => &d.detail.observed_name,
            _ => return Err(ARG),
        };
        unsafe { copy_result(group, data, buffer, capacity, required) }
    })
}
/// Copy one transferred pending report's complete MMS InformationReport PDU. This object is
/// independent of the released client/group. Short buffers write required only. No I/O/replay.
/// # Safety
/// Exclusive live report; mutually disjoint writable buffer/required and report-owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_pending_report_bytes(
    report: *mut OpenIec61850SclMulticastPendingReport,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let r = unsafe { handle(report)? };
        unsafe { copy_result(report, r.report.encoded(), buffer, capacity, required) }
    })
}
/// Destroy one transferred pending report. Does not acknowledge, write or replay anything.
/// # Safety
/// Null or exclusive unique unreleased report.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_pending_report_destroy(
    report: *mut OpenIec61850SclMulticastPendingReport,
) {
    if !report.is_null() && report.is_aligned() {
        drop(unsafe { Box::from_raw(report) });
    }
}
