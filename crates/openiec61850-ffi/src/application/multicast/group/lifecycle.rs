//! Atomic transfer/release and exact opaque installation operations.
use super::{
    ARG, Diagnostic, IedClient, Lease, MmsClient, OpenIec61850IedClient,
    OpenIec61850SclMulticastAdmission, OpenIec61850SclMulticastConnectionKey,
    OpenIec61850SclMulticastGroup, OpenIec61850SclMulticastPendingReport,
    OpenIec61850SclMulticastStreamConfig, OpenIec61850SclMulticastStreamKey, Options,
    ProjectionReason, ProjectionStage, Route, STATE, VariableAccessLimits, boundary, distinct,
    handle, options, output, scalar,
};
use crate::application::polling;
use std::ptr;
/// Transfer one idle Ready C client into the group and copy an opaque connection key.
/// Success sets *client=NULL. All aliases to the consumed client become invalid; the group owns
/// the entire facade, original driver/clock/token, report route and saved results. Known active
/// BRCB/URCB/control/file lifecycles refuse. Source observations must already be completed.
/// tag is correlation only, never capability/identity. Failure preserves client/out and performs
/// no driver I/O, even for a full group. Original callbacks/contexts stay live until client
/// release/destruction. No borrowed mutable caller client pointer is stored.
/// # Safety
/// Exclusive live group and unique live client in writable aligned client slot; aligned writable
/// out, all disjoint from each other and all owned storage. No concurrent/reentrant callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_take_client(
    group: *mut OpenIec61850SclMulticastGroup,
    client: *mut *mut OpenIec61850IedClient,
    tag: u64,
    out: *mut *mut OpenIec61850SclMulticastConnectionKey,
) -> i32 {
    boundary(|| {
        scalar(group, client)?;
        scalar(group, out)?;
        distinct(client, out)?;
        let pointer = unsafe { client.read() };
        distinct(group, pointer)?;
        distinct(pointer, client)?;
        scalar(pointer, out)?;
        let facade = unsafe { handle(pointer)? };
        polling::require_idle(facade)?;
        if facade.brcb_session.is_some() || facade.scl_urcb_session.is_some() {
            return Err(STATE);
        }
        let group = unsafe { handle(group)? };
        if group.terminal {
            return Err(STATE);
        }
        let slot = group
            .leases
            .iter()
            .position(Option::is_none)
            .ok_or_else(|| {
                group.record(Diagnostic::new(
                    ProjectionStage::Admission,
                    ProjectionReason::Quota,
                    "multicast connection quota",
                ))
            })?;
        let real = std::mem::replace(
            &mut facade.client,
            IedClient::from_mms(MmsClient::disconnected(), VariableAccessLimits::default()),
        );
        let key = match group.core.register_client(real) {
            Ok(key) => key,
            Err(refusal) => {
                facade.client = refusal.client;
                return Err(group.record(refusal.diagnostic));
            }
        };
        group.leases[slot] = Some(Lease {
            key: key.clone(),
            facade: unsafe { Box::from_raw(pointer) },
            tag,
            failed: false,
        });
        group.diagnostic = None;
        unsafe {
            client.write(ptr::null_mut());
            output(out, OpenIec61850SclMulticastConnectionKey { key })
        }
    })
}
/// Release exactly the keyed original client. Its streams become invalidated historical entries.
/// Restores the original C facade/clock/token/results and transfers any undelivered report into
/// out_report (NULL when absent). Original isolated MMS failure is restored to client_error.
/// Both outputs required; failure preserves them and client ownership. Key remains a valid
/// released/stale capability until key_destroy; never reuse it to address a new connection.
/// # Safety
/// Distinct exclusive live group/key; two aligned writable outputs mutually disjoint from both
/// handles/all owned storage. Client callback contexts remain live for the returned client.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_release_client(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastConnectionKey,
    out: *mut *mut OpenIec61850IedClient,
    out_report: *mut *mut OpenIec61850SclMulticastPendingReport,
) -> i32 {
    boundary(|| {
        distinct(group, key)?;
        scalar(group, out)?;
        scalar(group, out_report)?;
        scalar(key, out)?;
        scalar(key, out_report)?;
        distinct(out, out_report)?;
        let key = unsafe { handle(key)? }.key.clone();
        let group = unsafe { handle(group)? };
        let slot = group
            .leases
            .iter()
            .position(|lease| lease.as_ref().is_some_and(|lease| lease.key == key))
            .ok_or(ARG)?;
        let released = group
            .core
            .release_client(&key)
            .map_err(|d| group.record(d))?;
        let mut lease = group.leases[slot].take().ok_or(STATE)?;
        lease.facade.client = released.client;
        if let Some(error) = released.failure {
            lease.facade.failure.record(error.into());
        }
        let report = released.pending_report.map_or(ptr::null_mut(), |report| {
            Box::into_raw(Box::new(OpenIec61850SclMulticastPendingReport { report }))
        });
        unsafe {
            out.write(Box::into_raw(lease.facade));
            out_report.write(report);
        }
        Ok(())
    })
}
/// Install a GOOSE/SV stream from a completed admission and copied policy/mapping. Consumes
/// admission payload only on success; every refusal restores it, preserves existing streams,
/// counters and output. tag is copied correlation, not authority. Original source owner must
/// remain active. Config maximum_frame must equal the group receive bound. No I/O.
/// # Safety
/// Distinct exclusive group/connection/admission; readable config spans/mapping; aligned writable
/// out disjoint from all handles/inputs and owned storage; serialized non-reentrant access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_add_stream(
    group: *mut OpenIec61850SclMulticastGroup,
    connection: *mut OpenIec61850SclMulticastConnectionKey,
    admission: *mut OpenIec61850SclMulticastAdmission,
    config: OpenIec61850SclMulticastStreamConfig,
    tag: u64,
    out: *mut *mut OpenIec61850SclMulticastStreamKey,
) -> i32 {
    boundary(|| {
        distinct(group, connection)?;
        distinct(group, admission)?;
        distinct(connection, admission)?;
        scalar(group, out)?;
        scalar(connection, out)?;
        scalar(admission, out)?;
        validate_inputs(group, connection, admission, config, out)?;
        let connection = unsafe { handle(connection)? }.key.clone();
        let group = unsafe { handle(group)? };
        if group.terminal {
            return Err(STATE);
        }
        let owner = unsafe { handle(admission)? };
        let admitted = owner.get()?;
        admitted
            .check_application(group.core.client(&connection).map_err(|_| ARG)?)
            .map_err(|d| group.record(d))?;
        let options = unsafe { options(config, admitted) }.inspect_err(|_| {
            group.diagnostic = Some(Diagnostic::new(
                ProjectionStage::Compile,
                ProjectionReason::InvalidArgument,
                "multicast copied receive/mapping policy",
            ));
        })?;
        let retained_limits = admitted.projection().limits();
        let slot = group
            .routes
            .iter()
            .position(Option::is_none)
            .ok_or_else(|| {
                group.record(Diagnostic::new(
                    ProjectionStage::Admission,
                    ProjectionReason::Quota,
                    "multicast stream/history quota",
                ))
            })?;
        let admitted = owner.admission.take().ok_or(STATE)?;
        let result = match options {
            Options::Goose(options) => group.core.add_goose(&connection, admitted, options),
            Options::Sample(options) => group.core.add_sample(&connection, admitted, options),
        };
        let key = match result {
            Ok(key) => key,
            Err(refusal) => {
                owner.admission = Some(refusal.admission);
                return Err(group.record(*refusal.diagnostic));
            }
        };
        group.routes[slot] = Some(Route {
            key: key.clone(),
            tag,
            limits: retained_limits,
        });
        group.diagnostic = None;
        unsafe { output(out, OpenIec61850SclMulticastStreamKey { key }) }
    })
}
fn validate_inputs(
    group: *mut OpenIec61850SclMulticastGroup,
    connection: *mut OpenIec61850SclMulticastConnectionKey,
    admission: *mut OpenIec61850SclMulticastAdmission,
    config: OpenIec61850SclMulticastStreamConfig,
    out: *mut *mut OpenIec61850SclMulticastStreamKey,
) -> Result<(), i32> {
    for (data, count) in [
        (
            config.policy.sample_types.data,
            config.policy.sample_types.length,
        ),
        (
            config.mapping.cast(),
            config
                .mapping_count
                .checked_mul(std::mem::size_of::<
                    crate::application::OpenIec61850SampleMapping,
                >())
                .ok_or(ARG)?,
        ),
    ] {
        for (pointer, length) in [
            (
                group.cast::<u8>(),
                std::mem::size_of::<OpenIec61850SclMulticastGroup>(),
            ),
            (
                connection.cast(),
                std::mem::size_of::<OpenIec61850SclMulticastConnectionKey>(),
            ),
            (
                admission.cast(),
                std::mem::size_of::<OpenIec61850SclMulticastAdmission>(),
            ),
            (out.cast(), std::mem::size_of_val(&out)),
        ] {
            if crate::ranges_overlap(data, count, pointer, length) {
                return Err(ARG);
            }
        }
    }
    Ok(())
}
/// Remove one exact installation/history and transfer its admission. Reclaims its retained
/// budget; old key cannot remove/read a replacement even if registry slots are reused. No I/O.
/// # Safety
/// Distinct exclusive group/key; aligned writable output disjoint from both/all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_group_remove_stream(
    group: *mut OpenIec61850SclMulticastGroup,
    key: *mut OpenIec61850SclMulticastStreamKey,
    out: *mut *mut OpenIec61850SclMulticastAdmission,
) -> i32 {
    boundary(|| {
        distinct(group, key)?;
        scalar(group, out)?;
        scalar(key, out)?;
        let key = unsafe { handle(key)? }.key.clone();
        let group = unsafe { handle(group)? };
        let admission = group
            .core
            .remove_stream(&key)
            .map_err(|d| group.record(d))?;
        if let Some(slot) = group
            .routes
            .iter()
            .position(|route| route.as_ref().is_some_and(|route| route.key == key))
        {
            group.routes[slot] = None;
        }
        unsafe {
            output(
                out,
                OpenIec61850SclMulticastAdmission {
                    admission: Some(admission),
                },
            )
        }
    })
}
