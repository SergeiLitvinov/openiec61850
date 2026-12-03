//! Borrowed C Ethernet callback adapted to the existing guarded Rust stream.
use super::{
    ARG, MALFORMED, MonotonicClock, OpenIec61850Bytes, OpenIec61850IedClient,
    OpenIec61850SclMulticastAdmission, OpenIec61850SclMulticastAdmissionInfo, OperationContext,
    Profile, STATE, boundary, bytes, distinct, handle, info, output, scalar,
};
use crate::application::{
    OpenIec61850SampleMapping, OpenIec61850SclMulticastPolicy, polling,
    scl_inputs::{encode_rows, sample_mappings},
};
use openiec61850_ethernet::{
    MacAddress, goose::GooseSubscriberConfig, sampled_values::SampledValuesSubscriberConfig,
};
use openiec61850_platform::{CapturedFrame, EthernetCapabilities, EthernetPort};
use openiec61850_server::multicast::{
    SclGooseStreamOptions, SclMulticastDelivery as Delivery, SclMulticastStream as Stream,
    SclMulticastStreamError as StreamError, SclMulticastStreamState as State,
    SclSampleStreamOptions,
};
use std::{ffi::c_void, io};
/// Receive at most one complete raw Ethernet frame into caller-provided buffer. Set interface
/// index (0=absent); return positive byte count <= capacity,0/-1=would-block,<-1=fatal.
/// Never retain buffers, overrun, block, reenter or unwind. VLAN tags must be preserved.
pub type OpenIec61850EthernetReceiveCallback =
    Option<unsafe extern "C" fn(*mut c_void, *mut u8, usize, *mut u32) -> isize>;
/// Borrowed receive-only port. No implicit opening, close/destroy, transmit, thread or wait.
/// Application retains its context/callback until stream destruction; initialize its backend.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850EthernetReceiver {
    /// Application-owned context.
    pub context: *mut c_void,
    /// Required bounded nonblocking receive function.
    pub receive: OpenIec61850EthernetReceiveCallback,
}
pub(super) struct Port(pub(super) OpenIec61850EthernetReceiver);
impl EthernetPort for Port {
    type Error = io::Error;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities {
            preserves_vlan_tags: true,
            ..Default::default()
        }
    }
    fn receive<'a>(&mut self, buffer: &'a mut [u8]) -> io::Result<Option<CapturedFrame<'a>>> {
        let mut interface = 0;
        let receive = self.0.receive.expect("validated receive callback");
        let n = unsafe {
            receive(
                self.0.context,
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut interface,
            )
        };
        if n == 0 || n == -1 {
            return Ok(None);
        }
        let count = usize::try_from(n)
            .ok()
            .filter(|n| *n <= buffer.len())
            .ok_or_else(|| io::Error::other("Ethernet receive error or callback count contract"))?;
        Ok(Some(CapturedFrame {
            bytes: &buffer[..count],
            timestamp: None,
            interface_index: (interface != 0).then_some(interface),
        }))
    }
    fn transmit(&mut self, _: &[u8]) -> io::Result<()> {
        Err(io::Error::other("receive-only Ethernet port"))
    }
}
/// Copied receive policy and explicit full raw SV mapping. No identifier/revision override.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SclMulticastStreamConfig {
    /// Existing SCL routing/TTL/simulation/synchronization policy. Field-code span copied.
    pub policy: OpenIec61850SclMulticastPolicy,
    /// Receive storage,64..65535 bytes.
    pub maximum_frame: usize,
    /// SV 0=BER integers,1=fixed unsigned numeric widths. GOOSE requires zero.
    pub sv_numeric_encoding: u32,
    /// Prefix mapping nodes for every full DataSet column; SV only. Copied/compiled.
    pub mapping: *const OpenIec61850SampleMapping,
    /// Bounded 1..4096 for SV; GOOSE requires zero and empty sample_types.
    pub mapping_count: usize,
}
/// Owns one guarded Rust publisher/port. Allocating profile; external client/source/port
/// context lifetimes remain the caller's responsibility. No raw runtime bypass is exposed.
pub struct OpenIec61850SclMulticastStream {
    pub(super) stream: Stream<Port>,
    pub(super) invalidated: bool,
}
/// Validated callback metadata. Unused scalar fields are zero; no clock synchronization claim.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastDelivery {
    /// 1=GOOSE,2=SV,3=GOOSE expiry,4=MMS InformationReport.
    pub kind: u32,
    /// stNum for GOOSE, sample count for SV.
    pub count: u32,
    /// GOOSE sqNum.
    pub sequence_number: u32,
    /// Exact admitted ConfRev for GOOSE/SV.
    pub configuration_revision: u32,
    /// GOOSE timeAllowedToLive.
    pub time_allowed_to_live_ms: u32,
    /// GOOSE flags: bit0 simulation,bit1 commissioning.
    pub flags: u32,
}
/// Borrowed callback rows: each GOOSE/SV row is one complete canonical MMS Data TLV in
/// selected ExtRef order. Expiry has zero rows. InformationReport has exactly one complete
/// MMS report PDU row. Spans/data valid only during call; copy to retain, never free/modify.
/// Return exactly1 to accept; otherwise subscriber state does not advance. Refused Ethernet
/// frames are not retained; refused InformationReport is retained and pauses subsequent I/O.
pub type OpenIec61850SclMulticastCallback = Option<
    unsafe extern "C" fn(
        *mut c_void,
        OpenIec61850SclMulticastDelivery,
        *const OpenIec61850Bytes,
        usize,
    ) -> u8,
>;
fn validate(config: OpenIec61850SclMulticastStreamConfig, goose: bool) -> Result<(), i32> {
    let p = config.policy;
    if !(64..=65535).contains(&config.maximum_frame)
        || [
            p.has_source,
            p.accept_simulation,
            p.accept_needs_commissioning,
            p.accept_unsynchronized,
            p.data_set_present,
        ]
        .iter()
        .any(|v| *v > 1)
    {
        return Err(ARG);
    }
    if goose {
        if config.mapping_count != 0
            || p.sample_types.length != 0
            || config.sv_numeric_encoding != 0
            || p.maximum_ttl_ms == 0
        {
            return Err(ARG);
        }
    } else if !(3..=65536).contains(&p.sample_count_wrap) {
        return Err(ARG);
    }
    Ok(())
}
fn validate_create(
    admission: *mut OpenIec61850SclMulticastAdmission,
    client: *mut OpenIec61850IedClient,
    receiver: OpenIec61850EthernetReceiver,
    config: OpenIec61850SclMulticastStreamConfig,
    out: *mut *mut OpenIec61850SclMulticastStream,
) -> Result<(), i32> {
    distinct(admission, client)?;
    scalar(admission, out)?;
    scalar(client, out)?;
    if receiver.receive.is_none() {
        return Err(ARG);
    }
    for (data, count) in [
        (
            config.policy.sample_types.data,
            config.policy.sample_types.length,
        ),
        (
            config.mapping.cast(),
            config
                .mapping_count
                .checked_mul(std::mem::size_of::<OpenIec61850SampleMapping>())
                .ok_or(ARG)?,
        ),
    ] {
        if crate::ranges_overlap(data, count, out.cast(), std::mem::size_of_val(&out))
            || crate::ranges_overlap(
                data,
                count,
                admission.cast(),
                std::mem::size_of::<OpenIec61850SclMulticastAdmission>(),
            )
            || crate::ranges_overlap(
                data,
                count,
                client.cast(),
                std::mem::size_of::<OpenIec61850IedClient>(),
            )
        {
            return Err(ARG);
        }
    }
    Ok(())
}
/// Adopt a borrowed Ethernet receiver using one completed source/association admission.
/// Validate pointers/config/idle original client before consuming the admission payload.
/// Once Rust construction starts, payload is consumed even if raw mapping/runtime policy
/// rejects; the empty admission handle still needs destruction. out is written only on success.
/// Keep the original source owner active and drive its dedicated MMS client exclusively via
/// stream_poll. Destroying the source or changing/non-ready client invalidates application.
/// Source,admission,client and callback context are not owned by this stream. No backend opens.
/// # Safety
/// Distinct exclusive live admission/client; initialized readable config spans/mapping;
/// aligned writable out disjoint from both and all config inputs. Receiver/context stay live,
/// bounded, non-reentrant/non-unwinding until stream destruction; serialize all handle access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_stream_create(
    admission: *mut OpenIec61850SclMulticastAdmission,
    client: *mut OpenIec61850IedClient,
    receiver: OpenIec61850EthernetReceiver,
    config: OpenIec61850SclMulticastStreamConfig,
    out: *mut *mut OpenIec61850SclMulticastStream,
) -> i32 {
    boundary(|| {
        validate_create(admission, client, receiver, config, out)?;
        let client = unsafe { handle(client)? };
        polling::require_idle(client)?;
        let owner = unsafe { handle(admission)? };
        let admitted = owner.get()?;
        admitted.check_application(&client.client).map_err(|d| {
            client.scl_projection_diagnostic = Some(d);
            STATE
        })?;
        let options = unsafe { options(config, admitted)? };
        let value = owner.admission.take().ok_or(STATE)?;
        let stream = match options {
            Options::Goose(options) => value.into_goose_stream(
                &client.client,
                Port(receiver),
                options,
                client.clock.now_ms(),
            ),
            Options::Sample(options) => value.into_sample_stream(
                &client.client,
                Port(receiver),
                options,
                client.clock.now_ms(),
            ),
        }
        .map_err(|_| MALFORMED)?;
        unsafe {
            output(
                out,
                OpenIec61850SclMulticastStream {
                    stream,
                    invalidated: false,
                },
            )
        }
    })
}
pub(super) fn invoke(
    callback: unsafe extern "C" fn(
        *mut c_void,
        OpenIec61850SclMulticastDelivery,
        *const OpenIec61850Bytes,
        usize,
    ) -> u8,
    context: *mut c_void,
    info: OpenIec61850SclMulticastDelivery,
    rows: &[OpenIec61850Bytes],
) -> bool {
    unsafe { callback(context, info, rows.as_ptr(), rows.len()) == 1 }
}
pub(super) fn deliver(
    delivery: Delivery<'_>,
    limits: openiec61850_mms::ied::scl_values::InputProjectionLimits,
    callback: unsafe extern "C" fn(
        *mut c_void,
        OpenIec61850SclMulticastDelivery,
        *const OpenIec61850Bytes,
        usize,
    ) -> u8,
    context: *mut c_void,
    failure: &mut Option<i32>,
) -> bool {
    let (info, selected) = match delivery {
        Delivery::Expired => {
            return invoke(
                callback,
                context,
                OpenIec61850SclMulticastDelivery {
                    kind: 3,
                    ..Default::default()
                },
                &[],
            );
        }
        Delivery::InformationReport(report) => {
            let encoded = report.encoded();
            return invoke(
                callback,
                context,
                OpenIec61850SclMulticastDelivery {
                    kind: 4,
                    ..Default::default()
                },
                &[OpenIec61850Bytes {
                    data: encoded.as_ptr(),
                    length: encoded.len(),
                }],
            );
        }
        Delivery::Goose { pdu, values, .. } => (
            OpenIec61850SclMulticastDelivery {
                kind: 1,
                count: pdu.state_number,
                sequence_number: pdu.sequence_number,
                configuration_revision: pdu.configuration_revision,
                time_allowed_to_live_ms: pdu.time_allowed_to_live_ms,
                flags: u32::from(pdu.simulation) | (u32::from(pdu.needs_commissioning) << 1),
            },
            encode_rows(values, limits),
        ),
        Delivery::Sample { asdu, values, .. } => (
            OpenIec61850SclMulticastDelivery {
                kind: 2,
                count: u32::from(asdu.sample_count),
                configuration_revision: asdu.configuration_revision,
                ..Default::default()
            },
            encode_rows(
                values
                    .iter()
                    .map(openiec61850_mms::runner::OwnedData::borrow_data)
                    .collect(),
                limits,
            ),
        ),
    };
    let rows = match selected {
        Ok(rows) => rows,
        Err(error) => {
            *failure = Some(error);
            return false;
        }
    };
    let spans = rows
        .iter()
        .map(|row| OpenIec61850Bytes {
            data: row.as_ptr(),
            length: row.len(),
        })
        .collect::<Vec<_>>();
    invoke(callback, context, info, &spans)
}
/// Check source/original idle MMS, poll MMS once then receive at most one Ethernet frame.
/// Per-turn timeout 1..60000 ms uses the client's clock/cancellation; schema observation's
/// original deadline is never extended. Caller callback owns no returned pointers.
/// Foreign-client refusal leaves the original stream applicable. Same-owner busy/replaced/lost
/// association, retired source or fatal receive callback invalidates application. Re-observe.
/// Source checks bracket callback admission; an already admitted callback may finish during
/// concurrent retirement. Return OK does not mean a frame/callback occurred; inspect counters.
/// Uses the shared Rust typed validation and bounded canonical output encoding atomically.
/// # Safety
/// Distinct exclusive live stream/client; receiver/delivery/clock/transport callbacks remain
/// live, bounded, serialized, non-reentrant/non-unwinding. Never release handles from callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_stream_poll(
    stream: *mut OpenIec61850SclMulticastStream,
    client: *mut OpenIec61850IedClient,
    timeout_ms: u32,
    callback: OpenIec61850SclMulticastCallback,
    context: *mut c_void,
) -> i32 {
    boundary(|| {
        distinct(stream, client)?;
        let callback = callback.ok_or(ARG)?;
        if !(1..=60000).contains(&timeout_ms) {
            return Err(ARG);
        }
        let stream = unsafe { handle(stream)? };
        let client = unsafe { handle(client)? };
        let state = stream.stream.state(&client.client);
        if state != State::ForeignClient && polling::require_idle(client).is_err() {
            stream.invalidated = true;
        }
        if stream.invalidated {
            return Err(STATE);
        }
        let end = crate::application::deadline(&client.clock, timeout_ms)?;
        let limits = stream.stream.admission().projection().limits();
        let mut failure = None;
        let result = stream.stream.poll(
            &mut client.client,
            OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
            |delivery| deliver(delivery, limits, callback, context, &mut failure),
        );
        match result {
            Ok(_) => failure.map_or(Ok(()), Err),
            Err(StreamError::Admission(d)) => {
                client.scl_projection_diagnostic = Some(d);
                Err(STATE)
            }
            Err(StreamError::Mms(error)) => Err(client.failure.record(error.into())),
            Err(StreamError::Stopped(_)) => Err(crate::OPENIEC61850_STATUS_OPERATION_FAILED),
            Err(StreamError::Port(_)) => {
                stream.invalidated = true;
                Err(crate::OPENIEC61850_STATUS_OPERATION_FAILED)
            }
            Err(_) => Err(STATE),
        }
    })
}
/// Historical admission plus actual application state and existing runtime counters.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclMulticastStreamInfo {
    /// Historical evidence and current source/association prerequisites, distinct from state.
    pub admission: OpenIec61850SclMulticastAdmissionInfo,
    /// 1 active,2 foreign client (nonconsuming),3 invalidated.
    pub state: u32,
    /// Received frames.
    pub received: u64,
    /// Accepted user GOOSE/SV callbacks.
    pub delivered: u64,
    /// Duplicate/out-of-order packets.
    pub stale: u64,
    /// Refused internal/user batches; counters were not advanced.
    pub backpressure: u64,
    /// Batches refused by admitted GoID/schema/raw conversion before user callback.
    pub schema_rejected: u64,
}
/// Copy stream state/counters and historical metadata without I/O. Invalid output is untouched.
/// # Safety
/// Distinct exclusive stream/client; writable aligned out disjoint from both/all owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_stream_info(
    stream: *mut OpenIec61850SclMulticastStream,
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850SclMulticastStreamInfo,
) -> i32 {
    boundary(|| {
        distinct(stream, client)?;
        scalar(stream, out)?;
        scalar(client, out)?;
        let stream = unsafe { handle(stream)? };
        let client = unsafe { handle(client)? };
        let state = if stream.invalidated {
            3
        } else {
            match stream.stream.state(&client.client) {
                State::ForeignClient => 2,
                _ if polling::require_idle(client).is_err() => 3,
                State::Invalidated => 3,
                State::Active => 1,
            }
        };
        let counters = stream.stream.statistics();
        let value = OpenIec61850SclMulticastStreamInfo {
            admission: info(stream.stream.admission(), client),
            state,
            received: counters.received,
            delivered: counters.delivered,
            stale: counters.stale,
            backpressure: counters.backpressure,
            schema_rejected: stream.stream.schema_rejected(),
        };
        unsafe {
            out.write(value);
        }
        Ok(())
    })
}
/// Destroy the subscription and release its receive storage. No backend close/destroy or I/O;
/// application may release the borrowed receiver context after this returns. Null is allowed.
/// # Safety
/// Null or exclusive unreleased stream, never inside any callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_multicast_stream_destroy(
    stream: *mut OpenIec61850SclMulticastStream,
) {
    if !stream.is_null() && stream.is_aligned() {
        drop(unsafe { Box::from_raw(stream) });
    }
}

pub(super) enum Options {
    Goose(SclGooseStreamOptions),
    Sample(SclSampleStreamOptions),
}
pub(super) unsafe fn options(
    config: OpenIec61850SclMulticastStreamConfig,
    admitted: &super::Admission,
) -> Result<Options, i32> {
    let goose = admitted.observation().reference().profile() == Profile::Goose;
    validate(config, goose)?;
    let p = config.policy;
    let interface = (p.interface_index != 0).then_some(p.interface_index);
    let source = (p.has_source == 1).then_some(MacAddress::new(p.source));
    let sample = if goose {
        None
    } else {
        let layout =
            crate::application::l2::sample_layout(unsafe { bytes(p.sample_types, 1024)? })?;
        let nodes = unsafe {
            crate::application::scl_inputs::entries(config.mapping, config.mapping_count)?
        };
        Some(SclSampleStreamOptions {
            maximum_frame: config.maximum_frame,
            interface,
            source,
            data_set_present: p.data_set_present == 1,
            mappings: sample_mappings(
                &nodes,
                admitted.projection().members(),
                admitted.projection().limits().data.max_depth,
            )?,
            layout,
            policy: SampledValuesSubscriberConfig {
                configuration_revision: 0,
                sample_count_wrap: p.sample_count_wrap,
                max_sample_octets: 1400,
                accept_unsynchronized: p.accept_unsynchronized == 1,
            },
            encoding: crate::multicast_codec::profile(config.sv_numeric_encoding)?,
        })
    };
    Ok(if let Some(options) = sample {
        Options::Sample(options)
    } else {
        Options::Goose(SclGooseStreamOptions {
            maximum_frame: config.maximum_frame,
            interface,
            source,
            policy: GooseSubscriberConfig {
                configuration_revision: 0,
                maximum_time_allowed_to_live_ms: p.maximum_ttl_ms,
                accept_simulation: p.accept_simulation == 1,
                accept_needs_commissioning: p.accept_needs_commissioning == 1,
            },
        })
    })
}
