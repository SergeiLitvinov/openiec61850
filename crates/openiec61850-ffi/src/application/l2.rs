//! C multicast monitor with caller-owned capture delivery. No interface opens implicitly.
mod scl_inputs;
#[cfg(test)]
mod tests;
pub use scl_inputs::*;
struct Clock(u64);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
use super::{
    MonotonicClock, NeverCancel, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OPERATION_FAILED, OpenIec61850Bytes,
    OperationContext, boundary, bytes, handle, output, text,
};
use crate::{OpenIec61850GooseEncodeInput, OpenIec61850SvEncodeAsdu};
use openiec61850_ethernet::{
    MacAddress, VlanId,
    apdu::SvClockAsdu,
    goose::GooseSubscriberConfig,
    runtime::{Admission, Delivery, EthernetRuntime, EthernetRuntimeHandler},
    sample_layout::SampleLayout,
    sampled_values::{SampledValuesObservation, SampledValuesSubscriberConfig},
};
use openiec61850_platform::{CapturedFrame, EthernetCapabilities, EthernetPort};
use std::{convert::Infallible, ffi::c_void};
struct NoPort;
impl EthernetPort for NoPort {
    type Error = Infallible;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }
    fn receive<'a>(
        &mut self,
        _buffer: &'a mut [u8],
    ) -> Result<Option<CapturedFrame<'a>>, Infallible> {
        Ok(None)
    }
    fn transmit(&mut self, _frame: &[u8]) -> Result<(), Infallible> {
        Ok(())
    }
}
/// One bounded multicast subscription. Feed captured frames; callbacks receive borrowed values.
pub struct OpenIec61850L2Subscriber {
    runtime: EthernetRuntime<NoPort>,
}

/// Cumulative saturating counters for one hosted L2 subscriber.
#[repr(C)]
pub struct OpenIec61850L2Statistics {
    /// Frames submitted to the runtime, including filtered and malformed frames.
    pub received: u64,
    /// GOOSE messages or SV ASDUs accepted by the application.
    pub delivered: u64,
    /// Frames that failed runtime frame validation.
    pub malformed: u64,
    /// Unmatched frames or rejected profile values; may count individual ASDUs.
    pub rejected: u64,
    /// Duplicate or out-of-order observations suppressed.
    pub stale: u64,
    /// Deliveries or expiries declined by the callback.
    pub backpressure: u64,
    /// GOOSE expiries accepted by the callback.
    pub expired: u64,
}

/// Read a snapshot without clearing counters. Zero-length TTL polls do not count as frames.
/// # Safety
/// Supply a live handle between feed calls and aligned writable output disjoint from it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_statistics(
    subscriber: *const OpenIec61850L2Subscriber,
    out: *mut OpenIec61850L2Statistics,
) -> i32 {
    if subscriber.is_null()
        || !subscriber.is_aligned()
        || out.is_null()
        || !out.is_aligned()
        || crate::ranges_overlap(
            subscriber.cast(),
            size_of::<OpenIec61850L2Subscriber>(),
            out.cast(),
            size_of::<OpenIec61850L2Statistics>(),
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let s = unsafe { &*subscriber }.runtime.statistics();
    unsafe {
        out.write(OpenIec61850L2Statistics {
            received: s.received,
            delivered: s.delivered,
            malformed: s.malformed,
            rejected: s.rejected,
            stale: s.stale,
            backpressure: s.backpressure,
            expired: s.expired,
        });
    };
    crate::OPENIEC61850_STATUS_OK
}
/// Committed SV sequence state. Counters saturate at u64::MAX.
#[repr(C)]
pub struct OpenIec61850SvSequence {
    /// Advancing samples accepted by the application.
    pub accepted: u64,
    /// Sample positions inferred missing between accepted counts under the configured modulus.
    pub missing: u64,
    /// Most recently accepted smpCnt, zero when absent.
    pub last_count: u16,
    /// Zero before first acceptance, otherwise one.
    pub has_last_count: u8,
}

/// Read SV sequence state between feed calls. A GOOSE handle returns INVALID_ARGUMENT.
/// # Safety
/// Supply a live handle and disjoint, aligned, writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_sv_sequence(
    subscriber: *const OpenIec61850L2Subscriber,
    out: *mut OpenIec61850SvSequence,
) -> i32 {
    if subscriber.is_null()
        || !subscriber.is_aligned()
        || out.is_null()
        || !out.is_aligned()
        || crate::ranges_overlap(
            subscriber.cast(),
            size_of::<OpenIec61850L2Subscriber>(),
            out.cast(),
            size_of::<OpenIec61850SvSequence>(),
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { &*subscriber }).runtime.sample_subscriber(0) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let last = state.last_sample_count();
    unsafe {
        out.write(OpenIec61850SvSequence {
            accepted: state.accepted_samples(),
            missing: state.missing_samples(),
            last_count: last.unwrap_or_default(),
            has_last_count: u8::from(last.is_some()),
        });
    };
    crate::OPENIEC61850_STATUS_OK
}
/// Last accepted GOOSE counters and TTL deadline in caller monotonic milliseconds.
#[repr(C)]
pub struct OpenIec61850GooseState {
    /// Exclusive deadline retained on expiry; zero before first acceptance.
    pub valid_until_ms: u64,
    /// Last accepted stNum.
    pub state_number: u32,
    /// Last accepted sqNum.
    pub sequence_number: u32,
    /// One after the first committed message.
    pub has_state: u8,
    /// One after an expiry callback accepts, until a fresh message is committed.
    pub expired: u8,
}

/// Snapshot committed GOOSE state between feed calls. Reading does not poll the clock.
/// An SV handle returns INVALID_ARGUMENT with output untouched.
/// # Safety
/// Supply a live handle and disjoint, aligned, writable output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_goose_state(
    subscriber: *const OpenIec61850L2Subscriber,
    out: *mut OpenIec61850GooseState,
) -> i32 {
    if subscriber.is_null()
        || !subscriber.is_aligned()
        || out.is_null()
        || !out.is_aligned()
        || crate::ranges_overlap(
            subscriber.cast(),
            size_of::<OpenIec61850L2Subscriber>(),
            out.cast(),
            size_of::<OpenIec61850GooseState>(),
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { &*subscriber }).runtime.goose_subscriber(0) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let current = state.current();
    let (state_number, sequence_number) = current.unwrap_or_default();
    unsafe {
        out.write(OpenIec61850GooseState {
            valid_until_ms: state.valid_until_ms().unwrap_or_default(),
            state_number,
            sequence_number,
            has_state: u8::from(current.is_some()),
            expired: u8::from(state.is_expired()),
        });
    };
    crate::OPENIEC61850_STATUS_OK
}
/// Explicit unsigned L2 subscription configuration, copied at construction.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850L2Config {
    /// 1=GOOSE, 2=SV.
    pub protocol: u32,
    /// Exact destination MAC.
    pub destination: [u8; 6],
    /// Exact APPID.
    pub app_id: u16,
    /// VLAN 0..4094; 65535 explicitly means untagged.
    pub vlan_id: u16,
    /// Expected confRev.
    pub revision: u32,
    /// Required capture interface; zero accepts absent/any metadata.
    pub interface_index: u32,
    /// GOOSE control reference or SV stream ID.
    pub identifier: OpenIec61850Bytes,
    /// Exact data-set reference; empty means absent only for SV.
    pub data_set: OpenIec61850Bytes,
    /// GOOSE expected entry count; unused for SV.
    pub entries: u32,
    /// GOOSE maximum TTL in ms; unused for SV.
    pub maximum_ttl_ms: u32,
    /// SV counter modulus, 2..65536; unused for GOOSE.
    pub sample_count_wrap: u32,
    /// SV field codes: 1=i8,2=i16,3=i32,4=i64,5=u8,6=u16,7=u32,8=f32,9=f64,10=quality,11=UTC,12=u64,13=i24,14=u24.
    pub sample_types: OpenIec61850Bytes,
}
/// Inline delivery: kind 1=GOOSE allData,2=SV raw sample,3=expired; count is stNum or smpCnt.
/// Return 1 to accept; any other value leaves protocol state unchanged. Payload valid only in call.
pub type OpenIec61850L2Callback =
    Option<unsafe extern "C" fn(*mut c_void, u32, u32, *const u8, usize) -> u8>;
/// Manual receive policy. Zero initialization selects strict admission and BER.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850L2Policy {
    /// SV numeric selector; use zero for GOOSE.
    pub numeric_encoding: u32,
    /// Optional exact publisher address when has_source is one.
    pub source: [u8; 6],
    /// Zero or one.
    pub has_source: u8,
    /// Permit GOOSE simulation messages. Zero or one.
    pub accept_simulation: u8,
    /// Permit GOOSE needs-commissioning messages. Zero or one.
    pub accept_needs_commissioning: u8,
    /// Permit unsynchronized SV samples. Zero or one.
    pub accept_unsynchronized: u8,
}

/// Create a subscription with an explicit immutable receive policy.
/// Flags for the other protocol and unknown selector values return INVALID_ARGUMENT.
/// # Safety
/// Supply stable readable spans and a disjoint, aligned writable handle output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_create_with_policy(
    config: OpenIec61850L2Config,
    policy: OpenIec61850L2Policy,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Subscriber,
) -> i32 {
    if [
        policy.has_source,
        policy.accept_simulation,
        policy.accept_needs_commissioning,
        policy.accept_unsynchronized,
    ]
    .into_iter()
    .any(|flag| flag > 1)
        || (config.protocol == 1
            && (policy.numeric_encoding != 0 || policy.accept_unsynchronized != 0))
        || (config.protocol == 2
            && (policy.accept_simulation != 0 || policy.accept_needs_commissioning != 0))
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Ok(encoding) = crate::multicast_codec::profile(policy.numeric_encoding) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe { create(config, now_ms, out, encoding, policy) }
}

/// Create one pinned unsigned-profile subscriber; simulation/commissioning/unsynchronized SV denied.
/// # Safety
/// Readable spans and aligned writable disjoint output pointer. No input pointers are retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_create(
    config: OpenIec61850L2Config,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Subscriber,
) -> i32 {
    unsafe {
        create(
            config,
            now_ms,
            out,
            openiec61850_ethernet::apdu::SvNumericEncoding::BerInteger,
            Default::default(),
        )
    }
}
/// Create an SV subscriber with an immutable explicit BER/fixed numeric selector.
/// Selectors use the OPENIEC61850_SV_NUMERIC_* constants. Unknown selectors and GOOSE refuse
/// before publishing a handle; existing config struct layout and legacy constructor are unchanged.
/// # Safety
/// Same input/output/lifetime contract as openiec61850_l2_subscriber_create.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_create_with_sv_encoding(
    config: OpenIec61850L2Config,
    numeric_encoding: u32,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Subscriber,
) -> i32 {
    let Ok(encoding) = crate::multicast_codec::profile(numeric_encoding) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if config.protocol != 2 {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    unsafe { create(config, now_ms, out, encoding, Default::default()) }
}

/// Create a manually configured subscription pinned to an exact six-octet source MAC.
/// For GOOSE use OPENIEC61850_SV_NUMERIC_BER (zero). For SV use any supported
/// numeric selector. All other partition and message checks still apply.
/// # Safety
/// Supply readable configuration spans and six readable source bytes disjoint from
/// the aligned writable handle output. The constructor copies the address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_create_with_source(
    config: OpenIec61850L2Config,
    source: OpenIec61850Bytes,
    numeric_encoding: u32,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Subscriber,
) -> i32 {
    if source.length != 6
        || !crate::valid_byte_range(source.data, 6)
        || crate::ranges_overlap(
            source.data,
            6,
            out.cast(),
            size_of::<*mut OpenIec61850L2Subscriber>(),
        )
        || (config.protocol == 1 && numeric_encoding != crate::OPENIEC61850_SV_NUMERIC_BER)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Ok(encoding) = crate::multicast_codec::profile(numeric_encoding) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    // SAFETY: six readable octets, byte alignment, copied before publishing a handle.
    let address = unsafe { *source.data.cast::<[u8; 6]>() };
    unsafe {
        create(
            config,
            now_ms,
            out,
            encoding,
            OpenIec61850L2Policy {
                source: address,
                has_source: 1,
                ..Default::default()
            },
        )
    }
}
unsafe fn create(
    config: OpenIec61850L2Config,
    now_ms: u64,
    out: *mut *mut OpenIec61850L2Subscriber,
    encoding: openiec61850_ethernet::apdu::SvNumericEncoding,
    policy: OpenIec61850L2Policy,
) -> i32 {
    boundary(|| {
        let vlan = if config.vlan_id == u16::MAX {
            None
        } else {
            Some(VlanId::new(config.vlan_id).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?)
        };
        let admission = Admission {
            interface: (config.interface_index != 0).then_some(config.interface_index),
            destination: MacAddress::new(config.destination),
            source: (policy.has_source == 1).then_some(MacAddress::new(policy.source)),
            vlan,
            app_id: config.app_id,
        };
        let identifier = unsafe { text(config.identifier, 129)? };
        let set = unsafe { text(config.data_set, 129)? };
        let mut runtime = EthernetRuntime::new(NoPort, 1, 1522, now_ms)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        match config.protocol {
            1 => {
                runtime
                    .add_goose(
                        admission,
                        identifier,
                        set,
                        config.entries,
                        GooseSubscriberConfig {
                            configuration_revision: config.revision,
                            maximum_time_allowed_to_live_ms: config.maximum_ttl_ms,
                            accept_simulation: policy.accept_simulation == 1,
                            accept_needs_commissioning: policy.accept_needs_commissioning == 1,
                        },
                    )
                    .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            }
            2 => {
                let layout = sample_layout(unsafe { bytes(config.sample_types, 1024)? })?;
                runtime
                    .add_sample_with_encoding(
                        admission,
                        identifier,
                        (!set.is_empty()).then_some(set),
                        layout,
                        SampledValuesSubscriberConfig {
                            configuration_revision: config.revision,
                            sample_count_wrap: config.sample_count_wrap,
                            max_sample_octets: 1400,
                            accept_unsynchronized: policy.accept_unsynchronized == 1,
                        },
                        encoding,
                    )
                    .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
            }
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        }
        unsafe { output(out, OpenIec61850L2Subscriber { runtime }) }
    })
}
/// Extended L2 callback. After the ordinary payload, SV delivers its smpSynch code and a
/// nullable pointer to eight grandmaster identity octets. GOOSE and expiry use zero/null.
/// All pointers are borrowed only until return. Return 1 to commit the observation.
pub type OpenIec61850L2ClockCallback =
    Option<unsafe extern "C" fn(*mut c_void, u32, u32, *const u8, usize, u8, *const u8) -> u8>;

struct ClockDelivery<F>(F);

impl<F: FnMut(u32, u32, &[u8], Option<SvClockAsdu<'_>>) -> bool> EthernetRuntimeHandler
    for ClockDelivery<F>
{
    fn deliver(&mut self, _: usize, event: Delivery<'_>) -> bool {
        match event {
            Delivery::Goose(pdu, _) => self.0(1, pdu.state_number, pdu.all_data, None),
            Delivery::Expired => self.0(3, 0, &[], None),
            Delivery::Sample(asdu, _) => self.0(
                2,
                u32::from(asdu.sample_count),
                asdu.sample,
                Some(SvClockAsdu {
                    asdu,
                    gm_identity: None,
                }),
            ),
        }
    }

    fn deliver_sample(
        &mut self,
        _: usize,
        row: SvClockAsdu<'_>,
        _: SampledValuesObservation,
    ) -> bool {
        self.0(
            2,
            u32::from(row.asdu.sample_count),
            row.asdu.sample,
            Some(row),
        )
    }
}
/// Feed one complete captured Ethernet frame (without FCS); frame copied within bounded storage.
/// Zero-length input advances TTL checks only. Timestamp is caller monotonic milliseconds.
/// # Safety
/// Live exclusive handle, valid frame span and non-reentrant bounded callback; context caller-owned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_feed(
    subscriber: *mut OpenIec61850L2Subscriber,
    frame: OpenIec61850Bytes,
    interface_index: u32,
    now_ms: u64,
    callback: OpenIec61850L2Callback,
    context: *mut c_void,
) -> i32 {
    let Some(callback) = callback else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        feed(
            subscriber,
            frame,
            interface_index,
            now_ms,
            |kind, count, data, _| callback(context, kind, count, data.as_ptr(), data.len()) == 1,
        )
    }
}
/// Feed an L2 subscription and expose each admitted SV sample's clock metadata.
/// The handle, filtering, retry and expiry behavior are shared with the ordinary feed.
/// # Safety
/// Live exclusive handle, valid frame span and non-reentrant callback. Callback pointers
/// are valid only during the call. Copy eight identity bytes before returning if needed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_feed_with_clock(
    subscriber: *mut OpenIec61850L2Subscriber,
    frame: OpenIec61850Bytes,
    interface_index: u32,
    now_ms: u64,
    callback: OpenIec61850L2ClockCallback,
    context: *mut c_void,
) -> i32 {
    let Some(callback) = callback else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        feed(
            subscriber,
            frame,
            interface_index,
            now_ms,
            |kind, count, data, row| {
                callback(
                    context,
                    kind,
                    count,
                    data.as_ptr(),
                    data.len(),
                    row.map_or(0, |r| r.asdu.synchronization.code()),
                    row.and_then(|r| r.gm_identity)
                        .map_or(std::ptr::null(), |id| id.as_ptr()),
                ) == 1
            },
        )
    }
}

/// Inline L2 delivery with the full admitted SV ASDU. The last two pointers
/// are null for GOOSE and expiry. All pointed-to bytes expire on callback return.
pub type OpenIec61850L2MetadataCallback = Option<
    unsafe extern "C" fn(
        *mut c_void,
        u32,
        u32,
        *const u8,
        usize,
        *const OpenIec61850SvEncodeAsdu,
        *const u8,
    ) -> u8,
>;

fn byte_view(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}

/// Feed a captured frame and expose all admitted SV fields in encoder-compatible form.
/// ASDU flags distinguish absent fields from present zero values. The last callback
/// argument points to eight gmIdentity bytes when present. Return 1 to accept.
/// # Safety
/// Live exclusive subscriber, readable frame and non-reentrant callback. The row,
/// its spans and the identity pointer are valid only during the callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_feed_with_metadata(
    subscriber: *mut OpenIec61850L2Subscriber,
    frame: OpenIec61850Bytes,
    interface_index: u32,
    now_ms: u64,
    callback: OpenIec61850L2MetadataCallback,
    context: *mut c_void,
) -> i32 {
    let Some(callback) = callback else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    unsafe {
        feed(
            subscriber,
            frame,
            interface_index,
            now_ms,
            |kind, count, data, row| {
                let metadata = row.map(|r| {
                    let a = r.asdu;
                    OpenIec61850SvEncodeAsdu {
                        stream_id: byte_view(a.stream_id.as_bytes()),
                        data_set: byte_view(a.data_set.unwrap_or_default().as_bytes()),
                        sample: byte_view(a.sample),
                        reference_time: a.reference_time.copied().unwrap_or_default(),
                        sample_count: a.sample_count,
                        configuration_revision: a.configuration_revision,
                        sample_rate: a.sample_rate.unwrap_or_default(),
                        sample_mode: a.sample_mode.unwrap_or_default(),
                        synchronization: a.synchronization.code(),
                        flags: u8::from(a.data_set.is_some())
                            | (u8::from(a.reference_time.is_some()) << 1)
                            | (u8::from(a.sample_rate.is_some()) << 2)
                            | (u8::from(a.sample_mode.is_some()) << 3),
                    }
                });
                callback(
                    context,
                    kind,
                    count,
                    data.as_ptr(),
                    data.len(),
                    metadata
                        .as_ref()
                        .map_or(std::ptr::null(), std::ptr::from_ref),
                    row.and_then(|r| r.gm_identity)
                        .map_or(std::ptr::null(), |id| id.as_ptr()),
                ) == 1
            },
        )
    }
}

/// Inline L2 delivery with an encoder-compatible GOOSE view. The final pointer
/// is null for SV and expiry; all pointed-to data expires on callback return.
pub type OpenIec61850L2GooseCallback = Option<
    unsafe extern "C" fn(
        *mut c_void,
        u32,
        u32,
        *const u8,
        usize,
        *const OpenIec61850GooseEncodeInput,
    ) -> u8,
>;

/// Feed a captured frame and expose all admitted GOOSE fields, including UTC
/// time quality and the optional goID. Return 1 to accept an event or expiry.
/// # Safety
/// Live exclusive subscriber, readable frame and bounded non-reentrant callback.
/// The metadata and its spans are borrowed only during the callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_feed_with_goose_metadata(
    subscriber: *mut OpenIec61850L2Subscriber,
    frame: OpenIec61850Bytes,
    interface_index: u32,
    now_ms: u64,
    callback: OpenIec61850L2GooseCallback,
    context: *mut c_void,
) -> i32 {
    let Some(callback) = callback else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let mut handler = |_: usize, event: Delivery<'_>| {
        let (kind, count, data, metadata) = match event {
            Delivery::Goose(p, _) => (
                1,
                p.state_number,
                p.all_data,
                Some(OpenIec61850GooseEncodeInput {
                    control_block_reference: byte_view(p.control_block_reference.as_bytes()),
                    data_set: byte_view(p.data_set.as_bytes()),
                    goose_id: byte_view(p.goose_id.unwrap_or_default().as_bytes()),
                    all_data: byte_view(p.all_data),
                    security: byte_view(p.security.unwrap_or_default()),
                    timestamp: *p.timestamp,
                    time_allowed_to_live_ms: p.time_allowed_to_live_ms,
                    state_number: p.state_number,
                    sequence_number: p.sequence_number,
                    configuration_revision: p.configuration_revision,
                    data_entry_count: p.data_entry_count,
                    simulation: u8::from(p.simulation),
                    needs_commissioning: u8::from(p.needs_commissioning),
                    has_goose_id: u8::from(p.goose_id.is_some()),
                    has_security: u8::from(p.security.is_some()),
                }),
            ),
            Delivery::Sample(a, _) => (2, u32::from(a.sample_count), a.sample, None),
            Delivery::Expired => (3, 0, &[][..], None),
        };
        unsafe {
            callback(
                context,
                kind,
                count,
                data.as_ptr(),
                data.len(),
                metadata
                    .as_ref()
                    .map_or(std::ptr::null(), std::ptr::from_ref),
            ) == 1
        }
    };
    unsafe { feed_handler(subscriber, frame, interface_index, now_ms, &mut handler) }
}

unsafe fn feed(
    subscriber: *mut OpenIec61850L2Subscriber,
    frame: OpenIec61850Bytes,
    interface_index: u32,
    now_ms: u64,
    callback: impl FnMut(u32, u32, &[u8], Option<SvClockAsdu<'_>>) -> bool,
) -> i32 {
    unsafe {
        feed_handler(
            subscriber,
            frame,
            interface_index,
            now_ms,
            &mut ClockDelivery(callback),
        )
    }
}

unsafe fn feed_handler(
    subscriber: *mut OpenIec61850L2Subscriber,
    frame: OpenIec61850Bytes,
    interface_index: u32,
    now_ms: u64,
    handler: &mut impl EthernetRuntimeHandler,
) -> i32 {
    boundary(|| {
        let frame = unsafe { bytes(frame, 1522)? };
        let subscriber = unsafe { handle(subscriber)? };
        let clock = Clock(now_ms);
        let result = subscriber.runtime.poll_with_handler(
            OperationContext::new(u64::MAX, &clock, &NeverCancel),
            now_ms,
            handler,
        );
        match result {
            Ok(Ok(_)) => {}
            _ => return Err(OPENIEC61850_STATUS_OPERATION_FAILED),
        }
        if !frame.is_empty() {
            subscriber
                .runtime
                .replay_with_handler(
                    &frame,
                    (interface_index != 0).then_some(interface_index),
                    now_ms,
                    handler,
                )
                .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        }
        Ok(())
    })
}
/// Destroy a multicast monitor; null is allowed.
/// # Safety
/// Unique live handle, no concurrent or callback-active invocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_l2_subscriber_destroy(
    subscriber: *mut OpenIec61850L2Subscriber,
) {
    if !subscriber.is_null() {
        drop(unsafe { Box::from_raw(subscriber) });
    }
}

pub(in crate::application) fn sample_layout(codes: Vec<u8>) -> Result<SampleLayout, i32> {
    let types = codes
        .into_iter()
        .map(|value| {
            crate::sv_samples::sample_type(value).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)
        })
        .collect::<Result<Vec<_>, _>>()?;
    SampleLayout::new(&types, 1400).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
}
