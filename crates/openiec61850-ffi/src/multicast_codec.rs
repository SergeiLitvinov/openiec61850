//! Stateless frame codecs over the library APDU codecs; no I/O or heap allocation.
//! IEC 61850-8-1/9-2 Ed.2.1; PROVISIONAL, explicit SV numeric profiles.
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL,
    OPENIEC61850_STATUS_INCOMPLETE_INPUT as INCOMPLETE,
    OPENIEC61850_STATUS_INVALID_ARGUMENT as INVALID,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OPENIEC61850_STATUS_OK as OK,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, OpenIec61850Bytes, OpenIec61850FrameSpan,
    ranges_overlap, valid_byte_range,
};
use openiec61850_ber::{DecodeLimits, DecodePolicy, decode_tlv_with_limits};
use openiec61850_ethernet::{
    EthernetLimits,
    apdu::{
        ApduError, ApduLimits, GoosePdu, SampledValuesAsdu, SvClockAsdu, SvNumericEncoding,
        decode_sampled_values_apdu_with_encoding, encode_goose_apdu, encode_sv_clock_asdus,
    },
    decode_application_pdu, decode_ethernet_frame,
    sampled_values::SampleSynchronization,
};
use std::{mem::size_of, slice};

/// Canonical nonnegative BER integer SV profile (historical Rust API behavior).
pub const OPENIEC61850_SV_NUMERIC_BER: u32 = 0;
/// Explicit unsigned fixed widths: smpCnt/rate/mode 2, confRev 4, smpSynch 1.
pub const OPENIEC61850_SV_NUMERIC_FIXED: u32 = 1;
/// Fixed widths with a one-byte smpMod for peers that require it.
pub const OPENIEC61850_SV_NUMERIC_FIXED_MODE8: u32 = 2;

/// Limits shared by stateless multicast codecs. All fields must be nonzero.
/// Frame bound cannot exceed 65553 bytes; SV encoding accepts at most 64 ASDUs.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850MulticastLimits {
    /// Maximum complete captured or encoded frame bytes.
    pub max_frame_octets: usize,
    /// Maximum APDU bytes, excluding Ethernet and common application headers.
    pub max_apdu_octets: usize,
    /// Maximum identifier or reference bytes.
    pub max_string_octets: usize,
    /// Maximum GOOSE entries or SV ASDUs.
    pub max_entries: usize,
    /// Maximum allData or sample payload bytes.
    pub max_data_octets: usize,
}
impl OpenIec61850MulticastLimits {
    fn apdu(self) -> Result<ApduLimits, i32> {
        if self.max_frame_octets < 22
            || self.max_frame_octets > 65553
            || self.max_apdu_octets == 0
            || self.max_apdu_octets > 65527
            || self.max_string_octets == 0
            || self.max_entries == 0
            || self.max_data_octets == 0
        {
            return Err(INVALID);
        }
        Ok(ApduLimits {
            max_apdu_octets: self.max_apdu_octets,
            max_string_octets: self.max_string_octets,
            max_entries: self.max_entries,
            max_data_octets: self.max_data_octets,
        })
    }
}
/// Ethernet/common application metadata; no FCS or padding is generated.
/// Boolean flags are 0/1. VLAN id 0..4094, priority 0..7.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenIec61850MulticastHeader {
    /// Destination MAC in network order.
    pub destination: [u8; 6],
    /// Source MAC in network order.
    pub source: [u8; 6],
    /// Application identifier.
    pub app_id: u16,
    /// First common-header reserved word; preserved verbatim.
    pub reserved_1: u16,
    /// Second common-header reserved word; preserved verbatim.
    pub reserved_2: u16,
    /// VLAN identifier, 0..4094.
    pub vlan_id: u16,
    /// One for a single VLAN tag; zero otherwise.
    pub has_vlan: u8,
    /// VLAN priority, 0..7.
    pub vlan_priority: u8,
    /// VLAN DEI bit, 0 or 1.
    pub vlan_drop_eligible: u8,
}
/// Borrowed GOOSE encoding input. all_data contains complete concatenated MMS Data TLVs.
/// Optional presence flags distinguish absent from present-empty security.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850GooseEncodeInput {
    /// GOOSE control block reference bytes.
    pub control_block_reference: OpenIec61850Bytes,
    /// Data-set reference bytes.
    pub data_set: OpenIec61850Bytes,
    /// Optional GOOSE identifier bytes.
    pub goose_id: OpenIec61850Bytes,
    /// Complete concatenated MMS Data TLVs.
    pub all_data: OpenIec61850Bytes,
    /// Optional security field bytes; authentication is not performed.
    pub security: OpenIec61850Bytes,
    /// Eight IEC UTC timestamp octets.
    pub timestamp: [u8; 8],
    /// Advertised time allowed to live in milliseconds.
    pub time_allowed_to_live_ms: u32,
    /// State counter stNum.
    pub state_number: u32,
    /// Retransmission counter sqNum.
    pub sequence_number: u32,
    /// Configuration revision confRev.
    pub configuration_revision: u32,
    /// Declared number of allData TLVs.
    pub data_entry_count: u32,
    /// Simulation flag, 0 or 1.
    pub simulation: u8,
    /// Needs-commissioning flag, 0 or 1.
    pub needs_commissioning: u8,
    /// One when goose_id is present.
    pub has_goose_id: u8,
    /// One when security is present, including empty.
    pub has_security: u8,
}
/// Borrowed SV ASDU input; sample bytes have application-selected layout, not a fixed channel count.
/// Flags: bit 0=data set, 1=reference time, 2=sample rate, 3=sample mode. Other bits invalid.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850SvEncodeAsdu {
    /// Stream identifier svID.
    pub stream_id: OpenIec61850Bytes,
    /// Data-set reference bytes.
    pub data_set: OpenIec61850Bytes,
    /// Raw sample payload bytes, without layout interpretation.
    pub sample: OpenIec61850Bytes,
    /// Optional eight-octet IEC UTC reference time.
    pub reference_time: [u8; 8],
    /// Configuration revision confRev.
    pub configuration_revision: u32,
    /// Sample counter smpCnt.
    pub sample_count: u16,
    /// Optional sample rate smpRate.
    pub sample_rate: u16,
    /// Optional sample mode smpMod.
    pub sample_mode: u16,
    /// Synchronization: 0=none, 1=local, 2=global.
    pub synchronization: u8,
    /// Presence bits: 0=data set, 1=reference time, 2=sample rate, 3=sample mode.
    pub flags: u8,
}
/// Decoded SV ASDU. All spans refer to the immutable original frame; no pointer is retained.
/// fields[0..9] are value spans for tags 0..8; flags indicate optional field presence.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenIec61850SvDecodedAsdu {
    /// Original-frame value spans for ASDU context tags 0..8.
    pub fields: [OpenIec61850FrameSpan; 9],
    /// Optional eight-octet IEC UTC reference time.
    pub reference_time: [u8; 8],
    /// Configuration revision confRev.
    pub configuration_revision: u32,
    /// Sample counter smpCnt.
    pub sample_count: u16,
    /// Optional sample rate smpRate.
    pub sample_rate: u16,
    /// Optional sample mode smpMod.
    pub sample_mode: u16,
    /// Synchronization: 0=none, 1=local, 2=global.
    pub synchronization: u8,
    /// Presence bits: 0=data set, 1=reference time, 2=sample rate, 3=sample mode.
    pub flags: u8,
}
/// SV frame metadata; trailing bytes are uninterpreted capture padding/FCS.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenIec61850SvDecodedFrame {
    /// Ethernet and common application metadata.
    pub header: OpenIec61850MulticastHeader,
    /// Validated ASDU count and required output capacity.
    pub asdu_count: usize,
    /// Original-frame noASDU value span.
    pub count_field: OpenIec61850FrameSpan,
    /// Uninterpreted bytes after declared common-header length.
    pub trailing: OpenIec61850FrameSpan,
}
pub(crate) fn profile(value: u32) -> Result<SvNumericEncoding, i32> {
    match value {
        OPENIEC61850_SV_NUMERIC_BER => Ok(SvNumericEncoding::BerInteger),
        OPENIEC61850_SV_NUMERIC_FIXED => Ok(SvNumericEncoding::FixedWidth),
        OPENIEC61850_SV_NUMERIC_FIXED_MODE8 => Ok(SvNumericEncoding::FixedWidthMode8),
        _ => Err(INVALID),
    }
}
fn status(error: ApduError) -> i32 {
    match error {
        ApduError::OutputTooSmall(_) => SMALL,
        ApduError::ResourceLimit(_) | ApduError::LengthOverflow => LIMIT,
        ApduError::Ber(e) => crate::decode_status(e),
        _ => MALFORMED,
    }
}
fn range<T>(p: *const T, n: usize) -> bool {
    n.checked_mul(size_of::<T>())
        .is_some_and(|size| (n == 0 || p.is_aligned()) && valid_byte_range(p.cast(), size))
}
fn disjoint(a: (*const u8, usize), b: (*const u8, usize)) -> bool {
    !ranges_overlap(a.0, a.1, b.0, b.1)
}
unsafe fn bytes<'a>(b: OpenIec61850Bytes) -> &'a [u8] {
    if b.length == 0 {
        &[]
    } else {
        // SAFETY: validated extent; the caller keeps readable input stable for the call.
        unsafe { slice::from_raw_parts(b.data, b.length) }
    }
}
fn span(input: &[u8], value: &[u8]) -> OpenIec61850FrameSpan {
    OpenIec61850FrameSpan {
        offset: value.as_ptr().addr() - input.as_ptr().addr(),
        length: value.len(),
    }
}
fn input_ok(b: OpenIec61850Bytes, output: *mut u8, capacity: usize, written: *mut usize) -> bool {
    range(b.data, b.length)
        && disjoint((b.data, b.length), (output, capacity))
        && disjoint((b.data, b.length), (written.cast(), size_of::<usize>()))
}
fn output_ok(output: *mut u8, capacity: usize, written: *mut usize) -> bool {
    range(output, capacity)
        && range(written, 1)
        && disjoint((output, capacity), (written.cast(), size_of::<usize>()))
}
fn frame_header(
    header: OpenIec61850MulticastHeader,
    ether_type: u16,
) -> Result<([u8; 26], usize), i32> {
    use openiec61850_ethernet::{
        EthernetFrame, MacAddress, VlanId, VlanPriority, VlanTag, encode_ethernet_frame,
    };
    if header.has_vlan > 1
        || header.vlan_drop_eligible > 1
        || header.vlan_priority > 7
        || header.vlan_id > 4094
    {
        return Err(INVALID);
    }
    let vlan = if header.has_vlan == 1 {
        Some(VlanTag {
            priority: VlanPriority::new(header.vlan_priority).ok_or(INVALID)?,
            vlan_id: VlanId::new(header.vlan_id).ok_or(INVALID)?,
            drop_eligible: header.vlan_drop_eligible != 0,
        })
    } else {
        None
    };
    let mut encoded = [0; 26];
    let n = encode_ethernet_frame(
        EthernetFrame {
            destination: MacAddress::new(header.destination),
            source: MacAddress::new(header.source),
            vlan,
            ether_type,
            payload: &[],
        },
        &mut encoded,
        EthernetLimits {
            max_frame_octets: 26,
            max_payload_octets: 8,
        },
    )
    .map_err(|_| INVALID)?;
    encoded[n..n + 2].copy_from_slice(&header.app_id.to_be_bytes());
    encoded[n + 4..n + 6].copy_from_slice(&header.reserved_1.to_be_bytes());
    encoded[n + 6..n + 8].copy_from_slice(&header.reserved_2.to_be_bytes());
    Ok((encoded, n + 8))
}
unsafe fn encode_frame(
    limits: OpenIec61850MulticastLimits,
    header: OpenIec61850MulticastHeader,
    ether_type: u16,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
    encode: impl Fn(&mut [u8]) -> Result<usize, ApduError>,
) -> i32 {
    let (mut prefix, start) = match frame_header(header, ether_type) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let apdu_size = match encode(&mut []) {
        Err(ApduError::OutputTooSmall(n)) => n,
        Err(e) => return status(e),
        Ok(_) => return MALFORMED,
    };
    let total = start + apdu_size;
    if total > limits.max_frame_octets || apdu_size > 65527 {
        return LIMIT;
    }
    if capacity < total {
        // SAFETY: validated writable metadata, disjoint from all inputs and output.
        unsafe { written.write(total) };
        return SMALL;
    }
    // SAFETY: validated writable capacity disjoint from every borrowed input.
    let target = unsafe { slice::from_raw_parts_mut(output, total) };
    // Preflight above validated the entire APDU; storage now has exact required capacity.
    if let Err(e) = encode(&mut target[start..]) {
        return status(e);
    }
    let wire_len = u16::try_from(apdu_size + 8).expect("bounded application length");
    prefix[start - 6..start - 4].copy_from_slice(&wire_len.to_be_bytes());
    target[..start].copy_from_slice(&prefix[..start]);
    // SAFETY: validated disjoint writable metadata.
    unsafe { written.write(total) };
    OK
}
/// Encode a complete GOOSE frame without allocation. Null/0 output queries required size.
/// SMALL updates written only; all other errors leave output and written untouched.
/// # Safety
/// All spans must be valid and stable for the call, disjoint from writable output/written.
/// written must be aligned and writable; no input pointers are retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_encode_frame(
    limits: OpenIec61850MulticastLimits,
    header: OpenIec61850MulticastHeader,
    input: OpenIec61850GooseEncodeInput,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    let limits_apdu = match limits.apdu() {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !output_ok(output, capacity, written)
        || [
            input.simulation,
            input.needs_commissioning,
            input.has_goose_id,
            input.has_security,
        ]
        .iter()
        .any(|v| *v > 1)
        || ![
            input.control_block_reference,
            input.data_set,
            input.goose_id,
            input.all_data,
            input.security,
        ]
        .into_iter()
        .all(|b| input_ok(b, output, capacity, written))
    {
        return INVALID;
    }
    // SAFETY: all borrowed extents validated above and guaranteed readable by caller.
    let (reference, dataset, id, data, security) = unsafe {
        (
            bytes(input.control_block_reference),
            bytes(input.data_set),
            bytes(input.goose_id),
            bytes(input.all_data),
            bytes(input.security),
        )
    };
    let (Ok(reference), Ok(dataset), Ok(id)) = (
        std::str::from_utf8(reference),
        std::str::from_utf8(dataset),
        std::str::from_utf8(id),
    ) else {
        return MALFORMED;
    };
    let pdu = GoosePdu {
        control_block_reference: reference,
        data_set: dataset,
        goose_id: (input.has_goose_id != 0).then_some(id),
        security: (input.has_security != 0).then_some(security),
        all_data: data,
        timestamp: &input.timestamp,
        time_allowed_to_live_ms: input.time_allowed_to_live_ms,
        state_number: input.state_number,
        sequence_number: input.sequence_number,
        configuration_revision: input.configuration_revision,
        data_entry_count: input.data_entry_count,
        simulation: input.simulation != 0,
        needs_commissioning: input.needs_commissioning != 0,
    };
    // SAFETY: disjoint inputs/output and valid writable storage verified above.
    unsafe {
        encode_frame(limits, header, 0x88b8, output, capacity, written, |out| {
            encode_goose_apdu(pdu, out, limits_apdu)
        })
    }
}
/// Encode 1..64 SV ASDUs without allocation, retaining raw sample payloads and optional fields.
/// Null/0 output queries capacity; SMALL updates written only. Other failures leave outputs untouched.
/// # Safety
/// ASDUs and all referenced spans must be aligned/readable/stable and disjoint from output/written.
/// Output and written must be valid, writable and mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sv_encode_frame(
    limits: OpenIec61850MulticastLimits,
    header: OpenIec61850MulticastHeader,
    numeric_profile: u32,
    input: *const OpenIec61850SvEncodeAsdu,
    count: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    // SAFETY: same caller obligations as the shared implementation.
    unsafe {
        encode_sv_frame(
            limits,
            header,
            numeric_profile,
            input,
            std::ptr::null(),
            count,
            output,
            capacity,
            written,
        )
    }
}
/// Encode SV with one optional grandmaster identity per ASDU. Supply a parallel array
/// of count byte spans. Length zero means absent, length eight preserves all octets.
/// Null/0 output queries capacity. SMALL updates written only.
/// # Safety
/// All input extents must be readable, aligned and disjoint from output and written.
/// Output and written must be writable and mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sv_encode_frame_with_clock(
    limits: OpenIec61850MulticastLimits,
    header: OpenIec61850MulticastHeader,
    numeric_profile: u32,
    input: *const OpenIec61850SvEncodeAsdu,
    identities: *const OpenIec61850Bytes,
    count: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    if identities.is_null() {
        return INVALID;
    }
    // SAFETY: shared implementation checks extents and overlap before writing.
    unsafe {
        encode_sv_frame(
            limits,
            header,
            numeric_profile,
            input,
            identities,
            count,
            output,
            capacity,
            written,
        )
    }
}
#[allow(
    clippy::too_many_arguments,
    reason = "Keep explicit arguments and the existing call signature"
)]
unsafe fn encode_sv_frame(
    limits: OpenIec61850MulticastLimits,
    header: OpenIec61850MulticastHeader,
    numeric_profile: u32,
    input: *const OpenIec61850SvEncodeAsdu,
    identities: *const OpenIec61850Bytes,
    count: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    let apdu = match limits.apdu() {
        Ok(v) => v,
        Err(e) => return e,
    };
    let encoding = match profile(numeric_profile) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if count == 0 || count > 64 || count > limits.max_entries {
        return LIMIT;
    }
    if !output_ok(output, capacity, written)
        || !range(input, count)
        || !disjoint(
            (input.cast(), count * size_of::<OpenIec61850SvEncodeAsdu>()),
            (output, capacity),
        )
        || !disjoint(
            (input.cast(), count * size_of::<OpenIec61850SvEncodeAsdu>()),
            (written.cast(), size_of::<usize>()),
        )
    {
        return INVALID;
    }
    // SAFETY: checked array extent and alignment with caller-owned stable readable objects.
    let input = unsafe { slice::from_raw_parts(input, count) };
    let clocks = if identities.is_null() {
        None
    } else {
        let extent = (identities.cast(), count * size_of::<OpenIec61850Bytes>());
        if !range(identities, count)
            || !disjoint(extent, (output, capacity))
            || !disjoint(extent, (written.cast(), size_of::<usize>()))
        {
            return INVALID;
        }
        // SAFETY: caller's readable span descriptors were checked above.
        Some(unsafe { slice::from_raw_parts(identities, count) })
    };
    let empty = SampledValuesAsdu {
        stream_id: "",
        data_set: None,
        sample_count: 0,
        configuration_revision: 0,
        reference_time: None,
        synchronization: SampleSynchronization::None,
        sample_rate: None,
        sample: &[],
        sample_mode: None,
    };
    let mut asdus = [SvClockAsdu {
        asdu: empty,
        gm_identity: None,
    }; 64];
    for (index, (source, target)) in input.iter().zip(&mut asdus).enumerate() {
        if let Some(ids) = clocks {
            let id = ids[index];
            if !matches!(id.length, 0 | 8) || !input_ok(id, output, capacity, written) {
                return INVALID;
            }
            if id.length == 8 {
                // SAFETY: checked readable eight-byte extent, disjoint from mutable outputs.
                target.gm_identity = Some(unsafe { &*id.data.cast::<[u8; 8]>() });
            }
        }
        let Some(synchronization) = SampleSynchronization::from_code(source.synchronization) else {
            return INVALID;
        };
        if source.flags & !15 != 0
            || ![source.stream_id, source.data_set, source.sample]
                .into_iter()
                .all(|b| input_ok(b, output, capacity, written))
        {
            return INVALID;
        }
        // SAFETY: checked extents, valid stable readable caller memory, no alias with output.
        let (id, ds, sample) = unsafe {
            (
                bytes(source.stream_id),
                bytes(source.data_set),
                bytes(source.sample),
            )
        };
        let (Ok(id), Ok(ds)) = (std::str::from_utf8(id), std::str::from_utf8(ds)) else {
            return MALFORMED;
        };
        target.asdu = SampledValuesAsdu {
            stream_id: id,
            data_set: (source.flags & 1 != 0).then_some(ds),
            reference_time: (source.flags & 2 != 0).then_some(&source.reference_time),
            sample_rate: (source.flags & 4 != 0).then_some(source.sample_rate),
            sample_mode: (source.flags & 8 != 0).then_some(source.sample_mode),
            synchronization,
            sample_count: source.sample_count,
            configuration_revision: source.configuration_revision,
            sample,
        };
    }
    // SAFETY: validated all nested inputs before creating any writable output view.
    unsafe {
        encode_frame(limits, header, 0x88ba, output, capacity, written, |out| {
            encode_sv_clock_asdus(&asdus[..count], out, apdu, encoding)
        })
    }
}
/// Decode complete SV Ethernet frames without allocation or subscriber filtering.
/// A null/0 ASDU array queries required count; SMALL writes only result. Other errors write nothing.
/// Original frame remains immutable. fields spans expose encoded values, including raw sample bytes.
/// # Safety
/// Input, ASDU output array and result must have valid, aligned, disjoint extents.
/// No pointers are retained. The caller owns the original frame for as long as spans are used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sv_decode_frame(
    limits: OpenIec61850MulticastLimits,
    numeric_profile: u32,
    input: *const u8,
    length: usize,
    output: *mut OpenIec61850SvDecodedAsdu,
    capacity: usize,
    result: *mut OpenIec61850SvDecodedFrame,
) -> i32 {
    // SAFETY: caller supplies the documented extents; the shared decoder validates them.
    unsafe {
        decode_sv_frame(
            limits,
            numeric_profile,
            input,
            length,
            output,
            None,
            capacity,
            result,
        )
    }
}
/// Decode SV samples and return one grandmaster identity span per ASDU.
/// An absent identity has length zero. A present identity spans eight original frame bytes.
/// A capacity query uses two null arrays and zero capacity. SMALL writes only result.
/// # Safety
/// Input, both output arrays and result must have valid, aligned, disjoint extents.
/// The input must remain valid while the returned spans are used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_sv_decode_frame_with_clock(
    limits: OpenIec61850MulticastLimits,
    numeric_profile: u32,
    input: *const u8,
    length: usize,
    output: *mut OpenIec61850SvDecodedAsdu,
    identities: *mut OpenIec61850FrameSpan,
    capacity: usize,
    result: *mut OpenIec61850SvDecodedFrame,
) -> i32 {
    // SAFETY: the shared decoder validates both arrays before writing either.
    unsafe {
        decode_sv_frame(
            limits,
            numeric_profile,
            input,
            length,
            output,
            Some(identities),
            capacity,
            result,
        )
    }
}
#[allow(
    clippy::too_many_lines,
    clippy::manual_let_else,
    reason = "ordered FFI validation and atomic two-pass decoding"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "Keep explicit arguments and the existing call signature"
)]
unsafe fn decode_sv_frame(
    limits: OpenIec61850MulticastLimits,
    numeric_profile: u32,
    input: *const u8,
    length: usize,
    output: *mut OpenIec61850SvDecodedAsdu,
    identities: Option<*mut OpenIec61850FrameSpan>,
    capacity: usize,
    result: *mut OpenIec61850SvDecodedFrame,
) -> i32 {
    let apdu_limits = match limits.apdu() {
        Ok(v) => v,
        Err(e) => return e,
    };
    let encoding = match profile(numeric_profile) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !range(input, length) || !range(output, capacity) || !range(result, 1) {
        return INVALID;
    }
    let out = (
        output.cast_const().cast(),
        capacity * size_of::<OpenIec61850SvDecodedAsdu>(),
    );
    let meta = (
        result.cast_const().cast(),
        size_of::<OpenIec61850SvDecodedFrame>(),
    );
    if !disjoint((input, length), out) || !disjoint((input, length), meta) || !disjoint(out, meta) {
        return INVALID;
    }
    if let Some(ids) = identities {
        if !range(ids, capacity) {
            return INVALID;
        }
        let spans = (
            ids.cast_const().cast(),
            capacity * size_of::<OpenIec61850FrameSpan>(),
        );
        if !disjoint(spans, out) || !disjoint(spans, meta) || !disjoint(spans, (input, length)) {
            return INVALID;
        }
    }
    if length > limits.max_frame_octets {
        return LIMIT;
    }
    if length < 22 {
        return INCOMPLETE;
    }
    // SAFETY: checked readable input extent; caller keeps it stable throughout decoding.
    let input = unsafe { slice::from_raw_parts(input, length) };
    let frame = match decode_ethernet_frame(
        input,
        EthernetLimits {
            max_frame_octets: limits.max_frame_octets,
            max_payload_octets: limits.max_frame_octets,
        },
    ) {
        Ok(v) => v,
        Err(_) => return MALFORMED,
    };
    if frame.ether_type != 0x88ba || frame.payload.len() < 8 {
        return MALFORMED;
    }
    let declared = usize::from(u16::from_be_bytes([frame.payload[2], frame.payload[3]]));
    if declared > frame.payload.len() {
        return INCOMPLETE;
    }
    if declared < 8 {
        return MALFORMED;
    }
    let app = match decode_application_pdu(&frame.payload[..declared], limits.max_apdu_octets) {
        Ok(v) => v,
        Err(_) => return MALFORMED,
    };
    let pdu = match decode_sampled_values_apdu_with_encoding(app.apdu, apdu_limits, encoding) {
        Ok(v) => v,
        Err(e) => return status(e),
    };
    // Strict parser has validated the complete PDU before any caller output is changed.

    let tlv = |data| {
        decode_tlv_with_limits(
            data,
            DecodePolicy::Strict,
            DecodeLimits {
                max_depth: 8,
                max_value_len: limits.max_apdu_octets,
            },
        )
    };
    let (outer, _) = match tlv(app.apdu) {
        Ok(v) => v,
        Err(_) => return MALFORMED,
    };
    let (count, rest) = match tlv(outer.value) {
        Ok(v) => v,
        Err(_) => return MALFORMED,
    };
    let (collection, _) = match tlv(rest) {
        Ok(v) => v,
        Err(_) => return MALFORMED,
    };
    let meta_value = OpenIec61850SvDecodedFrame {
        header: OpenIec61850MulticastHeader {
            destination: frame.destination.octets(),
            source: frame.source.octets(),
            app_id: app.app_id,
            reserved_1: app.reserved_1,
            reserved_2: app.reserved_2,
            has_vlan: u8::from(frame.vlan.is_some()),
            vlan_id: frame.vlan.map_or(0, |v| v.vlan_id.get()),
            vlan_priority: frame.vlan.map_or(0, |v| v.priority.get()),
            vlan_drop_eligible: frame.vlan.map_or(0, |v| u8::from(v.drop_eligible)),
        },
        asdu_count: pdu.asdu_count as usize,
        count_field: span(input, count.value),
        trailing: span(input, &frame.payload[declared..]),
    };
    // SAFETY: aligned writable result is disjoint from all borrowed data.
    unsafe { result.write(meta_value) };
    if capacity < meta_value.asdu_count {
        return SMALL;
    }
    let mut remaining = collection.value;
    for (index, row) in pdu.asdus_with_gm_identity().enumerate() {
        let Ok(row) = row else { return MALFORMED };
        let asdu = row.asdu;
        let Ok((sequence, rest)) = tlv(remaining) else {
            return MALFORMED;
        };
        remaining = rest;
        let mut fields = [OpenIec61850FrameSpan::default(); 9];
        let mut raw = sequence.value;
        while !raw.is_empty() {
            let Ok((field, rest)) = tlv(raw) else {
                return MALFORMED;
            };
            raw = rest;
            if let Some(slot) = fields.get_mut(field.tag.number as usize) {
                *slot = span(input, field.value);
            }
        }
        let value = OpenIec61850SvDecodedAsdu {
            fields,
            reference_time: asdu.reference_time.copied().unwrap_or([0; 8]),
            configuration_revision: asdu.configuration_revision,
            sample_count: asdu.sample_count,
            sample_rate: asdu.sample_rate.unwrap_or(0),
            sample_mode: asdu.sample_mode.unwrap_or(0),
            synchronization: asdu.synchronization.code(),
            flags: u8::from(asdu.data_set.is_some())
                | u8::from(asdu.reference_time.is_some()) << 1
                | u8::from(asdu.sample_rate.is_some()) << 2
                | u8::from(asdu.sample_mode.is_some()) << 3,
        };
        // SAFETY: prevalidated caller array capacity holds every decoded ASDU.
        unsafe { output.add(index).write(value) };
        if let Some(ids) = identities {
            let identity = row
                .gm_identity
                .map_or_else(OpenIec61850FrameSpan::default, |id| span(input, id));
            // SAFETY: this disjoint span array has the same validated capacity as output.
            unsafe { ids.add(index).write(identity) };
        }
    }
    OK
}

#[cfg(test)]
mod tests;
