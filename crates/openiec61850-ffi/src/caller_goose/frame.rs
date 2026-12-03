//! Encode a pending original scheduler transaction with the original APDU/Ethernet codecs.
use super::{
    ARGUMENT, OK, OpenIec61850GooseArenaResult, RESOURCE, STATE, ranges_overlap, valid_byte_range,
    view,
};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OpenIec61850Bytes,
};
use core::{ffi::c_void, mem, ptr, slice, str};
use openiec61850_ethernet::{
    ApplicationPdu, EthernetFrame, EthernetLimits, GOOSE_ETHERTYPE, MacAddress, VlanId,
    VlanPriority, VlanTag,
    apdu::{ApduError, ApduLimits, encode_goose_apdu, goose_pdu_from_transmission},
    encode_application_pdu, encode_ethernet_frame,
    goose::GooseTransmission,
};

const FRAME_OCTETS: usize = 1522;
const APPLICATION_OCTETS: usize = 1500;
/// Required writable scratch for caller GOOSE frame encoding, independent of arena storage.
/// Scratch is reusable after the call; it is not a retained retry buffer.
pub const OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS: usize = 3022;
const _: () =
    assert!(OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS == FRAME_OCTETS + APPLICATION_OCTETS);

/// Borrowed payload, identity and Ethernet engineering for one pending GOOSE transmission.
/// Metadata (stNum/sqNum/confRev/TTL/flags) comes exclusively from the arena ticket.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850GoosePublishFrame {
    /// Multicast destination MAC. This profile does not guess an address from APPID.
    pub destination: [u8; 6],
    /// Nonzero unicast source MAC.
    pub source: [u8; 6],
    /// Explicit application ID.
    pub app_id: u16,
    /// Exactly 0 or 1. Absent VLAN requires all VLAN fields zero.
    pub has_vlan: u8,
    /// Three-bit priority.
    pub vlan_priority: u8,
    /// Exactly 0 or 1.
    pub vlan_drop_eligible: u8,
    /// 0..4094; VLAN ID zero is distinct from untagged frames.
    pub vlan_id: u16,
    /// Original control reference, bounded by the existing 256-byte APDU profile.
    pub control_block_reference: OpenIec61850Bytes,
    /// Original DataSet reference, same bound.
    pub data_set: OpenIec61850Bytes,
    /// Optional original goID, same bound; empty when has_goose_id=0.
    pub goose_id: OpenIec61850Bytes,
    /// Exactly 0 or 1.
    pub has_goose_id: u8,
    /// Caller-supplied original state-change UTC; no time conversion or clock read.
    pub timestamp: [u8; 8],
    /// Number of top-level MMS Data values in all_data (at most 256).
    pub data_entry_count: u32,
    /// Complete consecutive MMS Data values, validated by the original APDU encoder.
    /// Bound is 1400 bytes, subject to the total APDU bound of 1492 bytes.
    pub all_data: OpenIec61850Bytes,
}

pub(super) fn validate_link(frame: &OpenIec61850GoosePublishFrame) -> Result<Option<VlanTag>, i32> {
    if frame.has_vlan > 1
        || frame.vlan_drop_eligible > 1
        || frame.has_goose_id > 1
        || (frame.has_goose_id == 0 && frame.goose_id.length != 0)
        || (frame.has_vlan == 0
            && (frame.vlan_id != 0 || frame.vlan_priority != 0 || frame.vlan_drop_eligible != 0))
        || frame.source == [0; 6]
        || MacAddress::new(frame.source).is_multicast()
        || !MacAddress::new(frame.destination).is_multicast()
    {
        return Err(ARGUMENT);
    }
    let limits = ApduLimits::default();
    if [
        frame.control_block_reference,
        frame.data_set,
        frame.goose_id,
    ]
    .iter()
    .any(|span| span.length > limits.max_string_octets)
    {
        return Err(RESOURCE);
    }
    if frame.has_vlan == 0 {
        return Ok(None);
    }
    let vlan_id = VlanId::new(frame.vlan_id).ok_or(ARGUMENT)?;
    let priority = VlanPriority::new(frame.vlan_priority).ok_or(ARGUMENT)?;
    Ok(Some(VlanTag {
        vlan_id,
        priority,
        drop_eligible: frame.vlan_drop_eligible == 1,
    }))
}

pub(super) fn separate(regions: &[(*const u8, usize)]) -> bool {
    regions.iter().enumerate().all(|(i, a)| {
        regions[i + 1..]
            .iter()
            .all(|b| !ranges_overlap(a.0, a.1, b.0, b.1))
    })
}
pub(super) unsafe fn bytes<'a>(value: OpenIec61850Bytes) -> &'a [u8] {
    if value.length == 0 {
        &[]
    } else {
        // SAFETY: preflight establishes the complete readable extent and all writable separation.
        unsafe { slice::from_raw_parts(value.data, value.length) }
    }
}
fn apdu_error(error: ApduError) -> i32 {
    match error {
        ApduError::ResourceLimit(_) | ApduError::OutputTooSmall(_) => RESOURCE,
        _ => MALFORMED,
    }
}

/// Encode one complete unprotected Ethernet GOOSE frame from a matching pending due ticket.
/// Uses existing codecs, no allocator/clock/driver. Neither success nor error commits the ticket.
/// Scratch must contain at least OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS bytes and may
/// change on refusal. All other outputs are preserved on error except BUFFER_TOO_SMALL,
/// which writes only required. Success copies exactly required bytes without FCS/padding.
///
/// Encode once, retain the complete frame across WouldBlock, then commit only after driver
/// acceptance. Keep the identity stable across retries. For the basic arena also keep
/// the caller-supplied payload and state-change UTC stable.
/// Not-due, wrong/stale ticket or no pending preparation returns INVALID_STATE.
/// For a retained arena, the pending sample supplies payload, count and timestamp.
/// Pass empty all_data and zero count in the frame descriptor. If the frame identity
/// is bound, the engineering fields must match the binding.
/// # Safety
/// Initialized exclusive arena with its original address/length. All borrowed payload spans
/// are readable/stable for this call. Arena, whole scratch/output extents and required are
/// mutually disjoint; payload spans may overlap each other but must be disjoint from those
/// four regions. required is aligned/writable. No copies, concurrent access or reentrancy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_encode_frame(
    arena: *mut c_void,
    arena_bytes: usize,
    ticket: u64,
    mut frame: OpenIec61850GoosePublishFrame,
    workspace: *mut u8,
    workspace_capacity: usize,
    output: *mut u8,
    output_capacity: usize,
    required: *mut usize,
) -> i32 {
    let writable = [
        (arena.cast_const().cast(), arena_bytes),
        (workspace.cast_const(), workspace_capacity),
        (output.cast_const(), output_capacity),
        (required.cast_const().cast(), mem::size_of::<usize>()),
    ];
    let inputs = [
        frame.control_block_reference,
        frame.data_set,
        frame.goose_id,
        frame.all_data,
    ];
    if !required.is_aligned()
        || !separate(&writable)
        || writable.iter().any(|&(p, n)| !valid_byte_range(p, n))
        || inputs.iter().any(|v| {
            !valid_byte_range(v.data, v.length)
                || writable
                    .iter()
                    .any(|&(p, n)| ranges_overlap(v.data, v.length, p, n))
        })
    {
        return ARGUMENT;
    }
    if workspace_capacity < OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS {
        return RESOURCE;
    }
    let vlan = match validate_link(&frame) {
        Ok(vlan) => vlan,
        Err(status) => return status,
    };
    if frame.all_data.length > ApduLimits::default().max_data_octets || frame.data_entry_count > 256
    {
        return RESOURCE;
    }
    let state = match unsafe { view(arena, arena_bytes) } {
        Ok(state) => state,
        Err(status) => return status,
    };
    if state.pending.is_none() || state.result.ticket != ticket || state.result.due != 1 {
        return STATE;
    }
    let data = if state.magic == super::retained::MAGIC {
        if frame.all_data.length != 0 || frame.data_entry_count != 0 {
            return ARGUMENT;
        }
        let retained = unsafe { super::retained::payloads(arena) };
        if retained.frame_bound && !unsafe { super::frame_binding::matches(arena, &frame) } {
            return STATE;
        }
        let payload = retained.pending();
        frame.timestamp = payload.timestamp;
        frame.data_entry_count = payload.count;
        payload.data()
    } else {
        unsafe { bytes(frame.all_data) }
    };
    // SAFETY: preflight establishes complete writable scratch and stable readable payload spans.
    let scratch =
        unsafe { slice::from_raw_parts_mut(workspace, OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS) };
    let length = match unsafe { encode(&frame, state.result, vlan, data, scratch) } {
        Ok(n) => n,
        Err(status) => return status,
    };
    if output_capacity < length {
        unsafe {
            required.write(length);
        }
        return SMALL;
    }
    // SAFETY: complete output extent is writable, large enough and disjoint from scratch/required.
    unsafe {
        ptr::copy_nonoverlapping(scratch.as_ptr(), output, length);
        required.write(length);
    }
    OK
}

// Caller validates all input extents/separation before borrowing scratch or any payload.
pub(super) unsafe fn encode(
    frame: &OpenIec61850GoosePublishFrame,
    metadata: OpenIec61850GooseArenaResult,
    vlan: Option<VlanTag>,
    data: &[u8],
    scratch: &mut [u8],
) -> Result<usize, i32> {
    let limits = ApduLimits::default();
    let reference =
        str::from_utf8(unsafe { bytes(frame.control_block_reference) }).map_err(|_| MALFORMED)?;
    let data_set = str::from_utf8(unsafe { bytes(frame.data_set) }).map_err(|_| MALFORMED)?;
    let goose_id = if frame.has_goose_id == 1 {
        match str::from_utf8(unsafe { bytes(frame.goose_id) }) {
            Ok(v) => Some(v),
            Err(_) => return Err(MALFORMED),
        }
    } else {
        None
    };
    // SAFETY: complete distinct writable scratch and readable payload extents were preflighted.
    let (encoded, application) = scratch.split_at_mut(FRAME_OCTETS);
    let application = &mut application[..APPLICATION_OCTETS];
    let pdu = goose_pdu_from_transmission(
        reference,
        data_set,
        goose_id,
        &frame.timestamp,
        GooseTransmission {
            state_number: metadata.state_number,
            sequence_number: metadata.sequence_number,
            configuration_revision: metadata.configuration_revision,
            time_allowed_to_live_ms: metadata.time_allowed_to_live_ms,
            simulation: metadata.simulation == 1,
            needs_commissioning: metadata.needs_commissioning == 1,
        },
        frame.data_entry_count,
        data,
    );
    let apdu_length = encode_goose_apdu(pdu, encoded, limits).map_err(apdu_error)?;
    let application_length = encode_application_pdu(
        ApplicationPdu {
            app_id: frame.app_id,
            reserved_1: 0,
            reserved_2: 0,
            apdu: &encoded[..apdu_length],
        },
        application,
        limits.max_apdu_octets,
    )
    .map_err(|_| RESOURCE)?;
    let length = encode_ethernet_frame(
        EthernetFrame {
            destination: MacAddress::new(frame.destination),
            source: MacAddress::new(frame.source),
            vlan,
            ether_type: GOOSE_ETHERTYPE,
            payload: &application[..application_length],
        },
        encoded,
        EthernetLimits::default(),
    )
    .map_err(|_| RESOURCE)?;
    Ok(length)
}
