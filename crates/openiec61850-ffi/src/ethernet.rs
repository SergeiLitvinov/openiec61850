//! C ABI for bounded Ethernet frame decoding.
//!
//! Standard baselines: IEC 61850-8-1:2011+A1:2020 CSV Edition 2.1 and IEEE 802.1Q-2022.
//! Verification: `PROVISIONAL`.

use std::mem;
use std::ptr;
use std::slice;

use openiec61850_ethernet::{EthernetError, EthernetLimits, decode_ethernet_frame};

use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INCOMPLETE_INPUT,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_OK, OPENIEC61850_STATUS_RESOURCE_LIMIT, ranges_overlap, valid_byte_range,
};

/// Resource limits for C Ethernet frame decoding.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850EthernetConfig {
    /// Maximum complete frame size excluding FCS.
    pub max_frame_octets: usize,
    /// Maximum decoded payload size.
    pub max_payload_octets: usize,
}

/// Metadata returned for one decoded Ethernet frame.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850EthernetFrameResult {
    /// Destination MAC in wire order.
    pub destination: [u8; 6],
    /// Source MAC in wire order.
    pub source: [u8; 6],
    /// Payload EtherType after an optional VLAN tag.
    pub ether_type: u16,
    /// One when an IEEE 802.1Q tag was present.
    pub has_vlan: u8,
    /// VLAN priority code point, or zero without a tag.
    pub vlan_priority: u8,
    /// VLAN drop-eligible indicator, or zero without a tag.
    pub vlan_drop_eligible: u8,
    /// Reserved for ABI-compatible extension; always zero.
    pub reserved_0: u8,
    /// VLAN identifier, or zero without a tag.
    pub vlan_id: u16,
    /// Decoded payload length and required output capacity.
    pub payload_octets: usize,
}

/// Decodes one Ethernet frame and copies its payload into caller-owned storage.
///
/// No payload bytes are written on failure. `result` is initialized on success and
/// `OPENIEC61850_STATUS_BUFFER_TOO_SMALL`.
///
/// # Safety
///
/// `result` must be valid, aligned, and writable. Non-zero input/output lengths require valid
/// readable/writable pointers for those extents. Input, output, and result ranges must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ethernet_decode_frame(
    config: OpenIec61850EthernetConfig,
    input: *const u8,
    input_octets: usize,
    output: *mut u8,
    output_capacity: usize,
    result: *mut OpenIec61850EthernetFrameResult,
) -> i32 {
    let result_octets = mem::size_of::<OpenIec61850EthernetFrameResult>();
    if result.is_null()
        || !result.is_aligned()
        || !valid_byte_range(input, input_octets)
        || !valid_byte_range(output.cast_const(), output_capacity)
        || !valid_byte_range(result.cast::<u8>(), result_octets)
        || ranges_overlap(input, input_octets, output.cast_const(), output_capacity)
        || ranges_overlap(input, input_octets, result.cast::<u8>(), result_octets)
        || ranges_overlap(
            output.cast_const(),
            output_capacity,
            result.cast::<u8>(),
            result_octets,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }

    let input = if input_octets == 0 {
        &[]
    } else {
        // SAFETY: the checked caller contract provides a readable non-null extent.
        unsafe { slice::from_raw_parts(input, input_octets) }
    };
    let frame = match decode_ethernet_frame(
        input,
        EthernetLimits {
            max_frame_octets: config.max_frame_octets,
            max_payload_octets: config.max_payload_octets,
        },
    ) {
        Ok(frame) => frame,
        Err(error) => return ethernet_status(error),
    };
    let vlan = frame.vlan;
    let frame_result = OpenIec61850EthernetFrameResult {
        destination: frame.destination.octets(),
        source: frame.source.octets(),
        ether_type: frame.ether_type,
        has_vlan: u8::from(vlan.is_some()),
        vlan_priority: vlan.map_or(0, |tag| tag.priority.get()),
        vlan_drop_eligible: vlan.map_or(0, |tag| u8::from(tag.drop_eligible)),
        reserved_0: 0,
        vlan_id: vlan.map_or(0, |tag| tag.vlan_id.get()),
        payload_octets: frame.payload.len(),
    };
    if output_capacity < frame.payload.len() {
        // SAFETY: the checked caller contract provides one writable aligned result.
        unsafe { result.write(frame_result) };
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if !frame.payload.is_empty() {
        // SAFETY: capacity is sufficient and input/output overlap was rejected.
        unsafe { ptr::copy_nonoverlapping(frame.payload.as_ptr(), output, frame.payload.len()) };
    }
    // SAFETY: the checked caller contract provides one writable aligned result.
    unsafe { result.write(frame_result) };
    OPENIEC61850_STATUS_OK
}

fn ethernet_status(error: EthernetError) -> i32 {
    match error {
        EthernetError::InvalidLimits => OPENIEC61850_STATUS_INVALID_ARGUMENT,
        EthernetError::Truncated => OPENIEC61850_STATUS_INCOMPLETE_INPUT,
        EthernetError::ResourceLimit(_) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        EthernetError::ReservedVlanId => OPENIEC61850_STATUS_MALFORMED_INPUT,
        EthernetError::OutputTooSmall(_) => OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    const FRAME: [u8; 17] = [
        0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x88, 0xb8, 0xaa,
        0xbb, 0xcc,
    ];

    fn config() -> OpenIec61850EthernetConfig {
        OpenIec61850EthernetConfig {
            max_frame_octets: 1522,
            max_payload_octets: 1500,
        }
    }

    #[test]
    fn reports_capacity_then_copies_payload() {
        let mut short = [0x55; 2];
        let mut result = MaybeUninit::uninit();
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_ethernet_decode_frame(
                    config(),
                    FRAME.as_ptr(),
                    FRAME.len(),
                    short.as_mut_ptr(),
                    short.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_BUFFER_TOO_SMALL
        );
        assert_eq!(short, [0x55; 2]);
        // SAFETY: buffer-too-small initializes the result.
        assert_eq!(unsafe { result.assume_init() }.payload_octets, 3);

        let mut payload = [0; 3];
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_ethernet_decode_frame(
                    config(),
                    FRAME.as_ptr(),
                    FRAME.len(),
                    payload.as_mut_ptr(),
                    payload.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_OK
        );
        // SAFETY: success initializes the result.
        let result = unsafe { result.assume_init() };
        assert_eq!(payload, [0xaa, 0xbb, 0xcc]);
        assert_eq!(result.destination, [0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01]);
        assert_eq!(result.ether_type, 0x88b8);
        assert_eq!(result.has_vlan, 0);
    }

    #[test]
    fn rejects_reserved_vlan_and_overlap() {
        let reserved_vlan = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x81, 0x00, 0x0f, 0xff, 0x88, 0xb8,
        ];
        let mut result = MaybeUninit::uninit();
        // SAFETY: all pointers refer to live, aligned, non-overlapping objects.
        assert_eq!(
            unsafe {
                openiec61850_ethernet_decode_frame(
                    config(),
                    reserved_vlan.as_ptr(),
                    reserved_vlan.len(),
                    ptr::null_mut(),
                    0,
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_MALFORMED_INPUT
        );

        let mut frame = FRAME;
        // SAFETY: the live input/output overlap is intentionally supplied for rejection.
        assert_eq!(
            unsafe {
                openiec61850_ethernet_decode_frame(
                    config(),
                    frame.as_ptr(),
                    frame.len(),
                    frame.as_mut_ptr(),
                    frame.len(),
                    result.as_mut_ptr(),
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
}
