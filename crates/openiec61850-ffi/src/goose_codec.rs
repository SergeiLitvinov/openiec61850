//! Allocation-free C inspection of GOOSE frames; no subscriber policy or I/O.
//! IEC 61850-8-1 Edition 2.1 / IEEE 802.1Q-2022; verification: PROVISIONAL.

use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL,
    OPENIEC61850_STATUS_INCOMPLETE_INPUT as INCOMPLETE,
    OPENIEC61850_STATUS_INVALID_ARGUMENT as INVALID,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED, OPENIEC61850_STATUS_OK as OK,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as LIMIT, decode_status, ranges_overlap, valid_byte_range,
};
use core::{mem, slice};
use openiec61850_ber::{DecodeLimits, DecodePolicy, decode_tlv_with_limits};
use openiec61850_ethernet::{
    EthernetError, EthernetLimits, GOOSE_ETHERTYPE,
    apdu::{ApduError, ApduLimits, decode_goose_apdu},
    decode_application_pdu, decode_ethernet_frame,
};

/// No GOOSE decode diagnostic.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_NONE: u32 = 0;
/// Ethernet header or VLAN error.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_ETHERNET: u32 = 1;
/// The payload EtherType is not GOOSE.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_ETHERTYPE: u32 = 2;
/// Truncated or invalid common application header/length.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_APPLICATION: u32 = 3;
/// BER framing, nesting or canonicality error.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_BER: u32 = 4;
/// Missing, duplicate, unknown or out-of-order schema field.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_FIELD: u32 = 5;
/// Invalid unsigned integer, string or UTC timestamp.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_VALUE: u32 = 6;
/// Declared allData count differs from the number of TLVs.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_ENTRY_COUNT: u32 = 7;
/// Explicit frame/APDU/collection/data bound exceeded.
pub const OPENIEC61850_GOOSE_DIAGNOSTIC_RESOURCE: u32 = 8;

/// Byte range relative to the start of the caller's original captured frame.
/// No pointer is retained. Optional absent fields have offset=length=0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850FrameSpan {
    /// Offset in bytes from the start of input.
    pub offset: usize,
    /// Byte length; strings are not NUL terminated.
    pub length: usize,
}

/// Explicit GOOSE decoder budgets; every field must be nonzero.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OpenIec61850GooseDecodeConfig {
    /// Maximum captured frame size including trailing capture bytes.
    pub max_frame_octets: usize,
    /// Maximum GOOSE APDU size (excluding Ethernet/application headers).
    pub max_apdu_octets: usize,
    /// Maximum bytes in each identifier/reference.
    pub max_string_octets: usize,
    /// Maximum top-level allData entries.
    pub max_entries: usize,
    /// Maximum allData content bytes.
    pub max_data_octets: usize,
}

/// One top-level allData value. Nested data remains encoded in the contents span.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850GooseData {
    /// Complete BER TLV, including identifier and length.
    pub encoded: OpenIec61850FrameSpan,
    /// BER contents only.
    pub value: OpenIec61850FrameSpan,
    /// Numeric ASN.1 tag number, including high-tag-number form.
    pub tag_number: u32,
    /// ASN.1 class: 0 universal, 1 application, 2 context-specific, 3 private.
    pub tag_class: u8,
    /// Constructed flag (0 or 1).
    pub constructed: u8,
}

/// Metadata for a captured GOOSE frame. All spans refer to the original input.
/// Only diagnostic is meaningful after a parse failure; other fields are zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850GooseFrame {
    /// OPENIEC61850_GOOSE_DIAGNOSTIC_* category. No exact error offset is claimed.
    pub diagnostic: u32,
    /// Destination MAC.
    pub destination: [u8; 6],
    /// Source MAC.
    pub source: [u8; 6],
    /// Application ID.
    pub app_id: u16,
    /// First common-header reserved/security field, preserved verbatim.
    pub reserved_1: u16,
    /// Second common-header reserved/security field, preserved verbatim.
    pub reserved_2: u16,
    /// VLAN identifier, zero when absent.
    pub vlan_id: u16,
    /// VLAN tag present (0 or 1).
    pub has_vlan: u8,
    /// VLAN priority, zero when absent.
    pub vlan_priority: u8,
    /// VLAN drop eligible indicator, zero when absent.
    pub vlan_drop_eligible: u8,
    /// Simulation flag; accepted without subscription policy filtering.
    pub simulation: u8,
    /// Needs commissioning flag; accepted without filtering.
    pub needs_commissioning: u8,
    /// Optional goID present (0 or 1).
    pub has_goose_id: u8,
    /// Optional security field present (0 or 1); no authentication performed.
    pub has_security: u8,
    /// UTC timestamp, eight raw octets.
    pub timestamp: [u8; 8],
    /// timeAllowedToLive, milliseconds.
    pub time_allowed_to_live_ms: u32,
    /// stNum.
    pub state_number: u32,
    /// sqNum.
    pub sequence_number: u32,
    /// confRev.
    pub configuration_revision: u32,
    /// numDatSetEntries; also required entry-array capacity.
    pub data_entry_count: u32,
    /// gocbRef bytes.
    pub control_block_reference: OpenIec61850FrameSpan,
    /// datSet bytes.
    pub data_set: OpenIec61850FrameSpan,
    /// Optional goID bytes.
    pub goose_id: OpenIec61850FrameSpan,
    /// Consecutive encoded allData TLVs.
    pub all_data: OpenIec61850FrameSpan,
    /// Optional security octets; preserved, not verified.
    pub security: OpenIec61850FrameSpan,
    /// Bytes after the declared application PDU (padding/capture suffix).
    /// Preserved without interpretation or FCS validation.
    pub trailing: OpenIec61850FrameSpan,
}

/// Decodes a captured Ethernet GOOSE frame without allocation, handles, callbacks or I/O.
///
/// Accepts untagged or single 802.1Q frames. The common-header length bounds the APDU;
/// remaining capture bytes are returned as trailing. Strict BER, schema order and the
/// Rust codec's nesting bound (8 below the outer TLV) apply. allData is structurally
/// validated BER, not a complete MMS Data type/semantic validation.
///
/// Returns OK with metadata and entries. BUFFER_TOO_SMALL initializes metadata (including
/// required data_entry_count) but leaves entries untouched; pass NULL/0 to query capacity.
/// Parse failures initialize zero metadata plus diagnostic and leave entries untouched.
/// INVALID_ARGUMENT leaves all outputs untouched. Input bytes are never modified.
/// The caller may reuse/free input after copying any strings/values it needs.
///
/// # Safety
///
/// Input must be readable and stable for input_octets throughout this call (NULL only for
/// zero length). result must be aligned and writable for one object. Nonzero capacity
/// requires aligned writable entries for that many objects. All three extents must be
/// disjoint; no concurrent mutation is allowed. Use the matching generated header layout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_decode_frame(
    config: OpenIec61850GooseDecodeConfig,
    input: *const u8,
    input_octets: usize,
    entries: *mut OpenIec61850GooseData,
    entry_capacity: usize,
    result: *mut OpenIec61850GooseFrame,
) -> i32 {
    let Some(entry_octets) = entry_capacity.checked_mul(mem::size_of::<OpenIec61850GooseData>())
    else {
        return INVALID;
    };
    let result_octets = mem::size_of::<OpenIec61850GooseFrame>();
    if config.max_frame_octets < 14
        || config.max_apdu_octets == 0
        || config.max_string_octets == 0
        || config.max_entries == 0
        || config.max_data_octets == 0
        || result.is_null()
        || !result.is_aligned()
        || (entry_capacity != 0 && !entries.is_aligned())
        || !valid_byte_range(input, input_octets)
        || !valid_byte_range(entries.cast(), entry_octets)
        || !valid_byte_range(result.cast(), result_octets)
        || ranges_overlap(input, input_octets, entries.cast(), entry_octets)
        || ranges_overlap(input, input_octets, result.cast(), result_octets)
        || ranges_overlap(entries.cast(), entry_octets, result.cast(), result_octets)
    {
        return INVALID;
    }
    let input = if input_octets == 0 {
        &[]
    } else {
        // SAFETY: checked extent and caller-provided readable stable storage.
        unsafe { slice::from_raw_parts(input, input_octets) }
    };
    let metadata = match decode_metadata(input, config) {
        Ok(value) => value,
        Err((status, diagnostic)) => {
            // SAFETY: validated aligned writable result, disjoint from input/entries.
            unsafe {
                result.write(OpenIec61850GooseFrame {
                    diagnostic,
                    ..Default::default()
                });
            };
            return status;
        }
    };
    // SAFETY: validated aligned writable result; no borrowed output references exist.
    unsafe { result.write(metadata) };
    if entry_capacity < metadata.data_entry_count as usize {
        return SMALL;
    }
    let start = metadata.all_data.offset;
    let mut remaining = &input[start..start + metadata.all_data.length];
    let mut index = 0;
    while !remaining.is_empty() {
        // Already validated by decode_goose_apdu using these same strict bounds.
        let Ok((tlv, rest)) = decode_tlv_with_limits(
            remaining,
            DecodePolicy::Strict,
            DecodeLimits {
                max_depth: 8,
                max_value_len: config.max_apdu_octets,
            },
        ) else {
            // Unreachable for stable input: the same decoder already validated every TLV.
            return MALFORMED;
        };
        let entry = OpenIec61850GooseData {
            encoded: span(input, &remaining[..tlv.encoded_len]),
            value: span(input, tlv.value),
            tag_number: tlv.tag.number,
            tag_class: tlv.tag.class as u8,
            constructed: u8::from(tlv.tag.constructed),
        };
        // SAFETY: validated capacity contains the already counted number of entries.
        unsafe { entries.add(index).write(entry) };
        remaining = rest;
        index += 1;
    }
    OK
}

fn span(input: &[u8], value: &[u8]) -> OpenIec61850FrameSpan {
    OpenIec61850FrameSpan {
        offset: value.as_ptr().addr() - input.as_ptr().addr(),
        length: value.len(),
    }
}

fn decode_metadata(
    input: &[u8],
    config: OpenIec61850GooseDecodeConfig,
) -> Result<OpenIec61850GooseFrame, (i32, u32)> {
    let frame = decode_ethernet_frame(
        input,
        EthernetLimits {
            max_frame_octets: config.max_frame_octets,
            max_payload_octets: config.max_frame_octets,
        },
    )
    .map_err(|err| match err {
        EthernetError::Truncated => (INCOMPLETE, OPENIEC61850_GOOSE_DIAGNOSTIC_ETHERNET),
        EthernetError::ResourceLimit(_) => (LIMIT, OPENIEC61850_GOOSE_DIAGNOSTIC_RESOURCE),
        _ => (MALFORMED, OPENIEC61850_GOOSE_DIAGNOSTIC_ETHERNET),
    })?;
    if frame.ether_type != GOOSE_ETHERTYPE {
        return Err((MALFORMED, OPENIEC61850_GOOSE_DIAGNOSTIC_ETHERTYPE));
    }
    if frame.payload.len() < 8 {
        return Err((INCOMPLETE, OPENIEC61850_GOOSE_DIAGNOSTIC_APPLICATION));
    }
    let declared = usize::from(u16::from_be_bytes([frame.payload[2], frame.payload[3]]));
    if declared < 8 {
        return Err((MALFORMED, OPENIEC61850_GOOSE_DIAGNOSTIC_APPLICATION));
    }
    if declared > frame.payload.len() {
        return Err((INCOMPLETE, OPENIEC61850_GOOSE_DIAGNOSTIC_APPLICATION));
    }
    if declared - 8 > config.max_apdu_octets {
        return Err((LIMIT, OPENIEC61850_GOOSE_DIAGNOSTIC_RESOURCE));
    }
    let application = decode_application_pdu(&frame.payload[..declared], config.max_apdu_octets)
        .map_err(|_| (MALFORMED, OPENIEC61850_GOOSE_DIAGNOSTIC_APPLICATION))?;
    let pdu = decode_goose_apdu(
        application.apdu,
        ApduLimits {
            max_apdu_octets: config.max_apdu_octets,
            max_string_octets: config.max_string_octets,
            max_entries: config.max_entries,
            max_data_octets: config.max_data_octets,
        },
    )
    .map_err(|err| match err {
        ApduError::Ber(err) => (decode_status(err), OPENIEC61850_GOOSE_DIAGNOSTIC_BER),
        ApduError::UnexpectedTag | ApduError::FieldOrder => {
            (MALFORMED, OPENIEC61850_GOOSE_DIAGNOSTIC_FIELD)
        }
        ApduError::EntryCount => (MALFORMED, OPENIEC61850_GOOSE_DIAGNOSTIC_ENTRY_COUNT),
        ApduError::ResourceLimit(_) => (LIMIT, OPENIEC61850_GOOSE_DIAGNOSTIC_RESOURCE),
        _ => (MALFORMED, OPENIEC61850_GOOSE_DIAGNOSTIC_VALUE),
    })?;
    Ok(OpenIec61850GooseFrame {
        diagnostic: OPENIEC61850_GOOSE_DIAGNOSTIC_NONE,
        destination: frame.destination.octets(),
        source: frame.source.octets(),
        app_id: application.app_id,
        reserved_1: application.reserved_1,
        reserved_2: application.reserved_2,
        vlan_id: frame.vlan.map_or(0, |tag| tag.vlan_id.get()),
        has_vlan: u8::from(frame.vlan.is_some()),
        vlan_priority: frame.vlan.map_or(0, |tag| tag.priority.get()),
        vlan_drop_eligible: frame.vlan.map_or(0, |tag| u8::from(tag.drop_eligible)),
        simulation: u8::from(pdu.simulation),
        needs_commissioning: u8::from(pdu.needs_commissioning),
        has_goose_id: u8::from(pdu.goose_id.is_some()),
        has_security: u8::from(pdu.security.is_some()),
        timestamp: *pdu.timestamp,
        time_allowed_to_live_ms: pdu.time_allowed_to_live_ms,
        state_number: pdu.state_number,
        sequence_number: pdu.sequence_number,
        configuration_revision: pdu.configuration_revision,
        data_entry_count: pdu.data_entry_count,
        control_block_reference: span(input, pdu.control_block_reference.as_bytes()),
        data_set: span(input, pdu.data_set.as_bytes()),
        goose_id: pdu
            .goose_id
            .map_or_else(Default::default, |s| span(input, s.as_bytes())),
        all_data: span(input, pdu.all_data),
        security: pdu
            .security
            .map_or_else(Default::default, |s| span(input, s)),
        trailing: span(input, &frame.payload[declared..]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openiec61850_ethernet::apdu::{GoosePdu, encode_goose_apdu};
    use std::{ptr, vec, vec::Vec};

    fn config() -> OpenIec61850GooseDecodeConfig {
        OpenIec61850GooseDecodeConfig {
            max_frame_octets: 1522,
            max_apdu_octets: 1492,
            max_string_octets: 256,
            max_entries: 256,
            max_data_octets: 1400,
        }
    }

    fn frame(vlan: bool, optional: bool, data: &[u8], count: u32) -> Vec<u8> {
        let mut apdu = [0; 1492];
        let n = encode_goose_apdu(
            GoosePdu {
                control_block_reference: "IED/LLN0$GO$cb",
                time_allowed_to_live_ms: 1000,
                data_set: "IED/LLN0$ds",
                goose_id: optional.then_some("test"),
                timestamp: &[1, 2, 3, 4, 5, 6, 7, 8],
                state_number: 0xffff_ffff,
                sequence_number: 2,
                simulation: true,
                configuration_revision: 9,
                needs_commissioning: true,
                data_entry_count: count,
                all_data: data,
                security: optional.then_some(&[]),
            },
            &mut apdu,
            ApduLimits::default(),
        )
        .unwrap();
        let mut bytes = vec![1, 12, 205, 1, 0, 1, 2, 0, 0, 0, 0, 2];
        if vlan {
            bytes.extend_from_slice(&[0x81, 0, 0xb0, 42]);
        }
        bytes.extend_from_slice(&[0x88, 0xb8, 0x10, 1]);
        bytes.extend_from_slice(&u16::try_from(n + 8).unwrap().to_be_bytes());
        bytes.extend_from_slice(&[0x80, 0, 0x12, 0x34]);
        bytes.extend_from_slice(&apdu[..n]);
        bytes
    }

    fn decode(
        bytes: &[u8],
        cfg: OpenIec61850GooseDecodeConfig,
        entries: &mut [OpenIec61850GooseData],
    ) -> (i32, OpenIec61850GooseFrame) {
        let mut result = OpenIec61850GooseFrame::default();
        // SAFETY: live, disjoint, correctly aligned buffers for the declared extents.
        let status = unsafe {
            openiec61850_goose_decode_frame(
                cfg,
                bytes.as_ptr(),
                bytes.len(),
                entries.as_mut_ptr(),
                entries.len(),
                &raw mut result,
            )
        };
        (status, result)
    }

    #[test]
    fn preserves_tagged_metadata_flags_security_raw_values_and_suffix() {
        let data = [0xa2, 3, 0x83, 1, 0xff, 0x85, 1, 127];
        let mut bytes = frame(true, true, &data, 2);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        let sentinel = OpenIec61850GooseData {
            tag_number: 99,
            ..Default::default()
        };
        let mut short = [sentinel];
        let (status, metadata) = decode(&bytes, config(), &mut short);
        assert_eq!(status, SMALL);
        assert_eq!(short, [sentinel]);
        assert_eq!(metadata.data_entry_count, 2);
        let mut entries = [sentinel; 2];
        let (status, result) = decode(&bytes, config(), &mut entries);
        assert_eq!(status, OK);
        assert_eq!(result, metadata);
        assert_eq!(
            (
                result.has_vlan,
                result.vlan_priority,
                result.vlan_drop_eligible,
                result.vlan_id
            ),
            (1, 5, 1, 42)
        );
        assert_eq!(
            (result.app_id, result.reserved_1, result.reserved_2),
            (0x1001, 0x8000, 0x1234)
        );
        assert_eq!(
            (
                result.simulation,
                result.needs_commissioning,
                result.has_security
            ),
            (1, 1, 1)
        );
        assert_eq!(result.security.length, 0);
        assert_ne!(result.security.offset, 0);
        assert_eq!(result.state_number, u32::MAX);
        assert_eq!(result.timestamp, [1, 2, 3, 4, 5, 6, 7, 8]);
        let get = |s: OpenIec61850FrameSpan| &bytes[s.offset..s.offset + s.length];
        assert_eq!(get(result.control_block_reference), b"IED/LLN0$GO$cb");
        assert_eq!(get(result.data_set), b"IED/LLN0$ds");
        assert_eq!(get(result.goose_id), b"test");
        assert_eq!(get(result.all_data), data);
        assert_eq!(get(result.trailing), [0; 4]);
        assert_eq!(get(entries[0].encoded), &data[..5]);
        assert_eq!(get(entries[0].value), [0x83, 1, 0xff]);
        assert_eq!(
            (
                entries[0].tag_class,
                entries[0].constructed,
                entries[0].tag_number
            ),
            (2, 1, 2)
        );
        assert_eq!(get(entries[1].value), [127]);
    }

    #[test]
    fn empty_dataset_absent_options_and_null_capacity_query() {
        let bytes = frame(false, false, &[], 0);
        let mut result = OpenIec61850GooseFrame::default();
        // SAFETY: NULL entries are permitted for zero capacity; other objects are valid/disjoint.
        assert_eq!(
            unsafe {
                openiec61850_goose_decode_frame(
                    config(),
                    bytes.as_ptr(),
                    bytes.len(),
                    ptr::null_mut(),
                    0,
                    &raw mut result,
                )
            },
            OK
        );
        assert_eq!(
            (result.has_vlan, result.has_goose_id, result.has_security),
            (0, 0, 0)
        );
        assert_eq!(result.goose_id, OpenIec61850FrameSpan::default());
        assert_eq!(result.security, OpenIec61850FrameSpan::default());
        assert_eq!(result.all_data.length, 0);
    }

    #[test]
    fn rejects_every_truncated_prefix_without_writing_entries() {
        let bytes = frame(false, false, &[0x83, 1, 0], 1);
        let sentinel = OpenIec61850GooseData {
            tag_number: 99,
            ..Default::default()
        };
        for end in 0..bytes.len() {
            let mut entries = [sentinel];
            let (status, result) = decode(&bytes[..end], config(), &mut entries);
            assert_ne!(status, OK, "prefix {end}");
            assert_ne!(result.diagnostic, 0);
            assert_eq!(entries, [sentinel]);
            assert_eq!(result.data_entry_count, 0);
        }
    }

    #[test]
    fn classifies_type_schema_count_ber_and_limit_failures() {
        let good = frame(false, false, &[0x83, 1, 0], 1);
        let cases = [
            (12, 0x08, OPENIEC61850_GOOSE_DIAGNOSTIC_ETHERTYPE),
            (17, 7, OPENIEC61850_GOOSE_DIAGNOSTIC_APPLICATION),
            (22, 0x62, OPENIEC61850_GOOSE_DIAGNOSTIC_FIELD),
            (23, 0xff, OPENIEC61850_GOOSE_DIAGNOSTIC_BER),
        ];
        for (offset, value, diagnostic) in cases {
            let mut bytes = good.clone();
            bytes[offset] = value;
            let (status, result) = decode(&bytes, config(), &mut []);
            assert_ne!(status, OK);
            assert_eq!(result.diagnostic, diagnostic);
        }
        let mut bytes = good.clone();
        let pos = bytes.windows(3).position(|s| s == [0x8a, 1, 1]).unwrap();
        bytes[pos + 2] = 2;
        assert_eq!(
            decode(&bytes, config(), &mut []).1.diagnostic,
            OPENIEC61850_GOOSE_DIAGNOSTIC_ENTRY_COUNT
        );
        for cfg in [
            OpenIec61850GooseDecodeConfig {
                max_frame_octets: 14,
                ..config()
            },
            OpenIec61850GooseDecodeConfig {
                max_apdu_octets: 2,
                ..config()
            },
            OpenIec61850GooseDecodeConfig {
                max_data_octets: 1,
                ..config()
            },
        ] {
            assert_eq!(decode(&good, cfg, &mut []).0, LIMIT);
        }
        assert_eq!(
            decode(
                &good,
                OpenIec61850GooseDecodeConfig {
                    max_string_octets: 1,
                    ..config()
                },
                &mut []
            )
            .1
            .diagnostic,
            OPENIEC61850_GOOSE_DIAGNOSTIC_VALUE
        );
        let two = frame(false, false, &[0x83, 1, 0, 0x83, 1, 1], 2);
        assert_eq!(
            decode(
                &two,
                OpenIec61850GooseDecodeConfig {
                    max_entries: 1,
                    ..config()
                },
                &mut []
            )
            .0,
            LIMIT
        );
    }

    #[test]
    fn invalid_ranges_alignment_overlap_and_limits_leave_outputs_untouched() {
        let bytes = frame(false, false, &[0x83, 1, 0], 1);
        let sentinel = OpenIec61850GooseFrame {
            diagnostic: 99,
            ..Default::default()
        };
        let mut result = sentinel;
        let mut entry = OpenIec61850GooseData::default();
        // SAFETY: intentionally invalid extents/alignment are rejected before access.
        unsafe {
            for (input, len, entries, capacity) in [
                (ptr::null(), 1, ptr::null_mut(), 0),
                (bytes.as_ptr(), bytes.len(), ptr::null_mut(), 1),
                (bytes.as_ptr(), bytes.len(), &raw mut entry, usize::MAX),
                (
                    bytes.as_ptr(),
                    bytes.len(),
                    (&raw mut entry).cast::<u8>().add(1).cast(),
                    1,
                ),
                (
                    bytes.as_ptr(),
                    bytes.len(),
                    bytes.as_ptr().cast_mut().cast(),
                    1,
                ),
            ] {
                assert_eq!(
                    openiec61850_goose_decode_frame(
                        config(),
                        input,
                        len,
                        entries,
                        capacity,
                        &raw mut result
                    ),
                    INVALID
                );
                assert_eq!(result, sentinel);
            }
            assert_eq!(
                openiec61850_goose_decode_frame(
                    config(),
                    bytes.as_ptr(),
                    bytes.len(),
                    (&raw mut result).cast(),
                    1,
                    &raw mut result
                ),
                INVALID
            );
            assert_eq!(result, sentinel);
            assert_eq!(
                openiec61850_goose_decode_frame(
                    config(),
                    (&raw const result).cast(),
                    mem::size_of_val(&result),
                    ptr::null_mut(),
                    0,
                    &raw mut result
                ),
                INVALID
            );
            assert_eq!(result, sentinel);
            assert_eq!(
                openiec61850_goose_decode_frame(
                    config(),
                    bytes.as_ptr(),
                    bytes.len(),
                    ptr::null_mut(),
                    0,
                    (&raw mut result).cast::<u8>().add(1).cast()
                ),
                INVALID
            );
            assert_eq!(result, sentinel);
            assert_eq!(
                openiec61850_goose_decode_frame(
                    OpenIec61850GooseDecodeConfig {
                        max_entries: 0,
                        ..config()
                    },
                    bytes.as_ptr(),
                    bytes.len(),
                    ptr::null_mut(),
                    0,
                    &raw mut result
                ),
                INVALID
            );
            assert_eq!(result, sentinel);
        }
    }
}
