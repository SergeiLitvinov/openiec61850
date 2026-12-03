use super::*;
use std::ptr;
fn limits() -> OpenIec61850MulticastLimits {
    OpenIec61850MulticastLimits {
        max_frame_octets: 1522,
        max_apdu_octets: 1492,
        max_string_octets: 128,
        max_entries: 64,
        max_data_octets: 1400,
    }
}
fn bytes_input(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
fn header() -> OpenIec61850MulticastHeader {
    OpenIec61850MulticastHeader {
        source: [2, 0, 0, 0, 0, 1],
        destination: [1, 12, 205, 4, 0, 1],
        app_id: 0x4000,
        reserved_1: 0x8000,
        reserved_2: 0x1234,
        has_vlan: 1,
        vlan_priority: 4,
        vlan_drop_eligible: 1,
        vlan_id: 42,
    }
}
fn asdu() -> OpenIec61850SvEncodeAsdu {
    OpenIec61850SvEncodeAsdu {
        stream_id: bytes_input(b"MU01"),
        data_set: bytes_input(b"LD/LLN0$ds"),
        sample: bytes_input(&[0x80, 0, 0, 1, 0, 0, 0, 3]),
        reference_time: [1, 2, 3, 4, 5, 6, 7, 8],
        configuration_revision: u32::MAX,
        sample_count: u16::MAX,
        sample_rate: 4000,
        sample_mode: 1,
        synchronization: 2,
        flags: 15,
    }
}
fn encoded(profile: u32) -> Vec<u8> {
    let asdus = [asdu(); 2];
    let mut output = vec![0; 1522];
    let mut count = 0;
    // SAFETY: disjoint live input records and output buffers.
    assert_eq!(
        unsafe {
            openiec61850_sv_encode_frame(
                limits(),
                header(),
                profile,
                asdus.as_ptr(),
                2,
                output.as_mut_ptr(),
                output.len(),
                &raw mut count,
            )
        },
        OK
    );
    output.truncate(count);
    output
}
#[test]
fn sv_profiles_preserve_optional_fields_and_unsigned_boundaries() {
    for profile in [
        OPENIEC61850_SV_NUMERIC_FIXED,
        OPENIEC61850_SV_NUMERIC_BER,
        OPENIEC61850_SV_NUMERIC_FIXED_MODE8,
    ] {
        let mut frame = encoded(profile);
        let wire_len = frame.len();
        frame.extend_from_slice(&[0xaa, 0xbb]);
        let mut metadata = OpenIec61850SvDecodedFrame::default();
        let mut output = [OpenIec61850SvDecodedAsdu::default(); 2];
        // SAFETY: disjoint output, metadata and live stable frame.
        unsafe {
            assert_eq!(
                openiec61850_sv_decode_frame(
                    limits(),
                    profile,
                    frame.as_ptr(),
                    frame.len(),
                    ptr::null_mut(),
                    0,
                    &raw mut metadata
                ),
                SMALL
            );
            assert_eq!(metadata.asdu_count, 2);
            assert_eq!(
                openiec61850_sv_decode_frame(
                    limits(),
                    profile,
                    frame.as_ptr(),
                    frame.len(),
                    output.as_mut_ptr(),
                    2,
                    &raw mut metadata
                ),
                OK
            );
        }
        assert_eq!(metadata.header, header());
        assert_eq!(
            metadata.trailing,
            OpenIec61850FrameSpan {
                offset: wire_len,
                length: 2
            }
        );
        for item in output {
            assert_eq!(item.flags, 15);
            assert_eq!(item.sample_count, u16::MAX);
            assert_eq!(item.configuration_revision, u32::MAX);
            assert_eq!(item.reference_time, [1, 2, 3, 4, 5, 6, 7, 8]);
            let count = item.fields[2];
            let revision = item.fields[3];
            assert_eq!(
                &frame[count.offset..count.offset + count.length],
                if profile == OPENIEC61850_SV_NUMERIC_BER {
                    &[0, 0xff, 0xff][..]
                } else {
                    &[0xff, 0xff][..]
                }
            );
            assert_eq!(
                &frame[revision.offset..revision.offset + revision.length],
                if profile == OPENIEC61850_SV_NUMERIC_BER {
                    &[0, 0xff, 0xff, 0xff, 0xff][..]
                } else {
                    &[0xff; 4][..]
                }
            );
            let sample = item.fields[7];
            let mode = item.fields[8];
            assert_eq!(
                &frame[mode.offset..mode.offset + mode.length],
                if profile == OPENIEC61850_SV_NUMERIC_FIXED {
                    &[0, 1][..]
                } else {
                    &[1][..]
                }
            );
            assert_eq!(
                &frame[sample.offset..sample.offset + sample.length],
                &[0x80, 0, 0, 1, 0, 0, 0, 3]
            );
        }
    }
}
#[test]
fn sv_failure_atomicity_profile_mismatch_and_every_truncation() {
    let frame = encoded(1);
    let sentinel = OpenIec61850SvDecodedAsdu {
        sample_count: 123,
        ..Default::default()
    };
    for length in 0..frame.len() {
        let mut output = [sentinel; 2];
        let mut meta = OpenIec61850SvDecodedFrame {
            asdu_count: 999,
            ..Default::default()
        };
        // SAFETY: valid prefix length and separate aligned writable outputs.
        let status = unsafe {
            openiec61850_sv_decode_frame(
                limits(),
                1,
                frame.as_ptr(),
                length,
                output.as_mut_ptr(),
                2,
                &raw mut meta,
            )
        };
        assert_ne!(status, OK);
        assert_eq!(output, [sentinel; 2]);
        assert_eq!(meta.asdu_count, 999);
    }
    let mut output = [sentinel; 2];
    let mut meta = OpenIec61850SvDecodedFrame::default();
    // SAFETY: disjoint stable buffers.
    assert_eq!(
        unsafe {
            openiec61850_sv_decode_frame(
                limits(),
                0,
                frame.as_ptr(),
                frame.len(),
                output.as_mut_ptr(),
                2,
                &raw mut meta,
            )
        },
        MALFORMED
    );
    assert_eq!(output, [sentinel; 2]);
    let asdus = [asdu(); 2];
    let mut buffer = [0xa5; 8];
    let mut required = 0;
    // SAFETY: all spans valid and disjoint.
    assert_eq!(
        unsafe {
            openiec61850_sv_encode_frame(
                limits(),
                header(),
                1,
                asdus.as_ptr(),
                2,
                buffer.as_mut_ptr(),
                8,
                &raw mut required,
            )
        },
        SMALL
    );
    assert_eq!(required, frame.len());
    assert_eq!(buffer, [0xa5; 8]);
    let mut bad = asdu();
    bad.synchronization = 3;
    required = 999;
    // SAFETY: valid disjoint objects; only semantic value is invalid.
    assert_eq!(
        unsafe {
            openiec61850_sv_encode_frame(
                limits(),
                header(),
                1,
                &raw const bad,
                1,
                buffer.as_mut_ptr(),
                8,
                &raw mut required,
            )
        },
        INVALID
    );
    assert_eq!(required, 999);
    assert_eq!(buffer, [0xa5; 8]);
}
#[test]
fn encoder_rejects_nested_aliases_and_invalid_ranges() {
    let mut buffer = [0xa5; 1522];
    let mut written = 17;
    let mut item = asdu();
    item.sample = OpenIec61850Bytes {
        data: buffer.as_ptr(),
        length: 8,
    };
    // SAFETY: live ranges deliberately overlap; API must reject before creating writable references.
    assert_eq!(
        unsafe {
            openiec61850_sv_encode_frame(
                limits(),
                header(),
                1,
                &raw const item,
                1,
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut written,
            )
        },
        INVALID
    );
    assert_eq!(written, 17);
    assert!(buffer.iter().all(|v| *v == 0xa5));
    let item = asdu();
    // SAFETY: null output metadata is deliberately rejected without dereference.
    assert_eq!(
        unsafe {
            openiec61850_sv_encode_frame(
                limits(),
                header(),
                1,
                &raw const item,
                1,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
            )
        },
        INVALID
    );
}
#[test]
fn goose_encoder_roundtrip_and_count_validation() {
    let input = OpenIec61850GooseEncodeInput {
        control_block_reference: bytes_input(b"LD/LLN0$GO$cb"),
        data_set: bytes_input(b"LD/LLN0$ds"),
        goose_id: bytes_input(b"id"),
        all_data: bytes_input(&[0x83, 1, 0xff]),
        security: bytes_input(&[]),
        timestamp: [1, 2, 3, 4, 5, 6, 7, 8],
        time_allowed_to_live_ms: 1000,
        state_number: u32::MAX,
        sequence_number: 0,
        configuration_revision: 9,
        data_entry_count: 1,
        simulation: 1,
        needs_commissioning: 1,
        has_goose_id: 1,
        has_security: 1,
    };
    let mut required = 0;
    let mut frame = [0; 1522];
    // SAFETY: disjoint immutable spans and writable buffers.
    unsafe {
        assert_eq!(
            openiec61850_goose_encode_frame(
                limits(),
                header(),
                input,
                ptr::null_mut(),
                0,
                &raw mut required
            ),
            SMALL
        );
        assert_eq!(
            openiec61850_goose_encode_frame(
                limits(),
                header(),
                input,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut required
            ),
            OK
        );
    }
    let mut result = crate::OpenIec61850GooseFrame::default();
    let mut entries = [crate::OpenIec61850GooseData::default(); 1];
    // SAFETY: all decoded outputs are disjoint from the stable encoded frame.
    assert_eq!(
        unsafe {
            crate::openiec61850_goose_decode_frame(
                crate::OpenIec61850GooseDecodeConfig {
                    max_frame_octets: 1522,
                    max_apdu_octets: 1492,
                    max_string_octets: 128,
                    max_entries: 64,
                    max_data_octets: 1400,
                },
                frame.as_ptr(),
                required,
                entries.as_mut_ptr(),
                1,
                &raw mut result,
            )
        },
        OK
    );
    assert_eq!(result.state_number, u32::MAX);
    assert_eq!(result.has_security, 1);
    assert_eq!(result.simulation, 1);
    let mut bad = input;
    bad.data_entry_count = 2;
    let old = frame;
    required = 777;
    // SAFETY: valid disjoint buffers; semantic count is deliberately wrong.
    assert_eq!(
        unsafe {
            openiec61850_goose_encode_frame(
                limits(),
                header(),
                bad,
                frame.as_mut_ptr(),
                frame.len(),
                &raw mut required,
            )
        },
        MALFORMED
    );
    assert_eq!(frame, old);
    assert_eq!(required, 777);
}
