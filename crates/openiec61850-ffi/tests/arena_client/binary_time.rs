//! Allocation-counted C adapter boundaries and atomic output preservation.
use super::*;
use core::ptr;
fn bytes(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
#[test]
fn binary_time_native_roundtrip_and_missing_date_never_allocate() {
    let mut raw = [0xaa; 8];
    let mut required = 99;
    let text = b"2000-03-01T00:30:00.123+01:00";
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_binary_time_parse_utc(
                bytes(text),
                raw.as_mut_ptr(),
                raw.len(),
                &raw mut required,
            )
        }),
        0
    );
    assert_eq!(required, 6);
    assert_eq!(&raw[6..], &[0xaa; 2]);
    let mut info = OpenIec61850BinaryTimeValue::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_binary_time_inspect_utc(bytes(&raw[..6]), &raw mut info)
        }),
        0
    );
    assert_eq!(info.has_date, 1);
    assert_eq!(info.raw_length, 6);
    assert_eq!(info.milliseconds_of_day, 84_600_123);
    let mut formatted = [0xaa; 25];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_binary_time_format_utc(
                bytes(&raw[..6]),
                formatted.as_mut_ptr(),
                25,
                &raw mut required,
            )
        }),
        0
    );
    assert_eq!(required, 24);
    assert_eq!(&formatted[..24], b"2000-02-29T23:30:00.123Z");
    assert_eq!(formatted[24], 0xaa);
    let mut numeric = [0; 6];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_binary_time_from_unix_ms_utc(
                info.unix_milliseconds_utc,
                numeric.as_mut_ptr(),
                6,
                &raw mut required,
            )
        }),
        0
    );
    assert_eq!(numeric, raw[..6]);
    let tlv = [0x8c, 6, raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]];
    let mut decoded = OpenIec61850BinaryTimeValue::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_mms_binary_time_decode_utc(bytes(&tlv), &raw mut decoded)
        }),
        0
    );
    assert_eq!(decoded, info);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_binary_time_inspect_utc(bytes(&raw[..4]), &raw mut info)
        }),
        0
    );
    assert_eq!(
        (
            info.has_date,
            info.days_since_epoch,
            info.unix_milliseconds_utc
        ),
        (0, 0, 0)
    );
    assert_eq!(&info.raw[4..], &[0, 0]);
    required = 99;
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_binary_time_format_utc(
                bytes(&raw[..4]),
                formatted.as_mut_ptr(),
                25,
                &raw mut required,
            )
        }),
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(required, 99);
}
#[test]
fn binary_time_native_refusals_queries_and_aliases_preserve_outputs() {
    let mut output = [0xcc; 32];
    let mut required = 99;
    let text = b"1984-01-01T00:00:00Z";
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_binary_time_parse_utc(bytes(text), ptr::null_mut(), 0, &raw mut required)
        }),
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(required, 6);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_binary_time_parse_utc(
                bytes(text),
                output.as_mut_ptr(),
                5,
                &raw mut required,
            )
        }),
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert_eq!(output, [0xcc; 32]);
    for invalid in [
        b"2000-01-01T00:00:00.1234Z".as_slice(),
        b"2000-01-01T00:00:00-00:00",
        b"1983-12-31T23:59:59Z",
    ] {
        required = 99;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_binary_time_parse_utc(
                    bytes(invalid),
                    output.as_mut_ptr(),
                    32,
                    &raw mut required,
                )
            }),
            OPENIEC61850_STATUS_MALFORMED_INPUT
        );
        assert_eq!(required, 99);
        assert_eq!(output, [0xcc; 32]);
    }
}
#[test]
fn binary_time_native_pointer_and_wire_refusals_preserve_outputs() {
    let mut output = [0xcc; 32];
    let text = b"1984-01-01T00:00:00Z";
    let mut info = OpenIec61850BinaryTimeValue {
        raw_length: 77,
        ..Default::default()
    };
    let original = info;
    for raw in [b"".as_slice(), &[5, 38, 92, 0], &[0x89, 4, 0, 0, 0, 0]] {
        assert_eq!(
            no_alloc(|| unsafe { openiec61850_binary_time_inspect_utc(bytes(raw), &raw mut info) }),
            OPENIEC61850_STATUS_MALFORMED_INPUT
        );
        assert_eq!(info, original);
    }
    assert_eq!(
        unsafe {
            openiec61850_mms_binary_time_decode_utc(bytes(&[0x89, 4, 0, 0, 0, 0]), &raw mut info)
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(info, original);
    assert_eq!(
        unsafe { openiec61850_binary_time_inspect_utc(bytes(&[0; 6]), ptr::null_mut()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_binary_time_inspect_utc(
                OpenIec61850Bytes {
                    data: (&raw const info).cast(),
                    length: 6,
                },
                &raw mut info,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(info, original);
    let mut required = 99;
    assert_eq!(
        unsafe {
            openiec61850_binary_time_parse_utc(
                bytes(text),
                output.as_mut_ptr(),
                32,
                ptr::null_mut(),
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_binary_time_parse_utc(bytes(text), ptr::null_mut(), 6, &raw mut required)
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_binary_time_parse_utc(
                bytes(text),
                output.as_mut_ptr(),
                32,
                output.as_mut_ptr().cast(),
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_binary_time_format_utc(
                bytes(&output[..6]),
                output.as_mut_ptr(),
                32,
                &raw mut required,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(required, 99);
    assert_eq!(output, [0xcc; 32]);
    assert_eq!(
        unsafe {
            openiec61850_binary_time_from_unix_ms_utc(
                u64::MAX,
                output.as_mut_ptr(),
                32,
                &raw mut required,
            )
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(required, 99);
    assert_eq!(output, [0xcc; 32]);
}
