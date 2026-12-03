//! Allocation-counted selected DataTree composition and complete-only typed scalar output.
use super::*;
use core::ptr;
fn bytes(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
const QUALITY: [u8; 5] = [0x84, 3, 3, 0x40, 0x30];
const UTC: [u8; 10] = [0x91, 8, 0, 0, 0, 1, 0x80, 0, 0, 0xc0];
#[test]
fn native_quality_and_utc_use_explicit_selected_original_tree_spans_without_allocation() {
    let tree = [
        0xa2, 15, 0x84, 3, 3, 0x40, 0x30, 0x91, 8, 0, 0, 0, 1, 0x80, 0, 0, 0xc0,
    ];
    let config = OpenIec61850DataTreeConfig {
        max_encoded_octets: 64,
        max_depth: 2,
        max_nodes: 3,
        max_value_octets: 8,
    };
    let mut nodes = [OpenIec61850DataTreeNode::default(); 3];
    let mut result = OpenIec61850DataTreeResult::default();
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_mms_data_tree_decode(
                config,
                tree.as_ptr(),
                tree.len(),
                nodes.as_mut_ptr(),
                3,
                &raw mut result,
            )
        }),
        0
    );
    let selected = |i: usize| {
        &tree[nodes[i].encoded.offset..nodes[i].encoded.offset + nodes[i].encoded.length]
    };
    let mut q = OpenIec61850QualityValue::default();
    let mut t = OpenIec61850UtcValue::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_mms_quality_decode(bytes(selected(1)), 13, &raw mut q) }),
        0
    );
    assert_eq!(
        (
            q.validity,
            q.substituted,
            q.test,
            q.old_data,
            q.base_profile
        ),
        (1, 1, 1, 0, 1)
    );
    assert_eq!(q.raw_bits, [0x40, 0x30, 0, 0]);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_mms_utc_decode(bytes(selected(2)), &raw mut t) }),
        0
    );
    assert_eq!(
        (
            t.seconds,
            t.fraction,
            t.clock_failure,
            t.clock_not_synchronized,
            t.calendar_issues
        ),
        (1, 0x80_0000, 1, 0, OPENIEC61850_UTC_ISSUE_CLOCK_FAILURE)
    );
    assert_eq!(t.unix_nanoseconds_floor, 1_500_000_000);
    let mut raw = OpenIec61850UtcValue::default();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_utc_time_inspect(bytes(&UTC[2..]), &raw mut raw) }),
        0
    );
    assert_eq!(raw, t);
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_mms_quality_decode(bytes(&[0x84, 5, 0, 0, 0, 0, 1]), 32, &raw mut q)
        }),
        0
    );
    assert_eq!(
        (q.bits, q.base_profile, q.unknown_flags),
        (32, 0, 0x8000_0000)
    );
}
#[test]
fn native_typed_scalar_failures_preserve_outputs_across_kind_width_noncanonical_padding_and_aliases()
 {
    let sentinel_q = OpenIec61850QualityValue {
        bits: 77,
        position_flags: 77,
        raw_bits: [77; 4],
        ..Default::default()
    };
    let sentinel_t = OpenIec61850UtcValue {
        seconds: 77,
        unix_nanoseconds_floor: 77,
        raw: [77; 8],
        ..Default::default()
    };
    for input in [
        &[0x86, 1, 0][..],
        &[0x89, 4, 0, 0, 0, 0][..],
        &[0x84, 3, 3, 0, 1][..],
        &[0x84, 3, 2, 0, 0][..],
        &[0x84, 3, 8, 0, 0][..],
        &[0x84, 0x81, 3, 3, 0, 0][..],
        &[0xa4, 3, 3, 0, 0][..],
        &[0x84, 3, 3, 0, 0, 0][..],
    ] {
        let mut out = sentinel_q;
        assert_ne!(
            no_alloc(|| unsafe { openiec61850_mms_quality_decode(bytes(input), 13, &raw mut out) }),
            0
        );
        assert_eq!(out, sentinel_q);
    }
    for width in [0, 12, 33, u32::MAX] {
        let mut out = sentinel_q;
        assert_eq!(
            no_alloc(|| unsafe {
                openiec61850_mms_quality_decode(bytes(&QUALITY), width, &raw mut out)
            }),
            1
        );
        assert_eq!(out, sentinel_q);
    }
    for n in 0..QUALITY.len() {
        let mut out = sentinel_q;
        assert_ne!(
            no_alloc(|| unsafe {
                openiec61850_mms_quality_decode(bytes(&QUALITY[..n]), 13, &raw mut out)
            }),
            0
        );
        assert_eq!(out, sentinel_q);
    }
    for n in 0..UTC.len() {
        let mut out = sentinel_t;
        assert_ne!(
            no_alloc(|| unsafe { openiec61850_mms_utc_decode(bytes(&UTC[..n]), &raw mut out) }),
            0
        );
        assert_eq!(out, sentinel_t);
    }
    for input in [
        &[0x89, 8, 0, 0, 0, 0, 0, 0, 0, 0][..],
        &[0x91, 0x81, 8, 0, 0, 0, 0, 0, 0, 0, 0][..],
        &[0x91, 7, 0, 0, 0, 0, 0, 0, 0][..],
        &[0x91, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
    ] {
        let mut out = sentinel_t;
        assert_ne!(
            no_alloc(|| unsafe { openiec61850_mms_utc_decode(bytes(input), &raw mut out) }),
            0
        );
        assert_eq!(out, sentinel_t);
    }
    for n in [0, 7, 9] {
        let mut out = sentinel_t;
        assert_ne!(
            no_alloc(|| unsafe { openiec61850_utc_time_inspect(bytes(&UTC[..n]), &raw mut out) }),
            0
        );
        assert_eq!(out, sentinel_t);
    }
    let mut out = sentinel_t;
    let alias = OpenIec61850Bytes {
        data: out.raw.as_ptr(),
        length: 8,
    };
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_utc_time_inspect(alias, &raw mut out) }),
        1
    );
    assert_eq!(out, sentinel_t);
    let mut unaligned = [77_u64; 16];
    let before = unaligned;
    let pointer = unaligned.as_mut_ptr().cast::<u8>().wrapping_add(1).cast();
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_mms_utc_decode(bytes(&UTC), pointer) }),
        1
    );
    assert_eq!(unaligned, before);
    assert_eq!(
        no_alloc(|| unsafe { openiec61850_mms_utc_decode(bytes(&UTC), ptr::null_mut()) }),
        1
    );
}
