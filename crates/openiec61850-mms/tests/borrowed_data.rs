//! Shared core MMS Data vectors, bounded recursive views and caller-buffer atomicity.
use openiec61850_ber::{ObjectIdentifierRef, SliceEncodeError};
use openiec61850_mms::{BitString, data::*};
fn encoded(value: BorrowedData<'_>) -> Vec<u8> {
    let mut out = vec![0; 1024];
    let n = encode_data_into(value, &mut out).unwrap();
    out.truncate(n);
    out
}
#[test]
fn subranges_retain_complete_children_and_exact_fused_iteration() {
    let nested = [BorrowedData::Integer(1), BorrowedData::Integer(2)];
    let children = [
        BorrowedData::Boolean(true),
        BorrowedData::Array(BorrowedDataValues::from_slice(&nested)),
        BorrowedData::VisibleString(b"tail"),
    ];
    let slice = BorrowedDataValues::from_slice(&children);
    let bytes = encoded(BorrowedData::Array(slice));
    let BorrowedData::Array(wire) = decode_data_borrowed(&bytes).unwrap() else {
        panic!()
    };
    for source in [slice, wire] {
        for start in 0..=children.len() {
            for count in 0..=children.len() - start {
                let range = source.get_range(start, count).unwrap();
                assert_eq!(
                    range,
                    BorrowedDataValues::from_slice(&children[start..start + count])
                );
                let mut iter = range.iter();
                assert_eq!(iter.len(), count);
                for expected in &children[start..start + count] {
                    assert_eq!(iter.next(), Some(*expected));
                }
                assert_eq!(iter.len(), 0);
                assert_eq!(iter.next(), None);
                assert_eq!(iter.next(), None);
                assert_eq!(
                    encoded(BorrowedData::Array(range)),
                    encoded(BorrowedData::Array(BorrowedDataValues::from_slice(
                        &children[start..start + count]
                    )))
                );
            }
        }
        assert_eq!(source.get_range(3, 1), None);
        assert_eq!(source.get_range(4, 0), None);
        assert_eq!(source.get_range(1, usize::MAX), None);
        assert_eq!(source.get_range(usize::MAX, 1), None);
        let range = source.get_range(1, 2).unwrap().get_range(1, 1).unwrap();
        assert_eq!(range.iter().next(), Some(children[2]));
    }
    let BorrowedData::VisibleString(view) = wire.get_range(2, 1).unwrap().iter().next().unwrap()
    else {
        panic!()
    };
    assert!(
        view.as_ptr() >= bytes.as_ptr() && view.as_ptr() < bytes.as_ptr().wrapping_add(bytes.len())
    );
}
#[test]
fn all_primitive_alternatives_match_vectors_and_all_short_outputs() {
    let oid = ObjectIdentifierRef::from_arcs(&[1, 0, 9506, 2, 1]).unwrap();
    let cases: [(BorrowedData<'_>, &[u8]); 14] = [
        (BorrowedData::Boolean(true), &[0x83, 1, 0xff]),
        (
            BorrowedData::BitString(BitString {
                unused_bits: 4,
                bytes: &[0xf0],
            }),
            &[0x84, 2, 4, 0xf0],
        ),
        (BorrowedData::Integer(-42), &[0x85, 1, 0xd6]),
        (BorrowedData::Unsigned(128), &[0x86, 2, 0, 0x80]),
        (BorrowedData::FloatingPoint(&[8, 0]), &[0x87, 2, 8, 0]),
        (BorrowedData::OctetString(&[0xff]), &[0x89, 1, 0xff]),
        (BorrowedData::VisibleString(b"A"), &[0x8a, 1, 65]),
        (BorrowedData::GeneralizedTime(b"Z"), &[0x8b, 1, 90]),
        (
            BorrowedData::BinaryTime(&[1, 2, 3, 4]),
            &[0x8c, 4, 1, 2, 3, 4],
        ),
        (BorrowedData::Bcd(-1), &[0x8d, 1, 0xff]),
        (
            BorrowedData::BooleanArray(BitString {
                unused_bits: 0,
                bytes: &[1],
            }),
            &[0x8e, 2, 0, 1],
        ),
        (
            BorrowedData::ObjectIdentifier(oid),
            &[0x8f, 5, 40, 0xca, 0x22, 2, 1],
        ),
        (BorrowedData::MmsString(&[0xff]), &[0x90, 1, 0xff]),
        (
            BorrowedData::UtcTime(&[0; 8]),
            &[0x91, 8, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
    ];
    for (value, expected) in cases {
        assert_eq!(encoded(value), expected);
        assert_eq!(decode_data_borrowed(expected).unwrap(), value);
        for capacity in 0..expected.len() {
            let mut output = [0xa5; 64];
            assert_eq!(
                encode_data_into(value, &mut output[..capacity]),
                Err(DataError::BerSlice(SliceEncodeError::BufferTooSmall {
                    required: expected.len()
                }))
            );
            assert_eq!(output, [0xa5; 64]);
        }
        let mut output = [0xa5; 64];
        let n = encode_data_into(value, &mut output).unwrap();
        assert!(output[n..].iter().all(|b| *b == 0xa5));
    }
}
#[test]
fn nested_fixed_storage_wire_views_exact_iteration_and_canonical_reencoding() {
    let children = [
        BorrowedData::Boolean(true),
        BorrowedData::VisibleString(b"LD0"),
    ];
    let root_children = [
        BorrowedData::Unsigned(u64::MAX),
        BorrowedData::Array(BorrowedDataValues::from_slice(&children)),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&[])),
    ];
    let root = BorrowedData::Structure(BorrowedDataValues::from_slice(&root_children));
    let wire = encoded(root);
    let view = decode_data_borrowed(&wire).unwrap();
    assert_eq!(view, root);
    assert_eq!(encoded(view), wire);
    let BorrowedData::Structure(values) = view else {
        panic!("structure")
    };
    assert_eq!(values.len(), 3);
    let mut iter = values.iter();
    assert_eq!(iter.next(), Some(BorrowedData::Unsigned(u64::MAX)));
    assert_eq!(iter.len(), 2);
    assert_eq!(iter.clone().count(), 2);
    let BorrowedData::Array(array) = iter.next().unwrap() else {
        panic!("array")
    };
    assert_eq!(array.iter().next(), Some(BorrowedData::Boolean(true)));
    let BorrowedData::VisibleString(name) = array.iter().nth(1).unwrap() else {
        panic!("name")
    };
    assert!(
        name.as_ptr() >= wire.as_ptr() && name.as_ptr() < wire.as_ptr().wrapping_add(wire.len())
    );
    let BorrowedData::Structure(empty) = iter.next().unwrap() else {
        panic!("empty")
    };
    assert!(empty.is_empty());
    assert_eq!(iter.len(), 0);
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
    for octet in [1, 0x7f, 0xff] {
        let bytes = [0x83, 1, octet];
        let view = decode_data_borrowed(&bytes).unwrap();
        assert_eq!(encoded(view), [0x83, 1, 0xff]);
    }
}
#[test]
fn quotas_and_late_child_errors_preserve_complete_output() {
    let children = [
        BorrowedData::Boolean(true),
        BorrowedData::OctetString(b"abc"),
    ];
    let root = BorrowedData::Array(BorrowedDataValues::from_slice(&children));
    let wire = encoded(root);
    for (limits, resource) in [
        (
            DataLimits {
                max_depth: 0,
                ..DataLimits::default()
            },
            "nesting depth",
        ),
        (
            DataLimits {
                max_values: 2,
                ..DataLimits::default()
            },
            "value count",
        ),
        (
            DataLimits {
                max_value_octets: 2,
                ..DataLimits::default()
            },
            "value octets",
        ),
        (
            DataLimits {
                max_encoded_size: wire.len() - 1,
                ..DataLimits::default()
            },
            "encoded size",
        ),
    ] {
        let mut out = [0xa5; 64];
        assert!(
            matches!(encode_data_into_with_limits(root,limits,&mut out),Err(DataError::ResourceLimitExceeded {resource:r,..}) if r==resource)
        );
        assert_eq!(out, [0xa5; 64]);
        assert!(
            matches!(decode_data_borrowed_with_limits(&wire,limits),Err(DataError::ResourceLimitExceeded {resource:r,..}) if r==resource)
        );
    }
    let limits = DataLimits {
        max_depth: 1,
        max_values: 3,
        max_value_octets: 3,
        max_encoded_size: wire.len(),
    };
    assert_eq!(
        decode_data_borrowed_with_limits(&wire, limits).unwrap(),
        root
    );
    let invalid = [BorrowedData::Boolean(true), BorrowedData::UtcTime(&[0; 7])];
    let value = BorrowedData::Structure(BorrowedDataValues::from_slice(&invalid));
    for capacity in [0, 64] {
        let mut out = [0xa5; 64];
        assert_eq!(
            encode_data_into(value, &mut out[..capacity]),
            Err(DataError::InvalidUtcTime)
        );
        assert_eq!(out, [0xa5; 64]);
    }
    assert_eq!(
        decode_data_borrowed(&[0xa2, 6, 0x83, 1, 0xff, 0x91, 1, 0]),
        Err(DataError::InvalidUtcTime)
    );
}
#[test]
fn malformed_primitives_containers_trailing_and_original_quota_asymmetry() {
    for (bytes, error) in [
        (&[0x83, 0][..], DataError::InvalidBoolean),
        (&[0x84, 2, 1, 1], DataError::InvalidBitString),
        (&[0x86, 1, 0xff], DataError::InvalidUnsigned),
        (&[0x86, 2, 0, 1], DataError::InvalidUnsigned),
        (&[0x8a, 1, 0xff], DataError::InvalidCharacterString),
        (&[0x8c, 1, 0], DataError::InvalidBinaryTime),
        (&[0x91, 1, 0], DataError::InvalidUtcTime),
        (&[0x83, 1, 0, 0], DataError::TrailingData),
    ] {
        assert_eq!(decode_data_borrowed(bytes), Err(error));
    }
    assert!(decode_data_borrowed(&[0xa1, 2, 0x83, 1]).is_err());
    assert!(decode_data_borrowed(&[0x8f, 1, 0x80]).is_err());
    let limits = DataLimits {
        max_value_octets: 1,
        ..DataLimits::default()
    };
    let value = BorrowedData::BitString(BitString {
        unused_bits: 0,
        bytes: &[1],
    });
    let mut out = [0; 16];
    let n = encode_data_into_with_limits(value, limits, &mut out).unwrap();
    assert!(matches!(
        decode_data_borrowed_with_limits(&out[..n], limits),
        Err(DataError::ResourceLimitExceeded {
            resource: "value octets",
            ..
        })
    ));
    let zero = DataLimits {
        max_values: 0,
        ..DataLimits::default()
    };
    assert!(decode_data_borrowed_with_limits(&[0x83, 1, 0], zero).is_err());
}
#[test]
fn integer_extremes_long_lengths_oid_arcs_and_wire_sources() {
    for value in [i64::MIN, -129, -128, 0, 127, 128, i64::MAX] {
        for data in [BorrowedData::Integer(value), BorrowedData::Bcd(value)] {
            assert_eq!(decode_data_borrowed(&encoded(data)).unwrap(), data);
        }
    }
    for value in [0, 127, 128, u64::MAX] {
        let data = BorrowedData::Unsigned(value);
        assert_eq!(decode_data_borrowed(&encoded(data)).unwrap(), data);
    }
    for length in [0, 127, 128, 255, 256] {
        let bytes = vec![b'A'; length];
        let data = BorrowedData::OctetString(&bytes);
        assert_eq!(decode_data_borrowed(&encoded(data)).unwrap(), data);
    }
    let arcs = [2, u32::MAX - 80, u32::MAX];
    let oid = ObjectIdentifierRef::from_arcs(&arcs).unwrap();
    let wire = encoded(BorrowedData::ObjectIdentifier(oid));
    let view = decode_data_borrowed(&wire).unwrap();
    assert_eq!(view, BorrowedData::ObjectIdentifier(oid));
    assert_eq!(encoded(view), wire);
}
#[cfg(feature = "alloc")]
#[test]
fn owned_wire_errors_and_append_rollback_share_the_core_engine() {
    let nested = [
        BorrowedData::Boolean(true),
        BorrowedData::Integer(-42),
        BorrowedData::ObjectIdentifier(
            ObjectIdentifierRef::from_arcs(&[1, 0, 9506, 2, 1]).unwrap(),
        ),
    ];
    let value = BorrowedData::Structure(BorrowedDataValues::from_slice(&nested));
    let wire = encoded(value);
    let owned = value.to_owned();
    let mut out = vec![9, 8];
    encode_data(&owned, &mut out).unwrap();
    assert_eq!(&out[2..], wire);
    assert_eq!(decode_data(&wire).unwrap(), owned);
    for limits in [
        DataLimits {
            max_depth: 0,
            ..DataLimits::default()
        },
        DataLimits {
            max_values: 2,
            ..DataLimits::default()
        },
        DataLimits {
            max_encoded_size: 1,
            ..DataLimits::default()
        },
    ] {
        let mut output = vec![9, 8];
        let mut core = [0xa5; 64];
        assert_eq!(
            encode_data_with_limits(&owned, limits, &mut output).unwrap_err(),
            encode_data_into_with_limits(value, limits, &mut core).unwrap_err()
        );
        assert_eq!(output, [9, 8]);
        assert_eq!(core, [0xa5; 64]);
        assert_eq!(
            decode_data_with_limits(&wire, limits).unwrap_err(),
            decode_data_borrowed_with_limits(&wire, limits).unwrap_err()
        );
    }
    for bytes in [
        &[0x83, 0][..],
        &[0x86, 2, 0, 1],
        &[0xa2, 6, 0x83, 1, 0xff, 0x91, 1, 0],
        &[0x8f, 1, 0x80],
    ] {
        assert_eq!(
            decode_data(bytes).unwrap_err(),
            decode_data_borrowed(bytes).unwrap_err()
        );
    }
}
