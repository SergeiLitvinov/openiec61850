//! Project-authored X.501 borrowed-view, quota and atomic output regressions.
use openiec61850_acse::directory::*;
use openiec61850_ber::{Class, ObjectIdentifierRef, SliceEncodeError, Tag, encode_tlv_into};
fn attribute(value: &[u8]) -> BorrowedAttributeTypeAndValue<'_> {
    BorrowedAttributeTypeAndValue {
        attribute_type: ObjectIdentifierRef::from_arcs(&[2, 5, 4, 3]).unwrap(),
        value,
    }
}
fn rdn<'a>(
    attributes: &'a [BorrowedAttributeTypeAndValue<'a>],
) -> BorrowedRelativeDistinguishedName<'a> {
    BorrowedRelativeDistinguishedName {
        attributes: BorrowedAttributes::from_slice(attributes),
    }
}
fn name<'a>(rdns: &'a [BorrowedRelativeDistinguishedName<'a>]) -> BorrowedDirectoryName<'a> {
    BorrowedDirectoryName {
        rdns: BorrowedRdns::from_slice(rdns),
    }
}
#[test]
fn original_name_rdn_vectors_atomic_capacity_borrowing_and_iterators() {
    let attributes = [attribute(&[0x0c, 4, b's', b'e', b'r', b'v'])];
    let rdns = [rdn(&attributes)];
    let name = name(&rdns);
    let expected = [
        0x30, 15, 0x31, 13, 0x30, 11, 6, 3, 0x55, 4, 3, 0x0c, 4, b's', b'e', b'r', b'v',
    ];
    for capacity in 0..expected.len() {
        let mut output = [0xa5; 64];
        assert_eq!(
            encode_name_into(name, DirectoryLimits::default(), &mut output[..capacity]),
            Err(DirectorySliceError::Output(
                SliceEncodeError::BufferTooSmall {
                    required: expected.len()
                }
            ))
        );
        assert_eq!(output, [0xa5; 64]);
    }
    let mut output = [0xa5; 64];
    let size = encode_name_into(name, DirectoryLimits::default(), &mut output).unwrap();
    assert_eq!(&output[..size], expected);
    assert!(output[size..].iter().all(|byte| *byte == 0xa5));
    let decoded = decode_name_borrowed(&output[..size], DirectoryLimits::default()).unwrap();
    assert_eq!(decoded, name);
    let mut iterator = decoded.rdns.iter();
    assert_eq!(iterator.len(), 1);
    let first = iterator.next().unwrap();
    assert_eq!(iterator.clone().next(), None);
    assert_eq!(iterator.next(), None);
    assert_eq!(iterator.next(), None);
    let mut iterator = first.attributes.iter();
    assert_eq!(iterator.len(), 1);
    let value = iterator.next().unwrap();
    assert_eq!(value.value.as_ptr(), output[11..].as_ptr());
    assert_eq!(iterator.len(), 0);
    assert_eq!(iterator.next(), None);
    assert_eq!(iterator.next(), None);
    assert!(!format!("{:?}", decoded.rdns).contains("serv"));
    for capacity in 0..expected.len() - 2 {
        let mut output = [0xa5; 64];
        assert!(
            encode_relative_distinguished_name_into(
                rdns[0],
                DirectoryLimits::default(),
                &mut output[..capacity]
            )
            .is_err()
        );
        assert_eq!(output, [0xa5; 64]);
    }
    let count =
        encode_relative_distinguished_name_into(rdns[0], DirectoryLimits::default(), &mut output)
            .unwrap();
    assert_eq!(&output[..count], &expected[2..]);
    assert_eq!(
        decode_relative_distinguished_name_borrowed(&output[..count], DirectoryLimits::default())
            .unwrap(),
        rdns[0]
    );
}
#[test]
fn length_boundaries_and_caller_order_survive_wire_views() {
    for size in [0, 1, 127, 128, 255, 256, 65_536] {
        let payload = vec![0x5a; size];
        let mut tlv = vec![0; size + 16];
        let count =
            encode_tlv_into(Tag::new(Class::Universal, false, 4), &payload, &mut tlv).unwrap();
        tlv.truncate(count);
        let attributes = [attribute(&tlv), attribute(&[5, 0])];
        let rdns = [rdn(&attributes), rdn(&attributes[..1])];
        let name = name(&rdns);
        let limits = DirectoryLimits {
            max_encoded_len: usize::MAX,
            max_attribute_value_len: usize::MAX,
            ..DirectoryLimits::default()
        };
        let mut output = vec![0xa5; size * 2 + 128];
        let count = encode_name_into(name, limits, &mut output).unwrap();
        let decoded = decode_name_borrowed(&output[..count], limits).unwrap();
        assert_eq!(decoded, name);
        assert_eq!(
            decoded
                .rdns
                .iter()
                .next()
                .unwrap()
                .attributes
                .iter()
                .nth(1)
                .unwrap()
                .value,
            &[5, 0]
        );
        let mut copied = vec![0; output.len()];
        let second = encode_name_into(decoded, limits, &mut copied).unwrap();
        assert_eq!(&copied[..second], &output[..count]);
    }
    let root = decode_name_borrowed(&[0x30, 0], DirectoryLimits::default()).unwrap();
    assert!(root.rdns.is_empty());
    let mut output = [0xa5; 8];
    assert_eq!(
        encode_name_into(root, DirectoryLimits::default(), &mut output).unwrap(),
        2
    );
    assert_eq!(&output[..2], &[0x30, 0]);
}
#[test]
fn every_directory_quota_and_late_malformed_input_is_atomic() {
    let attributes = [attribute(&[5, 0]), attribute(&[5, 0])];
    let rdns = [rdn(&attributes), rdn(&attributes)];
    let name = name(&rdns);
    let mut encoded = [0; 128];
    let count = encode_name_into(name, DirectoryLimits::default(), &mut encoded).unwrap();
    for limits in [
        DirectoryLimits {
            max_encoded_len: count - 1,
            ..DirectoryLimits::default()
        },
        DirectoryLimits {
            max_rdns: 1,
            ..DirectoryLimits::default()
        },
        DirectoryLimits {
            max_attributes_per_rdn: 1,
            ..DirectoryLimits::default()
        },
        DirectoryLimits {
            max_attribute_value_len: 1,
            ..DirectoryLimits::default()
        },
    ] {
        assert!(decode_name_borrowed(&encoded[..count], limits).is_err());
        let mut output = [0xa5; 128];
        assert!(encode_name_into(name, limits, &mut output).is_err());
        assert_eq!(output, [0xa5; 128]);
    }
    let attributes = [attribute(&[5, 0]), attribute(&[5, 0, 5, 0])];
    let rdns = [rdn(&attributes)];
    let mut output = [0xa5; 128];
    assert!(encode_name_into(name_of(&rdns), DirectoryLimits::default(), &mut output).is_err());
    assert_eq!(output, [0xa5; 128]);
    let inputs: &[&[u8]] = &[
        &[0x30, 2, 0x31, 0],
        &[0x30, 0, 0],
        &[0x30, 13, 0x31, 11, 0x30, 9, 6, 3, 0x55, 4, 3, 5, 0, 5, 0],
        &[0x30, 11, 0x31, 9, 0x30, 7, 6, 3, 0x80, 0x55, 3, 5, 0],
        &[0x30, 13, 0x31, 11, 0x30, 7, 6, 3, 0x55, 4, 3, 5, 0, 0x30, 0],
    ];
    for input in inputs {
        assert!(
            decode_name_borrowed(input, DirectoryLimits::default()).is_err(),
            "{input:?}"
        );
    }
}
fn name_of<'a>(rdns: &'a [BorrowedRelativeDistinguishedName<'a>]) -> BorrowedDirectoryName<'a> {
    BorrowedDirectoryName {
        rdns: BorrowedRdns::from_slice(rdns),
    }
}
#[cfg(feature = "alloc")]
#[test]
fn owned_directory_shares_wire_and_error_profile() {
    let attributes = [attribute(&[0x0c, 1, b'x'])];
    let rdns = [rdn(&attributes)];
    let name = name(&rdns);
    let owned = name.to_owned();
    let mut output = [0; 64];
    let count = encode_name_into(name, DirectoryLimits::default(), &mut output).unwrap();
    assert_eq!(encode_name(&owned).unwrap(), &output[..count]);
    assert_eq!(decode_name(&output[..count]).unwrap(), owned);
    assert_eq!(
        decode_name(&[0x30, 2, 0x31, 0]).unwrap_err(),
        decode_name_borrowed(&[0x30, 2, 0x31, 0], DirectoryLimits::default()).unwrap_err()
    );
}
