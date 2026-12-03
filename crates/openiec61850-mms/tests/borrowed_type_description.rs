//! Caller-memory type discovery, canonical wire and whole-tree quota regressions.
use openiec61850_mms::variable_access::{ObjectName, type_description::*};

#[test]
fn caller_nodes_all_scalar_kinds_and_canonical_booleans() {
    let limits = TypeLimits::default();
    for node in [
        BorrowedTypeDescription::Boolean,
        BorrowedTypeDescription::BitString(-16),
        BorrowedTypeDescription::Integer(64),
        BorrowedTypeDescription::Unsigned(32),
        BorrowedTypeDescription::FloatingPoint {
            format_width: 32,
            exponent_width: 8,
        },
        BorrowedTypeDescription::OctetString(0),
        BorrowedTypeDescription::VisibleString(-256),
        BorrowedTypeDescription::MmsString(i32::MIN),
        BorrowedTypeDescription::GeneralizedTime,
        BorrowedTypeDescription::BinaryTime(true),
        BorrowedTypeDescription::Bcd(3),
        BorrowedTypeDescription::ObjectIdentifier,
        BorrowedTypeDescription::UtcTime,
    ] {
        let mut output = [0xa5; 32];
        let length = encode_type_into(BorrowedType::from_node(&node), limits, &mut output).unwrap();
        let decoded = decode_type_borrowed(&output[..length], limits).unwrap();
        assert_eq!(decoded.node(), node);
        assert!(output[length..].iter().all(|byte| *byte == 0xa5));
    }
    let decoded = decode_type_borrowed(&[0x8c, 1, 1], limits).unwrap();
    let mut output = [0; 3];
    encode_type_into(decoded, limits, &mut output).unwrap();
    assert_eq!(output, [0x8c, 1, 0xff]);
}

#[test]
fn nested_arrays_structures_components_and_exact_capacity() {
    let leaf = BorrowedTypeDescription::Unsigned(32);
    let array = BorrowedTypeDescription::Array {
        count: u32::MAX,
        element: BorrowedType::from_node(&leaf),
    };
    let components = [BorrowedTypeComponent {
        name: Some(b"values"),
        description: BorrowedType::from_node(&array),
    }];
    let root = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let value = BorrowedType::from_node(&root);
    let limits = TypeLimits::default();
    let mut output = [0xa5; 128];
    let length = encode_type_into(value, limits, &mut output).unwrap();
    let decoded = decode_type_borrowed(&output[..length], limits).unwrap();
    assert_eq!(decoded, value);
    let BorrowedTypeDescription::Structure(components) = decoded.node() else {
        panic!()
    };
    let mut iter = components.iter();
    assert_eq!(iter.len(), 1);
    assert_eq!(iter.clone().count(), 1);
    assert_eq!(iter.next().unwrap().name, Some(&b"values"[..]));
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
    let mut short = vec![0x5a; length - 1];
    assert!(encode_type_into(value, limits, &mut short).is_err());
    assert!(short.iter().all(|byte| *byte == 0x5a));
    for quotas in [
        TypeLimits {
            max_nodes: 2,
            ..limits
        },
        TypeLimits {
            max_depth: 2,
            ..limits
        },
        TypeLimits {
            max_identifier_length: 5,
            ..limits
        },
        TypeLimits {
            max_pdu_size: length - 1,
            ..limits
        },
    ] {
        assert!(decode_type_borrowed(&output[..length], quotas).is_err());
        let mut target = [0x5a; 128];
        assert!(encode_type_into(value, quotas, &mut target).is_err());
        assert_eq!(target, [0x5a; 128]);
    }
}

#[test]
fn duplicate_empty_names_and_invalid_scalar_nodes_fail_atomically() {
    let leaf = BorrowedTypeDescription::Boolean;
    let components = [BorrowedTypeComponent {
        name: Some(b"x"),
        description: BorrowedType::from_node(&leaf),
    }; 2];
    let empty_name = [BorrowedTypeComponent {
        name: Some(b""),
        description: BorrowedType::from_node(&leaf),
    }];
    for node in [
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components)),
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&empty_name)),
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&[])),
        BorrowedTypeDescription::Integer(0),
        BorrowedTypeDescription::Unsigned(0),
        BorrowedTypeDescription::FloatingPoint {
            format_width: 8,
            exponent_width: 7,
        },
    ] {
        let mut output = [0x5a; 128];
        assert!(
            encode_type_into(
                BorrowedType::from_node(&node),
                TypeLimits::default(),
                &mut output
            )
            .is_err()
        );
        assert_eq!(output, [0x5a; 128]);
    }
    for bytes in [
        &b"\xa1\x08\x80\x01\xff\x81\x01\x01\xa2\x00"[..],
        &b"\xa2\x00"[..],
        &b"\x85\x01\x00"[..],
        &b"\x83\x01\x00"[..],
        &b"\x83\x00\x00"[..],
    ] {
        assert!(decode_type_borrowed(bytes, TypeLimits::default()).is_err());
    }
}

#[test]
fn maximum_depth_schema_roundtrips_without_array_expansion() {
    use openiec61850_ber::{Class, Tag, encode_tlv_into};
    let limits = TypeLimits {
        max_depth: 64,
        ..TypeLimits::default()
    };
    let mut wire = vec![0x83, 0];
    for _ in 0..63 {
        let mut fields = vec![0x81, 1, 0];
        let mut encoded = vec![0; wire.len() + 8];
        let length = encode_tlv_into(
            Tag::new(Class::ContextSpecific, true, 2),
            &wire,
            &mut encoded,
        )
        .unwrap();
        fields.extend_from_slice(&encoded[..length]);
        wire.clear();
        wire.resize(fields.len() + 8, 0);
        let length = encode_tlv_into(
            Tag::new(Class::ContextSpecific, true, 1),
            &fields,
            &mut wire,
        )
        .unwrap();
        wire.truncate(length);
    }
    let decoded = decode_type_borrowed(&wire, limits).unwrap();
    let mut output = vec![0; wire.len()];
    encode_type_into(decoded, limits, &mut output).unwrap();
    assert_eq!(output, wire);
    assert!(
        decode_type_borrowed(
            &wire,
            TypeLimits {
                max_depth: 63,
                ..limits
            }
        )
        .is_err()
    );
    assert!(
        decode_type_borrowed(
            &wire,
            TypeLimits {
                max_depth: 65,
                ..limits
            }
        )
        .is_err()
    );
}

#[test]
fn request_response_golden_vectors_and_late_malformed_child_validation() {
    let limits = TypeLimits::default();
    let mut output = [0xa5; 64];
    let length =
        encode_request_into(1, ObjectName::VmdSpecific(b"x"), limits, &mut output).unwrap();
    assert_eq!(
        &output[..length],
        &[0xa0, 10, 2, 1, 1, 0xa6, 5, 0xa0, 3, 0x80, 1, b'x']
    );
    assert_eq!(
        decode_request(&output[..length], limits).unwrap(),
        (1, ObjectName::VmdSpecific(b"x"))
    );
    let node = BorrowedTypeDescription::Boolean;
    let attributes = BorrowedVariableAttributes {
        deletable: false,
        description: BorrowedType::from_node(&node),
    };
    let length = encode_response_into(1, attributes, limits, &mut output).unwrap();
    assert_eq!(
        &output[..length],
        &[0xa1, 12, 2, 1, 1, 0xa6, 7, 0x80, 1, 0, 0xa2, 2, 0x83, 0]
    );
    assert_eq!(
        decode_response_borrowed(&output[..length], limits).unwrap(),
        (1, attributes)
    );
    for end in 0..length {
        assert!(decode_response_borrowed(&output[..end], limits).is_err());
    }
    let mut malformed = output[..length].to_vec();
    malformed[length - 2] = 0x85;
    assert!(decode_response_borrowed(&malformed, limits).is_err());
}

#[cfg(feature = "alloc")]
#[test]
fn core_and_owned_engines_share_nested_schema_and_wire() {
    let owned = TypeDescription::Structure(vec![TypeComponent {
        name: Some(b"x".to_vec()),
        description: TypeDescription::Array {
            count: u32::MAX,
            element: Box::new(TypeDescription::Unsigned(32)),
        },
    }]);
    let limits = TypeLimits::default();
    let mut wire = vec![0x5a];
    encode_type(&owned, limits, &mut wire).unwrap();
    let decoded = decode_type_borrowed(&wire[1..], limits).unwrap();
    let mut output = vec![0; wire.len() - 1];
    encode_type_into(decoded, limits, &mut output).unwrap();
    assert_eq!(output, wire[1..]);
    assert_eq!(decode_type(&output, limits).unwrap(), owned);
}
