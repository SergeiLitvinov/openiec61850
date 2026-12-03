//! Core schema/value conformance boundaries and parity with hosted callers.
use openiec61850_mms::{
    BitString,
    data::{BorrowedData, BorrowedDataValues, DataLimits},
    variable_access::type_description::*,
};

#[test]
fn selected_values_follow_complete_root_types_without_projected_tree_allocation() {
    use openiec61850_mms::variable_access::*;
    let scalar = BorrowedTypeDescription::Unsigned(8);
    let fields = [BorrowedTypeComponent {
        name: Some(b"setVal"),
        description: BorrowedType::from_node(&scalar),
    }];
    let element = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let root = BorrowedTypeDescription::Array {
        count: 4,
        element: BorrowedType::from_node(&element),
    };
    let schema = BorrowedType::from_node(&root);
    let check = |selection, value| {
        schema.check_selected_value(
            selection,
            value,
            TypeLimits::default(),
            DataLimits::default(),
            VariableAccessLimits::default(),
        )
    };
    let steps = [
        AlternateAccessStep::IndexRange {
            low_index: 1,
            number_of_elements: 2,
        },
        AlternateAccessStep::Component(b"setVal"),
    ];
    let selection = Some(BorrowedAlternateAccess::Path(
        BorrowedAccessPath::from_slice(&steps),
    ));
    let values = [BorrowedData::Unsigned(17), BorrowedData::Unsigned(255)];
    assert_eq!(
        check(
            selection,
            BorrowedData::Array(BorrowedDataValues::from_slice(&values))
        ),
        Ok(true)
    );
    assert_eq!(
        check(
            selection,
            BorrowedData::Array(BorrowedDataValues::from_slice(&values[..1]))
        ),
        Ok(false)
    );
    let overflow = [BorrowedData::Unsigned(17), BorrowedData::Unsigned(256)];
    assert_eq!(
        check(
            selection,
            BorrowedData::Array(BorrowedDataValues::from_slice(&overflow))
        ),
        Ok(false)
    );
    let out_of_range = [
        AlternateAccessStep::Index(4),
        AlternateAccessStep::Component(b"setVal"),
    ];
    assert_eq!(
        check(
            Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&out_of_range)
            )),
            BorrowedData::Unsigned(17)
        ),
        Ok(false)
    );
    let all = [
        AlternateAccessStep::AllElements,
        AlternateAccessStep::Component(b"setVal"),
    ];
    let whole = [BorrowedData::Unsigned(17); 4];
    assert_eq!(
        check(
            Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&all)
            )),
            BorrowedData::Array(BorrowedDataValues::from_slice(&whole))
        ),
        Ok(true)
    );
    let bad_range = Some(BorrowedAlternateAccess::Selection(
        AlternateAccessStep::IndexRange {
            low_index: u32::MAX,
            number_of_elements: 2,
        },
    ));
    assert_eq!(
        check(
            bad_range,
            BorrowedData::Array(BorrowedDataValues::from_slice(&values))
        ),
        Ok(false)
    );
}

#[test]
fn empty_selected_arrays_still_require_a_valid_schema_path() {
    use openiec61850_mms::variable_access::*;
    let scalar = BorrowedTypeDescription::Unsigned(8);
    let fields = [BorrowedTypeComponent {
        name: Some(b"setVal"),
        description: BorrowedType::from_node(&scalar),
    }];
    let element = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let root = BorrowedTypeDescription::Array {
        count: 0,
        element: BorrowedType::from_node(&element),
    };
    let empty = BorrowedData::Array(BorrowedDataValues::from_slice(&[]));
    for (name, expected) in [(&b"setVal"[..], true), (&b"unknown"[..], false)] {
        let path = [
            AlternateAccessStep::AllElements,
            AlternateAccessStep::Component(name),
        ];
        assert_eq!(
            BorrowedType::from_node(&root).check_selected_value(
                Some(BorrowedAlternateAccess::Path(
                    BorrowedAccessPath::from_slice(&path)
                )),
                empty,
                TypeLimits::default(),
                DataLimits::default(),
                VariableAccessLimits::default(),
            ),
            Ok(expected)
        );
    }
}

#[test]
fn selected_branch_checks_use_explicit_ordered_structure_profile_and_complete_quotas() {
    use openiec61850_mms::variable_access::*;
    let unsigned = BorrowedTypeDescription::Unsigned(8);
    let boolean = BorrowedTypeDescription::Boolean;
    let fields = [
        BorrowedTypeComponent {
            name: Some(b"enabled"),
            description: BorrowedType::from_node(&boolean),
        },
        BorrowedTypeComponent {
            name: Some(b"count"),
            description: BorrowedType::from_node(&unsigned),
        },
    ];
    let root = BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&fields));
    let count = [AlternateAccessStep::Component(b"count")];
    let enabled = [AlternateAccessStep::Component(b"enabled")];
    let mut branches = [
        BorrowedAccessBranch {
            component_name: Some(b"first"),
            path: BorrowedAccessPath::from_slice(&count),
        },
        BorrowedAccessBranch {
            component_name: Some(b"last"),
            path: BorrowedAccessPath::from_slice(&enabled),
        },
    ];
    let values = [BorrowedData::Unsigned(17), BorrowedData::Boolean(true)];
    let check = |branches: &[_], values: &[_], data| {
        BorrowedType::from_node(&root).check_selected_value(
            Some(BorrowedAlternateAccess::Branches(
                BorrowedAccessBranches::from_slice(branches),
            )),
            BorrowedData::Structure(BorrowedDataValues::from_slice(values)),
            TypeLimits::default(),
            data,
            VariableAccessLimits::default(),
        )
    };
    assert_eq!(check(&branches, &values, DataLimits::default()), Ok(true));
    assert_eq!(
        check(&branches, &[values[1], values[0]], DataLimits::default()),
        Ok(false)
    );
    assert!(
        check(
            &branches,
            &values,
            DataLimits {
                max_values: 2,
                ..DataLimits::default()
            }
        )
        .is_err()
    );
    branches[1].component_name = Some(b"first");
    assert_eq!(check(&branches, &values, DataLimits::default()), Ok(false));
}

fn check(node: BorrowedTypeDescription<'_>, value: BorrowedData<'_>, expected: bool) {
    let schema = BorrowedType::from_node(&node);
    assert_eq!(
        schema
            .check_value(value, TypeLimits::default(), DataLimits::default())
            .unwrap(),
        expected
    );
    assert_eq!(schema.accepts_value(value), expected);
    #[cfg(feature = "alloc")]
    {
        let mut output = [0; 128];
        let length = encode_type_into(schema, TypeLimits::default(), &mut output).unwrap();
        let owned = decode_type(&output[..length], TypeLimits::default()).unwrap();
        assert_eq!(owned.accepts_value(&value.to_owned()), expected);
    }
}

#[test]
fn integer_unsigned_and_decimal_boundaries() {
    for (width, value, expected) in [
        (1, -1, true),
        (1, 0, true),
        (1, 1, false),
        (8, -128, true),
        (8, 127, true),
        (8, -129, false),
        (8, 128, false),
        (63, i64::MAX, false),
        (64, i64::MIN, true),
        (255, i64::MAX, true),
    ] {
        check(
            BorrowedTypeDescription::Integer(width),
            BorrowedData::Integer(value),
            expected,
        );
    }
    for (width, value, expected) in [
        (1, 1, true),
        (1, 2, false),
        (8, 255, true),
        (8, 256, false),
        (63, u64::MAX, false),
        (64, u64::MAX, true),
        (255, u64::MAX, true),
    ] {
        check(
            BorrowedTypeDescription::Unsigned(width),
            BorrowedData::Unsigned(value),
            expected,
        );
    }
    for (width, value, expected) in [
        (1, 0, true),
        (1, 9, true),
        (1, 10, false),
        (2, 99, true),
        (2, 100, false),
        (19, i64::MAX, true),
        (19, -1, false),
    ] {
        check(
            BorrowedTypeDescription::Bcd(width),
            BorrowedData::Bcd(value),
            expected,
        );
    }
    check(
        BorrowedTypeDescription::Integer(8),
        BorrowedData::Unsigned(1),
        false,
    );
}

#[test]
fn fixed_maximum_strings_unicode_and_bit_counts() {
    for (size, bytes, expected) in [
        (0, &b""[..], true),
        (2, &b"ab"[..], true),
        (2, &b"a"[..], false),
        (-2, &b"a"[..], true),
        (-2, &b"abc"[..], false),
        (i32::MIN, &b"abc"[..], true),
    ] {
        check(
            BorrowedTypeDescription::OctetString(size),
            BorrowedData::OctetString(bytes),
            expected,
        );
        check(
            BorrowedTypeDescription::VisibleString(size),
            BorrowedData::VisibleString(bytes),
            expected,
        );
    }
    check(
        BorrowedTypeDescription::MmsString(2),
        BorrowedData::MmsString("я🙂".as_bytes()),
        true,
    );
    check(
        BorrowedTypeDescription::MmsString(6),
        BorrowedData::MmsString("я🙂".as_bytes()),
        false,
    );
    check(
        BorrowedTypeDescription::MmsString(-2),
        BorrowedData::MmsString("я🙂a".as_bytes()),
        false,
    );
    // MMS Data preserves raw MMSString octets; UTF-8 validity belongs to schema conformance.
    check(
        BorrowedTypeDescription::MmsString(-2),
        BorrowedData::MmsString(&[0xff]),
        false,
    );
    let bits = BorrowedData::BitString(BitString {
        unused_bits: 6,
        bytes: &[0x80],
    });
    check(BorrowedTypeDescription::BitString(2), bits, true);
    check(BorrowedTypeDescription::BitString(8), bits, false);
    check(BorrowedTypeDescription::BitString(-8), bits, true);
    check(
        BorrowedTypeDescription::BitString(0),
        BorrowedData::BitString(BitString {
            unused_bits: 0,
            bytes: &[],
        }),
        true,
    );
}

#[test]
fn floating_time_oid_and_boolean_kind_matching() {
    let float = BorrowedTypeDescription::FloatingPoint {
        format_width: 32,
        exponent_width: 8,
    };
    check(float, BorrowedData::FloatingPoint(&[8, 0, 0, 0, 0]), true);
    check(float, BorrowedData::FloatingPoint(&[11, 0, 0, 0, 0]), false);
    check(float, BorrowedData::FloatingPoint(&[8, 0, 0, 0]), false);
    check(
        BorrowedTypeDescription::BinaryTime(false),
        BorrowedData::BinaryTime(&[0; 4]),
        true,
    );
    check(
        BorrowedTypeDescription::BinaryTime(true),
        BorrowedData::BinaryTime(&[0; 4]),
        false,
    );
    check(
        BorrowedTypeDescription::BinaryTime(true),
        BorrowedData::BinaryTime(&[0; 6]),
        true,
    );
    check(
        BorrowedTypeDescription::UtcTime,
        BorrowedData::UtcTime(&[0; 8]),
        true,
    );
    check(
        BorrowedTypeDescription::GeneralizedTime,
        BorrowedData::GeneralizedTime(b"20261004000000Z"),
        true,
    );
    let oid = openiec61850_ber::ObjectIdentifierRef::from_ber_contents(&[42, 3]).unwrap();
    check(
        BorrowedTypeDescription::ObjectIdentifier,
        BorrowedData::ObjectIdentifier(oid),
        true,
    );
    check(
        BorrowedTypeDescription::Boolean,
        BorrowedData::Boolean(true),
        true,
    );
    check(
        BorrowedTypeDescription::Boolean,
        BorrowedData::Integer(1),
        false,
    );
}

#[test]
fn arrays_structures_and_wire_views_preserve_order_and_cardinality() {
    let integer = BorrowedTypeDescription::Integer(8);
    let boolean = BorrowedTypeDescription::Boolean;
    let array = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&integer),
    };
    let values = [BorrowedData::Integer(-128), BorrowedData::Integer(127)];
    check(
        array,
        BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
        true,
    );
    check(
        array,
        BorrowedData::Array(BorrowedDataValues::from_slice(&values[..1])),
        false,
    );
    let bad = [BorrowedData::Integer(-128), BorrowedData::Integer(128)];
    check(
        array,
        BorrowedData::Array(BorrowedDataValues::from_slice(&bad)),
        false,
    );
    let components = [
        BorrowedTypeComponent {
            name: Some(b"a"),
            description: BorrowedType::from_node(&array),
        },
        BorrowedTypeComponent {
            name: None,
            description: BorrowedType::from_node(&boolean),
        },
    ];
    let structure =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let children = [
        BorrowedData::Array(BorrowedDataValues::from_slice(&values)),
        BorrowedData::Boolean(false),
    ];
    let value = BorrowedData::Structure(BorrowedDataValues::from_slice(&children));
    check(structure, value, true);
    check(
        structure,
        BorrowedData::Structure(BorrowedDataValues::from_slice(&children[..1])),
        false,
    );
    let mut schema_bytes = [0; 128];
    let length = encode_type_into(
        BorrowedType::from_node(&structure),
        TypeLimits::default(),
        &mut schema_bytes,
    )
    .unwrap();
    let wire_schema = decode_type_borrowed(&schema_bytes[..length], TypeLimits::default()).unwrap();
    let mut data_bytes = [0; 128];
    let length = openiec61850_mms::data::encode_data_into(value, &mut data_bytes).unwrap();
    let wire_value = openiec61850_mms::data::decode_data_borrowed(&data_bytes[..length]).unwrap();
    assert!(wire_schema.accepts_value(wire_value));
}

#[test]
fn complete_validation_distinguishes_mismatch_from_malformed_or_quota_errors() {
    let integer = BorrowedTypeDescription::Integer(8);
    let boolean = BorrowedTypeDescription::Boolean;
    let components = [
        BorrowedTypeComponent {
            name: Some(b"a"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"b"),
            description: BorrowedType::from_node(&boolean),
        },
    ];
    let structure =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let schema = BorrowedType::from_node(&structure);
    // First child mismatches, but the later malformed child must still be detected.
    let children = [BorrowedData::Boolean(true), BorrowedData::UtcTime(&[0; 7])];
    let malformed = BorrowedData::Structure(BorrowedDataValues::from_slice(&children));
    assert!(
        schema
            .check_value(malformed, TypeLimits::default(), DataLimits::default())
            .is_err()
    );
    assert!(!schema.accepts_value(malformed));
    let valid = [BorrowedData::Integer(1), BorrowedData::Boolean(false)];
    let value = BorrowedData::Structure(BorrowedDataValues::from_slice(&valid));
    for (types, data) in [
        (
            TypeLimits {
                max_nodes: 2,
                ..TypeLimits::default()
            },
            DataLimits::default(),
        ),
        (
            TypeLimits {
                max_depth: 1,
                ..TypeLimits::default()
            },
            DataLimits::default(),
        ),
        (
            TypeLimits::default(),
            DataLimits {
                max_values: 2,
                ..DataLimits::default()
            },
        ),
        (
            TypeLimits::default(),
            DataLimits {
                max_depth: 0,
                ..DataLimits::default()
            },
        ),
        (
            TypeLimits::default(),
            DataLimits {
                max_encoded_size: 1,
                ..DataLimits::default()
            },
        ),
    ] {
        assert!(schema.check_value(value, types, data).is_err());
    }
    let invalid = BorrowedTypeDescription::Integer(0);
    assert!(
        BorrowedType::from_node(&invalid)
            .check_value(
                BorrowedData::Boolean(true),
                TypeLimits::default(),
                DataLimits::default()
            )
            .is_err()
    );
    assert!(
        !BorrowedType::from_node(&integer).accepts_value(BorrowedData::BitString(BitString {
            unused_bits: 6,
            bytes: &[0x81]
        }))
    );
}
