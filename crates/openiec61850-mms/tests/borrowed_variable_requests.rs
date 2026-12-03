//! Allocation-free requests: explicit wire fixtures, whole-request validation and owned parity.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::{data::*, variable_access::*};

fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match bytes.len() {
        0..=127 => out.push(u8::try_from(bytes.len()).unwrap()),
        128..=255 => out.extend_from_slice(&[0x81, u8::try_from(bytes.len()).unwrap()]),
        _ => {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
        }
    }
    out.extend_from_slice(bytes);
    out
}
fn read_fixture(alternate: &[u8]) -> Vec<u8> {
    let mut entry = vec![0xa0, 3, 0x80, 1, b'v'];
    entry.extend_from_slice(alternate);
    let access = tlv(0xa1, &tlv(0xa0, &tlv(0x30, &entry)));
    let mut fields = vec![2, 1, 1];
    fields.extend(tlv(0xa4, &access));
    tlv(0xa0, &fields)
}
fn request<'a>(specs: &'a [BorrowedVariableSpecification<'a>]) -> BorrowedReadRequest<'a> {
    BorrowedReadRequest {
        specification_with_result: false,
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(specs)),
    }
}
fn atomic(expected: &[u8], encode: impl Fn(&mut [u8]) -> Result<usize, VariableAccessError>) {
    for capacity in 0..expected.len() {
        let mut out = vec![0xa5; expected.len() + 8];
        assert_eq!(
            encode(&mut out[..capacity]),
            Err(VariableAccessError::BerSlice(
                SliceEncodeError::BufferTooSmall {
                    required: expected.len()
                }
            ))
        );
        assert!(out.iter().all(|byte| *byte == 0xa5));
    }
    let mut out = vec![0xa5; expected.len() + 8];
    let count = encode(&mut out).unwrap();
    assert_eq!(&out[..count], expected);
    assert!(out[count..].iter().all(|byte| *byte == 0xa5));
}
fn check_access(access: BorrowedAlternateAccess<'_>, selection: &[u8]) {
    let specs = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b"v"),
        alternate_access: Some(access),
    }];
    let req = request(&specs);
    let wire = read_fixture(&tlv(0xa5, selection));
    atomic(&wire, |out| encode_read_request_into(1, req, out));
    let (id, decoded) = decode_read_request_borrowed(&wire).unwrap();
    assert_eq!(id, 1);
    assert_eq!(decoded, req);
    atomic(&wire, |out| encode_read_request_into(id, decoded, out));
    #[cfg(feature = "alloc")]
    {
        let (id, owned) = decode_read_request(&wire).unwrap();
        let mut out = vec![0x55];
        encode_read_request(id, &owned, &mut out).unwrap();
        assert_eq!(&out[1..], wire);
    }
}
#[test]
fn primitive_path_and_named_branch_fixed_vectors() {
    for (step, wire) in [
        (AlternateAccessStep::Component(b"x"), vec![0x81, 1, b'x']),
        (
            AlternateAccessStep::Index(u32::MAX),
            vec![0x82, 5, 0, 0xff, 0xff, 0xff, 0xff],
        ),
        (
            AlternateAccessStep::IndexRange {
                low_index: 2,
                number_of_elements: 3,
            },
            vec![0xa3, 6, 0x80, 1, 2, 0x81, 1, 3],
        ),
        (AlternateAccessStep::AllElements, vec![0x84, 0]),
    ] {
        check_access(BorrowedAlternateAccess::Selection(step), &wire);
    }
    let steps = [
        AlternateAccessStep::Component(b"x"),
        AlternateAccessStep::Index(7),
    ];
    let path = BorrowedAccessPath::from_slice(&steps);
    let path_wire = [0xa0, 8, 0x80, 1, b'x', 0x30, 3, 0x82, 1, 7];
    check_access(BorrowedAlternateAccess::Path(path), &path_wire);
    let all_steps = [
        AlternateAccessStep::AllElements,
        AlternateAccessStep::Component(b"x"),
    ];
    check_access(
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&all_steps)),
        &[0xa0, 7, 0x83, 0, 0x30, 3, 0x81, 1, b'x'],
    );
    let branches = [BorrowedAccessBranch {
        component_name: Some(b"r"),
        path,
    }];
    let mut named = vec![0x80, 1, b'r'];
    named.extend_from_slice(&path_wire);
    check_access(
        BorrowedAlternateAccess::Branches(BorrowedAccessBranches::from_slice(&branches)),
        &tlv(0xa5, &named),
    );
    let terminal = [AlternateAccessStep::AllElements];
    let branches = [
        branches[0],
        BorrowedAccessBranch {
            component_name: None,
            path: BorrowedAccessPath::from_slice(&terminal),
        },
    ];
    let mut multi = tlv(0xa5, &named);
    multi.extend_from_slice(&[0x84, 0]);
    check_access(
        BorrowedAlternateAccess::Branches(BorrowedAccessBranches::from_slice(&branches)),
        &multi,
    );
}
#[test]
fn long_lengths_all_nested_step_tags_and_iterators_borrow_original_storage() {
    let name = [b'x'; 130];
    let steps = [
        AlternateAccessStep::Component(&name),
        AlternateAccessStep::Index(u32::MAX),
        AlternateAccessStep::IndexRange {
            low_index: u32::MAX,
            number_of_elements: u32::MAX,
        },
        AlternateAccessStep::AllElements,
    ];
    let mut path_wire = vec![0x84, 0];
    for step_wire in [
        vec![
            0xa2, 14, 0x80, 5, 0, 0xff, 0xff, 0xff, 0xff, 0x81, 5, 0, 0xff, 0xff, 0xff, 0xff,
        ],
        vec![0x81, 5, 0, 0xff, 0xff, 0xff, 0xff],
        tlv(0x80, &name),
    ] {
        let mut fields = step_wire;
        fields.extend(tlv(0x30, &path_wire));
        path_wire = tlv(0xa0, &fields);
    }
    check_access(
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&steps)),
        &path_wire,
    );
    let wire = read_fixture(&tlv(0xa5, &path_wire));
    let (_, decoded) = decode_read_request_borrowed(&wire).unwrap();
    let BorrowedVariableAccess::ListOfVariables(variables) = decoded.variables else {
        panic!()
    };
    let mut iter = variables.iter();
    assert_eq!(iter.len(), 1);
    let Some(BorrowedAlternateAccess::Path(path)) = iter.next().unwrap().alternate_access else {
        panic!()
    };
    assert_eq!(iter.len(), 0);
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
    let mut iter = path.iter();
    let AlternateAccessStep::Component(component) = iter.next().unwrap() else {
        panic!()
    };
    assert_eq!(component, name);
    assert!(
        component.as_ptr() >= wire.as_ptr()
            && component.as_ptr() < wire.as_ptr().wrapping_add(wire.len())
    );
    assert_eq!(iter.len(), 3);
    assert_eq!(iter.clone().count(), 3);
    assert_eq!(iter.nth(2), Some(AlternateAccessStep::AllElements));
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
}
#[test]
fn write_vector_recursive_data_named_lists_and_empty_lists() {
    let names = [ObjectName::VmdSpecific(b"v")];
    let values = [BorrowedData::Integer(7)];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let req = BorrowedWriteRequest {
        variables,
        values: BorrowedDataValues::from_slice(&values),
    };
    let wire = [
        0xa0, 19, 2, 1, 1, 0xa5, 14, 0xa0, 7, 0x30, 5, 0xa0, 3, 0x80, 1, b'v', 0xa0, 3, 0x85, 1, 7,
    ];
    atomic(&wire, |out| encode_write_request_into(1, req, out));
    assert_eq!(decode_write_request_borrowed(&wire).unwrap(), (1, req));
    let children = [BorrowedData::Boolean(true), BorrowedData::Integer(42)];
    let values = [BorrowedData::Structure(BorrowedDataValues::from_slice(
        &children,
    ))];
    for variables in [
        variables,
        BorrowedVariableAccess::VariableListName(ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"ds",
        }),
        BorrowedVariableAccess::VariableListName(ObjectName::AssociationSpecific(b"ds")),
    ] {
        let req = BorrowedWriteRequest {
            variables,
            values: BorrowedDataValues::from_slice(&values),
        };
        let mut out = [0; 128];
        let count = encode_write_request_into(u32::MAX, req, &mut out).unwrap();
        let decoded = decode_write_request_borrowed(&out[..count]).unwrap();
        assert_eq!(decoded, (u32::MAX, req));
        let command = openiec61850_mms::runner::BorrowedMmsRequest::Write(decoded.1);
        let debug = format!("{command:?} {:#?} {:?}", decoded.1, decoded.1.values.iter());
        assert!(debug.contains("expected_count: 1"));
        for field in [
            "DomainSpecific",
            "AssociationSpecific",
            "Boolean",
            "Integer",
            "source:",
        ] {
            assert!(!debug.contains(field), "{debug}");
        }
        #[cfg(feature = "alloc")]
        {
            let (_, owned) = decode_write_request(&out[..count]).unwrap();
            let debug = format!("{owned:#?}");
            assert!(debug.contains("value_count: 1"));
            assert!(!debug.contains("Integer"));
            assert!(!debug.contains("domain_id:"));
            let mut encoded = Vec::new();
            encode_write_request(u32::MAX, &owned, &mut encoded).unwrap();
            assert_eq!(encoded, out[..count]);
        }
    }
    let empty = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&[]));
    let req = BorrowedWriteRequest {
        variables: empty,
        values: BorrowedDataValues::from_slice(&[]),
    };
    let mut out = [0; 32];
    let count = encode_write_request_into(0, req, &mut out).unwrap();
    assert_eq!(
        decode_write_request_borrowed(&out[..count]).unwrap(),
        (0, req)
    );
}
#[test]
fn complete_validation_rejects_late_branch_data_and_all_truncations() {
    let malformed = [
        vec![],
        vec![0x84, 1, 0],
        vec![0x82, 1, 0xff],
        vec![0xa3, 6, 0x80, 1, 0, 0x81, 1, 0],
        vec![0xa0, 7, 0x80, 1, b'x', 0x30, 2, 0x84, 1],
        vec![0xa5, 5, 0x80, 1, b'r', 0x84, 0, 0x82, 1, 0xff],
        vec![0xa5, 6, 0x80, 1, 0xff, 0x82, 1, 0],
        vec![0xa0, 8, 0x80, 1, b'x', 0x31, 3, 0x82, 1, 0],
    ];
    for alternate in malformed {
        let wire = read_fixture(&tlv(0xa5, &alternate));
        let error = decode_read_request_borrowed(&wire).unwrap_err();
        #[cfg(feature = "alloc")]
        assert_eq!(decode_read_request(&wire).unwrap_err(), error);
        #[cfg(not(feature = "alloc"))]
        let _ = error;
    }
    let wire = read_fixture(&tlv(0xa5, &[0xa0, 8, 0x80, 1, b'x', 0x30, 3, 0x82, 1, 0]));
    for end in 0..wire.len() {
        assert!(decode_read_request_borrowed(&wire[..end]).is_err());
    }
    let malformed = [
        0xa0, 23, 2, 1, 1, 0xa5, 18, 0xa0, 7, 0x30, 5, 0xa0, 3, 0x80, 1, b'v', 0xa0, 7, 0x85, 1, 7,
        0x91, 2, 0, 0,
    ];
    assert_eq!(
        decode_write_request_borrowed(&malformed),
        Err(VariableAccessError::Data(DataError::InvalidUtcTime))
    );
}
#[test]
fn quotas_and_invalid_application_requests_preserve_entire_output() {
    let steps = [
        AlternateAccessStep::Component(b"x"),
        AlternateAccessStep::Index(7),
    ];
    let specs = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b"v"),
        alternate_access: Some(BorrowedAlternateAccess::Path(
            BorrowedAccessPath::from_slice(&steps),
        )),
    }];
    let req = request(&specs);
    let mut out = [0xa5; 128];
    let strict = VariableAccessLimits {
        max_alternate_access_depth: 1,
        ..VariableAccessLimits::default()
    };
    assert_eq!(
        encode_read_request_into_with_limits(1, req, strict, &mut out),
        Err(VariableAccessError::InvalidAlternateAccess)
    );
    assert_eq!(out, [0xa5; 128]);
    let count = encode_read_request_into(1, req, &mut out).unwrap();
    assert_eq!(
        decode_read_request_borrowed_with_limits(&out[..count], strict).unwrap_err(),
        VariableAccessError::ResourceLimitExceeded {
            resource: "alternate access depth",
            limit: 1
        }
    );
    for access in [
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&[])),
        BorrowedAlternateAccess::Selection(AlternateAccessStep::IndexRange {
            low_index: 0,
            number_of_elements: 0,
        }),
        BorrowedAlternateAccess::Branches(BorrowedAccessBranches::from_slice(&[])),
    ] {
        let specs = [BorrowedVariableSpecification {
            name: ObjectName::VmdSpecific(b"v"),
            alternate_access: Some(access),
        }];
        let mut out = [0xa5; 128];
        assert_eq!(
            encode_read_request_into(1, request(&specs), &mut out[..0]),
            Err(VariableAccessError::InvalidAlternateAccess)
        );
        assert_eq!(out, [0xa5; 128]);
    }
    let values = [BorrowedData::UtcTime(&[0; 7])];
    let req = BorrowedWriteRequest {
        variables: req.variables,
        values: BorrowedDataValues::from_slice(&values),
    };
    let mut out = [0xa5; 128];
    assert_eq!(
        encode_write_request_into(1, req, &mut out),
        Err(VariableAccessError::Data(DataError::InvalidUtcTime))
    );
    assert_eq!(out, [0xa5; 128]);
    let req = BorrowedWriteRequest {
        values: BorrowedDataValues::from_slice(&[]),
        ..req
    };
    assert_eq!(
        encode_write_request_into(1, req, &mut out[..0]),
        Err(VariableAccessError::WriteCountMismatch {
            variables: 1,
            values: 0
        })
    );
    assert_eq!(out, [0xa5; 128]);
}

#[test]
fn boolean_profile_branch_and_item_quotas_and_integer_canonicality() {
    let names = [ObjectName::VmdSpecific(b"v")];
    let req = BorrowedReadRequest {
        specification_with_result: true,
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names)),
    };
    let mut out = [0; 128];
    let count = encode_read_request_into(1, req, &mut out).unwrap();
    assert_eq!(out[7..10], [0x80, 1, 0xff]);
    assert!(
        decode_read_request_borrowed(&out[..count])
            .unwrap()
            .1
            .specification_with_result
    );
    out[9] = 0;
    assert!(
        !decode_read_request_borrowed(&out[..count])
            .unwrap()
            .1
            .specification_with_result
    );
    out[9] = 1;
    for value in 0..=255u8 {
        out[9] = value;
        assert_eq!(
            decode_read_request_borrowed(&out[..count])
                .unwrap()
                .1
                .specification_with_result,
            value != 0
        );
        #[cfg(feature = "alloc")]
        assert_eq!(
            decode_read_request(&out[..count])
                .unwrap()
                .1
                .specification_with_result,
            value != 0
        );
    }
    let mut invalid_boolean = out[..count].to_vec();
    invalid_boolean.insert(10, 0);
    invalid_boolean[1] += 1;
    invalid_boolean[6] += 1;
    invalid_boolean[8] = 2;
    assert_eq!(
        decode_read_request_borrowed(&invalid_boolean).unwrap_err(),
        VariableAccessError::InvalidBoolean
    );
    let strict = VariableAccessLimits {
        max_items: 0,
        ..VariableAccessLimits::default()
    };
    out[9] = 0xff;
    assert_eq!(
        decode_read_request_borrowed_with_limits(&out[..count], strict).unwrap_err(),
        VariableAccessError::ResourceLimitExceeded {
            resource: "variable count",
            limit: 0
        }
    );
    let wire = read_fixture(&tlv(0xa5, &[0x82, 2, 0, 7]));
    assert_eq!(
        decode_read_request_borrowed(&wire).unwrap_err(),
        VariableAccessError::Ber(openiec61850_ber::DecodeError::InvalidInteger)
    );
    let wire = read_fixture(&tlv(0xa5, &[0x84, 0, 0x84, 0]));
    let strict = VariableAccessLimits {
        max_items: 1,
        ..VariableAccessLimits::default()
    };
    assert_eq!(
        decode_read_request_borrowed_with_limits(&wire, strict).unwrap_err(),
        VariableAccessError::ResourceLimitExceeded {
            resource: "alternate access branch count",
            limit: 1
        }
    );
    let wire = read_fixture(&tlv(0xa5, &[0x84, 0]));
    let strict = VariableAccessLimits {
        max_alternate_access_depth: 0,
        ..VariableAccessLimits::default()
    };
    // Retain legacy standalone primitives even with zero recursive path depth.
    let (id, req) = decode_read_request_borrowed_with_limits(&wire, strict).unwrap();
    atomic(&wire, |out| {
        encode_read_request_into_with_limits(id, req, strict, out)
    });
}

#[cfg(feature = "alloc")]
#[test]
fn invalid_owned_append_is_atomic_and_errors_match_caller_output() {
    let request = ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
            name: ObjectName::VmdSpecific(b"v"),
            alternate_access: Some(AlternateAccess::Path(vec![AlternateAccessStep::Index(0)])),
        }]),
    };
    let mut out = vec![0xa5];
    assert_eq!(
        encode_read_request(1, &request, &mut out),
        Err(VariableAccessError::InvalidAlternateAccess)
    );
    assert_eq!(out, [0xa5]);
    let request = WriteRequest {
        variables: request.variables,
        values: vec![],
    };
    assert_eq!(
        encode_write_request(1, &request, &mut out),
        Err(VariableAccessError::WriteCountMismatch {
            variables: 1,
            values: 0
        })
    );
    assert_eq!(out, [0xa5]);
}

#[test]
fn write_limits_are_per_data_tree_and_single_unnamed_branch_is_rejected() {
    let names = [ObjectName::VmdSpecific(b"v"), ObjectName::VmdSpecific(b"w")];
    let variables = BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(&names));
    let values = [BorrowedData::Integer(7), BorrowedData::Integer(8)];
    let req = BorrowedWriteRequest {
        variables,
        values: BorrowedDataValues::from_slice(&values),
    };
    let strict = VariableAccessLimits {
        data: DataLimits {
            max_values: 1,
            ..DataLimits::default()
        },
        ..VariableAccessLimits::default()
    };
    let mut out = [0; 128];
    let count = encode_write_request_into_with_limits(1, req, strict, &mut out).unwrap();
    assert_eq!(
        decode_write_request_borrowed_with_limits(&out[..count], strict).unwrap(),
        (1, req)
    );
    let limits = VariableAccessLimits {
        max_items: 1,
        ..strict
    };
    let mut output = [0xa5; 128];
    assert_eq!(
        encode_write_request_into_with_limits(1, req, limits, &mut output),
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "value count",
            limit: 1
        })
    );
    assert_eq!(output, [0xa5; 128]);
    assert_eq!(
        decode_write_request_borrowed_with_limits(&out[..count], limits).unwrap_err(),
        VariableAccessError::ResourceLimitExceeded {
            resource: "variable count",
            limit: 1
        }
    );
    let values = [BorrowedData::Structure(BorrowedDataValues::from_slice(
        &values,
    ))];
    let req = BorrowedWriteRequest {
        variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"ds")),
        values: BorrowedDataValues::from_slice(&values),
    };
    assert!(matches!(
        encode_write_request_into_with_limits(1, req, strict, &mut output),
        Err(VariableAccessError::Data(
            DataError::ResourceLimitExceeded {
                resource: "value count",
                limit: 1
            }
        ))
    ));
    assert_eq!(output, [0xa5; 128]);
    let count = encode_write_request_into(1, req, &mut out).unwrap();
    assert!(matches!(
        decode_write_request_borrowed_with_limits(&out[..count], strict),
        Err(VariableAccessError::Data(
            DataError::ResourceLimitExceeded {
                resource: "value count",
                limit: 1
            }
        ))
    ));
    #[cfg(feature = "alloc")]
    assert_eq!(
        decode_write_request_with_limits(&out[..count], strict).unwrap_err(),
        decode_write_request_borrowed_with_limits(&out[..count], strict).unwrap_err()
    );
    let steps = [AlternateAccessStep::Index(0)];
    let branches = [BorrowedAccessBranch {
        component_name: None,
        path: BorrowedAccessPath::from_slice(&steps),
    }];
    let specs = [BorrowedVariableSpecification {
        name: names[0],
        alternate_access: Some(BorrowedAlternateAccess::Branches(
            BorrowedAccessBranches::from_slice(&branches),
        )),
    }];
    assert_eq!(
        encode_read_request_into(1, request(&specs), &mut output),
        Err(VariableAccessError::InvalidAlternateAccess)
    );
    assert_eq!(output, [0xa5; 128]);
}
