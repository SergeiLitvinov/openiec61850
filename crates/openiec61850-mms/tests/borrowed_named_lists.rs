//! Core named-list vectors, complete validation, caller-buffer rollback and owned compatibility.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::variable_access::*;

const DEFINE: &[u8] = &[
    0xa0, 18, 2, 1, 1, 0xab, 13, 0x82, 2, b'd', b's', 0xa0, 7, 0x30, 5, 0xa0, 3, 0x80, 1, b'x',
];
const DEFINE_OK: &[u8] = &[0xa1, 5, 2, 1, 1, 0x8b, 0];
const ATTR_REQUEST: &[u8] = &[0xa0, 9, 2, 1, 2, 0xac, 4, 0x82, 2, b'd', b's'];
const ATTR_RESPONSE: &[u8] = &[
    0xa1, 17, 2, 1, 2, 0xac, 12, 0x80, 1, 1, 0xa1, 7, 0x30, 5, 0xa0, 3, 0x80, 1, b'x',
];
const DELETE: &[u8] = &[0xa0, 11, 2, 1, 3, 0xad, 6, 0xa1, 4, 0x82, 2, b'd', b's'];
const DELETE_OK: &[u8] = &[0xa1, 11, 2, 1, 3, 0xad, 6, 0x80, 1, 1, 0x81, 1, 1];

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
    let length = encode(&mut out).unwrap();
    assert_eq!(&out[..length], expected);
    assert!(out[length..].iter().all(|byte| *byte == 0xa5));
}
fn limits() -> VariableAccessLimits {
    VariableAccessLimits::default()
}

#[test]
fn all_services_fixed_vectors_and_every_short_output() {
    let names = [ObjectName::VmdSpecific(b"x")];
    let definition = BorrowedNamedVariableList {
        name: ObjectName::AssociationSpecific(b"ds"),
        variables: BorrowedVariables::from_names(&names),
    };
    atomic(DEFINE, |out| {
        encode_define_named_variable_list_request_into(1, definition, limits(), out)
    });
    assert_eq!(
        decode_define_named_variable_list_request_borrowed(DEFINE, limits()).unwrap(),
        (1, definition)
    );
    atomic(DEFINE_OK, |out| {
        encode_define_named_variable_list_response_into(1, out)
    });
    assert_eq!(decode_define_named_variable_list_response(DEFINE_OK), Ok(1));
    atomic(ATTR_REQUEST, |out| {
        encode_get_named_variable_list_attributes_request_into(2, definition.name, limits(), out)
    });
    assert_eq!(
        decode_get_named_variable_list_attributes_request_borrowed(ATTR_REQUEST, limits()).unwrap(),
        (2, definition.name)
    );
    assert_eq!(
        decode_get_named_variable_list_attributes_request(ATTR_REQUEST).unwrap(),
        (2, definition.name)
    );
    let attributes = BorrowedNamedVariableListAttributes {
        deletable: true,
        variables: definition.variables,
    };
    assert_eq!(
        decode_get_named_variable_list_attributes_response_borrowed(ATTR_RESPONSE, limits())
            .unwrap(),
        (2, attributes)
    );
    let mut canonical = ATTR_RESPONSE.to_vec();
    canonical[9] = 0xff;
    atomic(&canonical, |out| {
        encode_get_named_variable_list_attributes_response_into(2, attributes, limits(), out)
    });
    let names = [definition.name];
    let request = BorrowedDeleteNamedVariableListRequest {
        names: BorrowedObjectNames::from_slice(&names),
        ..BorrowedDeleteNamedVariableListRequest::default()
    };
    atomic(DELETE, |out| {
        encode_delete_named_variable_list_request_into(3, request, limits(), out)
    });
    assert_eq!(
        decode_delete_named_variable_list_request_borrowed(DELETE, limits()).unwrap(),
        (3, request)
    );
    let response = DeleteNamedVariableListResponse {
        number_matched: 1,
        number_deleted: 1,
    };
    atomic(DELETE_OK, |out| {
        encode_delete_named_variable_list_response_into(3, response, out)
    });
    assert_eq!(
        decode_delete_named_variable_list_response(DELETE_OK),
        Ok((3, response))
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One round trip covers borrowed and owned named-list definition and attributes"
)]
fn alternate_access_and_long_names_retain_wire_views_and_strict_owned_profile() {
    let component = [b'c'; 130];
    let steps = [
        AlternateAccessStep::Index(2),
        AlternateAccessStep::Component(&component),
    ];
    let other_steps = [AlternateAccessStep::Index(0)];
    let branches = [
        BorrowedAccessBranch {
            component_name: Some(b"selected"),
            path: BorrowedAccessPath::from_slice(&steps),
        },
        BorrowedAccessBranch {
            component_name: Some(b"earlier-index"),
            path: BorrowedAccessPath::from_slice(&other_steps),
        },
    ];
    let specs = [BorrowedVariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"MMXU1$MX$A",
        },
        alternate_access: Some(BorrowedAlternateAccess::Branches(
            BorrowedAccessBranches::from_slice(&branches),
        )),
    }];
    let definition = BorrowedNamedVariableList {
        name: ObjectName::VmdSpecific(b"ds"),
        variables: BorrowedVariables::from_slice(&specs),
    };
    let mut out = [0; 512];
    let count =
        encode_define_named_variable_list_request_into(u32::MAX, definition, limits(), &mut out)
            .unwrap();
    let (id, decoded) =
        decode_define_named_variable_list_request_borrowed(&out[..count], limits()).unwrap();
    assert_eq!(id, u32::MAX);
    assert_eq!(decoded, definition);
    let strict = VariableAccessLimits {
        max_alternate_access_depth: 1,
        ..limits()
    };
    let mut unchanged = [0xa5; 512];
    assert_eq!(
        encode_define_named_variable_list_request_into(id, definition, strict, &mut unchanged),
        Err(VariableAccessError::InvalidAlternateAccess)
    );
    assert_eq!(unchanged, [0xa5; 512]);
    assert_eq!(
        decode_define_named_variable_list_request_borrowed(&out[..count], strict).unwrap_err(),
        VariableAccessError::ResourceLimitExceeded {
            resource: "alternate access depth",
            limit: 1
        }
    );
    let mut iter = decoded.variables.iter();
    assert_eq!(iter.clone().count(), 1);
    let variable = iter.next().unwrap();
    let ObjectName::DomainSpecific { domain_id, .. } = variable.name else {
        panic!()
    };
    assert!(
        domain_id.as_ptr() >= out.as_ptr() && domain_id.as_ptr() < out.as_ptr().wrapping_add(count)
    );
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
    atomic(&out[..count], |dst| {
        encode_define_named_variable_list_request_into(id, decoded, limits(), dst)
    });
    #[cfg(feature = "alloc")]
    {
        assert_eq!(
            decode_define_named_variable_list_request(&out[..count]).unwrap_err(),
            VariableAccessError::MissingField("named variable definition")
        );
        let (_, owned) =
            decode_define_named_variable_list_request_with_access(&out[..count]).unwrap();
        let mut encoded = vec![0x55];
        encode_define_named_variable_list_request_with_access(id, &owned, &mut encoded).unwrap();
        assert_eq!(&encoded[1..], &out[..count]);
    }
    let attributes = BorrowedNamedVariableListAttributes {
        deletable: false,
        variables: definition.variables,
    };
    let count =
        encode_get_named_variable_list_attributes_response_into(id, attributes, limits(), &mut out)
            .unwrap();
    let (_, decoded) =
        decode_get_named_variable_list_attributes_response_borrowed(&out[..count], limits())
            .unwrap();
    assert_eq!(decoded, attributes);
    #[cfg(feature = "alloc")]
    {
        assert_eq!(
            decode_get_named_variable_list_attributes_response(&out[..count]).unwrap_err(),
            VariableAccessError::MissingField("named variable definition")
        );
        let (_, owned) =
            decode_get_named_variable_list_attributes_response_with_access(&out[..count]).unwrap();
        let mut encoded = Vec::new();
        encode_get_named_variable_list_attributes_response_with_access(id, &owned, &mut encoded)
            .unwrap();
        assert_eq!(encoded, out[..count]);
    }
}

#[test]
fn delete_scopes_defaults_names_and_unsigned_counter_boundaries() {
    let names = [
        ObjectName::VmdSpecific(b"v"),
        ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"ds",
        },
        ObjectName::AssociationSpecific(b"a"),
    ];
    for scope in [
        DeleteScope::Specific,
        DeleteScope::Association,
        DeleteScope::Domain,
        DeleteScope::Vmd,
    ] {
        let request = BorrowedDeleteNamedVariableListRequest {
            scope,
            names: BorrowedObjectNames::from_slice(&names),
            domain: Some(b"LD0"),
        };
        let mut out = [0; 128];
        let count =
            encode_delete_named_variable_list_request_into(u32::MAX, request, limits(), &mut out)
                .unwrap();
        let (id, decoded) =
            decode_delete_named_variable_list_request_borrowed(&out[..count], limits()).unwrap();
        assert_eq!(id, u32::MAX);
        assert_eq!(decoded, request);
        let mut iter = decoded.names.iter();
        assert_eq!(iter.len(), 3);
        assert_eq!(iter.next(), Some(names[0]));
        assert_eq!(iter.clone().count(), 2);
        assert_eq!(iter.nth(1), Some(names[2]));
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
        atomic(&out[..count], |dst| {
            encode_delete_named_variable_list_request_into(id, decoded, limits(), dst)
        });
        #[cfg(feature = "alloc")]
        {
            let (_, owned) = decode_delete_named_variable_list_request(&out[..count]).unwrap();
            let mut encoded = Vec::new();
            encode_delete_named_variable_list_request(id, &owned, &mut encoded).unwrap();
            assert_eq!(encoded, out[..count]);
        }
    }
    let default = BorrowedDeleteNamedVariableListRequest::default();
    let wire = [0xa0, 5, 2, 1, 0, 0xad, 0];
    atomic(&wire, |out| {
        encode_delete_named_variable_list_request_into(0, default, limits(), out)
    });
    assert_eq!(
        decode_delete_named_variable_list_request_borrowed(&wire, limits()).unwrap(),
        (0, default)
    );
    for response in [
        DeleteNamedVariableListResponse {
            number_matched: 0,
            number_deleted: 0,
        },
        DeleteNamedVariableListResponse {
            number_matched: u32::MAX,
            number_deleted: u32::MAX,
        },
    ] {
        let mut out = [0; 64];
        let count =
            encode_delete_named_variable_list_response_into(u32::MAX, response, &mut out).unwrap();
        assert_eq!(
            decode_delete_named_variable_list_response(&out[..count]).unwrap(),
            (u32::MAX, response)
        );
        atomic(&out[..count], |dst| {
            encode_delete_named_variable_list_response_into(u32::MAX, response, dst)
        });
    }
    let negative = [0xa1, 11, 2, 1, 3, 0xad, 6, 0x80, 1, 0xff, 0x81, 1, 0];
    assert_eq!(
        decode_delete_named_variable_list_response(&negative),
        Err(VariableAccessError::InvalidCounter(-1))
    );
    let too_wide = [
        0xa1, 15, 2, 1, 3, 0xad, 10, 0x80, 5, 1, 0, 0, 0, 0, 0x81, 1, 0,
    ];
    assert_eq!(
        decode_delete_named_variable_list_response(&too_wide),
        Err(VariableAccessError::InvalidCounter(4_294_967_296))
    );
}

#[test]
fn malformed_late_fields_duplicates_truncations_and_empty_success() {
    for end in 0..DEFINE.len() {
        assert!(
            decode_define_named_variable_list_request_borrowed(&DEFINE[..end], limits()).is_err()
        );
    }
    for end in 0..ATTR_RESPONSE.len() {
        assert!(
            decode_get_named_variable_list_attributes_response_borrowed(
                &ATTR_RESPONSE[..end],
                limits()
            )
            .is_err()
        );
    }
    for end in 0..DELETE.len() {
        assert!(
            decode_delete_named_variable_list_request_borrowed(&DELETE[..end], limits()).is_err()
        );
    }
    let late_name = [
        0xa0, 14, 2, 1, 3, 0xad, 9, 0xa1, 7, 0x82, 2, b'd', b's', 0x80, 1, 0xff,
    ];
    assert_eq!(
        decode_delete_named_variable_list_request_borrowed(&late_name, limits()).unwrap_err(),
        VariableAccessError::InvalidIdentifier
    );
    for (fields, expected) in [
        (
            vec![0x80, 1, 0, 0x80, 1, 1],
            VariableAccessError::DuplicateField("delete scope"),
        ),
        (
            vec![0xa1, 0, 0xa1, 0],
            VariableAccessError::DuplicateField("delete names"),
        ),
        (
            vec![0x82, 1, b'd', 0x82, 1, b'e'],
            VariableAccessError::DuplicateField("delete domain"),
        ),
        (vec![0x80, 1, 4], VariableAccessError::InvalidDeleteScope(4)),
    ] {
        let mut wire = vec![
            0xa0,
            u8::try_from(5 + fields.len()).unwrap(),
            2,
            1,
            1,
            0xad,
            u8::try_from(fields.len()).unwrap(),
        ];
        wire.extend(fields);
        assert_eq!(
            decode_delete_named_variable_list_request_borrowed(&wire, limits()).unwrap_err(),
            expected
        );
        #[cfg(feature = "alloc")]
        assert_eq!(
            decode_delete_named_variable_list_request(&wire).unwrap_err(),
            expected
        );
    }
    assert!(decode_define_named_variable_list_response(&[0xa1, 5, 2, 1, 1, 0xab, 0]).is_err());
    assert_eq!(
        decode_define_named_variable_list_response(&[0xa1, 6, 2, 1, 1, 0x8b, 1, 0]),
        Err(VariableAccessError::MissingField(
            "empty DefineNamedVariableList response"
        ))
    );
    for value in [0, 1, 0x7f, 0xff] {
        let mut wire = ATTR_RESPONSE.to_vec();
        wire[9] = value;
        assert_eq!(
            decode_get_named_variable_list_attributes_response_borrowed(&wire, limits())
                .unwrap()
                .1
                .deletable,
            value != 0
        );
    }
}

#[test]
fn quotas_invalid_applications_and_failure_priority_preserve_output() {
    let names = [ObjectName::VmdSpecific(b"x")];
    let definition = BorrowedNamedVariableList {
        name: ObjectName::AssociationSpecific(b"ds"),
        variables: BorrowedVariables::from_names(&names),
    };
    let strict = VariableAccessLimits {
        max_items: 0,
        ..limits()
    };
    let mut out = [0xa5; 128];
    assert_eq!(
        encode_define_named_variable_list_request_into(1, definition, strict, &mut out),
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "named-variable-list item count",
            limit: 0
        })
    );
    assert_eq!(out, [0xa5; 128]);
    assert_eq!(
        decode_define_named_variable_list_request_borrowed(DEFINE, strict).unwrap_err(),
        VariableAccessError::ResourceLimitExceeded {
            resource: "named-variable-list item count",
            limit: 0
        }
    );
    assert_eq!(
        decode_get_named_variable_list_attributes_response_borrowed(ATTR_RESPONSE, strict)
            .unwrap_err(),
        VariableAccessError::ResourceLimitExceeded {
            resource: "named-variable-list item count",
            limit: 0
        }
    );
    let names = [definition.name, ObjectName::VmdSpecific(&[0xff])];
    let request = BorrowedDeleteNamedVariableListRequest {
        names: BorrowedObjectNames::from_slice(&names),
        ..BorrowedDeleteNamedVariableListRequest::default()
    };
    for capacity in [0, 128] {
        assert_eq!(
            encode_delete_named_variable_list_request_into(
                3,
                request,
                limits(),
                &mut out[..capacity]
            ),
            Err(VariableAccessError::InvalidIdentifier)
        );
        assert_eq!(out, [0xa5; 128]);
    }
    assert_eq!(
        encode_delete_named_variable_list_request_into(3, request, strict, &mut out[..0]),
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "named-variable-list delete count",
            limit: 0
        })
    );
    assert_eq!(out, [0xa5; 128]);
    assert_eq!(
        decode_delete_named_variable_list_request_borrowed(DELETE, strict).unwrap_err(),
        VariableAccessError::ResourceLimitExceeded {
            resource: "named-variable-list delete count",
            limit: 0
        }
    );
    let strict = VariableAccessLimits {
        max_identifier_length: 1,
        ..limits()
    };
    assert!(matches!(
        encode_get_named_variable_list_attributes_request_into(
            2,
            definition.name,
            strict,
            &mut out
        ),
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "identifier length",
            limit: 1
        })
    ));
    assert_eq!(out, [0xa5; 128]);
}

#[test]
fn late_variable_name_and_invalid_attribute_boolean_fail_whole_page() {
    let names = [ObjectName::VmdSpecific(b"a"), ObjectName::VmdSpecific(b"b")];
    let variables = BorrowedVariables::from_names(&names);
    let mut out = [0; 128];
    let definition = BorrowedNamedVariableList {
        name: ObjectName::AssociationSpecific(b"ds"),
        variables,
    };
    let count =
        encode_define_named_variable_list_request_into(1, definition, limits(), &mut out).unwrap();
    out[count - 1] = 0xff;
    assert_eq!(
        decode_define_named_variable_list_request_borrowed(&out[..count], limits()).unwrap_err(),
        VariableAccessError::InvalidIdentifier
    );
    let attributes = BorrowedNamedVariableListAttributes {
        deletable: true,
        variables,
    };
    let count =
        encode_get_named_variable_list_attributes_response_into(2, attributes, limits(), &mut out)
            .unwrap();
    out[count - 1] = 0xff;
    assert_eq!(
        decode_get_named_variable_list_attributes_response_borrowed(&out[..count], limits())
            .unwrap_err(),
        VariableAccessError::InvalidIdentifier
    );
    let mut wire = ATTR_RESPONSE.to_vec();
    wire[8] = 0;
    assert_eq!(
        decode_get_named_variable_list_attributes_response_borrowed(&wire, limits()).unwrap_err(),
        VariableAccessError::InvalidBoolean
    );
}

#[cfg(feature = "alloc")]
#[test]
fn plain_owned_vectors_append_and_failure_priority_match_previous_profiles() {
    let (id, definition) = decode_define_named_variable_list_request(DEFINE).unwrap();
    let mut out = vec![0x55];
    encode_define_named_variable_list_request(id, &definition, &mut out).unwrap();
    assert_eq!(&out[1..], DEFINE);
    let (id, attributes) =
        decode_get_named_variable_list_attributes_response(ATTR_RESPONSE).unwrap();
    let mut out = vec![0x55];
    encode_get_named_variable_list_attributes_response(id, &attributes, &mut out).unwrap();
    let mut canonical = ATTR_RESPONSE.to_vec();
    canonical[9] = 0xff;
    assert_eq!(&out[1..], canonical);
    let invalid = NamedVariableList {
        name: ObjectName::VmdSpecific(&[0xff]),
        variables: vec![],
    };
    let mut out = vec![0xa5];
    assert_eq!(
        encode_define_named_variable_list_request(1, &invalid, &mut out),
        Err(VariableAccessError::InvalidIdentifier)
    );
    assert_eq!(out, [0xa5]);
    // Invalid entry name plus invalid selection: plain rejects the extra field,
    // with_access checks selection before the object name, matching the previous APIs.
    let wire = [
        0xa0, 20, 2, 1, 1, 0xab, 15, 0x82, 2, b'd', b's', 0xa0, 9, 0x30, 7, 0xa0, 3, 0x80, 1, 0xff,
        0xa5, 0,
    ];
    assert_eq!(
        decode_define_named_variable_list_request(&wire).unwrap_err(),
        VariableAccessError::MissingField("named variable definition")
    );
    assert_eq!(
        decode_define_named_variable_list_request_with_access(&wire).unwrap_err(),
        decode_define_named_variable_list_request_borrowed(&wire, limits()).unwrap_err()
    );
    assert!(matches!(
        decode_define_named_variable_list_request_with_access(&wire),
        Err(VariableAccessError::Ber(_))
    ));
}
