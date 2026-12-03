use super::*;

fn variables<'a>() -> VariableAccess<'a> {
    VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$ST$Mod$stVal",
    }])
}

#[test]
fn round_trips_read_request_and_response() {
    let request = ReadRequest {
        specification_with_result: false,
        variables: variables(),
    };
    let mut encoded = Vec::new();
    encode_read_request(1, &request, &mut encoded).expect("Read request encode");
    assert_eq!(decode_read_request(&encoded), Ok((1, request)));
    let response = ReadResponse {
        results: vec![AccessResult::Success(Data::Integer(1))],
    };
    let mut encoded = Vec::new();
    encode_read_response(1, &response, &mut encoded).expect("Read response encode");
    assert_eq!(decode_read_response(&encoded), Ok((1, response)));
}

#[test]
fn round_trips_array_index_and_range_access() {
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$MX$A$instMag",
    };
    let request = ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariableSpecifications(vec![
            VariableSpecification {
                name,
                alternate_access: Some(AlternateAccess::Index(2)),
            },
            VariableSpecification {
                name,
                alternate_access: Some(AlternateAccess::IndexRange {
                    low_index: 1,
                    number_of_elements: 3,
                }),
            },
            VariableSpecification {
                name,
                alternate_access: Some(AlternateAccess::AllElements),
            },
            VariableSpecification {
                name,
                alternate_access: Some(AlternateAccess::Component(b"q")),
            },
            VariableSpecification {
                name,
                alternate_access: Some(AlternateAccess::Path(vec![
                    AlternateAccessStep::Index(1),
                    AlternateAccessStep::Component(b"mag"),
                ])),
            },
            VariableSpecification {
                name,
                alternate_access: None,
            },
        ]),
    };
    let mut encoded = Vec::new();
    encode_read_request(9, &request, &mut encoded).expect("alternate Read encode");
    assert!(
        encoded
            .windows(5)
            .any(|value| value == [0xa5, 3, 0x82, 1, 2])
    );
    assert!(
        encoded
            .windows(10)
            .any(|value| value == [0xa5, 8, 0xa3, 6, 0x80, 1, 1, 0x81, 1, 3])
    );
    assert!(encoded.windows(4).any(|value| value == [0xa5, 2, 0x84, 0]));
    assert!(
        encoded
            .windows(5)
            .any(|value| value == [0xa5, 3, 0x81, 1, b'q'])
    );
    assert!(encoded.windows(14).any(|value| value
        == [
            0xa5, 12, 0xa0, 10, 0x81, 1, 1, 0x30, 5, 0x81, 3, b'm', b'a', b'g'
        ]));
    assert_eq!(decode_read_request(&encoded), Ok((9, request)));

    let invalid = ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
            name,
            alternate_access: Some(AlternateAccess::IndexRange {
                low_index: 0,
                number_of_elements: 0,
            }),
        }]),
    };
    let mut unchanged = vec![0xaa];
    assert_eq!(
        encode_read_request(10, &invalid, &mut unchanged),
        Err(VariableAccessError::InvalidAlternateAccess)
    );
    assert_eq!(unchanged, [0xaa]);

    let invalid_path = ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
            name,
            alternate_access: Some(AlternateAccess::Path(vec![AlternateAccessStep::Index(0)])),
        }]),
    };
    assert_eq!(
        encode_read_request(11, &invalid_path, &mut Vec::new()),
        Err(VariableAccessError::InvalidAlternateAccess)
    );
}

#[test]
fn round_trips_write_request_and_response() {
    let request = WriteRequest {
        variables: variables(),
        values: vec![Data::Boolean(true)],
    };
    let mut encoded = Vec::new();
    encode_write_request(7, &request, &mut encoded).expect("Write request encode");
    assert_eq!(decode_write_request(&encoded), Ok((7, request)));
    let results = [WriteResult::Success];
    let mut encoded = Vec::new();
    encode_write_response(7, &results, &mut encoded);
    assert_eq!(decode_write_response(&encoded), Ok((7, results.to_vec())));
}

#[test]
fn rejects_write_count_mismatch_atomically() {
    let request = WriteRequest {
        variables: variables(),
        values: Vec::new(),
    };
    let mut output = vec![0xaa];
    assert_eq!(
        encode_write_request(1, &request, &mut output),
        Err(VariableAccessError::WriteCountMismatch {
            variables: 1,
            values: 0
        })
    );
    assert_eq!(output, [0xaa]);
}

#[test]
fn round_trips_named_variable_list_management() {
    let definition = NamedVariableList {
        name: ObjectName::AssociationSpecific(b"events"),
        variables: vec![ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$ST$Mod$stVal",
        }],
    };
    let mut encoded = Vec::new();
    encode_define_named_variable_list_request(11, &definition, &mut encoded)
        .expect("define request encode");
    assert_eq!(
        decode_define_named_variable_list_request(&encoded),
        Ok((11, definition.clone()))
    );

    let attributes = NamedVariableListAttributes {
        deletable: true,
        variables: definition.variables,
    };
    encoded.clear();
    encode_get_named_variable_list_attributes_response(12, &attributes, &mut encoded)
        .expect("attributes response encode");
    assert_eq!(
        decode_get_named_variable_list_attributes_response(&encoded),
        Ok((12, attributes))
    );

    let delete = DeleteNamedVariableListRequest {
        scope: DeleteScope::Specific,
        names: vec![definition.name],
        domain: None,
    };
    encoded.clear();
    encode_delete_named_variable_list_request(13, &delete, &mut encoded)
        .expect("delete request encode");
    assert_eq!(
        decode_delete_named_variable_list_request(&encoded),
        Ok((13, delete))
    );
    let response = DeleteNamedVariableListResponse {
        number_matched: 1,
        number_deleted: 1,
    };
    encoded.clear();
    encode_delete_named_variable_list_response(13, response, &mut encoded);
    assert_eq!(
        decode_delete_named_variable_list_response(&encoded),
        Ok((13, response))
    );
}

#[test]
fn round_trips_named_variable_list_entry_alternate_access() {
    let name = ObjectName::DomainSpecific {
        domain_id: b"LD0",
        item_id: b"LLN0$MX$A",
    };
    let definition = NamedVariableListWithAccess {
        name: ObjectName::AssociationSpecific(b"selected"),
        variables: vec![
            VariableSpecification {
                name,
                alternate_access: Some(AlternateAccess::Index(2)),
            },
            VariableSpecification {
                name,
                alternate_access: Some(AlternateAccess::Path(vec![
                    AlternateAccessStep::Index(1),
                    AlternateAccessStep::Component(b"mag"),
                ])),
            },
        ],
    };
    let mut encoded = Vec::new();
    encode_define_named_variable_list_request_with_access(20, &definition, &mut encoded)
        .expect("alternate define encode");
    assert_eq!(
        decode_define_named_variable_list_request_with_access(&encoded),
        Ok((20, definition.clone()))
    );

    let attributes = NamedVariableListAttributesWithAccess {
        deletable: true,
        variables: definition.variables,
    };
    encoded.clear();
    encode_get_named_variable_list_attributes_response_with_access(21, &attributes, &mut encoded)
        .expect("alternate attributes encode");
    assert_eq!(
        decode_get_named_variable_list_attributes_response_with_access(&encoded),
        Ok((21, attributes))
    );
}

#[test]
fn round_trips_multi_member_named_alternate_access() {
    let access = AlternateAccess::Branches(vec![
        AlternateAccessBranch::Unnamed(vec![AlternateAccessStep::Component(b"stVal")]),
        AlternateAccessBranch::Named {
            component_name: b"quality",
            path: vec![AlternateAccessStep::Component(b"q")],
        },
    ]);
    let request = ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariableSpecifications(vec![VariableSpecification {
            name: ObjectName::VmdSpecific(b"value"),
            alternate_access: Some(access),
        }]),
    };
    let mut encoded = Vec::new();
    encode_read_request(30, &request, &mut encoded).expect("branches encode");
    assert!(encoded.windows(16).any(|value| value
        == [
            0x81, 5, b's', b't', b'V', b'a', b'l', 0xa5, 12, 0x80, 7, b'q', b'u', b'a', b'l', b'i'
        ]));
    assert_eq!(decode_read_request(&encoded), Ok((30, request)));

    let invalid = AlternateAccess::Branches(vec![AlternateAccessBranch::Named {
        component_name: b"bad\n",
        path: vec![AlternateAccessStep::Index(0)],
    }]);
    assert_eq!(
        crate::writer::append(&mut Vec::new(), |writer| {
            alternate::encode_alternate(
                BorrowedAlternateAccess::from_owned(&invalid),
                VariableAccessLimits::default(),
                writer,
            )
        }),
        Err(VariableAccessError::InvalidIdentifier)
    );
}

#[test]
fn round_trips_named_variable_list_empty_responses_and_attribute_request() {
    let name = ObjectName::VmdSpecific(b"dataset");
    let mut encoded = Vec::new();
    encode_get_named_variable_list_attributes_request(3, name, &mut encoded)
        .expect("attributes request encode");
    assert_eq!(
        decode_get_named_variable_list_attributes_request(&encoded),
        Ok((3, name))
    );

    encoded.clear();
    encode_define_named_variable_list_response(4, &mut encoded);
    assert_eq!(decode_define_named_variable_list_response(&encoded), Ok(4));
}

#[test]
fn define_named_variable_list_matches_provisional_wire_vector() {
    let definition = NamedVariableList {
        name: ObjectName::AssociationSpecific(b"ds"),
        variables: vec![ObjectName::VmdSpecific(b"x")],
    };
    let mut encoded = Vec::new();
    encode_define_named_variable_list_request(1, &definition, &mut encoded)
        .expect("define request encode");
    assert_eq!(
        encoded,
        [
            0xa0, 0x12, 0x02, 0x01, 0x01, 0xab, 0x0d, 0x82, 0x02, b'd', b's', 0xa0, 0x07, 0x30,
            0x05, 0xa0, 0x03, 0x80, 0x01, b'x',
        ]
    );
}

#[test]
fn read_request_explicit_access_and_peer_boolean_vector() {
    let request = ReadRequest {
        specification_with_result: false,
        variables: VariableAccess::ListOfVariables(vec![ObjectName::VmdSpecific(b"v")]),
    };
    let expected = [
        0xa0, 0x10, 2, 1, 1, 0xa4, 0x0b, 0xa1, 9, 0xa0, 7, 0x30, 5, 0xa0, 3, 0x80, 1, b'v',
    ];
    let mut encoded = Vec::new();
    encode_read_request(1, &request, &mut encoded).unwrap();
    assert_eq!(encoded, expected);
    assert_eq!(decode_read_request(&expected).unwrap(), (1, request));
    // Old local format omitted the mandatory [1] wrapper.
    assert!(
        decode_read_request(&[
            0xa0, 14, 2, 1, 1, 0xa4, 9, 0xa0, 7, 0x30, 5, 0xa0, 3, 0x80, 1, b'v'
        ])
        .is_err()
    );
    // MMS PDU extracted from the pinned upstream peer capture (Boolean false).
    let peer = [0xa1, 10, 2, 1, 1, 0xa4, 5, 0xa1, 3, 0x83, 1, 0];
    let (invoke, response) = decode_read_response(&peer).unwrap();
    assert_eq!(invoke, 1);
    assert_eq!(
        response.results,
        vec![AccessResult::Success(Data::Boolean(false))]
    );
    encoded.clear();
    encode_read_response(invoke, &response, &mut encoded).unwrap();
    assert_eq!(encoded, peer);
}

#[test]
fn named_list_wire_tags_reject_old_local_format() {
    let definition = NamedVariableList {
        name: ObjectName::AssociationSpecific(b"ds"),
        variables: vec![ObjectName::VmdSpecific(b"x")],
    };
    let mut encoded = Vec::new();
    encode_define_named_variable_list_request(1, &definition, &mut encoded).unwrap();
    assert_eq!(
        decode_define_named_variable_list_request(&encoded)
            .unwrap()
            .1,
        definition
    );
    assert!(decode_define_named_variable_list_request_with_access(&encoded).is_ok());
    encoded[11] = 0x30; // The list is implicit [0], not a universal SEQUENCE.
    assert!(decode_define_named_variable_list_request(&encoded).is_err());
    assert!(decode_define_named_variable_list_request_with_access(&encoded).is_err());

    // Define success is an implicitly tagged NULL (primitive [11]).
    let peer = [0xa1, 5, 2, 1, 1, 0x8b, 0];
    assert_eq!(decode_define_named_variable_list_response(&peer), Ok(1));
    encoded.clear();
    encode_define_named_variable_list_response(1, &mut encoded);
    assert_eq!(encoded, peer);
    encoded[5] = 0xab;
    assert!(decode_define_named_variable_list_response(&encoded).is_err());
    assert!(decode_define_named_variable_list_response(&[0xa1, 6, 2, 1, 1, 0x8b, 1, 0]).is_err());
}

#[test]
fn named_list_attributes_peer_vector_and_ber_boolean() {
    // MMS response extracted from pinned upstream run 16. Its BOOLEAN true is 01.
    let peer = [
        0xa1, 0x3a, 2, 1, 2, 0xac, 0x35, 0x80, 1, 1, 0xa1, 0x30, 0x30, 0x2e, 0xa0, 0x2c, 0xa1,
        0x2a, 0x1a, 0x11, b's', b'i', b'm', b'p', b'l', b'e', b'I', b'O', b'G', b'e', b'n', b'e',
        b'r', b'i', b'c', b'I', b'O', 0x1a, 0x15, b'G', b'G', b'I', b'O', b'1', b'$', b'S', b'T',
        b'$', b'S', b'P', b'C', b'S', b'O', b'1', b'$', b's', b't', b'V', b'a', b'l',
    ];
    let (invoke, attributes) = decode_get_named_variable_list_attributes_response(&peer).unwrap();
    assert_eq!(invoke, 2);
    assert!(attributes.deletable);
    assert_eq!(
        attributes.variables,
        vec![ObjectName::DomainSpecific {
            domain_id: b"simpleIOGenericIO",
            item_id: b"GGIO1$ST$SPCSO1$stVal",
        }]
    );
    let mut canonical = peer;
    canonical[9] = 0xff;
    let mut encoded = Vec::new();
    encode_get_named_variable_list_attributes_response(invoke, &attributes, &mut encoded).unwrap();
    assert_eq!(encoded, canonical);
    let (_, with_access) =
        decode_get_named_variable_list_attributes_response_with_access(&peer).unwrap();
    assert_eq!(with_access.variables[0].alternate_access, None);
    encoded.clear();
    encode_get_named_variable_list_attributes_response_with_access(
        invoke,
        &with_access,
        &mut encoded,
    )
    .unwrap();
    assert_eq!(encoded, canonical);
    for value in [0, 1, 0x7f, 0xff] {
        let mut variant = peer;
        variant[9] = value;
        assert_eq!(
            decode_get_named_variable_list_attributes_response(&variant)
                .unwrap()
                .1
                .deletable,
            value != 0
        );
        assert_eq!(
            decode_get_named_variable_list_attributes_response_with_access(&variant)
                .unwrap()
                .1
                .deletable,
            value != 0
        );
    }
    for (offset, tag) in [(7, 0x01), (10, 0x30), (8, 0), (8, 2)] {
        let mut invalid = peer;
        invalid[offset] = tag;
        assert!(decode_get_named_variable_list_attributes_response(&invalid).is_err());
        assert!(decode_get_named_variable_list_attributes_response_with_access(&invalid).is_err());
    }
}
