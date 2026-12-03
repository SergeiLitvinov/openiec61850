//! Core full Read/Write results and shared object-name regressions.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::{data::*, variable_access::*};
fn atomic(
    expected: &[u8],
    mut encode: impl FnMut(&mut [u8]) -> Result<usize, VariableAccessError>,
) {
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
        assert!(out.iter().all(|b| *b == 0xa5));
    }
    let mut out = vec![0xa5; expected.len() + 8];
    let n = encode(&mut out).unwrap();
    assert_eq!(&out[..n], expected);
    assert!(out[n..].iter().all(|b| *b == 0xa5));
}
#[test]
fn object_name_vectors_scopes_quotas_and_atomicity() {
    for (value, wire) in [
        (ObjectName::VmdSpecific(b"N"), &[0x80, 1, b'N'][..]),
        (ObjectName::AssociationSpecific(b"N"), &[0x82, 1, b'N'][..]),
        (
            ObjectName::DomainSpecific {
                domain_id: b"LD0",
                item_id: b"X",
            },
            &[0xa1, 8, 26, 3, b'L', b'D', b'0', 26, 1, b'X'][..],
        ),
    ] {
        atomic(wire, |out| {
            encode_object_name_into(value, VariableAccessLimits::default(), out)
        });
        assert_eq!(
            decode_object_name_borrowed(wire, VariableAccessLimits::default()).unwrap(),
            value
        );
    }
    let mut out = [0xa5; 64];
    let limits = VariableAccessLimits {
        max_identifier_length: 1,
        ..VariableAccessLimits::default()
    };
    assert!(matches!(
        encode_object_name_into(ObjectName::VmdSpecific(b"too"), limits, &mut out),
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "identifier length",
            ..
        })
    ));
    assert_eq!(out, [0xa5; 64]);
    assert_eq!(
        encode_object_name_into(
            ObjectName::VmdSpecific(&[0xff]),
            VariableAccessLimits::default(),
            &mut out[..0]
        ),
        Err(VariableAccessError::InvalidIdentifier)
    );
    assert_eq!(out, [0xa5; 64]);
    assert!(decode_object_name_borrowed(&[0x80, 1, b'N', 0], limits).is_err());
}
#[test]
fn read_write_result_vectors_and_all_short_outputs() {
    let values = [
        BorrowedAccessResult::Failure(2),
        BorrowedAccessResult::Success(BorrowedData::Integer(7)),
    ];
    let page = BorrowedAccessResults::from_slice(&values);
    let read = [0xa1, 13, 2, 1, 1, 0xa4, 8, 0xa1, 6, 0x80, 1, 2, 0x85, 1, 7];
    atomic(&read, |out| encode_read_response_into(1, page, out));
    assert_eq!(decode_read_response_borrowed(&read).unwrap(), (1, page));
    let values = [WriteResult::Success, WriteResult::Failure(2)];
    let write = [0xa1, 10, 2, 1, 1, 0xa5, 5, 0x81, 0, 0x80, 1, 2];
    atomic(&write, |out| encode_write_response_into(1, &values, out));
    assert_eq!(
        decode_write_response_borrowed(&write).unwrap().1,
        BorrowedWriteResults::from_slice(&values)
    );
}

#[test]
fn read_optional_specification_fixed_vector_and_legacy_compatibility() {
    let results = [BorrowedAccessResult::Success(BorrowedData::Integer(7))];
    let response = BorrowedReadResponse {
        variables: Some(BorrowedVariableAccess::VariableListName(
            ObjectName::VmdSpecific(b"N"),
        )),
        results: BorrowedAccessResults::from_slice(&results),
    };
    // Confirmed response, Read, explicit [0] wrapping the named-list choice [1].
    let wire = [
        0xa1, 17, 2, 1, 1, 0xa4, 12, 0xa0, 5, 0xa1, 3, 0x80, 1, b'N', 0xa1, 3, 0x85, 1, 7,
    ];
    let limits = VariableAccessLimits::default();
    atomic(&wire, |out| {
        encode_read_response_with_specification_into(1, response, limits, out)
    });
    assert_eq!(
        decode_read_response_with_specification_borrowed(&wire, limits).unwrap(),
        (1, response)
    );
    assert_eq!(
        decode_read_response_borrowed(&wire).unwrap(),
        (1, response.results)
    );
    #[cfg(feature = "alloc")]
    assert_eq!(
        decode_read_response(&wire).unwrap().1.results,
        vec![AccessResult::Success(Data::Integer(7))]
    );
    let mut bad = wire;
    bad[11] = 0x83; // Unsupported ObjectName choice inside the returned specification.
    assert!(decode_read_response_borrowed(&bad).is_err());
    let tight = VariableAccessLimits {
        max_identifier_length: 0,
        ..limits
    };
    assert!(decode_read_response_with_specification_borrowed(&wire, tight).is_err());
    let mut out = [0xa5; 64];
    assert!(encode_read_response_with_specification_into(1, response, tight, &mut out).is_err());
    assert_eq!(out, [0xa5; 64]);
}

#[test]
fn read_specification_count_and_envelope_are_fully_validated() {
    let variables = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b"N"),
        alternate_access: None,
    }];
    let results = [BorrowedAccessResult::Success(BorrowedData::Integer(7))];
    let response = BorrowedReadResponse {
        variables: Some(BorrowedVariableAccess::ListOfVariables(
            BorrowedVariables::from_slice(&variables),
        )),
        results: BorrowedAccessResults::from_slice(&results),
    };
    let limits = VariableAccessLimits::default();
    let mut out = [0xa5; 128];
    let n = encode_read_response_with_specification_into(9, response, limits, &mut out).unwrap();
    assert_eq!(
        decode_read_response_with_specification_borrowed(&out[..n], limits).unwrap(),
        (9, response)
    );
    let no_results = BorrowedReadResponse {
        results: BorrowedAccessResults::from_slice(&[]),
        ..response
    };
    let mut untouched = [0xa5; 128];
    assert_eq!(
        encode_read_response_with_specification_into(9, no_results, limits, &mut untouched),
        Err(VariableAccessError::ResultCountMismatch {
            expected: 1,
            actual: 0
        })
    );
    assert_eq!(untouched, [0xa5; 128]);
    // Keep the BER envelope valid but remove its one result.
    let mut bad = out[..n - 3].to_vec();
    bad[1] -= 3;
    bad[6] -= 3;
    *bad.last_mut().unwrap() = 0;
    assert_eq!(
        decode_read_response_borrowed(&bad),
        Err(VariableAccessError::ResultCountMismatch {
            expected: 1,
            actual: 0
        })
    );
    for fields in [
        &[0xa0, 5, 0xa1, 3, 0x80, 1, b'N'][..], // Missing results.
        &[0xa0, 7, 0xa1, 3, 0x80, 1, b'N', 0x81, 0, 0xa1, 0], // Trailing nested field.
        &[
            0xa0, 5, 0xa1, 3, 0x80, 1, b'N', 0xa0, 5, 0xa1, 3, 0x80, 1, b'N', 0xa1, 0,
        ],
        &[0xa1, 0, 0xa0, 5, 0xa1, 3, 0x80, 1, b'N'], // Wrong order.
    ] {
        let mut wire = vec![
            0xa1,
            u8::try_from(fields.len() + 5).unwrap(),
            2,
            1,
            1,
            0xa4,
            u8::try_from(fields.len()).unwrap(),
        ];
        wire.extend_from_slice(fields);
        assert!(decode_read_response_borrowed(&wire).is_err());
    }
}

#[test]
fn read_returned_selection_scopes_and_result_only_encoding_share_engines() {
    let steps = [
        AlternateAccessStep::Component(b"mag"),
        AlternateAccessStep::Index(2),
    ];
    let results = [BorrowedAccessResult::Failure(3)];
    let limits = VariableAccessLimits::default();
    for name in [
        ObjectName::VmdSpecific(b"X"),
        ObjectName::AssociationSpecific(b"X"),
        ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"X",
        },
    ] {
        let variables = [BorrowedVariableSpecification {
            name,
            alternate_access: Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&steps),
            )),
        }];
        let response = BorrowedReadResponse {
            variables: Some(BorrowedVariableAccess::ListOfVariables(
                BorrowedVariables::from_slice(&variables),
            )),
            results: BorrowedAccessResults::from_slice(&results),
        };
        let mut output = [0; 128];
        let n =
            encode_read_response_with_specification_into(1, response, limits, &mut output).unwrap();
        assert_eq!(
            decode_read_response_with_specification_borrowed(&output[..n], limits)
                .unwrap()
                .1,
            response
        );
        let tight = VariableAccessLimits {
            max_alternate_access_depth: 1,
            ..limits
        };
        assert!(decode_read_response_with_specification_borrowed(&output[..n], tight).is_err());
        let mut untouched = [0xa5; 128];
        assert!(
            encode_read_response_with_specification_into(1, response, tight, &mut untouched)
                .is_err()
        );
        assert_eq!(untouched, [0xa5; 128]);
    }
    let response = BorrowedReadResponse {
        variables: None,
        results: BorrowedAccessResults::from_slice(&results),
    };
    let mut old = [0; 128];
    let mut new = [0; 128];
    let old_n = encode_read_response_into(1, response.results, &mut old).unwrap();
    let new_n =
        encode_read_response_with_specification_into(1, response, limits, &mut new).unwrap();
    assert_eq!(&old[..old_n], &new[..new_n]);
    assert_eq!(
        decode_read_response_with_specification_borrowed(&old[..old_n], limits)
            .unwrap()
            .1,
        response
    );
}
#[test]
fn whole_page_preflight_late_malformed_data_and_result_quotas() {
    let values = [
        BorrowedAccessResult::Success(BorrowedData::Boolean(true)),
        BorrowedAccessResult::Success(BorrowedData::UtcTime(&[0; 7])),
    ];
    let mut out = [0xa5; 128];
    for capacity in [0, 128] {
        assert_eq!(
            encode_read_response_into(
                1,
                BorrowedAccessResults::from_slice(&values),
                &mut out[..capacity]
            ),
            Err(VariableAccessError::Data(DataError::InvalidUtcTime))
        );
        assert_eq!(out, [0xa5; 128]);
    }
    let malformed = [
        0xa1, 13, 2, 1, 1, 0xa4, 8, 0xa1, 6, 0x83, 1, 0xff, 0x91, 1, 0,
    ];
    assert_eq!(
        decode_read_response_borrowed(&malformed),
        Err(VariableAccessError::Data(DataError::InvalidUtcTime))
    );
    let valid = [0xa1, 13, 2, 1, 1, 0xa4, 8, 0xa1, 6, 0x80, 1, 2, 0x85, 1, 7];
    let limits = VariableAccessLimits {
        max_items: 1,
        ..VariableAccessLimits::default()
    };
    assert!(matches!(
        decode_read_response_borrowed_with_limits(&valid, limits),
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "result count",
            limit: 1
        })
    ));
    assert!(
        encode_write_response_into_with_limits(1, &[WriteResult::Success; 2], limits, &mut out)
            .is_err()
    );
    assert_eq!(out, [0xa5; 128]);
    assert!(
        decode_write_response_borrowed_with_limits(
            &[0xa1, 9, 2, 1, 1, 0xa5, 4, 0x81, 0, 0x81, 0],
            limits
        )
        .is_err()
    );
    let zero = VariableAccessLimits {
        max_items: 0,
        ..limits
    };
    let n = encode_read_response_into_with_limits(
        0,
        BorrowedAccessResults::from_slice(&[]),
        zero,
        &mut out,
    )
    .unwrap();
    assert!(
        decode_read_response_borrowed_with_limits(&out[..n], zero)
            .unwrap()
            .1
            .is_empty()
    );
    let n = encode_write_response_into_with_limits(0, &[], zero, &mut out).unwrap();
    assert!(
        decode_write_response_borrowed_with_limits(&out[..n], zero)
            .unwrap()
            .1
            .is_empty()
    );
}
#[test]
fn recursive_data_views_source_identity_and_fused_iterators() {
    let children = [
        BorrowedData::VisibleString(b"LD0"),
        BorrowedData::Unsigned(u64::MAX),
    ];
    let values = [
        BorrowedAccessResult::Success(BorrowedData::Structure(BorrowedDataValues::from_slice(
            &children,
        ))),
        BorrowedAccessResult::Failure(i64::MIN),
    ];
    let mut out = [0; 128];
    let n = encode_read_response_into(
        u32::MAX,
        BorrowedAccessResults::from_slice(&values),
        &mut out,
    )
    .unwrap();
    let (id, page) = decode_read_response_borrowed(&out[..n]).unwrap();
    assert_eq!(id, u32::MAX);
    let mut iter = page.iter();
    assert_eq!(iter.len(), 2);
    assert_eq!(iter.clone().count(), 2);
    let BorrowedAccessResult::Success(BorrowedData::Structure(values)) = iter.next().unwrap()
    else {
        panic!("structure")
    };
    let BorrowedData::VisibleString(name) = values.iter().next().unwrap() else {
        panic!("name")
    };
    assert!(name.as_ptr() >= out.as_ptr() && name.as_ptr() < out.as_ptr().wrapping_add(n));
    assert_eq!(iter.next(), Some(BorrowedAccessResult::Failure(i64::MIN)));
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
    let values = [
        WriteResult::Failure(i64::MIN),
        WriteResult::Success,
        WriteResult::Failure(i64::MAX),
    ];
    let n = encode_write_response_into(u32::MAX, &values, &mut out).unwrap();
    let mut iter = decode_write_response_borrowed(&out[..n]).unwrap().1.iter();
    assert_eq!(iter.len(), 3);
    assert_eq!(iter.clone().collect::<Vec<_>>(), values);
    for value in values {
        assert_eq!(iter.next(), Some(value));
    }
    assert_eq!(iter.len(), 0);
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
}
#[test]
fn malformed_outcomes_trailing_and_per_value_data_budgets() {
    for wire in [
        &[0xa1, 8, 2, 1, 1, 0xa5, 3, 0x81, 1, 0][..],
        &[0xa1, 7, 2, 1, 1, 0xa5, 2, 0x80, 0],
        &[0xa1, 7, 2, 1, 1, 0xa5, 2, 0x82, 0],
    ] {
        assert!(decode_write_response_borrowed(wire).is_err());
    }
    let values = [BorrowedAccessResult::Success(BorrowedData::OctetString(b"abc")); 2];
    let mut out = [0; 128];
    let limits = VariableAccessLimits {
        data: DataLimits {
            max_values: 1,
            max_value_octets: 3,
            ..DataLimits::default()
        },
        ..VariableAccessLimits::default()
    };
    let n = encode_read_response_into_with_limits(
        1,
        BorrowedAccessResults::from_slice(&values),
        limits,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        decode_read_response_borrowed_with_limits(&out[..n], limits)
            .unwrap()
            .1
            .len(),
        2
    );
    let strict = VariableAccessLimits {
        data: DataLimits {
            max_value_octets: 2,
            ..limits.data
        },
        ..limits
    };
    assert!(decode_read_response_borrowed_with_limits(&out[..n], strict).is_err());
    out[n] = 0;
    assert!(decode_read_response_borrowed(&out[..=n]).is_err());
}
#[cfg(feature = "alloc")]
#[test]
fn owned_wire_decode_errors_and_unrestricted_write_encode_are_preserved() {
    let values = [
        BorrowedAccessResult::Failure(-1),
        BorrowedAccessResult::Success(BorrowedData::Integer(42)),
    ];
    let mut out = [0; 128];
    let n =
        encode_read_response_into(7, BorrowedAccessResults::from_slice(&values), &mut out).unwrap();
    let owned = ReadResponse {
        results: values
            .into_iter()
            .map(BorrowedAccessResult::to_owned)
            .collect(),
    };
    let mut bytes = vec![9, 8];
    encode_read_response(7, &owned, &mut bytes).unwrap();
    assert_eq!(&bytes[2..], &out[..n]);
    assert_eq!(decode_read_response(&out[..n]).unwrap().1, owned);
    let malformed = [
        0xa1, 13, 2, 1, 1, 0xa4, 8, 0xa1, 6, 0x83, 1, 0xff, 0x91, 1, 0,
    ];
    assert_eq!(
        decode_read_response(&malformed).unwrap_err(),
        decode_read_response_borrowed(&malformed).unwrap_err()
    );
    let values = [WriteResult::Success, WriteResult::Failure(i64::MIN)];
    let n = encode_write_response_into(7, &values, &mut out).unwrap();
    let mut bytes = vec![9, 8];
    encode_write_response(7, &values, &mut bytes);
    assert_eq!(&bytes[2..], &out[..n]);
    assert_eq!(decode_write_response(&out[..n]).unwrap().1, values);
    let many = vec![WriteResult::Success; 1025];
    let mut bytes = vec![];
    encode_write_response(1, &many, &mut bytes);
    assert!(decode_write_response(&bytes).is_err());
    assert_eq!(
        decode_write_response_borrowed_with_limits(
            &bytes,
            VariableAccessLimits {
                max_items: 1025,
                ..VariableAccessLimits::default()
            }
        )
        .unwrap()
        .1
        .len(),
        1025
    );
}
