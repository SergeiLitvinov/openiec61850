//! Project-authored core typed service regressions and owned/core wire equivalence.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::{BitString, services::*};
fn atomic(expected: &[u8], mut encode: impl FnMut(&mut [u8]) -> Result<usize, ServiceError>) {
    for capacity in 0..expected.len() {
        let mut output = vec![0xa5; expected.len() + 8];
        assert_eq!(
            encode(&mut output[..capacity]),
            Err(ServiceError::BerSlice(SliceEncodeError::BufferTooSmall {
                required: expected.len()
            }))
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
    }
    let mut output = vec![0xa5; expected.len() + 8];
    assert_eq!(encode(&mut output).unwrap(), expected.len());
    assert_eq!(&output[..expected.len()], expected);
    assert!(output[expected.len()..].iter().all(|byte| *byte == 0xa5));
}
fn status() -> StatusResponse<'static> {
    StatusResponse {
        logical: LogicalStatus::StateChangesAllowed,
        physical: PhysicalStatus::Operational,
        local_detail: None,
    }
}
#[test]
fn independent_vectors_all_short_outputs_and_preserved_tails() {
    let request = [0xa0, 6, 2, 1, 1, 0x80, 1, 0xff];
    atomic(&request, |out| encode_status_request_into(1, true, out));
    assert_eq!(decode_status_request(&request).unwrap(), (1, true));
    let response = [0xa1, 11, 2, 1, 1, 0xa0, 6, 0x80, 1, 0, 0x81, 1, 0];
    atomic(&response, |out| {
        encode_status_response_into(1, status(), out)
    });
    assert_eq!(decode_status_response(&response).unwrap(), (1, status()));
    let request = [
        0xa0, 14, 2, 1, 1, 0xa1, 9, 0xa0, 3, 0x80, 1, 9, 0xa1, 2, 0x80, 0,
    ];
    let names = GetNameListRequest {
        object_class: ObjectClass::Domain,
        object_scope: ObjectScope::VmdSpecific,
        continue_after: None,
    };
    atomic(&request, |out| {
        encode_get_name_list_request_into(1, names, out)
    });
    assert_eq!(decode_get_name_list_request(&request).unwrap(), (1, names));
    let response = [
        0xa1, 20, 2, 1, 4, 0xa1, 15, 0xa0, 10, 26, 3, b'L', b'D', b'0', 26, 3, b'L', b'D', b'1',
        0x81, 1, 0,
    ];
    atomic(&response, |out| {
        encode_get_name_list_response_into(4, &[b"LD0", b"LD1"], false, out)
    });
    let (id, page) = decode_get_name_list_response_borrowed(&response).unwrap();
    assert_eq!(id, 4);
    assert!(!page.more_follows);
    assert_eq!(
        page.identifiers.iter().collect::<Vec<_>>(),
        [b"LD0", b"LD1"]
    );
}
#[test]
fn semantic_errors_precede_capacity_and_report_the_right_kind() {
    for capacity in [0, 1, 128] {
        let mut out = [0xa5; 128];
        let mut value = status();
        value.local_detail = Some(BitString {
            unused_bits: 1,
            bytes: &[1],
        });
        assert_eq!(
            encode_status_response_into(1, value, &mut out[..capacity]),
            Err(ServiceError::InvalidBitString)
        );
        assert_eq!(out, [0xa5; 128]);
        for scope in [
            ObjectScope::DomainSpecific(&[0xff]),
            ObjectScope::VmdSpecific,
        ] {
            let value = GetNameListRequest {
                object_class: ObjectClass::Domain,
                object_scope: scope,
                continue_after: Some(&[0xff]),
            };
            assert_eq!(
                encode_get_name_list_request_into(1, value, &mut out[..capacity]),
                Err(ServiceError::InvalidIdentifier)
            );
            assert_eq!(out, [0xa5; 128]);
        }
        assert_eq!(
            encode_get_name_list_response_into(1, &[b"good", &[0xff]], true, &mut out[..capacity]),
            Err(ServiceError::InvalidIdentifier)
        );
        assert_eq!(out, [0xa5; 128]);
    }
}
#[test]
fn complete_page_validation_quotas_default_and_exact_iterator() {
    let mut bytes = [0; 128];
    let n =
        encode_get_name_list_response_into(8, &[b"", b"same", b"same"], true, &mut bytes).unwrap();
    let (id, page) = decode_get_name_list_response_borrowed(&bytes[..n]).unwrap();
    assert_eq!(id, 8);
    assert!(page.more_follows);
    assert_eq!(page.identifiers.len(), 3);
    let mut iter = page.identifiers.iter();
    assert_eq!(iter.len(), 3);
    assert_eq!(iter.next(), Some(&b""[..]));
    let clone = iter.clone();
    assert_eq!(clone.count(), 2);
    assert_eq!(iter.next(), Some(&b"same"[..]));
    assert_eq!(iter.next(), Some(&b"same"[..]));
    assert_eq!(iter.len(), 0);
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
    for value in page.identifiers.iter() {
        assert!(
            value.as_ptr() >= bytes.as_ptr() && value.as_ptr() <= bytes.as_ptr().wrapping_add(n)
        );
    }
    assert!(matches!(
        decode_get_name_list_response_borrowed_with_limits(
            &bytes[..n],
            NameListLimits {
                max_identifiers: 2,
                max_identifier_length: 4
            }
        ),
        Err(ServiceError::ResourceLimitExceeded {
            resource: "identifier count",
            limit: 2
        })
    ));
    assert!(matches!(
        decode_get_name_list_response_borrowed_with_limits(
            &bytes[..n],
            NameListLimits {
                max_identifiers: 3,
                max_identifier_length: 3
            }
        ),
        Err(ServiceError::ResourceLimitExceeded {
            resource: "identifier length",
            limit: 3
        })
    ));
    let n = encode_get_name_list_response_into(0, &[], false, &mut bytes).unwrap();
    let (_, page) = decode_get_name_list_response_borrowed_with_limits(
        &bytes[..n],
        NameListLimits {
            max_identifiers: 0,
            max_identifier_length: 0,
        },
    )
    .unwrap();
    assert!(page.identifiers.is_empty());
    assert!(!page.more_follows);
}
#[test]
fn malformed_fields_are_rejected_before_any_view() {
    let response = [
        0xa1, 14, 2, 1, 4, 0xa1, 9, 0xa0, 4, 26, 2, b'O', 0xff, 0x81, 1, 0,
    ];
    assert_eq!(
        decode_get_name_list_response_borrowed(&response),
        Err(ServiceError::InvalidIdentifier)
    );
    let mut response = [
        0xa1, 14, 2, 1, 4, 0xa1, 9, 0xa0, 4, 26, 2, b'O', b'K', 0x81, 1, 1,
    ];
    assert!(
        decode_get_name_list_response_borrowed(&response)
            .unwrap()
            .1
            .more_follows
    );
    let mut empty_boolean = response[..15].to_vec();
    empty_boolean[1] -= 1;
    empty_boolean[6] -= 1;
    empty_boolean[14] = 0;
    assert_eq!(
        decode_get_name_list_response_borrowed(&empty_boolean),
        Err(ServiceError::InvalidBoolean)
    );
    response[15] = 0xff;
    assert!(
        decode_get_name_list_response_borrowed(&response)
            .unwrap()
            .1
            .more_follows
    );
    response[9] = 2;
    assert!(matches!(
        decode_get_name_list_response_borrowed(&response),
        Err(ServiceError::UnexpectedTag { .. })
    ));
    assert_eq!(
        decode_status_request(&[0xa0, 6, 2, 1, 1, 0x80, 1, 1]),
        Ok((1, true))
    );
    assert!(decode_status_response(&[0xa1, 11, 2, 1, 1, 0xa0, 6, 0x80, 1, 4, 0x81, 1, 0]).is_err());
}

#[test]
fn status_and_name_list_accept_all_single_octet_ber_boolean_values() {
    for value in 0..=255u8 {
        let request = [0xa0, 6, 2, 1, 1, 0x80, 1, value];
        assert_eq!(decode_status_request(&request), Ok((1, value != 0)));
        let response = [0xa1, 10, 2, 1, 1, 0xa1, 5, 0xa0, 0, 0x81, 1, value];
        assert_eq!(
            decode_get_name_list_response_borrowed(&response)
                .unwrap()
                .1
                .more_follows,
            value != 0
        );
        #[cfg(feature = "alloc")]
        assert_eq!(
            openiec61850_mms::services::decode_get_name_list_response(&response)
                .unwrap()
                .1
                .more_follows,
            value != 0
        );
    }
    for request in [
        [0xa0, 5, 2, 1, 1, 0x80, 0].as_slice(),
        &[0xa0, 7, 2, 1, 1, 0x80, 2, 1, 1],
    ] {
        assert_eq!(
            decode_status_request(request),
            Err(ServiceError::InvalidBoolean)
        );
    }
}
#[test]
fn long_lengths_full_invoke_range_and_valid_bit_padding() {
    for length in [0, 1, 127, 128, 255, 256] {
        let name = vec![b'A'; length];
        let names = [name.as_slice()];
        let mut out = vec![0xa5; length + 128];
        let n = encode_get_name_list_response_into(u32::MAX, &names, false, &mut out).unwrap();
        let (id, page) = decode_get_name_list_response_borrowed_with_limits(
            &out[..n],
            NameListLimits {
                max_identifiers: 1,
                max_identifier_length: 256,
            },
        )
        .unwrap();
        assert_eq!(id, u32::MAX);
        assert_eq!(page.identifiers.iter().next(), Some(name.as_slice()));
        out.fill(0xa5);
        for unused_bits in 0..=7 {
            let detail = vec![0; length];
            let value = StatusResponse {
                local_detail: Some(BitString {
                    unused_bits: if length == 0 { 0 } else { unused_bits },
                    bytes: &detail,
                }),
                ..status()
            };
            let n = encode_status_response_into(u32::MAX, value, &mut out).unwrap();
            assert_eq!(
                decode_status_response(&out[..n]).unwrap(),
                (u32::MAX, value)
            );
            assert!(out[n..].iter().all(|byte| *byte == 0xa5));
            out.fill(0xa5);
        }
    }
}
#[cfg(feature = "alloc")]
#[test]
fn owned_append_and_borrowed_decode_share_wire_validation_and_rollback() {
    for id in [0, 127, 128, u32::MAX] {
        let mut out = [0; 256];
        let n = encode_status_response_into(id, status(), &mut out).unwrap();
        let mut owned = vec![9, 8];
        encode_status_response(id, status(), &mut owned).unwrap();
        assert_eq!(&owned[2..], &out[..n]);
        for more in [false, true] {
            let names: [&[u8]; 3] = [b"LD0", b"", b"LD0"];
            let n = encode_get_name_list_response_into(id, &names, more, &mut out).unwrap();
            let mut owned = vec![9, 8];
            encode_get_name_list_response(id, &names, more, &mut owned).unwrap();
            assert_eq!(&owned[2..], &out[..n]);
            let (owned_id, owned_page) = decode_get_name_list_response(&out[..n]).unwrap();
            let (core_id, core_page) = decode_get_name_list_response_borrowed(&out[..n]).unwrap();
            assert_eq!(owned_id, core_id);
            assert_eq!(owned_page.more_follows, core_page.more_follows);
            assert_eq!(
                owned_page.identifiers,
                core_page.identifiers.iter().collect::<Vec<_>>()
            );
        }
        for scope in [
            ObjectScope::VmdSpecific,
            ObjectScope::DomainSpecific(b"LD0"),
            ObjectScope::AssociationSpecific,
        ] {
            let request = GetNameListRequest {
                object_class: ObjectClass::NamedVariable,
                object_scope: scope,
                continue_after: Some(b"last"),
            };
            let n = encode_get_name_list_request_into(id, request, &mut out).unwrap();
            let mut owned = vec![9, 8];
            encode_get_name_list_request(id, request, &mut owned).unwrap();
            assert_eq!(&owned[2..], &out[..n]);
            assert_eq!(
                decode_get_name_list_request(&out[..n]).unwrap(),
                (id, request)
            );
        }
    }
    let mut owned = vec![9, 8];
    assert_eq!(
        encode_get_name_list_response(1, &[b"good", &[0xff]], true, &mut owned),
        Err(ServiceError::InvalidIdentifier)
    );
    assert_eq!(owned, [9, 8]);
    let malformed = [
        0xa1, 14, 2, 1, 4, 0xa1, 9, 0xa0, 4, 26, 2, b'O', 0xff, 0x81, 1, 0,
    ];
    assert_eq!(
        decode_get_name_list_response(&malformed).unwrap_err(),
        decode_get_name_list_response_borrowed(&malformed).unwrap_err()
    );
}
