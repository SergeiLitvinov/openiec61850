//! Project-authored CP/CPA vectors, malformed lists and bounded caller-output regression.
use openiec61850_ber::{ObjectIdentifierRef, SliceEncodeError};
use openiec61850_presentation::*;
fn oid(arcs: &[u32]) -> ObjectIdentifierRef<'_> {
    ObjectIdentifierRef::from_arcs(arcs).unwrap()
}
fn request<'a>(contexts: &'a [BorrowedContextDefinition<'a>]) -> BorrowedConnectRequest<'a> {
    BorrowedConnectRequest {
        calling_selector: Some(&[1]),
        called_selector: Some(&[2]),
        contexts: BorrowedContexts::from_slice(contexts),
        user_data: Some(PresentationData {
            context_identifier: 3,
            single_asn1_type: &[0x60, 0],
        }),
    }
}
fn wrap_cp(normal: &[u8]) -> Vec<u8> {
    let mut parameters = Vec::new();
    parameters.extend_from_slice(&[0xa0, 3, 0x80, 1, 1]);
    let mut header = [0; 16];
    let count = openiec61850_ber::encode_identifier_into(
        openiec61850_ber::Tag::new(openiec61850_ber::Class::ContextSpecific, true, 2),
        &mut header,
    )
    .unwrap();
    parameters.extend_from_slice(&header[..count]);
    let count = openiec61850_ber::encode_length_into(normal.len(), &mut header).unwrap();
    parameters.extend_from_slice(&header[..count]);
    parameters.extend_from_slice(normal);
    let mut output = vec![0; parameters.len() + 8];
    let count = openiec61850_ber::encode_tlv_into(
        openiec61850_ber::Tag::new(openiec61850_ber::Class::Universal, true, 17),
        &parameters,
        &mut output,
    )
    .unwrap();
    output.truncate(count);
    output
}
#[test]
fn cp_cpa_original_vectors_capacity_retry_views_and_iterator_contracts() {
    let syntax = [oid(&[2, 1, 1])];
    let contexts = [BorrowedContextDefinition {
        identifier: 3,
        abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
        transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&syntax),
    }];
    let expected = [
        0x31, 44, 0xa0, 3, 0x80, 1, 1, 0xa2, 37, 0x81, 1, 1, 0x82, 1, 2, 0xa4, 18, 0x30, 16, 2, 1,
        3, 6, 5, 40, 0xca, 0x22, 2, 1, 0x30, 4, 6, 2, 0x51, 1, 0x61, 9, 0x30, 7, 2, 1, 3, 0xa0, 2,
        0x60, 0,
    ];
    let request = request(&contexts);
    for capacity in 0..expected.len() {
        let mut output = [0xa5; 128];
        assert_eq!(
            encode_connect_request_into(request, &mut output[..capacity]),
            Err(PresentationSliceError::Output(
                SliceEncodeError::BufferTooSmall {
                    required: expected.len()
                }
            ))
        );
        assert_eq!(output, [0xa5; 128]);
    }
    let mut output = [0xa5; 128];
    let size = encode_connect_request_into(request, &mut output).unwrap();
    assert_eq!(&output[..size], &expected);
    assert!(output[size..].iter().all(|byte| *byte == 0xa5));
    let decoded =
        decode_connect_request_borrowed(&output[..size], DecodeLimits::default()).unwrap();
    assert_eq!(decoded.contexts, request.contexts);
    assert_eq!(
        decoded.calling_selector.unwrap().as_ptr(),
        output[11..].as_ptr()
    );
    assert_eq!(
        decoded.user_data.unwrap().single_asn1_type.as_ptr(),
        output[size - 2..].as_ptr()
    );
    let mut iterator = decoded.contexts.iter();
    assert_eq!(iterator.len(), 1);
    let first = iterator.next().unwrap();
    assert_eq!(first, contexts[0]);
    assert_eq!(iterator.len(), 0);
    assert_eq!(iterator.next(), None);
    assert_eq!(iterator.next(), None);
    assert_eq!(first.transfer_syntaxes.iter().len(), 1);
    let mut syntaxes = first.transfer_syntaxes.iter();
    assert_eq!(syntaxes.next(), Some(syntax[0]));
    assert_eq!(syntaxes.next(), None);
    assert!(!format!("{:?}", decoded.contexts).contains('['));
    let results = [BorrowedContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(syntax[0]),
        provider_reason: None,
    }];
    let accept = BorrowedConnectAccept {
        responding_selector: Some(&[2]),
        context_results: BorrowedContextResults::from_slice(&results),
        user_data: Some(PresentationData {
            context_identifier: 3,
            single_asn1_type: &[0x61, 0],
        }),
    };
    let expected = [
        0x31, 32, 0xa0, 3, 0x80, 1, 1, 0xa2, 25, 0x83, 1, 2, 0xa5, 9, 0x30, 7, 0x80, 1, 0, 0x81, 2,
        0x51, 1, 0x61, 9, 0x30, 7, 2, 1, 3, 0xa0, 2, 0x61, 0,
    ];
    for capacity in 0..expected.len() {
        output.fill(0xa5);
        assert_eq!(
            encode_connect_accept_into(accept, &mut output[..capacity]),
            Err(PresentationSliceError::Output(
                SliceEncodeError::BufferTooSmall {
                    required: expected.len()
                }
            ))
        );
        assert_eq!(output, [0xa5; 128]);
    }
    let size = encode_connect_accept_into(accept, &mut output).unwrap();
    assert_eq!(&output[..size], &expected);
    let decoded = decode_connect_accept_borrowed(&output[..size], DecodeLimits::default()).unwrap();
    assert_eq!(decoded.context_results, accept.context_results);
    let mut iterator = decoded.context_results.iter();
    assert_eq!(iterator.clone().count(), 1);
    assert_eq!(iterator.next(), Some(results[0]));
    assert_eq!(iterator.next(), None);
    assert_eq!(iterator.len(), 0);
}
#[test]
fn cp_cpa_long_lengths_limits_and_wire_views_reencode_canonically() {
    let syntaxes = [oid(&[2, 1, 1]), oid(&[2, 1, 2])];
    let contexts = [
        BorrowedContextDefinition {
            identifier: i64::MAX,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&syntaxes),
        },
        BorrowedContextDefinition {
            identifier: 1,
            abstract_syntax: oid(&[2, 2, 1, 0, 1]),
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&syntaxes[..1]),
        },
    ];
    let payload = vec![0x81; 65536].into_boxed_slice();
    let mut output = vec![0xa5; 65700].into_boxed_slice();
    let mut copy = vec![0xa5; 65700].into_boxed_slice();
    for length in [0, 1, 60, 61, 90, 127, 128, 255, 256, 65536] {
        let request = BorrowedConnectRequest {
            user_data: Some(PresentationData {
                context_identifier: 1,
                single_asn1_type: &payload[..length],
            }),
            ..request(&contexts)
        };
        output.fill(0xa5);
        let size = encode_connect_request_into(request, &mut output).unwrap();
        let decoded =
            decode_connect_request_borrowed(&output[..size], DecodeLimits::default()).unwrap();
        assert_eq!(decoded.contexts, request.contexts);
        assert_eq!(decoded.user_data, request.user_data);
        let wire_view = BorrowedConnectRequest {
            calling_selector: decoded.calling_selector,
            called_selector: decoded.called_selector,
            contexts: decoded.contexts,
            user_data: decoded.user_data,
        };
        let copied = encode_connect_request_into(wire_view, &mut copy).unwrap();
        assert_eq!(&copy[..copied], &output[..size]);
        assert!(matches!(
            decode_connect_request_borrowed(
                &output[..size],
                DecodeLimits {
                    max_contexts: 1,
                    ..Default::default()
                }
            ),
            Err(PresentationError::ResourceLimitExceeded {
                resource: "context count",
                ..
            })
        ));
        assert!(matches!(
            decode_connect_request_borrowed(
                &output[..size],
                DecodeLimits {
                    max_transfer_syntaxes_per_context: 1,
                    ..Default::default()
                }
            ),
            Err(PresentationError::ResourceLimitExceeded {
                resource: "transfer syntax count",
                ..
            })
        ));
        assert!(
            decode_connect_request_borrowed(
                &output[..size],
                DecodeLimits {
                    max_pdu_size: size - 1,
                    ..Default::default()
                }
            )
            .is_err()
        );
    }
    check_result_limits_and_empty_cp(syntaxes[0], &mut output);
}
fn check_result_limits_and_empty_cp(syntax: ObjectIdentifierRef<'_>, output: &mut [u8]) {
    let results = [
        BorrowedContextResult {
            result: ContextResultKind::UserRejection,
            transfer_syntax: None,
            provider_reason: Some(i64::MIN),
        },
        BorrowedContextResult {
            result: ContextResultKind::ProviderRejection,
            transfer_syntax: Some(syntax),
            provider_reason: Some(i64::MAX),
        },
    ];
    let accept = BorrowedConnectAccept {
        responding_selector: None,
        context_results: BorrowedContextResults::from_slice(&results),
        user_data: None,
    };
    let size = encode_connect_accept_into(accept, output).unwrap();
    let decoded = decode_connect_accept_borrowed(&output[..size], DecodeLimits::default()).unwrap();
    assert_eq!(decoded.context_results, accept.context_results);
    assert!(
        decode_connect_accept_borrowed(
            &output[..size],
            DecodeLimits {
                max_contexts: 1,
                ..Default::default()
            }
        )
        .is_err()
    );
    for normal in [&[][..], &[0xa4, 0]] {
        let bytes = wrap_cp(normal);
        let decoded = decode_connect_request_borrowed(
            &bytes,
            DecodeLimits {
                max_contexts: 0,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(decoded.contexts.is_empty());
    }
}

#[test]
fn late_invalid_descriptor_and_malformed_context_lists_preserve_output_and_reject_publication() {
    let syntaxes = [oid(&[2, 1, 1])];
    let valid = BorrowedContextDefinition {
        identifier: 3,
        abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
        transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&syntaxes),
    };
    let mut output = [0xa5; 256];
    for bad in [
        BorrowedContextDefinition {
            identifier: 0,
            ..valid
        },
        valid,
        BorrowedContextDefinition {
            identifier: 5,
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&[]),
            ..valid
        },
    ] {
        assert!(encode_connect_request_into(request(&[valid, bad]), &mut output).is_err());
        assert_eq!(output, [0xa5; 256]);
    }
    let duplicates = [syntaxes[0], syntaxes[0]];
    let bad = BorrowedContextDefinition {
        transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&duplicates),
        ..valid
    };
    assert!(encode_connect_request_into(request(&[bad]), &mut output).is_err());
    assert_eq!(output, [0xa5; 256]);
    assert!(
        encode_connect_request_into(
            BorrowedConnectRequest {
                calling_selector: Some(&[]),
                ..request(&[valid])
            },
            &mut output
        )
        .is_err()
    );
    assert_eq!(output, [0xa5; 256]);
    let size = encode_connect_request_into(request(&[valid]), &mut output).unwrap();
    let (_, set) = openiec61850_ber::decode_tlv(&output[..size]).unwrap();
    assert_eq!(set, []);
    // A second valid-structured context repeats its identifier; late duplicates must fail.
    let context = [
        0x30, 16, 2, 1, 3, 6, 5, 40, 0xca, 0x22, 2, 1, 0x30, 4, 6, 2, 0x51, 1,
    ];
    let normal: Vec<_> = [0xa4, 36]
        .into_iter()
        .chain(context)
        .chain(context)
        .collect();
    assert!(matches!(
        decode_connect_request_borrowed(&wrap_cp(&normal), DecodeLimits::default()),
        Err(PresentationError::DuplicateContextIdentifier(3))
    ));
    for bad_normal in [
        &[0x81, 0][..],
        &[0x81, 1, 1, 0x81, 1, 2],
        &[0xa4, 0, 0xa4, 0],
        &[0xa4, 2, 0x30, 0],
        &[0x85, 0],
    ] {
        assert!(
            decode_connect_request_borrowed(&wrap_cp(bad_normal), DecodeLimits::default()).is_err()
        );
    }
    // Well-framed context with empty or duplicate syntax sequence, and nonminimal OID.
    for definition in [
        &[0x30, 11, 2, 1, 3, 6, 4, 40, 2, 1, 1, 0x30, 0][..],
        &[
            0x30, 17, 2, 1, 3, 6, 2, 40, 1, 0x30, 8, 6, 2, 0x51, 1, 6, 2, 0x51, 1,
        ],
        &[0x30, 12, 2, 1, 3, 6, 2, 0x80, 0, 0x30, 3, 6, 1, 0x51],
    ] {
        let normal: Vec<_> = [0xa4, u8::try_from(definition.len()).unwrap()]
            .into_iter()
            .chain(definition.iter().copied())
            .collect();
        assert!(
            decode_connect_request_borrowed(&wrap_cp(&normal), DecodeLimits::default()).is_err()
        );
    }
    assert!(matches!(
        decode_connect_request_borrowed(&[0x31, 5, 0xa0, 3, 0x80, 1, 0], DecodeLimits::default()),
        Err(PresentationError::UnsupportedMode(0))
    ));
}
#[test]
fn malformed_cpa_results_and_missing_accept_syntax_keep_original_checks() {
    let mut output = [0xa5; 128];
    let results = [
        BorrowedContextResult {
            result: ContextResultKind::UserRejection,
            transfer_syntax: None,
            provider_reason: None,
        },
        BorrowedContextResult {
            result: ContextResultKind::Acceptance,
            transfer_syntax: None,
            provider_reason: None,
        },
    ];
    let accept = BorrowedConnectAccept {
        responding_selector: None,
        context_results: BorrowedContextResults::from_slice(&results),
        user_data: None,
    };
    assert_eq!(
        encode_connect_accept_into(accept, &mut output),
        Err(PresentationSliceError::Invalid(
            PresentationError::AcceptedContextWithoutTransferSyntax
        ))
    );
    assert_eq!(output, [0xa5; 128]);
    for bad_normal in [
        &[0xa5, 5, 0x30, 3, 0x80, 1, 0][..],
        &[0xa5, 5, 0x30, 3, 0x80, 1, 3],
        &[0xa5, 8, 0x30, 6, 0x80, 1, 1, 0x82, 1, 0, 0x82, 1, 0],
        &[0x83, 0],
        &[0xa5, 0, 0xa5, 0],
    ] {
        assert!(
            decode_connect_accept_borrowed(&wrap_cp(bad_normal), DecodeLimits::default()).is_err()
        );
    }
    let normal = [0xa5, 11, 0x30, 9, 0x80, 1, 1, 0x82, 1, 0, 0x82, 1, 0];
    assert_eq!(
        decode_connect_accept_borrowed(&wrap_cp(&normal), DecodeLimits::default()).unwrap_err(),
        PresentationError::DuplicateField("provider reason")
    );
}
#[cfg(feature = "alloc")]
#[test]
fn owned_and_borrowed_cp_cpa_share_wire_order_errors_and_append_behavior() {
    let syntaxes = [oid(&[2, 1, 1]), oid(&[2, 1, 2])];
    let contexts = [BorrowedContextDefinition {
        identifier: 3,
        abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
        transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(&syntaxes),
    }];
    let borrowed = request(&contexts);
    let owned_contexts = [ContextDefinition {
        identifier: 3,
        abstract_syntax: contexts[0].abstract_syntax.to_owned(),
        transfer_syntaxes: syntaxes
            .iter()
            .copied()
            .map(ObjectIdentifierRef::to_owned)
            .collect(),
    }];
    let owned = ConnectRequest {
        calling_selector: borrowed.calling_selector,
        called_selector: borrowed.called_selector,
        contexts: &owned_contexts,
        user_data: borrowed.user_data,
    };
    let mut output = [0; 256];
    let size = encode_connect_request_into(borrowed, &mut output).unwrap();
    let mut bytes = vec![0xaa];
    encode_connect_request(owned, &mut bytes).unwrap();
    assert_eq!(&bytes[1..], &output[..size]);
    let decoded = decode_connect_request(&output[..size]).unwrap();
    assert_eq!(decoded.contexts, owned_contexts);
    let results = [BorrowedContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(syntaxes[1]),
        provider_reason: None,
    }];
    let accept = BorrowedConnectAccept {
        responding_selector: Some(&[2]),
        context_results: BorrowedContextResults::from_slice(&results),
        user_data: None,
    };
    let owned_results = [ContextResult {
        result: results[0].result,
        transfer_syntax: results[0]
            .transfer_syntax
            .map(ObjectIdentifierRef::to_owned),
        provider_reason: None,
    }];
    bytes.truncate(1);
    let size = encode_connect_accept_into(accept, &mut output).unwrap();
    encode_connect_accept(
        ConnectAccept {
            responding_selector: accept.responding_selector,
            context_results: &owned_results,
            user_data: None,
        },
        &mut bytes,
    )
    .unwrap();
    assert_eq!(&bytes[1..], &output[..size]);
    assert_eq!(
        decode_connect_accept(&output[..size])
            .unwrap()
            .context_results,
        owned_results
    );
    bytes.truncate(1);
    assert!(
        encode_connect_request(
            ConnectRequest {
                calling_selector: Some(&[]),
                ..owned
            },
            &mut bytes
        )
        .is_err()
    );
    assert_eq!(bytes, [0xaa]);
}
