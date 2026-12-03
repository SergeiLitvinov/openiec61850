//! Project-authored ACSE association vectors and atomic-output regressions.
use openiec61850_acse::directory::*;
use openiec61850_acse::*;
use openiec61850_ber::{
    BitString, Class, ObjectIdentifierRef, SliceEncodeError, Tag, encode_tlv_into,
};
fn oid() -> ObjectIdentifierRef<'static> {
    ObjectIdentifierRef::from_arcs(&[1, 2, 3]).unwrap()
}
fn request() -> BorrowedAssociateRequest<'static> {
    BorrowedAssociateRequest {
        application_context: oid(),
        called: None,
        calling: None,
        authentication: None,
        application_context_names: BorrowedContextNames::default(),
        implementation_information: None,
        user_information: BorrowedExternals::from_slice(&[]),
    }
}
fn response<'a>(request: &BorrowedAssociateRequest<'a>) -> BorrowedAssociateResponse<'a> {
    BorrowedAssociateResponse {
        application_context: request.application_context,
        result: AssociateResult::Accepted,
        diagnostic: AssociateDiagnostic::User(0),
        responding: request.called,
        authentication: request.authentication,
        application_context_names: request.application_context_names,
        implementation_information: request.implementation_information,
        user_information: request.user_information,
    }
}
fn tlv(tag: Tag, value: &[u8]) -> Vec<u8> {
    let mut output = vec![0; value.len() + 16];
    let n = encode_tlv_into(tag, value, &mut output).unwrap();
    output.truncate(n);
    output
}
fn field(number: u32, constructed: bool, value: &[u8]) -> Vec<u8> {
    tlv(Tag::new(Class::ContextSpecific, constructed, number), value)
}
fn apdu(response: bool, fields: &[&[u8]]) -> Vec<u8> {
    let contents: Vec<u8> = fields
        .iter()
        .flat_map(|bytes| bytes.iter().copied())
        .collect();
    tlv(
        Tag::new(Class::Application, true, u32::from(response)),
        &contents,
    )
}
fn context() -> Vec<u8> {
    field(1, true, &[6, 2, 0x2a, 3])
}
fn req_bytes(request: &BorrowedAssociateRequest<'_>) -> Vec<u8> {
    let mut bytes = vec![0; 4096];
    let n = encode_associate_request_into(request, &mut bytes).unwrap();
    bytes.truncate(n);
    bytes
}
#[test]
fn explicit_protocol_version_in_association() {
    let version = field(0, false, &[7, 0x80]);
    let unknown = field(0, false, &[6, 0x40]);
    let malformed = field(0, false, &[8, 0x80]);
    for response in [false, true] {
        let mut mandatory = context();
        if response {
            mandatory.extend(field(2, true, &[2, 1, 0]));
            mandatory.extend(field(3, true, &field(1, true, &[2, 1, 0])));
        }
        let decode = |fields: &[&[u8]]| {
            let bytes = apdu(response, fields);
            if response {
                decode_associate_response_borrowed(&bytes, DecodeLimits::default()).map(|_| ())
            } else {
                decode_associate_request_borrowed(&bytes, DecodeLimits::default()).map(|_| ())
            }
        };
        assert_eq!(decode(&[&version, &mandatory]), Ok(()));
        assert_eq!(
            decode(&[&unknown, &mandatory]),
            Err(AcseError::UnsupportedProtocolVersion)
        );
        assert!(decode(&[&malformed, &mandatory]).is_err());
        assert!(decode(&[&version, &version, &mandatory]).is_err());
        assert!(decode(&[&mandatory, &version]).is_err());
    }
}
#[test]
fn minimal_original_vectors_every_capacity_and_preserved_tails() {
    let request = request();
    let response = response(&request);
    let req = [0x60, 6, 0xa1, 4, 6, 2, 0x2a, 3];
    let res = [
        0x61, 18, 0xa1, 4, 6, 2, 0x2a, 3, 0xa2, 3, 2, 1, 0, 0xa3, 5, 0xa1, 3, 2, 1, 0,
    ];
    for expected in [&req[..], &res[..]] {
        for capacity in 0..expected.len() {
            let mut output = [0xa5; 64];
            let result = if expected[0] == 0x60 {
                encode_associate_request_into(&request, &mut output[..capacity])
            } else {
                encode_associate_response_into(&response, &mut output[..capacity])
            };
            assert_eq!(
                result,
                Err(AcseSliceError::Output(SliceEncodeError::BufferTooSmall {
                    required: expected.len()
                }))
            );
            assert_eq!(output, [0xa5; 64]);
        }
        let mut output = [0xa5; 64];
        let n = if expected[0] == 0x60 {
            encode_associate_request_into(&request, &mut output).unwrap()
        } else {
            encode_associate_response_into(&response, &mut output).unwrap()
        };
        assert_eq!(&output[..n], expected);
        assert!(output[n..].iter().all(|byte| *byte == 0xa5));
    }
    assert_eq!(
        decode_associate_request_borrowed(&req, DecodeLimits::default())
            .unwrap()
            .application_context,
        oid()
    );
    assert_eq!(
        decode_associate_response_borrowed(&res, DecodeLimits::default())
            .unwrap()
            .diagnostic,
        AssociateDiagnostic::User(0)
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "matrix covers both APDUs, identity forms, all authentication choices and owned interoperability"
)]
fn complete_identities_all_authentication_choices_and_wire_reencoding() {
    let attrs = [BorrowedAttributeTypeAndValue {
        attribute_type: oid(),
        value: &[0x0c, 1, b'x'],
    }];
    let rdn = BorrowedRelativeDistinguishedName {
        attributes: BorrowedAttributes::from_slice(&attrs),
    };
    let rdns = [rdn];
    let name = BorrowedDirectoryName {
        rdns: BorrowedRdns::from_slice(&rdns),
    };
    let identities = [
        BorrowedApplicationEntityIdentity {
            ap_title: Some(BorrowedApplicationProcessTitle::Form1(name)),
            ae_qualifier: Some(BorrowedApplicationEntityQualifier::Form1(rdn)),
            ap_invocation_identifier: Some(i64::MIN),
            ae_invocation_identifier: Some(i64::MAX),
        },
        BorrowedApplicationEntityIdentity {
            ap_title: Some(BorrowedApplicationProcessTitle::Form2(oid())),
            ae_qualifier: Some(BorrowedApplicationEntityQualifier::Form2(i64::MIN)),
            ap_invocation_identifier: Some(i64::MAX),
            ae_invocation_identifier: Some(0),
        },
    ];
    let external = BorrowedExternal {
        direct_reference: Some(oid()),
        indirect_reference: Some(i64::MAX),
        single_asn1_type: &[0xa8, 0],
    };
    let names = [oid(), oid()];
    let information = [external];
    let values = [
        BorrowedAuthenticationValue::Charstring(b"password"),
        BorrowedAuthenticationValue::Bitstring(BitString {
            unused_bits: 3,
            bytes: &[0xa8],
        }),
        BorrowedAuthenticationValue::External(external),
        BorrowedAuthenticationValue::Other {
            mechanism: oid(),
            value: &[0x02, 1, 9],
        },
    ];
    for identity in identities {
        for value in values {
            let mut request = request();
            request.called = Some(identity);
            request.calling = Some(identity);
            request.authentication = Some(BorrowedAuthentication {
                mechanism: oid(),
                value,
            });
            request.application_context_names = BorrowedContextNames::from_slice(&names);
            request.implementation_information = Some(b"core");
            request.user_information = BorrowedExternals::from_slice(&information);
            let bytes = req_bytes(&request);
            let decoded =
                decode_associate_request_borrowed(&bytes, DecodeLimits::default()).unwrap();
            assert_eq!(decoded.called, identity);
            assert_eq!(decoded.calling, identity);
            assert_eq!(decoded.authentication, request.authentication);
            assert_eq!(
                decoded.application_context_names,
                request.application_context_names
            );
            assert_eq!(decoded.user_information, request.user_information);
            assert_eq!(decoded.implementation_information, Some(&b"core"[..]));
            let from_wire = BorrowedAssociateRequest {
                application_context: decoded.application_context,
                called: Some(decoded.called),
                calling: Some(decoded.calling),
                authentication: decoded.authentication,
                application_context_names: decoded.application_context_names,
                implementation_information: decoded.implementation_information,
                user_information: decoded.user_information,
            };
            assert_eq!(req_bytes(&from_wire), bytes);
            let response = response(&request);
            let mut bytes = [0; 4096];
            let n = encode_associate_response_into(&response, &mut bytes).unwrap();
            let decoded =
                decode_associate_response_borrowed(&bytes[..n], DecodeLimits::default()).unwrap();
            assert_eq!(decoded.responding, identity);
            assert_eq!(decoded.authentication, response.authentication);
            #[cfg(feature = "alloc")]
            {
                let context = request.application_context.to_owned();
                let called = request
                    .called
                    .map(BorrowedApplicationEntityIdentity::to_owned);
                let calling = request
                    .calling
                    .map(BorrowedApplicationEntityIdentity::to_owned);
                let authentication = request.authentication.map(BorrowedAuthentication::to_owned);
                let names = request.application_context_names.to_owned();
                let information = request.user_information.to_owned();
                let owned = AssociateRequest {
                    application_context: &context,
                    called: called.as_ref(),
                    calling: calling.as_ref(),
                    authentication: authentication.as_ref().map(authentication_owned),
                    application_context_names: &names,
                    implementation_information: request.implementation_information,
                    user_information: &information,
                };
                let mut encoded = vec![0xde, 0xad];
                encode_associate_request(owned, &mut encoded).unwrap();
                assert_eq!(&encoded[2..], req_bytes(&request));
                assert_eq!(
                    decode_associate_request(&encoded[2..]).unwrap(),
                    decode_associate_request_borrowed(&encoded[2..], DecodeLimits::default())
                        .unwrap()
                        .to_owned()
                );
                let responding = response
                    .responding
                    .map(BorrowedApplicationEntityIdentity::to_owned);
                let owned = AssociateResponse {
                    application_context: &context,
                    result: response.result,
                    diagnostic: response.diagnostic,
                    responding: responding.as_ref(),
                    authentication: authentication.as_ref().map(authentication_owned),
                    application_context_names: &names,
                    implementation_information: response.implementation_information,
                    user_information: &information,
                };
                let mut encoded = vec![0xde, 0xad];
                encode_associate_response(owned, &mut encoded).unwrap();
                assert_eq!(&encoded[2..], &bytes[..n]);
                assert_eq!(
                    decode_associate_response(&encoded[2..]).unwrap(),
                    decoded.to_owned()
                );
            }
        }
    }
}
#[test]
fn late_encoding_errors_leave_every_output_byte_unchanged() {
    let mut request = request();
    let mut output = [0xa5; 1024];
    request.authentication = Some(BorrowedAuthentication {
        mechanism: oid(),
        value: BorrowedAuthenticationValue::Bitstring(BitString {
            unused_bits: 3,
            bytes: &[1],
        }),
    });
    assert!(matches!(
        encode_associate_request_into(&request, &mut output),
        Err(AcseSliceError::Invalid(AcseError::BerEncode(_)))
    ));
    assert_eq!(output, [0xa5; 1024]);
    request.authentication = Some(BorrowedAuthentication {
        mechanism: oid(),
        value: BorrowedAuthenticationValue::Other {
            mechanism: ObjectIdentifierRef::from_arcs(&[1, 2, 4]).unwrap(),
            value: &[5, 0],
        },
    });
    assert_eq!(
        encode_associate_request_into(&request, &mut output),
        Err(AcseError::AuthenticationMechanismMismatch.into())
    );
    request.authentication = Some(BorrowedAuthentication {
        mechanism: oid(),
        value: BorrowedAuthenticationValue::Other {
            mechanism: oid(),
            value: &[5, 0, 5, 0],
        },
    });
    assert_eq!(
        encode_associate_request_into(&request, &mut output),
        Err(AcseError::MissingField("single other authentication value").into())
    );
    let empty = BorrowedRelativeDistinguishedName {
        attributes: BorrowedAttributes::from_slice(&[]),
    };
    request.called = Some(BorrowedApplicationEntityIdentity {
        ap_title: Some(BorrowedApplicationProcessTitle::Form2(oid())),
        ae_qualifier: Some(BorrowedApplicationEntityQualifier::Form1(empty)),
        ..Default::default()
    });
    assert_eq!(
        encode_associate_request_into(&request, &mut output),
        Err(AcseError::IdentityFormMismatch.into())
    );
    request.called = None;
    request.authentication = None;
    let mut response = response(&request);
    response.diagnostic = AssociateDiagnostic::Provider(3);
    assert_eq!(
        encode_associate_response_into(&response, &mut output),
        Err(AcseError::InvalidDiagnostic(3).into())
    );
    assert_eq!(output, [0xa5; 1024]);
}
#[test]
fn decode_rejects_duplicates_nested_trailing_values_and_mixed_forms() {
    let ctx = context();
    let title = field(2, true, &[6, 2, 0x2a, 3]);
    let qualifier = field(3, true, &[0x31, 0]);
    let duplicate = apdu(false, &[&ctx, &title, &title]);
    assert_eq!(
        decode_associate_request_borrowed(&duplicate, DecodeLimits::default()),
        Err(AcseError::DuplicateField("AP title"))
    );
    let duplicate = apdu(false, &[&ctx, &ctx]);
    assert_eq!(
        decode_associate_request_borrowed(&duplicate, DecodeLimits::default()),
        Err(AcseError::DuplicateField("application context"))
    );
    let trailing = field(2, true, &[6, 2, 0x2a, 3, 5, 0]);
    assert_eq!(
        decode_associate_request_borrowed(
            &apdu(false, &[&ctx, &trailing]),
            DecodeLimits::default()
        ),
        Err(AcseError::MissingField("end of explicit OID"))
    );
    assert!(matches!(
        decode_associate_request_borrowed(
            &apdu(false, &[&ctx, &title, &qualifier]),
            DecodeLimits::default()
        ),
        Err(AcseError::Directory(
            DirectoryError::EmptyRelativeDistinguishedName
        ))
    ));
    let name = field(2, true, &[0x30, 0]);
    let number = field(3, true, &[2, 1, 0]);
    assert_eq!(
        decode_associate_request_borrowed(
            &apdu(false, &[&ctx, &name, &number]),
            DecodeLimits::default()
        ),
        Err(AcseError::IdentityFormMismatch)
    );
    let trailing = field(4, true, &[2, 1, 0, 5, 0]);
    assert_eq!(
        decode_associate_request_borrowed(
            &apdu(false, &[&ctx, &trailing]),
            DecodeLimits::default()
        ),
        Err(AcseError::MissingField("end of explicit INTEGER"))
    );
    let unknown = field(0, false, &[0]);
    assert!(matches!(
        decode_associate_request_borrowed(&apdu(false, &[&ctx, &unknown]), DecodeLimits::default()),
        Err(AcseError::UnexpectedTag { .. })
    ));
}
#[test]
fn incomplete_authentication_requirements_and_open_values_are_strict() {
    let ctx = context();
    let requirements = field(10, false, &[7, 0x80]);
    let mechanism = field(11, false, &[0x2a, 3]);
    let value = field(12, true, &[0x80, 1, b'x']);
    for fields in [
        &[&ctx[..], &requirements[..]][..],
        &[&ctx[..], &mechanism[..], &value[..]][..],
        &[&ctx[..], &requirements[..], &mechanism[..]][..],
    ] {
        assert_eq!(
            decode_associate_request_borrowed(&apdu(false, fields), DecodeLimits::default()),
            Err(AcseError::IncompleteAuthentication)
        );
    }
    let malformed = field(12, true, &[0x81, 2, 3, 1]);
    assert!(matches!(
        decode_associate_request_borrowed(
            &apdu(false, &[&ctx, &requirements, &mechanism, &malformed]),
            DecodeLimits::default()
        ),
        Err(AcseError::BerDecode(_))
    ));
    let trailing = field(12, true, &[0x80, 0, 5, 0]);
    assert_eq!(
        decode_associate_request_borrowed(
            &apdu(false, &[&ctx, &requirements, &mechanism, &trailing]),
            DecodeLimits::default()
        ),
        Err(AcseError::MissingField("end of authentication value"))
    );
    let other = field(12, true, &[0xa3, 6, 6, 2, 0x2a, 4, 5, 0]);
    assert_eq!(
        decode_associate_request_borrowed(
            &apdu(false, &[&ctx, &requirements, &mechanism, &other]),
            DecodeLimits::default()
        ),
        Err(AcseError::AuthenticationMechanismMismatch)
    );
    let other = field(12, true, &[0xa3, 8, 6, 2, 0x2a, 3, 5, 0, 5, 0]);
    assert_eq!(
        decode_associate_request_borrowed(
            &apdu(false, &[&ctx, &requirements, &mechanism, &other]),
            DecodeLimits::default()
        ),
        Err(AcseError::MissingField("single other authentication value"))
    );
    let duplicate = apdu(false, &[&ctx, &requirements, &mechanism, &value, &value]);
    assert_eq!(
        decode_associate_request_borrowed(&duplicate, DecodeLimits::default()),
        Err(AcseError::DuplicateField("authentication value"))
    );
}
#[test]
fn context_list_presence_empty_duplicate_order_and_exact_iterator() {
    let ctx = context();
    let requirements = field(10, false, &[6, 0x40]);
    let empty = field(13, true, &[]);
    let decoded_bytes = apdu(false, &[&ctx, &requirements, &empty]);
    assert!(
        decode_associate_request_borrowed(&decoded_bytes, DecodeLimits::default())
            .unwrap()
            .application_context_names
            .is_empty()
    );
    for fields in [
        &[&ctx[..], &empty[..]][..],
        &[&ctx[..], &requirements[..]][..],
    ] {
        assert_eq!(
            decode_associate_request_borrowed(&apdu(false, fields), DecodeLimits::default()),
            Err(AcseError::MissingField(
                "application-context negotiation fields"
            ))
        );
    }
    let names = BorrowedContextNames::new(&[6, 2, 0x2a, 3, 6, 2, 0x2a, 3], 2).unwrap();
    let mut iter = names.iter();
    assert_eq!(iter.len(), 2);
    assert_eq!(iter.next(), Some(oid()));
    assert_eq!(iter.clone().count(), 1);
    assert_eq!(iter.next(), Some(oid()));
    assert_eq!(iter.len(), 0);
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
    assert_eq!(
        BorrowedContextNames::new(&[6, 2, 0x2a, 3, 6, 1, 0x80], 1),
        Err(AcseError::ResourceLimitExceeded {
            resource: "application-context name count",
            limit: 1
        })
    );
    assert!(matches!(
        BorrowedContextNames::new(&[6, 2, 0x2a, 3, 6, 1, 0x80], 2),
        Err(AcseError::BerDecode(_))
    ));
}
#[test]
fn all_decode_quotas_and_borrowed_payloads_cover_both_apdus() {
    let names = [oid(), oid()];
    let attrs = [BorrowedAttributeTypeAndValue {
        attribute_type: oid(),
        value: &[0x0c, 1, b'x'],
    }];
    let rdn = BorrowedRelativeDistinguishedName {
        attributes: BorrowedAttributes::from_slice(&attrs),
    };
    let rdns = [rdn];
    let externals = [BorrowedExternal {
        direct_reference: None,
        indirect_reference: None,
        single_asn1_type: &[5, 0],
    }];
    let mut request = request();
    request.application_context_names = BorrowedContextNames::from_slice(&names);
    request.called = Some(BorrowedApplicationEntityIdentity {
        ap_title: Some(BorrowedApplicationProcessTitle::Form1(
            BorrowedDirectoryName {
                rdns: BorrowedRdns::from_slice(&rdns),
            },
        )),
        ..Default::default()
    });
    request.user_information = BorrowedExternals::from_slice(&externals);
    request.implementation_information = Some(b"borrow");
    let mut res = [0; 4096];
    let n = encode_associate_response_into(&response(&request), &mut res).unwrap();
    let req = req_bytes(&request);
    for (response, bytes) in [(false, &req[..]), (true, &res[..n])] {
        let valid = if response {
            decode_associate_response_borrowed(bytes, DecodeLimits::default())
                .unwrap()
                .implementation_information
                .unwrap()
        } else {
            decode_associate_request_borrowed(bytes, DecodeLimits::default())
                .unwrap()
                .implementation_information
                .unwrap()
        };
        assert!(
            valid.as_ptr() >= bytes.as_ptr()
                && valid.as_ptr() < bytes.as_ptr().wrapping_add(bytes.len())
        );
        let limits = [
            DecodeLimits {
                max_apdu_size: bytes.len() - 1,
                ..Default::default()
            },
            DecodeLimits {
                max_application_context_names: 1,
                ..Default::default()
            },
            DecodeLimits {
                max_user_information_values: 0,
                ..Default::default()
            },
            DecodeLimits {
                directory: DirectoryLimits {
                    max_rdns: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
            DecodeLimits {
                directory: DirectoryLimits {
                    max_attributes_per_rdn: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
            DecodeLimits {
                directory: DirectoryLimits {
                    max_attribute_value_len: 2,
                    ..Default::default()
                },
                ..Default::default()
            },
            DecodeLimits {
                directory: DirectoryLimits {
                    max_encoded_len: 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        ];
        for limits in limits {
            if response {
                assert!(decode_associate_response_borrowed(bytes, limits).is_err());
            } else {
                assert!(decode_associate_request_borrowed(bytes, limits).is_err());
            }
        }
    }
}
#[test]
fn long_length_boundaries_and_semantic_oid_mechanism_equality() {
    let large = [b'x'; 1024];
    for length in [0, 1, 127, 128, 255, 256, 1024] {
        let mut request = request();
        request.implementation_information = Some(&large[..length]);
        request.authentication = Some(BorrowedAuthentication {
            mechanism: oid(),
            value: BorrowedAuthenticationValue::Charstring(&large[..length]),
        });
        let bytes = req_bytes(&request);
        let decoded = decode_associate_request_borrowed(&bytes, DecodeLimits::default()).unwrap();
        assert_eq!(decoded.implementation_information.unwrap().len(), length);
        assert_eq!(decoded.authentication, request.authentication);
    }
    let wire_oid = ObjectIdentifierRef::from_ber_contents(&[0x2a, 3]).unwrap();
    let mut request = request();
    request.authentication = Some(BorrowedAuthentication {
        mechanism: oid(),
        value: BorrowedAuthenticationValue::Other {
            mechanism: wire_oid,
            value: &[5, 0],
        },
    });
    assert!(
        decode_associate_request_borrowed(&req_bytes(&request), DecodeLimits::default()).is_ok()
    );
}
#[cfg(feature = "alloc")]
fn authentication_owned<'a>(value: &'a DecodedAuthentication<'a>) -> Authentication<'a> {
    let choice = match &value.value {
        DecodedAuthenticationValue::Charstring(bytes) => AuthenticationValue::Charstring(bytes),
        DecodedAuthenticationValue::Bitstring(bits) => AuthenticationValue::Bitstring(*bits),
        DecodedAuthenticationValue::External(external) => AuthenticationValue::External(external),
        DecodedAuthenticationValue::Other { mechanism, value } => {
            AuthenticationValue::Other { mechanism, value }
        }
    };
    Authentication {
        mechanism: &value.mechanism,
        value: choice,
    }
}
#[test]
fn aare_result_diagnostic_duplicates_and_missing_fields() {
    let ctx = context();
    let result = field(2, true, &[2, 1, 0]);
    let diagnostic = field(3, true, &field(1, true, &[2, 1, 0]));
    for (extra, error) in [
        (&ctx, AcseError::DuplicateField("application context")),
        (&result, AcseError::DuplicateField("result")),
        (&diagnostic, AcseError::DuplicateField("diagnostic")),
    ] {
        assert_eq!(
            decode_associate_response_borrowed(
                &apdu(true, &[&ctx, &result, &diagnostic, extra]),
                DecodeLimits::default()
            ),
            Err(error)
        );
    }
    let invalid = field(2, true, &[2, 1, 3]);
    assert_eq!(
        decode_associate_response_borrowed(
            &apdu(true, &[&ctx, &invalid, &diagnostic]),
            DecodeLimits::default()
        ),
        Err(AcseError::InvalidAssociateResult(3))
    );
    let invalid = field(3, true, &field(2, true, &[2, 1, 3]));
    assert_eq!(
        decode_associate_response_borrowed(
            &apdu(true, &[&ctx, &result, &invalid]),
            DecodeLimits::default()
        ),
        Err(AcseError::InvalidDiagnostic(3))
    );
    assert_eq!(
        decode_associate_response_borrowed(&apdu(true, &[&ctx, &result]), DecodeLimits::default()),
        Err(AcseError::MissingField("diagnostic"))
    );
    let empty = field(30, true, &[]);
    assert_eq!(
        decode_associate_response_borrowed(
            &apdu(true, &[&ctx, &result, &diagnostic, &empty]),
            DecodeLimits::default()
        ),
        Err(AcseError::EmptyUserInformation)
    );
}

#[test]
fn complete_messages_preflight_all_capacities_and_late_directory_errors() {
    let attrs = [BorrowedAttributeTypeAndValue {
        attribute_type: oid(),
        value: &[0x0c, 1, b'x'],
    }];
    let rdn = BorrowedRelativeDistinguishedName {
        attributes: BorrowedAttributes::from_slice(&attrs),
    };
    let rdns = [rdn];
    let names = [oid(), oid()];
    let mut request = request();
    request.called = Some(BorrowedApplicationEntityIdentity {
        ap_title: Some(BorrowedApplicationProcessTitle::Form1(
            BorrowedDirectoryName {
                rdns: BorrowedRdns::from_slice(&rdns),
            },
        )),
        ae_qualifier: Some(BorrowedApplicationEntityQualifier::Form1(rdn)),
        ap_invocation_identifier: Some(i64::MIN),
        ae_invocation_identifier: Some(i64::MAX),
    });
    request.authentication = Some(BorrowedAuthentication {
        mechanism: oid(),
        value: BorrowedAuthenticationValue::Charstring(b"password"),
    });
    request.application_context_names = BorrowedContextNames::from_slice(&names);
    let response = response(&request);
    let req = req_bytes(&request);
    let mut res = [0; 1024];
    let res_len = encode_associate_response_into(&response, &mut res).unwrap();
    for (response_apdu, required) in [(false, req.len()), (true, res_len)] {
        for capacity in 0..required {
            let mut output = [0xa5; 1024];
            let result = if response_apdu {
                encode_associate_response_into(&response, &mut output[..capacity])
            } else {
                encode_associate_request_into(&request, &mut output[..capacity])
            };
            assert_eq!(
                result,
                Err(AcseSliceError::Output(SliceEncodeError::BufferTooSmall {
                    required
                }))
            );
            assert_eq!(output, [0xa5; 1024]);
        }
    }
    let bad_attrs = [
        attrs[0],
        BorrowedAttributeTypeAndValue {
            attribute_type: oid(),
            value: &[5, 0, 5, 0],
        },
    ];
    request.calling = Some(BorrowedApplicationEntityIdentity {
        ae_qualifier: Some(BorrowedApplicationEntityQualifier::Form1(
            BorrowedRelativeDistinguishedName {
                attributes: BorrowedAttributes::from_slice(&bad_attrs),
            },
        )),
        ..Default::default()
    });
    let mut output = [0xa5; 1024];
    assert_eq!(
        encode_associate_request_into(&request, &mut output),
        Err(AcseError::Directory(DirectoryError::TrailingData).into())
    );
    assert_eq!(output, [0xa5; 1024]);
}
