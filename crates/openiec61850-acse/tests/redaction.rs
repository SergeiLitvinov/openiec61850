//! Authored credential non-disclosure checks through actual AARQ/AARE encode/decode paths.
use openiec61850_acse::*;
use openiec61850_ber::{BitString, ObjectIdentifierRef};

fn oid() -> ObjectIdentifierRef<'static> {
    ObjectIdentifierRef::from_arcs(&[1, 2, 3]).unwrap()
}
fn values(secret: &[u8]) -> [BorrowedAuthenticationValue<'_>; 4] {
    [
        BorrowedAuthenticationValue::Charstring(secret),
        BorrowedAuthenticationValue::Bitstring(BitString {
            unused_bits: 0,
            bytes: secret,
        }),
        BorrowedAuthenticationValue::External(BorrowedExternal {
            direct_reference: None,
            indirect_reference: None,
            single_asn1_type: secret,
        }),
        BorrowedAuthenticationValue::Other {
            mechanism: oid(),
            value: secret,
        },
    ]
}
fn diagnostics(secret: &[u8], pretty: bool) -> Vec<String> {
    let mut result = Vec::new();
    for value in values(secret) {
        let auth = BorrowedAuthentication {
            mechanism: oid(),
            value,
        };
        let request = BorrowedAssociateRequest {
            application_context: oid(),
            called: None,
            calling: None,
            authentication: Some(auth),
            application_context_names: BorrowedContextNames::default(),
            implementation_information: None,
            user_information: BorrowedExternals::from_slice(&[]),
        };
        let response = BorrowedAssociateResponse {
            application_context: oid(),
            result: AssociateResult::Accepted,
            diagnostic: AssociateDiagnostic::User(0),
            responding: None,
            authentication: Some(auth),
            application_context_names: BorrowedContextNames::default(),
            implementation_information: None,
            user_information: BorrowedExternals::from_slice(&[]),
        };
        let mut request_wire = [0; 512];
        let n = encode_associate_request_into(&request, &mut request_wire).unwrap();
        let req =
            decode_associate_request_borrowed(&request_wire[..n], DecodeLimits::default()).unwrap();
        assert_eq!(req.authentication, Some(auth));
        let mut response_octets = [0; 512];
        let n = encode_associate_response_into(&response, &mut response_octets).unwrap();
        let res =
            decode_associate_response_borrowed(&response_octets[..n], DecodeLimits::default())
                .unwrap();
        assert_eq!(res.authentication, Some(auth));
        for object in [
            &value as &dyn core::fmt::Debug,
            &auth,
            &request,
            &response,
            &req,
            &res,
        ] {
            let text = if pretty {
                format!("{object:#?}")
            } else {
                format!("{object:?}")
            };
            assert!(text.contains("[REDACTED]"));
            result.push(text);
        }
        #[cfg(feature = "alloc")]
        result.extend(owned_diagnostics(secret, value, pretty));
    }
    result
}
#[cfg(feature = "alloc")]
fn owned_diagnostics(
    secret: &[u8],
    borrowed: BorrowedAuthenticationValue<'_>,
    pretty: bool,
) -> Vec<String> {
    let mut result = Vec::new();
    let mechanism = openiec61850_ber::ObjectIdentifier::new(vec![1, 2, 3]).unwrap();
    let external = External {
        direct_reference: None,
        indirect_reference: None,
        single_asn1_type: secret,
    };
    let value = match borrowed {
        BorrowedAuthenticationValue::Charstring(x) => AuthenticationValue::Charstring(x),
        BorrowedAuthenticationValue::Bitstring(x) => AuthenticationValue::Bitstring(x),
        BorrowedAuthenticationValue::External(_) => AuthenticationValue::External(&external),
        BorrowedAuthenticationValue::Other { value, .. } => AuthenticationValue::Other {
            mechanism: &mechanism,
            value,
        },
    };
    let auth = Authentication {
        mechanism: &mechanism,
        value,
    };
    let request = AssociateRequest {
        application_context: &mechanism,
        called: None,
        calling: None,
        authentication: Some(auth),
        application_context_names: &[],
        implementation_information: None,
        user_information: &[],
    };
    let response = AssociateResponse {
        application_context: &mechanism,
        result: AssociateResult::Accepted,
        diagnostic: AssociateDiagnostic::User(0),
        responding: None,
        authentication: Some(auth),
        application_context_names: &[],
        implementation_information: None,
        user_information: &[],
    };
    let mut request_wire = Vec::new();
    let mut response_octets = Vec::new();
    encode_associate_request(request, &mut request_wire).unwrap();
    encode_associate_response(response, &mut response_octets).unwrap();
    let req = decode_associate_request(&request_wire).unwrap();
    let res = decode_associate_response(&response_octets).unwrap();
    // Both owned and borrowed codecs retain the actual credential bytes on the wire.
    assert_eq!(
        decode_associate_request_borrowed(&request_wire, DecodeLimits::default())
            .unwrap()
            .authentication,
        Some(BorrowedAuthentication {
            mechanism: oid(),
            value: borrowed
        })
    );
    for object in [
        &value as &dyn core::fmt::Debug,
        &auth,
        &request,
        &response,
        &req,
        &res,
        &req.authentication.as_ref().unwrap().value,
        &res.authentication.as_ref().unwrap().value,
    ] {
        let text = if pretty {
            format!("{object:#?}")
        } else {
            format!("{object:?}")
        };
        assert!(text.contains("[REDACTED]"));
        result.push(text);
    }
    result
}
#[test]
fn all_authentication_alternatives_and_parent_messages_hide_value_and_length() {
    // Valid OCTET STRING TLVs also serve as different-length opaque/password/bitstring input.
    for pretty in [false, true] {
        assert_eq!(
            diagnostics(&[4, 3, 17, 34, 51], pretty),
            diagnostics(&[4, 4, 171, 205, 239, 64], pretty)
        );
    }
}
