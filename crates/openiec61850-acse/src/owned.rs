//! Connection-oriented Association Control Service Element codecs.
//!
//! Standard baseline: ITU-T X.227 (04/1995), Amendments 1-2 (1996-1997);
//! formal ASN.1 module `ACSE-1`. Verification: `OPEN-NORMATIVE`.

use super::{
    AbortDiagnostic, AbortSource, AcseError, AssociateDiagnostic, AssociateResult, DecodeLimits,
    ReleaseRequestReason, ReleaseResponseReason,
};
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;

use crate::directory::{DirectoryName, RelativeDistinguishedName};
use openiec61850_ber::{BitString, Class, ObjectIdentifier, Tag};
const RLRQ: Tag = Tag::new(Class::Application, true, 2);
const RLRE: Tag = Tag::new(Class::Application, true, 3);

/// One association-information `EXTERNAL` carrying a single ASN.1 value.
#[derive(Clone, Eq, PartialEq)]
pub struct External<'a> {
    /// Optional abstract or transfer syntax reference.
    pub direct_reference: Option<ObjectIdentifier>,
    /// Optional presentation-context or negotiated syntax reference.
    pub indirect_reference: Option<i64>,
    /// Complete encoding of the referenced ASN.1 value.
    pub single_asn1_type: &'a [u8],
}

impl core::fmt::Debug for External<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("External")
            .field("indirect_reference", &self.indirect_reference)
            .field("encoded_len", &self.single_asn1_type.len())
            .finish_non_exhaustive()
    }
}

/// X.227 application-process title choice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplicationProcessTitle<'a> {
    /// Form 1: an X.501 Directory Name.
    Form1(DirectoryName<'a>),
    /// Form 2: an OBJECT IDENTIFIER.
    Form2(ObjectIdentifier),
}

/// X.227 application-entity qualifier choice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplicationEntityQualifier<'a> {
    /// Form 1: an X.501 Relative Distinguished Name.
    Form1(RelativeDistinguishedName<'a>),
    /// Form 2: an INTEGER.
    Form2(i64),
}

/// Application entity identity defined by X.227.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApplicationEntityIdentity<'a> {
    /// Optional form-1 or form-2 application-process title.
    pub ap_title: Option<ApplicationProcessTitle<'a>>,
    /// Optional form-1 or form-2 application-entity qualifier.
    pub ae_qualifier: Option<ApplicationEntityQualifier<'a>>,
    /// Optional application-process invocation identifier.
    pub ap_invocation_identifier: Option<i64>,
    /// Optional application-entity invocation identifier.
    pub ae_invocation_identifier: Option<i64>,
}

/// X.227 authentication-value choice supplied by an encoder.
/// Debug identifies only the alternative; authentication octets and their length are redacted.
#[derive(Clone, Copy)]
pub enum AuthenticationValue<'a> {
    /// GraphicString value kept as wire octets.
    Charstring(&'a [u8]),
    /// BIT STRING value.
    Bitstring(BitString<'a>),
    /// EXTERNAL value encoded with the implicit authentication tag.
    External(&'a External<'a>),
    /// Mechanism-qualified open ASN.1 value represented as one complete TLV.
    Other {
        /// Mechanism name repeated inside the `other` alternative.
        mechanism: &'a ObjectIdentifier,
        /// Complete TLV of the mechanism-specific value.
        value: &'a [u8],
    },
}
impl core::fmt::Debug for AuthenticationValue<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        crate::debug_authentication_value(
            match self {
                Self::Charstring(_) => "Charstring",
                Self::Bitstring(_) => "Bitstring",
                Self::External(_) => "External",
                Self::Other { .. } => "Other",
            },
            formatter,
        )
    }
}

/// Authentication information and its mechanism.
#[derive(Clone, Copy, Debug)]
pub struct Authentication<'a> {
    /// Authentication mechanism OBJECT IDENTIFIER.
    pub mechanism: &'a ObjectIdentifier,
    /// Selected authentication value.
    pub value: AuthenticationValue<'a>,
}

/// Decoded X.227 authentication-value choice.
/// Debug identifies only the alternative; authentication octets and their length are redacted.
#[derive(Clone, Eq, PartialEq)]
pub enum DecodedAuthenticationValue<'a> {
    /// GraphicString value kept as wire octets.
    Charstring(&'a [u8]),
    /// BIT STRING value.
    Bitstring(BitString<'a>),
    /// Decoded EXTERNAL value.
    External(External<'a>),
    /// Mechanism-qualified open ASN.1 value.
    Other {
        /// Mechanism name carried inside the `other` alternative.
        mechanism: ObjectIdentifier,
        /// Complete TLV of the mechanism-specific value.
        value: &'a [u8],
    },
}
impl core::fmt::Debug for DecodedAuthenticationValue<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        crate::debug_authentication_value(
            match self {
                Self::Charstring(_) => "Charstring",
                Self::Bitstring(_) => "Bitstring",
                Self::External(_) => "External",
                Self::Other { .. } => "Other",
            },
            formatter,
        )
    }
}

/// Decoded authentication information and its mechanism.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedAuthentication<'a> {
    /// Authentication mechanism OBJECT IDENTIFIER.
    pub mechanism: ObjectIdentifier,
    /// Decoded authentication value.
    pub value: DecodedAuthenticationValue<'a>,
}

/// AARQ kernel fields used to request an association.
#[derive(Clone, Copy, Debug)]
pub struct AssociateRequest<'a> {
    /// Requested application context.
    pub application_context: &'a ObjectIdentifier,
    /// Optional called application entity identity (form 2).
    pub called: Option<&'a ApplicationEntityIdentity<'a>>,
    /// Optional calling application entity identity (form 2).
    pub calling: Option<&'a ApplicationEntityIdentity<'a>>,
    /// Optional authentication exchange.
    pub authentication: Option<Authentication<'a>>,
    /// Alternative application contexts offered for negotiation.
    pub application_context_names: &'a [ObjectIdentifier],
    /// Optional implementation information kept as GraphicString wire octets.
    pub implementation_information: Option<&'a [u8]>,
    /// Optional upper-layer initialization data.
    pub user_information: &'a [External<'a>],
}

/// Decoded AARQ kernel fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedAssociateRequest<'a> {
    /// Requested application context.
    pub application_context: ObjectIdentifier,
    /// Called application entity identity (form 2).
    pub called: ApplicationEntityIdentity<'a>,
    /// Calling application entity identity (form 2).
    pub calling: ApplicationEntityIdentity<'a>,
    /// Optional authentication exchange.
    pub authentication: Option<DecodedAuthentication<'a>>,
    /// Alternative application contexts offered for negotiation.
    pub application_context_names: Vec<ObjectIdentifier>,
    /// Optional implementation information kept as GraphicString wire octets.
    pub implementation_information: Option<&'a [u8]>,
    /// Upper-layer initialization data.
    pub user_information: Vec<External<'a>>,
}

/// AARE kernel fields used to answer an association request.
#[derive(Clone, Copy, Debug)]
pub struct AssociateResponse<'a> {
    /// Selected application context.
    pub application_context: &'a ObjectIdentifier,
    /// Acceptance or rejection result.
    pub result: AssociateResult,
    /// Result source and reason.
    pub diagnostic: AssociateDiagnostic,
    /// Optional responding application entity identity (form 2).
    pub responding: Option<&'a ApplicationEntityIdentity<'a>>,
    /// Optional authentication response.
    pub authentication: Option<Authentication<'a>>,
    /// Alternative application contexts returned during negotiation.
    pub application_context_names: &'a [ObjectIdentifier],
    /// Optional implementation information kept as GraphicString wire octets.
    pub implementation_information: Option<&'a [u8]>,
    /// Optional upper-layer response data.
    pub user_information: &'a [External<'a>],
}

/// Decoded AARE kernel fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedAssociateResponse<'a> {
    /// Selected application context.
    pub application_context: ObjectIdentifier,
    /// Acceptance or rejection result.
    pub result: AssociateResult,
    /// Result source and reason.
    pub diagnostic: AssociateDiagnostic,
    /// Responding application entity identity (form 2).
    pub responding: ApplicationEntityIdentity<'a>,
    /// Optional authentication response.
    pub authentication: Option<DecodedAuthentication<'a>>,
    /// Alternative application contexts returned during negotiation.
    pub application_context_names: Vec<ObjectIdentifier>,
    /// Optional implementation information kept as GraphicString wire octets.
    pub implementation_information: Option<&'a [u8]>,
    /// Upper-layer response data.
    pub user_information: Vec<External<'a>>,
}

/// RLRQ association release request.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseRequest<'a> {
    /// Optional release reason.
    pub reason: Option<ReleaseRequestReason>,
    /// Optional upper-layer release data.
    pub user_information: &'a [External<'a>],
}

/// Decoded RLRQ association release request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedReleaseRequest<'a> {
    /// Optional release reason.
    pub reason: Option<ReleaseRequestReason>,
    /// Upper-layer release data.
    pub user_information: Vec<External<'a>>,
}

/// RLRE association release response.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseResponse<'a> {
    /// Optional release response reason.
    pub reason: Option<ReleaseResponseReason>,
    /// Optional upper-layer release data.
    pub user_information: &'a [External<'a>],
}

/// Decoded RLRE association release response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedReleaseResponse<'a> {
    /// Optional release response reason.
    pub reason: Option<ReleaseResponseReason>,
    /// Upper-layer release data.
    pub user_information: Vec<External<'a>>,
}

/// ABRT association abort.
#[derive(Clone, Copy, Debug)]
pub struct Abort<'a> {
    /// Abort initiator.
    pub source: AbortSource,
    /// Optional abort diagnostic.
    pub diagnostic: Option<AbortDiagnostic>,
    /// Optional upper-layer abort data.
    pub user_information: &'a [External<'a>],
}

/// Decoded ABRT association abort.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedAbort<'a> {
    /// Abort initiator.
    pub source: AbortSource,
    /// Optional abort diagnostic.
    pub diagnostic: Option<AbortDiagnostic>,
    /// Upper-layer abort data.
    pub user_information: Vec<External<'a>>,
}

/// Encodes AARQ; output remains unchanged on failure.
/// # Errors
/// Invalid identity, authentication or encoded value.
pub fn encode_associate_request(
    request: AssociateRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), AcseError> {
    crate::writer::append(output, |writer| {
        crate::association::encode_request(
            &crate::BorrowedAssociateRequest::from_owned(request),
            writer,
        )
    })
}
/// Decode AARQ using default limits.
/// # Errors
/// Malformed, ambiguous or oversized input.
pub fn decode_associate_request(input: &[u8]) -> Result<DecodedAssociateRequest<'_>, AcseError> {
    decode_associate_request_with_limits(input, DecodeLimits::default())
}
/// Decode AARQ using explicit limits and shared core validation.
/// # Errors
/// Malformed, ambiguous or oversized input.
pub fn decode_associate_request_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedAssociateRequest<'_>, AcseError> {
    Ok(crate::decode_associate_request_borrowed(input, limits)?.to_owned())
}
/// Encodes AARE; output remains unchanged on failure.
/// # Errors
/// Invalid identity, authentication or encoded value.
pub fn encode_associate_response(
    response: AssociateResponse<'_>,
    output: &mut Vec<u8>,
) -> Result<(), AcseError> {
    crate::writer::append(output, |writer| {
        crate::association::encode_response(
            &crate::BorrowedAssociateResponse::from_owned(response),
            writer,
        )
    })
}
/// Decode AARE using default limits.
/// # Errors
/// Malformed, ambiguous or oversized input.
pub fn decode_associate_response(input: &[u8]) -> Result<DecodedAssociateResponse<'_>, AcseError> {
    decode_associate_response_with_limits(input, DecodeLimits::default())
}
/// Decode AARE using explicit limits and shared core validation.
/// # Errors
/// Malformed, ambiguous or oversized input.
pub fn decode_associate_response_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedAssociateResponse<'_>, AcseError> {
    Ok(crate::decode_associate_response_borrowed(input, limits)?.to_owned())
}
fn encode_release(
    tag: Tag,
    reason: Option<i64>,
    user_information: &[External<'_>],
    output: &mut Vec<u8>,
) -> Result<(), AcseError> {
    crate::writer::append(output, |writer| {
        crate::borrowed::encode_release(
            tag,
            reason,
            crate::BorrowedExternals::from_owned(user_information),
            writer,
        )
    })
}

fn decode_release(
    input: &[u8],
    tag: Tag,
    limits: DecodeLimits,
) -> Result<(Option<i64>, Vec<External<'_>>), AcseError> {
    let (reason, information) = crate::borrowed::decode_release(input, tag, limits)?;
    Ok((reason, information.to_owned()))
}

/// Encodes an RLRQ APDU.
///
/// # Errors
///
/// Returns [`AcseError`] if user information cannot be encoded.
pub fn encode_release_request(
    request: ReleaseRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), AcseError> {
    encode_release(
        RLRQ,
        request.reason.map(|reason| reason as i64),
        request.user_information,
        output,
    )
}

/// Decodes RLRQ with default resource limits.
///
/// # Errors
///
/// Returns [`AcseError`] for malformed or oversized input.
pub fn decode_release_request(input: &[u8]) -> Result<DecodedReleaseRequest<'_>, AcseError> {
    decode_release_request_with_limits(input, DecodeLimits::default())
}

/// Decodes RLRQ with explicit resource limits.
///
/// # Errors
///
/// Returns [`AcseError`] for malformed or oversized input.
pub fn decode_release_request_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedReleaseRequest<'_>, AcseError> {
    let (reason, user_information) = decode_release(input, RLRQ, limits)?;
    Ok(DecodedReleaseRequest {
        reason: reason.map(ReleaseRequestReason::try_from).transpose()?,
        user_information,
    })
}

/// Encodes an RLRE APDU.
///
/// # Errors
///
/// Returns [`AcseError`] if user information cannot be encoded.
pub fn encode_release_response(
    response: ReleaseResponse<'_>,
    output: &mut Vec<u8>,
) -> Result<(), AcseError> {
    encode_release(
        RLRE,
        response.reason.map(|reason| reason as i64),
        response.user_information,
        output,
    )
}

/// Decodes RLRE with default resource limits.
///
/// # Errors
///
/// Returns [`AcseError`] for malformed or oversized input.
pub fn decode_release_response(input: &[u8]) -> Result<DecodedReleaseResponse<'_>, AcseError> {
    decode_release_response_with_limits(input, DecodeLimits::default())
}

/// Decodes RLRE with explicit resource limits.
///
/// # Errors
///
/// Returns [`AcseError`] for malformed or oversized input.
pub fn decode_release_response_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedReleaseResponse<'_>, AcseError> {
    let (reason, user_information) = decode_release(input, RLRE, limits)?;
    Ok(DecodedReleaseResponse {
        reason: reason.map(ReleaseResponseReason::try_from).transpose()?,
        user_information,
    })
}

/// Encodes an ABRT APDU.
///
/// # Errors
///
/// Returns [`AcseError`] if user information cannot be encoded.
pub fn encode_abort(abort: Abort<'_>, output: &mut Vec<u8>) -> Result<(), AcseError> {
    crate::writer::append(output, |writer| {
        crate::borrowed::encode_abort(
            crate::BorrowedAbort {
                source: abort.source,
                diagnostic: abort.diagnostic,
                user_information: crate::BorrowedExternals::from_owned(abort.user_information),
            },
            writer,
        )
    })
}

/// Decodes ABRT with default resource limits.
///
/// # Errors
///
/// Returns [`AcseError`] for malformed or oversized input.
pub fn decode_abort(input: &[u8]) -> Result<DecodedAbort<'_>, AcseError> {
    decode_abort_with_limits(input, DecodeLimits::default())
}

/// Decodes ABRT with explicit resource limits.
///
/// # Errors
///
/// Returns [`AcseError`] for malformed or oversized input.
pub fn decode_abort_with_limits(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedAbort<'_>, AcseError> {
    let decoded = crate::decode_abort_borrowed(input, limits)?;
    Ok(DecodedAbort {
        source: decoded.source,
        diagnostic: decoded.diagnostic,
        user_information: decoded.user_information.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory;

    fn oid(arcs: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(arcs.to_vec()).expect("valid OID")
    }

    #[test]
    fn round_trips_aarq_with_mms_initiate_request() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let information = [External {
            direct_reference: None,
            indirect_reference: Some(3),
            single_asn1_type: &[0xa8, 0],
        }];
        let request = AssociateRequest {
            application_context: &context,
            called: None,
            calling: None,
            authentication: None,
            application_context_names: &[],
            implementation_information: None,
            user_information: &information,
        };
        let mut encoded = Vec::new();
        encode_associate_request(request, &mut encoded).expect("AARQ encode");
        let decoded = decode_associate_request(&encoded).expect("AARQ decode");
        assert_eq!(decoded.application_context, context);
        assert_eq!(decoded.user_information, information);
    }

    #[test]
    fn round_trips_accepted_aare() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let information = [External {
            direct_reference: None,
            indirect_reference: Some(3),
            single_asn1_type: &[0xa9, 0],
        }];
        let response = AssociateResponse {
            application_context: &context,
            result: AssociateResult::Accepted,
            diagnostic: AssociateDiagnostic::User(0),
            responding: None,
            authentication: None,
            application_context_names: &[],
            implementation_information: None,
            user_information: &information,
        };
        let mut encoded = Vec::new();
        encode_associate_response(response, &mut encoded).expect("AARE encode");
        let decoded = decode_associate_response(&encoded).expect("AARE decode");
        assert_eq!(decoded.application_context, context);
        assert_eq!(decoded.result, AssociateResult::Accepted);
        assert_eq!(decoded.diagnostic, AssociateDiagnostic::User(0));
        assert_eq!(decoded.user_information, information);
    }

    #[test]
    fn rejects_invalid_diagnostic_atomically() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let mut output = vec![0xaa];
        let result = encode_associate_response(
            AssociateResponse {
                application_context: &context,
                result: AssociateResult::RejectedPermanent,
                diagnostic: AssociateDiagnostic::Provider(3),
                responding: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut output,
        );
        assert_eq!(result, Err(AcseError::InvalidDiagnostic(3)));
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn round_trips_release_request_and_response() {
        let mut request = Vec::new();
        encode_release_request(
            ReleaseRequest {
                reason: Some(ReleaseRequestReason::Normal),
                user_information: &[],
            },
            &mut request,
        )
        .expect("RLRQ encode");
        assert_eq!(
            decode_release_request(&request)
                .expect("RLRQ decode")
                .reason,
            Some(ReleaseRequestReason::Normal)
        );

        let mut response = Vec::new();
        encode_release_response(
            ReleaseResponse {
                reason: Some(ReleaseResponseReason::NotFinished),
                user_information: &[],
            },
            &mut response,
        )
        .expect("RLRE encode");
        assert_eq!(
            decode_release_response(&response)
                .expect("RLRE decode")
                .reason,
            Some(ReleaseResponseReason::NotFinished)
        );
    }

    #[test]
    fn round_trips_abort() {
        let abort = Abort {
            source: AbortSource::Provider,
            diagnostic: Some(AbortDiagnostic::ProtocolError),
            user_information: &[],
        };
        let mut encoded = Vec::new();
        encode_abort(abort, &mut encoded).expect("ABRT encode");
        let decoded = decode_abort(&encoded).expect("ABRT decode");
        assert_eq!(decoded.source, abort.source);
        assert_eq!(decoded.diagnostic, abort.diagnostic);
        assert_eq!(decoded.user_information, [] as [External<'_>; 0]);
    }

    #[test]
    fn round_trips_form2_identities_and_authentication() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let mechanism = oid(&[1, 2, 3, 4]);
        let called = ApplicationEntityIdentity {
            ap_title: Some(ApplicationProcessTitle::Form2(oid(&[1, 3, 6, 1, 4, 1, 1]))),
            ae_qualifier: Some(ApplicationEntityQualifier::Form2(12)),
            ap_invocation_identifier: Some(1),
            ae_invocation_identifier: Some(2),
        };
        let calling = ApplicationEntityIdentity {
            ap_title: Some(ApplicationProcessTitle::Form2(oid(&[1, 3, 6, 1, 4, 1, 2]))),
            ae_qualifier: Some(ApplicationEntityQualifier::Form2(13)),
            ap_invocation_identifier: None,
            ae_invocation_identifier: None,
        };
        let mut encoded = Vec::new();
        encode_associate_request(
            AssociateRequest {
                application_context: &context,
                called: Some(&called),
                calling: Some(&calling),
                authentication: Some(Authentication {
                    mechanism: &mechanism,
                    value: AuthenticationValue::Charstring(b"secret"),
                }),
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut encoded,
        )
        .expect("authenticated AARQ encode");

        let decoded = decode_associate_request(&encoded).expect("authenticated AARQ decode");
        assert_eq!(decoded.called, called);
        assert_eq!(decoded.calling, calling);
        assert_eq!(
            decoded.authentication,
            Some(DecodedAuthentication {
                mechanism,
                value: DecodedAuthenticationValue::Charstring(b"secret"),
            })
        );
    }

    #[test]
    fn round_trips_form1_directory_identity() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let title_rdn = RelativeDistinguishedName {
            attributes: vec![directory::AttributeTypeAndValue {
                attribute_type: oid(&[2, 5, 4, 3]),
                value: &[0x0c, 0x04, b'i', b'e', b'd', b'1'],
            }],
        };
        let qualifier = RelativeDistinguishedName {
            attributes: vec![directory::AttributeTypeAndValue {
                attribute_type: oid(&[2, 5, 4, 11]),
                value: &[0x0c, 0x03, b'm', b'm', b's'],
            }],
        };
        let calling = ApplicationEntityIdentity {
            ap_title: Some(ApplicationProcessTitle::Form1(DirectoryName {
                rdns: vec![title_rdn],
            })),
            ae_qualifier: Some(ApplicationEntityQualifier::Form1(qualifier)),
            ap_invocation_identifier: Some(1),
            ae_invocation_identifier: Some(2),
        };
        let mut encoded = Vec::new();
        encode_associate_request(
            AssociateRequest {
                application_context: &context,
                called: None,
                calling: Some(&calling),
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut encoded,
        )
        .expect("form-1 AARQ encode");

        assert_eq!(
            encoded,
            [
                0x60, 0x36, 0xa1, 0x07, 0x06, 0x05, 0x28, 0xca, 0x22, 0x02, 0x03, 0xa6, 0x11, 0x30,
                0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, b'i', b'e',
                b'd', b'1', 0xa7, 0x0e, 0x31, 0x0c, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x04, 0x0b, 0x0c,
                0x03, b'm', b'm', b's', 0xa8, 0x03, 0x02, 0x01, 0x01, 0xa9, 0x03, 0x02, 0x01, 0x02,
            ]
        );

        let decoded = decode_associate_request(&encoded).expect("form-1 AARQ decode");
        assert_eq!(decoded.calling, calling);
    }

    #[test]
    fn rejects_mixed_identity_forms_atomically() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let identity = ApplicationEntityIdentity {
            ap_title: Some(ApplicationProcessTitle::Form2(oid(&[1, 2, 3]))),
            ae_qualifier: Some(ApplicationEntityQualifier::Form1(
                RelativeDistinguishedName {
                    attributes: vec![directory::AttributeTypeAndValue {
                        attribute_type: oid(&[2, 5, 4, 11]),
                        value: &[0x0c, 0x01, b'x'],
                    }],
                },
            )),
            ap_invocation_identifier: None,
            ae_invocation_identifier: None,
        };
        let mut output = vec![0xaa];
        assert_eq!(
            encode_associate_request(
                AssociateRequest {
                    application_context: &context,
                    called: Some(&identity),
                    calling: None,
                    authentication: None,
                    application_context_names: &[],
                    implementation_information: None,
                    user_information: &[],
                },
                &mut output,
            ),
            Err(AcseError::IdentityFormMismatch)
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one test exercises and compares all authentication CHOICE alternatives"
    )]
    fn round_trips_remaining_authentication_choices() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let mechanism = oid(&[1, 2, 3, 4]);

        let mut bitstring_encoded = Vec::new();
        encode_associate_request(
            AssociateRequest {
                application_context: &context,
                called: None,
                calling: None,
                authentication: Some(Authentication {
                    mechanism: &mechanism,
                    value: AuthenticationValue::Bitstring(BitString {
                        unused_bits: 3,
                        bytes: &[0xa0],
                    }),
                }),
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut bitstring_encoded,
        )
        .expect("bitstring authentication encode");
        assert_eq!(
            bitstring_encoded,
            [
                0x60, 0x18, 0xa1, 0x07, 0x06, 0x05, 0x28, 0xca, 0x22, 0x02, 0x03, 0x8a, 0x02, 0x07,
                0x80, 0x8b, 0x03, 0x2a, 0x03, 0x04, 0xac, 0x04, 0x81, 0x02, 0x03, 0xa0,
            ]
        );
        assert_eq!(
            decode_associate_request(&bitstring_encoded)
                .expect("bitstring authentication decode")
                .authentication,
            Some(DecodedAuthentication {
                mechanism: mechanism.clone(),
                value: DecodedAuthenticationValue::Bitstring(BitString {
                    unused_bits: 3,
                    bytes: &[0xa0],
                }),
            })
        );

        let external = External {
            direct_reference: None,
            indirect_reference: Some(7),
            single_asn1_type: &[0x02, 0x01, 0x2a],
        };
        let mut external_encoded = Vec::new();
        encode_associate_request(
            AssociateRequest {
                application_context: &context,
                called: None,
                calling: None,
                authentication: Some(Authentication {
                    mechanism: &mechanism,
                    value: AuthenticationValue::External(&external),
                }),
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut external_encoded,
        )
        .expect("external authentication encode");
        assert_eq!(
            decode_associate_request(&external_encoded)
                .expect("external authentication decode")
                .authentication,
            Some(DecodedAuthentication {
                mechanism: mechanism.clone(),
                value: DecodedAuthenticationValue::External(external),
            })
        );

        let open_value = [0x04, 0x02, 0xaa, 0xbb];
        let mut other_encoded = Vec::new();
        encode_associate_request(
            AssociateRequest {
                application_context: &context,
                called: None,
                calling: None,
                authentication: Some(Authentication {
                    mechanism: &mechanism,
                    value: AuthenticationValue::Other {
                        mechanism: &mechanism,
                        value: &open_value,
                    },
                }),
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            &mut other_encoded,
        )
        .expect("other authentication encode");
        assert_eq!(
            decode_associate_request(&other_encoded)
                .expect("other authentication decode")
                .authentication,
            Some(DecodedAuthentication {
                mechanism: mechanism.clone(),
                value: DecodedAuthenticationValue::Other {
                    mechanism,
                    value: &open_value,
                },
            })
        );
    }

    #[test]
    fn rejects_mismatched_other_authentication_mechanism_atomically() {
        let context = oid(&[1, 0, 9506, 2, 3]);
        let outer_mechanism = oid(&[1, 2, 3, 4]);
        let other_mechanism = oid(&[1, 2, 3, 5]);
        let mut output = vec![0xaa];
        assert_eq!(
            encode_associate_request(
                AssociateRequest {
                    application_context: &context,
                    called: None,
                    calling: None,
                    authentication: Some(Authentication {
                        mechanism: &outer_mechanism,
                        value: AuthenticationValue::Other {
                            mechanism: &other_mechanism,
                            value: &[0x05, 0x00],
                        },
                    }),
                    application_context_names: &[],
                    implementation_information: None,
                    user_information: &[],
                },
                &mut output,
            ),
            Err(AcseError::AuthenticationMechanismMismatch)
        );
        assert_eq!(output, [0xaa]);
    }

    #[test]
    fn round_trips_bounded_application_context_negotiation() {
        let selected = oid(&[1, 0, 9506, 2, 3]);
        let alternatives = [selected.clone(), oid(&[1, 0, 9506, 2, 4])];
        let mut encoded = Vec::new();
        encode_associate_request(
            AssociateRequest {
                application_context: &selected,
                called: None,
                calling: None,
                authentication: None,
                application_context_names: &alternatives,
                implementation_information: Some(b"openiec"),
                user_information: &[],
            },
            &mut encoded,
        )
        .expect("context negotiation encode");
        assert_eq!(
            encoded,
            [
                0x60, 0x26, 0xa1, 0x07, 0x06, 0x05, 0x28, 0xca, 0x22, 0x02, 0x03, 0x8a, 0x02, 0x06,
                0x40, 0xad, 0x0e, 0x06, 0x05, 0x28, 0xca, 0x22, 0x02, 0x03, 0x06, 0x05, 0x28, 0xca,
                0x22, 0x02, 0x04, 0x9d, 0x07, b'o', b'p', b'e', b'n', b'i', b'e', b'c',
            ]
        );
        let decoded = decode_associate_request(&encoded).expect("context negotiation decode");
        assert_eq!(decoded.application_context_names, alternatives);
        assert_eq!(
            decoded.implementation_information,
            Some(b"openiec".as_slice())
        );

        let limits = DecodeLimits {
            max_application_context_names: 1,
            ..DecodeLimits::default()
        };
        assert_eq!(
            decode_associate_request_with_limits(&encoded, limits),
            Err(AcseError::ResourceLimitExceeded {
                resource: "application-context name count",
                limit: 1,
            })
        );
    }
}
