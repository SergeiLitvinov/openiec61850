//! Allocation-free AARQ/AARE for the existing X.227 profile.
use crate::directory::{
    BorrowedDirectoryName, BorrowedRelativeDistinguishedName, DirectoryLimits, DirectorySliceError,
};
use crate::writer::{Writer, encode_into, measured};
use crate::{
    AcseError, AcseSliceError, AssociateDiagnostic, AssociateResult, BorrowedExternal,
    BorrowedExternals, DecodeLimits,
};
use core::{fmt, iter::FusedIterator};
use openiec61850_ber::{
    BitString, Class, ObjectIdentifierRef, Tag, Tlv, decode_bit_string, decode_bit_string_parts,
    decode_i64, decode_tlv,
};
const INTEGER: Tag = Tag::new(Class::Universal, false, 2);
const OBJECT_IDENTIFIER: Tag = Tag::new(Class::Universal, false, 6);
const AARQ: Tag = Tag::new(Class::Application, true, 0);
const AARE: Tag = Tag::new(Class::Application, true, 1);
const APPLICATION_CONTEXT: Tag = Tag::new(Class::ContextSpecific, true, 1);
const RESULT: Tag = Tag::new(Class::ContextSpecific, true, 2);
const DIAGNOSTIC: Tag = Tag::new(Class::ContextSpecific, true, 3);
const USER_DIAGNOSTIC: Tag = Tag::new(Class::ContextSpecific, true, 1);
const PROVIDER_DIAGNOSTIC: Tag = Tag::new(Class::ContextSpecific, true, 2);
const USER_INFORMATION: Tag = Tag::new(Class::ContextSpecific, true, 30);
const AUTH_CHARSTRING: Tag = Tag::new(Class::ContextSpecific, false, 0);
const AUTH_BITSTRING: Tag = Tag::new(Class::ContextSpecific, false, 1);
const AUTH_EXTERNAL: Tag = Tag::new(Class::ContextSpecific, true, 2);
const AUTH_OTHER: Tag = Tag::new(Class::ContextSpecific, true, 3);
const IMPLEMENTATION_INFORMATION: Tag = Tag::new(Class::ContextSpecific, false, 29);

/// X.227 application-process title choice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedApplicationProcessTitle<'a> {
    /// Form 1: an X.501 Directory Name.
    Form1(BorrowedDirectoryName<'a>),
    /// Form 2: an OBJECT IDENTIFIER.
    Form2(ObjectIdentifierRef<'a>),
}

/// X.227 application-entity qualifier choice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedApplicationEntityQualifier<'a> {
    /// Form 1: an X.501 Relative Distinguished Name.
    Form1(BorrowedRelativeDistinguishedName<'a>),
    /// Form 2: an INTEGER.
    Form2(i64),
}

/// Application entity identity defined by X.227.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BorrowedApplicationEntityIdentity<'a> {
    /// Optional form-1 or form-2 application-process title.
    pub ap_title: Option<BorrowedApplicationProcessTitle<'a>>,
    /// Optional form-1 or form-2 application-entity qualifier.
    pub ae_qualifier: Option<BorrowedApplicationEntityQualifier<'a>>,
    /// Optional application-process invocation identifier.
    pub ap_invocation_identifier: Option<i64>,
    /// Optional application-entity invocation identifier.
    pub ae_invocation_identifier: Option<i64>,
}

/// X.227 authentication-value choice supplied by an encoder.
/// Debug identifies only the alternative; authentication octets and their length are redacted.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BorrowedAuthenticationValue<'a> {
    /// GraphicString value kept as wire octets.
    Charstring(&'a [u8]),
    /// BIT STRING value.
    Bitstring(BitString<'a>),
    /// EXTERNAL value encoded with the implicit authentication tag.
    External(BorrowedExternal<'a>),
    /// Mechanism-qualified open ASN.1 value represented as one complete TLV.
    Other {
        /// Mechanism name repeated inside the `other` alternative.
        mechanism: ObjectIdentifierRef<'a>,
        /// Complete TLV of the mechanism-specific value.
        value: &'a [u8],
    },
}
impl fmt::Debug for BorrowedAuthenticationValue<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedAuthentication<'a> {
    /// Authentication mechanism OBJECT IDENTIFIER.
    pub mechanism: ObjectIdentifierRef<'a>,
    /// Selected authentication value.
    pub value: BorrowedAuthenticationValue<'a>,
}

/// AARQ kernel fields used to request an association.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedAssociateRequest<'a> {
    /// Requested application context.
    pub application_context: ObjectIdentifierRef<'a>,
    /// Optional called application entity identity (form 1 or 2).
    pub called: Option<BorrowedApplicationEntityIdentity<'a>>,
    /// Optional calling application entity identity (form 1 or 2).
    pub calling: Option<BorrowedApplicationEntityIdentity<'a>>,
    /// Optional authentication exchange.
    pub authentication: Option<BorrowedAuthentication<'a>>,
    /// Alternative application contexts offered for negotiation.
    pub application_context_names: BorrowedContextNames<'a>,
    /// Optional implementation information kept as GraphicString wire octets.
    pub implementation_information: Option<&'a [u8]>,
    /// Optional upper-layer initialization data.
    pub user_information: BorrowedExternals<'a>,
}

/// Decoded AARQ kernel fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedBorrowedAssociateRequest<'a> {
    /// Requested application context.
    pub application_context: ObjectIdentifierRef<'a>,
    /// Called application entity identity (form 1 or 2).
    pub called: BorrowedApplicationEntityIdentity<'a>,
    /// Calling application entity identity (form 1 or 2).
    pub calling: BorrowedApplicationEntityIdentity<'a>,
    /// Optional authentication exchange.
    pub authentication: Option<BorrowedAuthentication<'a>>,
    /// Alternative application contexts offered for negotiation.
    pub application_context_names: BorrowedContextNames<'a>,
    /// Optional implementation information kept as GraphicString wire octets.
    pub implementation_information: Option<&'a [u8]>,
    /// Upper-layer initialization data.
    pub user_information: BorrowedExternals<'a>,
}

/// AARE kernel fields used to answer an association request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedAssociateResponse<'a> {
    /// Selected application context.
    pub application_context: ObjectIdentifierRef<'a>,
    /// Acceptance or rejection result.
    pub result: AssociateResult,
    /// Result source and reason.
    pub diagnostic: AssociateDiagnostic,
    /// Optional responding application entity identity (form 1 or 2).
    pub responding: Option<BorrowedApplicationEntityIdentity<'a>>,
    /// Optional authentication response.
    pub authentication: Option<BorrowedAuthentication<'a>>,
    /// Alternative application contexts returned during negotiation.
    pub application_context_names: BorrowedContextNames<'a>,
    /// Optional implementation information kept as GraphicString wire octets.
    pub implementation_information: Option<&'a [u8]>,
    /// Optional upper-layer response data.
    pub user_information: BorrowedExternals<'a>,
}

/// Decoded AARE kernel fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedBorrowedAssociateResponse<'a> {
    /// Selected application context.
    pub application_context: ObjectIdentifierRef<'a>,
    /// Acceptance or rejection result.
    pub result: AssociateResult,
    /// Result source and reason.
    pub diagnostic: AssociateDiagnostic,
    /// Responding application entity identity (form 1 or 2).
    pub responding: BorrowedApplicationEntityIdentity<'a>,
    /// Optional authentication response.
    pub authentication: Option<BorrowedAuthentication<'a>>,
    /// Alternative application contexts returned during negotiation.
    pub application_context_names: BorrowedContextNames<'a>,
    /// Optional implementation information kept as GraphicString wire octets.
    pub implementation_information: Option<&'a [u8]>,
    /// Upper-layer response data.
    pub user_information: BorrowedExternals<'a>,
}

#[derive(Clone, Copy)]
enum NamesSource<'a> {
    Slice(&'a [ObjectIdentifierRef<'a>]),
    Wire(&'a [u8], usize),
    #[cfg(feature = "alloc")]
    Owned(&'a [openiec61850_ber::ObjectIdentifier]),
}
/// Ordered OIDs backed by caller storage or fully validated wire bytes.
/// Duplicate names and present-empty lists retain the existing profile behavior.
#[derive(Clone, Copy)]
pub struct BorrowedContextNames<'a> {
    source: NamesSource<'a>,
}
impl<'a> BorrowedContextNames<'a> {
    /// Reference caller-provided validated OIDs.
    pub const fn from_slice(names: &'a [ObjectIdentifierRef<'a>]) -> Self {
        Self {
            source: NamesSource::Slice(names),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(names: &'a [openiec61850_ber::ObjectIdentifier]) -> Self {
        Self {
            source: NamesSource::Owned(names),
        }
    }
    /// Validate the entire list before publishing a view.
    /// # Errors
    /// Malformed BER/OID, unexpected tag or count limit.
    pub fn new(contents: &'a [u8], maximum: usize) -> Result<Self, AcseError> {
        let mut input = contents;
        let mut count = 0;
        while !input.is_empty() {
            if count >= maximum {
                return Err(AcseError::ResourceLimitExceeded {
                    resource: "application-context name count",
                    limit: maximum,
                });
            }
            let (name, remainder) = decode_tlv(input)?;
            ObjectIdentifierRef::from_ber_contents(expect_tag(name, OBJECT_IDENTIFIER)?.value)?;
            count += 1;
            input = remainder;
        }
        Ok(Self {
            source: NamesSource::Wire(contents, count),
        })
    }
    /// Number of names.
    pub const fn len(self) -> usize {
        match self.source {
            NamesSource::Slice(values) => values.len(),
            NamesSource::Wire(_, count) => count,
            #[cfg(feature = "alloc")]
            NamesSource::Owned(values) => values.len(),
        }
    }
    /// Whether the list is empty.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Iterate in caller/wire order.
    pub fn iter(self) -> BorrowedContextNamesIter<'a> {
        BorrowedContextNamesIter {
            names: self,
            offset: 0,
            remaining: self.len(),
        }
    }
    /// Materialize validated OIDs using the optional allocator.
    #[cfg(feature = "alloc")]
    pub fn to_owned(self) -> alloc::vec::Vec<openiec61850_ber::ObjectIdentifier> {
        self.iter().map(ObjectIdentifierRef::to_owned).collect()
    }
}
impl Default for BorrowedContextNames<'_> {
    fn default() -> Self {
        Self::from_slice(&[])
    }
}
impl fmt::Debug for BorrowedContextNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedContextNames")
            .field("len", &self.len())
            .finish()
    }
}
impl PartialEq for BorrowedContextNames<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedContextNames<'_> {}
/// Clonable exact-size iterator over validated context OIDs.
#[derive(Clone)]
pub struct BorrowedContextNamesIter<'a> {
    names: BorrowedContextNames<'a>,
    offset: usize,
    remaining: usize,
}
impl<'a> Iterator for BorrowedContextNamesIter<'a> {
    type Item = ObjectIdentifierRef<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.names.source {
            NamesSource::Slice(values) => values[self.offset],
            NamesSource::Wire(bytes, _) => {
                let (tlv, rest) = decode_tlv(&bytes[self.offset..]).ok()?;
                let value = ObjectIdentifierRef::from_ber_contents(tlv.value).ok()?;
                self.offset = bytes.len() - rest.len();
                self.remaining -= 1;
                return Some(value);
            }
            #[cfg(feature = "alloc")]
            NamesSource::Owned(values) => values[self.offset].as_borrowed(),
        };
        self.offset += 1;
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedContextNamesIter<'_> {}
impl FusedIterator for BorrowedContextNamesIter<'_> {}
impl From<DirectorySliceError> for AcseSliceError {
    fn from(error: DirectorySliceError) -> Self {
        match error {
            DirectorySliceError::Invalid(error) => Self::Invalid(AcseError::Directory(error)),
            DirectorySliceError::Output(error) => Self::Output(error),
        }
    }
}
fn expect_tag(tlv: Tlv<'_>, expected: Tag) -> Result<Tlv<'_>, AcseError> {
    if tlv.tag == expected {
        Ok(tlv)
    } else {
        Err(AcseError::UnexpectedTag {
            expected,
            actual: tlv.tag,
        })
    }
}
fn context_tag(constructed: bool, number: u32) -> Tag {
    Tag::new(Class::ContextSpecific, constructed, number)
}
fn decode_explicit_oid(tlv: Tlv<'_>, tag: Tag) -> Result<ObjectIdentifierRef<'_>, AcseError> {
    let tlv = expect_tag(tlv, tag)?;
    let (oid, remainder) = decode_tlv(tlv.value)?;
    let oid = expect_tag(oid, OBJECT_IDENTIFIER)?;
    if !remainder.is_empty() {
        return Err(AcseError::MissingField("end of explicit OID"));
    }
    Ok(ObjectIdentifierRef::from_ber_contents(oid.value)?)
}
fn validate_identity_forms(
    identity: &BorrowedApplicationEntityIdentity<'_>,
) -> Result<(), AcseError> {
    match (&identity.ap_title, &identity.ae_qualifier) {
        (
            Some(BorrowedApplicationProcessTitle::Form1(_)),
            Some(BorrowedApplicationEntityQualifier::Form2(_)),
        )
        | (
            Some(BorrowedApplicationProcessTitle::Form2(_)),
            Some(BorrowedApplicationEntityQualifier::Form1(_)),
        ) => Err(AcseError::IdentityFormMismatch),
        _ => Ok(()),
    }
}
fn is_identity_tag(tag: Tag, first_tag: u32) -> bool {
    (first_tag..=first_tag + 3).any(|number| tag == context_tag(true, number))
}
fn decode_identity_field<'a>(
    field: Tlv<'a>,
    identity: &mut BorrowedApplicationEntityIdentity<'a>,
    first_tag: u32,
    limits: DirectoryLimits,
) -> Result<(), AcseError> {
    let offset = field.tag.number - first_tag;
    match offset {
        0 => {
            if identity.ap_title.is_some() {
                return Err(AcseError::DuplicateField("AP title"));
            }
            let (choice, _) = decode_tlv(field.value)?;
            identity.ap_title = Some(match choice.tag {
                tag if tag == Tag::new(Class::Universal, true, 16) => {
                    BorrowedApplicationProcessTitle::Form1(crate::directory::decode_name_borrowed(
                        field.value,
                        limits,
                    )?)
                }
                OBJECT_IDENTIFIER => {
                    BorrowedApplicationProcessTitle::Form2(decode_explicit_oid(field, field.tag)?)
                }
                actual => {
                    return Err(AcseError::UnexpectedTag {
                        expected: OBJECT_IDENTIFIER,
                        actual,
                    });
                }
            });
        }
        1 => {
            if identity.ae_qualifier.is_some() {
                return Err(AcseError::DuplicateField("AE qualifier"));
            }
            let (choice, _) = decode_tlv(field.value)?;
            identity.ae_qualifier = Some(match choice.tag {
                tag if tag == Tag::new(Class::Universal, true, 17) => {
                    BorrowedApplicationEntityQualifier::Form1(
                        crate::directory::decode_relative_distinguished_name_borrowed(
                            field.value,
                            limits,
                        )?,
                    )
                }
                INTEGER => BorrowedApplicationEntityQualifier::Form2(decode_explicit_integer(
                    field, field.tag,
                )?),
                actual => {
                    return Err(AcseError::UnexpectedTag {
                        expected: INTEGER,
                        actual,
                    });
                }
            });
        }
        2 => {
            if identity.ap_invocation_identifier.is_some() {
                return Err(AcseError::DuplicateField("AP invocation identifier"));
            }
            identity.ap_invocation_identifier = Some(decode_explicit_integer(field, field.tag)?);
        }
        3 => {
            if identity.ae_invocation_identifier.is_some() {
                return Err(AcseError::DuplicateField("AE invocation identifier"));
            }
            identity.ae_invocation_identifier = Some(decode_explicit_integer(field, field.tag)?);
        }
        _ => return Err(AcseError::MissingField("identity field tag")),
    }
    Ok(())
}
fn decode_authentication_value(
    tlv: Tlv<'_>,
    tag_number: u32,
) -> Result<BorrowedAuthenticationValue<'_>, AcseError> {
    let tlv = expect_tag(tlv, context_tag(true, tag_number))?;
    let (value, remainder) = decode_tlv(tlv.value)?;
    if !remainder.is_empty() {
        return Err(AcseError::MissingField("end of authentication value"));
    }
    match value.tag {
        AUTH_CHARSTRING => Ok(BorrowedAuthenticationValue::Charstring(value.value)),
        AUTH_BITSTRING => Ok(BorrowedAuthenticationValue::Bitstring(decode_bit_string(
            value.value,
        )?)),
        AUTH_EXTERNAL => Ok(BorrowedAuthenticationValue::External(
            crate::borrowed::decode_external_contents(value.value)?,
        )),
        AUTH_OTHER => {
            let (mechanism, open_value) = decode_tlv(value.value)?;
            let mechanism = expect_tag(mechanism, OBJECT_IDENTIFIER)?;
            let mechanism = ObjectIdentifierRef::from_ber_contents(mechanism.value)?;
            let (open_tlv, open_remainder) = decode_tlv(open_value)?;
            if !open_remainder.is_empty() {
                return Err(AcseError::MissingField("single other authentication value"));
            }
            Ok(BorrowedAuthenticationValue::Other {
                mechanism,
                value: &open_value[..open_tlv.encoded_len],
            })
        }
        actual => Err(AcseError::UnexpectedTag {
            expected: AUTH_CHARSTRING,
            actual,
        }),
    }
}
fn after_protocol_version(fields: &[u8]) -> Result<&[u8], AcseError> {
    if fields.first() != Some(&0x80) {
        return Ok(fields);
    }
    let (field, rest) = decode_tlv(fields)?;
    let bits = decode_bit_string(field.value)?;
    match bits.bytes.split_first() {
        Some((&0x80, tail)) if tail.iter().all(|&byte| byte == 0) => Ok(rest),
        _ => Err(AcseError::UnsupportedProtocolVersion),
    }
}

fn decode_requirements(value: &[u8]) -> Result<(bool, bool), AcseError> {
    let bits = decode_bit_string(value)?;
    if bits.bytes.len() != 1 || bits.bytes[0] & 0x3f != 0 {
        return Err(AcseError::IncompleteAuthentication);
    }
    Ok((bits.bytes[0] & 0x80 != 0, bits.bytes[0] & 0x40 != 0))
}
fn finish_authentication<'a>(
    requirements_present: bool,
    mechanism: Option<ObjectIdentifierRef<'a>>,
    value: Option<BorrowedAuthenticationValue<'a>>,
) -> Result<Option<BorrowedAuthentication<'a>>, AcseError> {
    match (requirements_present, mechanism, value) {
        (false, None, None) => Ok(None),
        (true, Some(mechanism), Some(value)) => {
            if let BorrowedAuthenticationValue::Other {
                mechanism: other, ..
            } = &value
                && *other != mechanism
            {
                return Err(AcseError::AuthenticationMechanismMismatch);
            }
            Ok(Some(BorrowedAuthentication { mechanism, value }))
        }
        _ => Err(AcseError::IncompleteAuthentication),
    }
}
fn validate_diagnostic(value: AssociateDiagnostic) -> Result<(), AcseError> {
    match value {
        AssociateDiagnostic::User(value) if (0..=14).contains(&value) => Ok(()),
        AssociateDiagnostic::Provider(value) if (0..=2).contains(&value) => Ok(()),
        AssociateDiagnostic::User(value) | AssociateDiagnostic::Provider(value) => {
            Err(AcseError::InvalidDiagnostic(value))
        }
    }
}
fn decode_explicit_integer(tlv: Tlv<'_>, tag: Tag) -> Result<i64, AcseError> {
    let tlv = expect_tag(tlv, tag)?;
    let (integer, remainder) = decode_tlv(tlv.value)?;
    let integer = expect_tag(integer, INTEGER)?;
    if !remainder.is_empty() {
        return Err(AcseError::MissingField("end of explicit INTEGER"));
    }
    Ok(decode_i64(integer.value)?)
}
fn decode_diagnostic(tlv: Tlv<'_>) -> Result<AssociateDiagnostic, AcseError> {
    let tlv = expect_tag(tlv, DIAGNOSTIC)?;
    let (source, remainder) = decode_tlv(tlv.value)?;
    if !remainder.is_empty() {
        return Err(AcseError::MissingField("end of diagnostic"));
    }
    let diagnostic = match source.tag {
        USER_DIAGNOSTIC => {
            AssociateDiagnostic::User(decode_explicit_integer(source, USER_DIAGNOSTIC)?)
        }
        PROVIDER_DIAGNOSTIC => {
            AssociateDiagnostic::Provider(decode_explicit_integer(source, PROVIDER_DIAGNOSTIC)?)
        }
        _ => {
            return Err(AcseError::UnexpectedTag {
                expected: USER_DIAGNOSTIC,
                actual: source.tag,
            });
        }
    };
    validate_diagnostic(diagnostic)?;
    Ok(diagnostic)
}
/// Decode a complete association APDU with explicit limits.
/// # Errors
/// Malformed BER, duplicate/incomplete fields, mismatches or quotas.
#[allow(
    clippy::too_many_lines,
    reason = "retain ordered X.227 atomic field dispatch"
)]
pub fn decode_associate_request_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedBorrowedAssociateRequest<'_>, AcseError> {
    if input.len() > limits.max_apdu_size {
        return Err(AcseError::ResourceLimitExceeded {
            resource: "APDU size",
            limit: limits.max_apdu_size,
        });
    }
    let (aarq, remainder) = decode_tlv(input)?;
    let aarq = expect_tag(aarq, AARQ)?;
    if !remainder.is_empty() {
        return Err(AcseError::MissingField("single AARQ"));
    }
    let mut context = None;
    let mut called = BorrowedApplicationEntityIdentity::default();
    let mut calling = BorrowedApplicationEntityIdentity::default();
    let mut requirements_present = false;
    let mut authentication_requirements = false;
    let mut context_negotiation_requirements = false;
    let mut mechanism = None;
    let mut authentication_value = None;
    let mut application_context_names = None;
    let mut implementation_information = None;
    let mut user_information = BorrowedExternals::from_slice(&[]);
    let mut seen_user_information = false;
    let mut fields = after_protocol_version(aarq.value)?;
    while !fields.is_empty() {
        let (field, remainder) = decode_tlv(fields)?;
        if is_identity_tag(field.tag, 2) {
            decode_identity_field(field, &mut called, 2, limits.directory)?;
            fields = remainder;
            continue;
        }
        if is_identity_tag(field.tag, 6) {
            decode_identity_field(field, &mut calling, 6, limits.directory)?;
            fields = remainder;
            continue;
        }
        match field.tag {
            APPLICATION_CONTEXT => {
                if context.is_some() {
                    return Err(AcseError::DuplicateField("application context"));
                }
                context = Some(decode_explicit_oid(field, APPLICATION_CONTEXT)?);
            }
            tag if tag == context_tag(false, 10) => {
                if requirements_present {
                    return Err(AcseError::DuplicateField("sender ACSE requirements"));
                }
                (
                    authentication_requirements,
                    context_negotiation_requirements,
                ) = decode_requirements(field.value)?;
                requirements_present = true;
            }
            tag if tag == context_tag(false, 11) => {
                if mechanism.is_some() {
                    return Err(AcseError::DuplicateField("mechanism name"));
                }
                mechanism = Some(ObjectIdentifierRef::from_ber_contents(field.value)?);
            }
            tag if tag == context_tag(true, 12) => {
                if authentication_value.is_some() {
                    return Err(AcseError::DuplicateField("authentication value"));
                }
                authentication_value = Some(decode_authentication_value(field, 12)?);
            }
            tag if tag == context_tag(true, 13) => {
                if application_context_names.is_some() {
                    return Err(AcseError::DuplicateField("application-context name list"));
                }
                application_context_names = Some(BorrowedContextNames::new(
                    field.value,
                    limits.max_application_context_names,
                )?);
            }
            IMPLEMENTATION_INFORMATION => {
                if implementation_information.is_some() {
                    return Err(AcseError::DuplicateField("implementation information"));
                }
                implementation_information = Some(field.value);
            }
            USER_INFORMATION => {
                if seen_user_information {
                    return Err(AcseError::DuplicateField("user information"));
                }
                user_information = BorrowedExternals::new(field.value, limits)?;
                seen_user_information = true;
            }
            _ => {
                return Err(AcseError::UnexpectedTag {
                    expected: APPLICATION_CONTEXT,
                    actual: field.tag,
                });
            }
        }
        fields = remainder;
    }
    validate_identity_forms(&called)?;
    validate_identity_forms(&calling)?;
    if context_negotiation_requirements != application_context_names.is_some() {
        return Err(AcseError::MissingField(
            "application-context negotiation fields",
        ));
    }
    Ok(DecodedBorrowedAssociateRequest {
        application_context: context.ok_or(AcseError::MissingField("application context"))?,
        called,
        calling,
        authentication: finish_authentication(
            authentication_requirements,
            mechanism,
            authentication_value,
        )?,
        application_context_names: application_context_names.unwrap_or_default(),
        implementation_information,
        user_information,
    })
}
/// Decode a complete association APDU with explicit limits.
/// # Errors
/// Malformed BER, duplicate/incomplete fields, mismatches or quotas.
#[allow(
    clippy::too_many_lines,
    reason = "retain ordered X.227 atomic field dispatch"
)]
pub fn decode_associate_response_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<DecodedBorrowedAssociateResponse<'_>, AcseError> {
    if input.len() > limits.max_apdu_size {
        return Err(AcseError::ResourceLimitExceeded {
            resource: "APDU size",
            limit: limits.max_apdu_size,
        });
    }
    let (aare, remainder) = decode_tlv(input)?;
    let aare = expect_tag(aare, AARE)?;
    if !remainder.is_empty() {
        return Err(AcseError::MissingField("single AARE"));
    }
    let mut context = None;
    let mut result = None;
    let mut diagnostic = None;
    let mut responding = BorrowedApplicationEntityIdentity::default();
    let mut requirements_present = false;
    let mut authentication_requirements = false;
    let mut context_negotiation_requirements = false;
    let mut mechanism = None;
    let mut authentication_value = None;
    let mut application_context_names = None;
    let mut implementation_information = None;
    let mut user_information = BorrowedExternals::from_slice(&[]);
    let mut seen_user_information = false;
    let mut fields = after_protocol_version(aare.value)?;
    while !fields.is_empty() {
        let (field, remainder) = decode_tlv(fields)?;
        if is_identity_tag(field.tag, 4) {
            decode_identity_field(field, &mut responding, 4, limits.directory)?;
            fields = remainder;
            continue;
        }
        match field.tag {
            APPLICATION_CONTEXT => {
                if context.is_some() {
                    return Err(AcseError::DuplicateField("application context"));
                }
                context = Some(decode_explicit_oid(field, APPLICATION_CONTEXT)?);
            }
            RESULT => {
                if result.is_some() {
                    return Err(AcseError::DuplicateField("result"));
                }
                result = Some(AssociateResult::try_from(decode_explicit_integer(
                    field, RESULT,
                )?)?);
            }
            DIAGNOSTIC => {
                if diagnostic.is_some() {
                    return Err(AcseError::DuplicateField("diagnostic"));
                }
                diagnostic = Some(decode_diagnostic(field)?);
            }
            tag if tag == context_tag(false, 8) => {
                if requirements_present {
                    return Err(AcseError::DuplicateField("responder ACSE requirements"));
                }
                (
                    authentication_requirements,
                    context_negotiation_requirements,
                ) = decode_requirements(field.value)?;
                requirements_present = true;
            }
            tag if tag == context_tag(false, 9) => {
                if mechanism.is_some() {
                    return Err(AcseError::DuplicateField("mechanism name"));
                }
                mechanism = Some(ObjectIdentifierRef::from_ber_contents(field.value)?);
            }
            tag if tag == context_tag(true, 10) => {
                if authentication_value.is_some() {
                    return Err(AcseError::DuplicateField("authentication value"));
                }
                authentication_value = Some(decode_authentication_value(field, 10)?);
            }
            tag if tag == context_tag(true, 11) => {
                if application_context_names.is_some() {
                    return Err(AcseError::DuplicateField("application-context name list"));
                }
                application_context_names = Some(BorrowedContextNames::new(
                    field.value,
                    limits.max_application_context_names,
                )?);
            }
            IMPLEMENTATION_INFORMATION => {
                if implementation_information.is_some() {
                    return Err(AcseError::DuplicateField("implementation information"));
                }
                implementation_information = Some(field.value);
            }
            USER_INFORMATION => {
                if seen_user_information {
                    return Err(AcseError::DuplicateField("user information"));
                }
                user_information = BorrowedExternals::new(field.value, limits)?;
                seen_user_information = true;
            }
            _ => {
                return Err(AcseError::UnexpectedTag {
                    expected: APPLICATION_CONTEXT,
                    actual: field.tag,
                });
            }
        }
        fields = remainder;
    }
    validate_identity_forms(&responding)?;
    if context_negotiation_requirements != application_context_names.is_some() {
        return Err(AcseError::MissingField(
            "application-context negotiation fields",
        ));
    }
    Ok(DecodedBorrowedAssociateResponse {
        application_context: context.ok_or(AcseError::MissingField("application context"))?,
        result: result.ok_or(AcseError::MissingField("result"))?,
        diagnostic: diagnostic.ok_or(AcseError::MissingField("diagnostic"))?,
        responding,
        authentication: finish_authentication(
            authentication_requirements,
            mechanism,
            authentication_value,
        )?,
        application_context_names: application_context_names.unwrap_or_default(),
        implementation_information,
        user_information,
    })
}

/// Write one explicit field after sizing its complete nested TLVs.
fn explicit(
    tag: Tag,
    writer: &mut Writer<'_>,
    fields: impl Fn(&mut Writer<'_>) -> Result<(), AcseSliceError>,
) -> Result<(), AcseSliceError> {
    let length = measured(&fields)?;
    writer.header(tag, length)?;
    fields(writer)
}
fn encode_identity(
    identity: BorrowedApplicationEntityIdentity<'_>,
    first: u32,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    validate_identity_forms(&identity)?;
    if let Some(title) = identity.ap_title {
        explicit(context_tag(true, first), writer, |writer| {
            match title {
                BorrowedApplicationProcessTitle::Form1(name) => {
                    crate::directory::borrowed::encode_name_value(
                        name,
                        DirectoryLimits::default(),
                        writer,
                    )?;
                }
                BorrowedApplicationProcessTitle::Form2(oid) => {
                    writer.oid(OBJECT_IDENTIFIER, oid)?;
                }
            }
            Ok(())
        })?;
    }
    if let Some(qualifier) = identity.ae_qualifier {
        explicit(context_tag(true, first + 1), writer, |writer| {
            match qualifier {
                BorrowedApplicationEntityQualifier::Form1(rdn) => {
                    crate::directory::borrowed::rdn_length(rdn, DirectoryLimits::default())?;
                    crate::directory::borrowed::encode_rdn(
                        rdn,
                        DirectoryLimits::default(),
                        writer,
                    )?;
                }
                BorrowedApplicationEntityQualifier::Form2(value) => {
                    writer.integer(INTEGER, value)?;
                }
            }
            Ok(())
        })?;
    }
    for (offset, value) in [
        (2, identity.ap_invocation_identifier),
        (3, identity.ae_invocation_identifier),
    ] {
        if let Some(value) = value {
            explicit(context_tag(true, first + offset), writer, |writer| {
                Ok(writer.integer(INTEGER, value)?)
            })?;
        }
    }
    Ok(())
}
fn encode_authentication_choice(
    authentication: BorrowedAuthentication<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    match authentication.value {
        BorrowedAuthenticationValue::Charstring(bytes) => {
            writer.header(AUTH_CHARSTRING, bytes.len())?;
            writer.raw(bytes)?;
        }
        BorrowedAuthenticationValue::Bitstring(bits) => {
            decode_bit_string_parts(bits.unused_bits, bits.bytes).map_err(|_| {
                AcseError::BerEncode(openiec61850_ber::EncodeError::InvalidBitString)
            })?;
            let length = bits
                .bytes
                .len()
                .checked_add(1)
                .ok_or(openiec61850_ber::SliceEncodeError::SizeOverflow)?;
            writer.header(AUTH_BITSTRING, length)?;
            writer.raw(&[bits.unused_bits])?;
            writer.raw(bits.bytes)?;
        }
        BorrowedAuthenticationValue::External(value) => {
            explicit(AUTH_EXTERNAL, writer, |writer| {
                crate::borrowed::encode_external_contents(value, writer)
            })?;
        }
        BorrowedAuthenticationValue::Other { mechanism, value } => {
            if authentication.mechanism != mechanism {
                return Err(AcseError::AuthenticationMechanismMismatch.into());
            }
            let (_, remainder) = decode_tlv(value).map_err(AcseError::from)?;
            if !remainder.is_empty() {
                return Err(AcseError::MissingField("single other authentication value").into());
            }
            explicit(AUTH_OTHER, writer, |writer| {
                writer.oid(OBJECT_IDENTIFIER, mechanism)?;
                writer.raw(value)?;
                Ok(())
            })?;
        }
    }
    Ok(())
}
fn encode_options(
    authentication: Option<BorrowedAuthentication<'_>>,
    names: BorrowedContextNames<'_>,
    implementation: Option<&[u8]>,
    information: BorrowedExternals<'_>,
    requirements_tag: u32,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    let auth = authentication.is_some();
    let contexts = !names.is_empty();
    if auth || contexts {
        let bytes = match (auth, contexts) {
            (true, false) => [7, 0x80],
            (false, true) => [6, 0x40],
            _ => [6, 0xc0],
        };
        writer.header(context_tag(false, requirements_tag), 2)?;
        writer.raw(&bytes)?;
    }
    if let Some(authentication) = authentication {
        writer.oid(
            context_tag(false, requirements_tag + 1),
            authentication.mechanism,
        )?;
        explicit(context_tag(true, requirements_tag + 2), writer, |writer| {
            encode_authentication_choice(authentication, writer)
        })?;
    }
    if contexts {
        explicit(context_tag(true, requirements_tag + 3), writer, |writer| {
            for oid in names.iter() {
                writer.oid(OBJECT_IDENTIFIER, oid)?;
            }
            Ok(())
        })?;
    }
    if let Some(bytes) = implementation {
        writer.header(IMPLEMENTATION_INFORMATION, bytes.len())?;
        writer.raw(bytes)?;
    }
    crate::borrowed::encode_information(information, writer)
}
pub(crate) fn encode_request(
    request: &BorrowedAssociateRequest<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    explicit(AARQ, writer, |writer| {
        explicit(APPLICATION_CONTEXT, writer, |writer| {
            Ok(writer.oid(OBJECT_IDENTIFIER, request.application_context)?)
        })?;
        if let Some(identity) = request.called {
            encode_identity(identity, 2, writer)?;
        }
        if let Some(identity) = request.calling {
            encode_identity(identity, 6, writer)?;
        }
        encode_options(
            request.authentication,
            request.application_context_names,
            request.implementation_information,
            request.user_information,
            10,
            writer,
        )
    })
}
pub(crate) fn encode_response(
    response: &BorrowedAssociateResponse<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    validate_diagnostic(response.diagnostic)?;
    explicit(AARE, writer, |writer| {
        explicit(APPLICATION_CONTEXT, writer, |writer| {
            Ok(writer.oid(OBJECT_IDENTIFIER, response.application_context)?)
        })?;
        explicit(RESULT, writer, |writer| {
            Ok(writer.integer(INTEGER, response.result as i64)?)
        })?;
        let (tag, value) = match response.diagnostic {
            AssociateDiagnostic::User(value) => (USER_DIAGNOSTIC, value),
            AssociateDiagnostic::Provider(value) => (PROVIDER_DIAGNOSTIC, value),
        };
        explicit(DIAGNOSTIC, writer, |writer| {
            explicit(tag, writer, |writer| Ok(writer.integer(INTEGER, value)?))
        })?;
        if let Some(identity) = response.responding {
            encode_identity(identity, 4, writer)?;
        }
        encode_options(
            response.authentication,
            response.application_context_names,
            response.implementation_information,
            response.user_information,
            8,
            writer,
        )
    })
}
/// Encode the existing complete AARQ profile into caller storage.
/// ~~~
/// use openiec61850_acse::*;
/// use openiec61850_ber::ObjectIdentifierRef;
/// let request = BorrowedAssociateRequest {
///     application_context: ObjectIdentifierRef::from_arcs(&[1,2,3])?,
///     called: None, calling: None, authentication: None,
///     application_context_names: BorrowedContextNames::default(),
///     implementation_information: None,
///     user_information: BorrowedExternals::from_slice(&[]),
/// };
/// let mut output = [0xa5; 32];
/// let count = encode_associate_request_into(&request, &mut output)?;
/// let decoded = decode_associate_request_borrowed(&output[..count], DecodeLimits::default())?;
/// assert_eq!(decoded.application_context, request.application_context);
/// assert_eq!(&output[count..], &[0xa5; 24]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ~~~
/// Semantic validation and exact capacity checks precede all writes.
/// # Errors
/// Invalid identity/authentication/directory value, encoded size overflow or capacity.
pub fn encode_associate_request_into(
    request: &BorrowedAssociateRequest<'_>,
    output: &mut [u8],
) -> Result<usize, AcseSliceError> {
    encode_into(output, |writer| encode_request(request, writer))
}
/// Encode the existing complete AARE profile into caller storage.
/// Errors preserve the entire output; success preserves trailing capacity.
/// # Errors
/// Invalid diagnostic/identity/authentication, encoded size overflow or capacity.
pub fn encode_associate_response_into(
    response: &BorrowedAssociateResponse<'_>,
    output: &mut [u8],
) -> Result<usize, AcseSliceError> {
    encode_into(output, |writer| encode_response(response, writer))
}

#[cfg(feature = "alloc")]
mod owned;
