//! Core EXTERNAL and association lifecycle codecs sharing owned wire behavior.
use crate::writer::{Writer, encode_into, measured};
use crate::{
    AbortDiagnostic, AbortSource, AcseError, DecodeLimits, ReleaseRequestReason,
    ReleaseResponseReason,
};
use core::{error::Error, fmt};
use openiec61850_ber::{
    Class, ObjectIdentifierRef, SliceEncodeError, Tag, Tlv, decode_i64, decode_tlv,
};
const INTEGER: Tag = Tag::new(Class::Universal, false, 2);
const OID: Tag = Tag::new(Class::Universal, false, 6);
const EXTERNAL: Tag = Tag::new(Class::Universal, true, 8);
const SINGLE: Tag = Tag::new(Class::ContextSpecific, true, 0);
const INFORMATION: Tag = Tag::new(Class::ContextSpecific, true, 30);
const REASON: Tag = Tag::new(Class::ContextSpecific, false, 0);
const DIAGNOSTIC: Tag = Tag::new(Class::ContextSpecific, false, 1);
const RLRQ: Tag = Tag::new(Class::Application, true, 2);
const RLRE: Tag = Tag::new(Class::Application, true, 3);
const ABRT: Tag = Tag::new(Class::Application, true, 4);
/// ACSE validation or exact caller-output capacity/size error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcseSliceError {
    /// Original ACSE wire/semantic/quota error.
    Invalid(AcseError),
    /// Exact required capacity or encoded-size overflow.
    Output(SliceEncodeError),
}
impl fmt::Display for AcseSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::Output(error) => error.fmt(f),
        }
    }
}
impl Error for AcseSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::Output(error) => Some(error),
        }
    }
}
impl From<AcseError> for AcseSliceError {
    fn from(error: AcseError) -> Self {
        Self::Invalid(error)
    }
}
impl From<SliceEncodeError> for AcseSliceError {
    fn from(error: SliceEncodeError) -> Self {
        Self::Output(error)
    }
}
impl From<AcseSliceError> for AcseError {
    fn from(error: AcseSliceError) -> Self {
        match error {
            AcseSliceError::Invalid(error) => error,
            AcseSliceError::Output(error) => Self::BerSlice(error),
        }
    }
}
fn tag(tlv: Tlv<'_>, expected: Tag) -> Result<Tlv<'_>, AcseError> {
    if tlv.tag == expected {
        Ok(tlv)
    } else {
        Err(AcseError::UnexpectedTag {
            expected,
            actual: tlv.tag,
        })
    }
}
fn apdu_limit(input: &[u8], limits: DecodeLimits) -> Result<(), AcseError> {
    if input.len() > limits.max_apdu_size {
        Err(AcseError::ResourceLimitExceeded {
            resource: "APDU size",
            limit: limits.max_apdu_size,
        })
    } else {
        Ok(())
    }
}
/// Existing single-ASN.1-type EXTERNAL profile, borrowing OID/payload storage.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedExternal<'a> {
    /// Optional validated syntax OID.
    pub direct_reference: Option<ObjectIdentifierRef<'a>>,
    /// Optional numeric reference (existing i64 profile).
    pub indirect_reference: Option<i64>,
    /// ASN.1 payload contents; interpretation belongs to the upper layer.
    pub single_asn1_type: &'a [u8],
}

impl core::fmt::Debug for BorrowedExternal<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedExternal")
            .field("indirect_reference", &self.indirect_reference)
            .field("encoded_len", &self.single_asn1_type.len())
            .finish_non_exhaustive()
    }
}
#[cfg(feature = "alloc")]
impl<'a> BorrowedExternal<'a> {
    #[cfg(feature = "alloc")]
    pub(crate) fn from_owned(value: &'a crate::External<'a>) -> Self {
        Self {
            direct_reference: value
                .direct_reference
                .as_ref()
                .map(openiec61850_ber::ObjectIdentifier::as_borrowed),
            indirect_reference: value.indirect_reference,
            single_asn1_type: value.single_asn1_type,
        }
    }
    #[cfg(feature = "alloc")]
    /// Materialize an OID while preserving the borrowed upper-layer payload.
    pub fn to_owned(self) -> crate::External<'a> {
        crate::External {
            direct_reference: self.direct_reference.map(ObjectIdentifierRef::to_owned),
            indirect_reference: self.indirect_reference,
            single_asn1_type: self.single_asn1_type,
        }
    }
}
#[derive(Clone, Copy)]
enum ExternalSource<'a> {
    Slice(&'a [BorrowedExternal<'a>]),
    Wire(&'a [u8], usize),
    #[cfg(feature = "alloc")]
    Owned(&'a [crate::External<'a>]),
}
/// Association information validated entirely before wire iteration is exposed.
#[derive(Clone, Copy)]
pub struct BorrowedExternals<'a> {
    source: ExternalSource<'a>,
}
impl fmt::Debug for BorrowedExternals<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedExternals")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}
impl PartialEq for BorrowedExternals<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedExternals<'_> {}
impl<'a> BorrowedExternals<'a> {
    /// Borrow descriptors. Empty lists mean omitted optional association information.
    pub const fn from_slice(values: &'a [BorrowedExternal<'a>]) -> Self {
        Self {
            source: ExternalSource::Slice(values),
        }
    }
    #[cfg(feature = "alloc")]
    pub(crate) const fn from_owned(values: &'a [crate::External<'a>]) -> Self {
        Self {
            source: ExternalSource::Owned(values),
        }
    }
    /// Validate complete non-empty USER-INFORMATION contents before publishing views.
    /// # Errors
    /// BER, EXTERNAL profile, empty list or APDU/value-count quotas.
    pub fn new(input: &'a [u8], limits: DecodeLimits) -> Result<Self, AcseError> {
        apdu_limit(input, limits)?;
        if input.is_empty() {
            return Err(AcseError::EmptyUserInformation);
        }
        let mut remaining = input;
        let mut count = 0;
        while !remaining.is_empty() {
            if count >= limits.max_user_information_values {
                return Err(AcseError::ResourceLimitExceeded {
                    resource: "user-information count",
                    limit: limits.max_user_information_values,
                });
            }
            let (value, tail) = decode_tlv(remaining)?;
            decode_external_contents(tag(value, EXTERNAL)?.value)?;
            remaining = tail;
            count += 1;
        }
        Ok(Self {
            source: ExternalSource::Wire(input, count),
        })
    }
    /// Number of values.
    pub const fn len(self) -> usize {
        match self.source {
            ExternalSource::Slice(values) => values.len(),
            ExternalSource::Wire(_, count) => count,
            #[cfg(feature = "alloc")]
            ExternalSource::Owned(values) => values.len(),
        }
    }
    /// Whether optional association information is omitted.
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }
    /// Cloneable exact-size/fused traversal.
    pub const fn iter(self) -> BorrowedExternalsIter<'a> {
        BorrowedExternalsIter {
            source: self.source,
            offset: 0,
            remaining: self.len(),
        }
    }
    #[cfg(feature = "alloc")]
    /// Materialize OIDs and the descriptor Vec while preserving borrowed payloads.
    pub fn to_owned(self) -> alloc::vec::Vec<crate::External<'a>> {
        self.iter().map(BorrowedExternal::to_owned).collect()
    }
}
/// Borrowed validated EXTERNAL traversal without partial-list errors.
#[derive(Clone)]
pub struct BorrowedExternalsIter<'a> {
    source: ExternalSource<'a>,
    offset: usize,
    remaining: usize,
}
impl fmt::Debug for BorrowedExternalsIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedExternalsIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedExternalsIter<'a> {
    type Item = BorrowedExternal<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            ExternalSource::Slice(values) => *values.get(self.offset)?,
            #[cfg(feature = "alloc")]
            ExternalSource::Owned(values) => BorrowedExternal::from_owned(values.get(self.offset)?),
            ExternalSource::Wire(bytes, _) => {
                let (value, tail) = decode_tlv(&bytes[self.offset..]).ok()?;
                self.offset = bytes.len() - tail.len();
                self.remaining -= 1;
                return decode_external_contents(value.value).ok();
            }
        };
        self.offset += 1;
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedExternalsIter<'_> {}
impl core::iter::FusedIterator for BorrowedExternalsIter<'_> {}
pub(crate) fn decode_external_contents(input: &[u8]) -> Result<BorrowedExternal<'_>, AcseError> {
    let (first, fields) = decode_tlv(input)?;
    let (direct_reference, first, fields) = if first.tag == OID {
        let oid = ObjectIdentifierRef::from_ber_contents(first.value)?;
        let (first, fields) = decode_tlv(fields)?;
        (Some(oid), first, fields)
    } else {
        (None, first, fields)
    };
    let (indirect_reference, encoding, fields) = if first.tag == INTEGER {
        let reference = decode_i64(first.value)?;
        let (encoding, fields) = decode_tlv(fields)?;
        (Some(reference), encoding, fields)
    } else {
        (None, first, fields)
    };
    let encoding = tag(encoding, SINGLE)?;
    if !fields.is_empty() {
        return Err(AcseError::MissingField("end of EXTERNAL"));
    }
    Ok(BorrowedExternal {
        direct_reference,
        indirect_reference,
        single_asn1_type: encoding.value,
    })
}
pub(crate) fn encode_external_contents(
    value: BorrowedExternal<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    if let Some(oid) = value.direct_reference {
        writer.oid(OID, oid)?;
    }
    if let Some(reference) = value.indirect_reference {
        writer.integer(INTEGER, reference)?;
    }
    writer.header(SINGLE, value.single_asn1_type.len())?;
    writer.raw(value.single_asn1_type)?;
    Ok(())
}
pub(crate) fn encode_external(
    value: BorrowedExternal<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    let length = measured(|writer| encode_external_contents(value, writer))?;
    writer.header(EXTERNAL, length)?;
    encode_external_contents(value, writer)
}
/// Encode one complete EXTERNAL with exact capacity preflight and preserved tails.
/// ```
/// use openiec61850_acse::{BorrowedExternal, encode_external_into};
/// let value = BorrowedExternal { direct_reference: None, indirect_reference: None,
///     single_asn1_type: &[0x60, 0] };
/// let mut output = [0xa5; 8];
/// let count = encode_external_into(value, &mut output)?;
/// assert_eq!(&output[..count], &[0x28, 4, 0xa0, 2, 0x60, 0]);
/// assert_eq!(&output[count..], &[0xa5; 2]);
/// # Ok::<(), openiec61850_acse::AcseSliceError>(())
/// ```
/// # Errors
/// Size overflow or complete caller-output capacity failure.
pub fn encode_external_into(
    value: BorrowedExternal<'_>,
    output: &mut [u8],
) -> Result<usize, AcseSliceError> {
    encode_into(output, |writer| encode_external(value, writer))
}
/// Decode one complete EXTERNAL with explicit APDU bound.
/// # Errors
/// BER, unsupported EXTERNAL alternatives, trailing bytes or APDU quota.
pub fn decode_external_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<BorrowedExternal<'_>, AcseError> {
    apdu_limit(input, limits)?;
    let (value, tail) = decode_tlv(input)?;
    let value = tag(value, EXTERNAL)?;
    if !tail.is_empty() {
        return Err(AcseError::MissingField("single EXTERNAL"));
    }
    decode_external_contents(value.value)
}
pub(crate) fn encode_information(
    values: BorrowedExternals<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    if values.is_empty() {
        return Ok(());
    }
    let fields = |writer: &mut Writer<'_>| {
        for value in values.iter() {
            encode_external(value, writer)?;
        }
        Ok::<_, AcseSliceError>(())
    };
    let length = measured(fields)?;
    writer.header(INFORMATION, length)?;
    fields(writer)
}
pub(crate) fn encode_release(
    tag: Tag,
    reason: Option<i64>,
    information: BorrowedExternals<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    let fields = |writer: &mut Writer<'_>| {
        if let Some(reason) = reason {
            writer.integer(REASON, reason)?;
        }
        encode_information(information, writer)
    };
    let length = measured(fields)?;
    writer.header(tag, length)?;
    fields(writer)
}
pub(crate) fn decode_release(
    input: &[u8],
    expected: Tag,
    limits: DecodeLimits,
) -> Result<(Option<i64>, BorrowedExternals<'_>), AcseError> {
    apdu_limit(input, limits)?;
    let (release, tail) = decode_tlv(input)?;
    let release = tag(release, expected)?;
    if !tail.is_empty() {
        return Err(AcseError::MissingField("single release APDU"));
    }
    let mut reason = None;
    let mut information = BorrowedExternals::from_slice(&[]);
    let mut seen_information = false;
    let mut fields = release.value;
    while !fields.is_empty() {
        let (field, tail) = decode_tlv(fields)?;
        match field.tag {
            REASON => {
                if reason.is_some() {
                    return Err(AcseError::DuplicateField("release reason"));
                }
                reason = Some(decode_i64(field.value)?);
            }
            INFORMATION => {
                if seen_information {
                    return Err(AcseError::DuplicateField("user information"));
                }
                information = BorrowedExternals::new(field.value, limits)?;
                seen_information = true;
            }
            _ => {
                return Err(AcseError::UnexpectedTag {
                    expected: REASON,
                    actual: field.tag,
                });
            }
        }
        fields = tail;
    }
    Ok((reason, information))
}

/// Borrowed RLRQ inputs / completely validated decoded views.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedReleaseRequest<'a> {
    /// Optional typed release reason.
    pub reason: Option<ReleaseRequestReason>,
    /// Optional association-information list.
    pub user_information: BorrowedExternals<'a>,
}
/// Encode RLRQ with whole-output validation/size/capacity preflight.
/// # Errors
/// Size overflow or exact output capacity; errors preserve all bytes.
pub fn encode_release_request_into(
    value: BorrowedReleaseRequest<'_>,
    output: &mut [u8],
) -> Result<usize, AcseSliceError> {
    encode_into(output, |writer| {
        encode_release(
            RLRQ,
            value.reason.map(|reason| reason as i64),
            value.user_information,
            writer,
        )
    })
}
/// Decode complete RLRQ, validating every EXTERNAL before publishing its list.
/// # Errors
/// BER, reason/duplicate field/profile/trailing errors or APDU/value-count quotas.
pub fn decode_release_request_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<BorrowedReleaseRequest<'_>, AcseError> {
    let (reason, user_information) = decode_release(input, RLRQ, limits)?;
    Ok(BorrowedReleaseRequest {
        reason: reason.map(ReleaseRequestReason::try_from).transpose()?,
        user_information,
    })
}

/// Borrowed RLRE inputs / completely validated decoded views.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedReleaseResponse<'a> {
    /// Optional typed release reason.
    pub reason: Option<ReleaseResponseReason>,
    /// Optional association-information list.
    pub user_information: BorrowedExternals<'a>,
}
/// Encode RLRE with whole-output validation/size/capacity preflight.
/// # Errors
/// Size overflow or exact output capacity; errors preserve all bytes.
pub fn encode_release_response_into(
    value: BorrowedReleaseResponse<'_>,
    output: &mut [u8],
) -> Result<usize, AcseSliceError> {
    encode_into(output, |writer| {
        encode_release(
            RLRE,
            value.reason.map(|reason| reason as i64),
            value.user_information,
            writer,
        )
    })
}
/// Decode complete RLRE, validating every EXTERNAL before publishing its list.
/// # Errors
/// BER, reason/duplicate field/profile/trailing errors or APDU/value-count quotas.
pub fn decode_release_response_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<BorrowedReleaseResponse<'_>, AcseError> {
    let (reason, user_information) = decode_release(input, RLRE, limits)?;
    Ok(BorrowedReleaseResponse {
        reason: reason.map(ReleaseResponseReason::try_from).transpose()?,
        user_information,
    })
}

/// Borrowed ABRT inputs / validated decoded fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedAbort<'a> {
    /// User or provider source.
    pub source: AbortSource,
    /// Optional supported diagnostic.
    pub diagnostic: Option<AbortDiagnostic>,
    /// Optional association information.
    pub user_information: BorrowedExternals<'a>,
}
pub(crate) fn encode_abort(
    value: BorrowedAbort<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), AcseSliceError> {
    let fields = |writer: &mut Writer<'_>| {
        writer.integer(REASON, value.source as i64)?;
        if let Some(diagnostic) = value.diagnostic {
            writer.integer(DIAGNOSTIC, diagnostic as i64)?;
        }
        encode_information(value.user_information, writer)
    };
    let length = measured(fields)?;
    writer.header(ABRT, length)?;
    fields(writer)
}
/// Encode complete ABRT with whole-output capacity preflight and preserved tails.
/// # Errors
/// Size overflow or exact output capacity; errors preserve every byte.
pub fn encode_abort_into(
    value: BorrowedAbort<'_>,
    output: &mut [u8],
) -> Result<usize, AcseSliceError> {
    encode_into(output, |writer| encode_abort(value, writer))
}
/// Decode complete ABRT and fully validate association information before publication.
/// # Errors
/// BER, source/diagnostic/duplicate/profile/trailing errors or configured quotas.
pub fn decode_abort_borrowed(
    input: &[u8],
    limits: DecodeLimits,
) -> Result<BorrowedAbort<'_>, AcseError> {
    apdu_limit(input, limits)?;
    let (abort, tail) = decode_tlv(input)?;
    let abort = tag(abort, ABRT)?;
    if !tail.is_empty() {
        return Err(AcseError::MissingField("single ABRT"));
    }
    let mut source = None;
    let mut diagnostic = None;
    let mut information = BorrowedExternals::from_slice(&[]);
    let mut seen_information = false;
    let mut fields = abort.value;
    while !fields.is_empty() {
        let (field, tail) = decode_tlv(fields)?;
        match field.tag {
            REASON => {
                if source.is_some() {
                    return Err(AcseError::DuplicateField("abort source"));
                }
                source = Some(AbortSource::try_from(decode_i64(field.value)?)?);
            }
            DIAGNOSTIC => {
                if diagnostic.is_some() {
                    return Err(AcseError::DuplicateField("abort diagnostic"));
                }
                diagnostic = Some(AbortDiagnostic::try_from(decode_i64(field.value)?)?);
            }
            INFORMATION => {
                if seen_information {
                    return Err(AcseError::DuplicateField("user information"));
                }
                information = BorrowedExternals::new(field.value, limits)?;
                seen_information = true;
            }
            _ => {
                return Err(AcseError::UnexpectedTag {
                    expected: REASON,
                    actual: field.tag,
                });
            }
        }
        fields = tail;
    }
    Ok(BorrowedAbort {
        source: source.ok_or(AcseError::MissingField("abort source"))?,
        diagnostic,
        user_information: information,
    })
}
