//! Core typed service codecs sharing the owned wire engine.
use super::{
    AA_SPECIFIC, BASIC_OBJECT_CLASS, CONTINUE_AFTER, Class, DOMAIN_SPECIFIC, GET_NAME_LIST,
    GetNameListRequest, IDENTIFIER_LIST, LOCAL_DETAIL, LOGICAL_STATUS, MORE_FOLLOWS,
    NameListLimits, OBJECT_CLASS, OBJECT_SCOPE, ObjectScope, PHYSICAL_STATUS, STATUS_REQUEST,
    STATUS_RESPONSE, ServiceError, SliceEncodeError, StatusResponse, Tag, VISIBLE_STRING,
    VMD_SPECIFIC, decode_confirmed_response, decode_tlv, expect_service, validate_bit_string,
    validate_identifier,
};
use crate::writer::{Writer, encode_into, measured};
use core::iter::FusedIterator;
fn tlv(writer: &mut Writer<'_>, tag: Tag, bytes: &[u8]) -> Result<(), ServiceError> {
    writer.header(tag, bytes.len())?;
    writer.raw(bytes)?;
    Ok(())
}
fn envelope(
    invoke_id: u32,
    response: bool,
    service: Tag,
    body: impl Fn(&mut Writer<'_>) -> Result<(), ServiceError>,
    writer: &mut Writer<'_>,
) -> Result<(), ServiceError> {
    crate::confirmed::encode_confirmed_with(
        Tag::new(Class::ContextSpecific, true, u32::from(response)),
        invoke_id,
        service,
        body,
        writer,
    )
}
pub(super) fn encode_status_request(
    id: u32,
    extended: bool,
    writer: &mut Writer<'_>,
) -> Result<(), ServiceError> {
    envelope(
        id,
        false,
        STATUS_REQUEST,
        |writer| {
            writer.raw(&[if extended { 0xff } else { 0 }])?;
            Ok(())
        },
        writer,
    )
}
pub(super) fn encode_status_response(
    id: u32,
    response: StatusResponse<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), ServiceError> {
    if let Some(value) = response.local_detail {
        validate_bit_string(value)?;
    }
    envelope(
        id,
        true,
        STATUS_RESPONSE,
        |writer| {
            writer.integer(LOGICAL_STATUS, response.logical as i64)?;
            writer.integer(PHYSICAL_STATUS, response.physical as i64)?;
            if let Some(detail) = response.local_detail {
                writer.header(
                    LOCAL_DETAIL,
                    detail
                        .bytes
                        .len()
                        .checked_add(1)
                        .ok_or(SliceEncodeError::SizeOverflow)?,
                )?;
                writer.raw(&[detail.unused_bits])?;
                writer.raw(detail.bytes)?;
            }
            Ok(())
        },
        writer,
    )
}
pub(crate) fn encode_name_request(
    id: u32,
    request: GetNameListRequest<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), ServiceError> {
    if let ObjectScope::DomainSpecific(value) = request.object_scope {
        validate_identifier(value)?;
    }
    if let Some(value) = request.continue_after {
        validate_identifier(value)?;
    }
    envelope(
        id,
        false,
        GET_NAME_LIST,
        |writer| {
            writer.header(
                OBJECT_CLASS,
                measured(|writer| writer.integer(BASIC_OBJECT_CLASS, request.object_class as i64))?,
            )?;
            writer.integer(BASIC_OBJECT_CLASS, request.object_class as i64)?;
            let (tag, value) = match request.object_scope {
                ObjectScope::VmdSpecific => (VMD_SPECIFIC, &[][..]),
                ObjectScope::DomainSpecific(value) => (DOMAIN_SPECIFIC, value),
                ObjectScope::AssociationSpecific => (AA_SPECIFIC, &[][..]),
            };
            writer.header(OBJECT_SCOPE, measured(|writer| tlv(writer, tag, value))?)?;
            tlv(writer, tag, value)?;
            if let Some(value) = request.continue_after {
                tlv(writer, CONTINUE_AFTER, value)?;
            }
            Ok(())
        },
        writer,
    )
}
pub(crate) fn encode_name_response(
    id: u32,
    identifiers: &[&[u8]],
    more: bool,
    writer: &mut Writer<'_>,
) -> Result<(), ServiceError> {
    encode_name_response_iter(id, &identifiers.iter().copied().map(Ok), more, writer)
}
/// Shared encoder for fallible caller-indexed directory views; no temporary reference array.
pub(crate) fn encode_name_response_iter<'a>(
    id: u32,
    identifiers: &(impl Clone + Iterator<Item = Result<&'a [u8], ServiceError>>),
    more: bool,
    writer: &mut Writer<'_>,
) -> Result<(), ServiceError> {
    for value in (*identifiers).clone() {
        validate_identifier(value?)?;
    }
    let list = |writer: &mut Writer<'_>| {
        for value in (*identifiers).clone() {
            tlv(writer, VISIBLE_STRING, value?)?;
        }
        Ok::<_, ServiceError>(())
    };
    envelope(
        id,
        true,
        GET_NAME_LIST,
        |writer| {
            writer.tlv_with(IDENTIFIER_LIST, list)?;
            if !more {
                tlv(writer, MORE_FOLLOWS, &[0])?;
            }
            Ok(())
        },
        writer,
    )
}
/// Encode Status Request into caller output; all errors preserve output and success preserves its tail.
/// # Errors
/// Complete required output capacity or encoded size overflow.
pub fn encode_status_request_into(
    id: u32,
    extended: bool,
    output: &mut [u8],
) -> Result<usize, ServiceError> {
    encode_into(output, |writer| encode_status_request(id, extended, writer))
}
/// Encode Status Response after validating its BIT STRING and measuring the complete PDU.
/// # Errors
/// Invalid bit padding, complete required capacity or encoded size overflow.
pub fn encode_status_response_into(
    id: u32,
    response: StatusResponse<'_>,
    output: &mut [u8],
) -> Result<usize, ServiceError> {
    encode_into(output, |writer| {
        encode_status_response(id, response, writer)
    })
}
/// Measure the complete Status response without allocating.
/// # Errors
/// Invalid bit padding or encoded size overflow.
pub fn measure_status_response(
    id: u32,
    response: StatusResponse<'_>,
) -> Result<usize, ServiceError> {
    measured(|writer| encode_status_response(id, response, writer))
}
/// Encode GetNameList Request atomically into caller output.
/// # Errors
/// Invalid identifiers, complete required capacity or encoded size overflow.
pub fn encode_get_name_list_request_into(
    id: u32,
    request: GetNameListRequest<'_>,
    output: &mut [u8],
) -> Result<usize, ServiceError> {
    encode_into(output, |writer| encode_name_request(id, request, writer))
}
/// Measure the complete GetNameList response, including invoke ID and BER headers.
/// # Errors
/// Invalid identifiers or encoded size overflow.
pub fn measure_get_name_list_response(
    id: u32,
    identifiers: &[&[u8]],
    more: bool,
) -> Result<usize, ServiceError> {
    measured(|writer| encode_name_response(id, identifiers, more, writer))
}

/// Encode GetNameList Response atomically; the default true more-follows flag is omitted.
/// # Errors
/// Invalid identifiers, complete required capacity or encoded size overflow.
pub fn encode_get_name_list_response_into(
    id: u32,
    identifiers: &[&[u8]],
    more: bool,
    output: &mut [u8],
) -> Result<usize, ServiceError> {
    encode_into(output, |writer| {
        encode_name_response(id, identifiers, more, writer)
    })
}
/// Completely validated encoded identifier sequence borrowing the original response.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedIdentifiers<'a> {
    bytes: &'a [u8],
    count: usize,
}

impl core::fmt::Debug for BorrowedIdentifiers<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedIdentifiers")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedIdentifiers<'a> {
    /// Number of validated identifiers, including duplicates and empty identifiers in the existing profile.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether the response contains no identifiers.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Iterate validated identifiers without allocation or repeating semantic validation.
    pub fn iter(self) -> BorrowedIdentifierIter<'a> {
        BorrowedIdentifierIter {
            input: self.bytes,
            remaining: self.count,
        }
    }
}
/// Exact-size iterator over a fully validated immutable identifier sequence.
#[derive(Clone)]
pub struct BorrowedIdentifierIter<'a> {
    input: &'a [u8],
    remaining: usize,
}

impl core::fmt::Debug for BorrowedIdentifierIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedIdentifierIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedIdentifierIter<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let (value, rest) = decode_tlv(self.input).ok()?;
        self.input = rest;
        self.remaining -= 1;
        Some(value.value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedIdentifierIter<'_> {}
impl FusedIterator for BorrowedIdentifierIter<'_> {}
/// GetNameList page retaining identifiers in the original input, without a vector or slot array.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedNameListResponse<'a> {
    /// Fully validated identifiers.
    pub identifiers: BorrowedIdentifiers<'a>,
    /// Whether another page follows; absent wire field defaults to true.
    pub more_follows: bool,
}
/// Decode a complete borrowed GetNameList page with default identifier quotas.
///
/// ```
/// use openiec61850_mms::services::{encode_get_name_list_response_into,
///     decode_get_name_list_response_borrowed};
/// let mut output=[0;64];
/// let n=encode_get_name_list_response_into(7,&[b"LD0",b"LD1"],false,&mut output)?;
/// let (id,page)=decode_get_name_list_response_borrowed(&output[..n])?;
/// assert_eq!(id,7);
/// assert_eq!(page.identifiers.iter().next(),Some(&b"LD0"[..]));
/// assert_eq!(page.identifiers.len(),2);
/// assert!(!page.more_follows);
/// # Ok::<(),openiec61850_mms::services::ServiceError>(())
/// ```
/// # Errors
/// Malformed envelope/fields, invalid identifiers/BOOLEAN or configured quotas.
pub fn decode_get_name_list_response_borrowed(
    input: &[u8],
) -> Result<(u32, BorrowedNameListResponse<'_>), ServiceError> {
    decode_get_name_list_response_borrowed_with_limits(input, NameListLimits::default())
}
/// Validate the complete page and identifier quotas before exposing any borrowed iterator.
/// No input lifetime is extended and no identifier is copied or allocated.
/// # Errors
/// Malformed envelope/fields, invalid identifiers/BOOLEAN or count/length quotas.
pub fn decode_get_name_list_response_borrowed_with_limits(
    input: &[u8],
    limits: NameListLimits,
) -> Result<(u32, BorrowedNameListResponse<'_>), ServiceError> {
    let pdu = decode_confirmed_response(input)?;
    let contents = expect_service(pdu, GET_NAME_LIST)?;
    let (list, fields) = decode_tlv(contents)?;
    if list.tag != IDENTIFIER_LIST {
        return Err(ServiceError::UnexpectedTag {
            expected: IDENTIFIER_LIST,
            actual: list.tag,
        });
    }
    let mut count = 0;
    let mut rest = list.value;
    while !rest.is_empty() {
        if count >= limits.max_identifiers {
            return Err(ServiceError::ResourceLimitExceeded {
                resource: "identifier count",
                limit: limits.max_identifiers,
            });
        }
        let (value, remainder) = decode_tlv(rest)?;
        if value.tag != VISIBLE_STRING {
            return Err(ServiceError::UnexpectedTag {
                expected: VISIBLE_STRING,
                actual: value.tag,
            });
        }
        if value.value.len() > limits.max_identifier_length {
            return Err(ServiceError::ResourceLimitExceeded {
                resource: "identifier length",
                limit: limits.max_identifier_length,
            });
        }
        validate_identifier(value.value)?;
        count += 1;
        rest = remainder;
    }
    let more_follows = if fields.is_empty() {
        true
    } else {
        let (value, rest) = decode_tlv(fields)?;
        if value.tag != MORE_FOLLOWS || !rest.is_empty() {
            return Err(ServiceError::UnexpectedTag {
                expected: MORE_FOLLOWS,
                actual: value.tag,
            });
        }
        openiec61850_ber::decode_bool(value.value).map_err(|_| ServiceError::InvalidBoolean)?
    };
    Ok((
        pdu.invoke_id,
        BorrowedNameListResponse {
            identifiers: BorrowedIdentifiers {
                bytes: list.value,
                count,
            },
            more_follows,
        },
    ))
}
