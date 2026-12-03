//! Core object names and complete borrowed Read/Write response pages.
#[cfg(feature = "alloc")]
use super::AccessResult;
use super::{
    AA_SPECIFIC, ACCESS_RESULTS, DOMAIN_SPECIFIC, FAILURE, ObjectName, READ, VISIBLE_STRING,
    VMD_SPECIFIC, VariableAccessError, VariableAccessLimits, WRITE, WRITE_SUCCESS, WriteResult,
    decode_object_name, expect_service, validate_identifier,
};
use crate::confirmed::decode_confirmed_response;
use crate::data::{
    BorrowedData, DataLimits, decode_data_borrowed_with_limits, encode_borrowed_data,
};
use crate::writer::{Writer, encode_into};
use core::iter::FusedIterator;
use openiec61850_ber::{Class, Tag, decode_i64, decode_tlv};
fn tlv(tag: Tag, bytes: &[u8], writer: &mut Writer<'_>) -> Result<(), VariableAccessError> {
    writer.header(tag, bytes.len())?;
    writer.raw(bytes)?;
    Ok(())
}
pub(crate) fn encode_object_name(
    name: ObjectName<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    match name {
        ObjectName::VmdSpecific(value) | ObjectName::AssociationSpecific(value) => {
            validate_identifier(value, limits)?;
            tlv(
                if matches!(name, ObjectName::VmdSpecific(_)) {
                    VMD_SPECIFIC
                } else {
                    AA_SPECIFIC
                },
                value,
                writer,
            )?;
        }
        ObjectName::DomainSpecific { domain_id, item_id } => {
            validate_identifier(domain_id, limits)?;
            validate_identifier(item_id, limits)?;
            let fields = |writer: &mut Writer<'_>| {
                tlv(VISIBLE_STRING, domain_id, writer)?;
                tlv(VISIBLE_STRING, item_id, writer)
            };
            writer.tlv_with(DOMAIN_SPECIFIC, fields)?;
        }
    }
    Ok(())
}
/// Encode a complete ObjectName atomically into caller output with identifier quotas.
/// # Errors
/// Existing identifier validation/quota, exact capacity or encoded size overflow.
pub fn encode_object_name_into(
    name: ObjectName<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| encode_object_name(name, limits, writer))
}
/// Decode a complete ObjectName using the shared existing domain/item validation.
/// # Errors
/// Invalid names, tags, trailing data or identifier quotas.
pub fn decode_object_name_borrowed(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<ObjectName<'_>, VariableAccessError> {
    decode_object_name(input, limits)
}
/// One borrowed Read access result, preserving failure integers and complete Data views.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedAccessResult<'a> {
    /// Existing DataAccessError integer profile.
    Failure(i64),
    /// Complete recursively validated Data on incoming wire.
    Success(BorrowedData<'a>),
}
#[derive(Clone, Copy, Debug)]
enum ReadSource<'a> {
    Generated(&'a dyn GeneratedReadSource, usize),
    Slice(&'a [BorrowedAccessResult<'a>]),
    Wire(&'a [u8]),
    #[cfg(feature = "alloc")]
    Owned(&'a [AccessResult<'a>]),
}
// Internal immutable views only: sizing and emission must observe exactly the same fields.
// Keeping this sealed to the crate prevents application callbacks during encoding.
pub(crate) trait GeneratedReadSource: core::fmt::Debug {
    fn get(&self, index: usize) -> BorrowedAccessResult<'_>;
}
/// Read result sequence backed by application slices or a fully validated immutable PDU.
#[derive(Clone, Copy)]
pub struct BorrowedAccessResults<'a> {
    source: ReadSource<'a>,
    count: usize,
    data_limits: DataLimits,
}

impl core::fmt::Debug for BorrowedAccessResults<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedAccessResults")
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}
impl<'a> BorrowedAccessResults<'a> {
    pub(crate) fn generated(source: &'a dyn GeneratedReadSource, count: usize) -> Self {
        Self {
            source: ReadSource::Generated(source, 0),
            count,
            data_limits: DataLimits::default(),
        }
    }
    /// Reference application results; encoding validates every Data before publication.
    pub fn from_slice(values: &'a [BorrowedAccessResult<'a>]) -> Self {
        Self {
            source: ReadSource::Slice(values),
            count: values.len(),
            data_limits: DataLimits::default(),
        }
    }
    /// Complete immediate result count.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether the response contains no results.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Borrowed exact-size result iterator; incoming views have passed whole-page validation.
    pub const fn iter(self) -> BorrowedAccessResultIter<'a> {
        BorrowedAccessResultIter {
            source: self.source,
            remaining: self.count,
            data_limits: self.data_limits,
        }
    }
    #[cfg(feature = "alloc")]
    pub(super) fn from_owned(values: &'a [AccessResult<'a>]) -> Self {
        Self {
            source: ReadSource::Owned(values),
            count: values.len(),
            data_limits: DataLimits::default(),
        }
    }
}
impl PartialEq for BorrowedAccessResults<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedAccessResults<'_> {}
/// Exact-size, fused Read result iterator over caller slices or retained wire bytes.
#[derive(Clone)]
pub struct BorrowedAccessResultIter<'a> {
    source: ReadSource<'a>,
    remaining: usize,
    data_limits: DataLimits,
}

impl core::fmt::Debug for BorrowedAccessResultIter<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedAccessResultIter")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}
impl<'a> Iterator for BorrowedAccessResultIter<'a> {
    type Item = BorrowedAccessResult<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            ReadSource::Generated(source, index) => {
                self.source = ReadSource::Generated(source, index + 1);
                source.get(index)
            }
            ReadSource::Slice(values) => {
                let (value, rest) = values.split_first()?;
                self.source = ReadSource::Slice(rest);
                *value
            }
            ReadSource::Wire(bytes) => {
                let (value, rest) = read_one(bytes, self.data_limits).ok()?;
                self.source = ReadSource::Wire(rest);
                value
            }
            #[cfg(feature = "alloc")]
            ReadSource::Owned(values) => {
                let (value, rest) = values.split_first()?;
                self.source = ReadSource::Owned(rest);
                match value {
                    AccessResult::Failure(value) => BorrowedAccessResult::Failure(*value),
                    AccessResult::Success(value) => {
                        BorrowedAccessResult::Success(BorrowedData::from_owned(value))
                    }
                }
            }
        };
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedAccessResultIter<'_> {}
impl FusedIterator for BorrowedAccessResultIter<'_> {}
#[cfg(feature = "alloc")]
impl<'a> BorrowedAccessResult<'a> {
    /// Convert storage only; application-constructed values are not validated here.
    pub fn to_owned(self) -> AccessResult<'a> {
        match self {
            Self::Failure(value) => AccessResult::Failure(value),
            Self::Success(value) => AccessResult::Success(value.to_owned()),
        }
    }
}
fn read_one(
    input: &[u8],
    limits: DataLimits,
) -> Result<(BorrowedAccessResult<'_>, &[u8]), VariableAccessError> {
    let (value, rest) = decode_tlv(input)?;
    let result = if value.tag == FAILURE {
        BorrowedAccessResult::Failure(decode_i64(value.value)?)
    } else {
        BorrowedAccessResult::Success(decode_data_borrowed_with_limits(
            &input[..input.len() - rest.len()],
            limits,
        )?)
    };
    Ok((result, rest))
}
fn quota(count: usize, limits: VariableAccessLimits) -> Result<(), VariableAccessError> {
    if count > limits.max_items {
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "result count",
            limit: limits.max_items,
        })
    } else {
        Ok(())
    }
}
pub(super) fn encode_read_response(
    id: u32,
    values: BorrowedAccessResults<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    let results = |writer: &mut Writer<'_>| encode_access_results(values, limits, writer);
    encode_read_response_with(id, None, values.len(), limits, results, writer)
}
/// Complete Read response, retaining the optional returned variable specification.
/// All names, selections and results borrow caller storage or validated wire bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedReadResponse<'a> {
    /// Optional specification returned by the peer; named lists have no local count.
    pub variables: Option<super::BorrowedVariableAccess<'a>>,
    /// Ordered access results.
    pub results: BorrowedAccessResults<'a>,
}

/// Encode a complete Read response after validating specification, results and capacity.
/// Errors preserve the entire output buffer.
/// # Errors
/// Invalid names/selections/Data, explicit-list count mismatch, quotas or capacity.
pub fn encode_read_response_with_specification_into(
    id: u32,
    response: BorrowedReadResponse<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_read_response_with(
            id,
            response.variables,
            response.results.len(),
            limits,
            |writer| encode_access_results(response.results, limits, writer),
            writer,
        )
    })
}

const READ_RESPONSE_SPECIFICATION: Tag = Tag::new(Class::ContextSpecific, true, 0);

fn check_read_specification_count(
    variables: Option<super::BorrowedVariableAccess<'_>>,
    actual: usize,
) -> Result<(), VariableAccessError> {
    if let Some(expected) = variables.and_then(super::BorrowedVariableAccess::variable_count)
        && expected != actual
    {
        return Err(VariableAccessError::ResultCountMismatch { expected, actual });
    }
    Ok(())
}
pub(crate) fn encode_read_response_with<E>(
    id: u32,
    variables: Option<super::BorrowedVariableAccess<'_>>,
    count: usize,
    limits: VariableAccessLimits,
    results: impl Fn(&mut Writer<'_>) -> Result<(), E>,
    writer: &mut Writer<'_>,
) -> Result<(), E>
where
    E: From<VariableAccessError> + From<openiec61850_ber::SliceEncodeError>,
{
    check_read_specification_count(variables, count).map_err(E::from)?;
    quota(count, limits).map_err(E::from)?;
    crate::confirmed::encode_confirmed_with(
        Tag::new(Class::ContextSpecific, true, 1),
        id,
        READ,
        |writer| {
            if let Some(variables) = variables {
                let encode = |writer: &mut Writer<'_>| {
                    super::specifications::encode_access(variables, limits, writer).map_err(E::from)
                };
                writer.tlv_with(READ_RESPONSE_SPECIFICATION, encode)?;
            }
            writer.tlv_with(ACCESS_RESULTS, &results)
        },
        writer,
    )
}
/// Encode a complete borrowed Read response with default limits and atomic output.
/// ```
/// use openiec61850_mms::{data::BorrowedData,variable_access::{BorrowedAccessResult,
///     BorrowedAccessResults,encode_read_response_into,decode_read_response_borrowed}};
/// let values=[BorrowedAccessResult::Success(BorrowedData::Integer(42)),
///     BorrowedAccessResult::Failure(3)];
/// let mut output=[0;64];
/// let n=encode_read_response_into(7,BorrowedAccessResults::from_slice(&values),&mut output)?;
/// let (id,page)=decode_read_response_borrowed(&output[..n])?;
/// assert_eq!(id,7);
/// assert_eq!(page,BorrowedAccessResults::from_slice(&values));
/// # Ok::<(),openiec61850_mms::variable_access::VariableAccessError>(())
/// ```
/// # Errors
/// Data validation/quotas, result count, exact capacity or size overflow.
pub fn encode_read_response_into(
    id: u32,
    values: BorrowedAccessResults<'_>,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_read_response_into_with_limits(id, values, VariableAccessLimits::default(), output)
}
/// Encode all Read results after complete Data/result/output preflight.
/// # Errors
/// Data validation/quotas, result count, exact capacity or size overflow.
pub fn encode_read_response_into_with_limits(
    id: u32,
    values: BorrowedAccessResults<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_read_response(id, values, limits, writer)
    })
}
/// Decode and validate every Read result before exposing an immutable page.
/// # Errors
/// Existing envelope/list/Data/BER validation or result/Data quotas.
pub fn decode_read_response_borrowed(
    input: &[u8],
) -> Result<(u32, BorrowedAccessResults<'_>), VariableAccessError> {
    decode_read_response_borrowed_with_limits(input, VariableAccessLimits::default())
}
/// Validate a complete Read page with explicit result and per-Data-tree quotas.
/// # Errors
/// Existing envelope/list/Data/BER validation or result/Data quotas.
pub fn decode_read_response_borrowed_with_limits(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, BorrowedAccessResults<'_>), VariableAccessError> {
    let (id, response) = decode_read_response_with_specification_borrowed(input, limits)?;
    Ok((id, response.results))
}
/// Decode a whole response, preserving the optional specification without allocation.
/// The legacy result-only decoders validate this field but omit it from their return value.
/// # Errors
/// Malformed/duplicate/out-of-order fields, names/selections/Data, quotas or explicit
/// specification/result count mismatch. Named-list cardinality requires a model.
pub fn decode_read_response_with_specification_borrowed(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, BorrowedReadResponse<'_>), VariableAccessError> {
    let pdu = decode_confirmed_response(input)?;
    let service = expect_service(pdu, READ)?;
    let (first, rest) = decode_tlv(service)?;
    let (variables, list, rest) = if first.tag == READ_RESPONSE_SPECIFICATION {
        let (variables, trailing) = super::specifications::decode_access(first.value, limits)?;
        if !trailing.is_empty() {
            return Err(VariableAccessError::MissingField(
                "end of Read specification",
            ));
        }
        let (list, rest) = decode_tlv(rest)?;
        (Some(variables), list, rest)
    } else {
        (None, first, rest)
    };
    if list.tag != ACCESS_RESULTS || !rest.is_empty() {
        return Err(VariableAccessError::UnexpectedTag {
            expected: ACCESS_RESULTS,
            actual: list.tag,
        });
    }
    let results = decode_access_results(list.value, limits, "result count")?;
    check_read_specification_count(variables, results.len())?;
    Ok((pdu.invoke_id, BorrowedReadResponse { variables, results }))
}
pub(super) fn decode_access_results<'a>(
    input: &'a [u8],
    limits: VariableAccessLimits,
    resource: &'static str,
) -> Result<BorrowedAccessResults<'a>, VariableAccessError> {
    let mut rest = input;
    let mut count = 0;
    while !rest.is_empty() {
        if count >= limits.max_items {
            return Err(VariableAccessError::ResourceLimitExceeded {
                resource,
                limit: limits.max_items,
            });
        }
        rest = read_one(rest, limits.data)?.1;
        count += 1;
    }
    Ok(BorrowedAccessResults {
        source: ReadSource::Wire(input),
        count,
        data_limits: limits.data,
    })
}
pub(crate) fn encode_access_results(
    values: BorrowedAccessResults<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    for value in values.iter() {
        match value {
            BorrowedAccessResult::Failure(value) => writer.integer(FAILURE, value)?,
            BorrowedAccessResult::Success(value) => {
                encode_borrowed_data(value, limits.data, writer)?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum WriteSource<'a> {
    Slice(&'a [WriteResult]),
    Wire(&'a [u8]),
}
/// Whole validated Write response sequence with no vector allocation.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedWriteResults<'a> {
    source: WriteSource<'a>,
    count: usize,
}
impl<'a> BorrowedWriteResults<'a> {
    /// Reference application-owned outcomes.
    pub const fn from_slice(values: &'a [WriteResult]) -> Self {
        Self {
            source: WriteSource::Slice(values),
            count: values.len(),
        }
    }
    /// Complete result count.
    pub const fn len(self) -> usize {
        self.count
    }
    /// Whether this response contains no results.
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }
    /// Exact-size fused outcome iterator.
    pub const fn iter(self) -> BorrowedWriteResultIter<'a> {
        BorrowedWriteResultIter {
            source: self.source,
            remaining: self.count,
        }
    }
}
impl PartialEq for BorrowedWriteResults<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.iter().eq(other.iter())
    }
}
impl Eq for BorrowedWriteResults<'_> {}
/// Exact-size iterator over complete validated Write results or immutable application slices.
#[derive(Clone, Debug)]
pub struct BorrowedWriteResultIter<'a> {
    source: WriteSource<'a>,
    remaining: usize,
}
impl Iterator for BorrowedWriteResultIter<'_> {
    type Item = WriteResult;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let value = match self.source {
            WriteSource::Slice(values) => {
                let (value, rest) = values.split_first()?;
                self.source = WriteSource::Slice(rest);
                *value
            }
            WriteSource::Wire(bytes) => {
                let (value, rest) = write_one(bytes).ok()?;
                self.source = WriteSource::Wire(rest);
                value
            }
        };
        self.remaining -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}
impl ExactSizeIterator for BorrowedWriteResultIter<'_> {}
impl FusedIterator for BorrowedWriteResultIter<'_> {}
fn write_one(input: &[u8]) -> Result<(WriteResult, &[u8]), VariableAccessError> {
    let (value, rest) = decode_tlv(input)?;
    let result = match value.tag {
        FAILURE => WriteResult::Failure(decode_i64(value.value)?),
        WRITE_SUCCESS if value.value.is_empty() => WriteResult::Success,
        _ => {
            return Err(VariableAccessError::UnexpectedTag {
                expected: WRITE_SUCCESS,
                actual: value.tag,
            });
        }
    };
    Ok((result, rest))
}
pub(crate) fn encode_write_response(
    id: u32,
    values: BorrowedWriteResults<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    quota(values.len(), limits)?;
    encode_write_response_iter(id, &values.iter(), writer)
}

fn encode_write_response_iter(
    id: u32,
    values: &(impl Iterator<Item = WriteResult> + Clone),
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    crate::confirmed::encode_confirmed_with(
        Tag::new(Class::ContextSpecific, true, 1),
        id,
        WRITE,
        |writer| {
            for value in values.clone() {
                match value {
                    WriteResult::Failure(value) => writer.integer(FAILURE, value)?,
                    WriteResult::Success => tlv(WRITE_SUCCESS, &[], writer)?,
                }
            }
            Ok::<_, VariableAccessError>(())
        },
        writer,
    )
}
/// Measure a complete Write response with the same result repeated for every item.
/// # Errors
/// Exceeded result count or encoded size overflow.
pub fn measure_repeated_write_response(
    id: u32,
    value: WriteResult,
    count: usize,
    limits: VariableAccessLimits,
) -> Result<usize, VariableAccessError> {
    quota(count, limits)?;
    crate::writer::measured(|writer| {
        encode_write_response_iter(id, &core::iter::repeat_n(value, count), writer)
    })
}
/// Encode Write outcomes atomically with default result-count limits.
/// # Errors
/// Result-count quota, exact output capacity or encoded size overflow.
pub fn encode_write_response_into(
    id: u32,
    values: &[WriteResult],
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_write_response_into_with_limits(id, values, VariableAccessLimits::default(), output)
}
/// Encode Write outcomes with explicit result limits; errors preserve all output.
/// # Errors
/// Result-count quota, exact output capacity or encoded size overflow.
pub fn encode_write_response_into_with_limits(
    id: u32,
    values: &[WriteResult],
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_write_response(id, BorrowedWriteResults::from_slice(values), limits, writer)
    })
}
/// Validate every Write result before publishing a borrowed outcome sequence.
/// # Errors
/// Existing envelope/BER/result validation or default result count quota.
pub fn decode_write_response_borrowed(
    input: &[u8],
) -> Result<(u32, BorrowedWriteResults<'_>), VariableAccessError> {
    decode_write_response_borrowed_with_limits(input, VariableAccessLimits::default())
}
/// Validate the entire Write response with explicit quotas before exposing any outcome.
/// # Errors
/// Existing envelope/BER/result validation or result count quota.
pub fn decode_write_response_borrowed_with_limits(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, BorrowedWriteResults<'_>), VariableAccessError> {
    let pdu = decode_confirmed_response(input)?;
    let service = expect_service(pdu, WRITE)?;
    let mut rest = service;
    let mut count = 0;
    while !rest.is_empty() {
        if count >= limits.max_items {
            return Err(VariableAccessError::ResourceLimitExceeded {
                resource: "result count",
                limit: limits.max_items,
            });
        }
        rest = write_one(rest)?.1;
        count += 1;
    }
    Ok((
        pdu.invoke_id,
        BorrowedWriteResults {
            source: WriteSource::Wire(service),
            count,
        },
    ))
}
