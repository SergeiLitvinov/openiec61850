//! Core Read/Write request envelopes with fully validated borrowed storage.
use super::specifications::{decode_access, encode_access};
use super::{
    BorrowedVariableAccess, DATA_VALUES, READ, READ_VARIABLE_ACCESS, SPECIFICATION_WITH_RESULT,
    VariableAccessError, VariableAccessLimits, WRITE, expect_service,
};
use crate::confirmed::{decode_confirmed_request, encode_confirmed_with};
use crate::data::{BorrowedDataValues, decode_data_borrowed_with_limits, encode_borrowed_data};
use crate::writer::{Writer, encode_into, measured};
use openiec61850_ber::{Class, Tag, decode_tlv};
/// Allocation-free Read request.
///
/// ```
/// use openiec61850_mms::variable_access::*;
/// let steps = [AlternateAccessStep::Component(b"mag"), AlternateAccessStep::Index(0)];
/// let variables = [BorrowedVariableSpecification {
///     name: ObjectName::DomainSpecific { domain_id: b"LD0", item_id: b"MMXU1$MX$A" },
///     alternate_access: Some(BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&steps))),
/// }];
/// let request = BorrowedReadRequest {
///     specification_with_result: false,
///     variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&variables)),
/// };
/// let mut output = [0; 128];
/// let length = encode_read_request_into(1, request, &mut output)?;
/// assert_eq!(decode_read_request_borrowed(&output[..length])?, (1, request));
/// # Ok::<(), VariableAccessError>(())
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedReadRequest<'a> {
    /// Request the variable-access specification in the response.
    pub specification_with_result: bool,
    /// Explicit or named-list variables.
    pub variables: BorrowedVariableAccess<'a>,
}
/// Allocation-free Write request. Data containers also borrow their child storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedWriteRequest<'a> {
    /// Explicit or named-list variables.
    pub variables: BorrowedVariableAccess<'a>,
    /// Ordered values corresponding to explicit variables.
    pub values: BorrowedDataValues<'a>,
}
#[path = "requests/shape.rs"]
mod shape;

pub(crate) fn encode_read(
    invoke_id: u32,
    request: BorrowedReadRequest<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    encode_confirmed_with(
        Tag::new(Class::ContextSpecific, true, 0),
        invoke_id,
        READ,
        |writer| {
            if request.specification_with_result {
                writer.header(SPECIFICATION_WITH_RESULT, 1)?;
                writer.raw(&[0xff])?;
            }
            writer.header(
                READ_VARIABLE_ACCESS,
                measured(|writer| encode_access(request.variables, limits, writer))?,
            )?;
            encode_access(request.variables, limits, writer)
        },
        writer,
    )
}
pub(crate) fn encode_write(
    invoke_id: u32,
    request: BorrowedWriteRequest<'_>,
    limits: VariableAccessLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    check_write_count(request.variables, request.values.len())?;
    if request.values.len() > limits.max_items {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "value count",
            limit: limits.max_items,
        });
    }
    encode_confirmed_with(
        Tag::new(Class::ContextSpecific, true, 0),
        invoke_id,
        WRITE,
        |writer| {
            encode_access(request.variables, limits, writer)?;
            let values = |writer: &mut Writer<'_>| {
                for value in request.values.iter() {
                    encode_borrowed_data(value, limits.data, writer)?;
                }
                Ok::<_, VariableAccessError>(())
            };
            writer.tlv_with(DATA_VALUES, values)
        },
        writer,
    )
}
fn check_write_count(
    variables: BorrowedVariableAccess<'_>,
    values: usize,
) -> Result<(), VariableAccessError> {
    if let Some(count) = variables.variable_count().filter(|count| *count != values) {
        return Err(VariableAccessError::WriteCountMismatch {
            variables: count,
            values,
        });
    }
    Ok(())
}
/// Encode Read into caller output. Errors preserve the whole buffer; success preserves its tail.
/// # Errors
/// Invalid identifiers/selections, exceeded quotas, capacity or size overflow.
pub fn encode_read_request_into(
    invoke_id: u32,
    request: BorrowedReadRequest<'_>,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_read_request_into_with_limits(
        invoke_id,
        request,
        VariableAccessLimits::default(),
        output,
    )
}
/// Encode Read with explicit quotas into caller output atomically.
/// # Errors
/// Invalid identifiers/selections, exceeded quotas, capacity or size overflow.
pub fn encode_read_request_into_with_limits(
    invoke_id: u32,
    request: BorrowedReadRequest<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_read(invoke_id, request, limits, writer)
    })
}
/// Encode Write into caller output atomically.
/// # Errors
/// Count mismatch, invalid names/selections/Data, quotas, capacity or size overflow.
pub fn encode_write_request_into(
    invoke_id: u32,
    request: BorrowedWriteRequest<'_>,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_write_request_into_with_limits(
        invoke_id,
        request,
        VariableAccessLimits::default(),
        output,
    )
}
/// Encode Write with explicit quotas into caller output atomically.
/// # Errors
/// Count mismatch, invalid names/selections/Data, quotas, capacity or size overflow.
pub fn encode_write_request_into_with_limits(
    invoke_id: u32,
    request: BorrowedWriteRequest<'_>,
    limits: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| {
        encode_write(invoke_id, request, limits, writer)
    })
}
/// Decode and validate the complete Read request before publishing borrowed views.
/// # Errors
/// Malformed fields, names/selections or quota violations.
pub fn decode_read_request_borrowed(
    input: &[u8],
) -> Result<(u32, BorrowedReadRequest<'_>), VariableAccessError> {
    decode_read_request_borrowed_with_limits(input, VariableAccessLimits::default())
}
/// Decode a complete Read request with explicit quotas, without heap storage.
/// # Errors
/// Malformed fields, names/selections or quota violations.
pub fn decode_read_request_borrowed_with_limits(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, BorrowedReadRequest<'_>), VariableAccessError> {
    let pdu = decode_confirmed_request(input)?;
    let mut fields = expect_service(pdu, READ)?;
    let mut specification_with_result = false;
    if !fields.is_empty() {
        let (first, rest) = decode_tlv(fields)?;
        if first.tag == SPECIFICATION_WITH_RESULT {
            specification_with_result = openiec61850_ber::decode_bool(first.value)
                .map_err(|_| VariableAccessError::InvalidBoolean)?;
            fields = rest;
        }
    }
    let (access, trailing) = decode_tlv(fields)?;
    if access.tag != READ_VARIABLE_ACCESS {
        return Err(VariableAccessError::UnexpectedTag {
            expected: READ_VARIABLE_ACCESS,
            actual: access.tag,
        });
    }
    if !trailing.is_empty() {
        return Err(VariableAccessError::MissingField("end of Read request"));
    }
    let (variables, rest) = decode_access(access.value, limits)?;
    if !rest.is_empty() {
        return Err(VariableAccessError::MissingField("end of Read request"));
    }
    Ok((
        pdu.invoke_id,
        BorrowedReadRequest {
            specification_with_result,
            variables,
        },
    ))
}
/// Decode and validate every variable, branch and Data in a complete Write request.
/// # Errors
/// Malformed fields/Data, count mismatch or quota violations.
pub fn decode_write_request_borrowed(
    input: &[u8],
) -> Result<(u32, BorrowedWriteRequest<'_>), VariableAccessError> {
    decode_write_request_borrowed_with_limits(input, VariableAccessLimits::default())
}
/// Decode Write with explicit quotas; values and selection storage borrow the input PDU.
/// # Errors
/// Malformed fields/Data, count mismatch or quota violations.
pub fn decode_write_request_borrowed_with_limits(
    input: &[u8],
    limits: VariableAccessLimits,
) -> Result<(u32, BorrowedWriteRequest<'_>), VariableAccessError> {
    let pdu = decode_confirmed_request(input)?;
    let (variables, fields) = decode_access(expect_service(pdu, WRITE)?, limits)?;
    let (list, rest) = decode_tlv(fields)?;
    if list.tag != DATA_VALUES || !rest.is_empty() {
        return Err(VariableAccessError::UnexpectedTag {
            expected: DATA_VALUES,
            actual: list.tag,
        });
    }
    let mut fields = list.value;
    let mut count = 0;
    while !fields.is_empty() {
        if count >= limits.max_items {
            return Err(VariableAccessError::ResourceLimitExceeded {
                resource: "value count",
                limit: limits.max_items,
            });
        }
        let (_, rest) = decode_tlv(fields)?;
        decode_data_borrowed_with_limits(&fields[..fields.len() - rest.len()], limits.data)?;
        fields = rest;
        count += 1;
    }
    let values = BorrowedDataValues::from_validated_wire(list.value, count);
    check_write_count(variables, values.len())?;
    Ok((pdu.invoke_id, BorrowedWriteRequest { variables, values }))
}
