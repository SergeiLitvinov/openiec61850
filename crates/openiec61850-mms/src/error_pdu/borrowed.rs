//! Core output engine for the existing provisional negative-PDU profile.
use super::{
    ADDITIONAL_CODE, ADDITIONAL_DESCRIPTION, CANCEL_ERROR, CANCEL_REQUEST, CANCEL_RESPONSE,
    CONFIRMED_ERROR, ConcludeErrorEncoding, ConfirmedErrorPdu, ERROR_CLASS, ErrorPduError,
    ErrorPduLimits, INVOKE_ID, MODIFIER_POSITION, ORIGINAL_INVOKE_ID, REJECT, RejectPdu,
    SERVICE_SPECIFIC_INFORMATION, ServiceError, context_tag, validate_service_error,
};
use crate::writer::{Writer, encode_into, measured};
use core::{error::Error, fmt};
use openiec61850_ber::{SliceEncodeError, Tag, encoded_tlv_len};
/// Existing negative-PDU validation or complete caller-output size/capacity failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ErrorPduSliceError {
    /// Existing semantic or quota failure.
    Invalid(ErrorPduError),
    /// Complete required output capacity or size overflow.
    Output(SliceEncodeError),
}
impl fmt::Display for ErrorPduSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(e) => e.fmt(f),
            Self::Output(e) => e.fmt(f),
        }
    }
}
impl Error for ErrorPduSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(e) => Some(e),
            Self::Output(e) => Some(e),
        }
    }
}
impl From<ErrorPduError> for ErrorPduSliceError {
    fn from(e: ErrorPduError) -> Self {
        Self::Invalid(e)
    }
}
impl From<SliceEncodeError> for ErrorPduSliceError {
    fn from(e: SliceEncodeError) -> Self {
        Self::Output(e)
    }
}
impl From<ErrorPduSliceError> for ErrorPduError {
    fn from(e: ErrorPduSliceError) -> Self {
        match e {
            ErrorPduSliceError::Invalid(e) => e,
            ErrorPduSliceError::Output(e) => Self::BerSlice(e),
        }
    }
}
fn service_error(
    tag: Tag,
    error: ServiceError<'_>,
    limits: ErrorPduLimits,
    writer: &mut Writer<'_>,
) -> Result<(), ErrorPduSliceError> {
    validate_service_error(error, limits)?;
    let fields = |writer: &mut Writer<'_>| {
        let class = |writer: &mut Writer<'_>| {
            writer.integer(
                context_tag(false, u32::from(error.error_class.class)),
                error.error_class.value,
            )
        };
        writer.tlv_with(ERROR_CLASS, class)?;
        if let Some(code) = error.additional_code {
            writer.integer(ADDITIONAL_CODE, code)?;
        }
        if let Some(description) = error.additional_description {
            writer.header(ADDITIONAL_DESCRIPTION, description.len())?;
            writer.raw(description)?;
        }
        if let Some(information) = error.service_specific_information {
            writer.header(SERVICE_SPECIFIC_INFORMATION, information.len())?;
            writer.raw(information)?;
        }
        Ok::<(), SliceEncodeError>(())
    };
    writer.tlv_with(tag, fields)?;
    Ok(())
}
fn bounded(
    tag: Tag,
    limits: ErrorPduLimits,
    resource: &'static str,
    fields: impl Fn(&mut Writer<'_>) -> Result<(), ErrorPduSliceError>,
    writer: &mut Writer<'_>,
) -> Result<(), ErrorPduSliceError> {
    let length = measured(&fields)?;
    if encoded_tlv_len(tag, length)? > limits.max_pdu_size {
        return Err(ErrorPduError::ResourceLimitExceeded {
            resource,
            limit: limits.max_pdu_size,
        }
        .into());
    }
    writer.header(tag, length)?;
    fields(writer)
}
pub(super) fn encode_error(
    tag: Tag,
    pdu: ConfirmedErrorPdu<'_>,
    limits: ErrorPduLimits,
    writer: &mut Writer<'_>,
) -> Result<(), ErrorPduSliceError> {
    if tag == CANCEL_ERROR && pdu.modifier_position.is_some() {
        return Err(ErrorPduError::UnexpectedModifierPosition.into());
    }
    let fields = |writer: &mut Writer<'_>| {
        writer.integer(INVOKE_ID, i64::from(pdu.invoke_id))?;
        if let Some(position) = pdu.modifier_position {
            writer.integer(MODIFIER_POSITION, i64::from(position))?;
        }
        service_error(
            context_tag(true, if tag == CANCEL_ERROR { 1 } else { 2 }),
            pdu.service_error,
            limits,
            writer,
        )
    };
    bounded(tag, limits, "error PDU size", fields, writer)
}
/// Encode Confirmed Error atomically into caller output using explicit quotas.
/// Success preserves unused tail; all errors preserve the complete buffer.
/// # Errors
/// Existing semantic/quota failures, encoded size overflow or exact required capacity.
pub fn encode_confirmed_error_into(
    pdu: ConfirmedErrorPdu<'_>,
    limits: ErrorPduLimits,
    output: &mut [u8],
) -> Result<usize, ErrorPduSliceError> {
    encode_into(output, |writer| {
        encode_error(CONFIRMED_ERROR, pdu, limits, writer)
    })
}
pub(crate) fn confirmed_error_size(
    pdu: ConfirmedErrorPdu<'_>,
    limits: ErrorPduLimits,
) -> Result<usize, ErrorPduSliceError> {
    measured(|writer| encode_error(CONFIRMED_ERROR, pdu, limits, writer))
}
/// Encode Cancel Error atomically; modifier position remains forbidden.
/// # Errors
/// Existing semantic/quota failures, encoded size overflow or exact required capacity.
pub fn encode_cancel_error_into(
    pdu: ConfirmedErrorPdu<'_>,
    limits: ErrorPduLimits,
    output: &mut [u8],
) -> Result<usize, ErrorPduSliceError> {
    encode_into(output, |writer| {
        encode_error(CANCEL_ERROR, pdu, limits, writer)
    })
}
/// Encode Cancel Request into caller storage with complete capacity preflight.
/// # Errors
/// Complete required capacity or encoded size overflow.
pub fn encode_cancel_request_into(
    invoke_id: u32,
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    encode_into(output, |writer| {
        writer.integer(CANCEL_REQUEST, i64::from(invoke_id))
    })
}
/// Encode Cancel Response into caller storage with complete capacity preflight.
/// # Errors
/// Complete required capacity or encoded size overflow.
pub fn encode_cancel_response_into(
    invoke_id: u32,
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    encode_into(output, |writer| {
        writer.integer(CANCEL_RESPONSE, i64::from(invoke_id))
    })
}
pub(super) fn encode_reject(
    pdu: RejectPdu,
    writer: &mut Writer<'_>,
) -> Result<(), ErrorPduSliceError> {
    if !(1..=11).contains(&pdu.reason.pdu_type) {
        return Err(ErrorPduError::InvalidRejectReason(u32::from(pdu.reason.pdu_type)).into());
    }
    let fields = |writer: &mut Writer<'_>| {
        if let Some(invoke_id) = pdu.original_invoke_id {
            writer.integer(ORIGINAL_INVOKE_ID, i64::from(invoke_id))?;
        }
        writer.integer(
            context_tag(false, u32::from(pdu.reason.pdu_type)),
            pdu.reason.value,
        )
    };
    writer.tlv_with(REJECT, fields)?;
    Ok(())
}
pub(crate) fn reject_size(pdu: RejectPdu) -> Result<usize, ErrorPduSliceError> {
    measured(|writer| encode_reject(pdu, writer))
}

/// Encode Reject atomically with the existing reason-choice validation.
/// # Errors
/// Invalid reason choice, encoded size overflow or exact required capacity.
pub fn encode_reject_into(pdu: RejectPdu, output: &mut [u8]) -> Result<usize, ErrorPduSliceError> {
    encode_into(output, |writer| encode_reject(pdu, writer))
}
pub(super) fn encode_conclude(
    error: ServiceError<'_>,
    limits: ErrorPduLimits,
    encoding: ConcludeErrorEncoding,
    writer: &mut Writer<'_>,
) -> Result<(), ErrorPduSliceError> {
    super::conclude::validate_conclude_code(error)?;
    let tag = match encoding {
        ConcludeErrorEncoding::Standard => super::conclude::CONCLUDE_ERROR,
        ConcludeErrorEncoding::PrimitiveTagCompatibility => context_tag(false, 13),
    };
    // ServiceError's implicit body is measured with the same validation order in both modes.
    let length = measured(|writer| service_error(tag, error, limits, writer))?;
    if length > limits.max_pdu_size {
        return Err(ErrorPduError::ResourceLimitExceeded {
            resource: "Conclude error PDU",
            limit: limits.max_pdu_size,
        }
        .into());
    }
    service_error(tag, error, limits, writer)
}
/// Encode standard constructed Conclude Error atomically, without an invoke ID.
/// # Errors
/// Existing semantic/quota failures, encoded size overflow or exact required capacity.
/// ```
/// use openiec61850_mms::error_pdu::*;
/// let error=ServiceError {error_class:ErrorClass {class:9,value:1},additional_code:None,
///     additional_description:None,service_specific_information:None};
/// let mut output=[0xa5;16];
/// let n=encode_conclude_error_into(error,ErrorPduLimits::default(),&mut output)?;
/// assert_eq!(&output[..n],&[0xad,5,0xa0,3,0x89,1,1]);
/// assert_eq!(decode_conclude_error(&output[..n],ErrorPduLimits::default())?,error);
/// # Ok::<(),Box<dyn std::error::Error>>(())
/// ```
pub fn encode_conclude_error_into(
    error: ServiceError<'_>,
    limits: ErrorPduLimits,
    output: &mut [u8],
) -> Result<usize, ErrorPduSliceError> {
    encode_conclude_error_with_encoding_into(error, limits, ConcludeErrorEncoding::Standard, output)
}
/// Encode Conclude Error with an explicit outbound compatibility tag.
/// PrimitiveTagCompatibility is never automatic; incoming decoding stays strict.
/// # Errors
/// Existing semantic/quota failures, encoded size overflow or exact required capacity.
pub fn encode_conclude_error_with_encoding_into(
    error: ServiceError<'_>,
    limits: ErrorPduLimits,
    encoding: ConcludeErrorEncoding,
    output: &mut [u8],
) -> Result<usize, ErrorPduSliceError> {
    encode_into(output, |writer| {
        encode_conclude(error, limits, encoding, writer)
    })
}
