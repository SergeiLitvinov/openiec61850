//! Caller-output Initiate codecs for the existing provisional ISO 9506 profile.
use crate::writer::{Writer, encode_into, measured};
use crate::{
    BitString, INIT_DETAIL, INITIATE_REQUEST, INITIATE_RESPONSE, InitiateFields, InitiateRequest,
    InitiateResponse, LOCAL_DETAIL, MAX_OUTSTANDING_CALLED, MAX_OUTSTANDING_CALLING, MmsError,
    NESTING_LEVEL, PARAMETER_CBB, SERVICES_SUPPORTED, VERSION, validate_bit_string,
};
use core::{error::Error, fmt};
use openiec61850_ber::{SliceEncodeError, Tag};
/// MMS validation or exact caller-output capacity/size failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MmsSliceError {
    /// Existing MMS semantic/wire validation failure.
    Invalid(MmsError),
    /// Complete required output capacity or encoded size overflow.
    Output(SliceEncodeError),
}
impl fmt::Display for MmsSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::Output(error) => error.fmt(f),
        }
    }
}
impl Error for MmsSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::Output(error) => Some(error),
        }
    }
}
impl From<MmsError> for MmsSliceError {
    fn from(error: MmsError) -> Self {
        Self::Invalid(error)
    }
}
impl From<SliceEncodeError> for MmsSliceError {
    fn from(error: SliceEncodeError) -> Self {
        Self::Output(error)
    }
}
impl From<MmsSliceError> for MmsError {
    fn from(error: MmsSliceError) -> Self {
        match error {
            MmsSliceError::Invalid(error) => error,
            MmsSliceError::Output(error) => Self::BerSlice(error),
        }
    }
}
fn bits(tag: Tag, value: BitString<'_>, writer: &mut Writer<'_>) -> Result<(), MmsSliceError> {
    validate_bit_string(value)?;
    let length = value
        .bytes
        .len()
        .checked_add(1)
        .ok_or(SliceEncodeError::SizeOverflow)?;
    writer.header(tag, length)?;
    writer.raw(&[value.unused_bits])?;
    writer.raw(value.bytes)?;
    Ok(())
}
pub(crate) fn encode_initiate(
    tag: Tag,
    value: InitiateFields<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), MmsSliceError> {
    encode_initiate_with_parameter(
        tag,
        value,
        |writer| bits(PARAMETER_CBB, value.parameter_cbb, writer),
        writer,
    )
}
pub(crate) fn encode_initiate_with_parameter(
    tag: Tag,
    value: InitiateFields<'_>,
    parameter: impl Fn(&mut Writer<'_>) -> Result<(), MmsSliceError>,
    writer: &mut Writer<'_>,
) -> Result<(), MmsSliceError> {
    let detail = |writer: &mut Writer<'_>| {
        writer.integer(VERSION, i64::from(value.version))?;
        parameter(writer)?;
        bits(SERVICES_SUPPORTED, value.services, writer)
    };
    let fields = |writer: &mut Writer<'_>| {
        if let Some(local) = value.local_detail {
            writer.integer(LOCAL_DETAIL, i64::from(local))?;
        }
        writer.integer(MAX_OUTSTANDING_CALLING, i64::from(value.max_calling))?;
        writer.integer(MAX_OUTSTANDING_CALLED, i64::from(value.max_called))?;
        if let Some(nesting) = value.nesting {
            writer.integer(NESTING_LEVEL, i64::from(nesting))?;
        }
        let length = measured(detail)?;
        writer.header(INIT_DETAIL, length)?;
        detail(writer)
    };
    let length = measured(fields)?;
    writer.header(tag, length)?;
    fields(writer)
}
/// Encode Initiate Request with complete validation/size/capacity preflight.
/// Errors preserve every output byte; success preserves unused tail capacity.
/// ~~~
/// use openiec61850_mms::*;
/// let bits=BitString {unused_bits:0,bytes:&[]};
/// let request=InitiateRequest {local_detail_calling:None,
///     proposed_max_outstanding_calling:1,proposed_max_outstanding_called:1,
///     proposed_nesting_level:None,proposed_version:1,
///     proposed_parameter_cbb:bits,services_supported_calling:bits};
/// let mut output=[0xa5;64];
/// let length=encode_initiate_request_into(request,&mut output)?;
/// assert_eq!(decode_initiate_request(&output[..length])?,request);
/// assert!(output[length..].iter().all(|byte|*byte==0xa5));
/// # Ok::<(),Box<dyn std::error::Error>>(())
/// ~~~
/// # Errors
/// Invalid bit-string padding, encoded size overflow or complete output capacity.
pub fn encode_initiate_request_into(
    request: InitiateRequest<'_>,
    output: &mut [u8],
) -> Result<usize, MmsSliceError> {
    let value = InitiateFields {
        local_detail: request.local_detail_calling,
        max_calling: request.proposed_max_outstanding_calling,
        max_called: request.proposed_max_outstanding_called,
        nesting: request.proposed_nesting_level,
        version: request.proposed_version,
        parameter_cbb: request.proposed_parameter_cbb,
        services: request.services_supported_calling,
    };
    encode_into(output, |writer| {
        encode_initiate(INITIATE_REQUEST, value, writer)
    })
}
/// Encode Initiate Response with the same atomic validation/output guarantees.
/// # Errors
/// Invalid bit-string padding, encoded size overflow or complete output capacity.
pub fn encode_initiate_response_into(
    response: InitiateResponse<'_>,
    output: &mut [u8],
) -> Result<usize, MmsSliceError> {
    let value = InitiateFields {
        local_detail: response.local_detail_called,
        max_calling: response.negotiated_max_outstanding_calling,
        max_called: response.negotiated_max_outstanding_called,
        nesting: response.negotiated_nesting_level,
        version: response.negotiated_version,
        parameter_cbb: response.negotiated_parameter_cbb,
        services: response.services_supported_called,
    };
    encode_into(output, |writer| {
        encode_initiate(INITIATE_RESPONSE, value, writer)
    })
}
