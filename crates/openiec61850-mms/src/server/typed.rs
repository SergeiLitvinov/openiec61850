//! Typed caller-memory dispatch using the shared service codecs and raw server association.
use super::{CallerConfirmedPduHandler, ServerError, validate_response};
use crate::{
    confirmed::{self, ConfirmedDecodeLimits, ConfirmedError},
    error_pdu::{self, ErrorPduError, ErrorPduLimits},
    file_service::{self, FileError},
    journal,
    runner::{BorrowedMmsRequest, MmsOperation, MmsResponseLimits},
    services::{self, ServiceError},
    variable_access::{self, VariableAccessError, type_description},
};
use core::{error::Error, fmt};
use openiec61850_ber::{Class, Tag};

mod request_reject;
pub use request_reject::{
    CallerMmsRequestRejectAdapter, CallerMmsRequestRejectError, CallerMmsRequestRejectPolicy,
};

/// Whole-PDU and service-specific bounds for typed server input and output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerServiceLimits {
    /// Maximum complete request/response bytes, also bounded by negotiated association policy.
    pub max_pdu_size: usize,
    /// Confirmed envelope and Identify string bounds.
    pub confirmed: ConfirmedDecodeLimits,
    /// Service payload bounds; journal tagging is an explicit application choice.
    pub services: MmsResponseLimits,
    /// Confirmed Error description and opaque-information bounds.
    pub negative: ErrorPduLimits,
}
impl Default for ServerServiceLimits {
    fn default() -> Self {
        Self {
            max_pdu_size: 65_536,
            confirmed: ConfirmedDecodeLimits::default(),
            services: MmsResponseLimits::default(),
            negative: ErrorPduLimits::default(),
        }
    }
}
/// Completely validated request borrowing the immutable incoming PDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedServerRequest<'a> {
    /// Invocation to echo in the response.
    pub invoke_id: u32,
    /// Supported typed service; this adapter never produces the opaque Raw variant.
    pub value: BorrowedMmsRequest<'a>,
}
/// Service validation failure; no application callback is invoked on invalid input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerServiceError {
    /// Envelope, PDU quota, correlation or response length failure.
    Server(ServerError),
    /// Initial service validation failure.
    Service(ServiceError),
    /// Variable/type/journal validation failure.
    VariableAccess(VariableAccessError),
    /// File validation failure.
    File(FileError),
    /// Bounded negative response validation failure.
    Negative(ErrorPduError),
    /// Service is outside the supported typed profile; no opaque fallback is made.
    UnsupportedService(Tag),
    /// The response service differs from the original request contract.
    UnexpectedResponse {
        /// Saved original operation.
        expected: MmsOperation,
        /// Received response service tag.
        actual: Tag,
    },
    /// Read/Write result count differs from the request-derived count.
    ResultCount {
        /// Required results.
        expected: usize,
        /// Actual results.
        actual: usize,
    },
}
impl fmt::Display for ServerServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server(e) => e.fmt(f),
            Self::Service(e) => e.fmt(f),
            Self::VariableAccess(e) => e.fmt(f),
            Self::File(e) => e.fmt(f),
            Self::Negative(e) => e.fmt(f),
            Self::UnsupportedService(tag) => write!(f, "unsupported typed MMS request {tag:?}"),
            Self::UnexpectedResponse { expected, actual } => {
                write!(f, "MMS response {actual:?} differs from {expected:?}")
            }
            Self::ResultCount { expected, actual } => {
                write!(f, "MMS response has {actual} results, expected {expected}")
            }
        }
    }
}
impl Error for ServerServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Server(e) => Some(e),
            Self::Service(e) => Some(e),
            Self::VariableAccess(e) => Some(e),
            Self::File(e) => Some(e),
            Self::Negative(e) => Some(e),
            _ => None,
        }
    }
}
impl From<ConfirmedError> for ServerServiceError {
    fn from(e: ConfirmedError) -> Self {
        Self::Server(ServerError::Confirmed(e))
    }
}
impl From<ServiceError> for ServerServiceError {
    fn from(e: ServiceError) -> Self {
        Self::Service(e)
    }
}
impl From<VariableAccessError> for ServerServiceError {
    fn from(e: VariableAccessError) -> Self {
        Self::VariableAccess(e)
    }
}
impl From<FileError> for ServerServiceError {
    fn from(e: FileError) -> Self {
        Self::File(e)
    }
}
impl From<ErrorPduError> for ServerServiceError {
    fn from(e: ErrorPduError) -> Self {
        Self::Negative(e)
    }
}
fn pdu_bound(bytes: &[u8], limits: &ServerServiceLimits) -> Result<(), ServerServiceError> {
    if bytes.len() > limits.max_pdu_size {
        return Err(ServerServiceError::Server(ServerError::ConfirmedPduLimit(
            limits.max_pdu_size,
        )));
    }
    Ok(())
}
fn name_request<'a>(
    input: &'a [u8],
    limits: &ServerServiceLimits,
) -> Result<BorrowedMmsRequest<'a>, ServerServiceError> {
    let request = services::decode_get_name_list_request(input)?.1;
    let max = limits.services.names.max_identifier_length;
    let check = |name: &[u8]| {
        if name.len() > max {
            Err(ServerServiceError::Service(
                ServiceError::ResourceLimitExceeded {
                    resource: "identifier length",
                    limit: max,
                },
            ))
        } else {
            Ok(())
        }
    };
    if let services::ObjectScope::DomainSpecific(name) = request.object_scope {
        check(name)?;
    }
    if let Some(name) = request.continue_after {
        check(name)?;
    }
    Ok(BorrowedMmsRequest::GetNameList(request))
}
/// Decode a complete supported request before exposing any nested application/wire views.
/// # Errors
/// Unsupported service, malformed fields/Data/selection or exceeded quotas.
pub fn decode_server_request<'a>(
    input: &'a [u8],
    limits: &ServerServiceLimits,
) -> Result<BorrowedServerRequest<'a>, ServerServiceError> {
    pdu_bound(input, limits)?;
    let pdu = confirmed::decode_confirmed_request_with_limits(input, limits.confirmed)?;
    let variable_limits = limits.services.variables;
    let value = match pdu.service.tag_number {
        0 => BorrowedMmsRequest::Status(services::decode_status_request(input)?.1),
        1 => name_request(input, limits)?,
        2 => {
            confirmed::decode_identify_request(input)?;
            BorrowedMmsRequest::Identify
        }
        4 => BorrowedMmsRequest::Read(
            variable_access::decode_read_request_borrowed_with_limits(input, variable_limits)?.1,
        ),
        5 => BorrowedMmsRequest::Write(
            variable_access::decode_write_request_borrowed_with_limits(input, variable_limits)?.1,
        ),
        6 => BorrowedMmsRequest::GetVariableAccessAttributes {
            name: type_description::decode_request(input, limits.services.types)?.1,
            limits: limits.services.types,
        },
        11 => BorrowedMmsRequest::DefineNamedVariableList(
            variable_access::decode_define_named_variable_list_request_borrowed(
                input,
                variable_limits,
            )?
            .1,
        ),
        12 => BorrowedMmsRequest::GetNamedVariableListAttributes(
            variable_access::decode_get_named_variable_list_attributes_request_borrowed(
                input,
                variable_limits,
            )?
            .1,
        ),
        13 => BorrowedMmsRequest::DeleteNamedVariableList(
            variable_access::decode_delete_named_variable_list_request_borrowed(
                input,
                variable_limits,
            )?
            .1,
        ),
        65 => BorrowedMmsRequest::ReadJournal {
            query: journal::decode_read_journal_request_borrowed(input, limits.services.journal)?.1,
            limits: limits.services.journal,
        },
        46 | 72..=77 => BorrowedMmsRequest::File {
            request: file_service::decode_file_request_borrowed(input, limits.services.files)?.1,
            limits: limits.services.files,
        },
        _ => {
            return Err(ServerServiceError::UnsupportedService(Tag::new(
                Class::ContextSpecific,
                pdu.service.constructed,
                pdu.service.tag_number,
            )));
        }
    };
    Ok(BorrowedServerRequest {
        invoke_id: pdu.invoke_id,
        value,
    })
}
fn count(expected: Option<usize>, actual: usize) -> Result<(), ServerServiceError> {
    if let Some(expected) = expected
        && expected != actual
    {
        return Err(ServerServiceError::ResultCount { expected, actual });
    }
    Ok(())
}
fn validate_positive(
    input: &[u8],
    operation: MmsOperation,
    read_request: Option<variable_access::BorrowedReadRequest<'_>>,
    limits: &ServerServiceLimits,
) -> Result<(), ServerServiceError> {
    let pdu = confirmed::decode_confirmed_response_with_limits(input, limits.confirmed)?;
    let actual = Tag::new(
        Class::ContextSpecific,
        pdu.service.constructed,
        pdu.service.tag_number,
    );
    if !operation.matches_service(actual) {
        return Err(ServerServiceError::UnexpectedResponse {
            expected: operation,
            actual,
        });
    }
    let bounds = limits.services;
    match operation {
        MmsOperation::Raw { .. } => return Err(ServerServiceError::UnsupportedService(actual)),
        MmsOperation::Identify => {
            confirmed::decode_identify_response_with_limits(input, limits.confirmed)?;
        }
        MmsOperation::Status => {
            services::decode_status_response(input)?;
        }
        MmsOperation::GetNameList => {
            services::decode_get_name_list_response_borrowed_with_limits(input, bounds.names)?;
        }
        MmsOperation::Read { expected_count } => {
            let response = variable_access::decode_read_response_with_specification_borrowed(
                input,
                bounds.variables,
            )?
            .1;
            count(expected_count, response.results.len())?;
            if let Some(read) = read_request
                && matches!(
                    read.variables,
                    variable_access::BorrowedVariableAccess::ListOfVariables(_)
                )
                && response
                    .variables
                    .is_some_and(|variables| variables != read.variables)
            {
                return Err(VariableAccessError::ReadSpecificationMismatch.into());
            }
            if read_request.is_some_and(|read| read.specification_with_result)
                && response.variables.is_none()
            {
                return Err(variable_access::VariableAccessError::MissingField(
                    "requested Read specification",
                )
                .into());
            }
        }
        MmsOperation::Write { expected_count } => {
            let results = variable_access::decode_write_response_borrowed_with_limits(
                input,
                bounds.variables,
            )?
            .1;
            count(Some(expected_count), results.len())?;
        }
        MmsOperation::GetVariableAccessAttributes => {
            type_description::decode_response_borrowed(input, bounds.types)?;
        }
        MmsOperation::DefineNamedVariableList => {
            variable_access::decode_define_named_variable_list_response(input)?;
        }
        MmsOperation::GetNamedVariableListAttributes => {
            variable_access::decode_get_named_variable_list_attributes_response_borrowed(
                input,
                bounds.variables,
            )?;
        }
        MmsOperation::DeleteNamedVariableList => {
            variable_access::decode_delete_named_variable_list_response(input)?;
        }
        MmsOperation::ReadJournal => {
            journal::decode_read_journal_borrowed(input, bounds.journal)?;
        }
        MmsOperation::File(_) => {
            file_service::decode_file_response_borrowed(input, bounds.files)?;
        }
    }
    Ok(())
}
/// Validate the complete handler response using the original request service/count and invoke ID.
/// Correlated Confirmed Error/Reject outcomes are permitted; no failure publishes output.
/// # Errors
/// Correlation/service/count mismatch, malformed fields/Data, response quotas or unsupported Raw.
pub fn validate_server_response(
    request: BorrowedServerRequest<'_>,
    response: &[u8],
    limits: &ServerServiceLimits,
) -> Result<(), ServerServiceError> {
    if let BorrowedMmsRequest::Raw(service) = request.value {
        return Err(ServerServiceError::UnsupportedService(Tag::new(
            Class::ContextSpecific,
            service.constructed,
            service.tag_number,
        )));
    }
    pdu_bound(response, limits)?;
    validate_response(request.invoke_id, response).map_err(ServerServiceError::Server)?;
    if response.first() == Some(&0xa2) {
        error_pdu::decode_confirmed_error_with_limits(response, limits.negative)?;
    } else if response.first() == Some(&0xa4) {
        let reject = error_pdu::decode_reject(response)?;
        if reject.reason.pdu_type != 1 {
            return Err(ServerServiceError::Negative(ErrorPduError::MissingField(
                "confirmed-request reject reason",
            )));
        }
    } else {
        validate_positive(
            response,
            request.value.operation(),
            if let BorrowedMmsRequest::Read(read) = request.value {
                Some(read)
            } else {
                None
            },
            limits,
        )?;
    }
    Ok(())
}
/// Application handler receiving a validated borrowed request and explicit response scratch.
/// Scratch and application effects may change on failure; effects are not rolled back.
pub trait CallerMmsServiceHandler {
    /// Application error, including encoding or insufficient scratch storage.
    type Error;
    /// Process a typed request and write a complete response PDU.
    /// # Errors
    /// Application errors; the adapter validates the full response before publication.
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        response: &mut [u8],
    ) -> Result<usize, Self::Error>;
}
impl<F, E> CallerMmsServiceHandler for F
where
    F: FnMut(BorrowedServerRequest<'_>, &mut [u8]) -> Result<usize, E>,
{
    type Error = E;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        response: &mut [u8],
    ) -> Result<usize, E> {
        self(request, response)
    }
}
/// Typed request/response validation or application handler failure.
#[derive(Clone, Eq, PartialEq)]
pub enum TypedMmsHandlerError<E> {
    /// Invalid/unsupported request or invalid handler response.
    Validation(ServerServiceError),
    /// Application failure after request validation.
    Handler(E),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for TypedMmsHandlerError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Validation(value_0) => f.debug_tuple("Validation").field(value_0).finish(),
            Self::Handler(_) => f.debug_tuple("Handler").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: fmt::Display> fmt::Display for TypedMmsHandlerError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(e) => e.fmt(f),
            Self::Handler(_) => f.write_str("typed MMS handler failed"),
        }
    }
}
impl<E: Error + 'static> Error for TypedMmsHandlerError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Validation(e) => Some(e),
            Self::Handler(e) => Some(e),
        }
    }
}
/// Allocation-free adapter usable with the existing association and composed polling dispatch.
/// No model, authorization policy, side-effect rollback, automatic negative mapping or replay is installed.
/// ```
/// use openiec61850_mms::{server::*, runner::BorrowedMmsRequest, confirmed::*};
/// let mut handler = |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
///     assert_eq!(request.value, BorrowedMmsRequest::Identify);
///     encode_identify_response_into(request.invoke_id, IdentifyResponse {
///         vendor_name: b"device", model_name: b"IED", revision: b"1",
///     }, output)
/// };
/// let mut adapter = CallerMmsServiceAdapter::new(&mut handler, ServerServiceLimits::default());
/// let mut input = [0; 32];
/// let count = encode_identify_request_into(7, &mut input)?;
/// let mut output = [0; 128];
/// let length = adapter.handle_pdu(&input[..count], &mut output)?;
/// assert_eq!(decode_identify_response(&output[..length])?.0, 7);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CallerMmsServiceAdapter<'a, H> {
    handler: &'a mut H,
    limits: ServerServiceLimits,
}
impl<'a, H> CallerMmsServiceAdapter<'a, H> {
    /// Borrow an application handler with explicit request/response quotas.
    pub const fn new(handler: &'a mut H, limits: ServerServiceLimits) -> Self {
        Self { handler, limits }
    }
}
impl<H: CallerMmsServiceHandler> CallerConfirmedPduHandler for CallerMmsServiceAdapter<'_, H> {
    type Error = TypedMmsHandlerError<H::Error>;
    fn handle_pdu(&mut self, input: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        let request =
            decode_server_request(input, &self.limits).map_err(TypedMmsHandlerError::Validation)?;
        self.handle_validated(request, response)
    }
}
impl<H: CallerMmsServiceHandler> CallerMmsServiceAdapter<'_, H> {
    fn handle_validated(
        &mut self,
        request: BorrowedServerRequest<'_>,
        response: &mut [u8],
    ) -> Result<usize, TypedMmsHandlerError<H::Error>> {
        let capacity = response.len().min(self.limits.max_pdu_size);
        let response = &mut response[..capacity];
        let length = self
            .handler
            .handle_service(request, response)
            .map_err(TypedMmsHandlerError::Handler)?;
        let bytes = response.get(..length).ok_or_else(|| {
            TypedMmsHandlerError::Validation(ServerServiceError::Server(
                ServerError::InvalidResponseLength {
                    returned: length,
                    capacity: response.len(),
                },
            ))
        })?;
        validate_server_response(request, bytes, &self.limits)
            .map_err(TypedMmsHandlerError::Validation)?;
        Ok(length)
    }
}
