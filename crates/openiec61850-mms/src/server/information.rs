//! Explicit public MMS identity/status over an existing caller-owned service composition.
use super::{
    BorrowedServerRequest, CallerMmsServiceAdapter, CallerMmsServiceHandler, ServerServiceLimits,
};
use crate::{
    confirmed::{self, ConfirmedSliceError, IdentifyResponse},
    runner::BorrowedMmsRequest,
    services::{self, ServiceError, StatusResponse},
};

/// Information codec failure or unchanged delegated service error.
#[derive(Clone, Eq, PartialEq)]
pub enum CallerMmsInformationError<E> {
    /// Identify encoding failed before output mutation.
    Identify(ConfirmedSliceError),
    /// Status encoding failed before output mutation.
    Status(ServiceError),
    /// Original protected handler refused the request.
    Service(E),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for CallerMmsInformationError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Identify(value_0) => f.debug_tuple("Identify").field(value_0).finish(),
            Self::Status(value_0) => f.debug_tuple("Status").field(value_0).finish(),
            Self::Service(_) => f.debug_tuple("Service").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: core::fmt::Display> core::fmt::Display for CallerMmsInformationError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Identify(e) => e.fmt(f),
            Self::Status(e) => e.fmt(f),
            Self::Service(_) => f.write_str("MMS information service handler failed"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerMmsInformationError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Identify(e) => Some(e),
            Self::Status(e) => Some(e),
            Self::Service(e) => Some(e),
        }
    }
}

/// Add explicitly public Identify/Status to the original protected data/discovery handler.
/// No model, transport, allocator or second protocol state machine is created. Construction
/// deliberately opts into disclosure of these fields to any peer admitted by the association;
/// use an application policy wrapper instead when identity/status need per-peer authorization.
/// The application supplies real status; no device health or standard edition is inferred.
/// This is a service composition, not a complete IEC 61850 IED/control/report runtime.
pub struct CallerMmsInformationServices<'a, H> {
    handler: H,
    identity: IdentifyResponse<'a>,
    status: StatusResponse<'a>,
    limits: ServerServiceLimits,
}
impl<'a, H: CallerMmsServiceHandler> CallerMmsInformationServices<'a, H> {
    /// Compose an existing handler with explicitly published identity/status and paired quotas.
    /// References are borrowed; no validation, callback, allocation or mutation takes place.
    /// Use limits from the underlying composition and bound them by negotiated PDU capacity.
    pub const fn new(
        handler: H,
        identity: IdentifyResponse<'a>,
        status: StatusResponse<'a>,
        limits: ServerServiceLimits,
    ) -> Self {
        Self {
            handler,
            identity,
            status,
            limits,
        }
    }
    /// Replace application health information between polling turns without touching model data.
    pub fn set_status(&mut self, status: StatusResponse<'a>) {
        self.status = status;
    }
    /// Trusted access to the original service owner, including its physical update API.
    pub fn services_mut(&mut self) -> &mut H {
        &mut self.handler
    }
    /// Recover the original owner without changing model, policy or association lifetime.
    pub fn into_services(self) -> H {
        self.handler
    }
    /// Decode requests and validate replies with the shared typed adapter and original quotas.
    pub fn adapter(&mut self) -> CallerMmsServiceAdapter<'_, Self> {
        let limits = self.limits;
        CallerMmsServiceAdapter::new(self, limits)
    }
}
impl<H: CallerMmsServiceHandler> CallerMmsServiceHandler for CallerMmsInformationServices<'_, H> {
    type Error = CallerMmsInformationError<H::Error>;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        let capacity = output.len().min(self.limits.max_pdu_size);
        let output = &mut output[..capacity];
        match request.value {
            BorrowedMmsRequest::Identify => {
                confirmed::encode_identify_response_into(request.invoke_id, self.identity, output)
                    .map_err(CallerMmsInformationError::Identify)
            }
            BorrowedMmsRequest::Status(_) => {
                services::encode_status_response_into(request.invoke_id, self.status, output)
                    .map_err(CallerMmsInformationError::Status)
            }
            _ => self
                .handler
                .handle_service(request, output)
                .map_err(CallerMmsInformationError::Service),
        }
    }
}
