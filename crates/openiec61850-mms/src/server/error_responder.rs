//! Explicit finite wire-error profiles above existing caller-owned service handlers.
use super::{
    BorrowedServerRequest, CallerMmsServiceAdapter, CallerMmsServiceHandler, ServerServiceLimits,
};
use crate::error_pdu::{
    ConfirmedErrorPdu, ErrorClass, ErrorPduError, ErrorPduLimits, ErrorPduSliceError, RejectPdu,
    RejectReason, ServiceError, confirmed_error_size, encode_confirmed_error_into,
    encode_reject_into, reject_size,
};
use openiec61850_ber::SliceEncodeError;

/// One explicitly declared correlated negative reply; no reason/class mapping is inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsNegativeReply {
    /// Confirmed Error containing only the supplied class and value.
    Confirmed(ErrorClass),
    /// Reject of a confirmed request (`pdu_type == 1`) with the original invoke ID.
    Reject(RejectReason),
}
impl CallerMmsNegativeReply {
    pub(super) fn size(self, id: u32, limits: ErrorPduLimits) -> Result<usize, ErrorPduSliceError> {
        match self {
            Self::Confirmed(class) => confirmed_error_size(pdu(id, class), limits),
            Self::Reject(reason) => {
                if reason.pdu_type != 1 {
                    return Err(
                        ErrorPduError::InvalidRejectReason(u32::from(reason.pdu_type)).into(),
                    );
                }
                let size = reject_size(RejectPdu {
                    original_invoke_id: Some(id),
                    reason,
                })?;
                if size > limits.max_pdu_size {
                    return Err(ErrorPduError::ResourceLimitExceeded {
                        resource: "reject PDU",
                        limit: limits.max_pdu_size,
                    }
                    .into());
                }
                Ok(size)
            }
        }
    }
    pub(super) fn encode(
        self,
        id: u32,
        limits: ErrorPduLimits,
        output: &mut [u8],
    ) -> Result<usize, ErrorPduSliceError> {
        self.size(id, limits)?;
        match self {
            Self::Confirmed(class) => encode_confirmed_error_into(pdu(id, class), limits, output),
            Self::Reject(reason) => encode_reject_into(
                RejectPdu {
                    original_invoke_id: Some(id),
                    reason,
                },
                output,
            ),
        }
    }
}
enum ReplyProfile<'a> {
    Classes(&'a [ErrorClass]),
    Replies(&'a [CallerMmsNegativeReply]),
}
impl ReplyProfile<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Classes(classes) => classes.len(),
            Self::Replies(replies) => replies.len(),
        }
    }
    fn get(&self, index: usize) -> Option<CallerMmsNegativeReply> {
        match self {
            Self::Classes(classes) => classes
                .get(index)
                .copied()
                .map(CallerMmsNegativeReply::Confirmed),
            Self::Replies(replies) => replies.get(index).copied(),
        }
    }
}

/// Application error mapping to an immutable, explicitly supplied table of error classes.
/// No normative mapping, authorization decision or disclosure of local error text is inferred.
pub trait CallerMmsErrorResponsePolicy<E> {
    /// Select a declared class/reply index after a service failure, or preserve the local error.
    /// This is called once per failed handler invocation; saved lower-queue retries do not remap.
    fn class_index(&mut self, request: BorrowedServerRequest<'_>, error: &E) -> Option<usize>;
}
impl<E, F> CallerMmsErrorResponsePolicy<E> for F
where
    F: FnMut(BorrowedServerRequest<'_>, &E) -> Option<usize>,
{
    fn class_index(&mut self, request: BorrowedServerRequest<'_>, error: &E) -> Option<usize> {
        self(request, error)
    }
}
/// Service failure without a declared mapping, or error-profile/preflight failure.
#[derive(Clone, Eq, PartialEq)]
pub enum CallerMmsErrorResponseError<E> {
    /// No mapping selected: preserve the exact local service error.
    Service(E),
    /// The application selected an index outside its declared immutable class table.
    Mapping {
        /// Original local error.
        error: E,
        /// Invalid profile index.
        index: usize,
        /// Declared class/reply count.
        classes: usize,
    },
    /// Invalid profile, complete negative PDU quota or response capacity failure.
    Negative(ErrorPduSliceError),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for CallerMmsErrorResponseError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Service(_) => f.debug_tuple("Service").field(&"[REDACTED]").finish(),
            Self::Mapping {
                error: _,
                index,
                classes,
            } => f
                .debug_struct("Mapping")
                .field("error", &"[REDACTED]")
                .field("index", index)
                .field("classes", classes)
                .finish(),
            Self::Negative(value_0) => f.debug_tuple("Negative").field(value_0).finish(),
        }
    }
}

impl<E: core::fmt::Display> core::fmt::Display for CallerMmsErrorResponseError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Service(_) => f.write_str("MMS service handler failed"),
            Self::Mapping { index, classes, .. } => write!(
                f,
                "MMS error class index {index} outside {classes} declared classes"
            ),
            Self::Negative(error) => error.fmt(f),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerMmsErrorResponseError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Service(error) | Self::Mapping { error, .. } => Some(error),
            Self::Negative(error) => Some(error),
        }
    }
}
/// Opt-in correlated Confirmed Error/Reject replies for an existing caller-memory handler.
/// Before invoking the handler, validate that every declared error reply fits the exact incoming
/// ID, response scratch and paired complete-PDU/negative limits. This protects model mutations
/// from an error envelope that cannot fit. The wrapped handler must still preflight its positive
/// replies and preserve its own model/list transaction contract. Its callback/workspace effects
/// on error cannot be rolled back. Unmapped errors remain local; malformed input never reaches
/// the handler or mapper through the typed adapter. Lower queue pressure uses the existing saved
/// reply retry path and must not cause application dispatch to run again.
pub struct CallerMmsErrorResponder<'handler, 'profile, H, P> {
    handler: &'handler mut H,
    policy: &'profile mut P,
    profile: ReplyProfile<'profile>,
    limits: ServerServiceLimits,
}
impl<'h, 'p, H: CallerMmsServiceHandler, P: CallerMmsErrorResponsePolicy<H::Error>>
    CallerMmsErrorResponder<'h, 'p, H, P>
{
    /// Bind a handler, mapping policy, finite class table and exact adapter limits without writes.
    /// Error replies contain only the supplied class/value and original invoke ID, without local
    /// names/text or guessed per-member results. Validate normative mappings independently.
    /// # Errors
    /// Empty class table, zero PDU limits or invalid declared class encoding.
    pub fn new(
        handler: &'h mut H,
        policy: &'p mut P,
        classes: &'p [ErrorClass],
        limits: ServerServiceLimits,
    ) -> Result<Self, CallerMmsErrorResponseError<H::Error>> {
        Self::bind(handler, policy, ReplyProfile::Classes(classes), &limits)
    }
    /// Bind a mixed Confirmed Error/Reject profile without allocation or callbacks.
    /// The existing policy's `class_index` selects a reply index. Reject retains the original
    /// invoke ID. Every declared reply must fit before dispatch, even if another is selected.
    /// This is explicit application mapping; malformed input remains the typed adapter's error.
    /// # Errors
    /// Empty profile, zero PDU limits or invalid class/reason encoding.
    pub fn new_replies(
        handler: &'h mut H,
        policy: &'p mut P,
        replies: &'p [CallerMmsNegativeReply],
        limits: ServerServiceLimits,
    ) -> Result<Self, CallerMmsErrorResponseError<H::Error>> {
        Self::bind(handler, policy, ReplyProfile::Replies(replies), &limits)
    }
    fn bind(
        handler: &'h mut H,
        policy: &'p mut P,
        profile: ReplyProfile<'p>,
        limits: &ServerServiceLimits,
    ) -> Result<Self, CallerMmsErrorResponseError<H::Error>> {
        if profile.len() == 0 || limits.max_pdu_size == 0 || limits.negative.max_pdu_size == 0 {
            return Err(CallerMmsErrorResponseError::Negative(
                ErrorPduError::MissingField("nonempty MMS wire-error profile").into(),
            ));
        }
        for index in 0..profile.len() {
            profile
                .get(index)
                .expect("profile index")
                .size(
                    0,
                    ErrorPduLimits {
                        max_pdu_size: usize::MAX,
                        ..limits.negative
                    },
                )
                .map_err(CallerMmsErrorResponseError::Negative)?;
        }
        Ok(Self {
            handler,
            policy,
            profile,
            limits: *limits,
        })
    }
    /// Typed adapter paired with the responder's original full-PDU and service quotas.
    pub fn adapter(&mut self) -> CallerMmsServiceAdapter<'_, Self> {
        CallerMmsServiceAdapter::new(self, self.limits)
    }
}
impl<H: CallerMmsServiceHandler, P: CallerMmsErrorResponsePolicy<H::Error>> CallerMmsServiceHandler
    for CallerMmsErrorResponder<'_, '_, H, P>
{
    type Error = CallerMmsErrorResponseError<H::Error>;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        let limits = ErrorPduLimits {
            max_pdu_size: self
                .limits
                .max_pdu_size
                .min(self.limits.negative.max_pdu_size),
            ..self.limits.negative
        };
        for index in 0..self.profile.len() {
            let required = self
                .profile
                .get(index)
                .expect("profile index")
                .size(request.invoke_id, limits)
                .map_err(CallerMmsErrorResponseError::Negative)?;
            if required > output.len() {
                return Err(CallerMmsErrorResponseError::Negative(
                    SliceEncodeError::BufferTooSmall { required }.into(),
                ));
            }
        }
        match self.handler.handle_service(request, output) {
            Ok(length) => Ok(length),
            Err(error) => {
                let Some(index) = self.policy.class_index(request, &error) else {
                    return Err(CallerMmsErrorResponseError::Service(error));
                };
                let Some(reply) = self.profile.get(index) else {
                    return Err(CallerMmsErrorResponseError::Mapping {
                        error,
                        index,
                        classes: self.profile.len(),
                    });
                };
                reply
                    .encode(request.invoke_id, limits, output)
                    .map_err(CallerMmsErrorResponseError::Negative)
            }
        }
    }
}
fn pdu(invoke_id: u32, error_class: ErrorClass) -> ConfirmedErrorPdu<'static> {
    ConfirmedErrorPdu {
        invoke_id,
        modifier_position: None,
        service_error: ServiceError {
            error_class,
            additional_code: None,
            additional_description: None,
            service_specific_information: None,
        },
    }
}
