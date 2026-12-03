//! Explicit correlated Reject policy for complete envelopes with invalid service payloads.
use super::{
    CallerConfirmedPduHandler, CallerMmsServiceAdapter, CallerMmsServiceHandler,
    ServerServiceError, TypedMmsHandlerError, decode_server_request, pdu_bound,
};
use crate::{
    confirmed,
    error_pdu::{self, ErrorPduError, ErrorPduLimits},
};
use crate::{
    confirmed::ConfirmedPdu, error_pdu::ErrorPduSliceError, server::CallerMmsNegativeReply,
};
use core::{error::Error, fmt};

/// Explicit rejection mapping after typed decoding fails but bounded envelope validation succeeds.
/// The envelope's service contents are unvalidated bytes, never a typed application request.
pub trait CallerMmsRequestRejectPolicy {
    /// Select a declared reason index, or retain the original local validation error.
    /// No normative reason or permission is inferred. Called once after full reply preflight.
    fn reason_index(
        &mut self,
        envelope: ConfirmedPdu<'_>,
        error: &ServerServiceError,
    ) -> Option<usize>;
}
impl<F> CallerMmsRequestRejectPolicy for F
where
    F: FnMut(ConfirmedPdu<'_>, &ServerServiceError) -> Option<usize>,
{
    fn reason_index(
        &mut self,
        envelope: ConfirmedPdu<'_>,
        error: &ServerServiceError,
    ) -> Option<usize> {
        self(envelope, error)
    }
}
/// Typed application failure, rejection-profile failure or invalid explicit mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsRequestRejectError<E> {
    /// Original validation or application error; application failures are never remapped here.
    Typed(TypedMmsHandlerError<E>),
    /// Exact output capacity, profile choice or complete negative/PDU quota failure.
    Negative(ErrorPduSliceError),
    /// Mapping index outside the immutable reason profile, preserving the original cause.
    Mapping {
        /// Original service validation failure.
        error: ServerServiceError,
        /// Selected invalid index.
        index: usize,
        /// Declared reasons.
        reasons: usize,
    },
}
impl<E: fmt::Display> fmt::Display for CallerMmsRequestRejectError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Typed(error) => error.fmt(f),
            Self::Negative(error) => error.fmt(f),
            Self::Mapping { index, reasons, .. } => write!(
                f,
                "MMS request Reject index {index} outside {reasons} reasons"
            ),
        }
    }
}
impl<E: Error + 'static> Error for CallerMmsRequestRejectError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Typed(error) => Some(error),
            Self::Negative(error) => Some(error),
            Self::Mapping { error, .. } => Some(error),
        }
    }
}
/// Optional request-validation Reject stage around the existing typed adapter.
/// Only complete bounded confirmed-request envelopes qualify. Broken outer BER, unknown
/// invocation identity and envelope/PDU byte-limit failures remain local. Valid requests use
/// the original typed handler and response validation; application failures are not remapped.
/// No allocation, automatic reasons, uncorrelated Reject or association teardown is installed.
pub struct CallerMmsRequestRejectAdapter<'h, 'p, H, P> {
    adapter: CallerMmsServiceAdapter<'h, H>,
    policy: &'p mut P,
    reasons: &'p [error_pdu::RejectReason],
}
impl<'h, H> CallerMmsServiceAdapter<'h, H> {
    /// Add an explicit request-validation Reject profile while retaining the adapter's quotas.
    /// Every reason must target confirmed requests (`pdu_type == 1`). Construction invokes no
    /// handler/policy. Invalid reasons or zero byte limits reject the whole profile.
    /// # Errors
    /// Empty/invalid profile or zero full-PDU/negative limits.
    pub fn with_request_rejects<'p, P: CallerMmsRequestRejectPolicy>(
        self,
        policy: &'p mut P,
        reasons: &'p [error_pdu::RejectReason],
    ) -> Result<CallerMmsRequestRejectAdapter<'h, 'p, H, P>, ErrorPduSliceError> {
        if reasons.is_empty()
            || self.limits.max_pdu_size == 0
            || self.limits.negative.max_pdu_size == 0
        {
            return Err(ErrorPduError::MissingField("nonempty request Reject profile").into());
        }
        for reason in reasons {
            CallerMmsNegativeReply::Reject(*reason).size(
                0,
                ErrorPduLimits {
                    max_pdu_size: usize::MAX,
                    ..self.limits.negative
                },
            )?;
        }
        Ok(CallerMmsRequestRejectAdapter {
            adapter: self,
            policy,
            reasons,
        })
    }
}
impl<H: CallerMmsServiceHandler, P: CallerMmsRequestRejectPolicy> CallerConfirmedPduHandler
    for CallerMmsRequestRejectAdapter<'_, '_, H, P>
{
    type Error = CallerMmsRequestRejectError<H::Error>;
    fn handle_pdu(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize, Self::Error> {
        let error = match decode_server_request(input, &self.adapter.limits) {
            Ok(request) => {
                return self
                    .adapter
                    .handle_validated(request, output)
                    .map_err(CallerMmsRequestRejectError::Typed);
            }
            Err(error) => error,
        };
        let local =
            || CallerMmsRequestRejectError::Typed(TypedMmsHandlerError::Validation(error.clone()));
        pdu_bound(input, &self.adapter.limits).map_err(|_| local())?;
        let envelope =
            confirmed::decode_confirmed_request_with_limits(input, self.adapter.limits.confirmed)
                .map_err(|_| local())?;
        let limits = ErrorPduLimits {
            max_pdu_size: self
                .adapter
                .limits
                .max_pdu_size
                .min(self.adapter.limits.negative.max_pdu_size),
            ..self.adapter.limits.negative
        };
        for reason in self.reasons {
            let required = CallerMmsNegativeReply::Reject(*reason)
                .size(envelope.invoke_id, limits)
                .map_err(CallerMmsRequestRejectError::Negative)?;
            if required > output.len() {
                return Err(CallerMmsRequestRejectError::Negative(
                    openiec61850_ber::SliceEncodeError::BufferTooSmall { required }.into(),
                ));
            }
        }
        let Some(index) = self.policy.reason_index(envelope, &error) else {
            return Err(local());
        };
        let Some(reason) = self.reasons.get(index) else {
            return Err(CallerMmsRequestRejectError::Mapping {
                error,
                index,
                reasons: self.reasons.len(),
            });
        };
        CallerMmsNegativeReply::Reject(*reason)
            .encode(envelope.invoke_id, limits, output)
            .map_err(CallerMmsRequestRejectError::Negative)
    }
}
