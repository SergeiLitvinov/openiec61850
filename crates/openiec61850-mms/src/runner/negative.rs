//! Correlated negative MMS outcomes. ISO 9506-2:2003 Ed.2; PROVISIONAL.
use super::{MmsRunner, MmsRunnerError};
use crate::error_pdu::{
    ErrorClass, ErrorPduError, RejectReason, ServiceError, decode_confirmed_error, decode_reject,
};
use alloc::vec::Vec;
use core::fmt;

/// Owned negative response detached from the receive buffer.
#[derive(Clone, Eq, PartialEq)]
pub enum NegativeResponse {
    /// The peer completed the request with a service error.
    Service {
        /// Failed modifier position, if supplied.
        modifier_position: Option<u32>,
        /// Standard error class and value.
        error_class: ErrorClass,
        /// Implementation-specific numeric code.
        additional_code: Option<i64>,
        /// Bounded description wire octets.
        additional_description: Option<Vec<u8>>,
        /// Bounded opaque service-specific information.
        service_specific_information: Option<Vec<u8>>,
    },
    /// Peer rejected this Confirmed-RequestPDU.
    Rejected(RejectReason),
}
impl fmt::Debug for NegativeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(reason) => f.debug_tuple("Rejected").field(reason).finish(),
            Self::Service {
                modifier_position,
                error_class,
                additional_code,
                additional_description,
                service_specific_information,
            } => {
                let mut debug = f.debug_struct("Service");
                debug.field("modifier_position", modifier_position);
                ServiceError {
                    error_class: *error_class,
                    additional_code: *additional_code,
                    additional_description: additional_description.as_deref(),
                    service_specific_information: service_specific_information.as_deref(),
                }
                .debug_fields(&mut debug);
                debug.finish()
            }
        }
    }
}
impl MmsRunner {
    /// Validate a negative response and retire exactly its outstanding typed request.
    ///
    /// Rejects without an invoke ID, or for a PDU category other than confirmed-request,
    /// cannot complete a request. Codec defaults and the negotiated PDU bound apply.
    ///
    /// # Errors
    /// Malformed, uncorrelated, untyped, expired or inappropriate-role responses preserve
    /// the operation until the caller explicitly tears down or expires it.
    pub fn accept_negative_response<E>(
        &mut self,
        data: &[u8],
        now: u64,
    ) -> Result<(u32, NegativeResponse), MmsRunnerError<E>> {
        self.require_pdu_len(data.len())?;
        let (id, value) = match data.first() {
            Some(0xa2) => {
                let pdu = decode_confirmed_error(data).map_err(MmsRunnerError::Negative)?;
                let error = pdu.service_error;
                (
                    pdu.invoke_id,
                    NegativeResponse::Service {
                        modifier_position: pdu.modifier_position,
                        error_class: error.error_class,
                        additional_code: error.additional_code,
                        additional_description: error.additional_description.map(<[u8]>::to_vec),
                        service_specific_information: error
                            .service_specific_information
                            .map(<[u8]>::to_vec),
                    },
                )
            }
            Some(0xa4) => {
                let pdu = decode_reject(data).map_err(MmsRunnerError::Negative)?;
                if pdu.reason.pdu_type != 1 {
                    return Err(MmsRunnerError::UnexpectedOperation);
                }
                let id = pdu
                    .original_invoke_id
                    .ok_or(MmsRunnerError::UnexpectedOperation)?;
                (id, NegativeResponse::Rejected(pdu.reason))
            }
            _ => {
                return Err(MmsRunnerError::Negative(ErrorPduError::MissingField(
                    "negative response",
                )));
            }
        };
        if !self.typed_operations.contains_key(&id) {
            return Err(MmsRunnerError::UnexpectedOperation);
        }
        self.complete_typed(id, now)?;
        Ok((id, value))
    }
}
