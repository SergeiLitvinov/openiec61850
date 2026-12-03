//! Tracked server requests which span several event-loop turns.
use super::{Endpoint, MmsRunner, MmsRunnerError, ServerState};
use crate::confirmed::{decode_confirmed_request, decode_confirmed_response};
use crate::error_pdu::decode_confirmed_error;
use alloc::vec::Vec;

impl MmsRunner {
    /// Reserve an incoming request until complete_deferred_response is called.
    /// The caller owns its bounded state and deadline; disconnect releases protocol state.
    /// # Errors
    /// Invalid request, association state, duplicate invoke ID or negotiated quota.
    pub fn begin_deferred_request<E>(&mut self, request: &[u8]) -> Result<u32, MmsRunnerError<E>> {
        self.check_server_deferred_receive(request.len())?;
        let id = decode_confirmed_request(request)
            .map_err(|_| MmsRunnerError::InvalidResponse)?
            .invoke_id;
        let Endpoint::Server { active, .. } = &mut self.endpoint else {
            unreachable!()
        };
        active
            .register_incoming(id)
            .map_err(MmsRunnerError::Server)?;
        Ok(id)
    }
    /// Queue a server-initiated request with a separately negotiated outgoing invoke slot.
    /// # Errors
    /// Invalid request, duplicate ID, local/peer size bound or transport queue failure.
    /// Rejected admission does not consume an outgoing invoke slot.
    pub fn queue_server_request<E>(&mut self, request: &[u8]) -> Result<u32, MmsRunnerError<E>> {
        self.check_server_deferred()?;
        self.check_server_transmit_len(request.len())?;
        let id = decode_confirmed_request(request)
            .map_err(|_| MmsRunnerError::InvalidResponse)?
            .invoke_id;
        let Endpoint::Server { active, .. } = &mut self.endpoint else {
            unreachable!()
        };
        active
            .register_outgoing(id)
            .map_err(MmsRunnerError::Server)?;
        if let Err(error) = self.acse.queue_data(request) {
            let _ = active.complete_outgoing(id);
            return Err(MmsRunnerError::Acse(error));
        }
        Ok(id)
    }
    /// Release the outgoing invoke slot after the application validates service and payload.
    /// # Errors
    /// Invalid response or unknown invocation; no unrelated slot is released.
    pub fn complete_server_request<E>(
        &mut self,
        response: &[u8],
    ) -> Result<u32, MmsRunnerError<E>> {
        let id = self.validate_server_response(response)?;
        let Endpoint::Server { active, .. } = &mut self.endpoint else {
            unreachable!()
        };
        active
            .complete_outgoing(id)
            .map_err(MmsRunnerError::Server)?;
        Ok(id)
    }
    /// Validate local receive capacity, confirmed envelope and original outgoing invocation
    /// before an application consumes a reverse reply. Does not retire the invocation;
    /// validate its service/payload before calling complete_server_request.
    /// # Errors
    /// Invalid lifecycle, oversized/malformed reply or unknown outgoing ID, without mutation.
    pub fn validate_server_response<E>(
        &mut self,
        response: &[u8],
    ) -> Result<u32, MmsRunnerError<E>> {
        self.check_server_deferred_receive(response.len())?;
        let id = if response.first() == Some(&0xa4) {
            let reject =
                crate::error_pdu::decode_reject(response).map_err(MmsRunnerError::Negative)?;
            reject
                .original_invoke_id
                .filter(|_| reject.reason.pdu_type == 1)
                .ok_or(MmsRunnerError::InvalidResponse)?
        } else {
            response_id(response)?
        };
        let Endpoint::Server { active, .. } = &mut self.endpoint else {
            unreachable!()
        };
        active
            .require_outgoing(id)
            .map_err(MmsRunnerError::Server)?;
        Ok(id)
    }
    /// Queue a final positive/negative response and release the incoming slot.
    /// Size/codec rejection preserves the incoming slot and queues nothing.
    /// Lower queue rejection preserves the slot for explicit retry of the same saved bytes;
    /// a committed application mutation must not be replayed or rolled back.
    /// # Errors
    /// Invalid response, unknown invocation or bounded queue failure.
    pub fn complete_deferred_response<E>(
        &mut self,
        response: &[u8],
    ) -> Result<(), MmsRunnerError<E>> {
        self.check_server_deferred()?;
        self.check_server_transmit_len(response.len())?;
        let id = response_id(response)?;
        let Endpoint::Server { active, .. } = &mut self.endpoint else {
            unreachable!()
        };
        active
            .require_incoming(id)
            .map_err(MmsRunnerError::Server)?;
        self.acse
            .queue_data(response)
            .map_err(MmsRunnerError::Acse)?;
        active.complete_incoming(id).map_err(MmsRunnerError::Server)
    }
    /// Conservative server transmit bound: local codec capacity and the caller's advertised size.
    pub fn server_transmit_pdu_limit(&self) -> usize {
        match &self.endpoint {
            Endpoint::Server { active, .. } => {
                active.transmit_pdu_limit().min(self.maximum_mms_pdu_len)
            }
            Endpoint::Client(_) => self.maximum_mms_pdu_len,
        }
    }

    /// Maximum server PDU fitting the negotiated limits and an empty framed queue.
    /// Current queue occupancy does not affect this bound.
    pub fn server_framed_transmit_pdu_limit(&self) -> usize {
        self.framed_transmit_pdu_limit(self.server_transmit_pdu_limit())
    }

    pub(crate) fn client_framed_transmit_pdu_limit(&self) -> usize {
        let maximum = self.client_transmit_pdu_limit();
        if self.is_associated() {
            self.framed_transmit_pdu_limit(maximum)
        } else {
            maximum
        }
    }

    fn framed_transmit_pdu_limit(&self, mut high: usize) -> usize {
        if self.acse.data_fits_empty_transmit_queue(high) {
            return high;
        }
        let mut low = 0;
        while low < high {
            let candidate = low + (high - low).div_ceil(2);
            if self.acse.data_fits_empty_transmit_queue(candidate) {
                low = candidate;
            } else {
                high = candidate - 1;
            }
        }
        low
    }

    /// Whether application traffic may be queued before Conclude or transport release.
    pub fn server_services_ready(&self) -> bool {
        self.check_server_deferred::<core::convert::Infallible>()
            .is_ok()
    }
    /// Acknowledge cancellation after the application has made committing the operation
    /// impossible. Size rejection occurs before accepted cancellation releases its slot.
    /// A refused cancellation keeps every incoming invoke slot unchanged.
    /// # Errors
    /// Invalid state, unknown accepted invocation, encoding or queue failure.
    pub fn respond_deferred_cancel<E>(
        &mut self,
        id: u32,
        accepted: bool,
    ) -> Result<(), MmsRunnerError<E>> {
        self.check_server_deferred()?;
        let bytes = cancel_bytes(id, accepted).map_err(MmsRunnerError::Negative)?;
        self.check_server_transmit_len(bytes.len())?;
        if accepted {
            let Endpoint::Server { active, .. } = &mut self.endpoint else {
                unreachable!()
            };
            active
                .require_incoming(id)
                .map_err(MmsRunnerError::Server)?;
        }
        self.acse.queue_data(&bytes).map_err(MmsRunnerError::Acse)?;
        if accepted {
            let Endpoint::Server { active, .. } = &mut self.endpoint else {
                unreachable!()
            };
            active
                .complete_incoming(id)
                .map_err(MmsRunnerError::Server)?;
        }
        Ok(())
    }
    pub(super) fn check_server_transmit_len<E>(
        &self,
        length: usize,
    ) -> Result<(), MmsRunnerError<E>> {
        let maximum = self.server_transmit_pdu_limit();
        if length > maximum {
            return Err(MmsRunnerError::PduLimit(maximum));
        }
        if !self.acse.data_fits_empty_transmit_queue(length) {
            return Err(MmsRunnerError::PduLimit(
                self.server_framed_transmit_pdu_limit(),
            ));
        }
        Ok(())
    }
    fn check_server_deferred_receive<E>(&self, length: usize) -> Result<(), MmsRunnerError<E>> {
        self.check_server_deferred()?;
        let Endpoint::Server { active, .. } = &self.endpoint else {
            unreachable!()
        };
        let maximum = self.maximum_mms_pdu_len.min(active.receive_pdu_limit());
        if length > maximum {
            return Err(MmsRunnerError::PduLimit(maximum));
        }
        Ok(())
    }

    pub(super) fn check_server_deferred<E>(&self) -> Result<(), MmsRunnerError<E>> {
        if self.prepared_server_output.is_some() {
            return Err(MmsRunnerError::UnexpectedState);
        }
        match &self.endpoint {
            Endpoint::Server { active, pending }
                if pending.is_none()
                    && active.state() == ServerState::Associated
                    && self.conclude_pending == super::conclude::ConcludeState::Idle =>
            {
                Ok(())
            }
            _ => Err(MmsRunnerError::UnexpectedState),
        }
    }
}
pub(super) fn response_id<E>(data: &[u8]) -> Result<u32, MmsRunnerError<E>> {
    if data.first() == Some(&0xa2) {
        decode_confirmed_error(data)
            .map(|p| p.invoke_id)
            .map_err(MmsRunnerError::Negative)
    } else {
        decode_confirmed_response(data)
            .map(|p| p.invoke_id)
            .map_err(|_| MmsRunnerError::InvalidResponse)
    }
}

pub(super) fn cancel_bytes(
    id: u32,
    accepted: bool,
) -> Result<Vec<u8>, crate::error_pdu::ErrorPduError> {
    use crate::error_pdu::{
        ConfirmedErrorPdu, ErrorClass, ServiceError, encode_cancel_error, encode_cancel_response,
    };
    let mut bytes = Vec::new();
    if accepted {
        encode_cancel_response(id, &mut bytes);
    } else {
        encode_cancel_error(
            ConfirmedErrorPdu {
                invoke_id: id,
                modifier_position: None,
                service_error: ServiceError {
                    error_class: ErrorClass {
                        class: 10,
                        value: 1,
                    },
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                },
            },
            &mut bytes,
        )?;
    }
    Ok(bytes)
}
