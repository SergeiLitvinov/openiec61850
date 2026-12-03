//! Allocation-free correlation for server operations that span several turns.
use super::{BorrowedMmsRunner, BorrowedMmsRunnerError as Error, Endpoint};
use crate::confirmed::{decode_confirmed_request, decode_confirmed_response};
use crate::error_pdu::{decode_cancel_request, decode_cancel_response, decode_confirmed_error};

impl BorrowedMmsRunner<'_, '_> {
    pub(crate) fn deferred_storage_identity(&self) -> usize {
        self.receive.as_ptr().addr()
    }

    /// Check that the current retained request can be reserved without mutating the runner.
    /// Call before preparing external workspace on the same serialized turn.
    /// # Errors
    /// Wrong phase or role, malformed request, duplicate ID or exhausted incoming slots.
    pub fn preflight_deferred_request<E>(&self) -> Result<u32, Error<E>> {
        let id = self.deferred_request_id()?;
        let Endpoint::Server(server) = &self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        server.preflight_incoming(id).map_err(Error::Server)?;
        Ok(id)
    }

    /// Reserve the last received confirmed request for deferred completion.
    /// The same packet cannot be dispatched or reserved twice.
    /// # Errors
    /// Wrong phase or role, malformed request, duplicate ID or exhausted incoming slots.
    pub fn begin_deferred_request<E>(&mut self) -> Result<u32, Error<E>> {
        let id = self.deferred_request_id()?;
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        server.register_incoming(id).map_err(Error::Server)?;
        self.dispatched = true;
        Ok(id)
    }

    fn deferred_request_id<E>(&self) -> Result<u32, Error<E>> {
        let length = self.data_length()?;
        if self.dispatched {
            return Err(Error::UnexpectedState);
        }
        request_id(&self.receive[..length])
    }

    pub(crate) fn preflight_server_request_id<E>(&self, id: u32) -> Result<(), Error<E>> {
        self.active()?;
        let Endpoint::Server(server) = &self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        server.preflight_outgoing(id).map_err(Error::Server)
    }

    /// Queue an encoded reverse request in the independent server invocation space.
    /// The caller keeps the original bytes and may retry after lower queue pressure.
    /// # Errors
    /// Wrong role/state, malformed request, PDU/slot limit or lower queue refusal.
    pub fn queue_server_request<E>(&mut self, bytes: &[u8]) -> Result<u32, Error<E>> {
        self.active()?;
        self.check_framed_transmit_capacity(bytes.len())?;
        let id = request_id(bytes)?;
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        server.register_outgoing(id).map_err(Error::Server)?;
        if let Err(error) = self.acse.queue_data(bytes) {
            server.complete_outgoing(id).map_err(Error::Server)?;
            return Err(Error::Acse(error));
        }
        Ok(id)
    }

    /// Inspect the current reverse reply and its original outgoing invocation without retiring it.
    /// Validate the service and payload before completing the request.
    /// # Errors
    /// Wrong state/role, malformed reply or unknown outgoing ID.
    pub fn validate_server_response<E>(&self) -> Result<(u32, &[u8]), Error<E>> {
        let length = self.data_length()?;
        if self.dispatched {
            return Err(Error::UnexpectedState);
        }
        let Endpoint::Server(server) = &self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        let bytes = &self.receive[..length];
        let id = if bytes.first() == Some(&0xa4) {
            let reject = crate::error_pdu::decode_reject(bytes).map_err(Error::Negative)?;
            reject
                .original_invoke_id
                .filter(|_| reject.reason.pdu_type == 1)
                .ok_or(Error::InvalidResponse)?
        } else {
            response_id(bytes)?
        };
        server.require_outgoing(id).map_err(Error::Server)?;
        Ok((id, bytes))
    }

    /// Retire the last reverse reply after the caller validates its service and payload.
    /// # Errors
    /// Wrong state/role, malformed reply or unknown outgoing ID.
    pub fn complete_server_request<E>(&mut self) -> Result<u32, Error<E>> {
        let (id, _) = self.validate_server_response()?;
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        server.complete_outgoing(id).map_err(Error::Server)?;
        self.dispatched = true;
        Ok(id)
    }

    /// Queue an encoded final reply and retire only the matching incoming invocation.
    /// Budget and lower queue failures leave the invocation available for retry.
    /// # Errors
    /// Wrong state/role, malformed or oversized reply, unknown ID or lower queue refusal.
    pub fn complete_deferred_response<E>(&mut self, bytes: &[u8]) -> Result<(), Error<E>> {
        let id = self.validate_deferred_response(bytes)?;
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        self.acse.queue_data(bytes).map_err(Error::Acse)?;
        server.complete_incoming(id).map_err(Error::Server)
    }

    pub(crate) fn validate_deferred_response<E>(&self, bytes: &[u8]) -> Result<u32, Error<E>> {
        self.active()?;
        self.check_framed_transmit_capacity(bytes.len())?;
        let id = response_id(bytes)?;
        self.require_deferred_incoming(id)?;
        Ok(id)
    }

    pub(crate) fn require_deferred_incoming<E>(&self, id: u32) -> Result<(), Error<E>> {
        self.active()?;
        let Endpoint::Server(server) = &self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        server.require_incoming(id).map_err(Error::Server)
    }

    /// Queue a matching Cancel response for the current deferred request. Queue refusal
    /// preserves the incoming invocation and the current Cancel packet for retry.
    /// # Errors
    /// Invalid packet, mismatched or unknown invocation, budget or queue refusal.
    pub fn acknowledge_deferred_cancel<E>(&mut self, bytes: &[u8]) -> Result<(), Error<E>> {
        let length = self.data_length()?;
        if self.dispatched {
            return Err(Error::UnexpectedState);
        }
        let requested = decode_cancel_request(&self.receive[..length]).map_err(Error::Negative)?;
        let reply = decode_cancel_response(bytes).map_err(Error::Negative)?;
        if requested != reply {
            return Err(Error::InvalidResponse);
        }
        self.check_framed_transmit_capacity(bytes.len())?;
        let Endpoint::Server(server) = &mut self.endpoint else {
            return Err(Error::UnexpectedState);
        };
        server.require_incoming(requested).map_err(Error::Server)?;
        self.acse.queue_data(bytes).map_err(Error::Acse)?;
        server.complete_incoming(requested).map_err(Error::Server)?;
        self.dispatched = true;
        Ok(())
    }
}

fn request_id<E>(bytes: &[u8]) -> Result<u32, Error<E>> {
    decode_confirmed_request(bytes)
        .map(|request| request.invoke_id)
        .map_err(|_| Error::InvalidResponse)
}

fn response_id<E>(bytes: &[u8]) -> Result<u32, Error<E>> {
    if bytes.first() == Some(&0xa2) {
        decode_confirmed_error(bytes)
            .map(|response| response.invoke_id)
            .map_err(Error::Negative)
    } else {
        decode_confirmed_response(bytes)
            .map(|response| response.invoke_id)
            .map_err(|_| Error::InvalidResponse)
    }
}
