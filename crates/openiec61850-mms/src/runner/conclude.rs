//! MMS Conclude (ISO 9506-2:2003 Ed.2): positive PEER_TEST, refusal PROVISIONAL.
use super::{Endpoint, MmsEvent, MmsRunner, MmsRunnerError};
use crate::error_pdu::{
    ConcludeErrorEncoding, ErrorPduLimits, OwnedServiceError, ServiceError, decode_conclude_error,
    encode_conclude_error_with_encoding,
};
use alloc::vec::Vec;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ConcludeState {
    Idle,
    ServerRequested,
    ClientWaiting,
    ClientConcluded,
}

impl MmsRunner {
    /// Queues client MMS Conclude context-tag 11 NULL after all confirmed requests finish.
    ///
    /// No invoke ID is assigned. Successful queueing blocks further MMS services;
    /// the caller must pump the response, ACSE release and EOF under a fixed deadline.
    /// A valid Conclude error resumes MMS service. In-flight unconfirmed data is exposed
    /// for caller-validated report delivery until the response. Collisions remain unsupported.
    /// Use the owned client's `conclude_and_close` for bounded transport cleanup.
    ///
    /// # Errors
    /// Role/state, outstanding requests, PDU bounds or queue failures preserve the
    /// association. After queueing, only a valid Conclude refusal restores service;
    /// other close failures require discarding the connection.
    pub fn queue_conclude<E>(&mut self) -> Result<(), MmsRunnerError<E>> {
        let Endpoint::Client(client) = &self.endpoint else {
            return Err(MmsRunnerError::UnexpectedState);
        };
        if !self.is_associated() || client.pending_count() != 0 {
            return Err(MmsRunnerError::UnexpectedState);
        }
        let maximum = self.client_framed_transmit_pdu_limit();
        if maximum < 2 {
            return Err(MmsRunnerError::PduLimit(maximum));
        }
        self.acse
            .queue_data(&[0x8b, 0])
            .map_err(MmsRunnerError::Acse)?;
        // Retain the negotiated tracker for a possible refusal, while every
        // generic and typed queue path is suspended at the association boundary.
        let Endpoint::Client(client) = &mut self.endpoint else {
            unreachable!("checked role")
        };
        client.suspend_for_conclude();
        self.conclude_pending = ConcludeState::ClientWaiting;
        Ok(())
    }

    pub(super) fn accept_conclude_response<E>(
        &mut self,
        data: &[u8],
    ) -> Result<MmsEvent, MmsRunnerError<E>> {
        if self.conclude_pending != ConcludeState::ClientWaiting {
            return Err(MmsRunnerError::UnexpectedState);
        }
        if data.first() == Some(&0xad) {
            let error = OwnedServiceError::from(
                decode_conclude_error(data, self.conclude_error_limits())
                    .map_err(MmsRunnerError::Negative)?,
            );
            let Endpoint::Client(client) = &mut self.endpoint else {
                return Err(MmsRunnerError::UnexpectedState);
            };
            client.resume_after_conclude();
            self.conclude_pending = ConcludeState::Idle;
            return Ok(MmsEvent::ConcludeRefused(error));
        }
        let (pdu, rest) =
            openiec61850_ber::decode_tlv(data).map_err(|_| MmsRunnerError::InvalidConcludePdu)?;
        if pdu.tag
            != openiec61850_ber::Tag::new(openiec61850_ber::Class::ContextSpecific, false, 12)
            || !pdu.value.is_empty()
            || !rest.is_empty()
        {
            return Err(MmsRunnerError::InvalidConcludePdu);
        }
        self.clear_association();
        self.conclude_pending = ConcludeState::ClientConcluded;
        Ok(MmsEvent::Concluded)
    }

    fn conclude_error_limits(&self) -> ErrorPduLimits {
        ErrorPduLimits {
            max_pdu_size: self.maximum_mms_pdu_len,
            ..ErrorPduLimits::default()
        }
    }

    /// Rejects a pending Conclude with a bounded ServiceError and resumes service.
    /// Already queued responses precede the refusal. Association tracking and data
    /// sets remain intact; no ACSE release is initiated and no deadline is extended.
    ///
    /// # Errors
    /// Invalid role/state, error fields, limits or queue admission preserve pending
    /// Conclude so the application can retry or explicitly close the connection.
    pub fn reject_conclude<E>(&mut self, error: ServiceError<'_>) -> Result<(), MmsRunnerError<E>> {
        self.reject_conclude_with_encoding(error, ConcludeErrorEncoding::Standard)
    }

    /// Rejects Conclude with explicit outbound tag compatibility; no automatic fallback.
    /// Queue ordering, atomic admission and service recovery match `reject_conclude`.
    /// Incoming Conclude errors remain subject to strict BER decoding.
    ///
    /// # Errors
    /// Invalid role/state, fields, limits or queue admission preserve pending Conclude.
    pub fn reject_conclude_with_encoding<E>(
        &mut self,
        error: ServiceError<'_>,
        encoding: ConcludeErrorEncoding,
    ) -> Result<(), MmsRunnerError<E>> {
        if !matches!(self.endpoint, Endpoint::Server { .. })
            || self.conclude_pending != ConcludeState::ServerRequested
        {
            return Err(MmsRunnerError::UnexpectedState);
        }
        let mut limits = self.conclude_error_limits();
        limits.max_pdu_size = limits
            .max_pdu_size
            .min(self.server_framed_transmit_pdu_limit());
        let mut encoded = Vec::new();
        encode_conclude_error_with_encoding(error, limits, encoding, &mut encoded)
            .map_err(MmsRunnerError::Negative)?;
        self.acse
            .queue_data(&encoded)
            .map_err(MmsRunnerError::Acse)?;
        self.conclude_pending = ConcludeState::Idle;
        Ok(())
    }

    pub(super) fn accept_conclude<E>(
        &mut self,
        data: &[u8],
    ) -> Result<MmsEvent, MmsRunnerError<E>> {
        let (pdu, rest) =
            openiec61850_ber::decode_tlv(data).map_err(|_| MmsRunnerError::InvalidConcludePdu)?;
        if pdu.tag
            != openiec61850_ber::Tag::new(openiec61850_ber::Class::ContextSpecific, false, 11)
            || !pdu.value.is_empty()
            || !rest.is_empty()
        {
            return Err(MmsRunnerError::InvalidConcludePdu);
        }
        if !matches!(self.endpoint, Endpoint::Server { .. }) || !self.is_associated() {
            return Err(MmsRunnerError::UnexpectedState);
        }
        self.conclude_pending = ConcludeState::ServerRequested;
        Ok(MmsEvent::ConcludeRequested)
    }

    /// Accepts a pending client MMS Conclude and queues its positive NULL response.
    ///
    /// Earlier synchronous dispatch responses remain ahead of Conclude in the bounded
    /// FIFO. On queue failure the request remains pending for a caller-driven retry.
    /// After success MMS service dispatch is closed; the peer must still initiate ACSE
    /// release and the application must pump release/EOF under its own deadline.
    /// Use `reject_conclude` to refuse. Collision handling remains unsupported.
    ///
    /// # Errors
    ///
    /// Returns role/state, PDU-limit or lower queue failures. Unsolicited and duplicate
    /// responses are rejected without altering the association.
    pub fn respond_conclude<E>(&mut self) -> Result<(), MmsRunnerError<E>> {
        if !matches!(self.endpoint, Endpoint::Server { .. })
            || self.conclude_pending != ConcludeState::ServerRequested
        {
            return Err(MmsRunnerError::UnexpectedState);
        }
        self.check_server_transmit_len(2)?;
        self.acse
            .queue_data(&[0x8c, 0])
            .map_err(MmsRunnerError::Acse)?;
        self.clear_association();
        Ok(())
    }
}
