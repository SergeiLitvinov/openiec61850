//! One bounded original server packet retained across atomic lower queue refusal.
use super::{Endpoint, MmsRunner, MmsRunnerError};
use alloc::vec::Vec;

/// Protocol role of the original saved bytes awaiting queue admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreparedServerOutputKind {
    /// Confirmed response/error/reject, retaining its incoming invocation.
    Response,
    /// Reverse request; its outgoing invocation is registered only on admission.
    Request,
    /// Cancel acknowledgement/refusal; accepted cancellation retains its incoming slot.
    Cancel,
}
pub(super) enum Action {
    Response(u32),
    Request,
    Cancel { id: u32, accepted: bool },
}
pub(super) struct PreparedServerOutput {
    pub(super) bytes: Vec<u8>,
    pub(super) action: Action,
}
impl MmsRunner {
    /// Inspect original saved bytes. At most one complete transmit-PDU budget is retained.
    /// These bytes are not yet admitted; application mutations may already be committed.
    pub fn prepared_server_output(&self) -> Option<&[u8]> {
        self.prepared_server_output
            .as_ref()
            .map(|saved| saved.bytes.as_slice())
    }
    /// Inspect the saved packet role without decoding or releasing invocation ownership.
    pub fn prepared_server_output_kind(&self) -> Option<PreparedServerOutputKind> {
        self.prepared_server_output
            .as_ref()
            .map(|saved| match saved.action {
                Action::Response(_) => PreparedServerOutputKind::Response,
                Action::Request => PreparedServerOutputKind::Request,
                Action::Cancel { .. } => PreparedServerOutputKind::Cancel,
            })
    }
    /// Queue the original reverse request, retaining its validated bytes on lower refusal.
    /// No further upper input or service admission runs until explicit retry/discard.
    /// # Errors
    /// Original role/codec/size/invoke/queue failure. Validation refusal saves nothing.
    pub fn queue_server_request_retained<E>(
        &mut self,
        bytes: &[u8],
    ) -> Result<u32, MmsRunnerError<E>> {
        self.queue_retained_request(bytes)
    }
    /// Move an encoded reverse request into the retained-output slot without copying.
    /// # Errors
    /// Same validation and admission failures as `queue_server_request_retained`.
    pub fn queue_server_request_retained_owned<E>(
        &mut self,
        bytes: Vec<u8>,
    ) -> Result<u32, MmsRunnerError<E>> {
        self.queue_retained_request(bytes)
    }
    fn queue_retained_request<E>(
        &mut self,
        bytes: impl AsRef<[u8]> + Into<Vec<u8>>,
    ) -> Result<u32, MmsRunnerError<E>> {
        let packet = bytes.as_ref();
        self.check_server_deferred()?;
        self.check_server_transmit_len(packet.len())?;
        let id = crate::confirmed::decode_confirmed_request(packet)
            .map_err(|_| MmsRunnerError::InvalidResponse)?
            .invoke_id;
        let Endpoint::Server { active, .. } = &mut self.endpoint else {
            unreachable!()
        };
        active
            .register_outgoing(id)
            .map_err(MmsRunnerError::Server)?;
        active
            .complete_outgoing(id)
            .map_err(MmsRunnerError::Server)?;
        self.prepared_server_output = Some(PreparedServerOutput {
            bytes: bytes.into(),
            action: Action::Request,
        });
        self.retry_prepared_server_output()?;
        Ok(id)
    }
    /// Retain a validated original final reply across lower refusal, without handler replay.
    /// # Errors
    /// Role, lifecycle, codec, size, original incoming ID or lower queue failure.
    pub fn complete_deferred_response_retained<E>(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_retained_deferred_response(bytes)
    }
    /// Move an encoded final reply into the retained-output slot without copying.
    /// # Errors
    /// Same validation and admission failures as `complete_deferred_response_retained`.
    pub fn complete_deferred_response_retained_owned<E>(
        &mut self,
        bytes: Vec<u8>,
    ) -> Result<(), MmsRunnerError<E>> {
        self.queue_retained_deferred_response(bytes)
    }
    fn queue_retained_deferred_response<E>(
        &mut self,
        bytes: impl AsRef<[u8]> + Into<Vec<u8>>,
    ) -> Result<(), MmsRunnerError<E>> {
        let packet = bytes.as_ref();
        self.check_server_deferred()?;
        self.check_server_transmit_len(packet.len())?;
        let id = super::deferred::response_id(packet)?;
        self.queue_prepared_response(id, bytes.into())
    }
    /// Retain an original Cancel reply without repeating the application's cancellation.
    /// # Errors
    /// Role, size, unknown accepted invocation or lower queue failure.
    pub fn respond_deferred_cancel_retained<E>(
        &mut self,
        id: u32,
        accepted: bool,
    ) -> Result<(), MmsRunnerError<E>> {
        self.check_server_deferred()?;
        let bytes =
            super::deferred::cancel_bytes(id, accepted).map_err(MmsRunnerError::Negative)?;
        self.check_server_transmit_len(bytes.len())?;
        if accepted {
            let Endpoint::Server { active, .. } = &mut self.endpoint else {
                unreachable!()
            };
            active
                .require_incoming(id)
                .map_err(MmsRunnerError::Server)?;
        }
        self.prepared_server_output = Some(PreparedServerOutput {
            bytes,
            action: Action::Cancel { id, accepted },
        });
        self.retry_prepared_server_output()
    }
    /// Retry only the original saved packet; never calls an application handler or storage.
    /// No socket I/O occurs. Flush transport output separately to relieve queue pressure.
    /// # Errors
    /// No saved packet, lifecycle or lower admission failure. Failure preserves saved bytes.
    pub fn retry_prepared_server_output<E>(&mut self) -> Result<(), MmsRunnerError<E>> {
        let saved = self
            .prepared_server_output
            .take()
            .ok_or(MmsRunnerError::UnexpectedState)?;
        let result = match saved.action {
            Action::Request => self.queue_server_request(&saved.bytes).map(|_| ()),
            Action::Response(id) => self.admit_retained_response(id, &saved.bytes, true),
            Action::Cancel { id, accepted } => {
                self.admit_retained_response(id, &saved.bytes, accepted)
            }
        };
        if result.is_err() {
            self.prepared_server_output = Some(saved);
        }
        result
    }
    /// Abandon original saved output and its retained incoming slot, without I/O or rollback.
    /// Reverse resource/staging cleanup and committed-operation reconciliation remain explicit.
    pub fn discard_prepared_server_output(&mut self) -> bool {
        let Some(saved) = self.prepared_server_output.take() else {
            return false;
        };
        let id = match saved.action {
            Action::Response(id) | Action::Cancel { id, accepted: true } => Some(id),
            _ => None,
        };
        if let Some(id) = id
            && let Endpoint::Server { active, .. } = &mut self.endpoint
        {
            let _ = active.complete_incoming(id);
        }
        true
    }
    pub(super) fn queue_prepared_response<E>(
        &mut self,
        id: u32,
        bytes: Vec<u8>,
    ) -> Result<(), MmsRunnerError<E>> {
        self.check_server_deferred()?;
        self.check_server_transmit_len(bytes.len())?;
        let Endpoint::Server { active, .. } = &mut self.endpoint else {
            unreachable!()
        };
        active
            .require_incoming(id)
            .map_err(MmsRunnerError::Server)?;
        self.prepared_server_output = Some(PreparedServerOutput {
            bytes,
            action: Action::Response(id),
        });
        self.retry_prepared_server_output()
    }
    fn admit_retained_response<E>(
        &mut self,
        id: u32,
        bytes: &[u8],
        retire: bool,
    ) -> Result<(), MmsRunnerError<E>> {
        self.check_server_deferred()?;
        self.check_server_transmit_len(bytes.len())?;
        let Endpoint::Server { active, .. } = &mut self.endpoint else {
            unreachable!()
        };
        if retire {
            active
                .require_incoming(id)
                .map_err(MmsRunnerError::Server)?;
        }
        self.acse.queue_data(bytes).map_err(MmsRunnerError::Acse)?;
        if retire {
            active
                .complete_incoming(id)
                .map_err(MmsRunnerError::Server)?;
        }
        Ok(())
    }
}
