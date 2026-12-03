//! Explicit application-owned MMS VMD state; no inferred device health or edition policy.
use super::{FixedMmsModel, FixedModelError};
use alloc::vec::Vec;
use openiec61850_mms::{
    BitString,
    services::{
        LogicalStatus, PhysicalStatus, StatusResponse, decode_status_request,
        encode_status_response_into, measure_status_response,
    },
};

/// Owned application-derived VMD snapshot; validated before dispatch commits it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VmdStatus {
    /// Explicit application logical state.
    pub logical: LogicalStatus,
    /// Explicit application physical state.
    pub physical: PhysicalStatus,
    /// Optional (unused bits, copied contents), at most 256 octets.
    pub local_detail: Option<(u8, Vec<u8>)>,
}
impl Default for VmdStatus {
    fn default() -> Self {
        Self {
            logical: LogicalStatus::StateChangesAllowed,
            physical: PhysicalStatus::Operational,
            local_detail: None,
        }
    }
}
impl VmdStatus {
    /// Borrow its wire fields; this does not validate application-supplied padding or limits.
    #[must_use]
    pub fn as_response(&self) -> StatusResponse<'_> {
        StatusResponse {
            logical: self.logical,
            physical: self.physical,
            local_detail: self
                .local_detail
                .as_ref()
                .map(|(unused_bits, bytes)| BitString {
                    unused_bits: *unused_bits,
                    bytes,
                }),
        }
    }
}
/// A bounded application handler could not derive a Status reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusRequestError {
    /// Preserve the snapshot and send the local generic correlated failure (class 4/code 0).
    Rejected,
}
impl core::fmt::Display for StatusRequestError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("application Status derivation rejected")
    }
}
impl core::error::Error for StatusRequestError {}
/// Handler for each validated, authorized Status request. Must be bounded and nonreentrant.
/// Pointer-atomic targets require Send; threadless targets permit a local handler.
pub trait StatusRequestHandler: crate::files::FileStoreConcurrency {
    /// Return None to keep current state, Some to atomically replace it, or reject.
    /// Current detail is borrowed only during this call; no panic or unbounded work.
    /// # Errors
    /// Reject derivation without changing the snapshot; dispatch returns a correlated failure.
    fn status_requested(
        &mut self,
        association: super::AssociationId,
        extended_derivation: bool,
        current: StatusResponse<'_>,
    ) -> Result<Option<VmdStatus>, StatusRequestError>;
}
impl FixedMmsModel {
    pub(super) fn status_or_identity_authorized<P: super::AuthorizationPolicy + ?Sized>(
        &mut self,
        request: &[u8],
        service: u32,
        subject: super::AuthorizationSubject<'_>,
        policy: &P,
        maximum: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let reference = if service == 0 {
            "$MMS/Status"
        } else {
            "$MMS/Identify"
        };
        if !super::is_authorized_reference(
            policy,
            subject,
            super::AuthorizedService::Read,
            reference,
        ) {
            return Err(FixedModelError::AccessDenied);
        }
        if service == 0 {
            self.status_response(request, subject.association, maximum)
        } else {
            self.identify(request, maximum)
        }
    }
    /// Current explicitly configured VMD state; detail borrows the model until mutation.
    #[must_use]
    pub fn status(&self) -> StatusResponse<'_> {
        self.status.as_response()
    }
    /// Install/replace or remove the owned request handler between poll turns. No callbacks/I/O.
    /// Authorization and request decoding precede invocation, including extended=false requests.
    pub fn set_status_request_handler(
        &mut self,
        handler: Option<alloc::boxed::Box<dyn StatusRequestHandler>>,
    ) {
        self.status_handler = handler;
    }
    /// Atomically replace the application status snapshot. Detail is copied, at most 256 octets.
    /// Defaults are StateChangesAllowed/Operational without detail. Without a request handler,
    /// both derivation values return this snapshot; applications update it between poll turns.
    /// This status is descriptive and does not change permissions or service availability.
    /// # Errors
    /// Invalid BIT STRING padding, excessive detail or unavailable storage.
    /// Failure preserves the prior snapshot.
    pub fn set_status(&mut self, status: StatusResponse<'_>) -> Result<(), FixedModelError> {
        Self::validate_status_snapshot(status)?;
        let local_detail = if let Some(bits) = status.local_detail {
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(bits.bytes.len())
                .map_err(|_| FixedModelError::ResourceLimit("status local-detail bytes"))?;
            bytes.extend_from_slice(bits.bytes);
            Some((bits.unused_bits, bytes))
        } else {
            None
        };
        self.status = VmdStatus {
            logical: status.logical,
            physical: status.physical,
            local_detail,
        };
        Ok(())
    }

    /// Validate and install an owned Status snapshot without copying its detail.
    /// # Errors
    /// Invalid BIT STRING padding or excessive detail preserves the prior snapshot.
    pub fn set_owned_status(&mut self, status: VmdStatus) -> Result<(), FixedModelError> {
        Self::validate_status_snapshot(status.as_response())?;
        self.status = status;
        Ok(())
    }

    fn validate_status_snapshot(status: StatusResponse<'_>) -> Result<(), FixedModelError> {
        if status
            .local_detail
            .is_some_and(|detail| detail.bytes.len() > 256)
        {
            return Err(FixedModelError::ResourceLimit("status local-detail bytes"));
        }
        measure_status_response(0, status).map_err(FixedModelError::Service)?;
        Ok(())
    }
    pub(super) fn status_response(
        &mut self,
        request: &[u8],
        association: super::AssociationId,
        maximum: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (id, extended) = decode_status_request(request).map_err(FixedModelError::Service)?;
        // Reject impossible response budgets before application derivation can have side effects.
        let minimum = measure_status_response(
            id,
            StatusResponse {
                local_detail: None,
                ..self.status()
            },
        )
        .map_err(FixedModelError::Service)?;
        if minimum > maximum {
            return Err(FixedModelError::ResourceLimit("status response bytes"));
        }
        let derived = match self.status_handler.as_mut() {
            Some(handler) => {
                handler.status_requested(association, extended, self.status.as_response())
            }
            None => Ok(None),
        };
        let Ok(candidate) = derived else {
            return Self::status_handler_failure(id, maximum);
        };
        let snapshot = candidate.as_ref().unwrap_or(&self.status).as_response();
        if snapshot
            .local_detail
            .is_some_and(|detail| detail.bytes.len() > 256)
        {
            return Self::status_handler_failure(id, maximum);
        }
        let length = match measure_status_response(id, snapshot) {
            Ok(length) if length <= maximum => length,
            _ if candidate.is_some() => return Self::status_handler_failure(id, maximum),
            Ok(_) => return Err(FixedModelError::ResourceLimit("status response bytes")),
            Err(error) => return Err(FixedModelError::Service(error)),
        };
        let mut response = Vec::new();
        response
            .try_reserve_exact(length)
            .map_err(|_| FixedModelError::ResourceLimit("status response bytes"))?;
        response.resize(length, 0);
        encode_status_response_into(id, snapshot, &mut response)
            .map_err(FixedModelError::Service)?;
        if let Some(candidate) = candidate {
            self.status = candidate;
        }
        Ok(response)
    }
    fn status_handler_failure(id: u32, maximum: usize) -> Result<Vec<u8>, FixedModelError> {
        let response = super::type_attributes::error(id, 4, 0);
        if response.len() > maximum {
            return Err(FixedModelError::ResourceLimit("status response bytes"));
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
