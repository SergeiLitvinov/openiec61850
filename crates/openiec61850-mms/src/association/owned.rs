//! Alloc-backed client state; public API remains re-exported by association.
use super::{AssociationError, AssociationState};
use crate::confirmed::ConfirmedTracker;
use crate::{InitiateRequest, InitiateResponse, decode_initiate_response, encode_initiate_request};
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
/// Runtime-independent client association and outstanding-request tracker.
///
/// Deadlines are absolute `u64` values in a monotonic time domain chosen by the caller. This
/// keeps the protocol state machine independent of an async runtime and wall-clock units.
#[derive(Clone, Debug, Default)]
pub struct ClientAssociation {
    state: AssociationState,
    initiate_deadline: Option<u64>,
    confirmed: Option<ConfirmedTracker>,
    peer_receive_pdu_limit: Option<u32>,
}

impl ClientAssociation {
    /// Creates an idle client association.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current lifecycle state.
    pub fn state(&self) -> AssociationState {
        self.state
    }

    /// Encodes an Initiate Request and enters the response-wait state atomically.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] outside the idle state or when encoding fails.
    pub fn begin(
        &mut self,
        request: InitiateRequest<'_>,
        deadline: u64,
        output: &mut Vec<u8>,
    ) -> Result<(), AssociationError> {
        self.require_state(AssociationState::Idle)?;
        encode_initiate_request(request, output)?;
        self.initiate_deadline = Some(deadline);
        self.state = AssociationState::AwaitingInitiateResponse;
        Ok(())
    }

    /// Accepts an Initiate Response and installs its negotiated calling limit.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] for invalid state, elapsed deadline, or malformed input.
    pub fn accept_response<'a>(
        &mut self,
        input: &'a [u8],
        now: u64,
    ) -> Result<InitiateResponse<'a>, AssociationError> {
        self.require_state(AssociationState::AwaitingInitiateResponse)?;
        if super::deadline_elapsed(self.initiate_deadline, now) {
            self.cancel();
            return Err(AssociationError::InitiateDeadlineElapsed);
        }
        let response = decode_initiate_response(input)?;
        self.confirmed = Some(ConfirmedTracker::new(usize::from(
            response.negotiated_max_outstanding_calling,
        )));
        self.peer_receive_pdu_limit = response.local_detail_called;
        self.initiate_deadline = None;
        self.state = AssociationState::Associated;
        Ok(response)
    }

    /// Cancels negotiation or tears down an established association locally.
    pub fn cancel(&mut self) {
        self.state = AssociationState::Idle;
        self.initiate_deadline = None;
        self.confirmed = None;
        self.peer_receive_pdu_limit = None;
    }

    pub(crate) const fn peer_receive_pdu_limit(&self) -> Option<u32> {
        self.peer_receive_pdu_limit
    }

    /// Registers a confirmed request using an absolute deadline.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] unless associated or when tracking rejects the invoke ID.
    pub fn register_confirmed(
        &mut self,
        invoke_id: u32,
        deadline: u64,
    ) -> Result<(), AssociationError> {
        self.confirmed_mut()?
            .register_with_deadline(invoke_id, deadline)?;
        Ok(())
    }

    /// Completes an outstanding confirmed request.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] unless associated or when the invoke ID is unknown.
    pub fn complete_confirmed(&mut self, invoke_id: u32) -> Result<(), AssociationError> {
        self.confirmed_mut()?.complete(invoke_id)?;
        Ok(())
    }

    /// Completes an outstanding request only before its registered deadline.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] unless associated or when the request is unknown or expired.
    pub fn complete_confirmed_at(
        &mut self,
        invoke_id: u32,
        now: u64,
    ) -> Result<(), AssociationError> {
        self.confirmed_mut()?.complete_at(invoke_id, now)?;
        Ok(())
    }

    /// Cancels an outstanding confirmed request locally.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] unless associated or when the invoke ID is unknown.
    pub fn cancel_confirmed(&mut self, invoke_id: u32) -> Result<(), AssociationError> {
        self.confirmed_mut()?.cancel(invoke_id)?;
        Ok(())
    }

    /// Removes and returns all confirmed requests expired at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`AssociationError`] unless the client is associated.
    pub fn expire_confirmed(&mut self, now: u64) -> Result<Vec<u32>, AssociationError> {
        Ok(self.confirmed_mut()?.expire(now))
    }

    pub(crate) fn suspend_for_conclude(&mut self) {
        self.state = AssociationState::Concluding;
    }

    pub(crate) fn resume_after_conclude(&mut self) {
        self.state = AssociationState::Associated;
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.confirmed
            .as_ref()
            .map_or(0, ConfirmedTracker::pending_count)
    }

    fn confirmed_mut(&mut self) -> Result<&mut ConfirmedTracker, AssociationError> {
        self.require_state(AssociationState::Associated)?;
        self.confirmed
            .as_mut()
            .ok_or(AssociationError::InvalidState {
                expected: AssociationState::Associated,
                actual: self.state,
            })
    }

    fn require_state(&self, expected: AssociationState) -> Result<(), AssociationError> {
        super::require_state(self.state, expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BitString, encode_initiate_response};

    const BITS: BitString<'static> = BitString {
        unused_bits: 0,
        bytes: &[0x80],
    };

    fn request() -> InitiateRequest<'static> {
        InitiateRequest {
            local_detail_calling: None,
            proposed_max_outstanding_calling: 2,
            proposed_max_outstanding_called: 2,
            proposed_nesting_level: Some(8),
            proposed_version: 1,
            proposed_parameter_cbb: BITS,
            services_supported_calling: BITS,
        }
    }

    fn response() -> Vec<u8> {
        let mut encoded = Vec::new();
        encode_initiate_response(
            InitiateResponse {
                local_detail_called: None,
                negotiated_max_outstanding_calling: 2,
                negotiated_max_outstanding_called: 2,
                negotiated_nesting_level: Some(8),
                negotiated_version: 1,
                negotiated_parameter_cbb: BITS,
                services_supported_called: BITS,
            },
            &mut encoded,
        )
        .expect("response encode");
        encoded
    }

    #[test]
    fn negotiates_and_tracks_deadlines_and_cancellation() {
        let mut association = ClientAssociation::new();
        let mut encoded = Vec::new();
        association
            .begin(request(), 100, &mut encoded)
            .expect("begin");
        association
            .accept_response(&response(), 99)
            .expect("accept response");
        assert_eq!(association.state(), AssociationState::Associated);

        association.register_confirmed(1, 200).expect("register");
        association.register_confirmed(2, 150).expect("register");
        assert_eq!(association.cancel_confirmed(1), Ok(()));
        assert_eq!(association.expire_confirmed(150), Ok(vec![2]));
        association.cancel();
        assert_eq!(association.state(), AssociationState::Idle);
    }

    #[test]
    fn elapsed_initiate_deadline_restores_idle_state() {
        let mut association = ClientAssociation::new();
        association
            .begin(request(), 100, &mut Vec::new())
            .expect("begin");
        assert_eq!(
            association.accept_response(&response(), 100),
            Err(AssociationError::InitiateDeadlineElapsed)
        );
        assert_eq!(association.state(), AssociationState::Idle);
    }
}
