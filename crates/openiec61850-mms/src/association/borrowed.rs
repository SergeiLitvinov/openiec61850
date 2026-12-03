//! Core client lifecycle over caller-owned invocation slots.
use super::{AssociationError, AssociationState, deadline_elapsed, require_state};
use crate::confirmed::{BorrowedConfirmedTracker, ConfirmedSlot};
use crate::{
    DecodeLimits, InitiateRequest, InitiateResponse, decode_initiate_response_with_limits,
    encode_initiate_request_into,
};

/// MMS client lifecycle and confirmed correlation using caller-owned slots.
/// Deadlines use the caller's monotonic time domain. No transport, allocator,
/// timer, remote Cancel or automatic replay is installed. Incoming negotiated
/// parameters borrow the response buffer; calling capacity and peer receive detail are retained.
/// The existing provisional negotiation profile is preserved, including zero
/// limits and version/capability values accepted by the owned state.
/// ```
/// use openiec61850_mms::{association::BorrowedClientAssociation,confirmed::ConfirmedSlot,BitString,InitiateRequest};
/// let mut slots=[ConfirmedSlot::EMPTY;2];
/// let mut association=BorrowedClientAssociation::new(&mut slots);
/// let bits=BitString {unused_bits:0,bytes:&[]};
/// let request=InitiateRequest {local_detail_calling:None,proposed_max_outstanding_calling:2,
///     proposed_max_outstanding_called:1,proposed_nesting_level:None,proposed_version:1,
///     proposed_parameter_cbb:bits,services_supported_calling:bits};
/// let mut output=[0xa5;64];
/// let length=association.begin(request,100,&mut output)?;
/// assert!(length>0);
/// association.cancel();
/// assert_eq!(association.pending_count(),0);
/// # Ok::<(),Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct BorrowedClientAssociation<'a> {
    state: AssociationState,
    initiate_deadline: Option<u64>,
    confirmed: BorrowedConfirmedTracker<'a>,
    limits: DecodeLimits,
    peer_receive_detail: Option<u32>,
}
impl<'a> BorrowedClientAssociation<'a> {
    /// Start idle without writing any caller slots, using default incoming Initiate quotas.
    pub fn new(slots: &'a mut [ConfirmedSlot]) -> Self {
        Self::with_limits(slots, DecodeLimits::default())
    }
    /// Start idle with explicit incoming Initiate quotas; no storage is written.
    /// Proposed request values are not silently reduced to fit local slots.
    pub fn with_limits(slots: &'a mut [ConfirmedSlot], limits: DecodeLimits) -> Self {
        Self {
            state: AssociationState::Idle,
            initiate_deadline: None,
            confirmed: BorrowedConfirmedTracker::empty(slots),
            limits,
            peer_receive_detail: None,
        }
    }
    /// Current MMS lifecycle state.
    pub const fn state(&self) -> AssociationState {
        self.state
    }
    /// Peer-advertised receive detail retained independently of the Initiate response bytes.
    /// Absent before successful negotiation and after teardown; not evidence of readiness.
    pub const fn peer_receive_pdu_limit(&self) -> Option<u32> {
        self.peer_receive_detail
    }
    /// Outstanding confirmed request count, including while Conclude is suspended.
    pub fn pending_count(&self) -> usize {
        self.confirmed.pending_count()
    }
    /// Encode Initiate into caller output and enter the response-wait state atomically.
    /// No proposed capability, output slice or request lifetime is retained.
    /// # Errors
    /// Invalid state, request semantics, encoded size overflow or complete output capacity.
    /// All failures preserve state, slots and every output byte.
    pub fn begin(
        &mut self,
        request: InitiateRequest<'_>,
        deadline: u64,
        output: &mut [u8],
    ) -> Result<usize, AssociationError> {
        require_state(self.state, AssociationState::Idle)?;
        let length = encode_initiate_request_into(request, output)?;
        self.initiate_deadline = Some(deadline);
        self.state = AssociationState::AwaitingInitiateResponse;
        Ok(length)
    }
    /// Accept a bounded Initiate Response and install its exact calling limit.
    /// Response views borrow input; slots remain independent of that buffer.
    /// # Errors
    /// Invalid state, elapsed deadline, malformed/quota-limited PDU or insufficient
    /// negotiated slot capacity. Malformed/quota/capacity failure preserves awaiting
    /// state and deadline so the caller can retry. Deadline expiry cancels to Idle,
    /// matching the owned state; zero negotiated capacity remains valid.
    pub fn accept_response<'b>(
        &mut self,
        input: &'b [u8],
        now: u64,
    ) -> Result<InitiateResponse<'b>, AssociationError> {
        require_state(self.state, AssociationState::AwaitingInitiateResponse)?;
        if deadline_elapsed(self.initiate_deadline, now) {
            self.cancel();
            return Err(AssociationError::InitiateDeadlineElapsed);
        }
        let response = decode_initiate_response_with_limits(input, self.limits)?;
        self.confirmed
            .reset(usize::from(response.negotiated_max_outstanding_calling))?;
        self.initiate_deadline = None;
        self.peer_receive_detail = response.local_detail_called;
        self.state = AssociationState::Associated;
        Ok(response)
    }
    /// Cancel negotiation or tear down locally. Slots are not zeroed and no wire I/O occurs.
    pub fn cancel(&mut self) {
        self.state = AssociationState::Idle;
        self.initiate_deadline = None;
        self.peer_receive_detail = None;
        self.confirmed.clear();
    }
    /// Register a confirmed request with an absolute deadline.
    /// # Errors
    /// Invalid state, duplicate invoke ID or negotiated outstanding capacity.
    pub fn register_confirmed(
        &mut self,
        invoke_id: u32,
        deadline: u64,
    ) -> Result<(), AssociationError> {
        require_state(self.state, AssociationState::Associated)?;
        self.confirmed.register_with_deadline(invoke_id, deadline)?;
        Ok(())
    }
    /// Complete a confirmed request without inspecting its deadline.
    /// # Errors
    /// Invalid state or unknown invoke ID; failure preserves pending requests.
    pub fn complete_confirmed(&mut self, invoke_id: u32) -> Result<(), AssociationError> {
        require_state(self.state, AssociationState::Associated)?;
        self.confirmed.complete(invoke_id)?;
        Ok(())
    }
    /// Complete and remove a request, including on deadline expiry at or before now.
    /// # Errors
    /// Invalid state, unknown ID or elapsed deadline (the latter removes the ID).
    pub fn complete_confirmed_at(
        &mut self,
        invoke_id: u32,
        now: u64,
    ) -> Result<(), AssociationError> {
        require_state(self.state, AssociationState::Associated)?;
        self.confirmed.complete_at(invoke_id, now)?;
        Ok(())
    }
    /// Cancel a confirmed request locally, without a wire Cancel or remote outcome claim.
    /// # Errors
    /// Invalid state or unknown invoke ID.
    pub fn cancel_confirmed(&mut self, invoke_id: u32) -> Result<(), AssociationError> {
        require_state(self.state, AssociationState::Associated)?;
        self.confirmed.cancel(invoke_id)?;
        Ok(())
    }
    /// Expire IDs in sorted order into caller output, preserving slots/output on capacity failure.
    /// Success preserves unused output tail. The caller supplies its monotonic time domain.
    /// # Errors
    /// Invalid state or exact required expired-ID output count.
    pub fn expire_confirmed_into(
        &mut self,
        now: u64,
        output: &mut [u32],
    ) -> Result<usize, AssociationError> {
        require_state(self.state, AssociationState::Associated)?;
        Ok(self.confirmed.expire_into(now, output)?)
    }
    /// Suspend MMS service after external Conclude queue admission, retaining negotiation.
    /// This performs no encoding or transport admission itself.
    /// # Errors
    /// Invalid state or outstanding requests; failure preserves state/correlation.
    pub fn begin_conclude(&mut self) -> Result<(), AssociationError> {
        require_state(self.state, AssociationState::Associated)?;
        let count = self.pending_count();
        if count != 0 {
            return Err(AssociationError::OutstandingRequests(count));
        }
        self.state = AssociationState::Concluding;
        Ok(())
    }
    /// Resume negotiated service after an externally validated Conclude refusal.
    /// The caller remains responsible for validating the complete refusal PDU.
    /// # Errors
    /// Invalid state; caller slots and negotiation remain unchanged.
    pub fn resume_after_conclude(&mut self) -> Result<(), AssociationError> {
        require_state(self.state, AssociationState::Concluding)?;
        self.state = AssociationState::Associated;
        Ok(())
    }
    /// Return to Idle after an externally validated positive Conclude response.
    /// ACSE release and transport cleanup remain the caller's responsibility.
    /// # Errors
    /// Invalid state, preserving slots and correlation.
    pub fn finish_conclude(&mut self) -> Result<(), AssociationError> {
        require_state(self.state, AssociationState::Concluding)?;
        self.cancel();
        Ok(())
    }
    /// Reclaim original caller slots without zeroing or resumable-state guarantees.
    /// No wire cancellation or transport cleanup is performed.
    pub fn into_storage(self) -> &'a mut [ConfirmedSlot] {
        self.confirmed.into_storage()
    }
}
