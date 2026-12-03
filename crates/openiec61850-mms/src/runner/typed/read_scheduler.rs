//! Multiple exact Read contracts on one exclusively borrowed association.
use super::{
    BorrowedMmsClient, BorrowedMmsEvent, BorrowedMmsRequest, BorrowedMmsResponse,
    BorrowedMmsRunnerError, CallerMmsReadContract, MmsOperation, MmsPhase, MmsResponseLimits,
    TypedMmsClientError,
};
use crate::{
    association::AssociationError,
    confirmed::ConfirmedError,
    variable_access::{VariableAccessError, VariableAccessLimits},
};
use openiec61850_acse::{BorrowedAbort, runner::BorrowedAcseRunner};

/// Caller-owned one-shot Read scheduling metadata, independent of raw operation slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsReadState {
    /// Not yet queued; admission failures leave this state unchanged.
    Ready,
    /// Queued on the original association with its original deadline.
    Pending,
    /// Completed, cancelled, expired or terminated; cannot be queued again.
    Finished,
}

/// Exclusively bound set of exact Read contracts with caller-owned scheduling state.
/// No allocation, protocol implementation, automatic retry or reconnect is installed.
/// Each contract can be admitted once. All IDs remain reserved until the scheduler is dropped,
/// including unused/finished contracts, so ordinary response handling cannot bypass exact admission.
/// Binding scans for duplicate/pre-existing IDs in O(n squared) work, bounded by the supplied slice.
/// Queue and response routing are linear in that slice. The application's scheduler chooses the
/// admission order and deadlines; monotonic invoke policies additionally require increasing IDs.
/// Drop locally cancels pending owned Reads only; independent operations remain client-owned.
/// Local cancellation does not itself fence late replies after detachment: retain an invoke
/// history/sequence policy, or prevent ID reuse explicitly in the manual profile.
/// Preserve upper invariants through lower pumping: do not reset/reconnect the stack while bound.
/// Named-list snapshots and fresh association identities remain application responsibilities.
/// ```compile_fail
/// use core::convert::Infallible;
/// use openiec61850_mms::runner::{BorrowedMmsClient, CallerMmsReadContract, CallerMmsReadState};
/// fn cannot_bypass(client: &mut BorrowedMmsClient<'_, '_, '_>, contracts: &mut [CallerMmsReadContract<'_>], states: &mut [CallerMmsReadState]) {
///     let scheduler = client.bind_read_scheduler::<Infallible>(contracts, states).unwrap();
///     client.accept_response::<Infallible>(1, Default::default()).unwrap();
///     drop(scheduler);
/// }
/// ```
pub struct CallerMmsReadScheduler<'client, 'p, 'm, 'o, 'contracts, 'memory, 'states> {
    client: &'client mut BorrowedMmsClient<'p, 'm, 'o>,
    contracts: &'contracts mut [CallerMmsReadContract<'memory>],
    states: &'states mut [CallerMmsReadState],
}
impl<'p, 'm, 'o> BorrowedMmsClient<'p, 'm, 'o> {
    /// Bind multiple contracts without queueing. All guards precede metadata writes.
    /// The used state prefix is initialized to Ready; its unused tail is preserved.
    /// Existing independent operations are allowed; contract IDs must be unique and not pending.
    /// Failure preserves all contracts, state bytes and active operations.
    /// # Errors
    /// Inactive association, short state storage, duplicate/pre-existing contract IDs.
    pub fn bind_read_scheduler<'client, 'contracts, 'memory, 'states, E>(
        &'client mut self,
        contracts: &'contracts mut [CallerMmsReadContract<'memory>],
        states: &'states mut [CallerMmsReadState],
    ) -> Result<
        CallerMmsReadScheduler<'client, 'p, 'm, 'o, 'contracts, 'memory, 'states>,
        TypedMmsClientError<E>,
    > {
        if self.phase() != MmsPhase::Associated {
            return Err(local("associated Read scheduler"));
        }
        if states.len() < contracts.len() {
            return Err(TypedMmsClientError::OperationLimit(states.len()));
        }
        for (index, contract) in contracts.iter().enumerate() {
            let id = contract.invoke_id();
            if self.pending_operation(id).is_some()
                || contracts[..index]
                    .iter()
                    .any(|previous| previous.invoke_id() == id)
            {
                return Err(TypedMmsClientError::DuplicateInvokeId(id));
            }
        }
        states[..contracts.len()].fill(CallerMmsReadState::Ready);
        Ok(CallerMmsReadScheduler {
            client: self,
            contracts,
            states,
        })
    }
}
impl<'m> CallerMmsReadScheduler<'_, '_, 'm, '_, '_, '_, '_> {
    /// Exact number of bound contracts.
    pub fn len(&self) -> usize {
        self.contracts.len()
    }
    /// Whether no contracts are bound.
    pub fn is_empty(&self) -> bool {
        self.contracts.is_empty()
    }
    /// Scheduling state for a bound index, without exposing mutable metadata.
    pub fn state(&self, index: usize) -> Option<CallerMmsReadState> {
        (index < self.len()).then(|| self.states[index])
    }
    /// Original reserved ID for an index, including unused/finished contracts.
    pub fn invoke_id(&self, index: usize) -> Option<u32> {
        self.contracts
            .get(index)
            .map(CallerMmsReadContract::invoke_id)
    }
    /// Index reserved by this set, whether or not it has been admitted.
    pub fn contract_index(&self, id: u32) -> Option<usize> {
        self.contracts
            .iter()
            .position(|contract| contract.invoke_id() == id)
    }
    /// Outstanding owned Reads; excludes independent operations.
    pub fn pending_reads(&self) -> usize {
        self.states[..self.len()]
            .iter()
            .filter(|state| **state == CallerMmsReadState::Pending)
            .count()
    }
    /// All outstanding operations on the client.
    pub fn pending_count(&self) -> usize {
        self.client.pending_count()
    }
    /// Original operation metadata without mutation.
    pub fn pending_operation(&self, id: u32) -> Option<MmsOperation> {
        self.client.pending_operation(id)
    }
    /// Admit one Ready contract with its original absolute deadline; no partial batch or replay.
    /// Other queued Reads are preserved on every failure. Success returns the reserved ID.
    /// # Errors
    /// Invalid/non-Ready index, ID fence or normal queue codec/metadata/state/admission failure.
    pub fn queue<E>(&mut self, index: usize, deadline: u64) -> Result<u32, TypedMmsClientError<E>> {
        if self.state(index) != Some(CallerMmsReadState::Ready) {
            return Err(local("ready Read contract index"));
        }
        let contract = &self.contracts[index];
        self.client.queue_read_with_contract(deadline, contract)?;
        self.states[index] = CallerMmsReadState::Pending;
        Ok(contract.invoke_id())
    }
    /// Validated response ID for explicit routing without retirement.
    /// # Errors
    /// Inactive/missing DATA or malformed response/negative envelope.
    pub fn response_invoke_id<E>(&self) -> Result<u32, TypedMmsClientError<E>> {
        self.client.response_invoke_id()
    }
    /// Route an owned positive/negative response by its ID through the matching exact contract.
    /// Wrong specification/quotas preserve pending ownership. Valid expired replies retire normally.
    /// # Errors
    /// Unreserved/non-pending ID or ordinary contract/codec/deadline/state failure.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        let id = self.response_invoke_id::<E>()?;
        let index = self
            .contract_index(id)
            .ok_or(TypedMmsClientError::UnknownInvokeId(id))?;
        if self.states[index] != CallerMmsReadState::Pending {
            return Err(local("pending scheduled Read"));
        }
        let result =
            self.client
                .accept_read_response_with_contract(now, limits, &self.contracts[index]);
        if result.is_ok()
            || matches!(&result,
            Err(TypedMmsClientError::Runner(BorrowedMmsRunnerError::Client(AssociationError::Confirmed(
                ConfirmedError::DeadlineElapsed(expired))))) if *expired == id)
        {
            self.states[index] = CallerMmsReadState::Finished;
        }
        result
    }
    /// Queue an independent service using the next fresh monotonic client ID.
    /// All reserved Read IDs remain protected, including unqueued scheduler contracts. A reserved
    /// next ID is rejected without skipping/consuming it; admit or explicitly manage the contract
    /// before choosing another outgoing ID. Successful admission returns the allocated ID.
    /// # Errors
    /// Missing/exhausted sequence policy, reserved ID or normal queue/admission failure.
    pub fn queue_other_fresh<E>(
        &mut self,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<u32, TypedMmsClientError<E>> {
        let id = self.client.next_invoke_id()?;
        self.queue_other(id, deadline, request, limits)?;
        Ok(id)
    }
    /// Queue an independent service, excluding every reserved contract ID.
    /// # Errors
    /// Reserved ID or normal client admission failure.
    pub fn queue_other<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        if self.contract_index(id).is_some() {
            return Err(local("reserved scheduled Read ID"));
        }
        self.client.queue(id, deadline, request, limits)
    }
    /// Accept an independent reply; all reserved IDs require exact-contract routing.
    /// # Errors
    /// Reserved ID or ordinary typed response failure.
    pub fn accept_other_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        if self
            .contract_index(self.response_invoke_id::<E>()?)
            .is_some()
        {
            return Err(local("scheduled Read requires contract admission"));
        }
        self.client.accept_response(now, limits)
    }
    /// Finish an unused contract or locally cancel a pending one; idempotent when finished.
    /// # Errors
    /// Invalid index or normal cancellation failure; state remains unchanged on error.
    pub fn cancel<E>(&mut self, index: usize) -> Result<(), TypedMmsClientError<E>> {
        let state = self
            .state(index)
            .ok_or_else(|| local("Read contract index"))?;
        if state == CallerMmsReadState::Pending {
            self.client.cancel(self.contracts[index].invoke_id())?;
        }
        self.states[index] = CallerMmsReadState::Finished;
        Ok(())
    }
    /// Cancel an independent operation while protecting every reserved ID.
    /// # Errors
    /// Reserved ID or normal cancellation failure.
    pub fn cancel_other<E>(&mut self, id: u32) -> Result<(), TypedMmsClientError<E>> {
        if self.contract_index(id).is_some() {
            return Err(local("scheduled Read cancellation uses index"));
        }
        self.client.cancel(id)
    }
    /// Atomically expire all operations into caller IDs. Short output preserves every state/byte.
    /// # Errors
    /// Normal expiry capacity/state failure.
    pub fn expire_into<E>(
        &mut self,
        now: u64,
        output: &mut [u32],
    ) -> Result<usize, TypedMmsClientError<E>> {
        let count = self.client.expire_into(now, output)?;
        for (index, contract) in self.contracts.iter().enumerate() {
            if output[..count].contains(&contract.invoke_id()) {
                self.states[index] = CallerMmsReadState::Finished;
            }
        }
        Ok(count)
    }
    /// Abort the association; successful lower admission ends every contract.
    /// # Errors
    /// Normal abort failure, preserving original state.
    pub fn abort<E>(&mut self, request: BorrowedAbort<'_>) -> Result<(), TypedMmsClientError<E>> {
        self.client.abort(request)?;
        self.finish_all();
        Ok(())
    }
    fn finish_all(&mut self) {
        self.states[..self.contracts.len()].fill(CallerMmsReadState::Finished);
    }
    /// Validate an unsolicited InformationReport without retiring any owned or independent Read.
    /// The application owns IEC report interpretation, authorization and bounded delivery.
    /// # Errors
    /// Inactive/missing DATA, malformed report or exceeded decode quotas.
    pub fn accept_information_report<E>(
        &self,
        limits: crate::variable_access::information_report::InformationReportLimits,
    ) -> Result<
        crate::variable_access::information_report::BorrowedInformationReport<'_>,
        TypedMmsClientError<E>,
    > {
        self.client.accept_information_report(limits)
    }
    /// Validate a peer file request without changing outgoing operation ownership or deadlines.
    /// Incoming/outgoing ID namespaces are independent, including equal numeric IDs. The
    /// application owns incoming correlation, exact-name authorization, handles and file storage.
    /// # Errors
    /// Missing/inactive DATA or complete file request/name/position/quota validation failure.
    pub fn accept_file_request<E>(
        &self,
        limits: crate::file_service::FileLimits,
    ) -> Result<(u32, crate::file_service::BorrowedFileRequest<'_>), TypedMmsClientError<E>> {
        self.client.accept_file_request(limits)
    }
    /// Reply to an application-approved incoming file request without retiring outgoing IDs.
    /// Admission failure preserves every outgoing operation. No filesystem adapter or incoming
    /// handle/correlation manager is installed; the application owns upload lifecycle and policy.
    /// # Errors
    /// Shared state, file/PDU/output quotas or lower queue admission failure.
    pub fn queue_file_response<E>(
        &mut self,
        id: u32,
        response: crate::file_service::BorrowedFileResponse<'_>,
        limits: crate::file_service::FileLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        self.client.queue_file_response(id, response, limits)
    }
    /// Current shared association phase; refusal restores its original value.
    pub fn phase(&self) -> MmsPhase {
        self.client.phase()
    }
    /// Request MMS Conclude only when every owned/independent operation has retired.
    /// Admission failure preserves all scheduling state. Refusal resumes the association without
    /// replay or reset; positive Conclude ends unfinished local plans through process_next.
    /// # Errors
    /// Outstanding requests or shared state/quota/lower admission failure.
    pub fn queue_conclude<E>(&mut self) -> Result<(), TypedMmsClientError<E>> {
        self.client.queue_conclude()
    }
    /// Begin graceful ACSE release only after all outgoing operations have retired.
    /// Both direct release from Associated and release after Concluded use the shared profile.
    /// Lower failure/refusal preserves local plans and invoke policy; accepted release is terminal.
    /// Use abort for immediate termination with pending operations.
    /// # Errors
    /// Outstanding requests or shared phase/state/lower admission failure.
    pub fn begin_release<E>(
        &mut self,
        request: openiec61850_acse::BorrowedReleaseRequest<'_>,
    ) -> Result<(), TypedMmsClientError<E>> {
        if self.client.pending_count() != 0 {
            return Err(BorrowedMmsRunnerError::Client(
                crate::association::AssociationError::OutstandingRequests(
                    self.client.pending_count(),
                ),
            )
            .into());
        }
        self.client.begin_release(request)
    }
    /// Injected lower pumping; preserve upper invariants and do not reset/reconnect.
    pub fn acse_mut(&mut self) -> &mut BorrowedAcseRunner<'m> {
        self.client.acse_mut()
    }
    /// Pump one bounded injected transport turn, then use this view's existing event/lifecycle path.
    /// The I/O context shares one clock for lower checkpoints and upper timestamps. It does not
    /// change queued operation deadlines or accept DATA results automatically. Stop/EOF handling,
    /// operation expiry/cancellation and backend shutdown remain explicit application decisions.
    /// # Errors
    /// Existing transport/checkpoint or upper protocol/lifecycle failure.
    pub fn poll_next<S: openiec61850_platform::ByteStream>(
        &mut self,
        stream: &mut S,
        context: openiec61850_platform::OperationContext<'_>,
    ) -> Result<crate::runner::CallerMmsPollTurn<'_>, crate::runner::CallerMmsPollError<S::Error>>
    {
        let io = self.client.pump_io(stream, context)?;
        let event = self
            .process_next(context.now_ms())
            .map_err(crate::runner::CallerMmsPollError::Protocol)?;
        Ok(crate::runner::CallerMmsPollTurn { io, event })
    }
    /// Process transport events. Positive Conclude or peer rejection/release/abort finishes every contract.
    /// # Errors
    /// Normal protocol/state/negotiation failure, preserving retained-input semantics.
    pub fn process_next<E>(
        &mut self,
        now: u64,
    ) -> Result<Option<BorrowedMmsEvent<'_>>, TypedMmsClientError<E>> {
        let event = self.client.process_next(now)?;
        if matches!(
            &event,
            Some(
                BorrowedMmsEvent::AssociationRejected(_)
                    | BorrowedMmsEvent::Concluded
                    | BorrowedMmsEvent::Released(_)
                    | BorrowedMmsEvent::Aborted(_)
            )
        ) {
            self.states[..self.contracts.len()].fill(CallerMmsReadState::Finished);
        }
        Ok(event)
    }
    /// Discard invalid retained input without retiring any operation.
    pub fn discard_pending_pdu(&mut self) -> bool {
        self.client.discard_pending_pdu()
    }
}
impl Drop for CallerMmsReadScheduler<'_, '_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        for (index, contract) in self.contracts.iter().enumerate() {
            if self.states[index] == CallerMmsReadState::Pending {
                self.client
                    .cancel::<core::convert::Infallible>(contract.invoke_id())
                    .expect("scheduled Read association and operation invariants");
                self.states[index] = CallerMmsReadState::Finished;
            }
        }
    }
}
fn local<E>(message: &'static str) -> TypedMmsClientError<E> {
    BorrowedMmsRunnerError::VariableAccess(VariableAccessError::MissingField(message)).into()
}
