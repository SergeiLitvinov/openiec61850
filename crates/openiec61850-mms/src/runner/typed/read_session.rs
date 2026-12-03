//! Exclusive live-association ownership of one detached exact Read contract.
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

/// One admitted Read bound to exclusive client and contract borrows; no allocator/session IDs.
/// Binding queues the original request. All owned replies go through exact contract validation.
/// Other services may run concurrently, but cannot reuse or accept/cancel the owned invoke ID.
/// Completion, valid expired replies, cancellation and peer termination end operation ownership.
/// Drop cancels a still-pending ID locally, without wire Cancel or a remote outcome claim. Other
/// operations remain client-owned. Lower pumping must preserve upper invariants: do not reset or
/// reconnect lower layers while this session exists. Local cancellation does not fence a late
/// remote reply: do not recycle its ID while the previous response can still arrive. Rebinding
/// is an explicit new operation; revalidate named-list snapshots for the chosen association.
/// ```compile_fail
/// use core::convert::Infallible;
/// use openiec61850_mms::runner::{BorrowedMmsClient, CallerMmsReadContract};
/// fn cannot_bypass(client: &mut BorrowedMmsClient<'_, '_, '_>, contract: &mut CallerMmsReadContract<'_>) {
///     let mut session = client.bind_read_contract::<Infallible>(50, contract).unwrap();
///     client.accept_response::<Infallible>(1, Default::default()).unwrap();
///     session.cancel::<Infallible>().unwrap();
/// }
/// ```
pub struct CallerMmsReadSession<'client, 'p, 'm, 'o, 'contract, 'memory> {
    client: &'client mut BorrowedMmsClient<'p, 'm, 'o>,
    contract: &'contract mut CallerMmsReadContract<'memory>,
    pending: bool,
}
impl<'p, 'm, 'o> BorrowedMmsClient<'p, 'm, 'o> {
    /// Queue and exclusively bind a contract to this associated client. Existing other operations
    /// are allowed; duplicate/full/admission failure preserves all active operations and contract.
    /// The contract cannot be swapped, shared with another session or recovered while bound.
    /// # Errors
    /// Inactive association or normal typed queue/codec/metadata/lower admission failure.
    pub fn bind_read_contract<'client, 'contract, 'memory, E>(
        &'client mut self,
        deadline: u64,
        contract: &'contract mut CallerMmsReadContract<'memory>,
    ) -> Result<CallerMmsReadSession<'client, 'p, 'm, 'o, 'contract, 'memory>, TypedMmsClientError<E>>
    {
        if self.phase() != MmsPhase::Associated {
            return Err(local("associated Read client"));
        }
        self.queue_read_with_contract(deadline, contract)?;
        Ok(CallerMmsReadSession {
            client: self,
            contract,
            pending: true,
        })
    }
}
impl<'m> CallerMmsReadSession<'_, '_, 'm, '_, '_, '_> {
    /// Pending owned Read ID; absent after completion/cancellation/expiry/peer termination.
    pub fn pending_id(&self) -> Option<u32> {
        self.pending.then_some(self.contract.invoke_id())
    }
    /// Current pending operations, including independent services.
    pub fn pending_count(&self) -> usize {
        self.client.pending_count()
    }
    /// Original operation metadata without mutation.
    pub fn pending_operation(&self, id: u32) -> Option<MmsOperation> {
        self.client.pending_operation(id)
    }
    /// Validated response envelope ID for application routing; no operation is retired.
    /// # Errors
    /// Missing/inactive DATA or malformed response/negative envelope.
    pub fn response_invoke_id<E>(&self) -> Result<u32, TypedMmsClientError<E>> {
        self.client.response_invoke_id()
    }
    /// Accept only the owned Read with exact contract admission before ID retirement.
    /// Malformed/mismatched replies preserve ownership; valid expired replies retire it normally.
    /// # Errors
    /// Inactive ownership, wrong response/contract, codec/quotas or underlying deadline/state failure.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        if !self.pending {
            return Err(local("pending bound Read"));
        }
        let id = self.contract.invoke_id();
        let result = self
            .client
            .accept_read_response_with_contract(now, limits, self.contract);
        if result.is_ok()
            || matches!(&result,
            Err(TypedMmsClientError::Runner(BorrowedMmsRunnerError::Client(AssociationError::Confirmed(
                ConfirmedError::DeadlineElapsed(expired))))) if *expired == id)
        {
            self.pending = false;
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
    /// Queue another operation with its own absolute deadline, excluding the reserved Read ID.
    /// # Errors
    /// Reserved ID or normal queue metadata/codec/state/admission failure.
    pub fn queue_other<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        if id == self.contract.invoke_id() {
            return Err(local("reserved bound Read ID"));
        }
        self.client.queue(id, deadline, request, limits)
    }
    /// Accept another positive/negative response without bypassing the owned Read contract.
    /// # Errors
    /// Reserved Read ID or normal typed service/codec/quotas/deadline/state failure.
    pub fn accept_other_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        if self.response_invoke_id::<E>()? == self.contract.invoke_id() {
            return Err(local("bound Read requires contract admission"));
        }
        self.client.accept_response(now, limits)
    }
    /// Cancel the owned ID locally; idempotent after completion. Sends no wire Cancel.
    /// # Errors
    /// Normal client cancellation/state failure; ownership remains on error.
    pub fn cancel<E>(&mut self) -> Result<(), TypedMmsClientError<E>> {
        if self.pending {
            self.client.cancel(self.contract.invoke_id())?;
            self.pending = false;
        }
        Ok(())
    }
    /// Cancel another operation without altering the owned Read.
    /// # Errors
    /// Reserved ID or normal client cancellation failure.
    pub fn cancel_other<E>(&mut self, id: u32) -> Result<(), TypedMmsClientError<E>> {
        if id == self.contract.invoke_id() {
            return Err(local("bound Read cancellation uses session"));
        }
        self.client.cancel(id)
    }
    /// Atomically expire operations into caller IDs; short output preserves all ownership/output.
    /// # Errors
    /// Normal client expiry capacity/state failure.
    pub fn expire_into<E>(
        &mut self,
        now: u64,
        output: &mut [u32],
    ) -> Result<usize, TypedMmsClientError<E>> {
        let count = self.client.expire_into(now, output)?;
        if output[..count].contains(&self.contract.invoke_id()) {
            self.pending = false;
        }
        Ok(count)
    }
    /// Abort the association; failure preserves all operation ownership.
    /// # Errors
    /// Normal client abort/state/lower admission failure.
    pub fn abort<E>(&mut self, request: BorrowedAbort<'_>) -> Result<(), TypedMmsClientError<E>> {
        self.client.abort(request)?;
        self.pending = false;
        Ok(())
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
    /// Injected lower pumping. Preserve upper phase invariants and do not reconnect/reset.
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
    /// Pump existing events; Conclude/peer rejection/release/abort ends owned Read and client metadata.
    /// # Errors
    /// Normal client protocol/state/negotiation failure, with raw retained-input semantics.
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
            self.pending = false;
        }
        Ok(event)
    }
    /// Discard invalid retained input without retiring the owned Read or other operations.
    pub fn discard_pending_pdu(&mut self) -> bool {
        self.client.discard_pending_pdu()
    }
}
impl Drop for CallerMmsReadSession<'_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        if self.pending {
            self.client
                .cancel::<core::convert::Infallible>(self.contract.invoke_id())
                .expect("bound Read association and operation invariants");
        }
    }
}
fn local<E>(message: &'static str) -> TypedMmsClientError<E> {
    BorrowedMmsRunnerError::VariableAccess(VariableAccessError::MissingField(message)).into()
}
