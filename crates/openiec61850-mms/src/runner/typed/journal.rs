//! Exclusive caller-memory query/operation binding to one live client association.
use super::{
    BorrowedMmsClient, BorrowedMmsEvent, BorrowedMmsRequest, BorrowedMmsResponse,
    BorrowedMmsResponseValue, BorrowedMmsRunnerError, MmsOperation, MmsPhase, MmsResponseLimits,
    TypedMmsClientError,
};
use crate::{
    journal::{CallerJournalTraversal, CallerJournalTraversalState, CallerJournalTraversalUsage},
    variable_access::{VariableAccessError, VariableAccessLimits},
};
use openiec61850_acse::{BorrowedAbort, runner::BorrowedAcseRunner};

/// One query bound by exclusive borrows to a live caller client and its cursor storage.
/// No copied session IDs, global counters, atomics or allocator are required. Only this session
/// queues its next query and accepts its outstanding ID. Bind a fresh traversal to an associated,
/// idle client; existing unbound APIs remain separate explicit application primitives.
/// Drop cancels an active traversal to prevent rebinding it after reconnection. Drop does not
/// retire an outstanding client ID or send protocol cancellation: call `cancel` first, or recover
/// the ID through `pending_id`/the client's pending metadata and cancel it explicitly afterwards.
/// Independent services queued through this session remain client-owned after query cancellation/drop.
/// Lower pumping must preserve upper phase invariants, as for the existing caller client API.
/// The client cannot conclude/reconnect through its upper API while this session is borrowed:
/// ```compile_fail
/// use core::convert::Infallible;
/// use openiec61850_mms::{runner::BorrowedMmsClient, journal::CallerJournalTraversal};
/// fn cannot_conclude(client: &mut BorrowedMmsClient<'_, '_, '_>,
///                     traversal: &mut CallerJournalTraversal<'_, '_, '_>) {
///     let mut session = client.bind_journal_traversal(traversal, 0).unwrap();
///     client.queue_conclude::<Infallible>().unwrap();
///     session.queue_next::<Infallible>(1, 0).unwrap();
/// }
/// ```
pub struct CallerMmsJournalSession<'client, 'p, 'm, 'o, 'traversal, 'q, 's, 'memory> {
    client: &'client mut BorrowedMmsClient<'p, 'm, 'o>,
    traversal: &'traversal mut CallerJournalTraversal<'q, 's, 'memory>,
    pending: Option<u32>,
}
impl<'p, 'm, 'o> BorrowedMmsClient<'p, 'm, 'o> {
    /// Exclusively bind a fresh traversal to this associated client. No outstanding requests or
    /// accepted pages may already exist. An initial application-supplied continuation remains valid.
    /// Failed binding preserves client/traversal/history; the original deadline is validated.
    /// # Errors
    /// Inactive client, outstanding operations, previously used/inactive or expired traversal.
    pub fn bind_journal_traversal<'client, 't, 'q, 's, 'memory>(
        &'client mut self,
        traversal: &'t mut CallerJournalTraversal<'q, 's, 'memory>,
        now: u64,
    ) -> Result<
        CallerMmsJournalSession<'client, 'p, 'm, 'o, 't, 'q, 's, 'memory>,
        VariableAccessError,
    > {
        if self.phase() != MmsPhase::Associated || self.pending_count() != 0 {
            return Err(invalid("idle associated journal client"));
        }
        if traversal.usage().pages != 0 {
            return Err(invalid("fresh journal traversal"));
        }
        traversal.query(now)?;
        Ok(CallerMmsJournalSession {
            client: self,
            traversal,
            pending: None,
        })
    }
}
impl<'m> CallerMmsJournalSession<'_, '_, 'm, '_, '_, '_, '_, '_> {
    /// Outstanding page ID; retained across malformed/cycling/quota-rejected responses.
    pub const fn pending_id(&self) -> Option<u32> {
        self.pending
    }
    /// Local traversal state.
    pub const fn state(&self) -> CallerJournalTraversalState {
        self.traversal.state()
    }
    /// Whole-query accepted page/entry/byte usage.
    pub const fn usage(&self) -> CallerJournalTraversalUsage {
        self.traversal.usage()
    }
    /// Queue exactly the current continuation using its original limits and absolute deadline.
    /// Failed lower admission leaves session/operation/history unchanged; duplicate queueing fails.
    /// # Errors
    /// Already pending/inactive/expired query or typed client encoding/admission failure.
    pub fn queue_next<E>(&mut self, id: u32, now: u64) -> Result<(), TypedMmsClientError<E>> {
        if self.pending.is_some() {
            return Err(local("one outstanding journal page"));
        }
        let query = self
            .traversal
            .query(now)
            .map_err(|error| local_error(error))?;
        self.client.queue(
            id,
            self.traversal.deadline_ms(),
            BorrowedMmsRequest::ReadJournal {
                query,
                limits: self.traversal.page_limits(),
            },
            VariableAccessLimits::default(),
        )?;
        self.pending = Some(id);
        Ok(())
    }
    /// Queue the current continuation using the next fresh monotonic client ID.
    /// The original query deadline and page limits are retained. Failure consumes no ID and
    /// preserves pending ownership, cursor history and usage; successful admission returns its ID.
    /// This uses the same bound queue path as queue_next; it does not retry/replay a remote page.
    /// # Errors
    /// Missing/exhausted sequence policy or normal bound-query state/codec/admission failure.
    pub fn queue_next_fresh<E>(&mut self, now: u64) -> Result<u32, TypedMmsClientError<E>> {
        let id = self.client.next_invoke_id()?;
        self.queue_next(id, now)?;
        Ok(id)
    }
    /// Queue an independent service with a fresh ID and its own original deadline.
    /// Typed/raw ReadJournal remains forbidden here, preserving exclusive continuation ownership.
    /// # Errors
    /// Missing/exhausted sequence policy, forbidden journal request or ordinary queue failure.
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
    /// Queue an independent outgoing service alongside the journal query.
    /// Typed or raw ReadJournal requests are rejected here: only `queue_next`/`queue_next_fresh` may drive the
    /// bound query. The service keeps its own caller deadline; no journal deadline is substituted.
    /// # Errors
    /// Independent ReadJournal attempt or existing typed-client metadata/state/admission failure.
    pub fn queue_other<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        if matches!(
            request.operation(),
            MmsOperation::ReadJournal | MmsOperation::Raw { service: 65 }
        ) {
            return Err(local("journal requests use bound continuation"));
        }
        self.client.queue(id, deadline, request, limits)
    }
    /// Outstanding operation metadata, including independent services.
    pub fn pending_operation(&self, id: u32) -> Option<MmsOperation> {
        self.client.pending_operation(id)
    }
    /// Number of outstanding journal and independent service operations.
    pub const fn pending_count(&self) -> usize {
        self.client.pending_count()
    }
    /// Validated envelope ID for choosing the journal or independent-service accept path.
    /// # Errors
    /// Inactive/missing DATA or malformed confirmed response/negative PDU.
    pub fn response_invoke_id<E>(&self) -> Result<u32, TypedMmsClientError<E>> {
        self.client.response_invoke_id()
    }
    /// Accept another service response without admitting/retiring the journal page.
    /// Positive and negative replies retain the normal typed-client validation/expiry semantics.
    /// A response for the current journal ID is rejected before any operation is retired.
    /// # Errors
    /// Journal response on the wrong path or normal typed-client service/ID/codec/deadline failure.
    pub fn accept_other_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        if self.pending == Some(self.client.response_invoke_id::<E>()?) {
            return Err(local("journal response requires traversal admission"));
        }
        self.client.accept_response(now, limits)
    }
    /// Cancel another outgoing operation without changing the journal query.
    /// # Errors
    /// Current journal ID (use `cancel`) or underlying client cancellation failure.
    pub fn cancel_other<E>(&mut self, id: u32) -> Result<(), TypedMmsClientError<E>> {
        if self.pending == Some(id) {
            return Err(local("journal cancellation uses bound query"));
        }
        self.client.cancel(id)
    }
    /// Atomically expire operations into caller IDs using the shared sorted registry.
    /// Insufficient output preserves all operations, output and traversal state. Expiring the
    /// current page, or the original query deadline between pages, cancels traversal after success.
    /// Other expired services do not affect journal history or its deadline.
    /// # Errors
    /// Underlying client state or insufficient expired-ID output storage.
    pub fn expire_into<E>(
        &mut self,
        now: u64,
        output: &mut [u32],
    ) -> Result<usize, TypedMmsClientError<E>> {
        let count = self.client.expire_into(now, output)?;
        if self.pending.is_some_and(|id| output[..count].contains(&id)) {
            self.pending = None;
            self.traversal.cancel();
        } else if self.pending.is_none() && now >= self.traversal.deadline_ms() {
            self.traversal.cancel();
        }
        Ok(count)
    }
    /// Validate/correlate the outstanding page before cursor admission and ID retirement.
    /// Confirmed Error/Reject retires the operation and cancels traversal, returning its borrowed
    /// negative outcome. Malformed responses preserve operation/history and allow explicit retry.
    /// # Errors
    /// No pending page, inactive/expired query, wrong response, page limits/cycles or client failure.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        let id = self
            .pending
            .ok_or_else(|| local("outstanding journal page"))?;
        self.traversal
            .query(now)
            .map_err(|error| local_error(error))?;
        if self.client.response_invoke_id::<E>()? != id {
            return Err(local("response belongs to another pending service"));
        }
        let negative = matches!(
            self.client.runner.response_payload()?.first(),
            Some(0xa2 | 0xa4)
        );
        if negative {
            let response = self
                .client
                .accept_response(now, MmsResponseLimits::default())?;
            self.pending = None;
            self.traversal.cancel();
            return Ok(response);
        }
        let page = self
            .client
            .accept_journal_response(id, now, self.traversal)?;
        self.pending = None;
        Ok(BorrowedMmsResponse {
            invoke_id: id,
            operation: MmsOperation::ReadJournal,
            value: BorrowedMmsResponseValue::ReadJournal(page),
            read_specification: None,
        })
    }
    /// Validate unsolicited InformationReport while a journal page is pending or between pages.
    /// Report validation/quotas do not retire the page or advance cursor history. IEC report
    /// interpretation, association authorization and bounded application delivery remain external.
    /// # Errors
    /// Inactive/missing DATA or complete report validation/quota failure.
    pub fn accept_information_report<E>(
        &self,
        limits: crate::variable_access::information_report::InformationReportLimits,
    ) -> Result<
        crate::variable_access::information_report::BorrowedInformationReport<'_>,
        TypedMmsClientError<E>,
    > {
        self.client.accept_information_report(limits)
    }
    /// Validate an incoming peer file request without changing the outgoing journal ID/history.
    /// Incoming/outgoing ID namespaces are independent, even when numeric IDs match. The
    /// application must correlate/authorize incoming requests and own all file handles/storage.
    /// # Errors
    /// Missing/inactive DATA or complete file request/quota failure.
    pub fn accept_file_request<E>(
        &self,
        limits: crate::file_service::FileLimits,
    ) -> Result<(u32, crate::file_service::BorrowedFileRequest<'_>), TypedMmsClientError<E>> {
        self.client.accept_file_request(limits)
    }
    /// Reply to an application-approved incoming file request without retiring a journal page.
    /// Queue admission failure preserves outgoing operation/history. No authorization or filesystem
    /// adapter is installed; the application owns source names, handles and upload lifecycle.
    /// # Errors
    /// Existing client state, file/output quotas or lower queue admission failure.
    pub fn queue_file_response<E>(
        &mut self,
        id: u32,
        response: crate::file_service::BorrowedFileResponse<'_>,
        limits: crate::file_service::FileLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        self.client.queue_file_response(id, response, limits)
    }
    /// Cancel the local journal operation first, then traversal; no wire Cancel is sent.
    /// Independent outgoing services remain active and retain their original deadlines.
    /// Failure preserves session/traversal metadata according to the underlying client contract.
    /// # Errors
    /// Client cancellation fails in the current protocol state.
    pub fn cancel<E>(&mut self) -> Result<(), TypedMmsClientError<E>> {
        if let Some(id) = self.pending {
            if self.client.pending_operation(id).is_some() {
                self.client.cancel(id)?;
            }
            self.pending = None;
        }
        self.traversal.cancel();
        Ok(())
    }
    /// Explicit abort; cancel local traversal only after successful lower admission.
    /// # Errors
    /// Client abort state/admission failure; nothing changes on failure.
    pub fn abort<E>(&mut self, request: BorrowedAbort<'_>) -> Result<(), TypedMmsClientError<E>> {
        self.client.abort(request)?;
        self.pending = None;
        self.traversal.cancel();
        Ok(())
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
    /// Injected lower pumping; preserve upper phase invariants and do not reset/reconnect this stack.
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
    /// Pump existing lower events. Positive Conclude or terminal rejection/release/abort cancels the bound traversal.
    /// # Errors
    /// Existing client stack/state/negotiation failure; retained input follows raw semantics.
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
            self.pending = None;
            self.traversal.cancel();
        }
        Ok(event)
    }
    /// Explicitly discard invalid retained input, without retiring the page or changing history.
    pub fn discard_pending_pdu(&mut self) -> bool {
        self.client.discard_pending_pdu()
    }
}
impl Drop for CallerMmsJournalSession<'_, '_, '_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        self.traversal.cancel();
    }
}
fn invalid(message: &'static str) -> VariableAccessError {
    VariableAccessError::MissingField(message)
}
fn local<E>(message: &'static str) -> TypedMmsClientError<E> {
    local_error(invalid(message))
}
fn local_error<E>(error: VariableAccessError) -> TypedMmsClientError<E> {
    TypedMmsClientError::Runner(BorrowedMmsRunnerError::VariableAccess(error))
}
