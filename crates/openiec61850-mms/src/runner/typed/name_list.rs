//! Exclusive caller-memory query/operation binding to one live client association.
use super::{
    BorrowedMmsClient, BorrowedMmsEvent, BorrowedMmsRequest, BorrowedMmsResponse,
    BorrowedMmsResponseValue, BorrowedMmsRunnerError, MmsOperation, MmsPhase, MmsResponseLimits,
    TypedMmsClientError,
};
use crate::{
    services::{
        CallerNameListScan, CallerNameListScanState, CallerNameListScanUsage, ServiceError,
    },
    variable_access::VariableAccessLimits,
};
use openiec61850_acse::{BorrowedAbort, runner::BorrowedAcseRunner};

/// One query bound by exclusive borrows to a live caller client and its name storage.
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
/// use openiec61850_mms::{runner::BorrowedMmsClient, services::CallerNameListScan};
/// fn cannot_conclude(client: &mut BorrowedMmsClient<'_, '_, '_>,
///                     traversal: &mut CallerNameListScan<'_, '_>) {
///     let mut session = client.bind_name_list_scan(traversal, 0).unwrap();
///     client.queue_conclude::<Infallible>().unwrap();
///     session.queue_next::<Infallible>(1, 0).unwrap();
/// }
/// ```
pub struct CallerMmsNameListSession<'client, 'p, 'm, 'o, 'traversal, 'q, 'memory> {
    client: &'client mut BorrowedMmsClient<'p, 'm, 'o>,
    traversal: &'traversal mut CallerNameListScan<'q, 'memory>,
    pending: Option<u32>,
    cancel_on_drop: bool,
    scope_override: Option<crate::services::ObjectScope<'traversal>>,
}
impl<'p, 'm, 'o> BorrowedMmsClient<'p, 'm, 'o> {
    /// Exclusively bind a fresh traversal to this associated client. No outstanding requests or
    /// accepted pages may already exist. The first request starts without a marker.
    /// Failed binding preserves client/traversal/history; the original deadline is validated.
    /// # Errors
    /// Inactive client, outstanding operations, previously used/inactive or expired traversal.
    pub fn bind_name_list_scan<'client, 't, 'q, 'memory>(
        &'client mut self,
        traversal: &'t mut CallerNameListScan<'q, 'memory>,
        now: u64,
    ) -> Result<CallerMmsNameListSession<'client, 'p, 'm, 'o, 't, 'q, 'memory>, ServiceError> {
        if self.phase() != MmsPhase::Associated || self.pending_count() != 0 {
            return Err(invalid("idle associated name-list client"));
        }
        if traversal.usage().pages != 0 {
            return Err(invalid("fresh name-list traversal"));
        }
        traversal.request(now)?;
        Ok(CallerMmsNameListSession {
            client: self,
            traversal,
            pending: None,
            cancel_on_drop: true,
            scope_override: None,
        })
    }
}
impl<'m> CallerMmsNameListSession<'_, '_, 'm, '_, '_, '_, '_> {
    /// Outstanding page ID; retained across malformed/cycling/quota-rejected responses.
    pub const fn pending_id(&self) -> Option<u32> {
        self.pending
    }
    /// Local traversal state.
    pub const fn state(&self) -> CallerNameListScanState {
        self.traversal.state()
    }
    /// Whole-query accepted page/entry/byte usage.
    pub const fn usage(&self) -> CallerNameListScanUsage {
        self.traversal.usage()
    }
    /// Queue exactly the current continuation using its original limits and absolute deadline.
    /// Failed lower admission leaves session/operation/history unchanged; duplicate queueing fails.
    /// # Errors
    /// Already pending/inactive/expired query or typed client encoding/admission failure.
    pub fn queue_next<E>(&mut self, id: u32, now: u64) -> Result<(), TypedMmsClientError<E>> {
        if self.pending.is_some() {
            return Err(local("one outstanding name-list page"));
        }
        let mut query = self
            .traversal
            .request(now)
            .map_err(|error| local_error(error))?;
        if let Some(scope) = self.scope_override {
            query.object_scope = scope;
        }
        self.client.queue(
            id,
            self.traversal.deadline_ms(),
            BorrowedMmsRequest::GetNameList(query),
            VariableAccessLimits::default(),
        )?;
        self.pending = Some(id);
        Ok(())
    }
    /// Queue the current continuation using the next fresh monotonic client ID.
    /// The original query deadline and page limits are retained. Failure consumes no ID and
    /// preserves pending ownership, name history and usage; successful admission returns its ID.
    /// This uses the same bound queue path as queue_next; it does not retry/replay a remote page.
    /// # Errors
    /// Missing/exhausted sequence policy or normal bound-query state/codec/admission failure.
    pub fn queue_next_fresh<E>(&mut self, now: u64) -> Result<u32, TypedMmsClientError<E>> {
        let id = self.client.next_invoke_id()?;
        self.queue_next(id, now)?;
        Ok(id)
    }
    /// Queue an independent service with a fresh ID and its own original deadline.
    /// Typed/raw GetNameList remains forbidden here, preserving exclusive continuation ownership.
    /// # Errors
    /// Missing/exhausted sequence policy, forbidden name-list request or ordinary queue failure.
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
    /// Queue an independent outgoing service alongside the name-list query.
    /// Typed or raw GetNameList requests are rejected here: only `queue_next`/`queue_next_fresh` may drive the
    /// bound query. The service keeps its own caller deadline; no name-list deadline is substituted.
    /// # Errors
    /// Independent GetNameList attempt or existing typed-client metadata/state/admission failure.
    pub fn queue_other<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        if matches!(
            request.operation(),
            MmsOperation::GetNameList | MmsOperation::Raw { service: 1 }
        ) {
            return Err(local("name-list requests use bound continuation"));
        }
        self.client.queue(id, deadline, request, limits)
    }
    /// Outstanding operation metadata, including independent services.
    pub fn pending_operation(&self, id: u32) -> Option<MmsOperation> {
        self.client.pending_operation(id)
    }
    /// Number of outstanding name-list and independent service operations.
    pub const fn pending_count(&self) -> usize {
        self.client.pending_count()
    }
    /// Validated envelope ID for choosing the name-list or independent-service accept path.
    /// # Errors
    /// Inactive/missing DATA or malformed confirmed response/negative PDU.
    pub fn response_invoke_id<E>(&self) -> Result<u32, TypedMmsClientError<E>> {
        self.client.response_invoke_id()
    }
    /// Accept another service response without admitting/retiring the name-list page.
    /// Positive and negative replies retain the normal typed-client validation/expiry semantics.
    /// A response for the current name-list ID is rejected before any operation is retired.
    /// # Errors
    /// GetNameList response on the wrong path or normal typed-client service/ID/codec/deadline failure.
    pub fn accept_other_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        if self.pending == Some(self.client.response_invoke_id::<E>()?) {
            return Err(local("name-list response requires traversal admission"));
        }
        self.client.accept_response(now, limits)
    }
    /// Cancel another outgoing operation without changing the name-list query.
    /// # Errors
    /// Current name-list ID (use `cancel`) or underlying client cancellation failure.
    pub fn cancel_other<E>(&mut self, id: u32) -> Result<(), TypedMmsClientError<E>> {
        if self.pending == Some(id) {
            return Err(local("name-list cancellation uses bound query"));
        }
        self.client.cancel(id)
    }
    /// Atomically expire operations into caller IDs using the shared sorted registry.
    /// Insufficient output preserves all operations, output and traversal state. Expiring the
    /// current page, or the original query deadline between pages, cancels traversal after success.
    /// Other expired services do not affect name-list history or its deadline.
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
    /// Validate/correlate the outstanding page before name admission and ID retirement.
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
            .ok_or_else(|| local("outstanding name-list page"))?;
        self.traversal
            .request(now)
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
            .accept_name_list_response(id, now, self.traversal)?;
        self.pending = None;
        Ok(BorrowedMmsResponse {
            invoke_id: id,
            operation: MmsOperation::GetNameList,
            value: BorrowedMmsResponseValue::GetNameList(page),
            read_specification: None,
        })
    }
    /// Validate unsolicited InformationReport while a name-list page is pending or between pages.
    /// Report validation/quotas do not retire the page or advance name history. IEC report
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
    /// Validate an incoming peer file request without changing the outgoing name-list ID/history.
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
    /// Reply to an application-approved incoming file request without retiring a name-list page.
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
    /// Cancel the local name-list operation first, then traversal; no wire Cancel is sent.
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
        let context = if self.traversal.state() == CallerNameListScanState::Active {
            context.with_deadline(self.traversal.deadline_ms())
        } else {
            context
        };
        context.checkpoint().map_err(|stop| {
            crate::runner::CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(
                stop,
            ))
        })?;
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
impl Drop for CallerMmsNameListSession<'_, '_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.traversal.cancel();
        }
    }
}
fn invalid(message: &'static str) -> ServiceError {
    ServiceError::MissingField(message)
}
fn local<E>(message: &'static str) -> TypedMmsClientError<E> {
    local_error(invalid(message))
}
fn local_error<E>(error: ServiceError) -> TypedMmsClientError<E> {
    TypedMmsClientError::Runner(BorrowedMmsRunnerError::Service(error))
}

mod discovery;
pub use discovery::{
    CallerMmsDiscoveredVariable, CallerMmsDiscoveryBatch, CallerMmsDiscoveryBatchLimits,
    CallerMmsDiscoveryBatchResponse, CallerMmsDiscoveryBatchSession, CallerMmsDiscoveryBatchUsage,
    CallerMmsDiscoveryLimits, CallerMmsDiscoveryPlan, CallerMmsDiscoverySession,
    CallerMmsDiscoveryState, CallerMmsDiscoveryUsage, CallerMmsSchemaSlot,
};
