//! One original-association caller-owned variable-directory/schema observation.
use super::{
    BorrowedAbort, BorrowedAcseRunner, BorrowedMmsClient, BorrowedMmsEvent, BorrowedMmsRequest,
    BorrowedMmsResponse, BorrowedMmsResponseValue, BorrowedMmsRunnerError,
    CallerMmsNameListSession, CallerNameListScan, CallerNameListScanState, MmsOperation, MmsPhase,
    MmsResponseLimits, ServiceError, TypedMmsClientError, VariableAccessLimits, invalid, local,
    local_error,
};
use crate::{
    services::{CallerNameListScanUsage, ObjectClass, ObjectScope},
    variable_access::{
        ObjectName,
        type_description::{self, BorrowedVariableAttributes, TypeLimits},
    },
    writer,
};
/// Independent caller buffer retaining a complete validated attributes response.
pub struct CallerMmsSchemaSlot<'memory> {
    bytes: &'memory mut [u8],
    length: usize,
}
impl<'m> CallerMmsSchemaSlot<'m> {
    /// Fresh slot without clearing application bytes.
    pub const fn new(bytes: &'m mut [u8]) -> Self {
        Self { bytes, length: 0 }
    }
    /// Available whole-response bytes.
    pub const fn capacity(&self) -> usize {
        self.bytes.len()
    }
    /// Explicit logical reset; bytes are not zeroized.
    pub fn clear(&mut self) {
        self.length = 0;
    }
    /// Reclaim bytes and the validated used prefix after releasing a completed plan.
    pub fn into_storage(self) -> (&'m mut [u8], usize) {
        (self.bytes, self.length)
    }
}
/// Metadata quotas, independent of the name scan's whole-query/per-page budgets.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsDiscoveryLimits {
    /// Complete response and resolved type validation profile.
    pub types: TypeLimits,
    /// Maximum complete copied attributes PDU per variable; every declared slot must cover it.
    pub max_attribute_bytes: usize,
    /// Maximum aggregate copied attributes PDU bytes.
    pub max_total_attribute_bytes: usize,
}
impl Default for CallerMmsDiscoveryLimits {
    fn default() -> Self {
        Self {
            types: TypeLimits::default(),
            max_attribute_bytes: 65_536,
            max_total_attribute_bytes: 16 * 1024 * 1024,
        }
    }
}
/// Local scoped discovery phase; no remote snapshot/version assertion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsDiscoveryState {
    /// Complete the original variable name scan.
    Names,
    /// Collect one schema for every accepted name in observation order.
    Attributes,
    /// Names and every schema are available from caller storage.
    Complete,
    /// Partial metadata discarded; plan cannot be rebound/replayed.
    Cancelled,
}
/// Accepted whole-plan name/metadata usage.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallerMmsDiscoveryUsage {
    /// Shared name-scan usage.
    pub names: CallerNameListScanUsage,
    /// Complete accepted attributes responses.
    pub attributes: usize,
    /// Copied whole-response bytes.
    pub attribute_bytes: usize,
}
/// Exact observed variable identity and retained resolved schema.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsDiscoveredVariable<'a> {
    /// Name reconstructed from the original scope and exact observed identifier.
    pub name: ObjectName<'a>,
    /// Whole validated metadata; borrows independent caller storage.
    pub attributes: BorrowedVariableAttributes<'a>,
}
struct Metadata<'slots, 'memory> {
    slots: &'slots mut [CallerMmsSchemaSlot<'memory>],
    limits: CallerMmsDiscoveryLimits,
    state: CallerMmsDiscoveryState,
    names: usize,
    count: usize,
    bytes: usize,
}
impl Metadata<'_, '_> {
    fn cancel(&mut self) {
        if self.state != CallerMmsDiscoveryState::Complete {
            self.discard();
        }
    }
    fn discard(&mut self) {
        for slot in self.slots.iter_mut() {
            slot.clear();
        }
        self.state = CallerMmsDiscoveryState::Cancelled;
        self.names = 0;
        self.count = 0;
        self.bytes = 0;
    }
}
/// Caller-owned plan and completed results; no client/receive pointer or allocator is retained.
/// Supply one independent schema buffer per declared maximum name. Results are published only
/// after the complete directory and every metadata reply. Names/types may change remotely during
/// the observation; no atomic peer snapshot, CDC inference or reconnect/replay is promised.
pub struct CallerMmsDiscoveryPlan<'q, 'names, 'slots, 'schema> {
    scan: CallerNameListScan<'q, 'names>,
    metadata: Metadata<'slots, 'schema>,
    domain: Option<(&'names mut [u8], usize)>,
    generation: u64,
}
impl<'q, 'names, 'slots, 'schema> CallerMmsDiscoveryPlan<'q, 'names, 'slots, 'schema> {
    /// Prepare a fresh NamedVariable scan and fresh independent schema slots without writing them.
    /// All declared name slots must cover the per-variable byte policy; limits are not clamped.
    /// # Errors
    /// Wrong/used scan, invalid type/byte policy, insufficient or previously used schema storage.
    pub fn new(
        scan: CallerNameListScan<'q, 'names>,
        slots: &'slots mut [CallerMmsSchemaSlot<'schema>],
        limits: CallerMmsDiscoveryLimits,
    ) -> Result<Self, ServiceError> {
        if !matches!(
            scan.object_class(),
            ObjectClass::NamedVariable | ObjectClass::NamedVariableList
        ) || scan.state() != CallerNameListScanState::Active
            || scan.usage().pages != 0
        {
            return Err(invalid("fresh variable directory for discovery"));
        }
        let required = scan.limits().max_identifiers;
        if slots.len() < required
            || limits.max_attribute_bytes == 0
            || limits.max_total_attribute_bytes == 0
            || slots[..required]
                .iter()
                .any(|slot| slot.length != 0 || slot.capacity() < limits.max_attribute_bytes)
        {
            return Err(invalid("fresh complete caller discovery storage"));
        }
        writer::measured(|w| {
            type_description::encode_name_request(0, ObjectName::VmdSpecific(b"x"), limits.types, w)
        })
        .map_err(|_| invalid("caller discovery type limits"))?;
        Ok(Self {
            scan,
            domain: None,
            generation: 1,
            metadata: Metadata {
                slots: &mut slots[..required],
                limits,
                state: CallerMmsDiscoveryState::Names,
                names: 0,
                count: 0,
                bytes: 0,
            },
        })
    }
    /// Reserve independent caller storage for an automatically discovered domain identity.
    /// The fresh variable scan must use VMD as an unbound placeholder. This plan is driven only
    /// through `CallerMmsDiscoveryBatch::discover_domains`; scoped/configured binding rejects it.
    /// Constructor failure writes nothing; the batch validates declared domain-name capacity.
    /// # Errors
    /// Non-VMD scan, invalid discovery plan/storage or empty domain buffer.
    pub fn new_domain(
        scan: CallerNameListScan<'q, 'names>,
        slots: &'slots mut [CallerMmsSchemaSlot<'schema>],
        domain: &'names mut [u8],
        limits: CallerMmsDiscoveryLimits,
    ) -> Result<Self, ServiceError> {
        if scan.object_scope() != ObjectScope::VmdSpecific || domain.is_empty() {
            return Err(invalid("fresh unbound domain discovery storage"));
        }
        let mut plan = Self::new(scan, slots, limits)?;
        plan.domain = Some((domain, 0));
        Ok(plan)
    }
    fn scope(&self) -> ObjectScope<'_> {
        match &self.domain {
            Some((bytes, length)) if *length != 0 => ObjectScope::DomainSpecific(&bytes[..*length]),
            _ => self.scan.object_scope(),
        }
    }
    /// Local discovery state.
    pub const fn state(&self) -> CallerMmsDiscoveryState {
        self.metadata.state
    }
    /// Local observation generation, starting at one. Unique only within this plan's lifetime;
    /// not a peer version, association identity or proof of an atomic remote snapshot.
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    /// Refresh a completed/cancelled scoped observation using the same buffers and quotas.
    /// All old results become inaccessible immediately; publication still requires every new
    /// name and schema. Domain-catalog plans must instead be restarted through their batch.
    /// An exclusive bound session or borrowed result prevents this call until released.
    /// Retire pending IDs left by a dropped session before binding again; invoke fences remain.
    /// ```compile_fail
    /// use openiec61850_mms::runner::CallerMmsDiscoveryPlan;
    /// fn retained_result(plan: &mut CallerMmsDiscoveryPlan<'_, '_, '_, '_>) {
    ///     let old = plan.variable(0).unwrap();
    ///     plan.restart(1, 100).unwrap();
    ///     let _ = old.attributes.description.node();
    /// }
    /// ```
    /// # Errors
    /// Active/fresh plan, automatic-domain plan, elapsed new deadline or generation exhaustion.
    /// Failure preserves the old results and all caller bytes.
    pub fn restart(&mut self, now: u64, deadline: u64) -> Result<(), ServiceError> {
        if self.domain.is_some()
            || !matches!(
                self.state(),
                CallerMmsDiscoveryState::Complete | CallerMmsDiscoveryState::Cancelled
            )
            || deadline <= now
            || self.generation == u64::MAX
        {
            return Err(invalid(
                "terminal scoped discovery and fresh generation/deadline",
            ));
        }
        self.reset_observation(deadline);
        Ok(())
    }
    fn reset_observation(&mut self, deadline: u64) {
        self.scan.reset_observation(deadline);
        self.metadata.discard();
        self.metadata.state = CallerMmsDiscoveryState::Names;
        if let Some((_, length)) = &mut self.domain {
            *length = 0;
        }
        self.generation += 1;
    }
    /// Accepted usage; cancelled plans expose zero logical results.
    pub fn usage(&self) -> CallerMmsDiscoveryUsage {
        usage(&self.scan, &self.metadata)
    }
    /// Exact name and schema only after whole-plan completion, independent of client receive bytes.
    /// # Errors
    /// Incomplete/cancelled/out-of-range result or retained codec invariant failure.
    pub fn variable(&self, index: usize) -> Result<CallerMmsDiscoveredVariable<'_>, ServiceError> {
        if self.scan.object_class() != ObjectClass::NamedVariable
            || self.state() != CallerMmsDiscoveryState::Complete
            || index >= self.metadata.count
        {
            return Err(invalid("complete caller discovery variable"));
        }
        let slot = &self.metadata.slots[index];
        let (_, attributes) = type_description::decode_response_borrowed(
            &slot.bytes[..slot.length],
            self.metadata.limits.types,
        )
        .map_err(|_| invalid("retained discovery attributes"))?;
        Ok(CallerMmsDiscoveredVariable {
            name: variable_name_in_scope(&self.scan, self.scope(), index)?,
            attributes,
        })
    }
}
/// Exclusive original-client directory plus schema traversal; no OS/runtime or heap dependency.
/// Drop cancels unfinished plan results but leaves a queued client ID for explicit cleanup.
/// Call cancel first to retire it; independent outgoing operations retain their own deadlines.
/// ```compile_fail
/// use core::convert::Infallible;
/// use openiec61850_mms::runner::{BorrowedMmsClient,CallerMmsDiscoveryPlan};
/// fn cannot_bypass(client:&mut BorrowedMmsClient<'_, '_, '_>,plan:&mut CallerMmsDiscoveryPlan<'_, '_, '_, '_>) {
///     let mut session=client.bind_discovery_plan(plan,0).unwrap();
///     client.queue_conclude::<Infallible>().unwrap();
///     session.queue_next::<Infallible>(1,0).unwrap();
/// }
/// ```
pub struct CallerMmsDiscoverySession<'client, 'p, 'm, 'o, 'plan, 'q, 'names, 'slots, 'schema> {
    names: CallerMmsNameListSession<'client, 'p, 'm, 'o, 'plan, 'q, 'names>,
    metadata: &'plan mut Metadata<'slots, 'schema>,
    pending: Option<u32>,
    cancel_on_drop: bool,
}
impl<'p, 'm, 'o> BorrowedMmsClient<'p, 'm, 'o> {
    /// Bind a fresh full scoped variable/schema observation to this idle associated client.
    /// # Errors
    /// Used/expired plan, non-idle/inactive client or normal name-scan binding failure.
    pub fn bind_discovery_plan<'c, 'plan, 'q, 'names, 'slots, 'schema>(
        &'c mut self,
        plan: &'plan mut CallerMmsDiscoveryPlan<'q, 'names, 'slots, 'schema>,
        now: u64,
    ) -> Result<
        CallerMmsDiscoverySession<'c, 'p, 'm, 'o, 'plan, 'q, 'names, 'slots, 'schema>,
        ServiceError,
    > {
        if plan.domain.is_some()
            || plan.metadata.state != CallerMmsDiscoveryState::Names
            || plan.metadata.count != 0
        {
            return Err(invalid("fresh caller discovery plan"));
        }
        let names = self.bind_name_list_scan(&mut plan.scan, now)?;
        Ok(CallerMmsDiscoverySession {
            names,
            metadata: &mut plan.metadata,
            pending: None,
            cancel_on_drop: true,
        })
    }
}
impl<'m> CallerMmsDiscoverySession<'_, '_, 'm, '_, '_, '_, '_, '_, '_> {
    /// Local discovery state.
    pub const fn state(&self) -> CallerMmsDiscoveryState {
        self.metadata.state
    }
    /// Accepted whole-plan usage.
    pub fn usage(&self) -> CallerMmsDiscoveryUsage {
        usage(self.names.traversal, self.metadata)
    }
    /// Current bound directory or metadata ID.
    pub fn pending_id(&self) -> Option<u32> {
        self.pending.or(self.names.pending_id())
    }
    /// Queue one exact next request under the original name-scan deadline.
    /// # Errors
    /// Inactive/expired/complete plan, pending request or shared typed admission failure.
    pub fn queue_next<E>(&mut self, id: u32, now: u64) -> Result<(), TypedMmsClientError<E>> {
        self.active(now)?;
        if self.pending_id().is_some() {
            return Err(local("one pending discovery request"));
        }
        if self.state() == CallerMmsDiscoveryState::Names {
            return self.names.queue_next(id, now);
        }
        let name = variable_name_in_scope(
            self.names.traversal,
            self.names
                .scope_override
                .unwrap_or_else(|| self.names.traversal.object_scope()),
            self.metadata.count,
        )
        .map_err(local_error)?;
        self.names.client.queue(
            id,
            self.names.traversal.deadline_ms(),
            if self.names.traversal.object_class() == ObjectClass::NamedVariableList {
                BorrowedMmsRequest::GetNamedVariableListAttributes(name)
            } else {
                BorrowedMmsRequest::GetVariableAccessAttributes {
                    name,
                    limits: self.metadata.limits.types,
                }
            },
            VariableAccessLimits::default(),
        )?;
        self.pending = Some(id);
        Ok(())
    }
    /// Use the shared fresh-ID policy; failed admission consumes no ID.
    /// # Errors
    /// Missing/exhausted invoke policy or queue_next failure.
    pub fn queue_next_fresh<E>(&mut self, now: u64) -> Result<u32, TypedMmsClientError<E>> {
        let id = self.names.client.next_invoke_id()?;
        self.queue_next(id, now)?;
        Ok(id)
    }
    /// Accept only the current discovery reply. Positive schemas are copied independently after
    /// complete codec/capacity/aggregate preflight and shared correlation. Invalid/quota-rejected
    /// replies preserve all storage and the pending ID. Correlated negatives cancel partial results.
    /// # Errors
    /// State/deadline/correlation/codec/whole-plan byte failure.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        self.active(now)?;
        if self.state() == CallerMmsDiscoveryState::Names {
            let response = self.names.accept_response(now)?;
            match response.value {
                BorrowedMmsResponseValue::GetNameList(page) => {
                    self.metadata.names += page.identifiers.len();
                    if !page.more_follows {
                        self.metadata.state = if self.metadata.names == 0 {
                            CallerMmsDiscoveryState::Complete
                        } else {
                            CallerMmsDiscoveryState::Attributes
                        };
                    }
                }
                BorrowedMmsResponseValue::Negative(_) => self.metadata.cancel(),
                _ => {}
            }
            return Ok(response);
        }
        let id = self
            .pending
            .ok_or_else(|| local("pending discovery attributes"))?;
        if self.names.response_invoke_id::<E>()? != id {
            return Err(local("response belongs to another discovery service"));
        }
        let bytes = self.names.client.runner.response_payload()?;
        if matches!(bytes.first(), Some(0xa2 | 0xa4)) {
            let response = self
                .names
                .client
                .accept_response(now, MmsResponseLimits::default())?;
            self.pending = None;
            self.metadata.cancel();
            return Ok(response);
        }
        let lists = self.names.traversal.object_class() == ObjectClass::NamedVariableList;
        let length = bytes.len();
        if length > self.metadata.limits.max_attribute_bytes {
            return Err(local_error(ServiceError::ResourceLimitExceeded {
                resource: "caller discovery attributes bytes",
                limit: self.metadata.limits.max_attribute_bytes,
            }));
        }
        let total = self
            .metadata
            .bytes
            .checked_add(length)
            .filter(|n| *n <= self.metadata.limits.max_total_attribute_bytes)
            .ok_or_else(|| {
                local_error(ServiceError::ResourceLimitExceeded {
                    resource: "caller discovery aggregate attributes bytes",
                    limit: self.metadata.limits.max_total_attribute_bytes,
                })
            })?;
        self.names.client.accept_response(
            now,
            MmsResponseLimits {
                types: self.metadata.limits.types,
                ..MmsResponseLimits::default()
            },
        )?;
        let slot = &mut self.metadata.slots[self.metadata.count];
        slot.bytes[..length].copy_from_slice(self.names.client.runner.response_payload()?);
        slot.length = length;
        self.metadata.count += 1;
        self.metadata.bytes = total;
        self.pending = None;
        if self.metadata.count == self.metadata.names {
            self.metadata.state = CallerMmsDiscoveryState::Complete;
        }
        let bytes = &slot.bytes[..length];
        let value = if lists {
            crate::variable_access::decode_get_named_variable_list_attributes_response_borrowed(
                bytes,
                VariableAccessLimits::default(),
            )
            .map(|(_, v)| BorrowedMmsResponseValue::NamedVariableListAttributes(v))
        } else {
            type_description::decode_response_borrowed(bytes, self.metadata.limits.types)
                .map(|(_, v)| BorrowedMmsResponseValue::VariableAccessAttributes(v))
        }
        .map_err(|e| TypedMmsClientError::Runner(BorrowedMmsRunnerError::VariableAccess(e)))?;
        Ok(BorrowedMmsResponse {
            invoke_id: id,
            operation: if lists {
                MmsOperation::GetNamedVariableListAttributes
            } else {
                MmsOperation::GetVariableAccessAttributes
            },
            value,
            read_specification: None,
        })
    }
    /// Independent services cannot queue another directory or attributes operation.
    /// # Errors
    /// Forbidden operation or normal client admission failure.
    pub fn queue_other<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        if matches!(
            request.operation(),
            MmsOperation::GetVariableAccessAttributes | MmsOperation::Raw { service: 6 }
        ) {
            return Err(local("attributes use bound discovery"));
        }
        self.names.queue_other(id, deadline, request, limits)
    }
    /// Fresh-ID independent admission, preserving its original deadline.
    /// # Errors
    /// Invoke policy or queue_other failure.
    pub fn queue_other_fresh<E>(
        &mut self,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<u32, TypedMmsClientError<E>> {
        let id = self.names.client.next_invoke_id()?;
        self.queue_other(id, deadline, request, limits)?;
        Ok(id)
    }
    /// Route independent responses without retiring the discovery operation.
    /// # Errors
    /// Bound discovery ID or shared response/codec failure.
    pub fn accept_other_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        if self.pending == Some(self.names.response_invoke_id::<E>()?) {
            return Err(local("attributes require discovery admission"));
        }
        self.names.accept_other_response(now, limits)
    }
    /// Cancel an independent operation only.
    /// # Errors
    /// Bound ID or underlying cancellation failure.
    pub fn cancel_other<E>(&mut self, id: u32) -> Result<(), TypedMmsClientError<E>> {
        if self.pending == Some(id) {
            return Err(local("discovery cancellation uses cancel"));
        }
        self.names.cancel_other(id)
    }
    /// Atomic shared expiry; insufficient caller ID output changes nothing.
    /// # Errors
    /// Shared registry state or expired-ID capacity failure.
    pub fn expire_into<E>(
        &mut self,
        now: u64,
        output: &mut [u32],
    ) -> Result<usize, TypedMmsClientError<E>> {
        let count = self.names.expire_into(now, output)?;
        if self.pending.is_some_and(|id| output[..count].contains(&id))
            || (now >= self.names.traversal.deadline_ms()
                && self.state() != CallerMmsDiscoveryState::Complete)
            || self.names.state() == CallerNameListScanState::Cancelled
        {
            self.pending = None;
            self.metadata.cancel();
        }
        Ok(count)
    }
    /// Validate unsolicited InformationReport while a discovery request is pending or between pages.
    /// Report validation/quotas do not retire the page or advance discovery history. IEC report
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
        self.names.accept_information_report(limits)
    }
    /// Validate an incoming peer file request without changing the outgoing discovery ID/history.
    /// Incoming/outgoing ID namespaces are independent, even when numeric IDs match. The
    /// application must correlate/authorize incoming requests and own all file handles/storage.
    /// # Errors
    /// Missing/inactive DATA or complete file request/quota failure.
    pub fn accept_file_request<E>(
        &self,
        limits: crate::file_service::FileLimits,
    ) -> Result<(u32, crate::file_service::BorrowedFileRequest<'_>), TypedMmsClientError<E>> {
        self.names.accept_file_request(limits)
    }
    /// Reply to an application-approved incoming file request without retiring a discovery request.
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
        self.names.queue_file_response(id, response, limits)
    }
    /// Retire the local bound operation and discard partial results; no wire Cancel is sent.
    /// Independent operations remain client-owned.
    /// # Errors
    /// Underlying client cancellation failure; metadata is retained until success.
    pub fn cancel<E>(&mut self) -> Result<(), TypedMmsClientError<E>> {
        if let Some(id) = self.pending {
            self.names.client.cancel(id)?;
            self.pending = None;
        }
        self.names.cancel()?;
        self.metadata.cancel();
        Ok(())
    }
    /// Current shared association phase.
    pub fn phase(&self) -> MmsPhase {
        self.names.phase()
    }
    /// Complete pending operation count, including independent services.
    pub fn pending_count(&self) -> usize {
        self.names.pending_count()
    }
    /// Shared pending metadata.
    pub fn pending_operation(&self, id: u32) -> Option<MmsOperation> {
        self.names.pending_operation(id)
    }
    /// Validated routing ID for retained response input.
    /// # Errors
    /// Missing/malformed retained response.
    pub fn response_invoke_id<E>(&self) -> Result<u32, TypedMmsClientError<E>> {
        self.names.response_invoke_id()
    }
    /// Explicitly discard invalid retained input without retiring IDs or advancing discovery.
    pub fn discard_pending_pdu(&mut self) -> bool {
        self.names.discard_pending_pdu()
    }
    /// Injected lower pumping; retain upper state invariants.
    pub fn acse_mut(&mut self) -> &mut BorrowedAcseRunner<'m> {
        self.names.acse_mut()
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
        let context = if matches!(
            self.state(),
            CallerMmsDiscoveryState::Names | CallerMmsDiscoveryState::Attributes
        ) {
            context.with_deadline(self.names.traversal.deadline_ms())
        } else {
            context
        };
        context.checkpoint().map_err(|stop| {
            crate::runner::CallerMmsPollError::Stream(openiec61850_osi::TpktStreamError::Stopped(
                stop,
            ))
        })?;
        let io = self.names.client.pump_io(stream, context)?;
        let event = self
            .process_next(context.now_ms())
            .map_err(crate::runner::CallerMmsPollError::Protocol)?;
        Ok(crate::runner::CallerMmsPollTurn { io, event })
    }
    /// Process upper events; terminal association events discard unfinished discovery.
    /// # Errors
    /// Shared stack/negotiation failure.
    pub fn process_next<E>(
        &mut self,
        now: u64,
    ) -> Result<Option<BorrowedMmsEvent<'_>>, TypedMmsClientError<E>> {
        let event = self.names.process_next(now)?;
        if matches!(
            event,
            Some(
                BorrowedMmsEvent::AssociationRejected(_)
                    | BorrowedMmsEvent::Concluded
                    | BorrowedMmsEvent::Released(_)
                    | BorrowedMmsEvent::Aborted(_)
            )
        ) {
            self.pending = None;
            self.metadata.cancel();
        }
        Ok(event)
    }
    /// Graceful Conclude with the shared all-operation guard.
    /// # Errors
    /// Pending operations, phase or lower admission failure.
    pub fn queue_conclude<E>(&mut self) -> Result<(), TypedMmsClientError<E>> {
        self.names.queue_conclude()
    }
    /// Guarded graceful release, preserving partial results on refusal.
    /// # Errors
    /// Pending operations, phase or lower admission failure.
    pub fn begin_release<E>(
        &mut self,
        request: openiec61850_acse::BorrowedReleaseRequest<'_>,
    ) -> Result<(), TypedMmsClientError<E>> {
        self.names.begin_release(request)
    }
    /// Abort locally; failure preserves partial results until admission succeeds.
    /// # Errors
    /// Existing abort phase/encoding/lower failure.
    pub fn abort<E>(&mut self, abort: BorrowedAbort<'_>) -> Result<(), TypedMmsClientError<E>> {
        self.names.abort(abort)?;
        self.pending = None;
        self.metadata.cancel();
        Ok(())
    }
    fn active<E>(&self, now: u64) -> Result<(), TypedMmsClientError<E>> {
        if !matches!(
            self.state(),
            CallerMmsDiscoveryState::Names | CallerMmsDiscoveryState::Attributes
        ) || now >= self.names.traversal.deadline_ms()
        {
            return Err(local("active unexpired caller discovery"));
        }
        Ok(())
    }
}
impl Drop for CallerMmsDiscoverySession<'_, '_, '_, '_, '_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.metadata.cancel();
        }
    }
}
fn usage(
    scan: &CallerNameListScan<'_, '_>,
    metadata: &Metadata<'_, '_>,
) -> CallerMmsDiscoveryUsage {
    if metadata.state == CallerMmsDiscoveryState::Cancelled {
        return CallerMmsDiscoveryUsage::default();
    }
    CallerMmsDiscoveryUsage {
        names: scan.usage(),
        attributes: metadata.count,
        attribute_bytes: metadata.bytes,
    }
}
fn variable_name_in_scope<'a>(
    scan: &'a CallerNameListScan<'_, '_>,
    scope: ObjectScope<'a>,
    index: usize,
) -> Result<ObjectName<'a>, ServiceError> {
    let item = scan.identifier(index)?;
    Ok(match scope {
        ObjectScope::VmdSpecific => ObjectName::VmdSpecific(item),
        ObjectScope::DomainSpecific(domain) => ObjectName::DomainSpecific {
            domain_id: domain,
            item_id: item,
        },
        ObjectScope::AssociationSpecific => ObjectName::AssociationSpecific(item),
    })
}

mod batch;
pub use batch::{
    CallerMmsDiscoveryBatch, CallerMmsDiscoveryBatchLimits, CallerMmsDiscoveryBatchResponse,
    CallerMmsDiscoveryBatchSession, CallerMmsDiscoveryBatchUsage,
};
