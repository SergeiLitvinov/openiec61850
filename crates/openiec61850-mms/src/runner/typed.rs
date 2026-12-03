//! Fixed-storage client operation metadata above the shared caller-memory protocol stack.
use super::borrowed::decode_negative;
use super::{
    BorrowedMmsEvent, BorrowedMmsNegative, BorrowedMmsRunner, BorrowedMmsRunnerError, MmsPhase,
};
use crate::association::AssociationError;
use crate::confirmed::{
    ConfirmedError, ConfirmedPdu, ConfirmedService, IdentifyResponse, decode_confirmed_response,
};
use crate::services::{
    BorrowedNameListResponse, GetNameListRequest, NameListLimits, StatusResponse,
};
use crate::variable_access::{
    BorrowedAccessResults, BorrowedDeleteNamedVariableListRequest, BorrowedNamedVariableList,
    BorrowedNamedVariableListAttributes, BorrowedReadRequest, BorrowedWriteRequest,
    BorrowedWriteResults, DeleteNamedVariableListResponse, ObjectName, VariableAccessLimits,
};
use core::{error::Error, fmt};
use openiec61850_acse::{BorrowedAbort, BorrowedReleaseRequest, runner::BorrowedAcseRunner};
use openiec61850_ber::{Class, Tag};
mod invoke_policy;
pub use invoke_policy::{CallerMmsInvokePolicy, CallerMmsInvokeSequence};
mod invoke_history;
pub use invoke_history::CallerMmsInvokeHistory;
mod read_scheduler;
pub use read_scheduler::{CallerMmsReadScheduler, CallerMmsReadState};
mod read_session;
pub use read_session::CallerMmsReadSession;
mod read;
pub use read::CallerMmsReadContract;
mod journal;
pub use journal::CallerMmsJournalSession;
mod name_list;
pub use name_list::{
    CallerMmsDiscoveredVariable, CallerMmsDiscoveryBatch, CallerMmsDiscoveryBatchLimits,
    CallerMmsDiscoveryBatchResponse, CallerMmsDiscoveryBatchSession, CallerMmsDiscoveryBatchUsage,
    CallerMmsDiscoveryLimits, CallerMmsDiscoveryPlan, CallerMmsDiscoverySession,
    CallerMmsDiscoveryState, CallerMmsDiscoveryUsage, CallerMmsNameListSession,
    CallerMmsSchemaSlot,
};

/// Request-derived operation metadata, with no references to temporary request storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmsOperation {
    /// Opaque service: only envelope and service number are checked automatically.
    Raw {
        /// Expected service CHOICE number; construction/content remain caller concerns.
        service: u32,
    },
    /// File service contract derived from the original request.
    File(crate::file_service::FileOperation),
    /// One ReadJournal page; application-controlled continuation.
    ReadJournal,
    /// Identify.
    Identify,
    /// Status.
    Status,
    /// One GetNameList page; the application owns continuation policy.
    GetNameList,
    /// Read with known explicit count, or unresolved named-list count.
    Read {
        /// Expected results; None only when the requested named-list size is unknown.
        expected_count: Option<usize>,
    },
    /// Write: expected count is derived from the supplied values even for named lists.
    Write {
        /// Expected Write results.
        expected_count: usize,
    },
    /// Name-based variable type discovery.
    GetVariableAccessAttributes,
    /// DefineNamedVariableList.
    DefineNamedVariableList,
    /// GetNamedVariableListAttributes.
    GetNamedVariableListAttributes,
    /// DeleteNamedVariableList.
    DeleteNamedVariableList,
}
impl MmsOperation {
    pub(crate) fn matches_service(self, tag: Tag) -> bool {
        let number = match self {
            Self::Raw { service } => {
                return tag.class == Class::ContextSpecific && tag.number == service;
            }
            Self::File(operation) => {
                return tag
                    == Tag::new(
                        Class::ContextSpecific,
                        operation.response_constructed(),
                        operation.number(),
                    );
            }
            Self::ReadJournal => 65,
            Self::Status => 0,
            Self::GetNameList => 1,
            Self::Identify => 2,
            Self::Read { .. } => 4,
            Self::Write { .. } => 5,
            Self::GetVariableAccessAttributes => 6,
            Self::DefineNamedVariableList => 11,
            Self::GetNamedVariableListAttributes => 12,
            Self::DeleteNamedVariableList => 13,
        };
        tag == Tag::new(
            Class::ContextSpecific,
            !matches!(self, Self::DefineNamedVariableList),
            number,
        )
    }
}
/// Ephemeral queue input. Encoding completes synchronously; referenced arrays need not outlive it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BorrowedMmsRequest<'a> {
    /// Generic service contents; response contents are opaque.
    Raw(ConfirmedService<'a>),
    /// Supported file request with explicit request-name quotas.
    File {
        /// Ephemeral borrowed request.
        request: crate::file_service::BorrowedFileRequest<'a>,
        /// Request filename quotas.
        limits: crate::file_service::FileLimits,
    },
    /// One journal query with explicit request limits and variable tagging.
    ReadJournal {
        /// Ephemeral query storage.
        query: crate::journal::BorrowedJournalQuery<'a>,
        /// Request field and whole-PDU bounds.
        limits: crate::journal::JournalLimits,
    },
    /// Identify.
    Identify,
    /// Status, with the extended-derivation flag.
    Status(bool),
    /// One name-list request page.
    GetNameList(GetNameListRequest<'a>),
    /// Read.
    Read(BorrowedReadRequest<'a>),
    /// Write.
    Write(BorrowedWriteRequest<'a>),
    /// Name-based variable type discovery with explicit request quotas.
    GetVariableAccessAttributes {
        /// Requested variable name.
        name: ObjectName<'a>,
        /// Request PDU/name quotas.
        limits: crate::variable_access::type_description::TypeLimits,
    },
    /// Define a named list.
    DefineNamedVariableList(BorrowedNamedVariableList<'a>),
    /// Discover named-list attributes.
    GetNamedVariableListAttributes(ObjectName<'a>),
    /// Delete named lists.
    DeleteNamedVariableList(BorrowedDeleteNamedVariableListRequest<'a>),
}
impl core::fmt::Debug for BorrowedMmsRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedMmsRequest")
            .field("operation", &self.operation())
            .finish_non_exhaustive()
    }
}
impl BorrowedMmsRequest<'_> {
    /// Derive the response contract from the actual request, without allocations.
    pub const fn operation(self) -> MmsOperation {
        match self {
            Self::Raw(service) => MmsOperation::Raw {
                service: service.tag_number,
            },
            Self::File { request, .. } => MmsOperation::File(request.operation()),
            Self::ReadJournal { .. } => MmsOperation::ReadJournal,
            Self::Identify => MmsOperation::Identify,
            Self::Status(_) => MmsOperation::Status,
            Self::GetNameList(_) => MmsOperation::GetNameList,
            Self::Read(request) => MmsOperation::Read {
                expected_count: request.variables.variable_count(),
            },
            Self::Write(request) => MmsOperation::Write {
                expected_count: request.values.len(),
            },
            Self::GetVariableAccessAttributes { .. } => MmsOperation::GetVariableAccessAttributes,
            Self::DefineNamedVariableList(_) => MmsOperation::DefineNamedVariableList,
            Self::GetNamedVariableListAttributes(_) => MmsOperation::GetNamedVariableListAttributes,
            Self::DeleteNamedVariableList(_) => MmsOperation::DeleteNamedVariableList,
        }
    }
}
/// Opaque caller operation slot. Only the adapter's active prefix has meaning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MmsOperationSlot {
    invoke_id: u32,
    operation: MmsOperation,
    read_specification_required: bool,
}
impl MmsOperationSlot {
    /// Initial contents; reconstruction starts empty and does not resume stale slots.
    pub const EMPTY: Self = Self {
        invoke_id: 0,
        operation: MmsOperation::Identify,
        read_specification_required: false,
    };
}
/// Per-response decode quotas; retries can use adequate limits without changing metadata.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MmsResponseLimits {
    /// GetNameList page quotas.
    pub names: NameListLimits,
    /// Read/Write and named-list quotas, including per-root Data and selection budgets.
    pub variables: VariableAccessLimits,
    /// Variable-attribute/type-tree quotas.
    pub types: crate::variable_access::type_description::TypeLimits,
    /// Journal page/Data quotas and explicit variable tagging.
    pub journal: crate::journal::JournalLimits,
    /// File name, page and chunk response quotas.
    pub files: crate::file_service::FileLimits,
}
/// Validated borrowed value, selected using the original operation metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedMmsResponseValue<'a> {
    /// Opaque generic response envelope; content validation remains explicit.
    Raw(ConfirmedPdu<'a>),
    /// Complete validated journal page borrowing receive storage.
    ReadJournal(crate::journal::BorrowedJournalPage<'a>),
    /// Fully validated file outcome/page/chunk.
    File(crate::file_service::BorrowedFileResponse<'a>),
    /// Identify.
    Identify(IdentifyResponse<'a>),
    /// Status.
    Status(StatusResponse<'a>),
    /// One complete name-list page.
    GetNameList(BorrowedNameListResponse<'a>),
    /// Complete Read results, with request-derived count validation.
    Read(BorrowedAccessResults<'a>),
    /// Complete Write results, with request-derived count validation.
    Write(BorrowedWriteResults<'a>),
    /// Name-based variable attributes with the complete borrowed type tree.
    VariableAccessAttributes(
        crate::variable_access::type_description::BorrowedVariableAttributes<'a>,
    ),
    /// Empty Define success.
    DefinedNamedVariableList,
    /// Complete named-list attributes.
    NamedVariableListAttributes(BorrowedNamedVariableListAttributes<'a>),
    /// Delete counters.
    DeletedNamedVariableList(DeleteNamedVariableListResponse),
    /// Confirmed Error or confirmed-request Reject, retaining the original operation.
    Negative(BorrowedMmsNegative<'a>),
}
/// Correlated operation outcome; borrowed fields live until the next mutable client call.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedMmsResponse<'a> {
    /// Original invoke ID.
    pub invoke_id: u32,
    /// Original request-derived operation.
    pub operation: MmsOperation,
    /// Complete validated value/outcome.
    pub value: BorrowedMmsResponseValue<'a>,
    /// Validated returned Read specification; absent for other/negative replies or result-only Read.
    /// Names/selections borrow receive storage. The fixed registry preserves count and the requested
    /// presence flag, not complete request names; applications can compare identity explicitly.
    pub read_specification: Option<crate::variable_access::BorrowedVariableAccess<'a>>,
}

impl core::fmt::Debug for BorrowedMmsResponse<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedMmsResponse")
            .field("invoke_id", &self.invoke_id)
            .field("operation", &self.operation)
            .field("value", &self.value)
            .field("has_read_specification", &self.read_specification.is_some())
            .finish_non_exhaustive()
    }
}
/// Typed metadata, service-contract or underlying protocol failure.
#[derive(Debug, Eq, PartialEq)]
pub enum TypedMmsClientError<E> {
    /// Shared protocol engine/codec/state/admission failure.
    Runner(BorrowedMmsRunnerError<E>),
    /// Caller metadata storage has no additional slot.
    OperationLimit(usize),
    /// Duplicate operation ID; metadata and protocol state are unchanged.
    DuplicateInvokeId(u32),
    /// ID was already admitted or fenced below the sequence cursor on this association.
    ReusedInvokeId(u32),
    /// Caller history has reached its total operation budget for this association.
    InvokeHistoryLimit(usize),
    /// Monotonic association ID namespace reached u32::MAX; it cannot wrap or restart.
    InvokeNamespaceExhausted,
    /// Automatic next-ID queueing requires the sequence profile.
    InvokeSequenceRequired,
    /// No original operation metadata for this ID.
    UnknownInvokeId(u32),
    /// The response service differs from the original request; the ID remains pending.
    UnexpectedService {
        /// Original invoke ID.
        invoke_id: u32,
        /// Original request contract.
        expected: MmsOperation,
        /// Received service tag.
        actual: Tag,
    },
}
impl<E: fmt::Display> fmt::Display for TypedMmsClientError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runner(error) => error.fmt(f),
            Self::OperationLimit(limit) => write!(f, "MMS operation storage limit {limit}"),
            Self::ReusedInvokeId(id) => {
                write!(f, "MMS invoke ID {id} is fenced for this association")
            }
            Self::InvokeNamespaceExhausted => {
                f.write_str("MMS invoke ID namespace exhausted; new association required")
            }
            Self::InvokeSequenceRequired => {
                f.write_str("automatic invoke ID requires sequence policy")
            }
            Self::InvokeHistoryLimit(limit) => {
                write!(f, "MMS invoke history capacity {limit} exhausted")
            }
            Self::DuplicateInvokeId(id) => write!(f, "duplicate typed MMS invoke ID {id}"),
            Self::UnknownInvokeId(id) => write!(f, "unknown typed MMS invoke ID {id}"),
            Self::UnexpectedService {
                invoke_id,
                expected,
                actual,
            } => write!(
                f,
                "MMS invoke ID {invoke_id} expected {expected:?}, received {actual:?}"
            ),
        }
    }
}
impl<E: Error + 'static> Error for TypedMmsClientError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Runner(error) => Some(error),
            _ => None,
        }
    }
}
impl<E> From<BorrowedMmsRunnerError<E>> for TypedMmsClientError<E> {
    fn from(error: BorrowedMmsRunnerError<E>) -> Self {
        Self::Runner(error)
    }
}

/// Failed attachment retaining the original runner and caller metadata storage.
/// Recover both through into_parts; no protocol state or metadata bytes have changed.
pub struct BorrowedMmsClientAttachError<'policy, 'memory, 'operations> {
    runner: BorrowedMmsRunner<'policy, 'memory>,
    slots: &'operations mut [MmsOperationSlot],
    pending_count: Option<usize>,
    invoke_policy: Option<CallerMmsInvokePolicy<'operations>>,
}
impl fmt::Debug for BorrowedMmsClientAttachError<'_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedMmsClientAttachError")
            .field("pending_client_operations", &self.pending_count)
            .finish_non_exhaustive()
    }
}
impl fmt::Display for BorrowedMmsClientAttachError<'_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.pending_count {
            None => f.write_str("typed MMS client requires a client runner"),
            Some(count) => write!(
                f,
                "cannot attach typed MMS client with {count} outstanding raw requests"
            ),
        }
    }
}
impl Error for BorrowedMmsClientAttachError<'_, '_, '_> {}
impl<'p, 'm, 'o> BorrowedMmsClientAttachError<'p, 'm, 'o> {
    /// Outstanding raw client count, or None when the supplied runner is a responder.
    pub const fn pending_count(&self) -> Option<usize> {
        self.pending_count
    }
    /// Recover runner/metadata without cancelling, zeroing or disposing the stack.
    /// This legacy escape discards the invoke policy; use into_parts_with_invoke_policy for fenced clients.
    pub fn into_parts(self) -> (BorrowedMmsRunner<'p, 'm>, &'o mut [MmsOperationSlot]) {
        (self.runner, self.slots)
    }
    /// Recover runner, operation storage and optional original history after attachment failure.
    /// History records/bytes and raw operations have not changed. This history-only escape discards
    /// a sequence policy; sequence clients must use into_parts_with_invoke_policy.
    pub fn into_parts_with_history(
        self,
    ) -> (
        BorrowedMmsRunner<'p, 'm>,
        &'o mut [MmsOperationSlot],
        Option<CallerMmsInvokeHistory<'o>>,
    ) {
        let history = match self.invoke_policy {
            Some(CallerMmsInvokePolicy::History(history)) => Some(history),
            _ => None,
        };
        (self.runner, self.slots, history)
    }
    /// Recover all owners and the complete invoke policy. Preserve this object for a live association.
    pub fn into_parts_with_invoke_policy(
        self,
    ) -> (
        BorrowedMmsRunner<'p, 'm>,
        &'o mut [MmsOperationSlot],
        Option<CallerMmsInvokePolicy<'o>>,
    ) {
        (self.runner, self.slots, self.invoke_policy)
    }
}

/// Client service adapter with caller-owned operation metadata and the existing raw stack.
/// No allocator, OS I/O, executor or automatic pagination/replay is installed.
/// Construction does not write metadata slots and requires an empty client correlation set.
/// The effective outstanding bound is the smaller of metadata capacity and negotiated slots.
///
/// Attach to an already negotiated raw client and queue an Identify request:
/// ```
/// use core::convert::Infallible;
/// use openiec61850_mms::{runner::*, variable_access::VariableAccessLimits};
///
/// fn identify(raw: BorrowedMmsRunner<'_, '_>) {
///     let mut operations = [MmsOperationSlot::EMPTY; 4];
///     let mut client = BorrowedMmsClient::new(raw, &mut operations).unwrap();
///     client.queue::<Infallible>(
///         0, 1000, BorrowedMmsRequest::Identify, VariableAccessLimits::default()
///     ).unwrap();
///     assert_eq!(client.pending_operation(0), Some(MmsOperation::Identify));
///     // Pump the injected transport and process_next(now). On DATA:
///     // client.accept_response::<Infallible>(now, MmsResponseLimits::default());
/// }
/// ```
pub struct BorrowedMmsClient<'policy, 'memory, 'operations> {
    runner: BorrowedMmsRunner<'policy, 'memory>,
    slots: &'operations mut [MmsOperationSlot],
    count: usize,
    invoke_policy: Option<CallerMmsInvokePolicy<'operations>>,
}
impl<'p, 'm, 'o> BorrowedMmsClient<'p, 'm, 'o> {
    /// Wrap a client runner before or after negotiation, with no outstanding raw requests.
    /// # Errors
    /// A responder or a client with outstanding requests cannot be attached.
    #[allow(
        clippy::result_large_err,
        reason = "Recover the caller-owned protocol stack on failed attachment without heap allocation"
    )]
    pub fn new(
        runner: BorrowedMmsRunner<'p, 'm>,
        slots: &'o mut [MmsOperationSlot],
    ) -> Result<Self, BorrowedMmsClientAttachError<'p, 'm, 'o>> {
        Self::attach(runner, slots, None)
    }
    /// Attach with a retained caller history; all admitted IDs remain unavailable until a new
    /// association, including cancelled/expired/completed operations. History exhaustion rejects
    /// admission before encoding or lower I/O. Preserve the history across live-stack detachments.
    /// Existing new() retains its explicit application-managed ID policy.
    /// # Errors
    /// Same role/outstanding-operation guards as new(); recover every owner with
    /// BorrowedMmsClientAttachError::into_parts_with_history.
    #[allow(
        clippy::result_large_err,
        reason = "Recover caller stack/storage/history without allocation"
    )]
    pub fn new_with_invoke_history(
        runner: BorrowedMmsRunner<'p, 'm>,
        slots: &'o mut [MmsOperationSlot],
        history: CallerMmsInvokeHistory<'o>,
    ) -> Result<Self, BorrowedMmsClientAttachError<'p, 'm, 'o>> {
        Self::attach(runner, slots, Some(CallerMmsInvokePolicy::History(history)))
    }
    /// Attach with constant-memory monotonic ID allocation; preserve this sequence across detach.
    /// Explicit queue IDs must not be below the next cursor; larger IDs reserve all intervening IDs.
    /// # Errors
    /// Same attachment guards as new(); all owners are recoverable via into_parts_with_invoke_policy.
    #[allow(
        clippy::result_large_err,
        reason = "Recover caller owners without allocation"
    )]
    pub fn new_with_invoke_sequence(
        runner: BorrowedMmsRunner<'p, 'm>,
        slots: &'o mut [MmsOperationSlot],
        sequence: CallerMmsInvokeSequence,
    ) -> Result<Self, BorrowedMmsClientAttachError<'p, 'm, 'o>> {
        Self::attach(
            runner,
            slots,
            Some(CallerMmsInvokePolicy::Sequence(sequence)),
        )
    }
    /// Reattach using a retained policy, including its complete sequence/history state.
    /// # Errors
    /// Same attachment guards as new(); no policy state/bytes change on failure.
    #[allow(
        clippy::result_large_err,
        reason = "Recover caller owners without allocation"
    )]
    pub fn new_with_invoke_policy(
        runner: BorrowedMmsRunner<'p, 'm>,
        slots: &'o mut [MmsOperationSlot],
        policy: CallerMmsInvokePolicy<'o>,
    ) -> Result<Self, BorrowedMmsClientAttachError<'p, 'm, 'o>> {
        Self::attach(runner, slots, Some(policy))
    }
    #[allow(
        clippy::result_large_err,
        reason = "Recover caller stack/storage/history without allocation"
    )]
    fn attach(
        runner: BorrowedMmsRunner<'p, 'm>,
        slots: &'o mut [MmsOperationSlot],
        invoke_policy: Option<CallerMmsInvokePolicy<'o>>,
    ) -> Result<Self, BorrowedMmsClientAttachError<'p, 'm, 'o>> {
        let pending_count = runner.client_pending_count();
        if pending_count != Some(0) {
            return Err(BorrowedMmsClientAttachError {
                runner,
                slots,
                pending_count,
                invoke_policy,
            });
        }
        Ok(Self {
            runner,
            slots,
            count: 0,
            invoke_policy,
        })
    }
    /// Current protocol phase.
    pub const fn phase(&self) -> MmsPhase {
        self.runner.phase()
    }
    /// Number of outstanding typed operations.
    pub const fn pending_count(&self) -> usize {
        self.count
    }
    /// Caller metadata capacity; negotiated invocation capacity can impose a smaller limit.
    pub const fn operation_capacity(&self) -> usize {
        self.slots.len()
    }
    /// Read-only raw state/payload access without bypassing correlation ownership.
    pub const fn runner(&self) -> &BorrowedMmsRunner<'p, 'm> {
        &self.runner
    }
    /// Injected lower pumping; direct lower mutations must preserve upper phase invariants.
    pub fn acse_mut(&mut self) -> &mut BorrowedAcseRunner<'m> {
        self.runner.acse_mut()
    }
    /// Retained admitted-ID history, or None for sequence/manual profiles.
    pub fn invoke_history(&self) -> Option<&CallerMmsInvokeHistory<'o>> {
        match &self.invoke_policy {
            Some(CallerMmsInvokePolicy::History(history)) => Some(history),
            _ => None,
        }
    }
    /// Monotonic allocator state, or None for other invoke policies.
    pub fn invoke_sequence(&self) -> Option<&CallerMmsInvokeSequence> {
        match &self.invoke_policy {
            Some(CallerMmsInvokePolicy::Sequence(sequence)) => Some(sequence),
            _ => None,
        }
    }
    /// Queue using the next fresh monotonic ID; failure leaves the cursor unchanged.
    /// # Errors
    /// Non-sequence/exhausted policy or normal queue metadata/codec/state/admission failure.
    pub fn queue_next<E>(
        &mut self,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<u32, TypedMmsClientError<E>> {
        let id = self.next_invoke_id()?;
        self.queue(id, deadline, request, limits)?;
        Ok(id)
    }
    fn next_invoke_id<E>(&self) -> Result<u32, TypedMmsClientError<E>> {
        self.invoke_sequence()
            .ok_or(TypedMmsClientError::InvokeSequenceRequired)?
            .next_id()
            .ok_or(TypedMmsClientError::InvokeNamespaceExhausted)
    }
    fn search(&self, id: u32) -> Result<usize, usize> {
        self.slots[..self.count].binary_search_by_key(&id, |slot| slot.invoke_id)
    }
    /// Inspect original request metadata without changing deadlines or state.
    pub fn pending_operation(&self, id: u32) -> Option<MmsOperation> {
        self.search(id)
            .ok()
            .map(|index| self.slots[index].operation)
    }
    fn remove(&mut self, index: usize) {
        self.slots.copy_within(index + 1..self.count, index);
        self.count -= 1;
    }
    /// Queue a typed or explicitly opaque request with its original absolute deadline.
    /// Metadata commits only after complete encoding and lower queue admission.
    /// # Errors
    /// Duplicate/full metadata storage, codec/quotas, protocol state or lower admission.
    pub fn queue<E>(
        &mut self,
        id: u32,
        deadline: u64,
        request: BorrowedMmsRequest<'_>,
        limits: VariableAccessLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        let index = self
            .search(id)
            .err()
            .ok_or(TypedMmsClientError::DuplicateInvokeId(id))?;
        if self.count >= self.slots.len() {
            return Err(TypedMmsClientError::OperationLimit(self.slots.len()));
        }
        if let Some(policy) = &self.invoke_policy {
            policy.preflight(id)?;
        }
        match request {
            BorrowedMmsRequest::Raw(service) => {
                self.runner.queue_confirmed_request(id, deadline, service)
            }
            BorrowedMmsRequest::File { request, limits } => self
                .runner
                .queue_file_request(id, deadline, request, limits),
            BorrowedMmsRequest::ReadJournal { query, limits } => {
                self.runner.queue_read_journal(id, deadline, query, limits)
            }
            BorrowedMmsRequest::Identify => self.runner.queue_identify(id, deadline),
            BorrowedMmsRequest::Status(extended) => {
                self.runner.queue_status(id, deadline, extended)
            }
            BorrowedMmsRequest::GetNameList(request) => {
                self.runner.queue_get_name_list(id, deadline, request)
            }
            BorrowedMmsRequest::Read(request) => {
                self.runner.queue_read(id, deadline, request, limits)
            }
            BorrowedMmsRequest::Write(request) => {
                self.runner.queue_write(id, deadline, request, limits)
            }
            BorrowedMmsRequest::GetVariableAccessAttributes { name, limits } => self
                .runner
                .queue_get_variable_access_attributes(id, deadline, name, limits),
            BorrowedMmsRequest::DefineNamedVariableList(definition) => self
                .runner
                .queue_define_named_variable_list(id, deadline, definition, limits),
            BorrowedMmsRequest::GetNamedVariableListAttributes(name) => self
                .runner
                .queue_get_named_variable_list_attributes(id, deadline, name, limits),
            BorrowedMmsRequest::DeleteNamedVariableList(request) => self
                .runner
                .queue_delete_named_variable_list(id, deadline, request, limits),
        }?;
        if let Some(policy) = &mut self.invoke_policy {
            policy.record(id);
        }
        self.slots.copy_within(index..self.count, index + 1);
        self.slots[index] = MmsOperationSlot {
            invoke_id: id,
            operation: request.operation(),
            read_specification_required: matches!(request, BorrowedMmsRequest::Read(read) if read.specification_with_result),
        };
        self.count += 1;
        Ok(())
    }
    /// Decode the last response using saved service/count metadata and explicit quotas.
    /// Mismatched service/count, malformed fields and quota errors retain both registries.
    /// Success and valid expired replies retire both; negatives retain the original operation.
    /// # Errors
    /// Unknown ID/service mismatch, malformed response/quotas, state or elapsed deadline.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        let (id, index, operation, negative) = {
            let (id, tag) = response_header::<E>(self.runner.response_payload()?)?;
            let negative = tag.is_none();
            let index = self
                .search(id)
                .map_err(|_| TypedMmsClientError::UnknownInvokeId(id))?;
            let operation = self.slots[index].operation;
            if let Some(tag) = tag
                && !operation.matches_service(tag)
            {
                return Err(TypedMmsClientError::UnexpectedService {
                    invoke_id: id,
                    expected: operation,
                    actual: tag,
                });
            }
            (id, index, operation, negative)
        };
        let result = decode_typed_response(
            &mut self.runner,
            operation,
            negative,
            self.slots[index].read_specification_required,
            now,
            limits,
        );
        if result.is_ok()
            || matches!(&result, Err(BorrowedMmsRunnerError::Client(AssociationError::Confirmed(ConfirmedError::DeadlineElapsed(expired)))) if *expired == id)
        {
            self.slots.copy_within(index + 1..self.count, index);
            self.count -= 1;
        }
        let (value, read_specification) = result?;
        Ok(BorrowedMmsResponse {
            invoke_id: id,
            operation,
            value,
            read_specification,
        })
    }
    /// Inspect a validated positive/negative response envelope ID for explicit service routing.
    /// This neither checks the original service contract nor retires any operation. It rejects
    /// unsolicited reports and incoming requests; use their separate decoders instead.
    /// # Errors
    /// Inactive/missing DATA or malformed confirmed response/negative PDU.
    pub fn response_invoke_id<E>(&self) -> Result<u32, TypedMmsClientError<E>> {
        Ok(response_header::<E>(self.runner.response_payload()?)?.0)
    }
    /// Accept a ReadJournal page with caller-memory whole-query admission before ID retirement.
    /// Wrong service/ID, malformed pages, traversal budgets/storage/cycles leave both operation
    /// registries and traversal unchanged. After traversal admission, an expired operation follows normal retirement
    /// semantics and does not advance traversal. The original operation must belong to this client.
    /// Negative replies use `accept_response`; local cancellation still requires `cancel`.
    /// # Errors
    /// Unknown ID/service, state/deadline, complete page validation or traversal admission failure.
    pub fn accept_journal_response<E>(
        &mut self,
        expected_id: u32,
        now: u64,
        traversal: &mut crate::journal::CallerJournalTraversal<'_, '_, '_>,
    ) -> Result<crate::journal::BorrowedJournalPage<'_>, TypedMmsClientError<E>> {
        self.require_journal_operation(expected_id)?;
        let plan = traversal
            .plan_response(expected_id, now, self.runner.response_payload()?)
            .map_err(BorrowedMmsRunnerError::VariableAccess)?;
        self.commit_journal_response(now, traversal, plan)
    }

    fn require_journal_operation<E>(&self, expected_id: u32) -> Result<(), TypedMmsClientError<E>> {
        let index = self
            .search(expected_id)
            .map_err(|_| TypedMmsClientError::UnknownInvokeId(expected_id))?;
        let operation = self.slots[index].operation;
        if operation != MmsOperation::ReadJournal {
            return Err(TypedMmsClientError::UnexpectedService {
                invoke_id: expected_id,
                expected: operation,
                actual: Tag::new(openiec61850_ber::Class::ContextSpecific, true, 65),
            });
        }
        Ok(())
    }

    // The plan must come from the current retained response and the unchanged traversal.
    pub(crate) fn accept_planned_journal_response<E>(
        &mut self,
        expected_id: u32,
        now: u64,
        traversal: &mut crate::journal::CallerJournalTraversal<'_, '_, '_>,
        plan: crate::journal::JournalPagePlan,
    ) -> Result<crate::journal::BorrowedJournalPage<'_>, TypedMmsClientError<E>> {
        self.require_journal_operation(expected_id)?;
        self.commit_journal_response(now, traversal, plan)
    }

    fn commit_journal_response<E>(
        &mut self,
        now: u64,
        traversal: &mut crate::journal::CallerJournalTraversal<'_, '_, '_>,
        plan: crate::journal::JournalPagePlan,
    ) -> Result<crate::journal::BorrowedJournalPage<'_>, TypedMmsClientError<E>> {
        let response = self.accept_response(
            now,
            MmsResponseLimits {
                journal: traversal.page_limits(),
                ..MmsResponseLimits::default()
            },
        )?;
        let BorrowedMmsResponseValue::ReadJournal(page) = response.value else {
            unreachable!()
        };
        traversal.commit_page(page, plan);
        Ok(page)
    }
    /// Preflight a caller-storage name scan before retiring its original typed operation.
    /// Failed correlation/codec/duplicate/whole-scan admission preserves both registries and storage.
    /// Negative replies use accept_response; explicit cancellation remains caller-controlled.
    /// # Errors
    /// Unknown/wrong operation, deadline/state, page validation or aggregate storage limits.
    pub fn accept_name_list_response<E>(
        &mut self,
        expected_id: u32,
        now: u64,
        scan: &mut crate::services::CallerNameListScan<'_, '_>,
    ) -> Result<BorrowedNameListResponse<'_>, TypedMmsClientError<E>> {
        let index = self
            .search(expected_id)
            .map_err(|_| TypedMmsClientError::UnknownInvokeId(expected_id))?;
        let operation = self.slots[index].operation;
        if operation != MmsOperation::GetNameList {
            return Err(TypedMmsClientError::UnexpectedService {
                invoke_id: expected_id,
                expected: operation,
                actual: Tag::new(Class::ContextSpecific, true, 1),
            });
        }
        let usage = scan
            .plan_response(expected_id, now, self.runner.response_payload()?)
            .map_err(BorrowedMmsRunnerError::Service)?;
        let response = self.accept_response(
            now,
            MmsResponseLimits {
                names: scan.page_limits(),
                ..MmsResponseLimits::default()
            },
        )?;
        let BorrowedMmsResponseValue::GetNameList(page) = response.value else {
            unreachable!()
        };
        scan.commit_page(page, usage);
        Ok(page)
    }
    /// Cancel locally; does not send a wire Cancel or assert a remote outcome.
    ///
    /// Unsolicited reports are handled separately by accept_information_report.
    /// # Errors
    /// Unknown operation or invalid protocol state; failures preserve metadata.
    pub fn cancel<E>(&mut self, id: u32) -> Result<(), TypedMmsClientError<E>> {
        let index = self
            .search(id)
            .map_err(|_| TypedMmsClientError::UnknownInvokeId(id))?;
        self.runner.cancel_operation(id)?;
        self.remove(index);
        Ok(())
    }
    /// Validate an unsolicited InformationReport without changing operation metadata/deadlines.
    ///
    /// Incoming/reverse file replies are handled separately by queue_file_response.
    /// The application owns IEC report interpretation and bounded delivery queues.
    /// # Errors
    /// Missing DATA, inactive state, malformed report or exceeded decode quotas.
    pub fn accept_information_report<E>(
        &self,
        limits: crate::variable_access::information_report::InformationReportLimits,
    ) -> Result<
        crate::variable_access::information_report::BorrowedInformationReport<'_>,
        TypedMmsClientError<E>,
    > {
        Ok(self.runner.accept_received_information_report(limits)?)
    }
    pub(crate) fn received_payload<E>(&self) -> Result<&[u8], TypedMmsClientError<E>> {
        Ok(self.runner.response_payload()?)
    }
    /// Validate a peer-initiated file request without touching outgoing operation metadata.
    /// This is decoding only: the application owns incoming correlation, exact source-name
    /// authorization, handles, upload policy and response admission. No filesystem access occurs.
    /// # Errors
    /// Inactive/missing DATA or complete file request/name/position validation failure.
    pub fn accept_file_request<E>(
        &self,
        limits: crate::file_service::FileLimits,
    ) -> Result<(u32, crate::file_service::BorrowedFileRequest<'_>), TypedMmsClientError<E>> {
        crate::file_service::decode_file_request_borrowed(self.runner.response_payload()?, limits)
            .map_err(|error| BorrowedMmsRunnerError::File(error).into())
    }
    /// Send a reply to an application-approved reverse file request without changing outgoing IDs.
    /// The application owns incoming request correlation, exact names, handles and upload policy.
    /// # Errors
    /// Shared state, file/PDU quotas, output capacity or lower admission failure.
    pub fn queue_file_response<E>(
        &mut self,
        id: u32,
        response: crate::file_service::BorrowedFileResponse<'_>,
        limits: crate::file_service::FileLimits,
    ) -> Result<(), TypedMmsClientError<E>> {
        Ok(self.runner.queue_file_response(id, response, limits)?)
    }
    /// Expire IDs in sorted order. Insufficient output preserves both registries and output.
    /// # Errors
    /// Protocol state or exact expired-ID capacity failure.
    pub fn expire_into<E>(
        &mut self,
        now: u64,
        output: &mut [u32],
    ) -> Result<usize, TypedMmsClientError<E>> {
        let count = self.runner.expire_confirmed_into(now, output)?;
        for id in &output[..count] {
            if let Ok(index) = self.search(*id) {
                self.remove(index);
            }
        }
        Ok(count)
    }
    /// Begin injected lower negotiation.
    /// # Errors
    /// Shared role/state, configuration or admission failure.
    pub fn begin<E>(
        &mut self,
        calling: Option<&[u8]>,
        called: Option<&[u8]>,
        exponent: Option<u8>,
    ) -> Result<(), TypedMmsClientError<E>> {
        Ok(self.runner.begin(calling, called, exponent)?)
    }
    /// Pump bounded caller-buffer I/O without accepting responses or altering operation ownership.
    /// # Errors
    /// Existing injected stream/framing/checkpoint failure.
    pub fn pump_io<S: openiec61850_platform::ByteStream>(
        &mut self,
        stream: &mut S,
        context: openiec61850_platform::OperationContext<'_>,
    ) -> Result<crate::runner::CallerMmsIoProgress, crate::runner::CallerMmsPollError<S::Error>>
    {
        self.runner.pump_io(stream, context)
    }
    /// Drain one original framed transmit attempt without reading or processing upper input.
    /// Retains typed operation metadata and the original correlation/response ownership.
    /// # Errors
    /// Original framing, backend or deadline/cancellation failure.
    pub fn drain_transmit<S: openiec61850_platform::ByteStream>(
        &mut self,
        stream: &mut S,
        context: openiec61850_platform::OperationContext<'_>,
    ) -> Result<openiec61850_osi::TpktTransmitStatus, crate::runner::CallerMmsPollError<S::Error>>
    {
        self.runner.drain_transmit(stream, context)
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
        let io = self.runner.pump_io(stream, context)?;
        let event = self
            .process_next(context.now_ms())
            .map_err(crate::runner::CallerMmsPollError::Protocol)?;
        Ok(crate::runner::CallerMmsPollTurn { io, event })
    }
    /// Process lower input. Terminal rejection/release/abort clears active metadata.
    /// DATA remains explicit; call accept_response to validate/correlate it.
    /// # Errors
    /// Existing shared stack/state/negotiation failure; retained input follows raw semantics.
    pub fn process_next<E>(
        &mut self,
        now: u64,
    ) -> Result<Option<BorrowedMmsEvent<'_>>, TypedMmsClientError<E>> {
        let event = self.runner.process_next(now)?;
        if matches!(
            &event,
            Some(
                BorrowedMmsEvent::AssociationRejected(_)
                    | BorrowedMmsEvent::Released(_)
                    | BorrowedMmsEvent::Aborted(_)
            )
        ) {
            self.count = 0;
        }
        Ok(event)
    }
    /// Explicitly discard failing retained upper input; application effects are not undone.
    pub fn discard_pending_pdu(&mut self) -> bool {
        self.runner.discard_pending_pdu()
    }
    /// Begin Conclude only when all original requests have completed or been cancelled.
    /// # Errors
    /// Shared state/outstanding-operation/admission failure.
    pub fn queue_conclude<E>(&mut self) -> Result<(), TypedMmsClientError<E>> {
        Ok(self.runner.queue_conclude()?)
    }
    /// Begin release; refusal preserves pending metadata and the original phase.
    /// # Errors
    /// Shared phase/state/admission failure.
    pub fn begin_release<E>(
        &mut self,
        request: BorrowedReleaseRequest<'_>,
    ) -> Result<(), TypedMmsClientError<E>> {
        Ok(self.runner.begin_release(request)?)
    }
    /// Abort explicitly. Metadata clears only after successful lower admission.
    /// # Errors
    /// Shared state/admission failure, preserving the original active operations.
    pub fn abort<E>(&mut self, abort: BorrowedAbort<'_>) -> Result<(), TypedMmsClientError<E>> {
        self.runner.abort(abort)?;
        self.count = 0;
        Ok(())
    }
    /// Detach the raw runner and reclaim original metadata storage. No typed resume is implied.
    /// Outstanding raw IDs stay in the returned runner and require explicit raw completion/cancel.
    /// This legacy escape discards the invoke policy; fenced clients should use into_parts_with_invoke_policy.
    pub fn into_parts(self) -> (BorrowedMmsRunner<'p, 'm>, &'o mut [MmsOperationSlot]) {
        (self.runner, self.slots)
    }
    /// Detach while preserving admitted-ID history. Retire raw outstanding IDs before reattaching;
    /// pass the same history object to new_with_invoke_history for the same live association.
    /// This history-only escape discards a sequence policy; use into_parts_with_invoke_policy for it.
    pub fn into_parts_with_history(
        self,
    ) -> (
        BorrowedMmsRunner<'p, 'm>,
        &'o mut [MmsOperationSlot],
        Option<CallerMmsInvokeHistory<'o>>,
    ) {
        let history = match self.invoke_policy {
            Some(CallerMmsInvokePolicy::History(history)) => Some(history),
            _ => None,
        };
        (self.runner, self.slots, history)
    }
    /// Recover all owners and the complete invoke policy. Preserve this object for a live association.
    pub fn into_parts_with_invoke_policy(
        self,
    ) -> (
        BorrowedMmsRunner<'p, 'm>,
        &'o mut [MmsOperationSlot],
        Option<CallerMmsInvokePolicy<'o>>,
    ) {
        (self.runner, self.slots, self.invoke_policy)
    }
}

fn response_header<E>(bytes: &[u8]) -> Result<(u32, Option<Tag>), TypedMmsClientError<E>> {
    if matches!(bytes.first(), Some(0xa2 | 0xa4)) {
        return Ok((decode_negative::<E>(bytes)?.0, None));
    }
    let pdu = decode_confirmed_response(bytes).map_err(|error| {
        TypedMmsClientError::Runner(BorrowedMmsRunnerError::Client(AssociationError::Confirmed(
            error,
        )))
    })?;
    Ok((
        pdu.invoke_id,
        Some(Tag::new(
            Class::ContextSpecific,
            pdu.service.constructed,
            pdu.service.tag_number,
        )),
    ))
}
fn decode_typed_response<'a, E>(
    runner: &'a mut BorrowedMmsRunner<'_, '_>,
    operation: MmsOperation,
    negative: bool,
    read_specification_required: bool,
    now: u64,
    limits: MmsResponseLimits,
) -> Result<
    (
        BorrowedMmsResponseValue<'a>,
        Option<crate::variable_access::BorrowedVariableAccess<'a>>,
    ),
    BorrowedMmsRunnerError<E>,
> {
    let result = if negative {
        runner
            .accept_received_negative_response(now)
            .map(BorrowedMmsResponseValue::Negative)
    } else {
        match operation {
            MmsOperation::Raw { .. } => runner
                .accept_received_confirmed_response(now)
                .map(BorrowedMmsResponseValue::Raw),
            MmsOperation::File(_) => runner
                .accept_received_file_response(now, limits.files)
                .map(|(_, value)| BorrowedMmsResponseValue::File(value)),
            MmsOperation::ReadJournal => runner
                .accept_received_read_journal_response(now, limits.journal)
                .map(|(_, value)| BorrowedMmsResponseValue::ReadJournal(value)),
            MmsOperation::Identify => runner
                .accept_received_identify_response(now)
                .map(|(_, value)| BorrowedMmsResponseValue::Identify(value)),
            MmsOperation::Status => runner
                .accept_received_status_response(now)
                .map(|(_, value)| BorrowedMmsResponseValue::Status(value)),
            MmsOperation::GetNameList => runner
                .accept_received_get_name_list_response(now, limits.names)
                .map(|(_, value)| BorrowedMmsResponseValue::GetNameList(value)),
            MmsOperation::Read { expected_count } => {
                return runner
                    .accept_received_read_response_with_specification(
                        now,
                        expected_count,
                        read_specification_required,
                        limits.variables,
                    )
                    .map(|(_, response)| {
                        (
                            BorrowedMmsResponseValue::Read(response.results),
                            response.variables,
                        )
                    });
            }
            MmsOperation::Write { expected_count } => runner
                .accept_received_write_response(now, Some(expected_count), limits.variables)
                .map(|(_, value)| BorrowedMmsResponseValue::Write(value)),
            MmsOperation::GetVariableAccessAttributes => runner
                .accept_received_get_variable_access_attributes_response(now, limits.types)
                .map(|(_, value)| BorrowedMmsResponseValue::VariableAccessAttributes(value)),
            MmsOperation::DefineNamedVariableList => runner
                .accept_received_define_named_variable_list_response(now)
                .map(|_| BorrowedMmsResponseValue::DefinedNamedVariableList),
            MmsOperation::GetNamedVariableListAttributes => runner
                .accept_received_get_named_variable_list_attributes_response(now, limits.variables)
                .map(|(_, value)| BorrowedMmsResponseValue::NamedVariableListAttributes(value)),
            MmsOperation::DeleteNamedVariableList => runner
                .accept_received_delete_named_variable_list_response(now)
                .map(|(_, value)| BorrowedMmsResponseValue::DeletedNamedVariableList(value)),
        }
    };
    result.map(|value| (value, None))
}
