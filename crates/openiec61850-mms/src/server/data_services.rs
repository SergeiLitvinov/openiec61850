//! Protected model/named-list service composition under the explicit local atomic Write policy.
use super::{
    BorrowedServerRequest, CallerMmsAccessPolicy, CallerMmsModel, CallerMmsModelError,
    CallerMmsReadLimits, CallerMmsServiceAdapter, CallerMmsServiceHandler, CallerMmsWriteBuffer,
    CallerMmsWriteLimits, CallerNamedListError, CallerNamedListManagementPolicy,
    CallerNamedListRegistry, ServerServiceLimits,
};
use crate::{
    runner::{BorrowedMmsRequest, MmsOperation},
    variable_access::{
        self, BorrowedVariableAccess, BorrowedWriteRequest, BorrowedWriteResults,
        VariableAccessError, VariableAccessLimits, WriteResult,
    },
    writer,
};

mod control;
mod control_data;
mod control_group;
pub(in crate::server) mod limits;
pub(in crate::server) mod member;
mod setting_data;
pub use control_data::CallerMmsControlDataWorkspace;
pub use setting_data::CallerMmsSettingDataError;
mod journal_services;
mod process;
mod publication;

/// Per-operation limits; Read's complete response byte cap also bounds every other reply.
/// Keep this cap within the typed adapter and negotiated association response limits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallerMmsDataServiceLimits {
    /// Projection/output limits, including the shared complete-response cap.
    pub read: CallerMmsReadLimits,
    /// Staged local atomic Write limits.
    pub write: CallerMmsWriteLimits,
    /// Protected ReadJournal request/page quotas and explicit variable encoding.
    pub journal: crate::journal::JournalLimits,
    /// Definition/member/Write-result encoding limits.
    pub variables: VariableAccessLimits,
}
/// Explicit staging and result workspace; both may change on a failed operation.
pub struct CallerMmsDataServiceBuffers<'buffers, 'memory> {
    /// One complete candidate buffer per Write member, plus optional branch overlay buffers.
    pub write_scratch: &'buffers mut [CallerMmsWriteBuffer<'memory>],
    /// One response result slot per Write member. No internal temporary result array is allocated.
    pub write_results: &'buffers mut [WriteResult],
}
/// Local protected service failure; the application selects its normative wire-error mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsDataServiceError {
    /// Model projection, schema, staging or access failure.
    Model(CallerMmsModelError),
    /// Atomic model/journal write staging or admission failed.
    LoggedWrite(super::CallerMmsLoggedWriteError),
    /// Atomic prepared model/journal/report-outbox publication was refused.
    Publication(super::CallerMmsPublicationError),
    /// Candidate-derived report projection, encoding or atomic publication failed.
    CandidatePublication(super::CallerMmsCandidateReportError),
    /// Atomic process Write/change detection/RCB window admission was refused.
    ReportRuntime(super::CallerMmsReportRuntimeError),
    /// Protected journal query, page or permission failed.
    Journal(crate::journal::CallerJournalAccessError),
    /// Write through the journal-enabled path requires explicit entry metadata.
    MissingJournalRecord,
    /// Retained definition/visibility/management access failure.
    NamedList(CallerNamedListError),
    /// Reply codec, quota or output capacity failure.
    Response(VariableAccessError),
    /// Service outside this explicit model/list composition.
    Unsupported(MmsOperation),
    /// Read output Data quotas exceed the paired typed adapter's Data profile.
    IncompatibleReadLimits,
    /// Caller Write result storage is too small.
    ResultStorage {
        /// Required response slots.
        required: usize,
    },
}
impl core::fmt::Display for CallerMmsDataServiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Model(e) => e.fmt(f),
            Self::LoggedWrite(e) => e.fmt(f),
            Self::Publication(e) => e.fmt(f),
            Self::CandidatePublication(e) => e.fmt(f),
            Self::ReportRuntime(e) => e.fmt(f),
            Self::Journal(e) => e.fmt(f),
            Self::MissingJournalRecord => {
                f.write_str("journal-enabled Write requires entry metadata")
            }
            Self::NamedList(e) => e.fmt(f),
            Self::Response(e) => e.fmt(f),
            Self::Unsupported(operation) => {
                write!(f, "unsupported local data service {operation:?}")
            }
            Self::IncompatibleReadLimits => {
                f.write_str("Read output limits exceed typed response Data limits")
            }
            Self::ResultStorage { required } => {
                write!(f, "local Write requires {required} result slots")
            }
        }
    }
}
impl core::error::Error for CallerMmsDataServiceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Model(e) => Some(e),
            Self::LoggedWrite(e) => Some(e),
            Self::Publication(e) => Some(e),
            Self::CandidatePublication(e) => Some(e),
            Self::ReportRuntime(e) => Some(e),
            Self::Journal(e) => Some(e),
            Self::NamedList(e) => Some(e),
            Self::Response(e) => Some(e),
            _ => None,
        }
    }
}
impl From<CallerMmsModelError> for CallerMmsDataServiceError {
    fn from(e: CallerMmsModelError) -> Self {
        Self::Model(e)
    }
}
impl From<CallerNamedListError> for CallerMmsDataServiceError {
    fn from(e: CallerNamedListError) -> Self {
        Self::NamedList(e)
    }
}
impl From<VariableAccessError> for CallerMmsDataServiceError {
    fn from(e: VariableAccessError) -> Self {
        Self::Response(e)
    }
}

/// Ready-to-use protected Read/Write/Define/Attributes/Delete handler in caller storage.
/// Connect it through `CallerMmsServiceAdapter`; this handler does not own transport negotiation.
/// The fixed visibility association must match trusted context bound by the application policy.
/// Read/Write guards and definition management default to denial through the policy traits.
/// Writes use the explicit local whole-batch atomic policy, not normative MMS partial Write results.
/// Every Result error preserves model/list/output bytes; caller workspace and policy effects may
/// change. Reply encoding/capacity is preflighted before any mutation. Configure the reply cap and
/// codec quotas within the adapter's and negotiated association's limits so later validation cannot
/// reject an already committed reply. Normative error mapping and remaining IED services are external.
pub struct CallerMmsLocalDataServices<
    'runtime,
    'rows,
    'name,
    'schema,
    'values,
    'lists,
    'definitions,
    'scratch,
    P,
> {
    model: &'runtime mut CallerMmsModel<'rows, 'name, 'schema, 'values>,
    lists: &'runtime mut CallerNamedListRegistry<'lists, 'definitions>,
    association: u64,
    policy: &'runtime mut P,
    buffers: CallerMmsDataServiceBuffers<'runtime, 'scratch>,
    limits: CallerMmsDataServiceLimits,
}
impl<'r, 'rows, 'n, 's, 'v, 'l, 'd, 'w, P>
    CallerMmsLocalDataServices<'r, 'rows, 'n, 's, 'v, 'l, 'd, 'w, P>
{
    /// Bind existing retained model/list stores and explicit application policy/workspace.
    /// No allocation, callback or storage mutation occurs during construction.
    /// # Errors
    /// Read output Data quotas exceed the paired typed response profile.
    pub fn new(
        model: &'r mut CallerMmsModel<'rows, 'n, 's, 'v>,
        lists: &'r mut CallerNamedListRegistry<'l, 'd>,
        association: u64,
        policy: &'r mut P,
        buffers: CallerMmsDataServiceBuffers<'r, 'w>,
        limits: CallerMmsDataServiceLimits,
    ) -> Result<Self, CallerMmsDataServiceError> {
        let read = limits.read.data;
        let response = limits.variables.data;
        if read.max_encoded_size > response.max_encoded_size
            || read.max_depth > response.max_depth
            || read.max_values > response.max_values
            || read.max_value_octets > response.max_value_octets
        {
            return Err(CallerMmsDataServiceError::IncompatibleReadLimits);
        }
        Ok(Self {
            model,
            lists,
            association,
            policy,
            buffers,
            limits,
        })
    }
    /// Copy the paired typed request/response quotas, including the optional journal profile.
    /// Use these when wrapping logged or journal-enabled dispatch in an application handler.
    pub fn service_limits(&self) -> ServerServiceLimits {
        ServerServiceLimits {
            max_pdu_size: self.limits.read.max_response_bytes,
            services: crate::runner::MmsResponseLimits {
                variables: self.limits.variables,
                journal: self.limits.journal,
                ..Default::default()
            },
            ..Default::default()
        }
    }
    /// Add explicitly public Identify/Status while retaining the same protected model owner.
    /// Association admission remains external; identity/status bypass model access callbacks.
    pub fn with_information<'a>(
        self,
        identity: crate::confirmed::IdentifyResponse<'a>,
        status: crate::services::StatusResponse<'a>,
    ) -> super::CallerMmsInformationServices<'a, Self>
    where
        Self: CallerMmsServiceHandler,
    {
        let limits = self.service_limits();
        super::CallerMmsInformationServices::new(self, identity, status, limits)
    }
    /// Trusted immutable application inspection; no peer authorization is inferred.
    pub fn model(&self) -> &CallerMmsModel<'rows, 'n, 's, 'v> {
        self.model
    }
    /// Publish trusted physical inputs while this service handler retains the model borrow.
    /// Uses the same model observed by Read, discovery and named lists; peer Write permissions
    /// remain unchanged. No policy callback, report or journal entry is generated.
    /// # Errors
    /// Atomic process preflight failure, preserving the entire model and registration metadata.
    pub fn update_process_atomic(
        &mut self,
        updates: &[super::CallerMmsWrite<'_>],
    ) -> Result<(), CallerMmsModelError> {
        self.model.update_process_atomic(updates)
    }
    /// Trusted immutable registry inspection; peer discovery must use protected service dispatch.
    pub fn named_lists(&self) -> &CallerNamedListRegistry<'l, 'd> {
        self.lists
    }
    /// Explicit association teardown removes only this association's definitions, including
    /// protected ones, without scrubbing bytes. Call after the associated peer lifecycle ends;
    /// this administrative cleanup does not authorize a peer Delete or close transport.
    pub fn clear_association_definitions(&mut self) -> usize {
        self.lists.clear_association(self.association)
    }
}
impl<P: CallerMmsAccessPolicy + CallerNamedListManagementPolicy>
    CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Dispatch the normal protected service profile, atomically journaling each successful Write.
    /// Supply original application entry identity/time and unique member tags for this request.
    /// Full success-response preflight precedes staging/permission/model/journal publication.
    /// Non-Write services use normal dispatch and ignore the supplied journal record. No automatic
    /// trigger, clock conversion, ID generation or eviction is installed; retries must send saved
    /// responses instead of redispatching committed writes. Policy side effects are not rolled back.
    /// # Errors
    /// Existing service/response errors or atomic model/journal admission failure.
    pub fn handle_service_logged(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        journal: &mut crate::journal::CallerJournalStore<'_, '_, '_>,
        record: super::CallerMmsJournalRecord<'_>,
    ) -> Result<usize, CallerMmsDataServiceError> {
        if let BorrowedMmsRequest::Write(write) = request.value {
            let capacity = output.len().min(self.limits.read.max_response_bytes);
            self.write(
                request.invoke_id,
                write,
                &mut output[..capacity],
                Some((journal, record)),
            )
        } else {
            self.handle_service(request, output)
        }
    }
    fn preflight_write_reply(
        &mut self,
        id: u32,
        count: usize,
        capacity: usize,
    ) -> Result<(), CallerMmsDataServiceError> {
        if self.buffers.write_results.len() < count {
            return Err(CallerMmsDataServiceError::ResultStorage { required: count });
        }
        let results = &mut self.buffers.write_results[..count];
        results.fill(WriteResult::Success);
        preflight(
            capacity.min(self.limits.read.max_response_bytes),
            |writer| {
                variable_access::borrowed::encode_write_response(
                    id,
                    BorrowedWriteResults::from_slice(results),
                    self.limits.variables,
                    writer,
                )
            },
        )?;
        Ok(())
    }
    fn write(
        &mut self,
        id: u32,
        write: BorrowedWriteRequest<'_>,
        output: &mut [u8],
        logged: Option<(
            &mut crate::journal::CallerJournalStore<'_, '_, '_>,
            super::CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerMmsDataServiceError> {
        let count = write.values.len();
        self.preflight_write_reply(id, count, output.len())?;
        let results = &self.buffers.write_results[..count];
        let encode = |writer: &mut writer::Writer<'_>| {
            variable_access::borrowed::encode_write_response(
                id,
                BorrowedWriteResults::from_slice(results),
                self.limits.variables,
                writer,
            )
        };
        if let Some((journal, record)) = logged {
            match write.variables {
                BorrowedVariableAccess::ListOfVariables(variables) => {
                    self.model
                        .write_selected_logged_authorized_atomic(
                            variables,
                            write.values,
                            self.limits.write,
                            self.buffers.write_scratch,
                            journal,
                            record,
                            self.policy,
                        )
                        .map_err(CallerMmsDataServiceError::LoggedWrite)?;
                }
                BorrowedVariableAccess::VariableListName(name) => {
                    self.lists.write_named_selected_logged_authorized_atomic(
                        self.model,
                        name,
                        self.association,
                        write.values,
                        self.limits.write,
                        self.buffers.write_scratch,
                        journal,
                        record,
                        self.policy,
                    )?;
                }
            }
        } else {
            match write.variables {
                BorrowedVariableAccess::ListOfVariables(variables) => {
                    self.model.write_selected_authorized_atomic(
                        variables,
                        write.values,
                        self.limits.write,
                        self.buffers.write_scratch,
                        self.policy,
                    )?;
                }
                BorrowedVariableAccess::VariableListName(name) => {
                    self.lists.write_named_selected_authorized_atomic(
                        self.model,
                        name,
                        self.association,
                        write.values,
                        self.limits.write,
                        self.buffers.write_scratch,
                        self.policy,
                    )?;
                }
            }
        }
        Ok(writer::encode_into(output, encode)?)
    }
    /// Build the typed adapter using the same whole-PDU/member/Data response profile.
    /// This avoids mismatched post-mutation response validation. Raw server/transport response
    /// storage must also be bounded before handlers run; the caller-owned dispatcher does this.
    pub fn adapter(&mut self) -> CallerMmsServiceAdapter<'_, Self> {
        let limits = self.service_limits();
        CallerMmsServiceAdapter::new(self, limits)
    }
}
impl<P: CallerMmsAccessPolicy + CallerNamedListManagementPolicy> CallerMmsServiceHandler
    for CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    type Error = CallerMmsDataServiceError;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let output = &mut output[..capacity];
        let id = request.invoke_id;
        match request.value {
            BorrowedMmsRequest::Read(read) => {
                let specification_limits = read
                    .specification_with_result
                    .then_some(self.limits.variables);
                let count = match read.variables {
                    BorrowedVariableAccess::ListOfVariables(variables) => variables.len(),
                    BorrowedVariableAccess::VariableListName(name) => self
                        .lists
                        .get(name, self.association)?
                        .ok_or(CallerNamedListError::NotFound)?
                        .definition
                        .variables
                        .len(),
                };
                if count > self.limits.variables.max_items {
                    return Err(VariableAccessError::ResourceLimitExceeded {
                        resource: "local Read results",
                        limit: self.limits.variables.max_items,
                    }
                    .into());
                }
                match read.variables {
                    BorrowedVariableAccess::ListOfVariables(variables) => {
                        Ok(self.model.encode_read_response_authorized_fields(
                            id,
                            variables,
                            self.limits.read,
                            specification_limits,
                            self.policy,
                            output,
                        )?)
                    }
                    BorrowedVariableAccess::VariableListName(name) => {
                        Ok(self.lists.encode_named_read_response_authorized_fields(
                            self.model,
                            name,
                            self.association,
                            id,
                            self.limits.read,
                            specification_limits,
                            self.policy,
                            output,
                        )?)
                    }
                }
            }
            BorrowedMmsRequest::Write(write) => self.write(id, write, output, None),
            BorrowedMmsRequest::DefineNamedVariableList(definition) => {
                let encode = |writer: &mut writer::Writer<'_>| {
                    variable_access::named_lists::encode_define_response(id, writer)
                };
                preflight(output.len(), encode)?;
                let owner = matches!(
                    definition.name,
                    variable_access::ObjectName::AssociationSpecific(_)
                )
                .then_some(self.association);
                self.lists.define_projected_bound_authorized(
                    self.model,
                    definition,
                    self.association,
                    owner,
                    true,
                    self.limits.read,
                    self.policy,
                )?;
                Ok(writer::encode_into(output, encode)?)
            }
            BorrowedMmsRequest::GetNamedVariableListAttributes(name) => {
                Ok(self.lists.encode_attributes_response_authorized_into(
                    id,
                    name,
                    self.association,
                    self.limits.variables,
                    self.policy,
                    output,
                )?)
            }
            BorrowedMmsRequest::DeleteNamedVariableList(delete) => {
                let response = self.lists.preview_delete(delete, self.association)?;
                let encode = |writer: &mut writer::Writer<'_>| {
                    variable_access::named_lists::encode_delete_response(id, response, writer)
                };
                preflight(output.len(), encode)?;
                self.lists
                    .delete_authorized(delete, self.association, self.policy)?;
                Ok(writer::encode_into(output, encode)?)
            }
            other => Err(CallerMmsDataServiceError::Unsupported(other.operation())),
        }
    }
}
fn preflight(
    capacity: usize,
    encode: impl Fn(&mut writer::Writer<'_>) -> Result<(), VariableAccessError>,
) -> Result<(), VariableAccessError> {
    let required = writer::measured(encode)?;
    if capacity < required {
        return Err(openiec61850_ber::SliceEncodeError::BufferTooSmall { required }.into());
    }
    Ok(())
}

mod directory;
pub use directory::{
    CallerMmsControlDirectoryError, CallerMmsDirectoryDataServiceError,
    CallerMmsDirectoryDataServices, CallerMmsIedDirectoryError,
};

mod rcb_data;
