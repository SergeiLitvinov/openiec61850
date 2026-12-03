//! Explicit uniform permissions for the shared protected model/list runtime.
use super::{
    ModelState, OpenIec61850ArenaModelPolicy, data_limits, journal, model_state, type_limits,
    variable_limits,
};
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, ranges_overlap, valid_byte_range,
};
use core::{ffi::c_void, ptr, slice};
use openiec61850_mms::{
    error_pdu::{
        ConfirmedErrorPdu, ErrorClass, ErrorPduLimits, ServiceError, encode_confirmed_error_into,
    },
    server::{
        BorrowedServerRequest, CallerConfirmedPduHandler, CallerMmsAccessBatch,
        CallerMmsAccessOperation, CallerMmsAccessPolicy, CallerMmsAccessRequest,
        CallerMmsDataServiceBuffers, CallerMmsDataServiceLimits,
        CallerMmsDirectoryDataServiceError, CallerMmsDirectoryDataServices,
        CallerMmsDirectoryLimits, CallerMmsLocalDataServices, CallerMmsModelDirectoryCandidate,
        CallerMmsModelDirectoryPolicy, CallerMmsModelDirectoryRequest, CallerMmsNamedListAccess,
        CallerMmsReadLimits, CallerMmsServiceHandler, CallerMmsVariableAttributesAccess,
        CallerMmsWriteLimits, CallerNamedListAttributesAccess, CallerNamedListDefineAccess,
        CallerNamedListDeleteAccess, CallerNamedListDeleteMatch,
        CallerNamedListDirectoryEntryAccess, CallerNamedListDirectoryPolicy,
        CallerNamedListDirectoryRequest, CallerNamedListManagementPolicy,
    },
};
pub(super) struct Permissions(pub(super) u32);
pub(super) const CONTROL_SCHEMA: u32 = 1 << 7;
impl openiec61850_mms::server::control_service::ControlGroupAttributesPolicy for Permissions {
    fn authorize_control_attributes(
        &mut self,
        _: openiec61850_mms::server::control_service::ControlGroupAttributesAccess<'_>,
    ) -> bool {
        self.0 & (CONTROL_SCHEMA | 32) == (CONTROL_SCHEMA | 32)
    }
}
impl Permissions {
    fn operation(&self, operation: CallerMmsAccessOperation) -> bool {
        self.0
            & match operation {
                CallerMmsAccessOperation::Read => 1,
                CallerMmsAccessOperation::Write => 2,
            }
            != 0
    }
}
impl CallerMmsAccessPolicy for Permissions {
    fn authorize_named_list(&mut self, request: CallerMmsNamedListAccess<'_>) -> bool {
        self.operation(request.operation)
    }
    fn authorize_batch(&mut self, request: CallerMmsAccessBatch<'_>) -> bool {
        self.operation(request.operation)
    }
    fn authorize_member(&mut self, request: CallerMmsAccessRequest<'_>) -> bool {
        self.operation(request.operation)
    }
}
impl CallerNamedListManagementPolicy for Permissions {
    fn authorize_attributes(&mut self, _: CallerNamedListAttributesAccess<'_>) -> bool {
        self.0 & 64 != 0
    }
    fn authorize_define(&mut self, _: CallerNamedListDefineAccess<'_>) -> bool {
        self.0 & 4 != 0
    }
    fn authorize_delete(&mut self, _: CallerNamedListDeleteAccess<'_>) -> bool {
        self.0 & 8 != 0
    }
    fn authorize_delete_match(&mut self, _: CallerNamedListDeleteMatch<'_>) -> bool {
        self.0 & 8 != 0
    }
}
impl CallerNamedListDirectoryPolicy for Permissions {
    fn authorize_directory(&mut self, _: CallerNamedListDirectoryRequest<'_>) -> bool {
        self.0 & 16 != 0
    }
    fn authorize_directory_entry(&mut self, _: CallerNamedListDirectoryEntryAccess<'_>) -> bool {
        self.0 & 16 != 0
    }
}
impl CallerMmsModelDirectoryPolicy for Permissions {
    fn authorize_variable_attributes(&mut self, _: CallerMmsVariableAttributesAccess<'_>) -> bool {
        self.0 & 32 != 0
    }
    fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
        self.0 & 16 != 0
    }
    fn authorize_model_directory_candidate(
        &mut self,
        _: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        self.0 & 16 != 0
    }
}
struct Context<'a> {
    state: &'a mut ModelState,
    policy: OpenIec61850ArenaModelPolicy,
}
impl ModelState {
    pub(super) fn wire_limits(
        &self,
        maximum: usize,
        journal: openiec61850_mms::journal::JournalLimits,
    ) -> openiec61850_mms::server::ServerServiceLimits {
        let mut limits = openiec61850_mms::server::ServerServiceLimits {
            max_pdu_size: maximum,
            ..Default::default()
        };
        limits.negative.max_pdu_size = maximum;
        limits.services.variables = variable_limits(self.config);
        limits.services.types = type_limits(self.config);
        limits.services.journal = journal;
        limits
    }
    pub(super) fn data_service_limits(
        &self,
        policy: OpenIec61850ArenaModelPolicy,
        maximum: usize,
        journal: openiec61850_mms::journal::JournalLimits,
    ) -> CallerMmsDataServiceLimits {
        let c = self.config;
        CallerMmsDataServiceLimits {
            read: CallerMmsReadLimits {
                data: data_limits(c),
                max_response_bytes: maximum,
                max_projection_work: c.maximum_work,
                allow_branch_structure: policy.selection_policy & 1 != 0,
            },
            write: CallerMmsWriteLimits {
                data: data_limits(c),
                max_candidate_bytes: c.maximum_value_bytes,
                max_projection_work: c.maximum_work,
                allow_branch_structure: policy.selection_policy & 1 != 0,
                allow_repeated_parent: policy.selection_policy & 2 != 0,
            },
            variables: variable_limits(c),
            journal,
        }
    }
    pub(super) fn dispatch(
        &mut self,
        policy: OpenIec61850ArenaModelPolicy,
        request: &[u8],
        output: &mut [u8],
        journal: Option<journal::Dispatch<'_>>,
        reports: Option<journal::Publication<'_>>,
    ) -> Result<usize, ()> {
        if reports.is_some() && journal.is_none() {
            return Err(());
        }
        let c = self.config;
        let maximum = output.len().min(c.maximum_pdu);
        let mut permission = Permissions(policy.permissions);
        let limits = self.data_service_limits(
            policy,
            maximum,
            journal.as_ref().map_or_else(Default::default, |j| j.limits),
        );
        let mut service = CallerMmsLocalDataServices::new(
            &mut self.model,
            &mut self.lists,
            policy.association,
            &mut permission,
            CallerMmsDataServiceBuffers {
                write_scratch: self.scratch,
                write_results: self.results,
            },
            limits,
        )
        .map_err(|_| ())?;
        let directory = CallerMmsDirectoryLimits {
            page: openiec61850_mms::services::NameListLimits {
                max_identifiers: c.maximum_variables.max(c.maximum_lists),
                max_identifier_length: c.maximum_identifier_bytes,
            },
            max_response_bytes: maximum,
            max_name_comparisons: c.maximum_work,
        };
        if let Some(mut journal) = journal {
            let clock = journal.read;
            let converter = move |time: &[u8]| {
                let callback = clock.time_key?;
                let mut key = 0;
                (unsafe { callback(clock.context, time.as_ptr(), time.len(), &raw mut key) } == 0)
                    .then_some(key)
            };
            let records = move |_: BorrowedServerRequest<'_>| journal.record;
            if let Some(journal::Publication::Candidate(reports)) = reports {
                let discovery = service
                    .with_discovery_journal_candidates(
                        self.directory,
                        directory,
                        journal.store,
                        &mut journal.read,
                        converter,
                        records,
                        reports,
                    )
                    .with_type_limits(type_limits(c));
                return serve(discovery, policy, request, output);
            }
            if let Some(journal::Publication::Encoded(reports)) = reports {
                let discovery = service
                    .with_discovery_journal_publication(
                        self.directory,
                        directory,
                        journal.store,
                        &mut journal.read,
                        converter,
                        records,
                        reports,
                    )
                    .with_type_limits(type_limits(c));
                return serve(discovery, policy, request, output);
            }
            let discovery = service
                .with_discovery_journal(
                    self.directory,
                    directory,
                    journal.store,
                    &mut journal.read,
                    converter,
                    records,
                )
                .with_type_limits(type_limits(c));
            return serve(discovery, policy, request, output);
        }
        let discovery = service
            .with_discovery(self.directory, directory)
            .with_type_limits(type_limits(c));
        serve(discovery, policy, request, output)
    }
}
fn serve<H: CallerMmsServiceHandler<Error = CallerMmsDirectoryDataServiceError>>(
    mut discovery: CallerMmsDirectoryDataServices<H>,
    policy: OpenIec61850ArenaModelPolicy,
    request: &[u8],
    output: &mut [u8],
) -> Result<usize, ()> {
    if policy.has_error == 0 {
        return discovery
            .adapter()
            .handle_pdu(request, output)
            .map_err(|_| ());
    }
    let classes = [ErrorClass {
        class: u8::try_from(policy.error_class).map_err(|_| ())?,
        value: policy.error_value,
    }];
    let mut mapping =
        |_: BorrowedServerRequest<'_>, _: &CallerMmsDirectoryDataServiceError| Some(0);
    let mut negative = discovery
        .with_error_responses(&mut mapping, &classes)
        .map_err(|_| ())?;
    negative
        .adapter()
        .handle_pdu(request, output)
        .map_err(|_| ())
}
unsafe extern "C" fn dispatch(
    context: *mut c_void,
    request: *const u8,
    length: usize,
    response: *mut u8,
    capacity: usize,
    used: *mut usize,
) -> i32 {
    let context = unsafe { &mut *context.cast::<Context<'_>>() };
    let request = unsafe { slice::from_raw_parts(request, length) };
    let response = unsafe { slice::from_raw_parts_mut(response, capacity) };
    let Ok(length) = context
        .state
        .dispatch(context.policy, request, response, None, None)
    else {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    };
    unsafe {
        used.write(length);
    }
    0
}
/// Dispatch one retained DATA request through the shared typed model/list/discovery runtime.
/// Default permissions deny all access. Positive and declared negative replies preflight before
/// mutation. Write uses the explicit local whole-batch atomic policy. Saved lower replies must
/// drain through server poll without redispatch. Unmapped/local validation failures follow the
/// server callback's permanent-stop contract, retaining model/list storage for inspection.
/// # Safety
/// Both initialized stable exclusive regions are disjoint and neither is used concurrently.
/// Policy association identity and permissions come from trusted application context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_dispatch_model(
    server: *mut c_void,
    server_length: usize,
    now_ms: u64,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaModelPolicy,
) -> i32 {
    if !valid_byte_range(server.cast(), server_length)
        || !valid_byte_range(model.cast(), model_length)
        || ranges_overlap(server.cast(), server_length, model.cast(), model_length)
        || !valid_policy(policy)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(state) = (unsafe { model_state(model, model_length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut context = Context { state, policy };
    unsafe {
        super::super::openiec61850_arena_server_dispatch(
            server,
            server_length,
            now_ms,
            Some(dispatch),
            ptr::from_mut(&mut context).cast(),
        )
    }
}
pub(super) fn valid_policy(policy: OpenIec61850ArenaModelPolicy) -> bool {
    if policy.permissions & !127 != 0
        || policy.selection_policy & !3 != 0
        || policy.has_error > 1
        || (policy.has_error == 0 && (policy.error_class != 0 || policy.error_value != 0))
    {
        return false;
    }
    if policy.has_error != 0 {
        let Ok(class) = u8::try_from(policy.error_class) else {
            return false;
        };
        let declared = ConfirmedErrorPdu {
            invoke_id: 0,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass {
                    class,
                    value: policy.error_value,
                },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        };
        if encode_confirmed_error_into(declared, ErrorPduLimits::default(), &mut [0; 64]).is_err() {
            return false;
        }
    }
    true
}
