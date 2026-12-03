//! Bounded fixed MMS model for the first operational IEC 61850 server slice.
//!
//! Standard baseline: ISO 9506-1:2003 and ISO 9506-2:2003, Edition 2, with the
//! IEC 61850-8-1:2011+A1:2020 CSV, Edition 2.1 name mapping. Verification: `PROVISIONAL`.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_mms::confirmed::{
    ConfirmedError, IdentifyResponse, decode_confirmed_request, decode_identify_request,
    encode_bounded_identify_response,
};
use openiec61850_mms::data::{Data, DataError, decode_data, encode_data};
use openiec61850_mms::iec_values::IecUtcTime;
use openiec61850_mms::server::ConfirmedPduHandler;
use openiec61850_mms::services::{
    ObjectClass, ObjectScope, ServiceError, decode_get_name_list_request,
    encode_get_name_list_response,
};
use openiec61850_mms::variable_access::{
    AccessResult, AlternateAccess, AlternateAccessStep, DeleteNamedVariableListResponse,
    DeleteScope, NamedVariableListAttributesWithAccess, ObjectName, ReadResponse, VariableAccess,
    VariableAccessError, VariableSpecification, WriteResult,
    decode_define_named_variable_list_request_with_access,
    decode_delete_named_variable_list_request, decode_get_named_variable_list_attributes_request,
    decode_read_request, decode_write_request,
    encode_bounded_named_variable_list_attributes_response, encode_bounded_read_response,
    encode_define_named_variable_list_response, encode_delete_named_variable_list_response,
    encode_write_response, measure_repeated_write_response,
};

use crate::authorization::{
    AuthorizationDecision, AuthorizationPolicy, AuthorizationRequest, AuthorizationSubject,
    AuthorizedService,
};
use crate::data_set::{DataSetError, DataSetLimits, DataSetMember, DataSetRegistry};
use crate::report_control::AssociationId;

mod aggregate;
mod scl_role;
pub use scl_role::SclRolePolicy;
mod caller_control;
mod caller_data_set;
pub use caller_control::{CallerControlPlan, CallerControlPlanError, CallerControlPlanLimits};
pub use caller_data_set::{CallerDataSetPlan, CallerDataSetPlanError, CallerDataSetPlanLimits};
mod branch_access;
mod controls;
#[cfg(all(test, feature = "std"))]
pub(crate) use controls::tests::{model as control_peer_model, reattached_control_model};
#[cfg(all(test, feature = "std"))]
pub(crate) use tests::runtime_mapping::reattached_setting_model as setting_peer_model;
mod discovery;
mod status;
pub use controls::DetachedControlEvent;
pub use status::{StatusRequestError, StatusRequestHandler, VmdStatus};
pub(crate) mod events;
pub use events::DataAttributeTriggers;
#[cfg(test)]
mod discovery_refusal;
mod file_rejection;
mod journals;
pub use journals::JournalHistoryRequest;
#[cfg(all(feature = "sqlite-journal-handoff", any(windows, unix)))]
pub use journals::handoff::JournalHandoffStore;
mod log_controls;
mod process;
mod reconfiguration;
pub use reconfiguration::ReportHistoryPolicy;
mod reports;
pub use reports::ReportEdition;
mod service_errors;
mod settings;
mod static_process;
mod tracking;
mod type_attributes;
pub use static_process::{
    StaticControl, StaticControlHandler, StaticDeadband, StaticFileService,
    StaticFileServiceProfile, StaticJournal, StaticLogControl, StaticProcessError,
    StaticProcessVariable, StaticReportControl, StaticServiceTracking, StaticSettingGroup,
    StaticSettingHandler, StaticSubstitution, StaticVariableType,
};

/// Application-selected behavior for provisional multi-branch AlternateAccess.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BranchAccessPolicy {
    /// Reject branch execution; definitions and attributes can still preserve it.
    #[default]
    Disabled,
    /// Experimental ordered Structure results and atomic disjoint-target writes.
    /// Names label result components; duplicate names and overlapping writes fail.
    /// This local contract has no normative or independent interoperability evidence.
    OrderedStructure,
}

const OBJECT_ACCESS_DENIED: i64 = 3;
const OBJECT_NON_EXISTENT: i64 = 10;
const OBJECT_VALUE_INVALID: i64 = 11;
const TYPE_INCONSISTENT: i64 = 7;

fn usable_utc_millis(bytes: [u8; 8]) -> Option<u64> {
    let time = IecUtcTime::from_octets(&bytes).ok()?;
    (!time.clock_failure() && !time.clock_not_synchronized())
        .then(|| time.unix_milliseconds_floor())
}

/// One fixed named variable containing a complete encoded MMS Data value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixedVariable {
    /// MMS domain/logical-device identifier.
    pub domain: Vec<u8>,
    /// MMS item identifier.
    pub item: Vec<u8>,
    /// Complete encoded MMS Data value.
    pub encoded_value: Vec<u8>,
}

/// Resource limits for a fixed model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixedModelLimits {
    /// Maximum configured variables.
    pub max_variables: usize,
    /// Maximum identifier octets.
    pub max_identifier_length: usize,
    /// Maximum identity string octets.
    pub max_identity_length: usize,
}

impl Default for FixedModelLimits {
    fn default() -> Self {
        Self {
            max_variables: 1_024,
            max_identifier_length: 256,
            max_identity_length: 256,
        }
    }
}

/// Fixed-model configuration or request failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FixedModelError {
    /// A configured resource limit is zero or was exceeded.
    ResourceLimit(&'static str),
    /// An identity, domain, or item identifier is empty or outside visible ASCII.
    InvalidIdentifier,
    /// The same domain/item pair was configured more than once.
    DuplicateVariable,
    /// Authorization denied a service without an item-level access-result mapping.
    AccessDenied,
    /// Structure component names are missing, duplicated, or do not match the encoded value.
    InvalidComponentSchema,
    /// Confirmed-PDU or Identify codec failed.
    Confirmed(ConfirmedError),
    /// Discovery codec failed.
    Service(ServiceError),
    /// Variable-access codec failed.
    VariableAccess(VariableAccessError),
    /// Configured or written MMS Data is invalid.
    Data(DataError),
    /// Server data-set registry rejected an operation.
    DataSet(DataSetError),
    /// Report mapping or scheduling failed.
    Report(crate::report_control::RcbError),
    /// File request codec failed.
    File(openiec61850_mms::file_service::FileError),
    /// Service is outside the fixed vertical slice.
    UnsupportedService(u32),
}

impl Display for FixedModelError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResourceLimit(resource) => write!(formatter, "fixed model {resource} limit"),
            Self::InvalidIdentifier => formatter.write_str("invalid fixed model identifier"),
            Self::DuplicateVariable => formatter.write_str("duplicate fixed model variable"),
            Self::AccessDenied => formatter.write_str("fixed model access denied"),
            Self::InvalidComponentSchema => {
                formatter.write_str("invalid fixed model structure component schema")
            }
            Self::Confirmed(error) => error.fmt(formatter),
            Self::Service(error) => error.fmt(formatter),
            Self::VariableAccess(error) => error.fmt(formatter),
            Self::Data(error) => error.fmt(formatter),
            Self::DataSet(error) => error.fmt(formatter),
            Self::File(error) => error.fmt(formatter),
            Self::Report(error) => error.fmt(formatter),
            Self::UnsupportedService(tag) => write!(formatter, "unsupported MMS service tag {tag}"),
        }
    }
}

impl Error for FixedModelError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Confirmed(error) => Some(error),
            Self::Service(error) => Some(error),
            Self::VariableAccess(error) => Some(error),
            Self::Data(error) => Some(error),
            Self::DataSet(error) => Some(error),
            _ => None,
        }
    }
}

/// Owned fixed MMS model and stateful service dispatcher.
pub struct FixedMmsModel {
    status: VmdStatus,
    status_handler: Option<alloc::boxed::Box<dyn StatusRequestHandler>>,
    vendor: Vec<u8>,
    model: Vec<u8>,
    revision: Vec<u8>,
    variables: Vec<FixedVariable>,
    substitutions: Vec<Option<Vec<u8>>>,
    deadbands: Vec<Option<f64>>,
    pub(crate) enum_rules: Vec<Option<crate::scl_model::EnumRule>>,
    pub(crate) trigger_policies: Vec<Option<Data<'static>>>,
    remote_writable: Vec<bool>,
    max_variables: usize,
    max_identity_length: usize,
    name_list_page_size: usize,
    name_list_scan_entries: usize,
    component_schemas: Vec<Vec<ComponentSchema>>,
    variable_types:
        Vec<Option<openiec61850_mms::variable_access::type_description::TypeDescription>>,
    data_sets: DataSetRegistry,
    pub(crate) files: Option<crate::files::FileService>,
    max_type_identifier_length: usize,
    branch_access: BranchAccessPolicy,
    reports: Vec<reports::WireReport>,
    report_edition: Option<ReportEdition>,
    report_cursor: usize,
    report_peers: alloc::collections::BTreeMap<AssociationId, (Vec<u8>, Vec<u8>)>,
    controls: Vec<controls::WireControl>,
    control_output_cursor: usize,
    settings: Vec<settings::WireSettings>,
    journals: Vec<journals::WireJournal>,
    logs: Vec<log_controls::WireLogControl>,
    log_failures: u64,
    utc_time: [u8; 8],
    tracking: Option<crate::service_tracking::ServiceTracker>,
    tracking_failures: u64,
    pub(crate) now: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ComponentSchema {
    pub(crate) name: Vec<u8>,
    pub(crate) children: Vec<ComponentSchema>,
}

impl FixedMmsModel {
    /// Snapshot the MMS handlers supported by this model and its configured file service.
    /// Authorization and individual object presence are evaluated separately at dispatch.
    #[must_use]
    pub fn supported_services(&self) -> crate::services::ServerServices {
        crate::services::ServerServices::fixed_model(self.files.is_some())
    }

    /// Validates and owns fixed variables with arbitrary supported MMS Data values.
    ///
    /// # Errors
    ///
    /// Returns invalid identifier/value, duplicate variable, or resource-limit failures.
    pub fn new_variables(
        vendor: &[u8],
        model: &[u8],
        revision: &[u8],
        variables: Vec<FixedVariable>,
        limits: FixedModelLimits,
    ) -> Result<Self, FixedModelError> {
        let component_schemas = vec![Vec::new(); variables.len()];
        Self::new_variables_with_components(
            vendor,
            model,
            revision,
            variables,
            component_schemas,
            limits,
        )
    }

    pub(crate) fn new_variables_with_components(
        vendor: &[u8],
        model: &[u8],
        revision: &[u8],
        variables: Vec<FixedVariable>,
        component_schemas: Vec<Vec<ComponentSchema>>,
        limits: FixedModelLimits,
    ) -> Result<Self, FixedModelError> {
        if limits.max_variables == 0
            || limits.max_identifier_length == 0
            || limits.max_identity_length == 0
        {
            return Err(FixedModelError::ResourceLimit("configuration"));
        }
        for identity in [vendor, model, revision] {
            validate(identity, limits.max_identity_length)?;
        }
        if variables.len() > limits.max_variables || variables.len() != component_schemas.len() {
            return Err(FixedModelError::ResourceLimit("variable"));
        }
        for (index, variable) in variables.iter().enumerate() {
            validate(&variable.domain, limits.max_identifier_length)?;
            validate(&variable.item, limits.max_identifier_length)?;
            if variables[..index].iter().any(|existing| {
                existing.domain == variable.domain && existing.item == variable.item
            }) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let data = decode_data(&variable.encoded_value).map_err(FixedModelError::Data)?;
            if !validate_component_schema(
                &data,
                &component_schemas[index],
                limits.max_identifier_length,
            )? {
                return Err(FixedModelError::InvalidComponentSchema);
            }
        }
        Ok(Self {
            status: VmdStatus::default(),
            status_handler: None,
            files: None,
            branch_access: BranchAccessPolicy::Disabled,
            reports: Vec::new(),
            report_edition: None,
            report_cursor: 0,
            report_peers: alloc::collections::BTreeMap::new(),
            controls: Vec::new(),
            control_output_cursor: 0,
            settings: Vec::new(),
            journals: Vec::new(),
            logs: Vec::new(),
            log_failures: 0,
            tracking: None,
            tracking_failures: 0,
            utc_time: [0, 0, 0, 0, 0, 0, 0, 0x60],
            now: 0,
            max_type_identifier_length: limits.max_identifier_length,
            vendor: vendor.to_vec(),
            model: model.to_vec(),
            revision: revision.to_vec(),
            remote_writable: vec![true; variables.len()],
            substitutions: vec![None; variables.len()],
            deadbands: vec![None; variables.len()],
            enum_rules: vec![None; variables.len()],
            trigger_policies: vec![None; variables.len()],
            max_variables: limits.max_variables,
            max_identity_length: limits.max_identity_length,
            name_list_page_size: 1024,
            name_list_scan_entries: usize::MAX,
            variable_types: vec![None; variables.len()],
            variables,
            component_schemas,
            data_sets: DataSetRegistry::new(DataSetLimits::default())
                .map_err(FixedModelError::DataSet)?,
        })
    }

    /// Configure the maximum number of identifiers emitted per GetNameList page.
    /// Sorting/deduplication and the opaque continueAfter filter precede page truncation.
    /// Defaults to 1024; this local item budget does not replace negotiated PDU byte limits.
    /// # Errors
    /// Zero or a value above 1024; the previous setting is preserved.
    pub fn set_name_list_page_size(&mut self, maximum: usize) -> Result<(), FixedModelError> {
        if !(1..=1024).contains(&maximum) {
            return Err(FixedModelError::ResourceLimit(
                "name-list page configuration",
            ));
        }
        self.name_list_page_size = maximum;
        Ok(())
    }

    /// Set the maximum number of model entries visited by one GetNameList request.
    /// Entries outside the requested scope or before the continuation count when
    /// visited. Exhaustion rejects the whole page before visiting another entry.
    /// By default only the model and registry size limits bound this scan.
    /// # Errors
    /// Zero; the previous setting is preserved.
    pub fn set_name_list_scan_entries(&mut self, maximum: usize) -> Result<(), FixedModelError> {
        if maximum == 0 {
            return Err(FixedModelError::ResourceLimit(
                "name-list scan configuration",
            ));
        }
        self.name_list_scan_entries = maximum;
        Ok(())
    }

    /// Attach explicit application file storage before accepting clients.
    /// No operating-system directory is exposed implicitly.
    pub fn set_file_service(&mut self, files: crate::files::FileService) {
        self.files = Some(files);
    }

    /// Set the lifetime budget for new server-side ObtainFile transfers.
    /// Active transfers retain their original deadlines.
    ///
    /// # Errors
    /// Returns Invalid if no file service is attached.
    pub fn set_file_upload_timeout(
        &mut self,
        timeout_ms: core::num::NonZeroU64,
    ) -> Result<(), crate::files::FileFailure> {
        self.files
            .as_mut()
            .ok_or(crate::files::FileFailure::Invalid)?
            .set_upload_timeout(timeout_ms);
        Ok(())
    }

    /// Attached file service's ObtainFile lifetime budget in milliseconds.
    pub fn file_upload_timeout_ms(&self) -> Option<u64> {
        self.files
            .as_ref()
            .map(crate::files::FileService::upload_timeout_ms)
    }

    /// Configure the attached file service's per-request Directory scan quota.
    /// Call before admitting clients, with exclusive model access.
    /// # Errors
    /// Invalid if no file service is attached; Resource if the quota is not greater
    /// than the directory page size or exceeds 1048576. Failure preserves the quota.
    pub fn set_file_directory_scan_entries(
        &mut self,
        maximum: usize,
    ) -> Result<(), crate::files::FileFailure> {
        self.files
            .as_mut()
            .ok_or(crate::files::FileFailure::Invalid)?
            .set_directory_scan_entries(maximum)
    }

    /// Attached file service's Directory scan quota, or None without a service.
    pub fn file_directory_scan_entries(&self) -> Option<usize> {
        self.files
            .as_ref()
            .map(crate::files::FileService::directory_scan_entries)
    }

    /// Selects experimental branch execution explicitly; defaults to Disabled.
    ///
    /// Applies to explicit/named-list Read/Write and hosted report projections.
    /// Branch report projections require DataRef to remain disabled. This local
    /// contract does not establish normative MMS result semantics. A disable request
    /// is ignored while a report/log has retained branch selections; use
    /// [`Self::try_set_branch_access_policy`] to observe this admission failure.
    pub fn set_branch_access_policy(&mut self, policy: BranchAccessPolicy) {
        let _ = self.try_set_branch_access_policy(policy);
    }

    /// Change the branch policy without invalidating retained report/log snapshots.
    ///
    /// # Errors
    /// Disabling a policy used by retained report/log bindings returns AccessDenied
    /// and preserves the current policy, snapshots and event state.
    pub fn try_set_branch_access_policy(
        &mut self,
        policy: BranchAccessPolicy,
    ) -> Result<(), FixedModelError> {
        if policy == BranchAccessPolicy::Disabled && self.branch_access != policy {
            let has_branches = |set: &crate::data_set::DataSet| {
                set.members_with_access()
                    .any(|(_, access)| matches!(access, Some(AlternateAccess::Branches(_))))
            };
            if self
                .reports
                .iter()
                .any(|report| has_branches(report.bound_data_set()))
                || self
                    .logs
                    .iter()
                    .any(|log| log.set.as_ref().is_some_and(has_branches))
            {
                return Err(FixedModelError::AccessDenied);
            }
        }
        self.branch_access = policy;
        Ok(())
    }

    /// Exposes the bounded registry for loading static SCL-declared data sets.
    pub fn data_sets_mut(&mut self) -> &mut DataSetRegistry {
        &mut self.data_sets
    }

    /// Release association-owned sets, reports, settings, controls and file state.
    /// A pending ObtainFile and a scheduled control cancelled by disconnect policy receive
    /// one interrupted completion record each. Tracking failure never blocks cleanup.
    pub fn disconnect(&mut self, association: AssociationId) {
        if self.tracking.is_some()
            && let Some(destination) = self
                .files
                .as_ref()
                .and_then(|files| files.pending_upload_destination(association))
                .map(ToOwned::to_owned)
        {
            self.track_file_completion(association, &destination, None);
        }
        if let Some(files) = &mut self.files {
            files.disconnect(association);
        }
        self.data_sets.disconnect(association);
        self.report_peers.remove(&association);
        for report in &mut self.reports {
            report.disconnect(association, self.now);
        }
        self.disconnect_controls(association);
        for setting in &mut self.settings {
            setting.disconnect(association);
        }
    }

    /// Dispatches one complete Confirmed-RequestPDU into a complete response PDU.
    ///
    /// Supported services are Identify, GetNameList, Read, typed Write, and bounded named-variable
    /// list management. Write applies each valid item and reports ordered per-item access errors.
    ///
    /// # Errors
    ///
    /// Returns malformed PDU, unsupported service, or response encoding failures.
    pub fn dispatch(&mut self, request: &[u8]) -> Result<Vec<u8>, FixedModelError> {
        self.dispatch_association(request, AssociationId(0))
    }

    /// Dispatches for an explicit association, isolating dynamic data sets by owner.
    ///
    /// Use this entry point for every multi-client server.
    ///
    /// # Errors
    ///
    /// Returns malformed/unsupported service, registry, resource, or response-codec failures.
    fn dispatch_association_inner(
        &mut self,
        request: &[u8],
        association: AssociationId,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let pdu = decode_confirmed_request(request).map_err(FixedModelError::Confirmed)?;
        match pdu.service.tag_number {
            0 => self.status_response(request, association, maximum_response_bytes),
            2 => self.identify(request, maximum_response_bytes),
            1 => self.names(request, association, maximum_response_bytes),
            4 => self.read(request, association, maximum_response_bytes),
            5 => self.write_with_response_limit::<crate::authorization::DenyAll>(
                request,
                association,
                None,
                maximum_response_bytes,
            ),
            6 => self.variable_attributes(
                request,
                None::<(AuthorizationSubject<'_>, &crate::authorization::DenyAll)>,
                maximum_response_bytes,
            ),
            11 => {
                self.define_data_set_permitted(request, association, maximum_response_bytes, |_| {
                    true
                })
            }
            12 => self.data_set_attributes_inner::<crate::authorization::DenyAll>(
                request,
                association,
                None,
                maximum_response_bytes,
            ),
            13 => self.delete_data_sets_permitted(
                request,
                association,
                maximum_response_bytes,
                |_| true,
            ),
            65 => self.read_journal(request, maximum_response_bytes, |_, _| true),
            46 if self.files.is_none() => file_rejection::disabled(request),
            72..=77 => match self.files.as_mut() {
                Some(files) => files
                    .dispatch_for_audit(request, association, |_, _| true, maximum_response_bytes)
                    .map_err(FixedModelError::File),
                None => file_rejection::disabled(request),
            },
            tag => Err(FixedModelError::UnsupportedService(tag)),
        }
    }

    /// Dispatches one confirmed request through an explicit authorization policy.
    ///
    /// Identify and discovery are authorized as reads of stable synthetic MMS references. Named
    /// Read and Write requests are authorized independently per variable; denied writes do not
    /// modify stored values.
    ///
    /// # Errors
    ///
    /// Returns malformed PDU, unsupported service, or response encoding failures. Item-level
    /// Read/Write denials are encoded as MMS access results; GetNameList denial is a
    /// correlated MMS access service error. Denied Identify and named-list management/metadata
    /// return correlated object-access-denied errors after service-body validation.
    fn dispatch_authorized_inner<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        request: &[u8],
        subject: AuthorizationSubject<'_>,
        policy: &P,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let pdu = decode_confirmed_request(request).map_err(FixedModelError::Confirmed)?;
        match pdu.service.tag_number {
            0 | 2 => self.status_or_identity_authorized(
                request,
                pdu.service.tag_number,
                subject,
                policy,
                maximum_response_bytes,
            ),
            1 if is_authorized_reference(
                policy,
                subject,
                AuthorizedService::Read,
                "$MMS/GetNameList",
            ) =>
            {
                self.names_permitted(
                    request,
                    subject.association,
                    maximum_response_bytes,
                    |service, name| {
                        if service == AuthorizedService::LogRead {
                            object_reference(name).is_some_and(|reference| {
                                is_authorized_reference(policy, subject, service, &reference)
                            })
                        } else {
                            is_authorized_name(policy, subject, service, name)
                        }
                    },
                )
            }
            65 => self.read_journal(request, maximum_response_bytes, |service, name| {
                is_authorized_reference(policy, subject, service, name)
            }),
            46 if self.files.is_none() => file_rejection::disabled(request),
            72..=77 => match self.files.as_mut() {
                Some(files) => files
                    .dispatch_for_audit(
                        request,
                        subject.association,
                        |service, name| is_authorized_reference(policy, subject, service, name),
                        maximum_response_bytes,
                    )
                    .map_err(FixedModelError::File),
                None => file_rejection::disabled(request),
            },
            4 => self.read_authorized(request, subject, policy, maximum_response_bytes),
            5 => self.write_with_response_limit(
                request,
                subject.association,
                Some((subject, policy)),
                maximum_response_bytes,
            ),
            6 => self.variable_attributes(request, Some((subject, policy)), maximum_response_bytes),
            11 | 13 => self.dispatch_data_set_management(
                request,
                subject,
                policy,
                maximum_response_bytes,
                pdu.service.tag_number == 11,
            ),
            12 => self.data_set_attributes_inner(
                request,
                subject.association,
                Some((subject, policy)),
                maximum_response_bytes,
            ),
            1 => {
                let (id, _) =
                    decode_get_name_list_request(request).map_err(FixedModelError::Service)?;
                Ok(type_attributes::error(id, 7, 3))
            }
            tag => Err(FixedModelError::UnsupportedService(tag)),
        }
    }

    fn dispatch_data_set_management<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        request: &[u8],
        subject: AuthorizationSubject<'_>,
        policy: &P,
        maximum_response_bytes: usize,
        define: bool,
    ) -> Result<Vec<u8>, FixedModelError> {
        let permit = |reference: &str| {
            is_authorized_reference(policy, subject, AuthorizedService::DataSetManage, reference)
        };
        if !permit("$MMS/DataSet") {
            return Err(FixedModelError::AccessDenied);
        }
        if define {
            self.define_data_set_permitted(
                request,
                subject.association,
                maximum_response_bytes,
                permit,
            )
        } else {
            self.delete_data_sets_permitted(
                request,
                subject.association,
                maximum_response_bytes,
                permit,
            )
        }
    }

    fn identify(
        &self,
        request: &[u8],
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let invoke_id = decode_identify_request(request).map_err(FixedModelError::Confirmed)?;
        let mut response = Vec::new();
        encode_bounded_identify_response(
            invoke_id,
            IdentifyResponse {
                vendor_name: &self.vendor,
                model_name: &self.model,
                revision: &self.revision,
            },
            maximum_response_bytes,
            &mut response,
        )
        .map_err(FixedModelError::Confirmed)?;
        Ok(response)
    }

    fn define_data_set_permitted(
        &mut self,
        request: &[u8],
        association: AssociationId,
        maximum_response_bytes: usize,
        permit: impl Fn(&str) -> bool,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (invoke_id, definition) =
            decode_define_named_variable_list_request_with_access(request)
                .map_err(FixedModelError::VariableAccess)?;
        let reference =
            object_reference(definition.name).ok_or(FixedModelError::InvalidIdentifier)?;
        if !permit(&reference) {
            return Ok(type_attributes::error(invoke_id, 7, 3));
        }
        let members = definition
            .variables
            .iter()
            .map(|variable| {
                let reference =
                    object_reference(variable.name).ok_or(FixedModelError::InvalidIdentifier)?;
                DataSetMember::new(reference, variable.alternate_access.as_ref())
                    .map_err(FixedModelError::DataSet)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut response = Vec::new();
        encode_define_named_variable_list_response(invoke_id, &mut response);
        if response.len() > maximum_response_bytes {
            return Err(FixedModelError::ResourceLimit(
                "data-set define response bytes",
            ));
        }
        self.data_sets
            .define_dynamic_with_access(association, reference, members)
            .map_err(FixedModelError::DataSet)?;
        Ok(response)
    }

    fn data_set_attributes_inner<P: AuthorizationPolicy + ?Sized>(
        &self,
        request: &[u8],
        association: AssociationId,
        authorization: Option<(AuthorizationSubject<'_>, &P)>,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (invoke_id, name) = decode_get_named_variable_list_attributes_request(request)
            .map_err(FixedModelError::VariableAccess)?;
        // Preserve the service outcome for tracking before the outer PDU limit is applied.
        let negative = |value| Ok(type_attributes::error(invoke_id, 7, value));
        if authorization.is_some_and(|(subject, policy)| {
            !is_authorized_reference(policy, subject, AuthorizedService::Read, "$MMS/DataSet")
                || !is_authorized_name(policy, subject, AuthorizedService::Read, name)
        }) {
            return negative(3);
        }
        let reference = object_reference(name).ok_or(FixedModelError::InvalidIdentifier)?;
        let Some(data_set) = self.data_sets.resolve(association, &reference) else {
            return negative(2);
        };
        if let Some((subject, policy)) = authorization {
            for (member, alternate_access) in data_set.members_with_access() {
                let name = object_name_from_reference(member)?;
                let specification = VariableSpecification {
                    name,
                    alternate_access,
                };
                if !is_authorized_name(policy, subject, AuthorizedService::Read, name)
                    || !self.sources_read_permitted(&specification, subject, policy)
                {
                    return negative(3);
                }
            }
        }
        let variables = data_set
            .members_with_access()
            .map(|(member, alternate_access)| {
                object_name_from_reference(member).map(|name| VariableSpecification {
                    name,
                    alternate_access,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut response = Vec::new();
        encode_bounded_named_variable_list_attributes_response(
            invoke_id,
            &NamedVariableListAttributesWithAccess {
                deletable: matches!(
                    data_set.scope,
                    crate::data_set::DataSetScope::AssociationSpecific(owner)
                        if owner == association
                ),
                variables,
            },
            maximum_response_bytes,
            &mut response,
        )
        .map_err(FixedModelError::VariableAccess)?;
        Ok(response)
    }

    fn delete_data_sets_permitted(
        &mut self,
        request: &[u8],
        association: AssociationId,
        maximum_response_bytes: usize,
        permit: impl Fn(&str) -> bool,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (invoke_id, request) = decode_delete_named_variable_list_request(request)
            .map_err(FixedModelError::VariableAccess)?;
        // Explicit denials precede existence/ownership lookup, even for absent names.
        let mut explicit = alloc::collections::BTreeSet::new();
        for name in &request.names {
            let reference = object_reference(*name).ok_or(FixedModelError::InvalidIdentifier)?;
            if !explicit.contains(&reference) && !permit(&reference) {
                return Ok(type_attributes::error(invoke_id, 7, 3));
            }
            explicit.insert(reference);
        }
        let matches = if request.scope == DeleteScope::Specific {
            explicit
                .into_iter()
                .filter(|reference| self.data_sets.has_dynamic(association, reference))
                .collect::<Vec<_>>()
        } else {
            let domain = request
                .domain
                .and_then(|domain| core::str::from_utf8(domain).ok());
            let selected = |reference: &str| match request.scope {
                DeleteScope::Association => reference.starts_with("$AA/"),
                DeleteScope::Domain => reference
                    .split_once('/')
                    .is_some_and(|(prefix, _)| Some(prefix) == domain),
                DeleteScope::Vmd => reference.starts_with("$VMD/"),
                DeleteScope::Specific => unreachable!(),
            };
            let mut matches = Vec::new();
            for set in self
                .data_sets
                .owned_dynamic(association)
                .filter(|set| selected(&set.reference))
            {
                if !explicit.contains(&set.reference) && !permit(&set.reference) {
                    return Ok(type_attributes::error(invoke_id, 7, 3));
                }
                matches.push(set.reference.clone());
            }
            matches
        };
        let count = u32::try_from(matches.len())
            .map_err(|_| FixedModelError::ResourceLimit("data-set delete result"))?;
        let mut response = Vec::new();
        encode_delete_named_variable_list_response(
            invoke_id,
            DeleteNamedVariableListResponse {
                number_matched: count,
                number_deleted: count,
            },
            &mut response,
        );
        if response.len() > maximum_response_bytes {
            return Err(FixedModelError::ResourceLimit(
                "data-set delete response bytes",
            ));
        }
        for reference in &matches {
            self.data_sets
                .delete_dynamic(association, reference)
                .map_err(FixedModelError::DataSet)?;
        }
        self.track_deleted_data_sets(association, &matches);
        Ok(response)
    }

    fn resolve_access<'a>(
        &'a self,
        access: &'a VariableAccess<'a>,
        association: AssociationId,
    ) -> Result<Vec<VariableSpecification<'a>>, FixedModelError> {
        if let Some(specifications) = variable_specifications(access) {
            return Ok(specifications);
        }
        let VariableAccess::VariableListName(name) = access else {
            unreachable!("all explicit variable access alternatives handled")
        };
        let reference = object_reference(*name).ok_or(FixedModelError::InvalidIdentifier)?;
        let data_set = self
            .data_sets
            .resolve(association, &reference)
            .ok_or(FixedModelError::DataSet(DataSetError::NotFound(reference)))?;
        data_set
            .members_with_access()
            .map(|(member, alternate_access)| {
                object_name_from_reference(member).map(|name| VariableSpecification {
                    name,
                    alternate_access,
                })
            })
            .collect()
    }

    fn read(
        &mut self,
        request: &[u8],
        association: AssociationId,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (invoke_id, request) =
            decode_read_request(request).map_err(FixedModelError::VariableAccess)?;
        let selections = self
            .control_read_requests(self.resolve_access(&request.variables, association)?.iter());
        self.with_control_reads(association, selections, |model| {
            let specifications = model.resolve_access(&request.variables, association)?;
            let results = specifications
                .iter()
                .map(|specification| model.read_specification_for(specification, association))
                .collect();
            let mut response = Vec::new();
            encode_bounded_read_response(
                invoke_id,
                &ReadResponse { results },
                maximum_response_bytes,
                &mut response,
            )
            .map_err(FixedModelError::VariableAccess)?;
            Ok(response)
        })
    }

    fn read_authorized<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        bytes: &[u8],
        subject: AuthorizationSubject<'_>,
        policy: &P,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (invoke_id, request) =
            decode_read_request(bytes).map_err(FixedModelError::VariableAccess)?;
        if let VariableAccess::VariableListName(name) = &request.variables
            && !named_access_permitted(policy, subject, AuthorizedService::Read, *name)?
        {
            return Ok(type_attributes::error(invoke_id, 7, 3));
        }
        let specifications = self.resolve_access(&request.variables, subject.association)?;
        let permitted: Vec<_> = specifications
            .iter()
            .map(|spec| is_authorized_name(policy, subject, AuthorizedService::Read, spec.name))
            .collect();
        let selections = self.control_read_requests(
            specifications
                .iter()
                .zip(&permitted)
                .filter(|(_, allowed)| **allowed)
                .map(|(spec, _)| spec),
        );
        self.with_control_reads(subject.association, selections, |model| {
            let specifications = model.resolve_access(&request.variables, subject.association)?;
            let results = specifications
                .iter()
                .zip(permitted)
                .map(|(specification, allowed)| {
                    if allowed {
                        model.read_specification_authorized(specification, subject, policy)
                    } else {
                        AccessResult::Failure(OBJECT_ACCESS_DENIED)
                    }
                })
                .collect();
            let mut response = Vec::new();
            encode_bounded_read_response(
                invoke_id,
                &ReadResponse { results },
                maximum_response_bytes,
                &mut response,
            )
            .map_err(FixedModelError::VariableAccess)?;
            Ok(response)
        })
    }

    fn read_specification_authorized<'a, P: AuthorizationPolicy + ?Sized>(
        &'a self,
        specification: &VariableSpecification<'_>,
        subject: AuthorizationSubject<'_>,
        policy: &P,
    ) -> AccessResult<'a> {
        // Preserve the existing unsupported-branch and virtual-report precedence.
        if self.branch_access == BranchAccessPolicy::Disabled
            && matches!(
                specification.alternate_access,
                Some(AlternateAccess::Branches(_))
            )
        {
            return AccessResult::Failure(OBJECT_NON_EXISTENT);
        }
        if let Some(value) = self.read_report_guarded(
            specification,
            Some(&|name| is_authorized_name(policy, subject, AuthorizedService::Read, name)),
        ) {
            return value;
        }
        self.read_aggregate_guarded(specification, subject.association, &|index| {
            self.source_read_permitted(index, subject, policy)
        })
        .unwrap_or_else(|| self.read_specification_for(specification, subject.association))
    }

    fn source_read_permitted<P: AuthorizationPolicy + ?Sized>(
        &self,
        index: usize,
        subject: AuthorizationSubject<'_>,
        policy: &P,
    ) -> bool {
        let variable = &self.variables[index];
        is_authorized_name(
            policy,
            subject,
            AuthorizedService::Read,
            ObjectName::DomainSpecific {
                domain_id: &variable.domain,
                item_id: &variable.item,
            },
        )
    }
    // Metadata and data share the same source-declaration permission rules; no value
    // snapshot is needed to authorize a type or named-list description.
    fn sources_read_permitted<P: AuthorizationPolicy + ?Sized>(
        &self,
        specification: &VariableSpecification<'_>,
        subject: AuthorizationSubject<'_>,
        policy: &P,
    ) -> bool {
        if let Some(report) = self
            .reports
            .iter()
            .find(|r| r.is_aggregate(specification.name))
        {
            return report.selection_permitted(specification.alternate_access.as_ref(), &|name| {
                is_authorized_name(policy, subject, AuthorizedService::Read, name)
            });
        }
        self.aggregate_sources_permitted(specification, &|index| {
            self.source_read_permitted(index, subject, policy)
        })
        .unwrap_or(true)
    }

    /// Set caller-owned monotonic milliseconds before trusted local updates or direct dispatch.
    pub fn set_time(&mut self, now: u64) {
        self.now = self.now.max(now);
        for report in &mut self.reports {
            report.expire_reservation(self.now);
        }
        for setting in &mut self.settings {
            setting.expire_edit(self.now);
        }
    }
    /// Supply application UTC and quality for timestamped server state; no wall clock is inferred.
    pub fn set_utc_time(&mut self, time: [u8; 8]) {
        self.utc_time = time;
    }
    /// Last caller-owned monotonic scheduling timestamp.
    pub fn current_time(&self) -> u64 {
        self.now
    }

    /// Read live model data from trusted local application code without encoding MMS.
    /// Remote requests must continue through dispatch_authorized.
    pub fn read_local(&self, selection: &VariableSpecification<'_>) -> AccessResult<'_> {
        self.read_specification(selection)
    }

    fn control_or_setting_owns(&self, index: usize) -> bool {
        self.controls
            .iter()
            .any(|control| control.binds_variable(index))
            || self
                .settings
                .iter()
                .any(|setting| setting.binds_variable(index))
    }

    /// Update a selected value from trusted application code. Validates declared type,
    /// component schema and encoded limits before committing; failed writes retain old data.
    /// Fields owned by an attached control or setting group require that service's API.
    /// # Errors
    /// Invalid data, report/log admission or missing UTC for a triggered enabled log.
    /// Process values and event state are restored on failure; access/type failures are
    /// WriteResult values.
    pub fn update_local(
        &mut self,
        selection: &VariableSpecification<'_>,
        value: &Data<'_>,
    ) -> Result<WriteResult, FixedModelError> {
        if let Some(result) = self.write_aggregate(selection, value, false, &|_| true) {
            return result;
        }
        let position = self.position(selection.name);
        if position.is_some_and(|index| self.control_or_setting_owns(index)) {
            return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
        }
        let previous = position.map(|index| (index, self.variables[index].encoded_value.clone()));
        let result = self.write_specification(selection, value)?;
        if result == WriteResult::Success
            && let Err(error) = self.record_process_events(core::slice::from_ref(selection))
        {
            if let Some((index, bytes)) = previous {
                self.variables[index].encoded_value = bytes;
            }
            return Err(error);
        }
        Ok(result)
    }

    fn read_specification<'a>(
        &'a self,
        specification: &VariableSpecification<'_>,
    ) -> AccessResult<'a> {
        self.read_specification_for(specification, AssociationId(0))
    }
    fn read_specification_for<'a>(
        &'a self,
        specification: &VariableSpecification<'_>,
        owner: AssociationId,
    ) -> AccessResult<'a> {
        if let Some(value) = self.read_setting(specification, owner) {
            return value;
        }
        if self.branch_access == BranchAccessPolicy::Disabled
            && matches!(
                specification.alternate_access,
                Some(AlternateAccess::Branches(_))
            )
        {
            return AccessResult::Failure(OBJECT_NON_EXISTENT);
        }
        if let Some(value) = self.read_report(specification) {
            return value;
        }
        if let Some(value) = self.read_aggregate(specification, owner) {
            return value;
        }
        if let Some(value) = self.read_sbo_for(specification, owner) {
            return value;
        }
        self.position(specification.name)
            .and_then(|index| {
                decode_data(self.effective_value(index))
                    .ok()
                    .and_then(|value| {
                        select_data(
                            value,
                            specification.alternate_access.as_ref(),
                            &self.component_schemas[index],
                        )
                    })
            })
            .map_or(
                AccessResult::Failure(OBJECT_NON_EXISTENT),
                AccessResult::Success,
            )
    }

    fn write_with_response_limit<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        request: &[u8],
        association: AssociationId,
        authorization: Option<(AuthorizationSubject<'_>, &P)>,
        maximum_response_bytes: usize,
    ) -> Result<Vec<u8>, FixedModelError> {
        let (invoke_id, request) =
            decode_write_request(request).map_err(FixedModelError::VariableAccess)?;
        if let (VariableAccess::VariableListName(name), Some((subject, policy))) =
            (&request.variables, authorization)
            && !named_access_permitted(policy, subject, AuthorizedService::Write, *name)?
        {
            return Ok(type_attributes::error(invoke_id, 7, 3));
        }
        let mut response = Vec::new();
        if maximum_response_bytes != usize::MAX {
            // Fixed-model writes return success or a one-octet data-access error.
            // Reserve the larger result for every value before any handler can mutate.
            let required = measure_repeated_write_response(
                invoke_id,
                WriteResult::Failure(OBJECT_ACCESS_DENIED),
                request.values.len(),
                openiec61850_mms::variable_access::VariableAccessLimits::default(),
            )
            .map_err(FixedModelError::VariableAccess)?;
            if required > maximum_response_bytes {
                return Err(FixedModelError::ResourceLimit("write response bytes"));
            }
        }
        let results = self.write_access(
            &request.variables,
            association,
            &request.values,
            authorization,
        )?;
        encode_write_response(invoke_id, &results, &mut response);
        Ok(response)
    }

    fn write_access<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        access: &VariableAccess<'_>,
        association: AssociationId,
        values: &[Data<'_>],
        authorization: Option<(AuthorizationSubject<'_>, &P)>,
    ) -> Result<Vec<WriteResult>, FixedModelError> {
        if let Some(specifications) = variable_specifications(access) {
            return specifications
                .iter()
                .zip(values)
                .map(|(specification, value)| {
                    if authorization.is_none_or(|(subject, policy)| {
                        is_authorized_name(
                            policy,
                            subject,
                            AuthorizedService::Write,
                            specification.name,
                        )
                    }) {
                        self.write_remote_guarded(specification, value, association, authorization)
                    } else {
                        Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED))
                    }
                })
                .collect();
        }
        let VariableAccess::VariableListName(name) = access else {
            unreachable!("all explicit variable access alternatives handled")
        };
        let reference = object_reference(*name).ok_or(FixedModelError::InvalidIdentifier)?;
        let data_set = self
            .data_sets
            .resolve(association, &reference)
            .ok_or(FixedModelError::DataSet(DataSetError::NotFound(reference)))?
            .clone();
        if data_set.members.len() != values.len() {
            return Err(FixedModelError::VariableAccess(
                VariableAccessError::WriteCountMismatch {
                    variables: data_set.members.len(),
                    values: values.len(),
                },
            ));
        }
        data_set
            .members_with_access()
            .zip(values)
            .map(|((member, alternate_access), value)| {
                let name = object_name_from_reference(member)?;
                let specification = VariableSpecification {
                    name,
                    alternate_access,
                };
                if authorization.is_none_or(|(subject, policy)| {
                    is_authorized_name(policy, subject, AuthorizedService::Write, name)
                }) {
                    self.write_remote_guarded(&specification, value, association, authorization)
                } else {
                    Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED))
                }
            })
            .collect()
    }

    fn write_specification(
        &mut self,
        specification: &VariableSpecification<'_>,
        value: &Data<'_>,
    ) -> Result<WriteResult, FixedModelError> {
        if self.branch_access == BranchAccessPolicy::Disabled
            && matches!(
                specification.alternate_access,
                Some(AlternateAccess::Branches(_))
            )
        {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        }
        let Some(index) = self.position(specification.name) else {
            return Ok(WriteResult::Failure(OBJECT_NON_EXISTENT));
        };
        if let Some(refusal) =
            self.log_write_refusal(index, specification.alternate_access.is_some(), value)?
        {
            return Ok(refusal);
        }
        let mut current =
            decode_data(&self.variables[index].encoded_value).map_err(FixedModelError::Data)?;
        if !replace_selected_data(
            &mut current,
            specification.alternate_access.as_ref(),
            &self.component_schemas[index],
            value,
        ) {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        }
        if self.variable_types[index]
            .as_ref()
            .is_some_and(|description| !type_attributes::conforms(description, &current))
        {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        }
        if self.enum_rules[index]
            .as_ref()
            .is_some_and(|rule| !rule.accepts(&current))
        {
            return Ok(WriteResult::Failure(OBJECT_VALUE_INVALID));
        }
        let mut encoded_value = Vec::new();
        encode_data(&current, &mut encoded_value).map_err(FixedModelError::Data)?;
        self.variables[index].encoded_value = encoded_value;
        Ok(WriteResult::Success)
    }

    fn position(&self, name: ObjectName<'_>) -> Option<usize> {
        let ObjectName::DomainSpecific { domain_id, item_id } = name else {
            return None;
        };
        self.variables
            .iter()
            .position(|entry| entry.domain == domain_id && entry.item == item_id)
    }
}

fn is_authorized_name<P: AuthorizationPolicy + ?Sized>(
    policy: &P,
    subject: AuthorizationSubject<'_>,
    service: AuthorizedService,
    name: ObjectName<'_>,
) -> bool {
    let service = match name {
        ObjectName::DomainSpecific { item_id, .. }
            if item_id
                .split(|b| *b == b'$')
                .nth(1)
                .is_some_and(|fc| fc == b"RP" || fc == b"BR") =>
        {
            AuthorizedService::Report
        }
        ObjectName::DomainSpecific { item_id, .. }
            if matches!(
                item_id.split(|b| *b == b'$').nth(1),
                Some(b"CO" | b"GO" | b"MS" | b"US")
            ) =>
        {
            AuthorizedService::Control
        }
        ObjectName::DomainSpecific { item_id, .. }
            if item_id.split(|b| *b == b'$').nth(1) == Some(&b"SE"[..])
                || item_id.windows(6).any(|part| part == b"$SGCB$") =>
        {
            AuthorizedService::SettingGroup
        }
        _ => service,
    };
    object_reference(name)
        .is_some_and(|reference| is_authorized_reference(policy, subject, service, &reference))
}

pub(crate) fn is_authorized_reference<P: AuthorizationPolicy + ?Sized>(
    policy: &P,
    subject: AuthorizationSubject<'_>,
    service: AuthorizedService,
    object_reference: &str,
) -> bool {
    matches!(
        policy.authorize(AuthorizationRequest {
            subject,
            service,
            object_reference,
        }),
        AuthorizationDecision::Permit
    )
}

fn named_access_permitted<P: AuthorizationPolicy + ?Sized>(
    policy: &P,
    subject: AuthorizationSubject<'_>,
    service: AuthorizedService,
    name: ObjectName<'_>,
) -> Result<bool, FixedModelError> {
    let reference = object_reference(name).ok_or(FixedModelError::InvalidIdentifier)?;
    Ok(is_authorized_reference(
        policy, subject, service, &reference,
    ))
}

fn object_reference(name: ObjectName<'_>) -> Option<String> {
    let utf8 = |value| core::str::from_utf8(value).ok();
    match name {
        ObjectName::DomainSpecific { domain_id, item_id } => {
            Some(format!("{}/{}", utf8(domain_id)?, utf8(item_id)?))
        }
        ObjectName::VmdSpecific(identifier) => Some(format!("$VMD/{}", utf8(identifier)?)),
        ObjectName::AssociationSpecific(identifier) => Some(format!("$AA/{}", utf8(identifier)?)),
    }
}

fn object_name_from_reference(reference: &str) -> Result<ObjectName<'_>, FixedModelError> {
    if let Some(identifier) = reference.strip_prefix("$AA/") {
        return Ok(ObjectName::AssociationSpecific(identifier.as_bytes()));
    }
    if let Some(identifier) = reference.strip_prefix("$VMD/") {
        return Ok(ObjectName::VmdSpecific(identifier.as_bytes()));
    }
    let (domain_id, item_id) = reference
        .split_once('/')
        .ok_or(FixedModelError::InvalidIdentifier)?;
    if domain_id.is_empty() || item_id.is_empty() {
        return Err(FixedModelError::InvalidIdentifier);
    }
    Ok(ObjectName::DomainSpecific {
        domain_id: domain_id.as_bytes(),
        item_id: item_id.as_bytes(),
    })
}

fn variable_specifications<'a>(
    access: &'a VariableAccess<'a>,
) -> Option<Vec<VariableSpecification<'a>>> {
    match access {
        VariableAccess::ListOfVariables(names) => Some(
            names
                .iter()
                .map(|name| VariableSpecification {
                    name: *name,
                    alternate_access: None,
                })
                .collect(),
        ),
        VariableAccess::ListOfVariableSpecifications(specifications) => {
            Some(specifications.clone())
        }
        VariableAccess::VariableListName(_) => None,
    }
}

fn select_data<'a>(
    value: Data<'a>,
    access: Option<&AlternateAccess<'_>>,
    component_schema: &[ComponentSchema],
) -> Option<Data<'a>> {
    match access {
        None => Some(value),
        Some(AlternateAccess::Component(component)) => {
            let Data::Structure(values) = value else {
                return None;
            };
            let index = component_schema
                .iter()
                .position(|entry| entry.name == *component)?;
            values.get(index).cloned()
        }
        Some(AlternateAccess::Index(index)) => {
            let Data::Array(values) = value else {
                return None;
            };
            values.get(usize::try_from(*index).ok()?).cloned()
        }
        Some(AlternateAccess::IndexRange {
            low_index,
            number_of_elements,
        }) => {
            let Data::Array(values) = value else {
                return None;
            };
            let start = usize::try_from(*low_index).ok()?;
            let count = usize::try_from(*number_of_elements).ok()?;
            let end = start.checked_add(count)?;
            Some(Data::Array(values.get(start..end)?.to_vec()))
        }
        Some(AlternateAccess::AllElements) => match value {
            Data::Array(_) => Some(value),
            _ => None,
        },
        Some(AlternateAccess::Path(steps)) => select_data_path(value, steps, component_schema),
        Some(AlternateAccess::Branches(branches)) => {
            branch_access::select(&value, branches, component_schema)
        }
    }
}

fn replace_selected_data<'a>(
    current: &mut Data<'a>,
    access: Option<&AlternateAccess<'_>>,
    component_schema: &[ComponentSchema],
    proposed: &Data<'a>,
) -> bool {
    match access {
        None => {
            if !same_data_shape(current, proposed) {
                return false;
            }
            *current = proposed.clone();
            true
        }
        Some(AlternateAccess::Component(component)) => {
            let Data::Structure(values) = current else {
                return false;
            };
            let Some(value) = component_schema
                .iter()
                .position(|entry| entry.name == *component)
                .and_then(|index| values.get_mut(index))
            else {
                return false;
            };
            if !same_data_shape(value, proposed) {
                return false;
            }
            *value = proposed.clone();
            true
        }
        Some(AlternateAccess::Index(index)) => {
            let Data::Array(values) = current else {
                return false;
            };
            let Some(value) = usize::try_from(*index)
                .ok()
                .and_then(|index| values.get_mut(index))
            else {
                return false;
            };
            if !same_data_shape(value, proposed) {
                return false;
            }
            *value = proposed.clone();
            true
        }
        Some(AlternateAccess::IndexRange {
            low_index,
            number_of_elements,
        }) => {
            let (Data::Array(values), Data::Array(proposed)) = (current, proposed) else {
                return false;
            };
            let Some(start) = usize::try_from(*low_index).ok() else {
                return false;
            };
            let Some(count) = usize::try_from(*number_of_elements).ok() else {
                return false;
            };
            let Some(end) = start.checked_add(count) else {
                return false;
            };
            let Some(selected) = values.get_mut(start..end) else {
                return false;
            };
            if selected.len() != proposed.len()
                || !selected
                    .iter()
                    .zip(proposed)
                    .all(|(current, proposed)| same_data_shape(current, proposed))
            {
                return false;
            }
            selected.clone_from_slice(proposed);
            true
        }
        Some(AlternateAccess::AllElements) => {
            if !matches!(current, Data::Array(_)) || !same_data_shape(current, proposed) {
                return false;
            }
            *current = proposed.clone();
            true
        }
        Some(AlternateAccess::Path(steps)) => {
            let mut candidate = current.clone();
            if !replace_data_path(&mut candidate, steps, component_schema, proposed) {
                return false;
            }
            *current = candidate;
            true
        }
        Some(AlternateAccess::Branches(branches)) => {
            branch_access::replace(current, branches, component_schema, proposed)
        }
    }
}

fn select_data_path<'a>(
    value: Data<'a>,
    steps: &[AlternateAccessStep<'_>],
    schema: &[ComponentSchema],
) -> Option<Data<'a>> {
    let Some((step, remainder)) = steps.split_first() else {
        return Some(value);
    };
    match step {
        AlternateAccessStep::Component(component) => {
            let Data::Structure(values) = value else {
                return None;
            };
            let index = schema.iter().position(|entry| entry.name == *component)?;
            select_data_path(
                values.get(index)?.clone(),
                remainder,
                &schema[index].children,
            )
        }
        AlternateAccessStep::Index(index) => {
            let Data::Array(values) = value else {
                return None;
            };
            select_data_path(
                values.get(usize::try_from(*index).ok()?)?.clone(),
                remainder,
                schema,
            )
        }
        AlternateAccessStep::IndexRange {
            low_index,
            number_of_elements,
        } => {
            let Data::Array(values) = value else {
                return None;
            };
            let start = usize::try_from(*low_index).ok()?;
            let end = start.checked_add(usize::try_from(*number_of_elements).ok()?)?;
            values
                .get(start..end)?
                .iter()
                .cloned()
                .map(|value| select_data_path(value, remainder, schema))
                .collect::<Option<Vec<_>>>()
                .map(Data::Array)
        }
        AlternateAccessStep::AllElements => {
            let Data::Array(values) = value else {
                return None;
            };
            values
                .into_iter()
                .map(|value| select_data_path(value, remainder, schema))
                .collect::<Option<Vec<_>>>()
                .map(Data::Array)
        }
    }
}

fn replace_data_path<'a>(
    current: &mut Data<'a>,
    steps: &[AlternateAccessStep<'_>],
    schema: &[ComponentSchema],
    proposed: &Data<'a>,
) -> bool {
    let Some((step, remainder)) = steps.split_first() else {
        return false;
    };
    if remainder.is_empty() {
        let access = match step {
            AlternateAccessStep::Component(value) => AlternateAccess::Component(value),
            AlternateAccessStep::Index(value) => AlternateAccess::Index(*value),
            AlternateAccessStep::IndexRange {
                low_index,
                number_of_elements,
            } => AlternateAccess::IndexRange {
                low_index: *low_index,
                number_of_elements: *number_of_elements,
            },
            AlternateAccessStep::AllElements => AlternateAccess::AllElements,
        };
        return replace_selected_data(current, Some(&access), schema, proposed);
    }
    match step {
        AlternateAccessStep::Component(component) => {
            let Data::Structure(values) = current else {
                return false;
            };
            let Some(index) = schema.iter().position(|entry| entry.name == *component) else {
                return false;
            };
            replace_data_path(
                &mut values[index],
                remainder,
                &schema[index].children,
                proposed,
            )
        }
        AlternateAccessStep::Index(index) => {
            let Data::Array(values) = current else {
                return false;
            };
            usize::try_from(*index)
                .ok()
                .and_then(|index| values.get_mut(index))
                .is_some_and(|value| replace_data_path(value, remainder, schema, proposed))
        }
        AlternateAccessStep::IndexRange {
            low_index,
            number_of_elements,
        } => {
            let (Data::Array(values), Data::Array(proposed)) = (current, proposed) else {
                return false;
            };
            let Some(start) = usize::try_from(*low_index).ok() else {
                return false;
            };
            let Some(end) = usize::try_from(*number_of_elements)
                .ok()
                .and_then(|count| start.checked_add(count))
            else {
                return false;
            };
            let Some(selected) = values.get_mut(start..end) else {
                return false;
            };
            selected.len() == proposed.len()
                && selected
                    .iter_mut()
                    .zip(proposed)
                    .all(|(value, proposed)| replace_data_path(value, remainder, schema, proposed))
        }
        AlternateAccessStep::AllElements => {
            let (Data::Array(values), Data::Array(proposed)) = (current, proposed) else {
                return false;
            };
            values.len() == proposed.len()
                && values
                    .iter_mut()
                    .zip(proposed)
                    .all(|(value, proposed)| replace_data_path(value, remainder, schema, proposed))
        }
    }
}

fn validate_component_schema(
    data: &Data<'_>,
    schema: &[ComponentSchema],
    identifier_limit: usize,
) -> Result<bool, FixedModelError> {
    if schema.is_empty() {
        return Ok(true);
    }
    if let Data::Array(values) = data {
        for value in values {
            if !validate_component_schema(value, schema, identifier_limit)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    let Data::Structure(values) = data else {
        return Ok(false);
    };
    if values.len() != schema.len() {
        return Ok(false);
    }
    for (position, entry) in schema.iter().enumerate() {
        validate(&entry.name, identifier_limit)?;
        if schema[..position]
            .iter()
            .any(|previous| previous.name == entry.name)
            || !validate_component_schema(&values[position], &entry.children, identifier_limit)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn same_data_shape(current: &Data<'_>, proposed: &Data<'_>) -> bool {
    match (current, proposed) {
        (Data::Array(current), Data::Array(proposed))
        | (Data::Structure(current), Data::Structure(proposed)) => {
            current.len() == proposed.len()
                && current
                    .iter()
                    .zip(proposed)
                    .all(|(current, proposed)| same_data_shape(current, proposed))
        }
        _ => core::mem::discriminant(current) == core::mem::discriminant(proposed),
    }
}

impl ConfirmedPduHandler for FixedMmsModel {
    type Error = FixedModelError;

    fn handle_pdu(&mut self, request: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.dispatch(request)
    }

    fn handle_pdu_with_response_limit(
        &mut self,
        request: &[u8],
        maximum: usize,
    ) -> Result<Vec<u8>, Self::Error> {
        self.dispatch_for_connection::<crate::authorization::DenyAll>(
            request,
            AssociationId(0),
            None,
            maximum,
        )
    }
}

fn validate(value: &[u8], limit: usize) -> Result<(), FixedModelError> {
    if value.is_empty()
        || value.len() > limit
        || !value.iter().all(|octet| (0x20..=0x7e).contains(octet))
    {
        return Err(FixedModelError::InvalidIdentifier);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

mod caller_ied;
pub use caller_ied::{
    CallerIedJournalPlan, CallerIedLogPlan, CallerIedPlan, CallerIedPlanError, CallerIedPlanLimits,
    CallerIedRemainingServices, CallerIedReportPlan, CallerIedSettingPlan,
};
