//! Directory integration retaining existing protected model/list service APIs.
use super::{
    BorrowedMmsRequest, BorrowedServerRequest, CallerMmsAccessPolicy, CallerMmsDataServiceError,
    CallerMmsLocalDataServices, CallerMmsServiceAdapter, CallerMmsServiceHandler,
    CallerNamedListManagementPolicy, ServerServiceLimits,
};
use crate::server::{
    CallerMmsDirectoryLimits, CallerMmsModelDirectoryError, CallerMmsModelDirectoryPolicy,
    CallerMmsModelDirectoryRequest, CallerMmsVariableAttributesError,
    CallerMmsVariableAttributesLimits, CallerMmsVariableAttributesRequest,
    CallerNamedListDirectoryError, CallerNamedListDirectoryLimits, CallerNamedListDirectoryPolicy,
    CallerNamedListDirectoryRequest,
};
mod control;
mod ied;
mod journal;
pub use control::CallerMmsControlDirectoryError;
pub use ied::CallerMmsIedDirectoryError;

/// Directory or existing protected data-service failure; wire mapping remains explicit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsDirectoryDataServiceError {
    /// Existing model/list service failed without broadening its policy.
    Data(CallerMmsDataServiceError),
    /// Protected directory validation/disclosure/budget failure.
    Directory(CallerNamedListDirectoryError),
    /// Protected model-name/domain discovery failed.
    ModelDirectory(CallerMmsModelDirectoryError),
    /// Retained variable-schema disclosure failed.
    VariableAttributes(CallerMmsVariableAttributesError),
}
impl core::fmt::Display for CallerMmsDirectoryDataServiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Data(e) => e.fmt(f),
            Self::Directory(e) => e.fmt(f),
            Self::ModelDirectory(e) => e.fmt(f),
            Self::VariableAttributes(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsDirectoryDataServiceError {}
/// Protected directory and Read/Write/Define/GetAttributes/Delete on one retained runtime.
/// Created by `CallerMmsLocalDataServices::with_directory` or `with_discovery`; no allocation or retained name
/// references are introduced. The original association identity and policy remain bound.
pub struct CallerMmsDirectoryDataServices<H> {
    handler: H,
    limits: ServerServiceLimits,
}
impl<H: CallerMmsServiceHandler> CallerMmsDirectoryDataServices<H> {
    /// Add explicitly public Identify/Status using the same paired discovery quotas.
    /// Association admission remains external; identity/status bypass directory policy callbacks.
    pub fn with_information<'a>(
        self,
        identity: crate::confirmed::IdentifyResponse<'a>,
        status: crate::services::StatusResponse<'a>,
    ) -> crate::server::CallerMmsInformationServices<'a, Self> {
        let limits = self.limits;
        crate::server::CallerMmsInformationServices::new(self, identity, status, limits)
    }
    /// Pair explicit retained-schema traversal limits with request decoding, metadata emission
    /// and response validation. Complete PDU/output budgets remain independently bounded.
    /// Invalid type limits fail through the shared codecs before metadata publication.
    #[must_use]
    pub fn with_type_limits(
        mut self,
        types: crate::variable_access::type_description::TypeLimits,
    ) -> Self {
        self.limits.services.types = types;
        self
    }
    /// Add explicitly mapped correlated error replies with the original paired runtime quotas.
    /// Every declared negative envelope is preflighted before application dispatch. No normative
    /// class/value defaults or disclosure of local errors are inferred.
    /// # Errors
    /// Invalid/empty declared class profile or zero complete-PDU limits.
    pub fn with_error_responses<
        'h,
        'p,
        P: crate::server::CallerMmsErrorResponsePolicy<H::Error>,
    >(
        &'h mut self,
        policy: &'p mut P,
        classes: &'p [crate::error_pdu::ErrorClass],
    ) -> Result<
        crate::server::CallerMmsErrorResponder<'h, 'p, Self, P>,
        crate::server::CallerMmsErrorResponseError<H::Error>,
    > {
        let limits = self.limits;
        crate::server::CallerMmsErrorResponder::new(self, policy, classes, limits)
    }
    /// Add an explicit mixed Confirmed Error/Reject profile using the paired runtime quotas.
    /// # Errors
    /// Empty profile, invalid class/reason or zero complete-PDU limits.
    pub fn with_negative_replies<
        'h,
        'p,
        P: crate::server::CallerMmsErrorResponsePolicy<H::Error>,
    >(
        &'h mut self,
        policy: &'p mut P,
        replies: &'p [crate::server::CallerMmsNegativeReply],
    ) -> Result<
        crate::server::CallerMmsErrorResponder<'h, 'p, Self, P>,
        crate::server::CallerMmsErrorResponseError<H::Error>,
    > {
        let limits = self.limits;
        crate::server::CallerMmsErrorResponder::new_replies(self, policy, replies, limits)
    }
    /// Typed adapter using the paired directory, variable/Data and complete PDU quotas.
    pub fn adapter(&mut self) -> CallerMmsServiceAdapter<'_, Self> {
        let limits = self.limits;
        CallerMmsServiceAdapter::new(self, limits)
    }
}
impl<H: CallerMmsServiceHandler> CallerMmsServiceHandler for CallerMmsDirectoryDataServices<H> {
    type Error = H::Error;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        self.handler.handle_service(request, output)
    }
}
impl<P: CallerMmsAccessPolicy + CallerNamedListManagementPolicy + CallerNamedListDirectoryPolicy>
    CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Add protected named-list directory service using reusable caller index scratch.
    /// Existing non-directory services retain their prior policies and transaction preflight.
    /// The directory cap is bounded by the existing data-service response cap; its page limits
    /// are paired with the adapter. Set the original complete response cap within the connection's
    /// negotiated transmit/storage limit before construction, as for the original runtime.
    /// Dropping this view releases the runtime and scratch; scratch never owns references to lists.
    pub fn with_directory<'a>(
        &'a mut self,
        workspace: &'a mut [usize],
        directory_limits: CallerNamedListDirectoryLimits,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsDirectoryDataServiceError> + 'a,
    > {
        let (directory_limits, limits) = self.directory_profile(directory_limits);
        let handler = move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            if let BorrowedMmsRequest::GetNameList(query) = request.value {
                self.lists
                    .encode_directory_response_authorized_into(
                        CallerNamedListDirectoryRequest {
                            invoke_id: request.invoke_id,
                            query,
                            association: self.association,
                        },
                        directory_limits,
                        self.policy,
                        workspace,
                        output,
                    )
                    .map_err(CallerMmsDirectoryDataServiceError::Directory)
            } else {
                self.handle_service(request, output)
                    .map_err(CallerMmsDirectoryDataServiceError::Data)
            }
        };
        CallerMmsDirectoryDataServices { handler, limits }
    }
    fn directory_profile(
        &self,
        mut directory_limits: CallerNamedListDirectoryLimits,
    ) -> (CallerNamedListDirectoryLimits, ServerServiceLimits) {
        directory_limits.max_response_bytes = directory_limits
            .max_response_bytes
            .min(self.limits.read.max_response_bytes);
        let limits = ServerServiceLimits {
            max_pdu_size: self.limits.read.max_response_bytes,
            services: crate::runner::MmsResponseLimits {
                variables: self.limits.variables,
                journal: self.limits.journal,
                names: directory_limits.page,
                ..Default::default()
            },
            ..Default::default()
        };
        (directory_limits, limits)
    }
}

impl<
    P: CallerMmsAccessPolicy
        + CallerNamedListManagementPolicy
        + CallerNamedListDirectoryPolicy
        + CallerMmsModelDirectoryPolicy,
> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Add variable/domain and retained-list discovery to this same protected runtime.
    /// Discovery permissions are explicit and separate from value/member/management permissions.
    /// One reusable index pool must cover max(model rows,active definitions). Existing APIs and
    /// mutation preflight remain unchanged; the adapter pairs common page and full PDU limits.
    /// Explicit retained variable schemas are available with separate metadata permission.
    /// Only NamedVariable, VMD Domain and NamedVariableList directories are supported; no empty
    /// domains, CDC semantics, authorization identity or remote snapshot version is inferred.
    pub fn with_discovery<'a>(
        &'a mut self,
        workspace: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsDirectoryDataServiceError> + 'a,
    > {
        let (directory_limits, limits) = self.directory_profile(directory_limits);
        let handler = move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            self.dispatch_discovery(request, workspace, directory_limits, output)
                .unwrap_or_else(|| {
                    self.handle_service(request, output)
                        .map_err(CallerMmsDirectoryDataServiceError::Data)
                })
        };
        CallerMmsDirectoryDataServices { handler, limits }
    }
    fn dispatch_discovery(
        &mut self,
        request: BorrowedServerRequest<'_>,
        workspace: &mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        output: &mut [u8],
    ) -> Option<Result<usize, CallerMmsDirectoryDataServiceError>> {
        if let BorrowedMmsRequest::GetNameList(query) = request.value {
            return Some(
                if query.object_class == crate::services::ObjectClass::NamedVariableList {
                    self.lists
                        .encode_directory_response_authorized_into(
                            CallerNamedListDirectoryRequest {
                                invoke_id: request.invoke_id,
                                query,
                                association: self.association,
                            },
                            directory_limits,
                            self.policy,
                            workspace,
                            output,
                        )
                        .map_err(CallerMmsDirectoryDataServiceError::Directory)
                } else {
                    self.model
                        .encode_directory_response_authorized_into(
                            CallerMmsModelDirectoryRequest {
                                invoke_id: request.invoke_id,
                                query,
                                association: self.association,
                            },
                            directory_limits,
                            self.policy,
                            workspace,
                            output,
                        )
                        .map_err(CallerMmsDirectoryDataServiceError::ModelDirectory)
                },
            );
        }
        if let BorrowedMmsRequest::GetVariableAccessAttributes {
            name,
            limits: types,
        } = request.value
        {
            return Some(
                self.model
                    .encode_variable_attributes_authorized_into(
                        CallerMmsVariableAttributesRequest {
                            invoke_id: request.invoke_id,
                            name,
                            association: self.association,
                        },
                        CallerMmsVariableAttributesLimits {
                            types,
                            max_response_bytes: self.limits.read.max_response_bytes,
                        },
                        self.policy,
                        output,
                    )
                    .map_err(CallerMmsDirectoryDataServiceError::VariableAttributes),
            );
        }
        None
    }
}
