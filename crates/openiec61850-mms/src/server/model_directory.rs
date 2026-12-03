//! Explicit model-name/domain discovery, independent of value-access permission.
use super::{
    CallerMmsDirectoryLimits, CallerMmsModel,
    directory_page::{self, DirectoryPage},
};
use crate::{
    services::{GetNameListRequest, ObjectClass, ObjectScope, ServiceError},
    variable_access::ObjectName,
    writer,
};
/// Exact model-directory request with a trusted application association identity.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsModelDirectoryRequest<'a> {
    /// Original confirmed invocation.
    pub invoke_id: u32,
    /// NamedVariable directory or Domain directory in VMD scope.
    pub query: GetNameListRequest<'a>,
    /// Visibility identity; authentication evidence belongs to the policy.
    pub association: u64,
}
/// One registered source row contributing a variable or derived domain identifier.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsModelDirectoryCandidate<'a> {
    /// Original request, including class/scope/marker.
    pub request: CallerMmsModelDirectoryRequest<'a>,
    /// Model row index, or model.len() + additional-name index in the merged API.
    /// No values or value permissions are inferred.
    pub model_index: usize,
    /// Exact registered scoped source name.
    pub variable: ObjectName<'a>,
    /// Proposed identifier: item/name for variables, domain ID for domains.
    pub identifier: &'a [u8],
}
/// Separate explicit discovery permission; defaults deny aggregate and row disclosure.
/// Domain discovery includes a domain if at least one contributing source row is permitted.
/// No read/write permission, association owner or standard CDC metadata is inferred.
pub trait CallerMmsModelDirectoryPolicy {
    /// Permit complete retained schema disclosure after full request/type/response preflight.
    /// Name discovery and value access do not grant this permission.
    fn authorize_variable_attributes(
        &mut self,
        _: super::CallerMmsVariableAttributesAccess<'_>,
    ) -> bool {
        false
    }
    /// Permit directory observation, including an empty result.
    fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
        false
    }
    /// Permit this source row's proposed name/domain contribution; false hides it.
    fn authorize_model_directory_candidate(
        &mut self,
        _: CallerMmsModelDirectoryCandidate<'_>,
    ) -> bool {
        false
    }
}
/// Default-deny model discovery policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallerMmsModelDirectoryDenyAll;
impl CallerMmsModelDirectoryPolicy for CallerMmsModelDirectoryDenyAll {}
/// Local model discovery error; normative wire-error selection remains explicit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsModelDirectoryError {
    /// Request/name/codec/complete response or comparison limit failed.
    Service(ServiceError),
    /// Insufficient reusable index scratch.
    Workspace {
        /// One slot per registered row, including hidden and duplicate-domain rows.
        required: usize,
    },
    /// Directory request permission denied.
    AccessDenied,
    /// Unsupported object class or Domain scope in the local discovery profile.
    UnsupportedQuery,
}
impl core::fmt::Display for CallerMmsModelDirectoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Service(e) => e.fmt(f),
            Self::Workspace { required } => {
                write!(f, "model directory requires {required} index slots")
            }
            Self::AccessDenied => f.write_str("model directory denied"),
            Self::UnsupportedQuery => f.write_str("unsupported model directory class/scope"),
        }
    }
}
impl core::error::Error for CallerMmsModelDirectoryError {}
impl From<ServiceError> for CallerMmsModelDirectoryError {
    fn from(e: ServiceError) -> Self {
        Self::Service(e)
    }
}
impl CallerMmsModel<'_, '_, '_, '_> {
    /// Encode a protected directory without allocating or publishing values. Only NamedVariable
    /// scopes and VMD Domain discovery are implemented. Domains derive from registered model
    /// variables; empty domains and domains appearing only in named lists are not synthesized.
    /// Candidate permission precedes deduplication: any permitted row may disclose its domain.
    /// Reusable index scratch must cover all rows. Output/model remain unchanged on every error;
    /// scratch and policy effects may change. Bytewise continuation and complete-PDU fitting
    /// share the retained-list engine; there is no snapshot token or normative conformance claim.
    /// Bound limits to the connection's negotiated transmit cap before invoking.
    /// # Errors
    /// Unsupported query, invalid request/name/limits, insufficient scratch, denied request or
    /// complete response/comparison budget failure; never an empty continuing page.
    pub fn encode_directory_response_authorized_into(
        &self,
        request: CallerMmsModelDirectoryRequest<'_>,
        limits: CallerMmsDirectoryLimits,
        policy: &mut impl CallerMmsModelDirectoryPolicy,
        workspace: &mut [usize],
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelDirectoryError> {
        self.encode_directory_with_names_authorized_into(
            request,
            limits,
            policy,
            workspace,
            &[],
            output,
        )
    }
    /// Merge explicit additional scoped names with the original model directory, using the same
    /// visibility-before-deduplication, sorting, continuation and complete-PDU fitting engine.
    /// Candidate indices below model.len() refer to original rows; later indices refer to the
    /// supplied names in order. No values, schemas, domains or lifetime ownership are inferred.
    /// Output is unchanged on refusal; scratch may change. Additional names are transient.
    /// # Errors
    /// The same request/permission/comparison/response limits as the original directory; scratch
    /// requires one index per model row plus additional name, including hidden/duplicate rows.
    pub fn encode_directory_with_names_authorized_into(
        &self,
        request: CallerMmsModelDirectoryRequest<'_>,
        limits: CallerMmsDirectoryLimits,
        policy: &mut impl CallerMmsModelDirectoryPolicy,
        workspace: &mut [usize],
        additional: &[ObjectName<'_>],
        output: &mut [u8],
    ) -> Result<usize, CallerMmsModelDirectoryError> {
        let count = self
            .len()
            .checked_add(additional.len())
            .ok_or_else(|| directory_page::resource("caller directory sources", usize::MAX))?;
        if !matches!(
            request.query.object_class,
            ObjectClass::NamedVariable | ObjectClass::Domain
        ) || (request.query.object_class == ObjectClass::Domain
            && request.query.object_scope != ObjectScope::VmdSpecific)
        {
            return Err(CallerMmsModelDirectoryError::UnsupportedQuery);
        }
        let budget =
            directory_page::preflight(request.invoke_id, request.query, limits, output.len())?;
        if workspace.len() < count {
            return Err(CallerMmsModelDirectoryError::Workspace { required: count });
        }
        for index in 0..count {
            if let Some(identifier) = self.model_directory_name(index, request.query, additional)? {
                if identifier.is_empty() {
                    return Err(ServiceError::InvalidIdentifier.into());
                }
                if identifier.len() > limits.page.max_identifier_length {
                    return Err(directory_page::resource(
                        "caller directory identifier bytes",
                        limits.page.max_identifier_length,
                    )
                    .into());
                }
                writer::measured(|w| {
                    crate::services::encode_name_response(
                        request.invoke_id,
                        &[identifier],
                        false,
                        w,
                    )
                })?;
            }
        }
        if !policy.authorize_model_directory(request) {
            return Err(CallerMmsModelDirectoryError::AccessDenied);
        }
        let mut page = DirectoryPage::new(workspace, limits);
        for index in 0..count {
            if let Some(identifier) = self.model_directory_name(index, request.query, additional)?
                && request
                    .query
                    .continue_after
                    .is_none_or(|marker| identifier > marker)
                && policy.authorize_model_directory_candidate(CallerMmsModelDirectoryCandidate {
                    request,
                    model_index: index,
                    variable: self
                        .directory_source(index, additional)
                        .ok_or(ServiceError::MissingField("model directory row"))?,
                    identifier,
                })
            {
                page.insert(index, identifier, |index| {
                    self.required_directory_name(index, request.query, additional)
                })?;
            }
        }
        Ok(page.encode(
            request.invoke_id,
            budget,
            |index| self.required_directory_name(index, request.query, additional),
            output,
        )?)
    }
    fn directory_source<'a>(
        &'a self,
        index: usize,
        additional: &[ObjectName<'a>],
    ) -> Option<ObjectName<'a>> {
        if index < self.len() {
            self.name_at(index)
        } else {
            additional.get(index - self.len()).copied()
        }
    }
    fn model_directory_name<'a>(
        &'a self,
        index: usize,
        query: GetNameListRequest<'_>,
        additional: &[ObjectName<'a>],
    ) -> Result<Option<&'a [u8]>, ServiceError> {
        let name = self
            .directory_source(index, additional)
            .ok_or(ServiceError::MissingField("model directory row"))?;
        Ok(if query.object_class == ObjectClass::Domain {
            match name {
                ObjectName::DomainSpecific { domain_id, .. } => Some(domain_id),
                _ => None,
            }
        } else {
            directory_page::scoped_name(name, query.object_scope)
        })
    }
    fn required_directory_name<'a>(
        &'a self,
        index: usize,
        query: GetNameListRequest<'_>,
        additional: &[ObjectName<'a>],
    ) -> Result<&'a [u8], ServiceError> {
        self.model_directory_name(index, query, additional)?
            .ok_or(ServiceError::MissingField("model directory scope"))
    }
}
