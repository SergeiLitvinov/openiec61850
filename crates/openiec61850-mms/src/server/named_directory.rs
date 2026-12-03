//! Protected allocation-free directory observation over retained named lists.
use super::{
    CallerNamedList, CallerNamedListError, CallerNamedListRegistry,
    directory_page::{self, DirectoryPage, scoped_name},
};
use crate::services::{GetNameListRequest, NameListLimits, ObjectClass, ObjectScope, ServiceError};

/// Trusted association identity and the exact request being inspected.
#[derive(Clone, Copy, Debug)]
pub struct CallerNamedListDirectoryRequest<'a> {
    /// Original confirmed request ID.
    pub invoke_id: u32,
    /// Named-variable-list class, exact scope and opaque continuation.
    pub query: GetNameListRequest<'a>,
    /// Application identity; not proof of authenticated association ownership.
    pub association: u64,
}
/// One scope/owner-visible candidate before name publication.
#[derive(Clone, Copy, Debug)]
pub struct CallerNamedListDirectoryEntryAccess<'a> {
    /// Complete retained definition, including selections and local deletion policy.
    pub list: CallerNamedList<'a>,
    /// Trusted application visibility identity.
    pub association: u64,
}
/// Directory disclosure policy; defaults deny request and candidate disclosure.
/// Bind authentication evidence in the application. Callback effects are not rolled back.
pub trait CallerNamedListDirectoryPolicy {
    /// Permit the directory request, including disclosure of an empty result.
    fn authorize_directory(&mut self, _request: CallerNamedListDirectoryRequest<'_>) -> bool {
        false
    }
    /// Include this candidate's identifier; false hides it without denying other candidates.
    fn authorize_directory_entry(
        &mut self,
        _request: CallerNamedListDirectoryEntryAccess<'_>,
    ) -> bool {
        false
    }
}
/// Explicit default-deny directory policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallerNamedListDirectoryDenyAll;
impl CallerNamedListDirectoryPolicy for CallerNamedListDirectoryDenyAll {}
/// Page quotas and complete response cap, including BER envelope and invoke ID.
#[derive(Clone, Copy, Debug)]
pub struct CallerNamedListDirectoryLimits {
    /// Nonzero page identifier count/length bounds.
    pub page: NameListLimits,
    /// Maximum binary-search name comparisons while sorting one observation.
    pub max_name_comparisons: usize,
    /// Maximum complete positive response bytes; also bounded by output capacity.
    pub max_response_bytes: usize,
}
impl Default for CallerNamedListDirectoryLimits {
    fn default() -> Self {
        Self {
            page: NameListLimits::default(),
            max_response_bytes: 65_536,
            max_name_comparisons: 1024 * 1024,
        }
    }
}
/// Local failure; the application chooses and independently verifies wire-error mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerNamedListDirectoryError {
    /// Invalid retained metadata.
    Registry(CallerNamedListError),
    /// Invalid request/response or insufficient response budget.
    Service(ServiceError),
    /// Request denied; no names are published.
    AccessDenied,
    /// Scratch must cover all active registry definitions, including invisible ones.
    Workspace {
        /// Active definitions requiring independent scratch index slots.
        required: usize,
    },
    /// This directory implements named variable lists only.
    UnsupportedClass,
}
impl core::fmt::Display for CallerNamedListDirectoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Registry(e) => e.fmt(f),
            Self::Service(e) => e.fmt(f),
            Self::AccessDenied => f.write_str("named-list directory denied"),
            Self::Workspace { required } => write!(
                f,
                "named-list directory workspace requires {required} slots"
            ),
            Self::UnsupportedClass => f.write_str("directory requires named-variable-list class"),
        }
    }
}
impl core::error::Error for CallerNamedListDirectoryError {}
impl From<ServiceError> for CallerNamedListDirectoryError {
    fn from(e: ServiceError) -> Self {
        Self::Service(e)
    }
}
impl From<CallerNamedListError> for CallerNamedListDirectoryError {
    fn from(e: CallerNamedListError) -> Self {
        Self::Registry(e)
    }
}

impl CallerNamedListRegistry<'_, '_> {
    /// Encode an authorized name page without allocating or changing registry metadata.
    /// Scratch holds slot indices, must cover the active definition count and may change on
    /// failure. No retained references block later Create/Delete operations. Output and its
    /// tail are preserved on every Result failure. Scope/owner filtering precedes callbacks;
    /// hidden entries never influence continuation or more-follows. Names use bytewise order
    /// and an exclusive bytewise continuation, matching the local hosted directory policy.
    /// No remote version/snapshot or normative IEC membership claim is made. Set the response
    /// cap to the connection's negotiated transmit budget before invoking this method.
    /// # Errors
    /// Invalid class/query/limits, insufficient workspace, retained metadata, access denial
    /// or a budget unable to carry one remaining name (never an empty continuing page).
    pub fn encode_directory_response_authorized_into(
        &self,
        request: CallerNamedListDirectoryRequest<'_>,
        limits: CallerNamedListDirectoryLimits,
        policy: &mut impl CallerNamedListDirectoryPolicy,
        workspace: &mut [usize],
        output: &mut [u8],
    ) -> Result<usize, CallerNamedListDirectoryError> {
        if request.query.object_class != ObjectClass::NamedVariableList {
            return Err(CallerNamedListDirectoryError::UnsupportedClass);
        }
        if workspace.len() < self.len() {
            return Err(CallerNamedListDirectoryError::Workspace {
                required: self.len(),
            });
        }
        self.preflight_directory_names(request, limits.page.max_identifier_length)?;
        let budget =
            directory_page::preflight(request.invoke_id, request.query, limits, output.len())?;
        if !policy.authorize_directory(request) {
            return Err(CallerNamedListDirectoryError::AccessDenied);
        }
        let mut page = DirectoryPage::new(workspace, limits);
        for index in 0..self.storage_slots() {
            let Some(list) = self.definition_at(index)? else {
                continue;
            };
            if list.owner.is_some_and(|owner| owner != request.association) {
                continue;
            }
            if let Some(name) = scoped_name(list.definition.name, request.query.object_scope)
                && request
                    .query
                    .continue_after
                    .is_none_or(|marker| name > marker)
                && policy.authorize_directory_entry(CallerNamedListDirectoryEntryAccess {
                    list,
                    association: request.association,
                })
            {
                page.insert(index, name, |index| {
                    self.directory_name_at(index, request.query.object_scope)
                })?;
            }
        }
        Ok(page.encode(
            request.invoke_id,
            budget,
            |index| self.directory_name_at(index, request.query.object_scope),
            output,
        )?)
    }
    fn preflight_directory_names(
        &self,
        request: CallerNamedListDirectoryRequest<'_>,
        maximum: usize,
    ) -> Result<(), CallerNamedListDirectoryError> {
        // Complete candidate shape/length preflight before any policy effects.
        for list in self.visible(request.association) {
            if let Some(name) = scoped_name(list?.definition.name, request.query.object_scope)
                && name.len() > maximum
            {
                return Err(resource("caller directory identifier bytes", maximum));
            }
        }
        Ok(())
    }
    fn directory_name_at(
        &self,
        index: usize,
        scope: ObjectScope<'_>,
    ) -> Result<&[u8], ServiceError> {
        let list = self
            .definition_at(index)
            .map_err(|_| ServiceError::MissingField("retained directory metadata"))?
            .ok_or(ServiceError::MissingField("retained directory slot"))?;
        scoped_name(list.definition.name, scope)
            .ok_or(ServiceError::MissingField("retained directory scope"))
    }
}
fn resource(resource: &'static str, limit: usize) -> CallerNamedListDirectoryError {
    ServiceError::ResourceLimitExceeded { resource, limit }.into()
}
