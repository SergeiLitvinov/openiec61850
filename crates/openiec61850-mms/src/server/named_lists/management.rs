//! Protected retained definition management, reusing complete local preflight/commit engines.
use super::{
    BorrowedDeleteNamedVariableListRequest, BorrowedNamedVariableList, CallerNamedList,
    CallerNamedListError, CallerNamedListRegistry, DeleteNamedVariableListResponse, delete_matches,
    view,
};

/// Complete validated Define request, independent of the response buffer.
#[derive(Clone, Copy, Debug)]
pub struct CallerNamedListDefineAccess<'a> {
    /// Exact proposed name and ordered member selections.
    pub definition: BorrowedNamedVariableList<'a>,
    /// Caller visibility identity; bind authentication evidence separately in the policy.
    pub association: u64,
    /// Proposed owner, required to match the association for association-specific names.
    pub owner: Option<u64>,
    /// Proposed local deletion flag.
    pub deletable: bool,
}
/// Complete local Delete selection and counters, before changing any retained metadata.
#[derive(Clone, Copy, Debug)]
pub struct CallerNamedListDeleteAccess<'a> {
    /// Exact requested scope/names/domain, including duplicate and missing names.
    pub request: BorrowedDeleteNamedVariableListRequest<'a>,
    /// Caller visibility identity, not evidence of authentication.
    pub association: u64,
    /// Validated local response counters, including protected matches.
    pub response: DeleteNamedVariableListResponse,
}
/// One unique visible matching definition, in retained slot order.
#[derive(Clone, Copy, Debug)]
pub struct CallerNamedListDeleteMatch<'a> {
    /// Match position, including non-deletable definitions.
    pub index: usize,
    /// Visibility identity used for the selection.
    pub association: u64,
    /// Exact retained definition, owner and local deletion flag.
    pub list: CallerNamedList<'a>,
}
/// Trusted application inspection of a visible retained definition before attribute publication.
#[derive(Clone, Copy, Debug)]
pub struct CallerNamedListAttributesAccess<'a> {
    /// Exact retained definition, including owner, local deletion flag and ordered selections.
    pub list: CallerNamedList<'a>,
    /// Visibility association, not evidence of authentication.
    pub association: u64,
    /// Complete preflighted response bytes, including invoke ID envelope.
    pub encoded_size: usize,
}
/// Explicit policy over retained attributes/Define/Delete management. Defaults deny.
/// Application handlers must preflight wire response capacity and bind trusted association
/// evidence before calling protected mutation APIs. Policy effects are not rolled back.
pub trait CallerNamedListManagementPolicy {
    /// Permit disclosure of the complete retained attributes after response/quota/capacity checks.
    /// This permission does not authorize reading or writing the referenced model values.
    fn authorize_attributes(&mut self, _request: CallerNamedListAttributesAccess<'_>) -> bool {
        false
    }
    /// Permit the proposed complete definition after codec/registry/storage preflight.
    fn authorize_define(&mut self, _request: CallerNamedListDefineAccess<'_>) -> bool {
        false
    }
    /// Permit the whole Delete request, including empty matches and response metadata.
    fn authorize_delete(&mut self, _request: CallerNamedListDeleteAccess<'_>) -> bool {
        false
    }
    /// Permit a unique visible match, including protected definitions disclosed in counters.
    /// A refusal denies the entire transaction rather than silently skipping a list.
    fn authorize_delete_match(&mut self, _request: CallerNamedListDeleteMatch<'_>) -> bool {
        false
    }
}
/// Explicit protected management default.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallerNamedListManagementDenyAll;
impl CallerNamedListManagementPolicy for CallerNamedListManagementDenyAll {}

impl CallerNamedListRegistry<'_, '_> {
    /// Resolve a visible list, preflight its whole attributes response, require permission,
    /// then publish with the shared codec. Invalid output quotas/capacity fail before callbacks.
    /// Every Result failure preserves output and retained definitions; callback effects may change.
    /// Bind actual authenticated association evidence in the policy.
    /// # Errors
    /// Invisible/missing list, response validation/capacity or aggregate access denial.
    pub fn encode_attributes_response_authorized_into(
        &self,
        id: u32,
        name: crate::variable_access::ObjectName<'_>,
        association: u64,
        limits: crate::variable_access::VariableAccessLimits,
        policy: &mut impl CallerNamedListManagementPolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerNamedListError> {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        let encode = |writer: &mut crate::writer::Writer<'_>| {
            crate::variable_access::named_lists::encode_attributes(
                id,
                list.attributes(),
                limits,
                writer,
            )
        };
        let required = crate::writer::measured(encode)?;
        if output.len() < required {
            return Err(CallerNamedListError::Codec(
                openiec61850_ber::SliceEncodeError::BufferTooSmall { required }.into(),
            ));
        }
        if !policy.authorize_attributes(CallerNamedListAttributesAccess {
            list,
            association,
            encoded_size: required,
        }) {
            return Err(CallerNamedListError::AccessDenied { index: None });
        }
        crate::writer::encode_into(output, encode).map_err(CallerNamedListError::Codec)
    }
    /// Preflight a definition, require application permission, then retain it atomically.
    /// Association-specific owners must equal the visibility association. This unbound operation
    /// does not resolve model members; choose the projected-bound variant for model validation.
    /// Failures preserve every retained slot; no callback runs during publication.
    /// # Errors
    /// Complete Define/storage preflight, owner/association mismatch or aggregate denial.
    pub fn define_authorized(
        &mut self,
        definition: BorrowedNamedVariableList<'_>,
        association: u64,
        owner: Option<u64>,
        deletable: bool,
        policy: &mut impl CallerNamedListManagementPolicy,
    ) -> Result<usize, CallerNamedListError> {
        if owner.is_some_and(|owner| owner != association) {
            return Err(CallerNamedListError::InvalidOwner);
        }
        let index = self.prepare_define(definition, owner)?;
        if !policy.authorize_define(CallerNamedListDefineAccess {
            definition,
            association,
            owner,
            deletable,
        }) {
            return Err(CallerNamedListError::AccessDenied { index: None });
        }
        self.commit_define(index, definition, owner, deletable)
    }
    /// Resolve all proposed member projections before protected Define/storage admission.
    /// Supplied model limits apply only to this operation, not future authorization/reads.
    /// # Errors
    /// Complete model projection preflight, Define preflight or policy denial; no slot changes.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit model, definition, visibility, storage policy, limits and permission"
    )]
    pub fn define_projected_bound_authorized(
        &mut self,
        model: &super::super::CallerMmsModel<'_, '_, '_, '_>,
        definition: BorrowedNamedVariableList<'_>,
        association: u64,
        owner: Option<u64>,
        deletable: bool,
        limits: super::super::CallerMmsReadLimits,
        policy: &mut impl CallerNamedListManagementPolicy,
    ) -> Result<usize, CallerNamedListError> {
        model
            .measure_read_response(0, definition.variables, limits)
            .map_err(CallerNamedListError::Model)?;
        self.define_authorized(definition, association, owner, deletable, policy)
    }
    /// Preflight local Delete counters, authorize the request and every unique visible match,
    /// then clear only deletable metadata. Protected definitions still require match permission.
    /// No callback runs during commit. Every Result failure preserves all slots/bytes; external
    /// policy effects may change. Local broad-scope semantics remain independently provisional.
    /// # Errors
    /// Complete Delete preflight or aggregate/indexed match denial.
    /// # Panics
    /// Only if validated immutable slot invariants are violated internally.
    pub fn delete_authorized(
        &mut self,
        request: BorrowedDeleteNamedVariableListRequest<'_>,
        association: u64,
        policy: &mut impl CallerNamedListManagementPolicy,
    ) -> Result<DeleteNamedVariableListResponse, CallerNamedListError> {
        let response = self.preview_delete(request, association)?;
        if !policy.authorize_delete(CallerNamedListDeleteAccess {
            request,
            association,
            response,
        }) {
            return Err(CallerNamedListError::AccessDenied { index: None });
        }
        let mut index = 0;
        for slot in &*self.slots {
            if let Some(list) = view(slot, self.limits).expect("preflighted retained named list")
                && delete_matches(list, request, association)
            {
                if !policy.authorize_delete_match(CallerNamedListDeleteMatch {
                    index,
                    association,
                    list,
                }) {
                    return Err(CallerNamedListError::AccessDenied { index: Some(index) });
                }
                index += 1;
            }
        }
        self.commit_delete(request, association);
        Ok(response)
    }
}
