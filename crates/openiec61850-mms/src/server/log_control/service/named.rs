//! Resolve original registry membership without changing response specifications or ownership.
use super::{
    BorrowedMmsRequest, BorrowedServerRequest, BorrowedVariableAccess, CallerMmsLcbAccessPolicy,
    CallerMmsLcbReadTarget, CallerMmsLcbService, CallerMmsLcbServiceError, CallerMmsServiceHandler,
};
use crate::server::{CallerNamedList, CallerNamedListRegistry};
use crate::variable_access::BorrowedVariables;

/// Typed LG adapter using the original retained list registry. List management stays with its
/// protected registry API; registering a definition alone never grants LG value access.
pub struct CallerMmsLcbNamedService<'service, 'registry, 'slots, 'memory, S> {
    /// Original live LG service, including its policy and scratch.
    pub service: &'service mut S,
    /// Original retained registry, borrowed against mutation throughout this dispatch.
    pub lists: &'registry CallerNamedListRegistry<'slots, 'memory>,
}
impl<P: CallerMmsLcbAccessPolicy> CallerMmsServiceHandler
    for CallerMmsLcbNamedService<'_, '_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>>
{
    type Error = CallerMmsLcbServiceError;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        self.service
            .handle_service_with_lists(request, self.lists, output)
    }
}
impl<P: CallerMmsLcbAccessPolicy> CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P> {
    /// Validate an immutable proposed LG-only list without granting access or retaining input.
    /// Use the original registry's protected Define API after response/storage preflight.
    /// # Errors
    /// Empty/oversized list, foreign endpoint, unsupported selection or disabled structure access.
    pub fn validate_list_members(
        &self,
        variables: BorrowedVariables<'_>,
    ) -> Result<(), CallerMmsLcbServiceError> {
        if variables.is_empty() || variables.len() > self.limits.services.variables.max_items {
            return Err(CallerMmsLcbServiceError::Access);
        }
        for variable in variables.iter() {
            if variable.alternate_access.is_some() && !self.component_access {
                return Err(CallerMmsLcbServiceError::Access);
            }
            let target = self.binding.selected_target(
                variable.name,
                variable.alternate_access,
                self.limits.services.variables,
            )?;
            if !matches!(target, CallerMmsLcbReadTarget::Attribute(_))
                && self.read_targets.is_none()
            {
                return Err(CallerMmsLcbServiceError::Access);
            }
        }
        Ok(())
    }
    /// Dispatch named LG Read/Write using authenticated association visibility in the original
    /// registry. All membership/selection/output preflight precedes list and member admission.
    /// SpecificationWithResult preserves the original list name rather than expanding it on wire.
    /// Ordered writes retain the same atomic disable/edit/enable transaction as explicit lists.
    /// # Errors
    /// Invisible/missing list, foreign members, quotas, output, policy or configuration refusal.
    pub fn handle_service_with_lists(
        &mut self,
        request: BorrowedServerRequest<'_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsLcbServiceError> {
        let access = match request.value {
            BorrowedMmsRequest::Read(r) => r.variables,
            BorrowedMmsRequest::Write(w) => w.variables,
            _ => return self.handle_service(request, output),
        };
        let BorrowedVariableAccess::VariableListName(name) = access else {
            return self.handle_service(request, output);
        };
        let list = lists
            .get(name, self.context.association.id)
            .map_err(CallerMmsLcbServiceError::NamedList)?
            .ok_or(CallerMmsLcbServiceError::Access)?;
        match request.value {
            BorrowedMmsRequest::Read(r) => self.read(request.invoke_id, r, Some(list), output),
            BorrowedMmsRequest::Write(w) => self.write(request.invoke_id, w, Some(list), output),
            _ => unreachable!("read/write checked above"),
        }
    }
    pub(super) fn authorize_operation(
        &mut self,
        write: bool,
        count: usize,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), CallerMmsLcbServiceError> {
        if list.is_some_and(|list| !self.policy.authorize_named_list(self.context, write, list))
            || !self.policy.authorize_batch(self.context, write, count)
        {
            return Err(CallerMmsLcbServiceError::Denied(None));
        }
        Ok(())
    }
}
pub(super) fn variables<'a>(
    access: BorrowedVariableAccess<'a>,
    list: Option<CallerNamedList<'a>>,
) -> Result<BorrowedVariables<'a>, CallerMmsLcbServiceError> {
    match (access, list) {
        (BorrowedVariableAccess::ListOfVariables(variables), None) => Ok(variables),
        (BorrowedVariableAccess::VariableListName(name), Some(list))
            if name == list.definition.name =>
        {
            Ok(list.definition.variables)
        }
        _ => Err(CallerMmsLcbServiceError::Access),
    }
}
