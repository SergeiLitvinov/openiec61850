//! Retained definitions may resolve original virtual RCB values without a process cache.
use super::{
    BorrowedVariables, CallerMmsRcbAccessPolicy, CallerMmsRcbGroupService, CallerMmsRcbService,
    Error, ScalarSource, preflight,
};
use crate::{
    data,
    server::{
        CallerMmsDataServiceLimits, CallerMmsModel, CallerMmsRcbDataError,
        CallerMmsRcbDataWorkspace, data_services::limits,
    },
};
impl<P: CallerMmsRcbAccessPolicy + ?Sized>
    CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, P>>
{
    /// Validate a whole proposed projection against live RCBs plus ordinary source schemas.
    /// Does not authorize disclosure, create a definition, select CO or change service state.
    /// False leaves the original ordinary-only management path unchanged. Call original
    /// protected registry management only after this succeeds and Define reply preflight.
    pub(in crate::server) fn preflight_definition(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        association: u64,
        variables: BorrowedVariables<'_>,
        local: CallerMmsDataServiceLimits,
        workspace: &mut CallerMmsRcbDataWorkspace<'_, '_>,
    ) -> Result<bool, CallerMmsRcbDataError> {
        if self.endpoints.is_empty() {
            return Ok(false);
        }
        let profile = self.service_limits()?;
        if !variables
            .iter()
            .any(|v| self.data_target(v, &profile).is_some())
        {
            return Ok(false);
        }
        if self.endpoints[0].context.association.id != association {
            return Err(Error::Binding.into());
        }
        let count = variables.len();
        if workspace.reads.len() < count {
            return Err(Error::Workspace.into());
        }
        let encoding = limits::intersection(local.variables, profile.services.variables);
        for (variable, slot) in variables.iter().zip(&mut workspace.reads[..count]) {
            if let Some(target) = self.data_target(variable, &profile) {
                if variable.alternate_access.is_some() {
                    return Err(Error::Access.into());
                }
                let endpoint = &self.endpoints[target.endpoint];
                endpoint.validate_target(target.target)?;
                slot.stage(|out| {
                    endpoint.with_value(target.target, |value| {
                        data::encode_data_into_with_limits(value, encoding.data, out)
                            .map_err(crate::variable_access::VariableAccessError::from)
                    })
                })?;
            } else {
                slot.stage(|out| model.encode_member_projection_into(variable, local.read, out))?;
            }
        }
        preflight(
            local.read.max_response_bytes.min(profile.max_pdu_size),
            |w| {
                super::data::read_wire(0, None, &workspace.reads[..count], encoding, None, false, w)
            },
        )?;
        Ok(true)
    }
}
