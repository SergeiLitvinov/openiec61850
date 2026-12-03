//! Scoped original SGCB endpoints in the shared producer/data request pipeline.
use super::{CallerMmsSettingServiceGroup, CallerSettingGroupDispatch, service};
use crate::{
    data::BorrowedData,
    server::{
        CallerMmsModel, CallerMmsRcbServiceContext, CallerMmsWriteBuffer, CallerNamedList,
        ServerServiceLimits,
        data_services::limits,
        rcb_service::SettingDataComposition,
        setting_group::{
            CallerSettingServiceAccess, CallerSettingServiceError as Error,
            CallerSettingServicePolicy,
        },
    },
    variable_access::{BorrowedVariableSpecification, BorrowedVariables},
};
pub(in crate::server) struct SettingDataBridge<'a, 'table, 'endpoint, 'work, 'memory, P> {
    pub(in crate::server) group: &'a mut CallerMmsSettingServiceGroup<'table, 'endpoint>,
    pub(in crate::server) dispatch: &'a mut CallerSettingGroupDispatch<'work, 'memory, P>,
}
impl<P: CallerSettingServicePolicy> SettingDataComposition
    for SettingDataBridge<'_, '_, '_, '_, '_, P>
{
    fn info(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        write: bool,
    ) -> Result<Option<(ServerServiceLimits, CallerMmsRcbServiceContext)>, Error> {
        if self.group.endpoints.is_empty() {
            return Ok(None);
        }
        let d = &self.dispatch;
        service::profile(&d.limits)?;
        // Ordinary Reads do not observe SG/SE/SGCB contracts. Check identity now;
        // resolve validates current bindings before any owned Read is staged.
        // Every Write retains the complete pre-dispatch binding validation.
        if write {
            self.group.validate(model, d.limits.types)?;
        } else {
            self.group.validate_identity(model)?;
        }
        let mut profile = d.limits.services;
        profile.max_pdu_size = profile.max_pdu_size.min(d.limits.read.max_response_bytes);
        if !write {
            profile.services.variables.data =
                limits::data_intersection(profile.services.variables.data, d.limits.read.data);
        }
        Ok(Some((
            profile,
            CallerMmsRcbServiceContext {
                association: d.context.association,
                now: d.context.now,
            },
        )))
    }
    fn resolve(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        members: BorrowedVariables<'_>,
        write: bool,
    ) -> Result<usize, Error> {
        if self.group.endpoints.is_empty() {
            return Ok(0);
        }
        let work = &mut self.dispatch.workspace;
        if work.owners.len() < members.len()
            || (write && work.service.candidates.len() < members.len())
        {
            return Err(Error::Workspace);
        }
        let mut count = 0;
        for (index, variable) in members.iter().enumerate() {
            work.owners[index] = self.group.route(variable.name);
            count += usize::from(work.owners[index].is_some());
        }
        if count != 0 && !write {
            self.group.validate(model, self.dispatch.limits.types)?;
        }
        Ok(count)
    }
    fn owns(&self, index: usize) -> bool {
        !self.group.endpoints.is_empty()
            && self
                .dispatch
                .workspace
                .owners
                .get(index)
                .copied()
                .flatten()
                .is_some()
    }
    fn stage(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        output: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), Error> {
        let d = &self.dispatch;
        let owner = d.workspace.owners[index].ok_or(Error::Target)?;
        let endpoint = &self.group.endpoints[owner];
        let target = endpoint.resolve(model, variable, d.limits.types)?;
        endpoint.stage_read(model, variable, target, d.context, &d.limits, output)
    }
    fn authorize_batch(
        &mut self,
        write: bool,
        count: usize,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), Error> {
        let d = &mut *self.dispatch;
        if list.is_some_and(|l| !d.policy.authorize_named_list(d.context, write, l))
            || !d.policy.authorize_batch(d.context, write, count)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
    fn authorize_read(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<(), Error> {
        let d = &mut *self.dispatch;
        let owner = d.workspace.owners[index].ok_or(Error::Target)?;
        let endpoint = &self.group.endpoints[owner];
        let target = endpoint.resolve(model, variable, d.limits.types)?;
        endpoint.authorize_read(
            d.policy,
            CallerSettingServiceAccess {
                context: d.context,
                write: false,
                index,
                variable,
                proposed: None,
            },
            target,
        )
    }
    fn write(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        value: BorrowedData<'_>,
        publication: Option<&mut dyn super::super::CallerSettingPublication>,
    ) -> Result<(), Error> {
        let d = &mut *self.dispatch;
        let owner = d.workspace.owners[index].ok_or(Error::Target)?;
        let endpoint = &mut self.group.endpoints[owner];
        let target = endpoint.resolve(model, variable, d.limits.types)?;
        endpoint.write(
            model,
            CallerSettingServiceAccess {
                context: d.context,
                write: true,
                index,
                variable,
                proposed: Some(value),
            },
            target,
            &mut d.workspace.service.candidates[index],
            &d.limits,
            d.policy,
            publication,
        )
    }
}
