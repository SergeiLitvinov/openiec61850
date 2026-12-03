//! Scoped bridge to the common data pipeline; original endpoint state is never copied.
use super::super::wire;
use super::{
    CallerControlGroupHandler, CallerMmsControlGroup, ControlDispatch, ControlServiceError,
    ControlServicePolicy,
};
use crate::{
    data::{self, BorrowedData, BorrowedDataValues},
    runner::BorrowedMmsRequest,
    server::{
        CallerMmsModel, CallerMmsRcbServiceContext, CallerMmsWriteBuffer, CallerNamedList,
        ServerServiceLimits, data_services::limits, rcb_service::ControlDataComposition,
    },
    variable_access::{
        self, BorrowedReadRequest, BorrowedVariableAccess, BorrowedVariableSpecification,
        BorrowedVariables, BorrowedWriteRequest, BorrowedWriteResults, VariableAccessLimits,
        WriteResult,
    },
    writer,
};

pub(in crate::server) struct ControlDataBridge<'a, 'table, 'name, 'memory, 'work, 'scratch, C, H> {
    pub(in crate::server) group: &'a mut CallerMmsControlGroup<'table, 'name, 'memory>,
    pub(in crate::server) dispatch: &'a mut ControlDispatch<'work, 'scratch, C, H>,
    pub(in crate::server) reply: &'a mut [u8],
}
impl<C: ControlServicePolicy, H: CallerControlGroupHandler<Error = u16>> ControlDataComposition
    for ControlDataBridge<'_, '_, '_, '_, '_, '_, C, H>
{
    fn info(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        bindings: bool,
    ) -> Result<Option<(ServerServiceLimits, CallerMmsRcbServiceContext)>, ControlServiceError>
    {
        if bindings {
            self.group.validate(model)?;
        } else {
            self.group.validate_read_identity(model)?;
        }
        if self.group.is_empty() {
            return Ok(None);
        }
        let mut profile = ServerServiceLimits {
            max_pdu_size: self.dispatch.max_response_bytes,
            ..ServerServiceLimits::default()
        };
        profile.services.variables = self.group.limits().variables;
        for endpoint in self.group.controls.iter() {
            profile.services.variables =
                limits::intersection(profile.services.variables, endpoint.limits.variables);
            profile.services.variables.data = limits::data_intersection(
                profile.services.variables.data,
                endpoint.limits.write.data,
            );
        }
        Ok(Some((
            profile,
            CallerMmsRcbServiceContext {
                association: self.dispatch.association,
                now: self.dispatch.now,
            },
        )))
    }
    fn owns(&self, variable: BorrowedVariableSpecification<'_>, _read: bool) -> bool {
        self.group.routes(variable.name, false)
    }
    fn selects(&self, variable: BorrowedVariableSpecification<'_>) -> bool {
        self.group.routes(variable.name, true)
    }
    fn authorize_read(
        &mut self,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        current: BorrowedData<'_>,
    ) -> Result<(), ControlServiceError> {
        let d = &mut *self.dispatch;
        if !d
            .policy
            .authorize_ied_read(d.association, index, variable, current)
        {
            return Err(ControlServiceError::AccessDenied);
        }
        Ok(())
    }
    fn stage_read(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        variable: BorrowedVariableSpecification<'_>,
        encoding: VariableAccessLimits,
        projection: crate::server::CallerMmsReadLimits,
        output: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), ControlServiceError> {
        if !self.selects(variable) {
            output.stage(|out| model.encode_member_projection_into(variable, projection, out))?;
            return Ok(());
        }
        if variable.alternate_access.is_some() {
            return Err(ControlServiceError::RequestProfile);
        }
        let index = self
            .group
            .index(variable.name)
            .ok_or(ControlServiceError::UnknownControl)?;
        let endpoint = &self.group.controls[index];
        let token = self
            .group
            .selection_token(variable.name)
            .ok_or(ControlServiceError::RequestProfile)?;
        let members = [variable];
        let request = BorrowedReadRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &members,
            )),
            specification_with_result: false,
        };
        let value = BorrowedData::VisibleString(token);
        let size =
            writer::measured(|w| wire::read(invoke, request, value, endpoint.limits.variables, w))?;
        wire::fit(size, self.reply.len().min(self.dispatch.max_response_bytes))?;
        output.stage(|out| data::encode_data_into_with_limits(value, encoding.data, out))?;
        Ok(())
    }
    fn preflight_write(
        &self,
        invoke: u32,
        encoding: VariableAccessLimits,
    ) -> Result<(), ControlServiceError> {
        let size = writer::measured(|w| {
            variable_access::borrowed::encode_write_response(
                invoke,
                BorrowedWriteResults::from_slice(&[WriteResult::Failure(i64::MIN)]),
                encoding,
                w,
            )
        })?;
        wire::fit(size, self.reply.len().min(self.dispatch.max_response_bytes))
    }
    fn authorize_batch(
        &mut self,
        write: bool,
        count: usize,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), ControlServiceError> {
        let d = &mut *self.dispatch;
        if list.is_some_and(|list| {
            !d.policy
                .authorize_ied_named_list(d.association, write, list)
        }) || !d.policy.authorize_ied_batch(d.association, write, count)
        {
            return Err(ControlServiceError::AccessDenied);
        }
        Ok(())
    }
    fn dispatch(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        variable: BorrowedVariableSpecification<'_>,
        value: Option<BorrowedData<'_>>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
    ) -> Result<(), ControlServiceError> {
        let members = [variable];
        let variables =
            BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&members));
        let values = value.as_slice();
        let request = match value {
            Some(_) => BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables,
                values: BorrowedDataValues::from_slice(values),
            }),
            None => BorrowedMmsRequest::Read(BorrowedReadRequest {
                variables,
                specification_with_result: false,
            }),
        };
        let d = &mut *self.dispatch;
        let mut bound = ControlDispatch {
            association: d.association,
            now: d.now,
            max_response_bytes: d.max_response_bytes,
            policy: &mut *d.policy,
            handler: &mut *d.handler,
            value: &mut *d.value,
            candidates,
        };
        self.group
            .dispatch_member(model, invoke, request, &mut bound, self.reply)?
            .ok_or(ControlServiceError::RequestProfile)?;
        Ok(())
    }
}
