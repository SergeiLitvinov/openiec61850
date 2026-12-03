//! Borrowed bridge into the common producer/data pipeline; original LCB engines own all state.
use super::{
    CallerMmsLcbAccessPolicy, CallerMmsLcbGroupService, CallerMmsLcbGroupTarget,
    CallerMmsLcbReadTarget, CallerMmsLcbService, CallerMmsLcbServiceError as Error,
    group::{encode_target, participates, render_read},
    preflight,
};
use crate::{
    data::{self, BorrowedData},
    runner::BorrowedMmsRequest,
    server::{
        BorrowedServerRequest, CallerMmsRcbServiceContext, CallerMmsWriteBuffer, CallerNamedList,
        ServerServiceLimits, rcb_service::LogDataAccess,
    },
    variable_access::{BorrowedVariableSpecification, VariableAccessError, VariableAccessLimits},
    writer,
};
impl<P: CallerMmsLcbAccessPolicy> LogDataAccess
    for CallerMmsLcbGroupService<'_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>>
{
    fn info(&mut self) -> Result<Option<(ServerServiceLimits, CallerMmsRcbServiceContext)>, Error> {
        if self.endpoints.is_empty() {
            return Ok(None);
        }
        let limits = self.validate()?;
        let context = self.endpoints[0].context;
        Ok(Some((
            limits,
            CallerMmsRcbServiceContext {
                association: context.association,
                now: context.now,
            },
        )))
    }
    fn target(
        &mut self,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<Option<CallerMmsLcbGroupTarget>, Error> {
        if let Ok(target) = self.resolve_target(variable) {
            return Ok(Some(target));
        }
        // A rejected selection on an owned base still belongs to this family. It must fail at
        // admission, never escape to a raw cached LG value or disappear from batch policies.
        Ok(self
            .endpoints
            .iter()
            .enumerate()
            .find_map(|(endpoint, service)| {
                let target = service
                    .binding
                    .read_target(
                        variable.name,
                        service.limits.services.variables.max_identifier_length,
                    )
                    .ok()?;
                Some(CallerMmsLcbGroupTarget { endpoint, target })
            }))
    }
    fn stage(
        &mut self,
        variable: BorrowedVariableSpecification<'_>,
        output: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), Error> {
        let target = self.resolve_target(variable)?;
        output
            .stage(|bytes| {
                let length =
                    writer::encode_into(bytes, |w| encode_target(self.endpoints, target, w))?;
                data::decode_data_borrowed_with_limits(
                    &bytes[..length],
                    self.endpoints[target.endpoint]
                        .limits
                        .services
                        .variables
                        .data,
                )?;
                Ok::<_, VariableAccessError>(length)
            })
            .map_err(Into::into)
    }
    fn authorize_batch(
        &mut self,
        targets: &[Option<CallerMmsLcbGroupTarget>],
        write: bool,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), Error> {
        for index in 0..self.endpoints.len() {
            if targets
                .iter()
                .flatten()
                .any(|target| participates(self.endpoints, *target, index))
            {
                self.endpoints[index].authorize_operation(write, targets.len(), list)?;
            }
        }
        Ok(())
    }
    fn authorize_read(
        &mut self,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<(), Error> {
        let target = self.resolve_target(variable)?;
        for endpoint in 0..self.endpoints.len() {
            if participates(self.endpoints, target, endpoint) {
                self.authorize_member(endpoint, index, variable, target, None)?;
            }
        }
        Ok(())
    }
    fn write(
        &mut self,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        value: BorrowedData<'_>,
    ) -> Result<(), Error> {
        let target = self.resolve_target(variable)?;
        let CallerMmsLcbReadTarget::Attribute(attribute) = target.target else {
            return Err(Error::Access);
        };
        let candidate = self.endpoints[target.endpoint]
            .prepare_configuration(core::iter::once(Ok((attribute, value))))?;
        self.authorize_member(target.endpoint, index, variable, target, Some(value))?;
        let endpoint = &mut self.endpoints[target.endpoint];
        if candidate.needs_lease && !endpoint.policy.authorize_configuration(endpoint.context) {
            return Err(Error::Quiescence);
        }
        endpoint.commit_configuration(candidate);
        Ok(())
    }
    fn pure(
        &mut self,
        request: BorrowedServerRequest<'_>,
        list: Option<CallerNamedList<'_>>,
        encoding: VariableAccessLimits,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        // Preserve original group atomicity, but preflight retained Read values against all
        // composed quotas before entering any original policy or configuration transaction.
        if let BorrowedMmsRequest::Read(read) = request.value {
            let variables = super::named::variables(read.variables, list)?;
            self.resolve(variables)?;
            if self.workspace.values.len() < variables.len() {
                return Err(Error::Workspace);
            }
            for (slot, target) in self
                .workspace
                .values
                .iter_mut()
                .zip(&self.workspace.targets[..variables.len()])
            {
                slot.stage(|bytes| {
                    writer::encode_into(bytes, |w| encode_target(self.endpoints, *target, w))
                })?;
                data::decode_data_borrowed_with_limits(
                    slot.prepared()
                        .ok_or(VariableAccessError::MissingField("staged LCB value"))?,
                    encoding.data,
                )
                .map_err(VariableAccessError::from)?;
            }
            preflight(output.len(), |w| {
                render_read(
                    request.invoke_id,
                    read,
                    &self.workspace.values[..variables.len()],
                    encoding,
                    w,
                )
            })?;
        }
        self.dispatch(request, list, output)
    }
}
