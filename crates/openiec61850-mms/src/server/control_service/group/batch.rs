//! Whole-response preflight and explicit sequential per-member CO outcomes.
use super::super::{ControlAccess, wire, writer};
use super::{
    BorrowedAccessResult, BorrowedData, BorrowedMmsRequest, CallerControlGroupHandler,
    CallerMmsControlGroup, CallerMmsModel, ControlDispatch, ControlGroupErrorPolicy,
    ControlGroupFailure, ControlGroupWorkspace, ControlServiceError, ControlServicePolicy,
    MmsOperation, VariableAccessLimits, WriteResult,
};
use crate::data::BorrowedDataValues;
use crate::variable_access::{
    self, BorrowedAccessResults, BorrowedReadRequest, BorrowedVariableAccess, BorrowedVariables,
    BorrowedWriteRequest, BorrowedWriteResults, VariableAccessError,
};
impl<'n> CallerMmsControlGroup<'_, 'n, '_> {
    /// Dispatch a pure bound-CO Write batch or pure normal-SBO Read batch in original order.
    /// Ordinary requests return None. Mixed ordinary/control or non-SBO mixed Read profiles are
    /// refused before callbacks. Schema/ownership/policy/actuator failures produce per-member
    /// results through the explicit error policy. Earlier successful members are NOT rolled back.
    /// Complete worst-case response and singleton reply storage are reserved before any command.
    /// Save the returned confirmed reply before transport retry; never replay dispatch for I/O.
    /// # Errors
    /// Original group/model, request cardinality/profile, complete reply quotas or workspace.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit original connection, result workspace and normative error mapping"
    )]
    pub fn handle<P: ControlServicePolicy, H: CallerControlGroupHandler<Error = u16>>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        request: BorrowedMmsRequest<'_>,
        dispatch: &mut ControlDispatch<'_, '_, P, H>,
        workspace: &mut ControlGroupWorkspace<'_, 'n>,
        errors: &mut impl ControlGroupErrorPolicy,
        output: &mut [u8],
    ) -> Result<Option<usize>, ControlServiceError> {
        let (access, read) = match request {
            BorrowedMmsRequest::Read(r) => (r.variables, true),
            BorrowedMmsRequest::Write(w) => (w.variables, false),
            _ => return Ok(None),
        };
        let BorrowedVariableAccess::ListOfVariables(variables) = access else {
            return Ok(None);
        };
        let routed = variables.iter().any(|v| {
            self.index(v.name)
                .is_some_and(|i| !read || self.controls[i].binding.sbo == Some(v.name))
        });
        if !routed {
            return Ok(None);
        }
        self.validate(model)?;
        if variables.len() > self.limits.variables.max_items
            || variables.iter().any(|v| {
                self.index(v.name).is_none_or(|i| {
                    read && self.controls[i].binding.command(v.name) != Some(ControlAccess::Select)
                })
            })
        {
            return Err(ControlServiceError::RequestProfile);
        }
        match request {
            BorrowedMmsRequest::Write(request) => self
                .write_batch(model, invoke, request, dispatch, workspace, errors, output)
                .map(Some),
            BorrowedMmsRequest::Read(request) => self
                .read_batch(model, invoke, request, dispatch, workspace, errors, output)
                .map(Some),
            _ => Err(ControlServiceError::RequestProfile),
        }
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Shared batch admission context and caller-owned workspace"
    )]
    fn write_batch<P: ControlServicePolicy, H: CallerControlGroupHandler<Error = u16>>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        request: BorrowedWriteRequest<'_>,
        dispatch: &mut ControlDispatch<'_, '_, P, H>,
        workspace: &mut ControlGroupWorkspace<'_, 'n>,
        errors: &mut impl ControlGroupErrorPolicy,
        output: &mut [u8],
    ) -> Result<usize, ControlServiceError> {
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            return Err(ControlServiceError::RequestProfile);
        };
        let count = variables.len();
        if request.values.len() != count {
            return Err(ControlServiceError::RequestProfile);
        }
        if workspace.writes.len() < count {
            return Err(ControlServiceError::BatchStorage { required: count });
        }
        let results = &mut workspace.writes[..count];
        results.fill(WriteResult::Failure(i64::MIN));
        let encode = |w: &mut writer::Writer<'_>| {
            variable_access::borrowed::encode_write_response(
                invoke,
                BorrowedWriteResults::from_slice(results),
                self.limits.variables,
                w,
            )
        };
        let length = writer::measured(encode)?;
        wire::fit(length, output.len().min(dispatch.max_response_bytes))?;
        let single = writer::measured(|w| {
            wire::write(invoke, WriteResult::Success, self.limits.variables, w)
        })?;
        wire::fit(single, workspace.reply.len())?;
        for (index, (variable, value)) in variables.iter().zip(request.values.iter()).enumerate() {
            let route = self
                .index(variable.name)
                .ok_or(ControlServiceError::UnknownControl)?;
            let members = [variable];
            let values = [value];
            let single = BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &members,
                )),
                values: BorrowedDataValues::from_slice(&values),
            });
            results[index] = match dispatch_one(
                &mut self.controls[route],
                model,
                invoke,
                single,
                dispatch,
                workspace.reply,
            ) {
                Ok(Some(_)) => WriteResult::Success,
                refused => {
                    let error = refused.err().unwrap_or(ControlServiceError::RequestProfile);
                    WriteResult::Failure(errors.failure(ControlGroupFailure {
                        operation: MmsOperation::Write {
                            expected_count: count,
                        },
                        index,
                        attribute: variable.name,
                        error: &error,
                    }))
                }
            };
        }
        Ok(variable_access::encode_write_response_into_with_limits(
            invoke,
            results,
            self.limits.variables,
            output,
        )?)
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Shared batch admission context and caller-owned workspace"
    )]
    fn read_batch<P: ControlServicePolicy, H: CallerControlGroupHandler<Error = u16>>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        request: BorrowedReadRequest<'_>,
        dispatch: &mut ControlDispatch<'_, '_, P, H>,
        workspace: &mut ControlGroupWorkspace<'_, 'n>,
        errors: &mut impl ControlGroupErrorPolicy,
        output: &mut [u8],
    ) -> Result<usize, ControlServiceError> {
        let BorrowedVariableAccess::ListOfVariables(variables) = request.variables else {
            return Err(ControlServiceError::RequestProfile);
        };
        let count = variables.len();
        if workspace.reads.len() < count {
            return Err(ControlServiceError::BatchStorage { required: count });
        }
        let results = &mut workspace.reads[..count];
        let failure = BorrowedAccessResult::Failure(i64::MIN);
        let failure_size = access_size(failure, self.limits.variables)?;
        for (index, variable) in variables.iter().enumerate() {
            let route = self
                .index(variable.name)
                .ok_or(ControlServiceError::UnknownControl)?;
            let success = BorrowedAccessResult::Success(BorrowedData::VisibleString(
                self.controls[route].binding.selection_token,
            ));
            results[index] = if access_size(success, self.limits.variables)? >= failure_size {
                success
            } else {
                failure
            };
            let names = [variable.name];
            let single = BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                    &names,
                )),
            };
            let length = writer::measured(|w| {
                wire::read(
                    invoke,
                    single,
                    BorrowedData::VisibleString(self.controls[route].binding.selection_token),
                    self.limits.variables,
                    w,
                )
            })?;
            wire::fit(
                length,
                workspace.reply.len().min(dispatch.max_response_bytes),
            )?;
        }
        let length = writer::measured(|w| {
            read_response(invoke, request, results, self.limits.variables, w)
        })?;
        wire::fit(length, output.len().min(dispatch.max_response_bytes))?;
        for (index, variable) in variables.iter().enumerate() {
            let route = self
                .index(variable.name)
                .ok_or(ControlServiceError::UnknownControl)?;
            let members = [variable];
            let single = BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &members,
                )),
            });
            results[index] = match dispatch_one(
                &mut self.controls[route],
                model,
                invoke,
                single,
                dispatch,
                workspace.reply,
            ) {
                Ok(Some(_)) => BorrowedAccessResult::Success(BorrowedData::VisibleString(
                    self.controls[route].binding.selection_token,
                )),
                refused => {
                    let error = refused.err().unwrap_or(ControlServiceError::RequestProfile);
                    BorrowedAccessResult::Failure(errors.failure(ControlGroupFailure {
                        operation: MmsOperation::Read {
                            expected_count: Some(count),
                        },
                        index,
                        attribute: variable.name,
                        error: &error,
                    }))
                }
            };
        }
        Ok(writer::encode_into(output, |w| {
            read_response(invoke, request, results, self.limits.variables, w)
        })?)
    }
}
fn access_size(
    value: BorrowedAccessResult<'_>,
    limits: VariableAccessLimits,
) -> Result<usize, VariableAccessError> {
    writer::measured(|w| {
        variable_access::borrowed::encode_access_results(
            BorrowedAccessResults::from_slice(&[value]),
            limits,
            w,
        )
    })
}
fn read_response(
    invoke: u32,
    request: BorrowedReadRequest<'_>,
    results: &[BorrowedAccessResult<'_>],
    limits: VariableAccessLimits,
    w: &mut writer::Writer<'_>,
) -> Result<(), VariableAccessError> {
    variable_access::borrowed::encode_read_response_with(
        invoke,
        request
            .specification_with_result
            .then_some(request.variables),
        results.len(),
        limits,
        |w| {
            variable_access::borrowed::encode_access_results(
                BorrowedAccessResults::from_slice(results),
                limits,
                w,
            )
        },
        w,
    )
}

pub(super) fn dispatch_one<P: ControlServicePolicy, H: CallerControlGroupHandler<Error = u16>>(
    control: &mut super::CallerMmsControlService<'_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    invoke: u32,
    request: BorrowedMmsRequest<'_>,
    dispatch: &mut ControlDispatch<'_, '_, P, H>,
    output: &mut [u8],
) -> Result<Option<usize>, ControlServiceError> {
    let target = control.binding.oper;
    let association = dispatch.association;
    let handler = &mut *dispatch.handler;
    let mut actuator =
        |op: super::CallerControlOperation<'_>| handler.operate_associated(association, target, op);
    let mut bound = ControlDispatch {
        association: dispatch.association,
        now: dispatch.now,
        max_response_bytes: dispatch.max_response_bytes,
        policy: &mut *dispatch.policy,
        handler: &mut actuator,
        value: &mut *dispatch.value,
        candidates: &mut *dispatch.candidates,
    };
    control.handle(model, invoke, request, &mut bound, output)
}
