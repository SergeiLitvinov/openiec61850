//! Stable per-member Read snapshots followed by protected model/CO authorization and one reply.
use super::{
    Batch, BorrowedMmsRequest, CallerControlGroupHandler, CallerMmsAccessPolicy,
    CallerMmsControlDataWorkspace, CallerMmsControlGroup, CallerMmsModel, ControlDispatch,
    ControlGroupErrorPolicy, ControlGroupFailure, ControlServiceError, ControlServicePolicy,
    Member, Ordinary, VariableAccessLimits, WriteResult, wire, writer,
};
use crate::{
    data::{self, BorrowedData},
    server::CallerMmsReadLimits,
    variable_access::{
        self, BorrowedAccessResult, BorrowedAccessResults, BorrowedReadRequest,
        BorrowedVariableAccess, BorrowedVariableSpecification, BorrowedVariables,
    },
};
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One whole-response preflight before any original list/model/control policy or selection"
)]
pub(super) fn run<
    P: CallerMmsAccessPolicy,
    C: ControlServicePolicy,
    H: CallerControlGroupHandler<Error = u16>,
>(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    group: &mut CallerMmsControlGroup<'_, '_, '_>,
    batch: &Batch<'_>,
    ordinary: &mut Ordinary<'_, '_, P>,
    dispatch: &mut ControlDispatch<'_, '_, C, H>,
    workspace: &mut CallerMmsControlDataWorkspace<'_, '_>,
    errors: &mut impl ControlGroupErrorPolicy,
    encoding: VariableAccessLimits,
    output: &mut [u8],
) -> Result<usize, ControlServiceError> {
    let count = batch.variables.len();
    if workspace.values.len() < count || workspace.errors.len() < count {
        return Err(ControlServiceError::BatchStorage { required: count });
    }
    workspace.errors[..count].fill(None);
    let mut projection = ordinary.limits.read;
    projection.data = wire::data_intersection(projection.data, encoding.data);
    for (index, variable) in batch.variables.iter().enumerate() {
        let staged = if let Some(token) = group.selection_token(variable.name) {
            workspace.values[index]
                .stage(|out| wire::value(BorrowedData::VisibleString(token), encoding.data, out))
        } else {
            workspace.values[index].stage(|out| {
                model
                    .encode_member_projection_into(variable, projection, out)
                    .map_err(ControlServiceError::Model)
            })
        };
        workspace.outcomes[index] = if let Err(error) = staged {
            workspace.errors[index] = Some(error);
            WriteResult::Failure(i64::MIN)
        } else {
            WriteResult::Success
        };
        if workspace.errors[index].is_none() {
            let single = if group.selection_token(variable.name).is_some() {
                let value = data::decode_data_borrowed_with_limits(
                    workspace.values[index]
                        .prepared()
                        .ok_or(ControlServiceError::RequestProfile)?,
                    encoding.data,
                )?;
                writer::measured(|w| {
                    variable_access::borrowed::encode_read_response_with(
                        batch.invoke,
                        None,
                        1,
                        encoding,
                        |w| {
                            variable_access::borrowed::encode_access_results(
                                BorrowedAccessResults::from_slice(&[
                                    BorrowedAccessResult::Success(value),
                                ]),
                                encoding,
                                w,
                            )
                        },
                        w,
                    )
                })?
            } else {
                model
                    .measure_read_response(
                        batch.invoke,
                        BorrowedVariables::from_slice(&[variable]),
                        projection,
                    )
                    .map_err(ControlServiceError::Model)?
            };
            wire::fit(
                single,
                workspace.reply.len().min(dispatch.max_response_bytes),
            )?;
        }
    }
    let required = writer::measured(|w| wire::read(batch, workspace, encoding, true, w))?;
    wire::fit(required, output.len())?;
    batch.authorize(
        ordinary.association,
        ordinary.policy,
        batch.variables.iter().any(|v| !group.routes(v.name, true)),
    )?;
    for (index, variable) in batch.variables.iter().enumerate() {
        let result = if let Some(error) = workspace.errors[index].take() {
            Err(error)
        } else {
            authorize(
                model,
                group,
                batch,
                index,
                variable,
                ordinary,
                dispatch,
                workspace.reply,
                projection,
            )
        };
        workspace.outcomes[index] = match result {
            Ok(()) => WriteResult::Success,
            Err(error) => WriteResult::Failure(errors.failure(ControlGroupFailure {
                operation: batch.operation(),
                index,
                attribute: variable.name,
                error: &error,
            })),
        };
    }
    Ok(writer::encode_into(output, |w| {
        wire::read(batch, workspace, encoding, false, w)
    })?)
}
#[allow(
    clippy::too_many_arguments,
    reason = "Original per-member policy, selector lifecycle and response scratch"
)]
fn authorize<
    P: CallerMmsAccessPolicy,
    C: ControlServicePolicy,
    H: CallerControlGroupHandler<Error = u16>,
>(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    group: &mut CallerMmsControlGroup<'_, '_, '_>,
    batch: &Batch<'_>,
    index: usize,
    variable: BorrowedVariableSpecification<'_>,
    ordinary: &mut Ordinary<'_, '_, P>,
    dispatch: &mut ControlDispatch<'_, '_, C, H>,
    reply: &mut [u8],
    projection: CallerMmsReadLimits,
) -> Result<(), ControlServiceError> {
    let variables = [variable];
    let variables = BorrowedVariables::from_slice(&variables);
    if group.routes(variable.name, true) {
        let request = BorrowedMmsRequest::Read(BorrowedReadRequest {
            variables: BorrowedVariableAccess::ListOfVariables(variables),
            specification_with_result: false,
        });
        let mut bound = ControlDispatch {
            association: dispatch.association,
            now: dispatch.now,
            max_response_bytes: dispatch.max_response_bytes,
            policy: &mut *dispatch.policy,
            handler: &mut *dispatch.handler,
            value: &mut *dispatch.value,
            candidates: &mut *ordinary.candidates,
        };
        group
            .dispatch_member(model, batch.invoke, request, &mut bound, reply)?
            .ok_or(ControlServiceError::RequestProfile)?;
    } else {
        model
            .encode_read_response_authorized_fields(
                batch.invoke,
                variables,
                projection,
                None,
                &mut Member {
                    policy: ordinary.policy,
                    index,
                },
                reply,
            )
            .map_err(ControlServiceError::Model)?;
    }
    Ok(())
}
