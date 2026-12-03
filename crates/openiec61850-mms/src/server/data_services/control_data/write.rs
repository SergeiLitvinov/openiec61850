//! Sequential mixed writes; original selected model and CO engines own each member's admission.
use super::{
    Batch, BorrowedMmsRequest, CallerControlGroupHandler, CallerMmsAccessPolicy,
    CallerMmsControlDataWorkspace, CallerMmsControlGroup, CallerMmsModel, ControlDispatch,
    ControlGroupErrorPolicy, ControlGroupFailure, ControlServiceError, ControlServicePolicy,
    Member, Ordinary, VariableAccessLimits, WriteResult, wire, writer,
};
use crate::{
    data::BorrowedDataValues,
    variable_access::{
        BorrowedVariableAccess, BorrowedVariables, BorrowedWriteRequest, BorrowedWriteResults,
    },
};
#[allow(
    clippy::too_many_arguments,
    reason = "Explicit disjoint original stores, policies and caller response workspace"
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
    let values = batch.values.ok_or(ControlServiceError::RequestProfile)?;
    let outcomes = &mut workspace.outcomes[..count];
    outcomes.fill(WriteResult::Failure(i64::MIN));
    let required = writer::measured(|w| wire::write(batch, outcomes, encoding, w))?;
    wire::fit(required, output.len())?;
    let single = writer::measured(|w| {
        crate::variable_access::borrowed::encode_write_response(
            batch.invoke,
            BorrowedWriteResults::from_slice(&[WriteResult::Failure(i64::MIN)]),
            encoding,
            w,
        )
    })?;
    wire::fit(
        single,
        workspace.reply.len().min(dispatch.max_response_bytes),
    )?;
    batch.authorize(
        ordinary.association,
        ordinary.policy,
        batch.variables.iter().any(|v| !group.routes(v.name, false)),
    )?;
    for (index, (variable, value)) in batch.variables.iter().zip(values.iter()).enumerate() {
        let variables = [variable];
        let variables = BorrowedVariables::from_slice(&variables);
        let values = [value];
        let values = BorrowedDataValues::from_slice(&values);
        let result = if group.routes(variable.name, false) {
            let request = BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(variables),
                values,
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
                .dispatch_member(model, batch.invoke, request, &mut bound, workspace.reply)
                .and_then(|reply| reply.map(|_| ()).ok_or(ControlServiceError::RequestProfile))
        } else {
            model
                .write_selected_authorized_atomic(
                    variables,
                    values,
                    ordinary.limits.write,
                    ordinary.candidates,
                    &mut Member {
                        policy: ordinary.policy,
                        index,
                    },
                )
                .map_err(ControlServiceError::Model)
        };
        outcomes[index] = match result {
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
        wire::write(batch, outcomes, encoding, w)
    })?)
}
