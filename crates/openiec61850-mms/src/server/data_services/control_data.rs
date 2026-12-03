//! Explicit per-member CO/data composition over original retained model, lists and policies.
use super::{
    BorrowedServerRequest, CallerMmsDataServiceLimits, CallerMmsLocalDataServices, member::Member,
};
use crate::{
    data::BorrowedDataValues,
    runner::{BorrowedMmsRequest, MmsOperation},
    server::{
        CallerMmsAccessBatch, CallerMmsAccessOperation, CallerMmsAccessPolicy, CallerMmsModel,
        CallerMmsNamedListAccess, CallerMmsWriteBuffer, CallerNamedList, CallerNamedListError,
        control_service::{
            CallerControlGroupHandler, CallerMmsControlGroup, ControlDispatch,
            ControlGroupErrorPolicy, ControlGroupFailure, ControlServiceError,
            ControlServicePolicy,
        },
    },
    variable_access::{
        BorrowedVariableAccess, BorrowedVariables, VariableAccessLimits, WriteResult,
    },
    writer,
};
mod read;
mod wire;
mod write;
/// Scratch for explicit mixed/named-list CO requests. No decoded Data view escapes into
/// configuration lifetimes; Read values are retained in independent caller byte buffers.
pub struct CallerMmsControlDataWorkspace<'work, 'memory> {
    /// One result per resolved member. Read Success selects its staged Data buffer.
    pub outcomes: &'work mut [WriteResult],
    /// One independent Data buffer per Read member; unused for Write.
    pub values: &'work mut [CallerMmsWriteBuffer<'memory>],
    /// One preflight-error slot per Read member; unused for Write. Scratch may change on failure.
    pub errors: &'work mut [Option<ControlServiceError>],
    /// Complete single-member reply scratch, reused without transmitting intermediate replies.
    pub reply: &'work mut [u8],
}
struct Batch<'a> {
    invoke: u32,
    original: BorrowedVariableAccess<'a>,
    variables: BorrowedVariables<'a>,
    values: Option<BorrowedDataValues<'a>>,
    specification: bool,
    list: Option<CallerNamedList<'a>>,
}
impl Batch<'_> {
    fn operation(&self) -> MmsOperation {
        match self.values {
            Some(v) => MmsOperation::Write {
                expected_count: v.len(),
            },
            None => MmsOperation::Read {
                expected_count: self.original.variable_count(),
            },
        }
    }
    fn authorize<P: CallerMmsAccessPolicy>(
        &self,
        association: u64,
        policy: &mut P,
        has_ordinary: bool,
    ) -> Result<(), ControlServiceError> {
        if self.list.as_ref().is_some_and(|list| {
            !policy.authorize_named_list(CallerMmsNamedListAccess {
                operation: if self.values.is_some() {
                    CallerMmsAccessOperation::Write
                } else {
                    CallerMmsAccessOperation::Read
                },
                name: list.definition.name,
                association,
                owner: list.owner,
                variables: list.definition.variables,
            })
        }) || (has_ordinary
            && !policy.authorize_batch(CallerMmsAccessBatch {
                operation: if self.values.is_some() {
                    CallerMmsAccessOperation::Write
                } else {
                    CallerMmsAccessOperation::Read
                },
                variables: self.variables,
                values: self.values,
            }))
        {
            return Err(ControlServiceError::AccessDenied);
        }
        Ok(())
    }
}
struct Ordinary<'work, 'memory, P> {
    association: u64,
    policy: &'work mut P,
    candidates: &'work mut [CallerMmsWriteBuffer<'memory>],
    limits: CallerMmsDataServiceLimits,
}
impl<P: CallerMmsAccessPolicy> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P> {
    /// Opt in to sequential per-member mixed CO/data Read/Write and retained named-list expansion.
    /// Resolve the original list in its association scope and authorize the complete retained list
    /// before any control/data operation. Ordinary members then use existing protected singleton
    /// model operations after one full expanded-batch policy gate; member indices retain their
    /// original expanded positions. Pure CO batches retain their original CO policy profile. CO members use
    /// their original command policy and target-aware actuator. The failure mapper receives the
    /// original resolved member index/name. Earlier successes are not rolled back on later refusal.
    /// Ordinary-only requests return None to preserve the existing atomic ordinary Write profile.
    /// Complete response, request/profile and singleton reply preflight precede all callbacks.
    /// Scratch may change on failure; confirmed reply bytes must be saved before transport retry.
    /// # Errors
    /// Original association, list visibility, aggregate list permission, model/group, request
    /// quotas or complete response/workspace refusal. Per-member failures become response results.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep original list borrow and disjoint retained service owners in one dispatch scope"
    )]
    pub fn handle_control_data<
        C: ControlServicePolicy,
        H: CallerControlGroupHandler<Error = u16>,
    >(
        &mut self,
        group: &mut CallerMmsControlGroup<'_, '_, '_>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut ControlDispatch<'_, '_, C, H>,
        workspace: &mut CallerMmsControlDataWorkspace<'_, '_>,
        errors: &mut impl ControlGroupErrorPolicy,
        output: &mut [u8],
    ) -> Result<Option<usize>, ControlServiceError> {
        if dispatch.association.id != self.association {
            return Err(ControlServiceError::Association);
        }
        let (original, values, specification) = match request.value {
            BorrowedMmsRequest::Read(r) => (r.variables, None, r.specification_with_result),
            BorrowedMmsRequest::Write(w) => (w.variables, Some(w.values), false),
            _ => return Ok(None),
        };
        let list = match original {
            BorrowedVariableAccess::VariableListName(name) => Some(
                self.lists
                    .get(name, self.association)
                    .map_err(ControlServiceError::NamedList)?
                    .ok_or(ControlServiceError::NamedList(
                        CallerNamedListError::NotFound,
                    ))?,
            ),
            BorrowedVariableAccess::ListOfVariables(_) => None,
        };
        let variables = match original {
            BorrowedVariableAccess::ListOfVariables(v) => v,
            BorrowedVariableAccess::VariableListName(_) => {
                list.ok_or(ControlServiceError::RequestProfile)?
                    .definition
                    .variables
            }
        };
        if !variables
            .iter()
            .any(|v| group.routes(v.name, values.is_none()))
        {
            return Ok(None);
        }
        group.validate(self.model)?;
        let encoding = wire::intersection(self.limits.variables, group.limits().variables);
        if variables.len() > encoding.max_items
            || values.is_some_and(|v| v.len() != variables.len())
        {
            return Err(ControlServiceError::RequestProfile);
        }
        if workspace.outcomes.len() < variables.len() {
            return Err(ControlServiceError::BatchStorage {
                required: variables.len(),
            });
        }
        // Validate the complete expanded selection/Data codec profile without allocating a PDU.
        let explicit = BorrowedVariableAccess::ListOfVariables(variables);
        match values {
            Some(values) => {
                writer::measured(|w| {
                    crate::variable_access::requests::encode_write(
                        request.invoke_id,
                        crate::variable_access::BorrowedWriteRequest {
                            variables: explicit,
                            values,
                        },
                        encoding,
                        w,
                    )
                })?;
            }
            None => {
                writer::measured(|w| {
                    crate::variable_access::requests::encode_read(
                        request.invoke_id,
                        crate::variable_access::BorrowedReadRequest {
                            variables: explicit,
                            specification_with_result: false,
                        },
                        encoding,
                        w,
                    )
                })?;
            }
        }
        let batch = Batch {
            invoke: request.invoke_id,
            original,
            variables,
            values,
            specification,
            list,
        };
        let capacity = output
            .len()
            .min(self.limits.read.max_response_bytes)
            .min(dispatch.max_response_bytes);
        let mut ordinary = Ordinary {
            association: self.association,
            policy: &mut *self.policy,
            candidates: &mut *self.buffers.write_scratch,
            limits: self.limits,
        };
        match values {
            Some(_) => write::run(
                self.model,
                group,
                &batch,
                &mut ordinary,
                dispatch,
                workspace,
                errors,
                encoding,
                &mut output[..capacity],
            )
            .map(Some),
            None => read::run(
                self.model,
                group,
                &batch,
                &mut ordinary,
                dispatch,
                workspace,
                errors,
                encoding,
                &mut output[..capacity],
            )
            .map(Some),
        }
    }
}
