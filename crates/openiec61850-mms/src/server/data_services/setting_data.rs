//! SGCB/data composition using original setting dispatch, model transactions and policies.
use super::{CallerMmsDataServiceLimits, CallerMmsLocalDataServices, limits, member::Member};
use crate::{
    data::{BorrowedData, BorrowedDataValues},
    server::{
        BorrowedServerRequest, CallerMmsAccessBatch, CallerMmsAccessOperation,
        CallerMmsAccessPolicy, CallerMmsAccessRequest, CallerMmsDataServiceError, CallerMmsModel,
        CallerMmsModelError, CallerMmsNamedListAccess, CallerMmsReadLimits,
        CallerMmsServiceHandler, CallerMmsWriteBuffer, CallerNamedList,
        CallerNamedListManagementPolicy,
        setting_group::{
            CallerMmsSettingGroup, CallerMmsSettingServiceGroup, CallerSettingGroupDispatch,
            CallerSettingGroupHandler, CallerSettingGroupWorkspace, CallerSettingServiceActivation,
            CallerSettingServiceDispatch, CallerSettingServiceError, CallerSettingServiceLimits,
            CallerSettingServicePolicy, CallerSettingServiceWorkspace, SettingDataAccess,
        },
    },
    variable_access::{
        BorrowedVariableAccess, BorrowedVariableSpecification, BorrowedVariables, ObjectName,
    },
};
/// One scoped mixed-setting handler's original service refusal. Wire mapping remains explicit.
#[derive(Debug)]
pub enum CallerMmsSettingDataError {
    /// Original setting/mixed operation refusal.
    Setting(CallerSettingServiceError),
    /// Delegated original ordinary/list-management refusal.
    Data(CallerMmsDataServiceError),
}
impl core::fmt::Display for CallerMmsSettingDataError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Setting(e) => e.fmt(f),
            Self::Data(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsSettingDataError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Setting(e) => e,
            Self::Data(e) => e,
        })
    }
}

struct Ordinary<'a, P> {
    policy: &'a mut P,
    association: u64,
    limits: CallerMmsDataServiceLimits,
    read: CallerMmsReadLimits,
}
fn ordinary(name: ObjectName<'_>) -> Result<(), CallerSettingServiceError> {
    // Additional specialized endpoints must be explicitly composed, never bypassed through
    // raw cached values. Non-domain ordinary MMS names retain their original policy contract.
    if let ObjectName::DomainSpecific { item_id, .. } = name
        && matches!(
            item_id.split(|b| *b == b'$').nth(1),
            Some(b"SG" | b"SE" | b"CO" | b"RP" | b"BR" | b"LG")
        )
    {
        return Err(CallerSettingServiceError::Target);
    }
    Ok(())
}
impl<P: CallerMmsAccessPolicy> SettingDataAccess for Ordinary<'_, P> {
    fn authorize_batch(
        &mut self,
        write: bool,
        members: BorrowedVariables<'_>,
        values: Option<BorrowedDataValues<'_>>,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), CallerSettingServiceError> {
        let operation = if write {
            CallerMmsAccessOperation::Write
        } else {
            CallerMmsAccessOperation::Read
        };
        if list.is_some_and(|l| {
            !self.policy.authorize_named_list(CallerMmsNamedListAccess {
                operation,
                name: l.definition.name,
                association: self.association,
                owner: l.owner,
                variables: l.definition.variables,
            })
        }) || !self.policy.authorize_batch(CallerMmsAccessBatch {
            operation,
            variables: members,
            values,
        }) {
            return Err(CallerSettingServiceError::Denied);
        }
        Ok(())
    }
    fn stage_read(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        variable: BorrowedVariableSpecification<'_>,
        buffer: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), CallerSettingServiceError> {
        ordinary(variable.name)?;
        buffer
            .stage(|out| {
                model
                    .get(variable.name)
                    .ok_or(CallerMmsModelError::UnknownObject(0))?
                    .encode_projection_into(variable.alternate_access, self.read, out)
            })
            .map_err(CallerSettingServiceError::Model)
    }
    fn authorize_read(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<(), CallerSettingServiceError> {
        let current = model
            .get(variable.name)
            .ok_or(CallerSettingServiceError::Target)?
            .value()
            .map_err(|error| {
                CallerSettingServiceError::Model(CallerMmsModelError::Value { index, error })
            })?;
        if !self.policy.authorize_member(CallerMmsAccessRequest {
            operation: CallerMmsAccessOperation::Read,
            index,
            variable,
            current,
            proposed: None,
            candidate: None,
        }) {
            return Err(CallerSettingServiceError::Denied);
        }
        Ok(())
    }
    fn write(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        proposed: BorrowedData<'_>,
        buffer: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), CallerSettingServiceError> {
        ordinary(variable.name)?;
        model
            .write_selected_authorized_atomic(
                BorrowedVariables::from_slice(&[variable]),
                BorrowedDataValues::from_slice(&[proposed]),
                self.limits.write,
                core::slice::from_mut(buffer),
                &mut Member {
                    policy: self.policy,
                    index,
                },
            )
            .map_err(CallerSettingServiceError::Model)
    }
}

impl<P: CallerMmsAccessPolicy> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P> {
    fn ordinary_fallback(
        &self,
        request: BorrowedServerRequest<'_>,
        limits: &CallerSettingServiceLimits,
    ) -> Result<(), CallerSettingServiceError> {
        let (access, values) = match request.value {
            crate::runner::BorrowedMmsRequest::Read(r) => (r.variables, None),
            crate::runner::BorrowedMmsRequest::Write(r) => (r.variables, Some(r.values)),
            _ => return Ok(()),
        };
        let members = match access {
            BorrowedVariableAccess::ListOfVariables(v) => v,
            BorrowedVariableAccess::VariableListName(name) => {
                self.lists
                    .get(name, self.association)
                    .map_err(CallerSettingServiceError::NamedList)?
                    .ok_or(CallerSettingServiceError::Target)?
                    .definition
                    .variables
            }
        };
        for variable in members.iter() {
            ordinary(variable.name)?;
        }
        // The ordinary transaction keeps its own overlay profile. Validate the entire expanded
        // request against the paired codec too, including direct typed-handler calls.
        crate::writer::measured(|w| match values {
            Some(values) => crate::variable_access::requests::encode_write(
                request.invoke_id,
                crate::variable_access::BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(members),
                    values,
                },
                limits.services.services.variables,
                w,
            ),
            None => crate::variable_access::requests::encode_read(
                request.invoke_id,
                crate::variable_access::BorrowedReadRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(members),
                    specification_with_result: false,
                },
                limits.services.services.variables,
                w,
            ),
        })?;
        Ok(())
    }
    /// Paired limits for a scoped setting/data handler and its typed adapter. Intersects both
    /// original encoding/Data/projection/response profiles; branch Read requires both opt-ins.
    pub fn setting_data_limits(
        &self,
        mut settings: CallerSettingServiceLimits,
    ) -> CallerSettingServiceLimits {
        settings.services.services.variables =
            limits::intersection(settings.services.services.variables, self.limits.variables);
        settings.services.max_pdu_size = settings
            .services
            .max_pdu_size
            .min(self.limits.read.max_response_bytes);
        settings.read.data = limits::data_intersection(settings.read.data, self.limits.read.data);
        settings.read.max_response_bytes = settings
            .read
            .max_response_bytes
            .min(self.limits.read.max_response_bytes);
        settings.read.max_projection_work = settings
            .read
            .max_projection_work
            .min(self.limits.read.max_projection_work);
        settings.read.allow_branch_structure &= self.limits.read.allow_branch_structure;
        settings
    }
    /// Compose one bound SGCB with ordinary Read/Write over this exact model and registry.
    /// Ordinary-only traffic returns None, retaining the original atomic ordinary Write profile.
    /// Mixed Write is sequential per member; earlier effects survive later failures. Full response
    /// capacity precedes callbacks/mutation. Both original policies admit the complete mixed batch
    /// and named list; member callbacks retain original expanded indices and exact selections.
    /// Foreign SG/SE/CO/RP/BR/LG rows are refused rather than served through cached raw data.
    /// Activation uses the supplied original model/event/history strategy. No ordinary report or
    /// journal publication is inferred. Save completed replies before transport retries.
    /// # Errors
    /// Association, complete profile/workspace/response, list visibility or aggregate/Read denial;
    /// Write member failures use the explicit finite setting profile.
    pub fn handle_setting_data<
        const N: usize,
        S: CallerSettingServicePolicy,
        H: CallerSettingGroupHandler<Error = u16>,
        A: CallerSettingServiceActivation<N, H>,
    >(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut CallerSettingServiceDispatch<'_, '_, S, H>,
        activation: &mut A,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError> {
        if dispatch.context.association.id != self.association {
            return Err(CallerSettingServiceError::Denied);
        }
        let limits = self.setting_data_limits(dispatch.limits);
        let mut bound = CallerSettingServiceDispatch {
            context: dispatch.context,
            policy: &mut *dispatch.policy,
            handler: &mut *dispatch.handler,
            workspace: CallerSettingServiceWorkspace {
                targets: &mut *dispatch.workspace.targets,
                reads: &mut *dispatch.workspace.reads,
                candidates: &mut *dispatch.workspace.candidates,
                results: &mut *dispatch.workspace.results,
            },
            limits,
            failures: dispatch.failures,
        };
        let mut data = Ordinary {
            policy: &mut *self.policy,
            association: self.association,
            limits: self.limits,
            read: limits.read,
        };
        runtime.handle_mms_data::<N, S, H, A>(
            self.model,
            Some(self.lists),
            request,
            &mut bound,
            activation,
            Some(&mut data),
            output,
        )
    }
    fn handle_ordinary_setting_fallback(
        &mut self,
        request: BorrowedServerRequest<'_>,
        paired: &CallerSettingServiceLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsSettingDataError>
    where
        P: CallerNamedListManagementPolicy,
    {
        self.ordinary_fallback(request, paired)
            .map_err(CallerMmsSettingDataError::Setting)?;
        let mut limits = self.limits;
        limits.variables = paired.services.services.variables;
        limits.read = paired.read;
        limits.read.max_response_bytes = limits
            .read
            .max_response_bytes
            .min(paired.services.max_pdu_size);
        let mut ordinary = CallerMmsLocalDataServices::new(
            self.model,
            self.lists,
            self.association,
            self.policy,
            super::CallerMmsDataServiceBuffers {
                write_scratch: &mut *self.buffers.write_scratch,
                write_results: &mut *self.buffers.write_results,
            },
            limits,
        )
        .map_err(CallerMmsSettingDataError::Data)?;
        ordinary
            .handle_service(request, output)
            .map_err(CallerMmsSettingDataError::Data)
    }
    /// Ready typed handler with setting/mixed routing followed by original ordinary/list services.
    /// Use setting_data_limits(dispatch.limits).services for the adapter. Drop this scope before
    /// updating context/workspaces. Association admission and negative mappings remain explicit.
    pub fn setting_data_service<
        'a,
        const N: usize,
        S: CallerSettingServicePolicy + 'a,
        H: CallerSettingGroupHandler<Error = u16> + 'a,
        A: CallerSettingServiceActivation<N, H> + 'a,
    >(
        &'a mut self,
        runtime: &'a mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        dispatch: &'a mut CallerSettingServiceDispatch<'_, '_, S, H>,
        activation: &'a mut A,
    ) -> impl CallerMmsServiceHandler<Error = CallerMmsSettingDataError> + 'a
    where
        P: CallerNamedListManagementPolicy,
    {
        move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            if let Some(used) = self
                .handle_setting_data::<N, S, H, A>(runtime, request, dispatch, activation, output)
                .map_err(CallerMmsSettingDataError::Setting)?
            {
                return Ok(used);
            }
            let paired = self.setting_data_limits(dispatch.limits);
            self.handle_ordinary_setting_fallback(request, &paired, output)
        }
    }
    /// Compose a heterogeneous SGCB group and ordinary data on this exact model/registry.
    /// The same complete-response preflight, original indices, dual list/batch policies and
    /// sequential mixed Write contract apply as in handle_setting_data. Each SGCB retains its
    /// own original actuator/publication strategy. Ordinary-only requests return None.
    /// # Errors
    /// Association, table/model, request/response/workspace/list/Read or aggregate-policy refusal.
    pub fn handle_setting_groups<S: CallerSettingServicePolicy>(
        &mut self,
        group: &mut CallerMmsSettingServiceGroup<'_, '_>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut CallerSettingGroupDispatch<'_, '_, S>,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError> {
        if dispatch.context.association.id != self.association {
            return Err(CallerSettingServiceError::Denied);
        }
        let limits = self.setting_data_limits(dispatch.limits);
        let mut bound = CallerSettingGroupDispatch {
            context: dispatch.context,
            policy: &mut *dispatch.policy,
            limits,
            failures: dispatch.failures,
            workspace: CallerSettingGroupWorkspace {
                owners: &mut *dispatch.workspace.owners,
                service: CallerSettingServiceWorkspace {
                    targets: &mut *dispatch.workspace.service.targets,
                    reads: &mut *dispatch.workspace.service.reads,
                    candidates: &mut *dispatch.workspace.service.candidates,
                    results: &mut *dispatch.workspace.service.results,
                },
            },
        };
        let mut data = Ordinary {
            policy: &mut *self.policy,
            association: self.association,
            limits: self.limits,
            read: limits.read,
        };
        group.handle_data(
            self.model,
            Some(self.lists),
            request,
            &mut bound,
            Some(&mut data),
            output,
        )
    }
    /// Ready typed group/data handler. Use setting_data_limits(dispatch.limits).services for its
    /// adapter; unrelated ordinary/list requests keep the original protected handler and narrowed
    /// paired limits. Drop the scope before changing context or engineering/table resources.
    pub fn setting_groups_service<'a, S: CallerSettingServicePolicy + 'a>(
        &'a mut self,
        group: &'a mut CallerMmsSettingServiceGroup<'_, '_>,
        dispatch: &'a mut CallerSettingGroupDispatch<'_, '_, S>,
    ) -> impl CallerMmsServiceHandler<Error = CallerMmsSettingDataError> + 'a
    where
        P: CallerNamedListManagementPolicy,
    {
        move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            if let Some(used) = self
                .handle_setting_groups(group, request, dispatch, output)
                .map_err(CallerMmsSettingDataError::Setting)?
            {
                return Ok(used);
            }
            let paired = self.setting_data_limits(dispatch.limits);
            self.handle_ordinary_setting_fallback(request, &paired, output)
        }
    }
}
