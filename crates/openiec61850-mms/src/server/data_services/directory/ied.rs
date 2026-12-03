//! Ready discovery plus the original five-family IED data composition.
use super::{
    BorrowedServerRequest, CallerMmsAccessPolicy, CallerMmsDirectoryDataServiceError,
    CallerMmsDirectoryDataServices, CallerMmsDirectoryLimits, CallerMmsLocalDataServices,
    CallerMmsModelDirectoryPolicy, CallerMmsServiceHandler, CallerNamedListDirectoryPolicy,
    CallerNamedListManagementPolicy,
};
use crate::server::{
    CallerMmsLcbAccessPolicy, CallerMmsLcbGroupService, CallerMmsLcbService,
    CallerMmsProducerDataWorkspace, CallerMmsRcbAccessPolicy, CallerMmsRcbDataError,
    CallerMmsRcbDataFailure, CallerMmsRcbGroupService, CallerMmsRcbService,
    control_service::{
        CallerControlGroupHandler, CallerMmsControlGroup, ControlDispatch,
        ControlGroupAttributesPolicy, ControlServicePolicy,
    },
    setting_group::{
        CallerMmsSettingServiceGroup, CallerSettingGroupDispatch, CallerSettingServicePolicy,
    },
};
/// Original discovery/data or five-family IED refusal; no wire error mapping is inferred.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsIedDirectoryError {
    /// Protected discovery or ordinary data service failed.
    Directory(CallerMmsDirectoryDataServiceError),
    /// Original CO/SGCB/RCB/LCB/model composition failed.
    Ied(CallerMmsRcbDataError),
}
impl core::fmt::Display for CallerMmsIedDirectoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Directory(error) => error.fmt(f),
            Self::Ied(error) => error.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsIedDirectoryError {}
impl<
    P: CallerMmsAccessPolicy
        + CallerNamedListManagementPolicy
        + CallerNamedListDirectoryPolicy
        + CallerMmsModelDirectoryPolicy
        + ControlGroupAttributesPolicy,
> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Compose discovery/schema, original CO/SGCB/RCB/LCB and ordinary data services.
    /// Uses `handle_ied_data` unchanged, including original owner/context validation,
    /// aggregate authorization, whole-reply preflight and indexed mixed Write outcomes.
    /// Ordinary-only Write keeps its original atomic semantics.
    /// Define requests containing virtual RCB members preflight the actual runtime/model
    /// projection before original protected registry management; no Read authority is granted.
    /// The returned adapter pairs directory and complete-PDU quotas and supports `with_information`.
    /// No timer, journal delivery, event publication or transport I/O is implicit. Keep all
    /// original runtimes alive between requests and retire their exact owners explicitly.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Independent original service owners and explicit caller memory"
    )]
    pub fn with_ied_discovery<'a, R, L, S, C, H>(
        &'a mut self,
        directory: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        reports: &'a mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &'a mut CallerMmsLcbGroupService<
            '_,
            '_,
            '_,
            CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
        >,
        settings: &'a mut CallerMmsSettingServiceGroup<'_, '_>,
        setting_dispatch: &'a mut CallerSettingGroupDispatch<'_, '_, S>,
        controls: &'a mut CallerMmsControlGroup<'_, '_, '_>,
        control_dispatch: &'a mut ControlDispatch<'_, '_, C, H>,
        reply: &'a mut [u8],
        workspace: &'a mut CallerMmsProducerDataWorkspace<'_, '_>,
        errors: &'a mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsIedDirectoryError> + 'a,
    >
    where
        R: CallerMmsRcbAccessPolicy + ?Sized,
        L: CallerMmsLcbAccessPolicy,
        S: CallerSettingServicePolicy,
        C: ControlServicePolicy,
        H: CallerControlGroupHandler<Error = u16>,
    {
        self.with_ied_discovery_profile(
            directory,
            directory_limits,
            reports,
            logs,
            settings,
            setting_dispatch,
            controls,
            control_dispatch,
            reply,
            workspace,
            None,
            errors,
        )
    }
    /// Ready common discovery/IED handler with explicit original-owner coordination for SGCB Write.
    /// Uses the same directory/definition/schema and full reply/member/aggregate admission engine.
    /// The coordinator is scoped to one original setting-family member; completed replies must
    /// still be saved for transport retry rather than replaying physical activation.
    /// No publication is inferred for ordinary/CO/RCB/LCB writes.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent original owners and caller workspace"
    )]
    pub fn with_ied_discovery_coordinated<'a, R, L, S, C, H>(
        &'a mut self,
        directory: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        reports: &'a mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &'a mut CallerMmsLcbGroupService<
            '_,
            '_,
            '_,
            CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
        >,
        settings: &'a mut CallerMmsSettingServiceGroup<'_, '_>,
        setting_dispatch: &'a mut CallerSettingGroupDispatch<'_, '_, S>,
        controls: &'a mut CallerMmsControlGroup<'_, '_, '_>,
        control_dispatch: &'a mut ControlDispatch<'_, '_, C, H>,
        reply: &'a mut [u8],
        workspace: &'a mut CallerMmsProducerDataWorkspace<'_, '_>,
        coordinator: &'a mut dyn crate::server::CallerMmsIedSettingCoordinator<R, L>,
        errors: &'a mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsIedDirectoryError> + 'a,
    >
    where
        R: CallerMmsRcbAccessPolicy + ?Sized,
        L: CallerMmsLcbAccessPolicy,
        S: CallerSettingServicePolicy,
        C: ControlServicePolicy,
        H: CallerControlGroupHandler<Error = u16>,
    {
        self.with_ied_discovery_profile(
            directory,
            directory_limits,
            reports,
            logs,
            settings,
            setting_dispatch,
            controls,
            control_dispatch,
            reply,
            workspace,
            Some(coordinator),
            errors,
        )
    }
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "One original discovery/IED engine with optional per-member coordination"
    )]
    fn with_ied_discovery_profile<'a, R, L, S, C, H>(
        &'a mut self,
        directory: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        reports: &'a mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &'a mut CallerMmsLcbGroupService<
            '_,
            '_,
            '_,
            CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
        >,
        settings: &'a mut CallerMmsSettingServiceGroup<'_, '_>,
        setting_dispatch: &'a mut CallerSettingGroupDispatch<'_, '_, S>,
        controls: &'a mut CallerMmsControlGroup<'_, '_, '_>,
        control_dispatch: &'a mut ControlDispatch<'_, '_, C, H>,
        reply: &'a mut [u8],
        workspace: &'a mut CallerMmsProducerDataWorkspace<'_, '_>,
        coordinator: Option<&'a mut dyn crate::server::CallerMmsIedSettingCoordinator<R, L>>,
        errors: &'a mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsIedDirectoryError> + 'a,
    >
    where
        R: CallerMmsRcbAccessPolicy + ?Sized,
        L: CallerMmsLcbAccessPolicy,
        S: CallerSettingServicePolicy,
        C: ControlServicePolicy,
        H: CallerControlGroupHandler<Error = u16>,
    {
        self.with_ied_discovery_source(
            directory,
            directory_limits,
            reports,
            crate::server::rcb_service::LegacyLogs {
                group: Some(logs),
                coordinator,
            },
            settings,
            setting_dispatch,
            controls,
            control_dispatch,
            reply,
            workspace,
            errors,
        )
    }
    /// Ready discovery/common IED handler over scoped original log service views.
    /// Each source operation lends current original services only for that operation; source
    /// publication can then borrow shared journals exclusively at an admitted SGCB member.
    /// Full original quotas, access checks, pure-family batches and reply ownership are retained.
    /// Pass a source by value, or &mut source to inspect/reuse it after the handler is dropped.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "One original discovery/IED engine over scoped source operations"
    )]
    pub fn with_ied_discovery_source<'a, R, A, S, C, H>(
        &'a mut self,
        directory: &'a mut [usize],
        directory_limits: CallerMmsDirectoryLimits,
        reports: &'a mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: A,
        settings: &'a mut CallerMmsSettingServiceGroup<'_, '_>,
        setting_dispatch: &'a mut CallerSettingGroupDispatch<'_, '_, S>,
        controls: &'a mut CallerMmsControlGroup<'_, '_, '_>,
        control_dispatch: &'a mut ControlDispatch<'_, '_, C, H>,
        reply: &'a mut [u8],
        workspace: &'a mut CallerMmsProducerDataWorkspace<'_, '_>,
        errors: &'a mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
    ) -> CallerMmsDirectoryDataServices<
        impl CallerMmsServiceHandler<Error = CallerMmsIedDirectoryError> + 'a,
    >
    where
        R: CallerMmsRcbAccessPolicy + ?Sized,
        A: crate::server::CallerMmsIedLogSource<R> + 'a,
        S: CallerSettingServicePolicy,
        C: ControlServicePolicy,
        H: CallerControlGroupHandler<Error = u16>,
    {
        let mut logs = crate::server::rcb_service::ScopedLogs::<R, _>::new(logs);
        let (directory_limits, limits) = self.directory_profile(directory_limits);
        let handler = move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            if let crate::runner::BorrowedMmsRequest::DefineNamedVariableList(definition) =
                request.value
            {
                let encode = |w: &mut crate::writer::Writer<'_>| {
                    crate::variable_access::named_lists::encode_define_response(
                        request.invoke_id,
                        w,
                    )
                };
                super::super::preflight(output.len().min(limits.max_pdu_size), encode).map_err(
                    |e| CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Rcb(e.into())),
                )?;
                if reports
                    .preflight_definition(
                        self.model,
                        self.association,
                        definition.variables,
                        self.limits,
                        &mut workspace.data,
                    )
                    .map_err(CallerMmsIedDirectoryError::Ied)?
                {
                    let owner = matches!(
                        definition.name,
                        crate::variable_access::ObjectName::AssociationSpecific(_)
                    )
                    .then_some(self.association);
                    self.lists
                        .define_authorized(definition, self.association, owner, true, self.policy)
                        .map_err(|e| {
                            CallerMmsIedDirectoryError::Directory(
                                CallerMmsDirectoryDataServiceError::Data(e.into()),
                            )
                        })?;
                    return crate::writer::encode_into(output, encode).map_err(|e| {
                        CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Rcb(e.into()))
                    });
                }
            }
            if let crate::runner::BorrowedMmsRequest::GetVariableAccessAttributes {
                name,
                limits: types,
            } = request.value
                && let Some(size) = controls
                    .encode_control_attributes(
                        self.model,
                        crate::server::CallerMmsVariableAttributesRequest {
                            invoke_id: request.invoke_id,
                            name,
                            association: self.association,
                        },
                        crate::server::CallerMmsVariableAttributesLimits {
                            types,
                            max_response_bytes: limits.max_pdu_size,
                        },
                        self.policy,
                        output,
                    )
                    .map_err(|e| {
                        CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Control(e))
                    })?
            {
                return Ok(size);
            }
            if let crate::runner::BorrowedMmsRequest::GetVariableAccessAttributes { name, .. } =
                request.value
            {
                use crate::server::rcb_service::LogDataAccess;
                if settings.route(name).is_some() && setting_dispatch.limits.metadata {
                    if setting_dispatch.context.association.id != self.association {
                        return Err(CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Setting(
                            crate::server::setting_group::CallerSettingServiceError::Unsupported,
                        )));
                    }
                    let capacity = output.len().min(limits.max_pdu_size);
                    return settings.handle_mms(self.model, Some(self.lists), request, setting_dispatch, &mut output[..capacity])
                        .map_err(|e| CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Setting(e)))?
                        .ok_or(CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Setting(crate::server::setting_group::CallerSettingServiceError::Unsupported)));
                }
                if logs
                    .target(crate::variable_access::BorrowedVariableSpecification {
                        name,
                        alternate_access: None,
                    })
                    .map_err(|e| CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Lcb(e)))?
                    .is_some()
                {
                    let (_, context) = logs
                        .info()
                        .map_err(|e| {
                            CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Lcb(e))
                        })?
                        .ok_or(CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Lcb(
                            crate::server::CallerMmsLcbServiceError::Binding,
                        )))?;
                    if context.association.id != self.association {
                        return Err(CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Lcb(
                            crate::server::CallerMmsLcbServiceError::Binding,
                        )));
                    }
                    let capacity = output.len().min(limits.max_pdu_size);
                    return logs
                        .handle_service(request, &mut output[..capacity])
                        .map_err(|e| {
                            CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Lcb(e))
                        });
                }
            }
            if let Some(result) =
                self.dispatch_discovery(request, directory, directory_limits, output)
            {
                return result.map_err(CallerMmsIedDirectoryError::Directory);
            }
            if let Some(size) = self
                .handle_ied_data_source(
                    reports,
                    &mut logs.source,
                    settings,
                    setting_dispatch,
                    controls,
                    control_dispatch,
                    reply,
                    request,
                    workspace,
                    errors,
                    output,
                )
                .map_err(CallerMmsIedDirectoryError::Ied)?
            {
                return Ok(size);
            }
            self.handle_service(request, output).map_err(|error| {
                CallerMmsIedDirectoryError::Directory(CallerMmsDirectoryDataServiceError::Data(
                    error,
                ))
            })
        };
        CallerMmsDirectoryDataServices { handler, limits }
    }
}
