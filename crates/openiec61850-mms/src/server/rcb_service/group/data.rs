//! Explicit mixed RCB/data profile over the original model, policies and report runtime.
use super::{
    BorrowedAccessResult, BorrowedAccessResults, BorrowedData, BorrowedDataValues,
    BorrowedMmsRequest, BorrowedServerRequest, BorrowedVariableAccess, BorrowedVariables,
    BorrowedWriteResults, CallerMmsRcbAccessPolicy, CallerMmsRcbGroupService,
    CallerMmsRcbGroupTarget, CallerMmsRcbService, CallerRcbValue, Error, ScalarSource,
    ServerServiceLimits, WriteResult, preflight, variable_access, writer,
};
use crate::server::control_service::ControlServiceError;
use crate::server::setting_group::CallerSettingServiceError;
mod coordinated;
mod source;
use crate::{
    data,
    server::{
        CallerMmsAccessBatch, CallerMmsAccessOperation, CallerMmsAccessPolicy,
        CallerMmsAccessRequest, CallerMmsDataServiceLimits, CallerMmsLcbGroupTarget,
        CallerMmsLcbServiceError, CallerMmsModel, CallerMmsModelError, CallerMmsNamedListAccess,
        CallerMmsRcbServiceContext, CallerMmsWriteBuffer, CallerNamedList, CallerNamedListRegistry,
        data_services::{limits, member::Member},
    },
    variable_access::{BorrowedVariableSpecification, ObjectName, VariableAccessLimits},
};
pub use coordinated::{
    CallerMmsIedSettingCoordinator, CallerMmsSettingDataSets, CallerMmsSettingWrite,
};
pub use source::CallerMmsIedLogSource;
pub(in crate::server) use source::{LegacyLogs, ScopedLogs};

/// Original RCB or ordinary model refusal; wire mapping remains application-selected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsRcbDataError {
    /// Original scalar/runtime/policy/codec refusal.
    Rcb(Error),
    /// Original protected model/projection/policy refusal.
    Model(CallerMmsModelError),
    /// Original LogControl/journal/selection/policy refusal in producer composition.
    Lcb(CallerMmsLcbServiceError),
    /// Original SGCB binding, edit lifecycle, policy or activation refusal.
    Setting(CallerSettingServiceError),
    /// Original CO binding, selector, command, actuator or retained outcome refusal.
    Control(ControlServiceError),
}
impl core::fmt::Display for CallerMmsRcbDataError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Rcb(e) => e.fmt(f),
            Self::Model(e) => e.fmt(f),
            Self::Lcb(e) => e.fmt(f),
            Self::Setting(e) => e.fmt(f),
            Self::Control(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsRcbDataError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(match self {
            Self::Rcb(e) => e,
            Self::Model(e) => e,
            Self::Lcb(e) => e,
            Self::Setting(e) => e,
            Self::Control(e) => e,
        })
    }
}
impl From<ControlServiceError> for CallerMmsRcbDataError {
    fn from(e: ControlServiceError) -> Self {
        Self::Control(e)
    }
}
pub(in crate::server) trait ControlDataComposition {
    fn selects(&self, variable: BorrowedVariableSpecification<'_>) -> bool;
    fn authorize_read(
        &mut self,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        current: BorrowedData<'_>,
    ) -> Result<(), ControlServiceError>;
    fn info(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        bindings: bool,
    ) -> Result<Option<(ServerServiceLimits, CallerMmsRcbServiceContext)>, ControlServiceError>;
    fn owns(&self, variable: BorrowedVariableSpecification<'_>, read: bool) -> bool;
    fn stage_read(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        variable: BorrowedVariableSpecification<'_>,
        encoding: VariableAccessLimits,
        projection: crate::server::CallerMmsReadLimits,
        output: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), ControlServiceError>;
    fn preflight_write(
        &self,
        invoke: u32,
        encoding: VariableAccessLimits,
    ) -> Result<(), ControlServiceError>;
    fn authorize_batch(
        &mut self,
        write: bool,
        count: usize,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), ControlServiceError>;
    fn dispatch(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        invoke: u32,
        variable: BorrowedVariableSpecification<'_>,
        value: Option<BorrowedData<'_>>,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
    ) -> Result<(), ControlServiceError>;
}
impl From<CallerSettingServiceError> for CallerMmsRcbDataError {
    fn from(e: CallerSettingServiceError) -> Self {
        Self::Setting(e)
    }
}
pub(in crate::server) trait SettingDataComposition {
    fn info(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        write: bool,
    ) -> Result<Option<(ServerServiceLimits, CallerMmsRcbServiceContext)>, CallerSettingServiceError>;
    fn resolve(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        members: BorrowedVariables<'_>,
        write: bool,
    ) -> Result<usize, CallerSettingServiceError>;
    fn owns(&self, index: usize) -> bool;
    fn stage(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        output: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), CallerSettingServiceError>;
    fn authorize_batch(
        &mut self,
        write: bool,
        count: usize,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), CallerSettingServiceError>;
    fn authorize_read(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<(), CallerSettingServiceError>;
    fn write(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        value: BorrowedData<'_>,
        publication: Option<&mut dyn crate::server::setting_group::CallerSettingPublication>,
    ) -> Result<(), CallerSettingServiceError>;
}
impl From<Error> for CallerMmsRcbDataError {
    fn from(e: Error) -> Self {
        Self::Rcb(e)
    }
}
impl From<CallerMmsLcbServiceError> for CallerMmsRcbDataError {
    fn from(e: CallerMmsLcbServiceError) -> Self {
        Self::Lcb(e)
    }
}
/// Bounded scratch for joint RCB/LCB/ordinary dispatch through one encoder and policy pipeline.
pub struct CallerMmsProducerDataWorkspace<'work, 'memory> {
    /// Common copied RCB routing, staged Read values and Write outcomes.
    pub data: CallerMmsRcbDataWorkspace<'work, 'memory>,
    /// One copied optional original LCB target per expanded request member.
    pub logs: &'work mut [Option<CallerMmsLcbGroupTarget>],
}
pub(in crate::server) trait LogDataAccess {
    fn info(
        &mut self,
    ) -> Result<Option<(ServerServiceLimits, CallerMmsRcbServiceContext)>, CallerMmsLcbServiceError>;
    fn target(
        &mut self,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<Option<CallerMmsLcbGroupTarget>, CallerMmsLcbServiceError>;
    fn stage(
        &mut self,
        variable: BorrowedVariableSpecification<'_>,
        output: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), CallerMmsLcbServiceError>;
    fn authorize_batch(
        &mut self,
        targets: &[Option<CallerMmsLcbGroupTarget>],
        write: bool,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), CallerMmsLcbServiceError>;
    fn authorize_read(
        &mut self,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<(), CallerMmsLcbServiceError>;
    fn write(
        &mut self,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        value: BorrowedData<'_>,
    ) -> Result<(), CallerMmsLcbServiceError>;
    fn pure(
        &mut self,
        request: BorrowedServerRequest<'_>,
        list: Option<CallerNamedList<'_>>,
        encoding: VariableAccessLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsLcbServiceError>;
}
impl From<CallerMmsModelError> for CallerMmsRcbDataError {
    fn from(e: CallerMmsModelError) -> Self {
        Self::Model(e)
    }
}
impl From<variable_access::VariableAccessError> for CallerMmsRcbDataError {
    fn from(e: variable_access::VariableAccessError) -> Self {
        Self::Rcb(Error::Codec(e))
    }
}
/// Indexed mixed Write or CO selection Read refusal; earlier successes remain committed.
#[derive(Debug)]
pub struct CallerMmsRcbDataFailure<'a> {
    /// Original expanded member position.
    pub index: usize,
    /// Exact original requested name.
    pub name: ObjectName<'a>,
    /// Original local refusal for explicit MMS failure mapping.
    pub error: &'a CallerMmsRcbDataError,
}
/// Independent bounded scratch; no request pointer is retained in any slot.
pub struct CallerMmsRcbDataWorkspace<'work, 'memory> {
    /// One copied optional RCB target per expanded member; None is ordinary data.
    pub targets: &'work mut [Option<CallerMmsRcbGroupTarget>],
    /// One independent encoded value per Read member; unused by Write.
    pub reads: &'work mut [CallerMmsWriteBuffer<'memory>],
    /// One outcome per Write member; also required per Read member when configured CO names participate.
    pub results: &'work mut [WriteResult],
}
fn ordinary(variable: BorrowedVariableSpecification<'_>, write: bool) -> Result<(), Error> {
    if let ObjectName::DomainSpecific { item_id, .. } = variable.name {
        let mut parts = item_id.split(|b| *b == b'$');
        let _ = parts.next();
        let fc = parts.next();
        if matches!(fc, Some(b"CO" | b"RP" | b"BR" | b"LG" | b"SG" | b"SE"))
            || (fc == Some(b"SP") && parts.next() == Some(b"SGCB"))
            || (write && fc == Some(b"CF") && item_id.ends_with(b"$ctlModel"))
        {
            return Err(Error::Access);
        }
    }
    Ok(())
}
pub(super) fn read_wire(
    id: u32,
    access: Option<BorrowedVariableAccess<'_>>,
    reads: &[CallerMmsWriteBuffer<'_>],
    encoding: VariableAccessLimits,
    outcomes: Option<&[WriteResult]>,
    worst: bool,
    w: &mut writer::Writer<'_>,
) -> Result<(), variable_access::VariableAccessError> {
    variable_access::borrowed::encode_read_response_with(
        id,
        access,
        reads.len(),
        encoding,
        |w| {
            for (index, slot) in reads.iter().enumerate() {
                let bytes =
                    slot.prepared()
                        .ok_or(variable_access::VariableAccessError::MissingField(
                            "staged RCB/data",
                        ))?;
                let value = data::decode_data_borrowed_with_limits(bytes, encoding.data)?;
                let success = BorrowedAccessResult::Success(value);
                let failure = BorrowedAccessResult::Failure(i64::MIN);
                let result = if worst {
                    let measure = |result| {
                        writer::measured(|w| {
                            variable_access::borrowed::encode_access_results(
                                BorrowedAccessResults::from_slice(&[result]),
                                encoding,
                                w,
                            )
                        })
                    };
                    if measure(failure)? > measure(success)? {
                        failure
                    } else {
                        success
                    }
                } else {
                    match outcomes.map(|r| r[index]) {
                        Some(WriteResult::Failure(code)) => BorrowedAccessResult::Failure(code),
                        _ => success,
                    }
                };
                variable_access::borrowed::encode_access_results(
                    BorrowedAccessResults::from_slice(&[result]),
                    encoding,
                    w,
                )?;
            }
            Ok(())
        },
        w,
    )
}
impl<R: CallerMmsRcbAccessPolicy + ?Sized>
    CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>>
{
    pub(super) fn data_target(
        &self,
        variable: BorrowedVariableSpecification<'_>,
        limits: &ServerServiceLimits,
    ) -> Option<CallerMmsRcbGroupTarget> {
        // Recognize exact owned names even when the member's AlternateAccess must be refused.
        let plain = BorrowedVariableSpecification {
            name: variable.name,
            alternate_access: None,
        };
        self.endpoints
            .iter()
            .enumerate()
            .find_map(|(endpoint, service)| {
                let target = super::resolve_read(
                    service.binding.reference,
                    plain,
                    limits.services.variables,
                )
                .ok()?;
                Some(CallerMmsRcbGroupTarget { endpoint, target })
            })
    }
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Keep disjoint original model/list/runtime owners under one complete response admission"
    )]
    pub(in crate::server) fn handle_data<
        P: CallerMmsAccessPolicy,
        L: crate::server::CallerMmsLcbAccessPolicy,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        association: u64,
        policy: &mut P,
        data_limits: CallerMmsDataServiceLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        request: BorrowedServerRequest<'_>,
        workspace: &mut CallerMmsRcbDataWorkspace<'_, '_>,
        logs: Option<
            &mut crate::server::CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                crate::server::CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
            >,
        >,
        log_targets: &mut [Option<CallerMmsLcbGroupTarget>],
        settings: Option<&mut dyn SettingDataComposition>,
        controls: Option<&mut dyn ControlDataComposition>,
        coordinator: Option<&mut dyn CallerMmsIedSettingCoordinator<R, L>>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        let installed = logs.is_some() || coordinator.is_some();
        let mut source = LegacyLogs {
            group: logs,
            coordinator,
        };
        self.handle_data_source(
            model,
            lists,
            association,
            policy,
            data_limits,
            candidates,
            request,
            workspace,
            installed.then_some(&mut source),
            log_targets,
            settings,
            controls,
            errors,
            output,
        )
    }
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "One original common service engine with scoped source operations"
    )]
    pub(in crate::server) fn handle_data_source<
        P: CallerMmsAccessPolicy,
        S: CallerMmsIedLogSource<R> + ?Sized,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        association: u64,
        policy: &mut P,
        data_limits: CallerMmsDataServiceLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        request: BorrowedServerRequest<'_>,
        workspace: &mut CallerMmsRcbDataWorkspace<'_, '_>,
        logs: Option<&mut S>,
        log_targets: &mut [Option<CallerMmsLcbGroupTarget>],
        mut settings: Option<&mut dyn SettingDataComposition>,
        mut controls: Option<&mut dyn ControlDataComposition>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        let mut scopes = logs.map(ScopedLogs::<R, _>::new);
        let mut logs = scopes.as_mut();
        let (access, values, specification) = match request.value {
            BorrowedMmsRequest::Read(r) => (r.variables, None, r.specification_with_result),
            BorrowedMmsRequest::Write(w) => (w.variables, Some(w.values), false),
            _ => return Ok(None),
        };
        let rcb = if self.endpoints.is_empty() {
            None
        } else {
            Some((self.service_limits()?, self.endpoints[0].context))
        };
        let log = match logs.as_deref_mut() {
            Some(logs) => logs.info()?,
            None => None,
        };
        let setting = match settings.as_ref() {
            Some(settings) => settings.info(model, values.is_some())?,
            None => None,
        };
        if rcb.is_none() && log.is_none() && setting.is_none() && controls.is_none() {
            return Ok(None);
        }
        let list = match access {
            BorrowedVariableAccess::VariableListName(name) => Some(
                lists
                    .get(name, association)
                    .map_err(Error::NamedList)?
                    .ok_or(Error::Access)?,
            ),
            BorrowedVariableAccess::ListOfVariables(_) => None,
        };
        let variables = match access {
            BorrowedVariableAccess::ListOfVariables(v) => v,
            BorrowedVariableAccess::VariableListName(_) => {
                list.ok_or(Error::Access)?.definition.variables
            }
        };
        let control = match controls.as_ref() {
            Some(controls) => {
                // No CO value/selection is read by an unrelated Read. Preserve original
                // table/model identity and all combined limits, without reparsing every
                // Oper/SBOw/Cancel contract on each ordinary process observation.
                // CO reads and every Write retain full current-model contract validation.
                let bindings = values.is_some()
                    || variables
                        .iter()
                        .any(|v| controls.owns(v, true) || controls.selects(v));
                controls.info(model, bindings)?
            }
            None => None,
        };
        let Some((mut limits, context)) = rcb.or(log).or(setting).or(control) else {
            if controls.is_some() {
                let members = match access {
                    BorrowedVariableAccess::ListOfVariables(v) => v,
                    BorrowedVariableAccess::VariableListName(name) => {
                        lists
                            .get(name, association)
                            .map_err(Error::NamedList)?
                            .ok_or(Error::Access)?
                            .definition
                            .variables
                    }
                };
                for variable in members.iter() {
                    ordinary(variable, values.is_some())?;
                }
            }
            return Ok(None);
        };
        if context.association.id != association {
            return Err(Error::Binding.into());
        }
        if let (Some((_, a)), Some((l, b))) = (rcb, log) {
            if a.association != b.association || a.now != b.now {
                return Err(Error::Binding.into());
            }
            limits.services.variables =
                limits::intersection(limits.services.variables, l.services.variables);
            limits.max_pdu_size = limits.max_pdu_size.min(l.max_pdu_size);
        }
        if let Some((l, c)) = setting {
            if c.association != context.association || c.now != context.now {
                return Err(Error::Binding.into());
            }
            limits.services.variables =
                limits::intersection(limits.services.variables, l.services.variables);
            limits.max_pdu_size = limits.max_pdu_size.min(l.max_pdu_size);
        }
        if let Some((l, c)) = control {
            if c.association != context.association || c.now != context.now {
                return Err(ControlServiceError::Association.into());
            }
            limits.services.variables =
                limits::intersection(limits.services.variables, l.services.variables);
            limits.max_pdu_size = limits.max_pdu_size.min(l.max_pdu_size);
        }
        let owned = variables
            .iter()
            .filter(|v| self.data_target(*v, &limits).is_some())
            .count();
        let mut owned_logs = 0;
        if let Some(logs) = logs.as_deref_mut() {
            if log_targets.len() < variables.len() {
                return Err(Error::Workspace.into());
            }
            for (index, variable) in variables.iter().enumerate() {
                log_targets[index] = logs.target(variable)?;
                owned_logs += usize::from(log_targets[index].is_some());
            }
        }
        let owned_settings = match settings.as_deref_mut() {
            Some(settings) => settings.resolve(model, variables, values.is_some())?,
            None => 0,
        };
        let owned_controls = controls.as_ref().map_or(0, |c| {
            variables
                .iter()
                .filter(|v| c.owns(*v, values.is_none()))
                .count()
        });
        let ordinary_only =
            owned == 0 && owned_logs == 0 && owned_settings == 0 && owned_controls == 0;
        let publish_process = values.is_some()
            && logs
                .as_ref()
                .is_some_and(|logs| logs.source.coordinates_process());
        if ordinary_only && !publish_process {
            if controls.is_some() {
                // The complete IED router must not delegate unsupported specialized names
                // to an ordinary cache just because no supported endpoint claimed them.
                // Legacy partial-family handlers retain their explicit delegation contract.
                for variable in variables.iter() {
                    ordinary(variable, values.is_some())?;
                }
            }
            return Ok(None);
        }
        let mut encoding = limits::intersection(limits.services.variables, data_limits.variables);
        if values.is_none() {
            encoding.data = limits::data_intersection(encoding.data, data_limits.read.data);
        }
        let cap = output
            .len()
            .min(limits.max_pdu_size)
            .min(data_limits.read.max_response_bytes);
        let output = &mut output[..cap];
        // Both pure and mixed operations honor the narrowed expanded request profile.
        writer::measured(|w| match values {
            Some(values) => variable_access::requests::encode_write(
                request.invoke_id,
                variable_access::BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(variables),
                    values,
                },
                encoding,
                w,
            ),
            None => variable_access::requests::encode_read(
                request.invoke_id,
                variable_access::BorrowedReadRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(variables),
                    specification_with_result: false,
                },
                encoding,
                w,
            ),
        })?;
        if owned == variables.len() {
            // Pure RCB retains its original all-endpoint atomic admission and policies.
            self.resolve(variables, &limits)?;
            if values.is_none() {
                let source = super::Values {
                    endpoints: self.endpoints,
                    targets: &self.workspace.targets[..variables.len()],
                };
                for target in source.targets {
                    self.endpoints[target.endpoint].validate_target(target.target)?;
                }
                preflight(cap, |w| {
                    variable_access::borrowed::encode_read_response_with::<
                        variable_access::VariableAccessError,
                    >(
                        request.invoke_id,
                        specification.then_some(access),
                        variables.len(),
                        encoding,
                        |w| source.encode(encoding, w),
                        w,
                    )
                })?;
            } else {
                preflight(cap, |w| {
                    variable_access::borrowed::encode_write_response(
                        request.invoke_id,
                        BorrowedWriteResults::from_slice(&[WriteResult::Success]),
                        encoding,
                        w,
                    )
                })?;
            }
            return self
                .dispatch(request, list, output)
                .map(Some)
                .map_err(Into::into);
        }
        let count = variables.len();
        if owned_logs == count {
            return logs
                .as_deref_mut()
                .expect("resolved LCB owner")
                .pure(request, list, encoding, output)
                .map(Some)
                .map_err(Into::into);
        }
        if workspace.targets.len() < count
            || (values.is_some() && workspace.results.len() < count)
            || (values.is_none() && workspace.reads.len() < count)
            || (owned_controls != 0 && workspace.results.len() < count)
        {
            return Err(Error::Workspace.into());
        }
        for (slot, variable) in workspace.targets.iter_mut().zip(variables.iter()) {
            *slot = self.data_target(variable, &limits);
        }
        let mut projection = data_limits.read;
        projection.data = limits::data_intersection(projection.data, encoding.data);
        if values.is_some() && owned_controls != 0 {
            controls
                .as_ref()
                .expect("resolved CO owner")
                .preflight_write(request.invoke_id, encoding)?;
        }
        if values.is_some() {
            workspace.results[..count].fill(WriteResult::Failure(i64::MIN));
            preflight(cap, |w| {
                variable_access::borrowed::encode_write_response(
                    request.invoke_id,
                    BorrowedWriteResults::from_slice(&workspace.results[..count]),
                    encoding,
                    w,
                )
            })?;
        } else {
            for (index, ((variable, target), slot)) in variables
                .iter()
                .zip(&workspace.targets[..count])
                .zip(&mut workspace.reads[..count])
                .enumerate()
            {
                if let Some(target) = target {
                    if variable.alternate_access.is_some() {
                        return Err(Error::Access.into());
                    }
                    let endpoint = &self.endpoints[target.endpoint];
                    endpoint.validate_target(target.target)?;
                    slot.stage(|out| {
                        endpoint.with_value(target.target, |value| {
                            data::encode_data_into_with_limits(value, encoding.data, out)
                                .map_err(variable_access::VariableAccessError::from)
                        })
                    })?;
                } else if logs.is_some() && log_targets[index].is_some() {
                    logs.as_deref_mut()
                        .expect("resolved LCB owner")
                        .stage(variable, slot)?;
                } else if settings.as_ref().is_some_and(|s| s.owns(index)) {
                    settings
                        .as_deref()
                        .expect("resolved settings owner")
                        .stage(model, index, variable, slot)?;
                } else if controls.as_ref().is_some_and(|c| c.owns(variable, true)) {
                    controls.as_ref().expect("resolved CO owner").stage_read(
                        model,
                        request.invoke_id,
                        variable,
                        encoding,
                        projection,
                        slot,
                    )?;
                } else {
                    ordinary(variable, false)?;
                    slot.stage(|out| {
                        model.encode_member_projection_into(variable, projection, out)
                    })?;
                }
            }
            preflight(cap, |w| {
                read_wire(
                    request.invoke_id,
                    specification.then_some(access),
                    &workspace.reads[..count],
                    encoding,
                    None,
                    owned_controls != 0,
                    w,
                )
            })?;
        }
        let operation = if values.is_some() {
            CallerMmsAccessOperation::Write
        } else {
            CallerMmsAccessOperation::Read
        };
        let cached_controls = values.is_none()
            && controls
                .as_ref()
                .is_some_and(|c| variables.iter().any(|v| c.owns(v, true) && !c.selects(v)));
        if (count > owned + owned_logs + owned_settings + owned_controls || cached_controls)
            && (list.is_some_and(|list| {
                !policy.authorize_named_list(CallerMmsNamedListAccess {
                    operation,
                    name: list.definition.name,
                    association,
                    owner: list.owner,
                    variables: list.definition.variables,
                })
            }) || !policy.authorize_batch(CallerMmsAccessBatch {
                operation,
                variables,
                values,
            }))
        {
            return Err(CallerMmsModelError::AccessDenied { index: None }.into());
        }
        for (index, endpoint) in self.endpoints.iter_mut().enumerate() {
            if !workspace.targets[..count]
                .iter()
                .flatten()
                .any(|t| t.endpoint == index)
            {
                continue;
            }
            if list.is_some_and(|list| {
                !endpoint
                    .policy
                    .authorize_named_list(endpoint.context, values.is_some(), list)
            }) || !endpoint
                .policy
                .authorize_batch(endpoint.context, values.is_some(), count)
            {
                return Err(Error::Denied(None).into());
            }
        }
        if owned_logs != 0 {
            logs.as_deref_mut()
                .expect("resolved LCB owner")
                .authorize_batch(&log_targets[..count], values.is_some(), list)?;
        }
        if owned_settings != 0 {
            settings
                .as_deref_mut()
                .expect("resolved settings owner")
                .authorize_batch(values.is_some(), count, list)?;
        }
        if owned_controls != 0 {
            controls
                .as_deref_mut()
                .expect("resolved CO owner")
                .authorize_batch(values.is_some(), count, list)?;
        }
        if let Some(values) = values {
            if ordinary_only && publish_process {
                for variable in variables.iter() {
                    ordinary(variable, true)?;
                }
                let prepared = model.prepare_selected_authorized_write(
                    variables,
                    values,
                    data_limits.write,
                    candidates,
                    &mut crate::server::data_services::member::AdmittedBatch(policy),
                )?;
                logs.as_deref_mut()
                    .expect("original process log source")
                    .source
                    .write_process(prepared)?;
                workspace.results[..count].fill(WriteResult::Success);
            } else {
                for (index, (variable, value)) in variables.iter().zip(values.iter()).enumerate() {
                    let result = if let Some(target) = workspace.targets[index] {
                        self.data_write(target, index, variable, value)
                    } else if logs.is_some() && log_targets[index].is_some() {
                        logs.as_deref_mut()
                            .expect("resolved LCB owner")
                            .write(index, variable, value)
                            .map_err(Into::into)
                    } else if settings.as_ref().is_some_and(|s| s.owns(index)) {
                        let settings = settings.as_deref_mut().expect("resolved settings owner");
                        if logs
                            .as_ref()
                            .is_some_and(|logs| logs.source.coordinates_settings())
                        {
                            let mut outcome = None;
                            let prepared = CallerMmsSettingWrite {
                                data_sets: CallerMmsSettingDataSets::new(lists, association),
                                model,
                                settings,
                                index,
                                variable,
                                value,
                                outcome: &mut outcome,
                            };
                            let result = logs
                                .as_deref_mut()
                                .expect("coordinated log source")
                                .source
                                .write_setting(self, prepared);
                            outcome.unwrap_or_else(|| {
                                result.and(Err(CallerSettingServiceError::Profile))
                            })
                        } else {
                            settings.write(model, index, variable, value, None)
                        }
                        .map_err(Into::into)
                    } else if controls.as_ref().is_some_and(|c| c.owns(variable, false)) {
                        controls
                            .as_deref_mut()
                            .expect("resolved CO owner")
                            .dispatch(model, request.invoke_id, variable, Some(value), candidates)
                            .map_err(Into::into)
                    } else {
                        (|| {
                            ordinary(variable, true)?;
                            let variables = [variable];
                            let prepared = model.prepare_selected_authorized_write(
                                BorrowedVariables::from_slice(&variables),
                                BorrowedDataValues::from_slice(&[value]),
                                data_limits.write,
                                candidates,
                                &mut Member { policy, index },
                            )?;
                            if let Some(logs) = logs.as_deref_mut()
                                && logs.source.coordinates_process()
                            {
                                logs.source.write_process(prepared)?;
                            } else {
                                prepared.commit();
                            }
                            Ok(())
                        })()
                    };
                    workspace.results[index] = match result {
                        Ok(()) => WriteResult::Success,
                        Err(error) => WriteResult::Failure(errors(CallerMmsRcbDataFailure {
                            index,
                            name: variable.name,
                            error: &error,
                        })),
                    };
                }
            }
            return variable_access::encode_write_response_into_with_limits(
                request.invoke_id,
                &workspace.results[..count],
                encoding,
                output,
            )
            .map(Some)
            .map_err(Into::into);
        }
        for (index, variable) in variables.iter().enumerate() {
            if let Some(controls) = controls.as_deref_mut()
                && controls.owns(variable, true)
            {
                if controls.selects(variable) {
                    // All non-mutating authorization precedes any SBO selection.
                    continue;
                }
                let current = model
                    .get(variable.name)
                    .ok_or(CallerMmsModelError::UnknownObject(index))?
                    .value()
                    .map_err(|error| CallerMmsModelError::Value { index, error })?;
                controls.authorize_read(index, variable, current)?;
            }
            if let Some(target) = workspace.targets[index] {
                let endpoint = &mut self.endpoints[target.endpoint];
                endpoint.authorize_read_target(index, target.target)?;
            } else if logs.is_some() && log_targets[index].is_some() {
                logs.as_deref_mut()
                    .expect("resolved LCB owner")
                    .authorize_read(index, variable)?;
            } else if settings.as_ref().is_some_and(|s| s.owns(index)) {
                settings
                    .as_deref_mut()
                    .expect("resolved settings owner")
                    .authorize_read(model, index, variable)?;
            } else {
                let current = model
                    .get(variable.name)
                    .ok_or(CallerMmsModelError::UnknownObject(index))?
                    .value()
                    .map_err(|error| CallerMmsModelError::Value { index, error })?;
                if !policy.authorize_member(CallerMmsAccessRequest {
                    operation,
                    index,
                    variable,
                    current,
                    proposed: None,
                    candidate: None,
                }) {
                    return Err(CallerMmsModelError::AccessDenied { index: Some(index) }.into());
                }
            }
        }
        if owned_controls != 0 {
            workspace.results[..count].fill(WriteResult::Success);
            for (index, variable) in variables.iter().enumerate() {
                let controls = controls.as_deref_mut().expect("resolved CO owner");
                if !controls.selects(variable) {
                    continue;
                }
                if let Err(error) =
                    controls.dispatch(model, request.invoke_id, variable, None, candidates)
                {
                    let error = CallerMmsRcbDataError::Control(error);
                    workspace.results[index] =
                        WriteResult::Failure(errors(CallerMmsRcbDataFailure {
                            index,
                            name: variable.name,
                            error: &error,
                        }));
                }
            }
        }
        writer::encode_into(output, |w| {
            read_wire(
                request.invoke_id,
                specification.then_some(access),
                &workspace.reads[..count],
                encoding,
                (owned_controls != 0).then(|| &workspace.results[..count]),
                false,
                w,
            )
        })
        .map(Some)
        .map_err(Into::into)
    }
    fn data_write(
        &mut self,
        target: CallerMmsRcbGroupTarget,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        value: BorrowedData<'_>,
    ) -> Result<(), CallerMmsRcbDataError> {
        if variable.alternate_access.is_some() {
            return Err(Error::Access.into());
        }
        CallerRcbValue::write(target.target.attribute()?, value).map_err(Error::Scalar)?;
        let endpoint = &mut self.endpoints[target.endpoint];
        let mut buffered = endpoint.begin_buffered()?;
        let command = endpoint.stage_command(target.target.attribute()?, value, &mut buffered)?;
        let candidate = endpoint
            .runtime
            .prepare_control_candidate(
                endpoint.context.association,
                [command],
                endpoint.context.now,
                1,
            )
            .map_err(Error::Runtime)?;
        if !endpoint.policy.authorize_attribute(
            endpoint.context,
            index,
            target.target.attribute()?,
            Some(value),
        ) {
            return Err(Error::Denied(Some(index)).into());
        }
        if command.is_configuration() && !endpoint.policy.authorize_configuration(endpoint.context)
        {
            return Err(Error::Quiescence.into());
        }
        candidate.commit(endpoint.runtime, endpoint.context.now);
        endpoint.commit_buffered(buffered);
        endpoint.refresh();
        Ok(())
    }
}
