//! Several original RP/BR endpoints share atomic control admission and one response encoder.
mod definitions;
mod publication;
use super::{
    BorrowedAccessResult, BorrowedAccessResults, BorrowedData, BorrowedMmsRequest,
    BorrowedReadRequest, BorrowedServerRequest, BorrowedVariableAccess, BorrowedVariables,
    BorrowedWriteResults, CallerMmsRcbAccessPolicy, CallerMmsRcbService,
    CallerMmsRcbServiceContext, CallerMmsRcbServiceError as Error, CallerMmsReportCommand,
    CallerMmsServiceHandler, CallerRcbAttribute, CallerRcbValue, ServerServiceLimits,
    VariableAccessError, WriteResult, preflight, variable_access, writer,
};
use super::{CallerMmsRcbReadTarget, resolve_read};
use crate::{
    data::BorrowedDataValues,
    server::{CallerNamedList, CallerNamedListRegistry, report_sampling::RebindingCandidate},
};

/// Exact copied resolution; contains no request pointers or inferred permission.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsRcbGroupTarget {
    /// Original endpoint table position.
    pub endpoint: usize,
    /// Original scalar or complete live URCB.
    pub target: CallerMmsRcbReadTarget,
}
/// Opaque temporary original-runtime control candidate; only the group can publish it.
/// Initialize scratch with None. Every successful/refused Write clears all participating slots.
pub struct CallerMmsRcbGroupCandidate {
    candidate: RebindingCandidate,
    configuration: bool,
    buffered: Option<super::BufferedControl>,
}
/// Bounded caller scratch. Read needs only targets; Write also needs commands/results and one
/// empty candidate slot per original endpoint. Staging changes no retained report/window data.
pub struct CallerMmsRcbGroupWorkspace<'work> {
    /// One copied original target per expanded request member.
    pub targets: &'work mut [CallerMmsRcbGroupTarget],
    /// One validated original lifecycle/configuration command per Write member.
    pub commands: &'work mut [CallerMmsReportCommand],
    /// Independent original candidate per endpoint, always None outside synchronous Write.
    pub candidates: &'work mut [Option<CallerMmsRcbGroupCandidate>],
    /// One success result per admitted Write member.
    pub results: &'work mut [WriteResult],
}
/// Distinct original RCB services sharing trusted context/limits, with their own policies and
/// report/window owners. The group performs no allocation, report delivery or clock conversion.
/// Writes have the explicit local all-endpoint atomic profile, not a normative MMS claim.
pub struct CallerMmsRcbGroupService<'endpoints, 'work, S> {
    /// Original scalar endpoints; RP/BR class remains part of each exact engineering identity.
    pub endpoints: &'endpoints mut [S],
    /// Independent bounded routing/control/result scratch.
    pub workspace: CallerMmsRcbGroupWorkspace<'work>,
}
pub(super) trait ScalarSource {
    fn class(&self) -> crate::caller_ied::report::ReportClass;
    fn scalar(&self, attribute: CallerRcbAttribute) -> Result<BorrowedData<'_>, Error>;
    fn validate_target(&self, target: CallerMmsRcbReadTarget) -> Result<(), Error> {
        match target {
            CallerMmsRcbReadTarget::Attribute(attribute) => {
                self.scalar(attribute)?;
            }
            CallerMmsRcbReadTarget::Control => {
                for attribute in super::attributes(self.class()) {
                    self.scalar(attribute)?;
                }
            }
        }
        Ok(())
    }
    fn with_value<T>(
        &self,
        target: CallerMmsRcbReadTarget,
        f: impl FnOnce(BorrowedData<'_>) -> T,
    ) -> T {
        match target {
            CallerMmsRcbReadTarget::Attribute(attribute) => f(self
                .scalar(attribute)
                .expect("validated original RCB value")),
            CallerMmsRcbReadTarget::Control => {
                let mut values = [BorrowedData::Boolean(false); 15];
                let mut count = 0;
                for attribute in super::attributes(self.class()) {
                    values[count] = self
                        .scalar(attribute)
                        .expect("validated original RCB fields");
                    count += 1;
                }
                f(BorrowedData::Structure(BorrowedDataValues::from_slice(
                    &values[..count],
                )))
            }
        }
    }
}
impl<P: CallerMmsRcbAccessPolicy + ?Sized> ScalarSource
    for CallerMmsRcbService<'_, '_, '_, '_, '_, '_, P>
{
    fn class(&self) -> crate::caller_ied::report::ReportClass {
        self.binding.reference.class()
    }
    fn scalar(&self, attribute: CallerRcbAttribute) -> Result<BorrowedData<'_>, Error> {
        self.source(&[]).scalar(attribute)
    }
}
struct Values<'a, S> {
    endpoints: &'a [S],
    targets: &'a [CallerMmsRcbGroupTarget],
}
impl<S> core::fmt::Debug for Values<'_, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RcbGroupValues")
            .field("endpoints", &self.endpoints.len())
            .field("targets", &self.targets)
            .finish_non_exhaustive()
    }
}
impl<S: ScalarSource> Values<'_, S> {
    fn encode(
        &self,
        encoding: crate::variable_access::VariableAccessLimits,
        writer: &mut writer::Writer<'_>,
    ) -> Result<(), VariableAccessError> {
        for target in self.targets {
            self.endpoints[target.endpoint].with_value(target.target, |value| {
                variable_access::borrowed::encode_access_results(
                    BorrowedAccessResults::from_slice(&[BorrowedAccessResult::Success(value)]),
                    encoding,
                    writer,
                )
            })?;
        }
        Ok(())
    }
}
impl<P: CallerMmsRcbAccessPolicy + ?Sized>
    CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, P>>
{
    /// Typed adapter paired with the validated original group limits.
    /// # Errors
    /// Invalid endpoint table, context or paired-limit configuration.
    pub fn adapter(&mut self) -> Result<super::CallerMmsServiceAdapter<'_, Self>, Error> {
        let limits = self.service_limits()?;
        Ok(super::CallerMmsServiceAdapter::new(self, limits))
    }
    /// Scoped typed named-list handler. Pair its adapter with service_limits(); drop the scope
    /// before changing context, registry definitions or group workspace.
    pub fn mms_service_with_lists<'a>(
        &'a mut self,
        lists: &'a CallerNamedListRegistry<'_, '_>,
    ) -> impl CallerMmsServiceHandler<Error = Error> + 'a {
        move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            self.handle_service_with_lists(request, lists, output)
        }
    }
    /// Set trusted context for a new dispatch turn across all endpoints; retained owners are not
    /// reset. Do not redispatch an already committed command to retry saved reply delivery.
    pub fn set_context(&mut self, context: CallerMmsRcbServiceContext) {
        for endpoint in self.endpoints.iter_mut() {
            endpoint.set_context(context);
        }
    }
    /// Set the same authenticated association and principal on every endpoint for this turn.
    pub fn set_context_with_principal(
        &mut self,
        context: CallerMmsRcbServiceContext,
        principal: super::CallerBrcbPrincipal,
    ) {
        for endpoint in self.endpoints.iter_mut() {
            endpoint.set_context_with_principal(context, principal);
        }
    }
    /// Retire only streams owned by this exact original connection/generation. All matching
    /// clocks are checked before disabling/releasing any stream; stale-owner callbacks observe
    /// no clock. Uses each original class's window-clearing behavior and returns retired count.
    /// Attached histories retain their original records, reservations and resume checkpoints.
    /// # Errors
    /// A matching sampling/history clock regresses or a reservation deadline overflows;
    /// no participating stream/history is changed.
    /// # Panics
    /// Only if exclusive original clock invariants contradict complete preflight.
    pub fn disconnect(
        &mut self,
        association: super::CallerMmsReportAssociation,
        now: u64,
    ) -> Result<usize, Error> {
        for endpoint in self.endpoints.iter() {
            endpoint.validate_disconnect(association, now)?;
        }
        let mut retired = 0;
        for endpoint in self.endpoints.iter_mut() {
            retired += usize::from(endpoint.commit_disconnect(association, now));
        }
        Ok(retired)
    }
    /// Validate consistent original contexts/limits and distinct exact scoped RP/BR identities.
    /// # Errors
    /// Empty/excess endpoint table, duplicate identity or incompatible context/paired limits.
    pub fn service_limits(&self) -> Result<ServerServiceLimits, Error> {
        let first = self.endpoints.first().ok_or(Error::Access)?;
        if self.endpoints.len() > first.limits.services.variables.max_items {
            return Err(Error::Binding);
        }
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            if endpoint.context.association != first.context.association
                || endpoint.context.now != first.context.now
                || endpoint.limits != first.limits
                || self.endpoints[..index]
                    .iter()
                    .any(|other| other.binding.reference == endpoint.binding.reference)
            {
                return Err(Error::Binding);
            }
        }
        Ok(first.limits)
    }
    /// Resolve retained-list membership through the original registry and original association.
    /// Each participating endpoint must separately authorize the exact list, complete expanded
    /// batch and its own original member indices. Read specification-with-result preserves scope.
    /// # Errors
    /// Visibility, membership, scratch/profile/output, ownership, quiescence or policy refusal.
    pub fn handle_service_with_lists(
        &mut self,
        request: BorrowedServerRequest<'_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let access = match request.value {
            BorrowedMmsRequest::Read(r) => r.variables,
            BorrowedMmsRequest::Write(w) => w.variables,
            _ => return self.dispatch(request, None, output),
        };
        let list = if let BorrowedVariableAccess::VariableListName(name) = access {
            let association = self
                .endpoints
                .first()
                .ok_or(Error::Access)?
                .context
                .association
                .id;
            Some(
                lists
                    .get(name, association)
                    .map_err(Error::NamedList)?
                    .ok_or(Error::Access)?,
            )
        } else {
            None
        };
        self.dispatch(request, list, output)
    }
    fn resolve(
        &mut self,
        variables: BorrowedVariables<'_>,
        limits: &ServerServiceLimits,
    ) -> Result<(), Error> {
        if variables.is_empty() || self.workspace.targets.len() < variables.len() {
            return Err(Error::Workspace);
        }
        for (target, variable) in self.workspace.targets.iter_mut().zip(variables.iter()) {
            let mut found = None;
            for (endpoint, service) in self.endpoints.iter().enumerate() {
                if let Ok(read) = resolve_read(
                    service.binding.reference,
                    variable,
                    limits.services.variables,
                ) {
                    if found.is_some() {
                        return Err(Error::Binding);
                    }
                    found = Some(CallerMmsRcbGroupTarget {
                        endpoint,
                        target: read,
                    });
                }
            }
            *target = found.ok_or(Error::Access)?;
        }
        Ok(())
    }
    fn authorize(
        &mut self,
        count: usize,
        values: Option<BorrowedDataValues<'_>>,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), Error> {
        for (index, endpoint) in self.endpoints.iter_mut().enumerate() {
            if !self.workspace.targets[..count]
                .iter()
                .any(|t| t.endpoint == index)
            {
                continue;
            }
            let context = endpoint.context;
            if list.is_some_and(|list| {
                !endpoint
                    .policy
                    .authorize_named_list(context, values.is_some(), list)
            }) || !endpoint
                .policy
                .authorize_batch(context, values.is_some(), count)
            {
                return Err(Error::Denied(None));
            }
            let mut proposed = values.map(BorrowedDataValues::iter);
            for (position, target) in self.workspace.targets[..count].iter().enumerate() {
                let value = proposed.as_mut().and_then(Iterator::next);
                if target.endpoint == index {
                    if let Some(value) = value {
                        if !endpoint.policy.authorize_attribute(
                            context,
                            position,
                            target.target.attribute()?,
                            Some(value),
                        ) {
                            return Err(Error::Denied(Some(position)));
                        }
                    } else {
                        endpoint.authorize_read_target(position, target.target)?;
                    }
                }
            }
        }
        Ok(())
    }
    fn dispatch(
        &mut self,
        request: BorrowedServerRequest<'_>,
        list: Option<CallerNamedList<'_>>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let limits = self.service_limits()?;
        let (access, values, specification) = match request.value {
            BorrowedMmsRequest::Read(r) => (r.variables, None, r.specification_with_result),
            BorrowedMmsRequest::Write(w) => (w.variables, Some(w.values), false),
            other => return Err(Error::Unsupported(other.operation())),
        };
        let variables = match access {
            BorrowedVariableAccess::ListOfVariables(v) => v,
            BorrowedVariableAccess::VariableListName(_) => {
                list.ok_or(Error::Access)?.definition.variables
            }
        };
        writer::measured(|w| match values {
            Some(values) => variable_access::requests::encode_write(
                request.invoke_id,
                variable_access::BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(variables),
                    values,
                },
                limits.services.variables,
                w,
            ),
            None => variable_access::requests::encode_read(
                request.invoke_id,
                BorrowedReadRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(variables),
                    specification_with_result: false,
                },
                limits.services.variables,
                w,
            ),
        })?;
        self.resolve(variables, &limits)?;
        if let Some(values) = values {
            return self.write(
                request.invoke_id,
                values,
                variables.len(),
                list,
                &limits,
                output,
            );
        }
        let source = Values {
            endpoints: self.endpoints,
            targets: &self.workspace.targets[..variables.len()],
        };
        for target in source.targets {
            self.endpoints[target.endpoint].validate_target(target.target)?;
        }
        let encode = |w: &mut writer::Writer<'_>| {
            variable_access::borrowed::encode_read_response_with::<
                variable_access::VariableAccessError,
            >(
                request.invoke_id,
                specification.then_some(access),
                variables.len(),
                limits.services.variables,
                |w| source.encode(limits.services.variables, w),
                w,
            )
        };
        preflight(output.len().min(limits.max_pdu_size), encode)?;
        // Immutable staged views end before mutable policy access; exclusive endpoint ownership
        // preserves the same original values across authorization and final emission.
        self.authorize(variables.len(), None, list)?;
        let source = Values {
            endpoints: self.endpoints,
            targets: &self.workspace.targets[..variables.len()],
        };
        writer::encode_into(output, |w| {
            variable_access::borrowed::encode_read_response_with::<
                variable_access::VariableAccessError,
            >(
                request.invoke_id,
                specification.then_some(access),
                variables.len(),
                limits.services.variables,
                |w| source.encode(limits.services.variables, w),
                w,
            )
        })
        .map_err(Into::into)
    }
    #[allow(
        clippy::too_many_lines,
        reason = "All original endpoint/history candidates must be admitted before any commit"
    )]
    fn write(
        &mut self,
        id: u32,
        values: BorrowedDataValues<'_>,
        count: usize,
        list: Option<CallerNamedList<'_>>,
        limits: &ServerServiceLimits,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        if values.len() != count
            || self.workspace.commands.len() < count
            || self.workspace.results.len() < count
            || self.workspace.candidates.len() < self.endpoints.len()
            || self.workspace.candidates[..self.endpoints.len()]
                .iter()
                .any(Option::is_some)
        {
            return Err(Error::Workspace);
        }
        self.workspace.results[..count].fill(WriteResult::Success);
        preflight(output.len().min(limits.max_pdu_size), |w| {
            variable_access::borrowed::encode_write_response(
                id,
                BorrowedWriteResults::from_slice(&self.workspace.results[..count]),
                limits.services.variables,
                w,
            )
        })?;
        for (target, value) in self.workspace.targets[..count].iter().zip(values.iter()) {
            CallerRcbValue::write(target.target.attribute()?, value).map_err(Error::Scalar)?;
        }
        let admitted = (|| {
            for (index, endpoint) in self.endpoints.iter().enumerate() {
                let selected = self.workspace.targets[..count]
                    .iter()
                    .any(|t| t.endpoint == index);
                if !selected {
                    continue;
                }
                let mut buffered = endpoint.begin_buffered()?;
                for (position, (target, value)) in self.workspace.targets[..count]
                    .iter()
                    .zip(values.iter())
                    .enumerate()
                {
                    if target.endpoint == index {
                        self.workspace.commands[position] = endpoint.stage_command(
                            target.target.attribute()?,
                            value,
                            &mut buffered,
                        )?;
                    }
                }
                let commands = self.workspace.targets[..count]
                    .iter()
                    .zip(&self.workspace.commands[..count])
                    .filter_map(|(target, command)| (target.endpoint == index).then_some(*command));
                let configuration = commands
                    .clone()
                    .any(CallerMmsReportCommand::is_configuration);
                let candidate = endpoint
                    .runtime
                    .prepare_control_candidate(
                        endpoint.context.association,
                        commands,
                        endpoint.context.now,
                        limits.services.variables.max_items,
                    )
                    .map_err(Error::Runtime)?;
                self.workspace.candidates[index] = Some(CallerMmsRcbGroupCandidate {
                    candidate,
                    configuration,
                    buffered,
                });
            }
            self.authorize(count, Some(values), list)?;
            for (index, endpoint) in self.endpoints.iter_mut().enumerate() {
                if self.workspace.candidates[index]
                    .as_ref()
                    .is_some_and(|c| c.configuration)
                    && !endpoint.policy.authorize_configuration(endpoint.context)
                {
                    return Err(Error::Quiescence);
                }
            }
            Ok(())
        })();
        if let Err(error) = admitted {
            for candidate in &mut self.workspace.candidates[..self.endpoints.len()] {
                *candidate = None;
            }
            return Err(error);
        }
        for (endpoint, slot) in self
            .endpoints
            .iter_mut()
            .zip(self.workspace.candidates.iter_mut())
        {
            if let Some(pending) = slot.take() {
                pending
                    .candidate
                    .commit(endpoint.runtime, endpoint.context.now);
                endpoint.commit_buffered(pending.buffered);
                endpoint.refresh();
            }
        }
        variable_access::encode_write_response_into_with_limits(
            id,
            &self.workspace.results[..count],
            limits.services.variables,
            output,
        )
        .map_err(Into::into)
    }
}
impl<P: CallerMmsRcbAccessPolicy + ?Sized> CallerMmsServiceHandler
    for CallerMmsRcbGroupService<'_, '_, CallerMmsRcbService<'_, '_, '_, '_, '_, '_, P>>
{
    type Error = Error;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.dispatch(request, None, output)
    }
}

mod data;
pub use data::{
    CallerMmsIedLogSource, CallerMmsIedSettingCoordinator, CallerMmsProducerDataWorkspace,
    CallerMmsRcbDataError, CallerMmsRcbDataFailure, CallerMmsRcbDataWorkspace,
    CallerMmsSettingDataSets, CallerMmsSettingWrite,
};

pub(in crate::server) use data::LogDataAccess;

pub(in crate::server) use data::ControlDataComposition;
pub(in crate::server) use data::SettingDataComposition;

pub(in crate::server) use data::{LegacyLogs, ScopedLogs};
