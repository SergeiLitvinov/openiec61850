//! Heterogeneous borrowed SGCB endpoints over one original model and one wire encoder.
use super::{
    CallerMmsReportAssociation, CallerSettingBindingError, CallerSettingFailureProfile,
    CallerSettingServiceAccess, CallerSettingServiceContext, CallerSettingServiceError,
    CallerSettingServiceLimits, CallerSettingServicePolicy, CallerSettingServiceWorkspace,
    CallerSettingTarget, SettingDataAccess, service,
};
use crate::{
    runner::BorrowedMmsRequest,
    server::{
        BorrowedServerRequest, CallerMmsModel, CallerMmsServiceHandler, CallerNamedListRegistry,
    },
    variable_access::{
        self, BorrowedReadRequest, BorrowedVariableAccess, ObjectName, WriteResult,
        type_description::TypeLimits,
    },
    writer,
};
mod endpoint;
mod reengineering;
pub use endpoint::{
    CallerMmsSettingEndpoint, CallerSettingEndpoint, CallerSettingProfileEndpoint,
    CallerSettingRuntimeEndpoint,
};

/// Independent engineering table bounds. Request/work/output limits remain in dispatch.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingServiceGroupLimits {
    /// Maximum retained original endpoints, including endpoints with different binding counts.
    pub maximum_endpoints: usize,
    /// Maximum total original SG/SE/metadata/parent names; bounds table overlap validation.
    pub maximum_names: usize,
}
impl Default for CallerSettingServiceGroupLimits {
    fn default() -> Self {
        Self {
            maximum_endpoints: 64,
            maximum_names: 4096,
        }
    }
}
/// Complete table refusal without edits, callbacks, output or model mutation.
#[derive(Debug)]
pub enum CallerSettingServiceGroupError {
    /// Original source leases or whole-table model lineage was refused before endpoint checks.
    Engineering(CallerSettingBindingError),
    /// Endpoint/name quotas or checked size overflow.
    Limits,
    /// One original runtime/model/schema/exact activation cardinality was refused.
    Endpoint {
        /// Original table position.
        index: usize,
        /// Original binding/profile cause.
        error: CallerSettingServiceError,
    },
    /// Two endpoints claim at least one identical scoped name, including virtual parent names.
    Overlap {
        /// First original endpoint.
        first: usize,
        /// Second original endpoint.
        second: usize,
    },
}
impl core::fmt::Display for CallerSettingServiceGroupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "setting service group: {self:?}")
    }
}
impl core::error::Error for CallerSettingServiceGroupError {}

/// Caller routing scratch plus the existing shared per-member service workspaces.
pub struct CallerSettingGroupWorkspace<'work, 'memory> {
    /// One exact original endpoint index per expanded member; None denotes ordinary/foreign data.
    pub owners: &'work mut [Option<usize>],
    /// Original selected Read/private Write/result/target buffers.
    pub service: CallerSettingServiceWorkspace<'work, 'memory>,
}
/// One trusted dispatch scope. Each endpoint supplies its own actuator/publication strategy.
pub struct CallerSettingGroupDispatch<'work, 'memory, P> {
    /// Original authenticated connection/generation and explicit clocks.
    pub context: CallerSettingServiceContext,
    /// Shared deny-default setting policy over exact original names and expanded positions.
    pub policy: &'work mut P,
    /// Independent bounded caller routing/value/result buffers.
    pub workspace: CallerSettingGroupWorkspace<'work, 'memory>,
    /// Same paired service limits used by the typed adapter.
    pub limits: CallerSettingServiceLimits,
    /// Explicit finite per-member Write outcomes.
    pub failures: CallerSettingFailureProfile,
}
/// Borrowed heterogeneous endpoints. Construct each erased entry through CallerSettingEndpoint.
/// Table/model names and storage must remain stable while this group is attached. No lifecycle
/// state, committed/private value, transport, handler or publication destination is cloned.
pub struct CallerMmsSettingServiceGroup<'table, 'endpoint> {
    endpoints: &'table mut [&'endpoint mut (dyn CallerMmsSettingEndpoint + 'endpoint)],
    identity: crate::server::model::ModelStorageIdentity,
    limits: CallerSettingServiceGroupLimits,
}
impl<'table, 'endpoint> CallerMmsSettingServiceGroup<'table, 'endpoint> {
    /// Validate every original model binding and reject overlapping exact scoped names before
    /// retaining the table. Different binding/group counts and activation strategies are supported.
    /// Empty tables delegate all operations. Reborrowing preserves existing edit owners/state.
    /// # Errors
    /// Engineering quotas, endpoint binding/exact N, or ambiguous table ownership.
    pub fn new(
        model: &CallerMmsModel<'_, '_, '_, '_>,
        endpoints: &'table mut [&'endpoint mut (dyn CallerMmsSettingEndpoint + 'endpoint)],
        limits: CallerSettingServiceGroupLimits,
        types: TypeLimits,
    ) -> Result<Self, CallerSettingServiceGroupError> {
        use CallerSettingServiceGroupError as E;
        if endpoints.len() > limits.maximum_endpoints {
            return Err(E::Limits);
        }
        let mut names = 0usize;
        for (index, endpoint) in endpoints.iter().enumerate() {
            names = names
                .checked_add(endpoint.name_count())
                .filter(|n| *n <= limits.maximum_names)
                .ok_or(E::Limits)?;
            endpoint
                .validate(model, types)
                .map_err(|error| E::Endpoint { index, error })?;
            for (first, other) in endpoints[..index].iter().enumerate() {
                for a in 0..endpoint.name_count() {
                    for b in 0..other.name_count() {
                        if endpoint.name(a) == other.name(b) {
                            return Err(E::Overlap {
                                first,
                                second: index,
                            });
                        }
                    }
                }
            }
        }
        Ok(Self {
            endpoints,
            identity: model.storage_identity(),
            limits,
        })
    }
    /// Number of original endpoints; not a count of setting groups within one SGCB.
    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }
    /// Current table's local model lineage; not a remote snapshot or wire ConfRev.
    pub fn model_version(&self) -> Option<crate::server::CallerMmsModelVersion> {
        self.identity.version()
    }
    /// Atomically revalidate every retained heterogeneous endpoint after model publication.
    /// Uses singleton SGCB rebind rules, including exact current active values/metadata and
    /// absence of retained edit authority. Complete preflight precedes every identity change.
    /// Original endpoint names and table remain unchanged, so their checked overlap/quotas
    /// remain valid. Preserves settings, timestamps, actuators and publication strategies.
    /// No callback, activation, event/history admission, I/O or allocation occurs. Include all
    /// affected original transport leases; other producer ownership and physical drain remain
    /// application responsibilities. Even expired edits require explicit expiry/cancellation.
    /// # Errors
    /// Source bounds, table lineage or any original endpoint/cardinality/current-image refusal.
    /// A late refusal preserves every endpoint, table identity and model byte.
    pub fn rebind_drained(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        transports: &[crate::runner::CallerMmsEngineeringLease<'_, '_, '_>],
        maximum_sources: usize,
        types: TypeLimits,
    ) -> Result<(), CallerSettingServiceGroupError> {
        use CallerSettingServiceGroupError as E;
        super::binding::reengineering::sources(transports, maximum_sources)
            .map_err(E::Engineering)?;
        self.preflight_rebind_to(model, types, model.storage_identity())?;
        self.commit_rebind(model);
        Ok(())
    }
    pub(in crate::server) fn preflight_rebind_to(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
        identity: crate::server::model::ModelStorageIdentity,
    ) -> Result<(), CallerSettingServiceGroupError> {
        use CallerSettingServiceGroupError as E;
        if !self.identity.can_rebind_to(identity) {
            return Err(E::Engineering(CallerSettingBindingError::ModelIdentity));
        }
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            endpoint
                .preflight_rebind(model, types, identity.version())
                .map_err(|error| E::Endpoint { index, error })?;
        }
        Ok(())
    }
    pub(in crate::server) fn commit_rebind(&mut self, model: &CallerMmsModel<'_, '_, '_, '_>) {
        for endpoint in self.endpoints.iter_mut() {
            endpoint.commit_rebind(model, endpoint::sealed::RebindPermit { _private: () });
        }
        self.identity = model.storage_identity();
    }
    pub(in crate::server) fn control_overlap(
        &self,
        controls: &crate::server::control_service::CallerMmsControlGroup<'_, '_, '_>,
    ) -> Option<(usize, usize)> {
        self.name_overlap(|name| controls.owns_binding(name))
    }
    pub(in crate::server) fn control_binding_overlap(
        &self,
        bindings: &[crate::server::control_service::ControlBinding<'_>],
    ) -> Option<(usize, usize)> {
        self.name_overlap(|name| {
            bindings
                .iter()
                .any(|binding| crate::server::control_service::owns_control_binding(*binding, name))
        })
    }
    fn name_overlap(&self, mut owns: impl FnMut(ObjectName<'_>) -> bool) -> Option<(usize, usize)> {
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            for name in 0..endpoint.name_count() {
                if endpoint.name(name).is_some_and(&mut owns) {
                    return Some((index, name));
                }
            }
        }
        None
    }
    /// Retire only private edit authority owned by this exact original connection/generation.
    /// Return the number of affected endpoints. Does not clear AA lists or application bytes.
    pub fn disconnect(&mut self, owner: CallerMmsReportAssociation) -> usize {
        self.endpoints
            .iter_mut()
            .map(|e| usize::from(e.disconnect(owner)))
            .sum()
    }
    /// Retire expired edit reservations independently; return affected endpoint count.
    pub fn expire(&mut self, now: u64) -> usize {
        self.endpoints
            .iter_mut()
            .map(|e| usize::from(e.expire(now)))
            .sum()
    }
    pub(in crate::server) fn route(&self, name: ObjectName<'_>) -> Option<usize> {
        self.endpoints.iter().position(|e| e.routes(name))
    }
    fn validate(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
    ) -> Result<(), CallerSettingServiceError> {
        self.validate_identity(model)?;
        for endpoint in self.endpoints.iter() {
            endpoint.validate(model, types)?;
        }
        Ok(())
    }
    fn validate_identity(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        if self.identity != model.storage_identity() {
            return Err(CallerSettingServiceError::Binding(
                CallerSettingBindingError::Configuration,
            ));
        }
        Ok(())
    }
    /// Handle original explicit/named SGCB/SG/SE batches spanning any installed endpoints.
    /// Read stages every member before whole-response admission and policy; Write is sequential
    /// per member, with prior effects retained after later refusal. Each endpoint uses its exact
    /// compile-time activation cardinality, original core and own explicit actuator/strategy.
    /// Unknown-only traffic returns None; foreign members of an owned Write fail individually.
    /// # Errors
    /// Original table/model, workspace/profile/response/list/Read or aggregate-policy refusal.
    pub fn handle_mms<P: CallerSettingServicePolicy>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&CallerNamedListRegistry<'_, '_>>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut CallerSettingGroupDispatch<'_, '_, P>,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError> {
        self.handle_data(model, lists, request, dispatch, None, output)
    }
    /// Scoped typed handler over the same original endpoint table. Pair the adapter with
    /// dispatch.limits.services, and save completed replies before transport admission retries.
    /// Drop the scope before changing context, workspace, table or engineering definitions.
    pub fn mms_service<'a, P: CallerSettingServicePolicy + 'a>(
        &'a mut self,
        model: &'a mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&'a CallerNamedListRegistry<'_, '_>>,
        dispatch: &'a mut CallerSettingGroupDispatch<'_, '_, P>,
    ) -> impl CallerMmsServiceHandler<Error = CallerSettingServiceError> + 'a {
        move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            self.handle_mms(model, lists, request, dispatch, output)?
                .ok_or(CallerSettingServiceError::Unsupported)
        }
    }
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "One complete response admission before heterogeneous original endpoint operations"
    )]
    pub(in crate::server) fn handle_data<P: CallerSettingServicePolicy>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&CallerNamedListRegistry<'_, '_>>,
        request: BorrowedServerRequest<'_>,
        d: &mut CallerSettingGroupDispatch<'_, '_, P>,
        mut ordinary: Option<&mut dyn SettingDataAccess>,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError> {
        use CallerSettingServiceError as E;
        if let BorrowedMmsRequest::GetVariableAccessAttributes {
            name,
            limits: types,
        } = request.value
        {
            if !d.limits.metadata {
                return Ok(None);
            }
            let Some(index) = self.route(name) else {
                return Ok(None);
            };
            self.validate(model, d.limits.types)?;
            let mut limits = d.limits;
            limits.services.services.types = limits.services.services.types.intersect(types);
            return self.endpoints[index]
                .metadata(model, request, d.context, &limits, d.policy, output)
                .map(Some);
        }
        let (access, values, read) = match request.value {
            BorrowedMmsRequest::Read(r) => (r.variables, None, Some(r)),
            BorrowedMmsRequest::Write(w) => (w.variables, Some(w.values), None),
            _ => return Ok(None),
        };
        let (members, list) = service::variables(access, lists, d.context.association.id)?;
        if !members.iter().any(|v| self.route(v.name).is_some()) {
            return Ok(None);
        }
        service::profile(&d.limits)?;
        self.validate(model, d.limits.types)?;
        let count = members.len();
        if d.workspace.owners.len() < count || d.workspace.service.targets.len() < count {
            return Err(E::Workspace);
        }
        writer::measured(|w| match values {
            Some(values) => variable_access::requests::encode_write(
                request.invoke_id,
                variable_access::BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(members),
                    values,
                },
                d.limits.services.services.variables,
                w,
            ),
            None => variable_access::requests::encode_read(
                request.invoke_id,
                BorrowedReadRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(members),
                    specification_with_result: false,
                },
                d.limits.services.services.variables,
                w,
            ),
        })?;
        for (index, variable) in members.iter().enumerate() {
            let owner = self.route(variable.name);
            d.workspace.owners[index] = owner;
            d.workspace.service.targets[index] = match owner {
                Some(i) => self.endpoints[i].resolve(model, variable, d.limits.types)?,
                None => CallerSettingTarget::Unknown,
            };
        }
        let capacity = output
            .len()
            .min(d.limits.services.max_pdu_size)
            .min(d.limits.read.max_response_bytes);
        if let Some(values) = values {
            if values.len() != count {
                return Err(E::Profile);
            }
            if d.workspace.service.results.len() < count
                || d.workspace.service.candidates.len() < count
            {
                return Err(E::Workspace);
            }
            let required = service::write_reply_bound(
                request.invoke_id,
                &mut d.workspace.service.results[..count],
                d.failures,
                &d.limits,
            )?;
            service::required(capacity, required)?;
        } else {
            if d.workspace.service.reads.len() < count {
                return Err(E::Workspace);
            }
            for (index, variable) in members.iter().enumerate() {
                let buffer = &mut d.workspace.service.reads[index];
                match d.workspace.owners[index] {
                    Some(i) => self.endpoints[i].stage_read(
                        model,
                        variable,
                        d.workspace.service.targets[index],
                        d.context,
                        &d.limits,
                        buffer,
                    )?,
                    None => ordinary
                        .as_deref()
                        .ok_or(E::Target)?
                        .stage_read(model, variable, buffer)?,
                }
            }
            let read_request = read.ok_or(E::Profile)?;
            let required = writer::measured(|w| {
                service::read_encode(
                    request.invoke_id,
                    read_request,
                    &d.workspace.service.reads[..count],
                    &d.limits,
                    w,
                )
            })?;
            service::required(capacity, required)?;
        }
        let write = values.is_some();
        if list.is_some_and(|l| !d.policy.authorize_named_list(d.context, write, l))
            || !d.policy.authorize_batch(d.context, write, count)
        {
            return Err(E::Denied);
        }
        if d.workspace.owners[..count].contains(&None)
            && let Some(data) = ordinary.as_deref_mut()
        {
            data.authorize_batch(write, members, values, list)?;
        }
        let mut proposals = values.map(crate::data::BorrowedDataValues::iter);
        for (index, variable) in members.iter().enumerate() {
            let access = CallerSettingServiceAccess {
                context: d.context,
                write,
                index,
                variable,
                proposed: proposals.as_mut().and_then(Iterator::next),
            };
            let outcome = match (write, d.workspace.owners[index]) {
                (true, Some(i)) => self.endpoints[i].write(
                    model,
                    access,
                    d.workspace.service.targets[index],
                    &mut d.workspace.service.candidates[index],
                    &d.limits,
                    d.policy,
                    None,
                ),
                (false, Some(i)) => self.endpoints[i].authorize_read(
                    d.policy,
                    access,
                    d.workspace.service.targets[index],
                ),
                (true, None) => match ordinary.as_deref_mut() {
                    Some(data) => data.write(
                        model,
                        index,
                        variable,
                        access.proposed.ok_or(E::Profile)?,
                        &mut d.workspace.service.candidates[index],
                    ),
                    None => Err(E::Target),
                },
                (false, None) => ordinary
                    .as_deref_mut()
                    .ok_or(E::Target)?
                    .authorize_read(model, index, variable),
            };
            if write {
                d.workspace.service.results[index] = match outcome {
                    Ok(()) => WriteResult::Success,
                    Err(error) => WriteResult::Failure(service::failure_code(&error, d.failures)),
                };
            } else {
                outcome?;
            }
        }
        if write {
            variable_access::encode_write_response_into_with_limits(
                request.invoke_id,
                &d.workspace.service.results[..count],
                d.limits.services.services.variables,
                output,
            )
            .map(Some)
            .map_err(Into::into)
        } else {
            let read_request = read.ok_or(E::Profile)?;
            writer::encode_into(output, |w| {
                service::read_encode(
                    request.invoke_id,
                    read_request,
                    &d.workspace.service.reads[..count],
                    &d.limits,
                    w,
                )
            })
            .map(Some)
            .map_err(Into::into)
        }
    }
}

mod data;
pub(in crate::server) use data::SettingDataBridge;
