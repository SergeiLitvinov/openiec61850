//! Several original LG endpoints, one bounded Read or atomic configuration transaction.
use super::{
    ATTRIBUTES, BorrowedAccessResult, BorrowedAccessResults, BorrowedData, BorrowedMmsRequest,
    BorrowedReadRequest, BorrowedServerRequest, BorrowedVariableAccess, BorrowedWriteResults,
    CallerMmsLcbAccessPolicy, CallerMmsLcbAttribute, CallerMmsLcbReadTarget,
    CallerMmsLcbSelectionAccess, CallerMmsLcbService, CallerMmsLcbServiceError,
    CallerMmsLogControl, CallerMmsServiceHandler, GeneratedReadSource, Scalars,
    ServerServiceLimits, VariableAccessError, WriteResult, preflight, variable_access, writer,
};
use crate::{
    data::{self, BorrowedDataValues},
    server::{CallerMmsWriteBuffer, CallerNamedList, CallerNamedListRegistry},
};

/// Copied resolution workspace; it never retains a request pointer.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsLcbGroupTarget {
    /// Endpoint position in the engineering slice.
    pub endpoint: usize,
    /// Resolved value within that endpoint; Group includes every endpoint of its LN/domain.
    pub target: CallerMmsLcbReadTarget,
}
/// Explicit request and control workspace. Unused arrays may be empty for a Read-only or
/// Write-only dispatcher. Scratch may change on refusal; original owners and output do not.
pub struct CallerMmsLcbGroupWorkspace<'work, 'memory> {
    /// One copied resolution per original variable.
    pub targets: &'work mut [CallerMmsLcbGroupTarget],
    /// One complete encoded value buffer per Read variable, including aggregate LG structures.
    /// A catalog-backed Write also needs a buffer at each participating endpoint's index for
    /// one canonical unsigned Data value carrying the provisional destination selection.
    pub values: &'work mut [CallerMmsWriteBuffer<'memory>],
    /// One temporary control clone per endpoint for atomic configuration Write.
    pub candidates: &'work mut [CallerMmsLogControl],
    /// One success result per Write variable.
    pub results: &'work mut [WriteResult],
}
/// Compose distinct original LCB services and journals without a second control/history engine.
/// Endpoints define LG child order. Duplicate domain/LN/control identities are refused. All
/// endpoints must have the same trusted association/generation/time and service limits.
/// Each involved endpoint admits the original batch count, then only its own ordered members.
pub struct CallerMmsLcbGroupService<'endpoints, 'work, 'memory, S> {
    /// Original protected endpoints, each with its own control, journal and policy.
    pub endpoints: &'endpoints mut [S],
    /// Explicit caller scratch; no allocation or retained request references.
    pub workspace: CallerMmsLcbGroupWorkspace<'work, 'memory>,
}
impl<P: CallerMmsLcbAccessPolicy> CallerMmsServiceHandler
    for CallerMmsLcbGroupService<'_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>>
{
    type Error = CallerMmsLcbServiceError;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        self.dispatch(request, None, output)
    }
}
impl<P: CallerMmsLcbAccessPolicy>
    CallerMmsLcbGroupService<'_, '_, '_, CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>>
{
    /// Resolve named membership with the original registry and trusted group association.
    /// # Errors
    /// Registry visibility, foreign member, scratch, output, policy or configuration refusal.
    pub fn handle_service_with_lists(
        &mut self,
        request: BorrowedServerRequest<'_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsLcbServiceError> {
        let access = match request.value {
            BorrowedMmsRequest::Read(r) => r.variables,
            BorrowedMmsRequest::Write(w) => w.variables,
            _ => return self.dispatch(request, None, output),
        };
        let list = if let BorrowedVariableAccess::VariableListName(name) = access {
            let association = self
                .endpoints
                .first()
                .ok_or(CallerMmsLcbServiceError::Access)?
                .context
                .association
                .id;
            Some(
                lists
                    .get(name, association)
                    .map_err(CallerMmsLcbServiceError::NamedList)?
                    .ok_or(CallerMmsLcbServiceError::Access)?,
            )
        } else {
            None
        };
        self.dispatch(request, list, output)
    }
    pub(super) fn validate(&self) -> Result<ServerServiceLimits, CallerMmsLcbServiceError> {
        let first = self
            .endpoints
            .first()
            .ok_or(CallerMmsLcbServiceError::Access)?;
        if self.endpoints.len() > first.limits.services.variables.max_items {
            return Err(CallerMmsLcbServiceError::Access);
        }
        for (i, endpoint) in self.endpoints.iter().enumerate() {
            endpoint.validate_live()?;
            if endpoint.context.association != first.context.association
                || endpoint.context.now != first.context.now
                || endpoint.limits != first.limits
            {
                return Err(CallerMmsLcbServiceError::Binding);
            }
            if self.endpoints[..i].iter().any(|other| {
                other.binding.domain == endpoint.binding.domain
                    && other.binding.logical_node == endpoint.binding.logical_node
                    && other.binding.name == endpoint.binding.name
            }) {
                return Err(CallerMmsLcbServiceError::Binding);
            }
        }
        Ok(first.limits)
    }
    pub(super) fn resolve(
        &mut self,
        variables: variable_access::BorrowedVariables<'_>,
    ) -> Result<(), CallerMmsLcbServiceError> {
        if variables.is_empty() || self.workspace.targets.len() < variables.len() {
            return Err(CallerMmsLcbServiceError::Workspace);
        }
        for (index, variable) in variables.iter().enumerate() {
            self.workspace.targets[index] = self.resolve_target(variable)?;
        }
        Ok(())
    }
    pub(super) fn resolve_target(
        &self,
        variable: variable_access::BorrowedVariableSpecification<'_>,
    ) -> Result<CallerMmsLcbGroupTarget, CallerMmsLcbServiceError> {
        let mut found = None;
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            if variable.alternate_access.is_some() && !endpoint.component_access {
                continue;
            }
            let Ok(target) = endpoint.binding.selected_target(
                variable.name,
                variable.alternate_access,
                endpoint.limits.services.variables,
            ) else {
                continue;
            };
            if !matches!(target, CallerMmsLcbReadTarget::Attribute(_))
                && endpoint.read_targets.is_none()
            {
                continue;
            }
            if found.is_some() {
                if target == CallerMmsLcbReadTarget::Group {
                    continue;
                }
                return Err(CallerMmsLcbServiceError::Binding);
            }
            found = Some(CallerMmsLcbGroupTarget {
                endpoint: index,
                target,
            });
        }
        let target = found.ok_or(CallerMmsLcbServiceError::Access)?;
        if target.target == CallerMmsLcbReadTarget::Group
            && self.endpoints.iter().enumerate().any(|(index, endpoint)| {
                participates(self.endpoints, target, index) && endpoint.read_targets.is_none()
            })
        {
            return Err(CallerMmsLcbServiceError::Access);
        }
        Ok(target)
    }
    fn authorize(
        &mut self,
        variables: variable_access::BorrowedVariables<'_>,
        values: Option<BorrowedDataValues<'_>>,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), CallerMmsLcbServiceError> {
        let count = variables.len();
        for index in 0..self.endpoints.len() {
            let involved = self.workspace.targets[..count]
                .iter()
                .any(|target| participates(self.endpoints, *target, index));
            if !involved {
                continue;
            }
            self.endpoints[index].authorize_operation(values.is_some(), variables.len(), list)?;
            for (raw, variable) in variables.iter().enumerate() {
                let target = self.workspace.targets[raw];
                if !participates(self.endpoints, target, index) {
                    continue;
                }
                self.authorize_member(
                    index,
                    raw,
                    variable,
                    target,
                    values.and_then(|v| v.iter().nth(raw)),
                )?;
            }
        }
        Ok(())
    }
    pub(super) fn authorize_member(
        &mut self,
        index: usize,
        position: usize,
        variable: variable_access::BorrowedVariableSpecification<'_>,
        target: CallerMmsLcbGroupTarget,
        value: Option<BorrowedData<'_>>,
    ) -> Result<(), CallerMmsLcbServiceError> {
        let endpoint = &mut self.endpoints[index];
        let context = endpoint.context;
        if let Some(selection) = variable.alternate_access {
            let access = CallerMmsLcbSelectionAccess {
                context,
                index: position,
                name: variable.name,
                source: endpoint.binding.read_target(
                    variable.name,
                    endpoint.limits.services.variables.max_identifier_length,
                )?,
                selected: target.target,
                selection,
                write: value.is_some(),
            };
            if !endpoint.policy.authorize_selection(access) {
                return Err(CallerMmsLcbServiceError::Denied(Some(position)));
            }
        }
        if let CallerMmsLcbReadTarget::Attribute(attribute) = target.target {
            if !endpoint
                .policy
                .authorize_attribute(context, position, attribute, value)
            {
                return Err(CallerMmsLcbServiceError::Denied(Some(position)));
            }
        } else {
            if !endpoint
                .policy
                .authorize_read_structure(context, position, target.target)
            {
                return Err(CallerMmsLcbServiceError::Denied(Some(position)));
            }
            for attribute in ATTRIBUTES {
                if !endpoint
                    .policy
                    .authorize_attribute(context, position, attribute, None)
                {
                    return Err(CallerMmsLcbServiceError::Denied(Some(position)));
                }
            }
        }
        Ok(())
    }
    fn write_group(
        &mut self,
        id: u32,
        variables: variable_access::BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        list: Option<CallerNamedList<'_>>,
        limits: &ServerServiceLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsLcbServiceError> {
        let count = variables.len();
        if count != values.len()
            || self.workspace.results.len() < count
            || self.workspace.candidates.len() < self.endpoints.len()
        {
            return Err(CallerMmsLcbServiceError::Workspace);
        }
        self.prepare_configurations(count, values)?;
        self.workspace.results[..count].fill(WriteResult::Success);
        preflight(output.len().min(limits.max_pdu_size), |w| {
            variable_access::borrowed::encode_write_response(
                id,
                BorrowedWriteResults::from_slice(&self.workspace.results[..count]),
                limits.services.variables,
                w,
            )
        })?;
        self.authorize(variables, Some(values), list)?;
        for (index, endpoint) in self.endpoints.iter_mut().enumerate() {
            if self.workspace.targets[..count].iter().any(|target| {
                target.endpoint == index
                    && !matches!(
                        target.target,
                        CallerMmsLcbReadTarget::Attribute(CallerMmsLcbAttribute::Enabled)
                    )
            }) && !endpoint.policy.authorize_configuration(endpoint.context)
            {
                return Err(CallerMmsLcbServiceError::Quiescence);
            }
        }
        self.commit_configurations(count);
        variable_access::encode_write_response_into_with_limits(
            id,
            &self.workspace.results[..count],
            limits.services.variables,
            output,
        )
        .map_err(Into::into)
    }
    pub(super) fn dispatch(
        &mut self,
        request: BorrowedServerRequest<'_>,
        list: Option<CallerNamedList<'_>>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsLcbServiceError> {
        let limits = self.validate()?;
        if let BorrowedMmsRequest::GetVariableAccessAttributes {
            name,
            limits: types,
        } = request.value
        {
            return self.metadata_response(request.invoke_id, name, types, output);
        }
        let (access, values) = match request.value {
            BorrowedMmsRequest::Read(r) => (r.variables, None),
            BorrowedMmsRequest::Write(w) => (w.variables, Some(w.values)),
            other => return Err(CallerMmsLcbServiceError::Unsupported(other.operation())),
        };
        let variables = super::named::variables(access, list)?;
        let count = variables.len();
        if count > limits.services.variables.max_items {
            return Err(CallerMmsLcbServiceError::Access);
        }
        self.resolve(variables)?;
        if let Some(values) = values {
            return self.write_group(request.invoke_id, variables, values, list, &limits, output);
        }
        if self.workspace.values.len() < count {
            return Err(CallerMmsLcbServiceError::Workspace);
        }
        for (buffer, target) in self
            .workspace
            .values
            .iter_mut()
            .zip(&self.workspace.targets[..count])
        {
            buffer.stage(|bytes| {
                let length =
                    writer::encode_into(bytes, |w| encode_target(self.endpoints, *target, w))?;
                data::decode_data_borrowed_with_limits(
                    &bytes[..length],
                    limits.services.variables.data,
                )?;
                Ok::<_, VariableAccessError>(length)
            })?;
        }
        let BorrowedMmsRequest::Read(read) = request.value else {
            unreachable!("read checked")
        };
        let encode = |w: &mut writer::Writer<'_>| {
            render_read(
                request.invoke_id,
                read,
                &self.workspace.values[..count],
                limits.services.variables,
                w,
            )
        };
        preflight(output.len().min(limits.max_pdu_size), encode)?;
        self.authorize(variables, None, list)?;
        writer::encode_into(output, |w| {
            render_read(
                request.invoke_id,
                read,
                &self.workspace.values[..count],
                limits.services.variables,
                w,
            )
        })
        .map_err(Into::into)
    }
}
pub(super) fn participates<P>(
    endpoints: &[CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>],
    target: CallerMmsLcbGroupTarget,
    index: usize,
) -> bool {
    target.endpoint == index
        || (target.target == CallerMmsLcbReadTarget::Group
            && endpoints[index].binding.domain == endpoints[target.endpoint].binding.domain
            && endpoints[index].binding.logical_node
                == endpoints[target.endpoint].binding.logical_node)
}
pub(super) fn encode_target<P>(
    endpoints: &[CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>],
    target: CallerMmsLcbGroupTarget,
    w: &mut writer::Writer<'_>,
) -> Result<(), VariableAccessError> {
    if target.target == CallerMmsLcbReadTarget::Group {
        let children = |w: &mut writer::Writer<'_>| {
            for (index, _) in endpoints.iter().enumerate() {
                if participates(endpoints, target, index) {
                    encode_target(
                        endpoints,
                        CallerMmsLcbGroupTarget {
                            endpoint: index,
                            target: CallerMmsLcbReadTarget::Control,
                        },
                        w,
                    )?;
                }
            }
            Ok::<_, VariableAccessError>(())
        };
        w.header(data::STRUCTURE, writer::measured(children)?)?;
        return children(w);
    }
    let endpoint = &endpoints[target.endpoint];
    let scalars = Scalars {
        control: endpoint.control,
        journal: &endpoint.journal,
        binding: endpoint.binding,
        trigger: &endpoint.trigger,
        includes_date: endpoint.metadata.is_none_or(|p| p.includes_date),
        attributes: &ATTRIBUTES,
    };
    let leaves = ATTRIBUTES.map(|a| scalars.value(a));
    let value = match target.target {
        CallerMmsLcbReadTarget::Attribute(a) => scalars.value(a),
        _ => BorrowedData::Structure(BorrowedDataValues::from_slice(&leaves)),
    };
    data::encode_borrowed_data(value, endpoint.limits.services.variables.data, w)
        .map_err(Into::into)
}
pub(super) fn render_read(
    id: u32,
    request: BorrowedReadRequest<'_>,
    values: &[CallerMmsWriteBuffer<'_>],
    limits: variable_access::VariableAccessLimits,
    w: &mut writer::Writer<'_>,
) -> Result<(), VariableAccessError> {
    #[derive(Debug)]
    struct Source<'a, 'm>(&'a [CallerMmsWriteBuffer<'m>], data::DataLimits);
    impl GeneratedReadSource for Source<'_, '_> {
        fn get(&self, index: usize) -> BorrowedAccessResult<'_> {
            BorrowedAccessResult::Success(
                data::decode_data_borrowed_with_limits(
                    self.0[index].prepared().expect("staged group value"),
                    self.1,
                )
                .expect("validated group value"),
            )
        }
    }
    let source = Source(values, limits.data);
    variable_access::borrowed::encode_read_response_with::<VariableAccessError>(
        id,
        request
            .specification_with_result
            .then_some(request.variables),
        values.len(),
        limits,
        |w| {
            variable_access::borrowed::encode_access_results(
                BorrowedAccessResults::generated(&source, values.len()),
                limits,
                w,
            )
        },
        w,
    )
}
