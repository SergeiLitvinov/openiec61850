//! Ready SGCB/SG/SE MMS dispatch over original typed model and private storage.
use super::{
    CallerMmsSettingGroup, CallerSettingActivationError, CallerSettingAttribute,
    CallerSettingBindingError, CallerSettingGroupError, CallerSettingGroupHandler,
    SettingStateError,
};
pub(super) mod activation;
use crate::{
    data::{BorrowedData, decode_data_borrowed_with_limits, encode_data_into_with_limits},
    runner::BorrowedMmsRequest,
    server::{
        BorrowedServerRequest, CallerMmsModel, CallerMmsModelError, CallerMmsReadLimits,
        CallerMmsReportAssociation, CallerMmsServiceHandler, CallerMmsWriteBuffer,
        CallerMmsWriteLimits, CallerNamedList, CallerNamedListError, CallerNamedListRegistry,
        ServerServiceLimits,
    },
    variable_access::{
        self, BorrowedAccessResult, BorrowedAccessResults, BorrowedReadRequest,
        BorrowedVariableAccess, BorrowedVariableSpecification, BorrowedVariables,
        BorrowedWriteRequest, BorrowedWriteResults, ObjectName, VariableAccessError, WriteResult,
        borrowed::GeneratedReadSource, type_description::TypeLimits,
    },
    writer,
};
use activation::{Activation, Bound};
pub use activation::{
    CallerSettingCandidateActivation, CallerSettingPublication, CallerSettingRuntimeActivation,
    ExactSettingCardinality, RuntimeSettingCardinality,
};
/// Internal composition boundary; the public model service retains its original policy/store.
pub(in crate::server) trait SettingDataAccess {
    fn authorize_batch(
        &mut self,
        write: bool,
        members: BorrowedVariables<'_>,
        values: Option<crate::data::BorrowedDataValues<'_>>,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), CallerSettingServiceError>;
    fn stage_read(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        variable: BorrowedVariableSpecification<'_>,
        buffer: &mut CallerMmsWriteBuffer<'_>,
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
        proposed: BorrowedData<'_>,
        buffer: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), CallerSettingServiceError>;
}
/// Trusted original connection and explicit clock context. IDs are not authentication credentials.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingServiceContext {
    /// Original authenticated connection/generation.
    pub association: CallerMmsReportAssociation,
    /// Monotonic milliseconds used by original edit reservations.
    pub now: u64,
    /// Caller-provided IEC UTC time, including quality, for successful activation only.
    pub activation_utc: [u8; 8],
}
/// Exact original member exposed to application authorization.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingServiceAccess<'a> {
    /// Trusted original context.
    pub context: CallerSettingServiceContext,
    /// Write rather than Read.
    pub write: bool,
    /// Original expanded member position.
    pub index: usize,
    /// Original scoped name and AlternateAccess, without inferred authority.
    pub variable: BorrowedVariableSpecification<'a>,
    /// Original proposed selected value for Write, None for Read.
    pub proposed: Option<BorrowedData<'a>>,
}
/// Deny-default original operation/member/list authorization, independent of raw model flags.
pub trait CallerSettingServicePolicy {
    /// Explicit parent/selected-parent value admission, followed by original request and every
    /// disclosed or commanded scalar leaf permission. Default denies new composite authority.
    fn authorize_parent(&mut self, _access: CallerSettingServiceAccess<'_>) -> bool {
        false
    }
    /// Independent type disclosure; complete parent metadata also requires every leaf permission.
    fn authorize_metadata(
        &mut self,
        _context: CallerSettingServiceContext,
        _name: ObjectName<'_>,
    ) -> bool {
        false
    }
    /// Admit visibility through an original named list before batch/member permission.
    fn authorize_named_list(
        &mut self,
        _context: CallerSettingServiceContext,
        _write: bool,
        _list: CallerNamedList<'_>,
    ) -> bool {
        false
    }
    /// Admit the complete expanded request after complete reply preflight.
    fn authorize_batch(
        &mut self,
        _context: CallerSettingServiceContext,
        _write: bool,
        _members: usize,
    ) -> bool {
        false
    }
    /// Admit one exact member after its complete value/command preflight.
    fn authorize_member(&mut self, _access: CallerSettingServiceAccess<'_>) -> bool {
        false
    }
}
/// Default-deny setting service policy.
pub struct DenySettingService;
impl CallerSettingServicePolicy for DenySettingService {}
/// Explicit finite MMS Write failure profile; no normative code mapping is inferred.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingFailureProfile {
    /// Ownership or application access-policy denial.
    pub denied: i64,
    /// Unsupported value/selection, schema, count or storage refusal.
    pub invalid: i64,
    /// Unknown/observation-only target.
    pub unavailable: i64,
    /// Application activation refusal.
    pub application: i64,
}
/// Original request/response/projection/overlay bounds.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallerSettingServiceLimits {
    /// Opt into owned GetVariableAccessAttributes dispatch; default delegates metadata unchanged.
    pub metadata: bool,
    /// Paired typed adapter and complete reply quota.
    pub services: ServerServiceLimits,
    /// Shared selected Read/branch output/work profile.
    pub read: CallerMmsReadLimits,
    /// Shared selected private replacement/work profile.
    pub write: CallerMmsWriteLimits,
    /// Original full declaration validation bounds.
    pub types: TypeLimits,
}
/// Exact admitted ActSG command, after complete response and member-policy preflight.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingActivationRequest {
    /// One-based original configured group.
    pub group: u16,
    /// Expanded original Write member index, for distinct application publication metadata.
    pub index: usize,
    /// Original trusted association, clocks and activation UTC.
    pub context: CallerSettingServiceContext,
}
/// Trusted application activation strategy for the shared MMS dispatcher.
/// Call the bound model/event/routed activation methods on the supplied original runtime/model;
/// return only after local publication, and preserve physical state on refusal. This does not
/// grant peer authorization. Context/record identities must belong to this exact command.
pub trait CallerSettingServiceActivation<const N: usize, H: CallerSettingGroupHandler<Error = u16>>
{
    /// Opt into an explicit current-member publication owner supplied by the common router.
    /// The default refuses the new profile; original exact-N checks remain mandatory.
    /// # Errors
    /// Unsupported coordinated profile or original activation/publication refusal.
    fn activate_coordinated(
        &mut self,
        _runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        _model: &mut CallerMmsModel<'_, '_, '_, '_>,
        _request: CallerSettingActivationRequest,
        _limits: &CallerSettingServiceLimits,
        _handler: &mut H,
        _publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError> {
        Err(CallerSettingServiceError::Profile)
    }
    /// Complete an already authorized ActSG member, including any event/history admission.
    /// # Errors
    /// Original activation or publication refusal, mapped by the dispatch failure profile.
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>>;
}
impl<const N: usize, H, F> CallerSettingServiceActivation<N, H> for F
where
    H: CallerSettingGroupHandler<Error = u16>,
    F: FnMut(
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        &mut CallerMmsModel<'_, '_, '_, '_>,
        CallerSettingActivationRequest,
        &CallerSettingServiceLimits,
        &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>>,
{
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        self(runtime, model, request, limits, handler)
    }
}
/// Existing explicit model-only activation; no events or history are inferred.
pub struct CallerSettingModelActivation;
impl<const N: usize, H: CallerSettingGroupHandler<Error = u16>> CallerSettingServiceActivation<N, H>
    for CallerSettingModelActivation
{
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        runtime.activate_in_model::<N, H>(
            model,
            request.group,
            request.context.now,
            request.context.activation_utc,
            limits.types,
            handler,
        )
    }
}
/// Resolved original target; caller slots store no incoming request references.
#[derive(Clone, Copy, Debug)]
pub enum CallerSettingTarget {
    /// Whole SGCB derived from exact original canonical metadata siblings.
    Parent,
    /// One original scalar selected through the canonical parent Component path.
    ParentAttribute(CallerSettingAttribute),
    /// SP.SGCB metadata.
    Attribute(CallerSettingAttribute),
    /// Physical committed SG cache at an original binding index.
    Committed(usize),
    /// Private SE value at an original binding index.
    Editing(usize),
    /// Foreign to this SGCB; only the explicit protected ordinary-service bridge may handle it.
    Unknown,
}
/// Independent caller work arrays; only scratch may change on admission refusal.
pub struct CallerSettingServiceWorkspace<'work, 'memory> {
    /// One copied resolved target per expanded request member.
    pub targets: &'work mut [CallerSettingTarget],
    /// One complete selected Read value buffer per member (may be empty for Write-only use).
    pub reads: &'work mut [CallerMmsWriteBuffer<'memory>],
    /// One full private-parent candidate per Write member (may be empty for Read-only use).
    pub candidates: &'work mut [CallerMmsWriteBuffer<'memory>],
    /// One Write result per expanded member.
    pub results: &'work mut [WriteResult],
}
/// Application resources and trusted context for one dispatch turn. No pointer is retained by core.
pub struct CallerSettingServiceDispatch<'work, 'memory, P, H> {
    /// Original context; update only for a new operation, not a saved-response retry.
    pub context: CallerSettingServiceContext,
    /// Explicit original operation/member/list policy.
    pub policy: &'work mut P,
    /// Original physical activation handler, called only after full admission.
    pub handler: &'work mut H,
    /// Application buffers and result/target arrays.
    pub workspace: CallerSettingServiceWorkspace<'work, 'memory>,
    /// Paired typed/profile bounds.
    pub limits: CallerSettingServiceLimits,
    /// Explicit finite negative Write mapping.
    pub failures: CallerSettingFailureProfile,
}
/// Local Read/dispatch refusal; use the existing finite negative responder for wire mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerSettingServiceError {
    /// Operation has no SGCB/SG/SE dispatch contract.
    Unsupported,
    /// Invalid service/Data-profile pairing, empty request or malformed command shape.
    Profile,
    /// Short fixed workspace arrays.
    Workspace,
    /// Original metadata/model binding refused.
    Binding(CallerSettingBindingError),
    /// Original model projection/overlay refused.
    Model(CallerMmsModelError),
    /// Original private storage/lifecycle refused.
    Core(CallerSettingGroupError),
    /// Original model/application activation refused.
    Activation(CallerSettingActivationError<u16>),
    /// Named list visibility/lookup refused.
    NamedList(CallerNamedListError),
    /// Access policy denied original request/member.
    Denied,
    /// Unknown or read-only target.
    Target,
    /// Shared wire request/response codec or complete output quota refused.
    Wire(VariableAccessError),
}
impl core::fmt::Display for CallerSettingServiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "setting service: {self:?}")
    }
}
impl core::error::Error for CallerSettingServiceError {}
impl From<VariableAccessError> for CallerSettingServiceError {
    fn from(e: VariableAccessError) -> Self {
        Self::Wire(e)
    }
}
impl From<openiec61850_ber::SliceEncodeError> for CallerSettingServiceError {
    fn from(error: openiec61850_ber::SliceEncodeError) -> Self {
        Self::Wire(error.into())
    }
}
pub(super) fn required(capacity: usize, length: usize) -> Result<(), CallerSettingServiceError> {
    if length > capacity {
        Err(CallerSettingServiceError::Wire(
            openiec61850_ber::SliceEncodeError::BufferTooSmall { required: length }.into(),
        ))
    } else {
        Ok(())
    }
}
pub(super) fn target(
    seed: super::CallerSettingGroupSeed<'_>,
    name: ObjectName<'_>,
) -> CallerSettingTarget {
    if super::parent::parent(seed) == Some(name) {
        return CallerSettingTarget::Parent;
    }
    seed.attributes.iter().find(|a| a.name == name).map_or_else(
        || {
            seed.bindings
                .iter()
                .enumerate()
                .find_map(|(i, b)| {
                    if b.committed == name {
                        Some(CallerSettingTarget::Committed(i))
                    } else if b.editable == name {
                        Some(CallerSettingTarget::Editing(i))
                    } else {
                        None
                    }
                })
                .unwrap_or(CallerSettingTarget::Unknown)
        },
        |a| CallerSettingTarget::Attribute(a.role),
    )
}
fn resolve(
    runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
    variables: BorrowedVariables<'_>,
    targets: &mut [CallerSettingTarget],
) -> Result<(), CallerSettingServiceError> {
    if targets.len() < variables.len() {
        return Err(CallerSettingServiceError::Workspace);
    }
    let seed = runtime.seed();
    for (slot, v) in targets.iter_mut().zip(variables.iter()) {
        *slot = resolve_member(seed, v)?;
    }
    Ok(())
}
pub(super) fn resolve_member(
    seed: super::CallerSettingGroupSeed<'_>,
    v: BorrowedVariableSpecification<'_>,
) -> Result<CallerSettingTarget, CallerSettingServiceError> {
    let resolved = target(seed, v.name);
    if matches!(resolved, CallerSettingTarget::Parent)
        && let Some(selection) = v.alternate_access
    {
        return Ok(CallerSettingTarget::ParentAttribute(
            super::parent::component(seed, selection)?,
        ));
    }
    Ok(resolved)
}
pub(super) fn profile(
    limits: &CallerSettingServiceLimits,
) -> Result<(), CallerSettingServiceError> {
    let a = limits.read.data;
    let b = limits.services.services.variables.data;
    if a.max_depth > b.max_depth
        || a.max_values > b.max_values
        || a.max_encoded_size > b.max_encoded_size
        || a.max_value_octets > b.max_value_octets
    {
        return Err(CallerSettingServiceError::Profile);
    }
    Ok(())
}
pub(super) fn variables<'a>(
    access: BorrowedVariableAccess<'a>,
    lists: Option<&'a CallerNamedListRegistry<'_, '_>>,
    association: u64,
) -> Result<(BorrowedVariables<'a>, Option<CallerNamedList<'a>>), CallerSettingServiceError> {
    match access {
        BorrowedVariableAccess::ListOfVariables(v) => Ok((v, None)),
        BorrowedVariableAccess::VariableListName(n) => {
            let list = lists
                .ok_or(CallerSettingServiceError::Target)?
                .get(n, association)
                .map_err(CallerSettingServiceError::NamedList)?
                .ok_or(CallerSettingServiceError::Target)?;
            Ok((list.definition.variables, Some(list)))
        }
    }
}
#[derive(Debug)]
struct ReadValues<'a, 'memory> {
    buffers: &'a [CallerMmsWriteBuffer<'memory>],
    limits: crate::data::DataLimits,
}
impl GeneratedReadSource for ReadValues<'_, '_> {
    fn get(&self, index: usize) -> BorrowedAccessResult<'_> {
        BorrowedAccessResult::Success(
            decode_data_borrowed_with_limits(
                self.buffers[index].prepared().expect("staged Read member"),
                self.limits,
            )
            .expect("validated immutable Read Data"),
        )
    }
}
pub(super) fn read_encode(
    id: u32,
    request: BorrowedReadRequest<'_>,
    buffers: &[CallerMmsWriteBuffer<'_>],
    limits: &CallerSettingServiceLimits,
    w: &mut writer::Writer<'_>,
) -> Result<(), VariableAccessError> {
    let source = ReadValues {
        buffers,
        limits: limits.read.data,
    };
    let values = BorrowedAccessResults::generated(&source, buffers.len());
    variable_access::borrowed::encode_read_response_with::<VariableAccessError>(
        id,
        request
            .specification_with_result
            .then_some(request.variables),
        buffers.len(),
        limits.services.services.variables,
        |w| {
            variable_access::borrowed::encode_access_results(
                values,
                limits.services.services.variables,
                w,
            )
        },
        w,
    )
}
impl CallerMmsSettingGroup<'_, '_, '_, '_> {
    pub(super) fn stage_read(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        v: BorrowedVariableSpecification<'_>,
        target: CallerSettingTarget,
        context: CallerSettingServiceContext,
        limits: &CallerSettingServiceLimits,
        buffer: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), CallerSettingServiceError> {
        use CallerSettingServiceError as E;
        match target {
            CallerSettingTarget::Parent => {
                buffer.stage(|b| self.encode_parent(model, context.now, limits, b))?;
            }
            CallerSettingTarget::Attribute(role) | CallerSettingTarget::ParentAttribute(role) => {
                if matches!(target, CallerSettingTarget::Attribute(_))
                    && v.alternate_access.is_some()
                {
                    return Err(E::Target);
                }
                let value = self.scalar(role, context.now);
                model
                    .get(self.seed().attribute(role).ok_or(E::Target)?)
                    .ok_or(E::Target)?
                    .measure_value(value)
                    .map_err(|error| E::Model(CallerMmsModelError::Value { index: 0, error }))?;
                buffer
                    .stage(|b| encode_data_into_with_limits(value, limits.read.data, b))
                    .map_err(|e| E::Wire(e.into()))?;
            }
            CallerSettingTarget::Committed(_) => {
                buffer
                    .stage(|b| {
                        model
                            .get(v.name)
                            .ok_or(CallerMmsModelError::UnknownObject(0))?
                            .encode_projection_into(v.alternate_access, limits.read, b)
                    })
                    .map_err(E::Model)?;
            }
            CallerSettingTarget::Editing(i) => {
                let value = self
                    .core()
                    .private_value(context.association, i, context.now)
                    .map_err(E::Core)?;
                buffer
                    .stage(|b| value.encode_projection_into(v.alternate_access, limits.read, b))
                    .map_err(E::Model)?;
            }
            CallerSettingTarget::Unknown => return Err(E::Target),
        }
        Ok(())
    }
    /// Handle original SGCB/SG/SE Read/Write, returning None for unrelated operations/names.
    /// Read is fully preflighted and authorized before output. Write uses sequential per-member
    /// results: earlier admitted effects survive later refusal. Worst-case complete reply capacity
    /// is checked before all policy/activation/state changes. Named visibility/list permission
    /// precedes per-member access, and private edits require the exact live connection generation.
    /// N equals bindings.len()+2 and bounds activation metadata. Save replies before transport
    /// retry; never redispatch to retry a queue. Schema dispatch is an explicit limit opt-in with independent metadata policy.
    /// # Errors
    /// Whole profile/workspace/name-list/Read/output/batch-policy refusal without output mutation.
    /// Per-member Write errors use only the supplied finite profile; scratch/policy effects may change.
    /// # Panics
    /// Only if private immutable preflight/storage invariants are violated during publication.
    #[allow(
        clippy::too_many_arguments,
        reason = "Original model/list/context/request and detached output remain explicit"
    )]
    pub fn handle_mms<
        const N: usize,
        P: CallerSettingServicePolicy,
        H: CallerSettingGroupHandler<Error = u16>,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&CallerNamedListRegistry<'_, '_>>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut CallerSettingServiceDispatch<'_, '_, P, H>,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError> {
        self.handle_mms_with_activation::<N, P, H, _>(
            model,
            lists,
            request,
            dispatch,
            &mut CallerSettingModelActivation,
            output,
        )
    }
    /// Dispatch with explicit original event/history activation routing. Response capacity and all
    /// existing batch/member/list policy checks precede strategy invocation. The strategy runs only
    /// for admitted ActSG members, in original sequential Write order; previous successful members
    /// remain committed after a later refusal. Foreign requests delegate without strategy calls.
    /// # Errors
    /// Same wire/profile/policy contract as handle_mms, plus per-member publication refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Original dispatch and independent activation resources remain separate"
    )]
    pub fn handle_mms_with_activation<
        const N: usize,
        P: CallerSettingServicePolicy,
        H: CallerSettingGroupHandler<Error = u16>,
        A: CallerSettingServiceActivation<N, H>,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&CallerNamedListRegistry<'_, '_>>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut CallerSettingServiceDispatch<'_, '_, P, H>,
        activation: &mut A,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError> {
        self.handle_mms_data::<N, P, H, A>(
            model, lists, request, dispatch, activation, None, output,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "One original dispatch engine with an optional protected ordinary-service bridge"
    )]
    pub(in crate::server) fn handle_mms_data<
        const N: usize,
        P: CallerSettingServicePolicy,
        H: CallerSettingGroupHandler<Error = u16>,
        A: CallerSettingServiceActivation<N, H>,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&CallerNamedListRegistry<'_, '_>>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut CallerSettingServiceDispatch<'_, '_, P, H>,
        activation: &mut A,
        ordinary: Option<&mut dyn SettingDataAccess>,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError> {
        self.handle_mms_profile(
            model,
            lists,
            request,
            dispatch,
            &mut Bound::<ExactSettingCardinality<N>, A>::new(activation),
            ordinary,
            output,
        )
    }
    /// Runtime-cardinality dispatch through the same original MMS service engine.
    /// Full reply/list/batch/member admission and sequential Write semantics are unchanged.
    /// Complete original model assignment preflight precedes policy and activation strategy calls.
    /// The strategy owns explicit caller candidates/publication resources; no fixed-N sentinel.
    /// # Errors
    /// Same original wire/policy/model contract as handle_mms_with_activation.
    #[allow(
        clippy::too_many_arguments,
        reason = "Original request, policy and independent activation resources"
    )]
    pub fn handle_mms_runtime<P, H, A>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&CallerNamedListRegistry<'_, '_>>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut CallerSettingServiceDispatch<'_, '_, P, H>,
        activation: &mut A,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError>
    where
        P: CallerSettingServicePolicy,
        H: CallerSettingGroupHandler<Error = u16>,
        A: CallerSettingRuntimeActivation<H>,
    {
        self.handle_mms_profile(
            model,
            lists,
            request,
            dispatch,
            &mut Bound::<RuntimeSettingCardinality, A>::new(activation),
            None,
            output,
        )
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "One original service engine with independent activation and ordinary-service owners"
    )]
    fn handle_mms_profile<
        P: CallerSettingServicePolicy,
        H: CallerSettingGroupHandler<Error = u16>,
        A: Activation<H>,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&CallerNamedListRegistry<'_, '_>>,
        request: BorrowedServerRequest<'_>,
        dispatch: &mut CallerSettingServiceDispatch<'_, '_, P, H>,
        activation: &mut A,
        ordinary: Option<&mut dyn SettingDataAccess>,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerSettingServiceError> {
        use CallerSettingServiceError as E;
        if let BorrowedMmsRequest::GetVariableAccessAttributes { name, .. } = request.value {
            return if dispatch.limits.metadata {
                self.metadata(model, request, name, dispatch, output)
            } else {
                Ok(None)
            };
        }
        let (access, write) = match request.value {
            BorrowedMmsRequest::Read(r) => (r.variables, false),
            BorrowedMmsRequest::Write(r) => (r.variables, true),
            _ => return Ok(None),
        };
        let (members, list) = variables(access, lists, dispatch.context.association.id)?;
        if !members
            .iter()
            .any(|v| !matches!(target(self.seed(), v.name), CallerSettingTarget::Unknown))
        {
            return Ok(None);
        }
        profile(&dispatch.limits)?;
        self.check_model(model, dispatch.limits.types)
            .map_err(E::Binding)?;
        activation.validate(self)?;
        // Revalidate expanded definitions with the exact shared codec/profile too.
        writer::measured(|w| {
            variable_access::requests::encode_read(
                0,
                BorrowedReadRequest {
                    specification_with_result: false,
                    variables: BorrowedVariableAccess::ListOfVariables(members),
                },
                dispatch.limits.services.services.variables,
                w,
            )
        })?;
        resolve(self, members, dispatch.workspace.targets)?;
        if dispatch.workspace.targets[..members.len()].iter().any(|t| {
            matches!(
                t,
                CallerSettingTarget::Parent | CallerSettingTarget::ParentAttribute(_)
            )
        }) {
            self.validate_parent(model, dispatch.limits.types)?;
        }
        if write {
            let BorrowedMmsRequest::Write(r) = request.value else {
                unreachable!()
            };
            self.write_mms::<P, H, A>(
                model,
                request.invoke_id,
                r,
                members,
                list,
                dispatch,
                activation,
                ordinary,
                output,
            )
            .map(Some)
        } else {
            let BorrowedMmsRequest::Read(r) = request.value else {
                unreachable!()
            };
            self.read_mms(
                model,
                request.invoke_id,
                r,
                members,
                list,
                dispatch,
                ordinary,
                output,
            )
            .map(Some)
        }
    }
    /// Ready runtime-cardinality typed handler over the original engine. Pair it with
    /// CallerMmsServiceAdapter using identical service limits. Drop it before changing
    /// context, workspaces or publication records. Save completed replies before retrying
    /// transport admission; do not redispatch committed activation.
    pub fn mms_service_runtime<'a, P, H, A>(
        &'a mut self,
        model: &'a mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&'a CallerNamedListRegistry<'_, '_>>,
        dispatch: &'a mut CallerSettingServiceDispatch<'_, '_, P, H>,
        activation: &'a mut A,
    ) -> impl CallerMmsServiceHandler<Error = CallerSettingServiceError> + 'a
    where
        P: CallerSettingServicePolicy + 'a,
        H: CallerSettingGroupHandler<Error = u16> + 'a,
        A: CallerSettingRuntimeActivation<H> + 'a,
    {
        move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            self.handle_mms_runtime(model, lists, request, dispatch, activation, output)?
                .ok_or(CallerSettingServiceError::Unsupported)
        }
    }
    /// Build a ready shared typed-handler closure for one borrowed dispatch scope.
    /// Wrap it in CallerMmsServiceAdapter with the same paired service limits. Drop the scoped
    /// handler before changing context/workspace or registering definitions; use handle_mms for
    /// composition/delegation. This installs neither a transport nor implicit negative mappings.
    pub fn mms_service<
        'a,
        const N: usize,
        P: CallerSettingServicePolicy + 'a,
        H: CallerSettingGroupHandler<Error = u16> + 'a,
    >(
        &'a mut self,
        model: &'a mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&'a CallerNamedListRegistry<'_, '_>>,
        dispatch: &'a mut CallerSettingServiceDispatch<'_, '_, P, H>,
    ) -> impl CallerMmsServiceHandler<Error = CallerSettingServiceError> + 'a {
        move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            self.handle_mms::<N, P, H>(model, lists, request, dispatch, output)?
                .ok_or(CallerSettingServiceError::Unsupported)
        }
    }
    /// Scoped typed handler with an explicit borrowed activation/publication strategy.
    /// Pair limits with CallerMmsServiceAdapter and save completed replies before queue retries.
    /// Drop the scoped handler before updating context, publication records or workspaces.
    pub fn mms_service_with_activation<
        'a,
        const N: usize,
        P: CallerSettingServicePolicy + 'a,
        H: CallerSettingGroupHandler<Error = u16> + 'a,
        A: CallerSettingServiceActivation<N, H> + 'a,
    >(
        &'a mut self,
        model: &'a mut CallerMmsModel<'_, '_, '_, '_>,
        lists: Option<&'a CallerNamedListRegistry<'_, '_>>,
        dispatch: &'a mut CallerSettingServiceDispatch<'_, '_, P, H>,
        activation: &'a mut A,
    ) -> impl CallerMmsServiceHandler<Error = CallerSettingServiceError> + 'a {
        move |request: BorrowedServerRequest<'_>, output: &mut [u8]| {
            self.handle_mms_with_activation::<N, P, H, A>(
                model, lists, request, dispatch, activation, output,
            )?
            .ok_or(CallerSettingServiceError::Unsupported)
        }
    }
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Keep all staging, complete response admission and both policies before publication"
    )]
    fn read_mms<P: CallerSettingServicePolicy, H>(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        id: u32,
        request: BorrowedReadRequest<'_>,
        members: BorrowedVariables<'_>,
        list: Option<CallerNamedList<'_>>,
        d: &mut CallerSettingServiceDispatch<'_, '_, P, H>,
        mut ordinary: Option<&mut dyn SettingDataAccess>,
        output: &mut [u8],
    ) -> Result<usize, CallerSettingServiceError> {
        use CallerSettingServiceError as E;
        let count = members.len();
        if d.workspace.reads.len() < count {
            return Err(E::Workspace);
        }
        for ((v, target), buffer) in members
            .iter()
            .zip(d.workspace.targets.iter())
            .zip(d.workspace.reads.iter_mut())
        {
            if matches!(*target, CallerSettingTarget::Unknown) {
                ordinary
                    .as_deref()
                    .ok_or(E::Target)?
                    .stage_read(model, v, buffer)?;
            } else {
                self.stage_read(model, v, *target, d.context, &d.limits, buffer)?;
            }
        }
        let size = writer::measured(|w| {
            read_encode(id, request, &d.workspace.reads[..count], &d.limits, w)
        })?;
        required(
            output
                .len()
                .min(d.limits.services.max_pdu_size)
                .min(d.limits.read.max_response_bytes),
            size,
        )?;
        if list.is_some_and(|l| !d.policy.authorize_named_list(d.context, false, l))
            || !d.policy.authorize_batch(d.context, false, count)
        {
            return Err(E::Denied);
        }
        if let Some(data) = ordinary.as_deref_mut()
            && d.workspace.targets[..count]
                .iter()
                .any(|t| matches!(t, CallerSettingTarget::Unknown))
        {
            data.authorize_batch(false, members, None, list)?;
        }
        for (index, variable) in members.iter().enumerate() {
            if matches!(d.workspace.targets[index], CallerSettingTarget::Unknown) {
                ordinary
                    .as_deref_mut()
                    .ok_or(E::Target)?
                    .authorize_read(model, index, variable)?;
                continue;
            }
            self.authorize_member(
                d.policy,
                CallerSettingServiceAccess {
                    context: d.context,
                    write: false,
                    index,
                    variable,
                    proposed: None,
                },
                d.workspace.targets[index],
            )?;
        }
        writer::encode_into(output, |w| {
            read_encode(id, request, &d.workspace.reads[..count], &d.limits, w)
        })
        .map_err(Into::into)
    }
}
#[derive(Clone, Copy)]
enum Command {
    Select(u16),
    Cancel,
    Confirm,
    Noop,
    Activate(u16),
    Edit(usize),
}
impl CallerMmsSettingGroup<'_, '_, '_, '_> {
    #[allow(
        clippy::too_many_arguments,
        reason = "Original member, ownership and independent candidate storage stay explicit"
    )]
    fn prepare_command<H: CallerSettingGroupHandler<Error = u16>, A: Activation<H>>(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        index: usize,
        target: CallerSettingTarget,
        v: BorrowedVariableSpecification<'_>,
        proposed: BorrowedData<'_>,
        context: CallerSettingServiceContext,
        limits: &CallerSettingServiceLimits,
        buffer: &mut CallerMmsWriteBuffer<'_>,
        activation: &A,
    ) -> Result<Command, CallerSettingServiceError> {
        use CallerSettingServiceError as E;
        match target {
            CallerSettingTarget::Editing(i) => {
                let retained = self
                    .core()
                    .private_value(context.association, i, context.now)
                    .map_err(E::Core)?;
                buffer
                    .prepare_value(retained, v.alternate_access, proposed, limits.write)
                    .map_err(E::Model)?;
                self.core()
                    .validate_edit_write(
                        context.association,
                        i,
                        buffer.prepared().expect("private candidate validated"),
                        context.now,
                    )
                    .map_err(E::Core)?;
                Ok(Command::Edit(i))
            }
            CallerSettingTarget::Attribute(role) => {
                if v.alternate_access.is_some() {
                    return Err(E::Target);
                }
                if matches!(
                    role,
                    CallerSettingAttribute::Active
                        | CallerSettingAttribute::Edit
                        | CallerSettingAttribute::Confirm
                ) {
                    model
                        .get(v.name)
                        .ok_or(E::Target)?
                        .measure_value(proposed)
                        .map_err(|error| {
                            E::Model(CallerMmsModelError::Value { index: 0, error })
                        })?;
                }
                match (role, proposed) {
                    (CallerSettingAttribute::Active, BorrowedData::Unsigned(g)) => {
                        let g = u16::try_from(g).map_err(|_| E::Profile)?;
                        activation
                            .preflight(
                                self,
                                model,
                                CallerSettingActivationRequest {
                                    group: g,
                                    index,
                                    context,
                                },
                                limits,
                            )
                            .map_err(E::Activation)?;
                        Ok(Command::Activate(g))
                    }
                    (CallerSettingAttribute::Edit, BorrowedData::Unsigned(0)) => {
                        if self
                            .core()
                            .current_edit(context.now)
                            .is_some_and(|e| e.owner != context.association)
                        {
                            return Err(E::Denied);
                        }
                        Ok(Command::Cancel)
                    }
                    (CallerSettingAttribute::Edit, BorrowedData::Unsigned(g)) => {
                        let g = u16::try_from(g).map_err(|_| E::Profile)?;
                        let candidate = self
                            .core()
                            .validate_select(context.association, g, context.now)
                            .map_err(E::Core)?;
                        self.validate_reservation(model, candidate, context.now)?;
                        Ok(Command::Select(g))
                    }
                    (CallerSettingAttribute::Confirm, BorrowedData::Boolean(true)) => {
                        self.core()
                            .validate_confirm(context.association, context.now)
                            .map_err(E::Core)?;
                        Ok(Command::Confirm)
                    }
                    (CallerSettingAttribute::Confirm, BorrowedData::Boolean(false)) => {
                        Ok(Command::Noop)
                    }
                    (
                        CallerSettingAttribute::Number
                        | CallerSettingAttribute::LastActivation
                        | CallerSettingAttribute::Reservation,
                        _,
                    ) => Err(E::Target),
                    _ => Err(E::Profile),
                }
            }
            _ => Err(E::Target),
        }
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Original command, model, target and independent policy/activation resources"
    )]
    pub(super) fn write_member_profile<
        P: CallerSettingServicePolicy + ?Sized,
        H: CallerSettingGroupHandler<Error = u16>,
        A: Activation<H>,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        access: CallerSettingServiceAccess<'_>,
        target: CallerSettingTarget,
        buffer: &mut CallerMmsWriteBuffer<'_>,
        limits: &CallerSettingServiceLimits,
        policy: &mut P,
        handler: &mut H,
        activation: &mut A,
        publication: Option<&mut dyn CallerSettingPublication>,
    ) -> Result<(), CallerSettingServiceError> {
        use CallerSettingServiceError as E;
        let variable = access.variable;
        let proposed = access.proposed.ok_or(E::Profile)?;
        let context = access.context;
        let index = access.index;
        let original_target = target;
        let (target, effective) = match target {
            CallerSettingTarget::ParentAttribute(role) => (
                CallerSettingTarget::Attribute(role),
                BorrowedVariableSpecification {
                    name: self.seed().attribute(role).ok_or(E::Target)?,
                    alternate_access: None,
                },
            ),
            target => (target, variable),
        };
        let command = self.prepare_command::<H, A>(
            model, index, target, effective, proposed, context, limits, buffer, activation,
        )?;
        self.authorize_member(policy, access, original_target)?;
        match command {
            Command::Select(g) => self
                .core_mut()
                .select_edit(context.association, g, context.now)
                .map_err(E::Core),
            Command::Cancel => {
                self.core_mut().expire(context.now);
                self.core_mut().disconnect(context.association);
                Ok(())
            }
            Command::Confirm => self
                .core_mut()
                .confirm_edit(context.association, context.now)
                .map_err(E::Core),
            Command::Noop => Ok(()),
            Command::Edit(i) => self
                .core_mut()
                .write(
                    context.association,
                    i,
                    buffer.prepared().expect("validated private candidate"),
                    context.now,
                )
                .map_err(E::Core),
            Command::Activate(group) => {
                let request = CallerSettingActivationRequest {
                    group,
                    index,
                    context,
                };
                if let Some(publication) = publication {
                    activation.coordinated(self, model, request, limits, handler, publication)
                } else {
                    activation
                        .activate(self, model, request, limits, handler)
                        .map_err(E::Activation)
                }
            }
        }
    }
    fn validate_reservation(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        candidate: super::SettingGroupState,
        now: u64,
    ) -> Result<(), CallerSettingServiceError> {
        if let Some(name) = self.seed().attribute(CallerSettingAttribute::Reservation) {
            let seconds = candidate
                .current_edit(now)
                .expect("selected candidate")
                .deadline
                .saturating_sub(now)
                .div_ceil(1000);
            model
                .get(name)
                .ok_or(CallerSettingServiceError::Target)?
                .measure_value(BorrowedData::Unsigned(seconds))
                .map_err(|error| {
                    CallerSettingServiceError::Model(CallerMmsModelError::Value { index: 0, error })
                })?;
        }
        Ok(())
    }
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Keep sequential prepare, authorize and commit ordering explicit for each member"
    )]
    fn write_mms<
        P: CallerSettingServicePolicy,
        H: CallerSettingGroupHandler<Error = u16>,
        A: Activation<H>,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        id: u32,
        request: BorrowedWriteRequest<'_>,
        members: BorrowedVariables<'_>,
        list: Option<CallerNamedList<'_>>,
        d: &mut CallerSettingServiceDispatch<'_, '_, P, H>,
        activation: &mut A,
        mut ordinary: Option<&mut dyn SettingDataAccess>,
        output: &mut [u8],
    ) -> Result<usize, CallerSettingServiceError> {
        use CallerSettingServiceError as E;
        let count = members.len();
        if count != request.values.len() {
            return Err(E::Profile);
        }
        if d.workspace.results.len() < count || d.workspace.candidates.len() < count {
            return Err(E::Workspace);
        }
        writer::measured(|w| {
            variable_access::requests::encode_write(
                id,
                BorrowedWriteRequest {
                    variables: BorrowedVariableAccess::ListOfVariables(members),
                    values: request.values,
                },
                d.limits.services.services.variables,
                w,
            )
        })?;
        let results = &mut d.workspace.results[..count];
        let required_size = write_reply_bound(id, results, d.failures, &d.limits)?;
        required(
            output
                .len()
                .min(d.limits.services.max_pdu_size)
                .min(d.limits.read.max_response_bytes),
            required_size,
        )?;
        if list.is_some_and(|l| !d.policy.authorize_named_list(d.context, true, l))
            || !d.policy.authorize_batch(d.context, true, count)
        {
            return Err(E::Denied);
        }
        if let Some(data) = ordinary.as_deref_mut()
            && d.workspace.targets[..count]
                .iter()
                .any(|t| matches!(t, CallerSettingTarget::Unknown))
        {
            data.authorize_batch(true, members, Some(request.values), list)?;
        }
        for (index, (variable, proposed)) in members.iter().zip(request.values.iter()).enumerate() {
            let outcome = (|| {
                if matches!(d.workspace.targets[index], CallerSettingTarget::Unknown)
                    && let Some(data) = ordinary.as_deref_mut()
                {
                    return data.write(
                        model,
                        index,
                        variable,
                        proposed,
                        &mut d.workspace.candidates[index],
                    );
                }
                self.write_member_profile::<P, H, A>(
                    model,
                    CallerSettingServiceAccess {
                        context: d.context,
                        write: true,
                        index,
                        variable,
                        proposed: Some(proposed),
                    },
                    d.workspace.targets[index],
                    &mut d.workspace.candidates[index],
                    &d.limits,
                    d.policy,
                    d.handler,
                    activation,
                    None,
                )
            })();
            results[index] = match outcome {
                Ok(()) => WriteResult::Success,
                Err(ref error) => WriteResult::Failure(failure_code(error, d.failures)),
            };
        }
        variable_access::encode_write_response_into_with_limits(
            id,
            results,
            d.limits.services.services.variables,
            output,
        )
        .map_err(Into::into)
    }
}
pub(super) fn write_reply_bound(
    id: u32,
    results: &mut [WriteResult],
    failures: CallerSettingFailureProfile,
    limits: &CallerSettingServiceLimits,
) -> Result<usize, VariableAccessError> {
    let mut required_size = 0;
    for result in [
        WriteResult::Success,
        WriteResult::Failure(failures.denied),
        WriteResult::Failure(failures.invalid),
        WriteResult::Failure(failures.unavailable),
        WriteResult::Failure(failures.application),
    ] {
        results.fill(result);
        required_size = required_size.max(writer::measured(|w| {
            variable_access::borrowed::encode_write_response(
                id,
                BorrowedWriteResults::from_slice(results),
                limits.services.services.variables,
                w,
            )
        })?);
    }
    Ok(required_size)
}
pub(super) fn failure_code(
    error: &CallerSettingServiceError,
    p: CallerSettingFailureProfile,
) -> i64 {
    match error {
        CallerSettingServiceError::Denied
        | CallerSettingServiceError::Model(CallerMmsModelError::AccessDenied { .. })
        | CallerSettingServiceError::Core(CallerSettingGroupError::State(
            SettingStateError::Owned | SettingStateError::NoEdit,
        )) => p.denied,
        CallerSettingServiceError::Target
        | CallerSettingServiceError::Model(CallerMmsModelError::UnknownObject(_)) => p.unavailable,
        CallerSettingServiceError::Activation(CallerSettingActivationError::Core(
            CallerSettingGroupError::Application(_),
        )) => p.application,
        _ => p.invalid,
    }
}
impl CallerSettingFailureProfile {
    /// Select the caller's declared finite code for an original local setting-service refusal.
    /// This is the same mapping used by standalone/group dispatch and grants no authority or
    /// normative error-code interpretation. Mixed IED composition can reuse it without
    /// replacing per-family mappings with an unrelated common fallback.
    pub fn code_for(self, error: &CallerSettingServiceError) -> i64 {
        failure_code(error, self)
    }
}
