//! Sealed endpoint erasure keeps exact compile-time activation bounds and original resources.
use super::super::service::activation::{Bound, Mode};
use super::super::{
    CallerMmsReportAssociation, CallerMmsSettingGroup, CallerSettingFailureProfile,
    CallerSettingGroupHandler, CallerSettingPublication, CallerSettingRuntimeActivation,
    CallerSettingServiceAccess, CallerSettingServiceActivation, CallerSettingServiceContext,
    CallerSettingServiceDispatch, CallerSettingServiceError, CallerSettingServiceLimits,
    CallerSettingServicePolicy, CallerSettingServiceWorkspace, CallerSettingTarget, service,
};
use super::super::{ExactSettingCardinality, RuntimeSettingCardinality};
use crate::{
    runner::BorrowedMmsRequest,
    server::{BorrowedServerRequest, CallerMmsModel, CallerMmsWriteBuffer},
    variable_access::{BorrowedVariableSpecification, ObjectName, type_description::TypeLimits},
};
use core::marker::PhantomData;

pub(super) mod sealed {
    /// Constructible only by the original setting-service transaction after full preflight.
    pub struct RebindPermit {
        pub(in crate::server::setting_group) _private: (),
    }
    use super::{
        BorrowedServerRequest, BorrowedVariableSpecification, CallerMmsModel,
        CallerMmsReportAssociation, CallerMmsWriteBuffer, CallerSettingPublication,
        CallerSettingServiceAccess, CallerSettingServiceContext, CallerSettingServiceError,
        CallerSettingServiceLimits, CallerSettingServicePolicy, CallerSettingTarget, ObjectName,
        TypeLimits,
    };
    pub trait Endpoint {
        fn name_count(&self) -> usize;
        fn name(&self, index: usize) -> Option<ObjectName<'_>>;
        fn planned_name_count(&self) -> usize;
        fn planned_name(&self, index: usize) -> Option<ObjectName<'_>>;
        fn routes(&self, name: ObjectName<'_>) -> bool;
        fn validate(
            &self,
            model: &CallerMmsModel<'_, '_, '_, '_>,
            types: TypeLimits,
        ) -> Result<(), CallerSettingServiceError>;
        fn preflight_rebind(
            &self,
            model: &CallerMmsModel<'_, '_, '_, '_>,
            types: TypeLimits,
            version: Option<crate::server::CallerMmsModelVersion>,
        ) -> Result<(), CallerSettingServiceError>;
        fn commit_rebind(&mut self, model: &CallerMmsModel<'_, '_, '_, '_>, permit: RebindPermit);
        fn preflight_declaration(
            &self,
            model: &CallerMmsModel<'_, '_, '_, '_>,
            types: TypeLimits,
            version: Option<crate::server::CallerMmsModelVersion>,
        ) -> Result<(), CallerSettingServiceError>;
        fn commit_declaration(
            &mut self,
            model: &CallerMmsModel<'_, '_, '_, '_>,
            permit: RebindPermit,
        );
        fn resolve(
            &self,
            model: &CallerMmsModel<'_, '_, '_, '_>,
            variable: BorrowedVariableSpecification<'_>,
            types: TypeLimits,
        ) -> Result<CallerSettingTarget, CallerSettingServiceError>;
        fn stage_read(
            &self,
            model: &CallerMmsModel<'_, '_, '_, '_>,
            variable: BorrowedVariableSpecification<'_>,
            target: CallerSettingTarget,
            context: CallerSettingServiceContext,
            limits: &CallerSettingServiceLimits,
            buffer: &mut CallerMmsWriteBuffer<'_>,
        ) -> Result<(), CallerSettingServiceError>;
        fn authorize_read(
            &self,
            policy: &mut dyn CallerSettingServicePolicy,
            access: CallerSettingServiceAccess<'_>,
            target: CallerSettingTarget,
        ) -> Result<(), CallerSettingServiceError>;
        #[allow(
            clippy::too_many_arguments,
            reason = "Original member resources and explicit current-owner publication"
        )]
        fn write(
            &mut self,
            model: &mut CallerMmsModel<'_, '_, '_, '_>,
            access: CallerSettingServiceAccess<'_>,
            target: CallerSettingTarget,
            buffer: &mut CallerMmsWriteBuffer<'_>,
            limits: &CallerSettingServiceLimits,
            policy: &mut dyn CallerSettingServicePolicy,
            publication: Option<&mut dyn CallerSettingPublication>,
        ) -> Result<(), CallerSettingServiceError>;
        fn metadata(
            &self,
            model: &CallerMmsModel<'_, '_, '_, '_>,
            request: BorrowedServerRequest<'_>,
            context: CallerSettingServiceContext,
            limits: &CallerSettingServiceLimits,
            policy: &mut dyn CallerSettingServicePolicy,
            output: &mut [u8],
        ) -> Result<usize, CallerSettingServiceError>;
        fn disconnect(&mut self, owner: CallerMmsReportAssociation) -> bool;
        fn expire(&mut self, now: u64) -> bool;
    }
}
/// Sealed borrowed SGCB endpoint for a heterogeneous original-model service table.
/// Construct through CallerSettingEndpoint::new; erasure does not allocate or alter lifecycle.
/// An erased endpoint cannot safely manufacture the private transaction permit to commit
/// a model binding without complete group preflight.
/// ```compile_fail
/// use openiec61850_mms::server::{CallerMmsModel, setting_group::CallerMmsSettingEndpoint};
/// fn bypass(endpoint: &mut dyn CallerMmsSettingEndpoint, model: &CallerMmsModel<'_, '_, '_, '_>) {
///     endpoint.commit_rebind(model, Default::default());
/// }
/// ```
pub trait CallerMmsSettingEndpoint: sealed::Endpoint {}

/// One original runtime, exact activation cardinality, actuator and publication strategy.
/// The resources remain independently owned by the caller and are recovered by dropping this
/// wrapper. Each actuator may bind its own immutable target identity rather than guessing from
/// a group number shared by several SGCBs. No model/committed/private state is copied.
pub struct CallerSettingProfileEndpoint<'r, 'seed, 'slots, 'schema, 'memory, M, H, A> {
    runtime: &'r mut CallerMmsSettingGroup<'seed, 'slots, 'schema, 'memory>,
    handler: &'r mut H,
    activation: &'r mut A,
    marker: PhantomData<M>,
    proposed: Option<super::super::CallerSettingGroupDeclaration<'seed>>,
}
/// Exact-cardinality original endpoint; N must equal the complete binding count plus two.
pub type CallerSettingEndpoint<'r, 'seed, 'slots, 'schema, 'memory, const N: usize, H, A> =
    CallerSettingProfileEndpoint<
        'r,
        'seed,
        'slots,
        'schema,
        'memory,
        ExactSettingCardinality<N>,
        H,
        A,
    >;
/// Runtime-cardinality endpoint over the same model, routing and lifecycle engine.
/// Its strategy supplies complete candidate/publication storage without a const-N sentinel.
pub type CallerSettingRuntimeEndpoint<'r, 'seed, 'slots, 'schema, 'memory, H, A> =
    CallerSettingProfileEndpoint<
        'r,
        'seed,
        'slots,
        'schema,
        'memory,
        RuntimeSettingCardinality,
        H,
        A,
    >;
impl<'r, 'seed, 'slots, 'schema, 'memory, const N: usize, H, A>
    CallerSettingEndpoint<'r, 'seed, 'slots, 'schema, 'memory, N, H, A>
where
    H: CallerSettingGroupHandler<Error = u16>,
    A: CallerSettingServiceActivation<N, H>,
{
    /// Borrow original resources; group attachment still checks exact N and model binding.
    pub fn new(
        runtime: &'r mut CallerMmsSettingGroup<'seed, 'slots, 'schema, 'memory>,
        handler: &'r mut H,
        activation: &'r mut A,
    ) -> Self {
        Self {
            runtime,
            handler,
            activation,
            marker: PhantomData,
            proposed: None,
        }
    }
}
impl<'r, 'seed, 'slots, 'schema, 'memory, H, A>
    CallerSettingRuntimeEndpoint<'r, 'seed, 'slots, 'schema, 'memory, H, A>
where
    H: CallerSettingGroupHandler<Error = u16>,
    A: CallerSettingRuntimeActivation<H>,
{
    /// Borrow the original runtime and explicit runtime-cardinality activation/publication owner.
    /// Construction does not mutate, grant access or reset private authority; group attachment
    /// validates the full original model and all scoped names before dispatch.
    pub fn new(
        runtime: &'r mut CallerMmsSettingGroup<'seed, 'slots, 'schema, 'memory>,
        handler: &'r mut H,
        activation: &'r mut A,
    ) -> Self {
        Self {
            runtime,
            handler,
            activation,
            marker: PhantomData,
            proposed: None,
        }
    }
}
impl<'seed, M, H, A> CallerSettingProfileEndpoint<'_, 'seed, '_, '_, '_, M, H, A> {
    /// Stage complete proposed declarations on this original endpoint without changing routing,
    /// runtime state, model or authority. Use the group's checked reengineering transaction to
    /// validate/commit them. Names/types must outlive the retained original runtime.
    #[must_use]
    pub fn with_declaration(
        mut self,
        proposed: super::super::CallerSettingGroupDeclaration<'seed>,
    ) -> Self {
        self.proposed = Some(proposed);
        self
    }
    fn planned_seed(&self) -> super::super::CallerSettingGroupSeed<'_> {
        self.proposed
            .map_or_else(|| self.runtime.seed(), |p| self.runtime.declaration_seed(p))
    }
}
fn name_count(seed: super::super::CallerSettingGroupSeed<'_>) -> usize {
    seed.bindings.len() * 2
        + seed.attributes.len()
        + usize::from(super::super::parent::parent(seed).is_some())
}
fn name_at(seed: super::super::CallerSettingGroupSeed<'_>, index: usize) -> Option<ObjectName<'_>> {
    let pairs = seed.bindings.len() * 2;
    if index < pairs {
        return Some(if index.is_multiple_of(2) {
            seed.bindings[index / 2].committed
        } else {
            seed.bindings[index / 2].editable
        });
    }
    if let Some(attribute) = seed.attributes.get(index - pairs) {
        return Some(attribute.name);
    }
    (index == pairs + seed.attributes.len())
        .then(|| super::super::parent::parent(seed))
        .flatten()
}
struct Policy<'a>(&'a mut dyn CallerSettingServicePolicy);
impl CallerSettingServicePolicy for Policy<'_> {
    fn authorize_parent(&mut self, a: CallerSettingServiceAccess<'_>) -> bool {
        self.0.authorize_parent(a)
    }
    fn authorize_metadata(&mut self, c: CallerSettingServiceContext, n: ObjectName<'_>) -> bool {
        self.0.authorize_metadata(c, n)
    }
    fn authorize_named_list(
        &mut self,
        c: CallerSettingServiceContext,
        w: bool,
        l: crate::server::CallerNamedList<'_>,
    ) -> bool {
        self.0.authorize_named_list(c, w, l)
    }
    fn authorize_batch(&mut self, c: CallerSettingServiceContext, w: bool, n: usize) -> bool {
        self.0.authorize_batch(c, w, n)
    }
    fn authorize_member(&mut self, a: CallerSettingServiceAccess<'_>) -> bool {
        self.0.authorize_member(a)
    }
}
impl<M, H, A> sealed::Endpoint for CallerSettingProfileEndpoint<'_, '_, '_, '_, '_, M, H, A>
where
    H: CallerSettingGroupHandler<Error = u16>,
    M: Mode<H, A>,
{
    fn name_count(&self) -> usize {
        name_count(self.runtime.seed())
    }
    fn name(&self, index: usize) -> Option<ObjectName<'_>> {
        name_at(self.runtime.seed(), index)
    }
    fn planned_name_count(&self) -> usize {
        name_count(self.planned_seed())
    }
    fn planned_name(&self, index: usize) -> Option<ObjectName<'_>> {
        name_at(self.planned_seed(), index)
    }
    fn routes(&self, name: ObjectName<'_>) -> bool {
        !matches!(
            service::target(self.runtime.seed(), name),
            CallerSettingTarget::Unknown
        )
    }
    fn validate(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
    ) -> Result<(), CallerSettingServiceError> {
        M::validate(self.runtime)?;
        self.runtime
            .check_model(model, types)
            .map_err(CallerSettingServiceError::Binding)
    }
    fn preflight_rebind(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
        version: Option<crate::server::CallerMmsModelVersion>,
    ) -> Result<(), CallerSettingServiceError> {
        M::validate(self.runtime)?;
        self.runtime
            .preflight_rebind_to(model, types, model.storage_identity().with_version(version))
            .map_err(CallerSettingServiceError::Binding)
    }
    fn commit_rebind(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        _permit: sealed::RebindPermit,
    ) {
        self.runtime.commit_rebind(model);
    }
    fn preflight_declaration(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
        version: Option<crate::server::CallerMmsModelVersion>,
    ) -> Result<(), CallerSettingServiceError> {
        M::validate(self.runtime)?;
        self.runtime
            .preflight_declaration_to(
                model,
                types,
                model.storage_identity().with_version(version),
                self.proposed,
            )
            .map_err(CallerSettingServiceError::Binding)
    }
    fn commit_declaration(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        _permit: sealed::RebindPermit,
    ) {
        self.runtime.commit_declaration(model, self.proposed.take());
    }
    fn resolve(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        variable: BorrowedVariableSpecification<'_>,
        types: TypeLimits,
    ) -> Result<CallerSettingTarget, CallerSettingServiceError> {
        let resolved = service::resolve_member(self.runtime.seed(), variable)?;
        if matches!(
            resolved,
            CallerSettingTarget::Parent | CallerSettingTarget::ParentAttribute(_)
        ) {
            self.runtime.validate_parent(model, types)?;
        }
        Ok(resolved)
    }
    fn stage_read(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        variable: BorrowedVariableSpecification<'_>,
        target: CallerSettingTarget,
        context: CallerSettingServiceContext,
        limits: &CallerSettingServiceLimits,
        buffer: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), CallerSettingServiceError> {
        self.runtime
            .stage_read(model, variable, target, context, limits, buffer)
    }
    fn authorize_read(
        &self,
        policy: &mut dyn CallerSettingServicePolicy,
        access: CallerSettingServiceAccess<'_>,
        target: CallerSettingTarget,
    ) -> Result<(), CallerSettingServiceError> {
        self.runtime.authorize_member(policy, access, target)
    }
    fn write(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        access: CallerSettingServiceAccess<'_>,
        target: CallerSettingTarget,
        buffer: &mut CallerMmsWriteBuffer<'_>,
        limits: &CallerSettingServiceLimits,
        policy: &mut dyn CallerSettingServicePolicy,
        publication: Option<&mut dyn CallerSettingPublication>,
    ) -> Result<(), CallerSettingServiceError> {
        self.runtime.write_member_profile(
            model,
            access,
            target,
            buffer,
            limits,
            policy,
            self.handler,
            &mut Bound::<M, A>::new(self.activation),
            publication,
        )
    }
    fn metadata(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        request: BorrowedServerRequest<'_>,
        context: CallerSettingServiceContext,
        limits: &CallerSettingServiceLimits,
        policy: &mut dyn CallerSettingServicePolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerSettingServiceError> {
        let mut policy = Policy(policy);
        let mut handler = ();
        let mut dispatch = CallerSettingServiceDispatch {
            context,
            policy: &mut policy,
            handler: &mut handler,
            workspace: CallerSettingServiceWorkspace {
                targets: &mut [],
                reads: &mut [],
                candidates: &mut [],
                results: &mut [],
            },
            limits: *limits,
            failures: CallerSettingFailureProfile {
                denied: 0,
                invalid: 0,
                unavailable: 0,
                application: 0,
            },
        };
        let BorrowedMmsRequest::GetVariableAccessAttributes { name, .. } = request.value else {
            return Err(CallerSettingServiceError::Unsupported);
        };
        self.runtime
            .metadata(model, request, name, &mut dispatch, output)?
            .ok_or(CallerSettingServiceError::Target)
    }
    fn disconnect(&mut self, owner: CallerMmsReportAssociation) -> bool {
        self.runtime.core_mut().disconnect(owner)
    }
    fn expire(&mut self, now: u64) -> bool {
        self.runtime.core_mut().expire(now)
    }
}
impl<M, H, A> CallerMmsSettingEndpoint for CallerSettingProfileEndpoint<'_, '_, '_, '_, '_, M, H, A>
where
    H: CallerSettingGroupHandler<Error = u16>,
    M: Mode<H, A>,
{
}
