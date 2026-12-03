//! Closed cardinality profiles share one service engine and preserve exact legacy N checks.
use super::{
    CallerMmsModel, CallerMmsSettingGroup, CallerMmsWriteBuffer, CallerSettingActivationError,
    CallerSettingActivationRequest, CallerSettingGroupHandler, CallerSettingServiceActivation,
    CallerSettingServiceError, CallerSettingServiceLimits,
};
use core::marker::PhantomData;
/// Explicit publication for an already authorized original ActSG member.
/// Use the original model/event/history transaction before invoking the supplied actuator.
/// Refusal must preserve retained participants. Caller scratch covers every original
/// setting assignment plus ActSG/LActTm; no cardinality subset or authority is inferred.
pub trait CallerSettingPublication {
    /// Publish one complete activation with original caller resources.
    /// # Errors
    /// Original model/publication/actuator admission refused without retained changes.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent original activation resources"
    )]
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut dyn CallerSettingGroupHandler<Error = u16>,
    ) -> Result<(), CallerSettingActivationError<u16>>;
}
impl<F> CallerSettingPublication for F
where
    F: FnMut(
        &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        &mut CallerMmsModel<'_, '_, '_, '_>,
        CallerSettingActivationRequest,
        &CallerSettingServiceLimits,
        &mut [CallerMmsWriteBuffer<'_>],
        &mut [u8],
        &mut dyn CallerSettingGroupHandler<Error = u16>,
    ) -> Result<(), CallerSettingActivationError<u16>>,
{
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut dyn CallerSettingGroupHandler<Error = u16>,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        self(
            runtime,
            model,
            request,
            limits,
            candidates,
            encoded_values,
            handler,
        )
    }
}
/// Runtime-cardinality activation/publication strategy for an already admitted ActSG member.
/// It must complete original model/event/history admission before physical actuation. It runs
/// only after complete reply capacity and existing member/list/batch authorization. It must
/// preserve retained participants on refusal; earlier successful Write members remain committed.
pub trait CallerSettingRuntimeActivation<H: CallerSettingGroupHandler<Error = u16>> {
    /// Opt into publication supplied by the current common-router member.
    /// Default refuses this new profile instead of silently running a model-only strategy.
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
    /// Publish one admitted activation through the original runtime/model transaction.
    /// # Errors
    /// Original activation, candidate/publication admission or application refusal.
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>>;
}
impl<H, F> CallerSettingRuntimeActivation<H> for F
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
/// Explicit model-only runtime-cardinality strategy. No report/history authority is inferred.
pub struct CallerSettingCandidateActivation<'work, 'memory> {
    /// Independent complete candidates for every binding followed by ActSG/LActTm.
    pub candidates: &'work mut [CallerMmsWriteBuffer<'memory>],
    /// Complete committed group BER plus at most 15 metadata bytes; disposable scratch.
    pub encoded_values: &'work mut [u8],
}
impl<H: CallerSettingGroupHandler<Error = u16>> CallerSettingRuntimeActivation<H>
    for CallerSettingCandidateActivation<'_, '_>
{
    fn activate_coordinated(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
        publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError> {
        publication
            .activate(
                runtime,
                model,
                request,
                limits,
                self.candidates,
                self.encoded_values,
                handler,
            )
            .map_err(CallerSettingServiceError::Activation)
    }
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        runtime.activate_in_model_with_candidates(
            model,
            request.group,
            request.context.now,
            request.context.activation_utc,
            limits.types,
            limits.write,
            self.candidates,
            self.encoded_values,
            handler,
        )
    }
}
#[doc(hidden)]
pub struct ExactSettingCardinality<const N: usize>;
#[doc(hidden)]
pub struct RuntimeSettingCardinality;
pub(in crate::server::setting_group) trait Mode<H: CallerSettingGroupHandler<Error = u16>, A> {
    fn coordinated(
        _strategy: &mut A,
        _runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        _model: &mut CallerMmsModel<'_, '_, '_, '_>,
        _request: CallerSettingActivationRequest,
        _limits: &CallerSettingServiceLimits,
        _handler: &mut H,
        _publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError> {
        Err(CallerSettingServiceError::Profile)
    }
    fn validate(
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError>;
    fn preflight(
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
    ) -> Result<(), CallerSettingActivationError<u16>>;
    fn activate(
        strategy: &mut A,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>>;
}
impl<const N: usize, H, A> Mode<H, A> for ExactSettingCardinality<N>
where
    H: CallerSettingGroupHandler<Error = u16>,
    A: CallerSettingServiceActivation<N, H>,
{
    fn coordinated(
        strategy: &mut A,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
        publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError> {
        strategy.activate_coordinated(runtime, model, request, limits, handler, publication)
    }
    fn validate(
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        if runtime.activation_assignment_count() == N {
            Ok(())
        } else {
            Err(CallerSettingServiceError::Profile)
        }
    }
    fn preflight(
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        runtime.preflight_activation::<N>(
            model,
            request.group,
            request.context.activation_utc,
            limits.types,
        )
    }
    fn activate(
        strategy: &mut A,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        CallerSettingServiceActivation::activate(strategy, runtime, model, request, limits, handler)
    }
}
impl<H, A> Mode<H, A> for RuntimeSettingCardinality
where
    H: CallerSettingGroupHandler<Error = u16>,
    A: CallerSettingRuntimeActivation<H>,
{
    fn coordinated(
        strategy: &mut A,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
        publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError> {
        strategy.activate_coordinated(runtime, model, request, limits, handler, publication)
    }
    fn validate(
        _: &CallerMmsSettingGroup<'_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        Ok(())
    }
    fn preflight(
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        runtime.preflight_projected_activation(
            model,
            request.group,
            request.context.activation_utc,
            limits.types,
        )
    }
    fn activate(
        strategy: &mut A,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        CallerSettingRuntimeActivation::activate(strategy, runtime, model, request, limits, handler)
    }
}
pub(in crate::server::setting_group) trait Activation<H: CallerSettingGroupHandler<Error = u16>> {
    fn coordinated(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
        publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError>;
    fn validate(
        &self,
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError>;
    fn preflight(
        &self,
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
    ) -> Result<(), CallerSettingActivationError<u16>>;
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>>;
}
pub(in crate::server::setting_group) struct Bound<'a, M, A> {
    strategy: &'a mut A,
    marker: PhantomData<M>,
}
impl<'a, M, A> Bound<'a, M, A> {
    pub fn new(strategy: &'a mut A) -> Self {
        Self {
            strategy,
            marker: PhantomData,
        }
    }
}
impl<M, H, A> Activation<H> for Bound<'_, M, A>
where
    H: CallerSettingGroupHandler<Error = u16>,
    M: Mode<H, A>,
{
    fn coordinated(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
        publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError> {
        M::coordinated(
            self.strategy,
            runtime,
            model,
            request,
            limits,
            handler,
            publication,
        )
    }
    fn validate(
        &self,
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        M::validate(runtime)
    }
    fn preflight(
        &self,
        runtime: &CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        M::preflight(runtime, model, request, limits)
    }
    fn activate(
        &mut self,
        runtime: &mut CallerMmsSettingGroup<'_, '_, '_, '_>,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        request: CallerSettingActivationRequest,
        limits: &CallerSettingServiceLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        M::activate(self.strategy, runtime, model, request, limits, handler)
    }
}
