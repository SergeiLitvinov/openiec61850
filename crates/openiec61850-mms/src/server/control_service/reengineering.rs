//! Explicit idle CO reengineering preserves the original lifecycle/replay/output lineage.
use super::{
    CallerMmsControlService, CallerMmsModel, ControlError, ControlServiceError, ControlState,
};
use crate::{runner::CallerMmsEngineeringLease, server::CallerMmsModelVersion};

pub(super) fn sources(
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    maximum_sources: usize,
) -> Result<(), ControlServiceError> {
    if maximum_sources == 0 || transports.is_empty() || transports.len() > maximum_sources {
        return Err(ControlServiceError::EngineeringSources);
    }
    Ok(())
}
impl<'name> CallerMmsControlService<'name, '_> {
    /// Copy exact registered CO/CF names to independent caller storage before reusing a model
    /// row bank. Canonical outcome references/tokens retain their existing storage. No rebinding,
    /// authority, lifecycle, replay, callback, allocation or I/O changes. The supplied bytes stay
    /// exclusively borrowed for the original endpoint lifetime, just like its other metadata.
    /// # Errors
    /// Insufficient aggregate name capacity; endpoint and supplied bytes remain unchanged.
    pub fn copy_binding_names_into(
        &mut self,
        memory: &'name mut [u8],
    ) -> Result<(), ControlServiceError> {
        self.binding = self.binding.copy_names_into(memory)?;
        Ok(())
    }
}
impl CallerMmsControlService<'_, '_> {
    pub(in crate::server) fn check_engineering_idle(&self) -> Result<(), ControlServiceError> {
        if self.has_retained_information() {
            return Err(ControlServiceError::PendingInformation);
        }
        if self.core.state() != ControlState::Idle || self.disconnected {
            return Err(ControlServiceError::Control(ControlError::Busy));
        }
        Ok(())
    }
    /// Current local model lineage, if enabled before constructing this endpoint.
    /// Does not assert a wire ConfRev or remote snapshot.
    pub fn model_version(&self) -> Option<CallerMmsModelVersion> {
        self.identity.version()
    }
    pub(super) fn preflight_rebind(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) -> Result<(), ControlServiceError> {
        self.preflight_rebind_to(model, model.storage_identity())
    }
    pub(super) fn preflight_rebind_to(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        identity: crate::server::model::ModelStorageIdentity,
    ) -> Result<(), ControlServiceError> {
        self.preflight_reengineer_to(model, identity, self.binding)
    }
    pub(super) fn preflight_reengineer_to(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        identity: crate::server::model::ModelStorageIdentity,
        binding: super::ControlBinding<'_>,
    ) -> Result<(), ControlServiceError> {
        self.check_engineering_idle()?;
        if !self.identity.can_rebind_to(identity) {
            return Err(ControlServiceError::ModelIdentity);
        }
        binding.validate(model, self.core.policy().model, self.limits)
    }
    pub(super) fn commit_rebind(&mut self, model: &CallerMmsModel<'_, '_, '_, '_>) {
        self.identity = model.storage_identity();
        // Idle historical command scratch is no longer interpreted under the new schema.
        // Keep core replay protection, association owner and monotonic output sequence.
        self.selection_length = 0;
        self.accepted_length = 0;
    }
    /// Revalidate the existing exact CO bindings against a newer local model generation.
    /// An identical original model is also accepted, including an unversioned one. Otherwise
    /// both models must have the same explicit namespace and a strictly advancing generation.
    /// Only idle endpoints with no retained output can rebind. All original transport leases
    /// remain borrowed through preflight and commit; include every affected source. Source
    /// coverage, other producers, device/kernel/peer drain and dependent datasets remain the
    /// application's responsibility. No command is cancelled and no report is discarded.
    /// Preserves control policy, replay guard, original association owner and output-token
    /// sequence. No actuator, clock conversion, callback, I/O or allocation runs.
    /// # Errors
    /// Source bounds, pending output/busy lifecycle, unrelated/older model or binding/schema.
    /// Refusal preserves the endpoint and both model stores.
    pub fn rebind_drained(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        maximum_sources: usize,
    ) -> Result<(), ControlServiceError> {
        sources(transports, maximum_sources)?;
        self.preflight_rebind(model)?;
        self.commit_rebind(model);
        Ok(())
    }
}
impl<'name> CallerMmsControlService<'name, '_> {
    /// Replace this original idle endpoint's exact CO/CF bindings after validating the complete
    /// proposed binding against an identical or advancing model in its original namespace.
    /// The original control model/policy, replay protection, association and output-token sequence
    /// survive. Reference/token/name storage must outlive endpoint use. Old names cease routing.
    /// No allocation, callback, actuation, expiry, implicit cancellation or output discard occurs.
    /// Include all affected source leases and establish physical/application drain externally.
    /// # Errors
    /// Source bounds, busy/pending lifecycle, unrelated/older model or proposed binding/schema.
    /// Refusal preserves both endpoint and model; successful engineering retires idle scratch.
    pub fn reengineer_drained(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        binding: super::ControlBinding<'name>,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        maximum_sources: usize,
    ) -> Result<(), ControlServiceError> {
        sources(transports, maximum_sources)?;
        self.preflight_reengineer_to(model, model.storage_identity(), binding)?;
        self.binding = binding;
        self.commit_rebind(model);
        Ok(())
    }
}
