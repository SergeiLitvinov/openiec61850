//! Complete explicit original-endpoint binding replacement; all admission precedes mutation.
use super::{CallerMmsControlGroup, CallerMmsModel, ControlServiceError, ObjectName};
use crate::{runner::CallerMmsEngineeringLease, server::control_service::ControlBinding};

pub(in crate::server) fn owns(binding: ControlBinding<'_>, name: ObjectName<'_>) -> bool {
    if binding.model == name || binding.command(name).is_some() {
        return true;
    }
    matches!((name, binding.oper),
        (ObjectName::DomainSpecific { domain_id, item_id },
         ObjectName::DomainSpecific { domain_id: domain, item_id: oper })
        if domain_id == domain && oper.strip_suffix(b"$Oper") == Some(item_id))
}
impl<'name> CallerMmsControlGroup<'_, 'name, '_> {
    /// Replace the complete binding table, in original endpoint order, without replacing any
    /// lifecycle owner. Swaps, renames and domain moves are explicit; every proposed binding
    /// must fit the current/advancing model and each endpoint's unchanged control policy.
    /// Idle state, no pending information, exact cardinality and unique final Oper names are
    /// checked for the whole table first. Replay guards, output sequences and fair cursors survive.
    /// No allocation, I/O, callback, automatic mapping, cancellation or output discard occurs.
    /// Declare every affected source and establish physical drain externally.
    /// # Errors
    /// Source/table admission, duplicate final Oper, busy/pending endpoint or binding/model failure.
    /// A late refusal leaves every original endpoint and binding unchanged.
    pub fn reengineer_drained(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        bindings: &[ControlBinding<'name>],
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        maximum_sources: usize,
    ) -> Result<(), ControlServiceError> {
        super::super::reengineering::sources(transports, maximum_sources)?;
        self.preflight_reengineer_to(model, model.storage_identity(), bindings)?;
        self.commit_reengineer(model, bindings);
        Ok(())
    }
    pub(in crate::server) fn preflight_reengineer_to(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        identity: crate::server::model::ModelStorageIdentity,
        bindings: &[ControlBinding<'_>],
    ) -> Result<(), ControlServiceError> {
        if bindings.len() != self.controls.len() || bindings.len() > self.limits.max_controls {
            return Err(ControlServiceError::GroupConfiguration);
        }
        for (index, (control, binding)) in self.controls.iter().zip(bindings).enumerate() {
            if bindings[..index]
                .iter()
                .any(|prior| prior.oper == binding.oper)
            {
                return Err(ControlServiceError::GroupConfiguration);
            }
            control.preflight_reengineer_to(model, identity, *binding)?;
        }
        Ok(())
    }
    pub(in crate::server) fn commit_reengineer(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        bindings: &[ControlBinding<'name>],
    ) {
        for (control, binding) in self.controls.iter_mut().zip(bindings) {
            control.binding = *binding;
            control.commit_rebind(model);
        }
    }
}
