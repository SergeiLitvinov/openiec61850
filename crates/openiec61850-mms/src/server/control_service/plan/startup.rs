//! Whole-table fresh startup over the original control bindings and lifecycle.
use super::{CallerMmsModel, ControlBindingPlan, ControlBindingPlanError, ControlPlanInstallation};

/// A failed table installation returns every original application resource in source order.
/// Reference scratch may have changed; retained command and outcome bytes are untouched.
pub struct ControlPlansStartupFailure<'references, 'memory, const N: usize> {
    /// Original source position that refused admission.
    pub index: usize,
    /// Original binding/profile refusal; duplicate ownership uses Configuration.
    pub error: ControlBindingPlanError,
    /// Original canonical-reference buffers, including any preflight scratch writes.
    pub references: [&'references mut [u8]; N],
    /// Original policies and all five retained buffers per endpoint.
    pub installations: [ControlPlanInstallation<'memory>; N],
}
impl<const N: usize> core::fmt::Debug for ControlPlansStartupFailure<'_, '_, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlPlansStartupFailure")
            .field("index", &self.index)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Install an entire fresh CO table without heap or partial publication.
/// Every full source/target schema, mode, permission, reference capacity and duplicate
/// attribute is checked before any resource is consumed. No model value or retained buffer
/// is changed. Reference buffers are scratch during preflight. Empty tables need no storage.
/// Applications must keep engineering quiescent and retain the same original model storage.
/// Memory capacities for later commands, physical handlers, clocks and access policies remain
/// explicit; successful installation grants no authority and starts no command or I/O.
/// # Errors
/// Returns the original failing index and every resource, allowing correction and retry.
/// # Panics
/// Only if the immutable original model/binding contradicts successful preflight.
#[allow(
    clippy::result_large_err,
    reason = "Recover all caller resources without allocation"
)]
pub fn install_control_plans<'references, 'name: 'references, 'memory, const N: usize>(
    plans: &[ControlBindingPlan<'_>; N],
    model: &CallerMmsModel<'_, 'name, '_, '_>,
    mut references: [&'references mut [u8]; N],
    installations: [ControlPlanInstallation<'memory>; N],
) -> Result<
    [super::super::CallerMmsControlService<'references, 'memory>; N],
    ControlPlansStartupFailure<'references, 'memory, N>,
> {
    let preflight = (|| {
        for (index, plan) in plans.iter().enumerate() {
            if plans[..index].iter().any(|previous| {
                previous
                    .attributes
                    .iter()
                    .any(|a| plan.attributes.iter().any(|b| a.name == b.name))
            }) || installations[index].policy.model != plan.mode
            {
                return Err((index, ControlBindingPlanError::Configuration));
            }
            let binding = plan
                .bind(model, &mut *references[index])
                .map_err(|e| (index, e))?;
            binding
                .validate(model, plan.mode, plan.limits.service)
                .map_err(|e| (index, e.into()))?;
        }
        Ok(())
    })();
    if let Err((index, error)) = preflight {
        return Err(ControlPlansStartupFailure {
            index,
            error,
            references,
            installations,
        });
    }
    let mut resources = references.into_iter().zip(installations);
    Ok(core::array::from_fn(|index| {
        let (references, installation) = resources.next().expect("exact resource cardinality");
        match plans[index].install(model, references, installation) {
            Ok(service) => service,
            Err(_) => unreachable!("immutable binding passed complete preflight"),
        }
    }))
}
