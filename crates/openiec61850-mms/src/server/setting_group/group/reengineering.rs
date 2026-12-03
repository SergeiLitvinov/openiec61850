//! Whole-table staged declarations preserve original erased endpoint owners and strategies.
use super::{
    CallerMmsSettingServiceGroup, CallerSettingBindingError, CallerSettingServiceError,
    CallerSettingServiceGroupError as Error, endpoint,
};
use crate::{
    runner::CallerMmsEngineeringLease,
    server::{
        CallerMmsModel,
        control_service::{CallerMmsControlGroup, ControlBinding, owns_control_binding},
    },
    variable_access::type_description::TypeLimits,
};
impl CallerMmsSettingServiceGroup<'_, '_> {
    /// Commit declarations explicitly staged with each original endpoint's with_declaration().
    /// Unstaged endpoints keep their existing declarations. All endpoint, final-name/parent,
    /// table quota, retained-schema and current-image checks precede the first change. Original
    /// committed/private groups, active selection, clocks, handlers and publication strategies
    /// survive. No allocation, activation, callback, I/O, expiry or implicit reset occurs.
    /// Include every affected original source and establish physical drain externally.
    /// # Errors
    /// Source/lineage, retained edit, final declaration/schema/image, overlap or quota refusal.
    pub fn reengineer_drained(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        maximum: usize,
        types: TypeLimits,
    ) -> Result<(), Error> {
        super::super::binding::reengineering::sources(transports, maximum)
            .map_err(Error::Engineering)?;
        self.preflight_declarations_to(model, types, model.storage_identity())?;
        self.commit_declarations(model);
        Ok(())
    }
    pub(in crate::server) fn preflight_declarations_to(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
        identity: crate::server::model::ModelStorageIdentity,
    ) -> Result<(), Error> {
        if !self.identity.can_rebind_to(identity) {
            return Err(Error::Engineering(CallerSettingBindingError::ModelIdentity));
        }
        if self.endpoints.len() > self.limits.maximum_endpoints {
            return Err(Error::Limits);
        }
        let mut names = 0usize;
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            endpoint
                .preflight_declaration(model, types, identity.version())
                .map_err(|error| Error::Endpoint { index, error })?;
            let count = endpoint.planned_name_count();
            names = names
                .checked_add(count)
                .filter(|n| *n <= self.limits.maximum_names)
                .ok_or(Error::Limits)?;
            for position in 0..count {
                let name = endpoint.planned_name(position).ok_or(Error::Limits)?;
                if (0..position).any(|prior| endpoint.planned_name(prior) == Some(name)) {
                    return Err(Error::Endpoint {
                        index,
                        error: CallerSettingServiceError::Binding(
                            CallerSettingBindingError::Configuration,
                        ),
                    });
                }
                for (first, other) in self.endpoints[..index].iter().enumerate() {
                    if (0..other.planned_name_count()).any(|p| other.planned_name(p) == Some(name))
                    {
                        return Err(Error::Overlap {
                            first,
                            second: index,
                        });
                    }
                }
            }
        }
        Ok(())
    }
    pub(in crate::server) fn commit_declarations(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) {
        for endpoint in self.endpoints.iter_mut() {
            endpoint.commit_declaration(model, endpoint::sealed::RebindPermit { _private: () });
        }
        self.identity = model.storage_identity();
    }
    pub(in crate::server) fn planned_control_overlap(
        &self,
        controls: &CallerMmsControlGroup<'_, '_, '_>,
        bindings: Option<&[ControlBinding<'_>]>,
    ) -> Option<(usize, usize)> {
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            for position in 0..endpoint.planned_name_count() {
                if endpoint.planned_name(position).is_some_and(|name| {
                    bindings.map_or_else(
                        || controls.owns_binding(name),
                        |bindings| bindings.iter().any(|b| owns_control_binding(*b, name)),
                    )
                }) {
                    return Some((index, position));
                }
            }
        }
        None
    }
}
