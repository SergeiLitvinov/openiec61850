//! Explicit SGCB reengineering keeps original committed groups and activation history.
use super::{CallerMmsModel, CallerMmsSettingGroup, CallerMmsValue, CallerSettingBindingError};
use crate::{
    runner::CallerMmsEngineeringLease, server::CallerMmsModelVersion,
    variable_access::type_description::TypeLimits,
};
/// Proposed SG/SE and SGCB declarations, without startup values or a replacement lifecycle.
/// Binding order identifies the original retained setting slots. Group/setting cardinality and
/// every retained committed/working schema are preserved; names and metadata profiles may change.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingGroupDeclaration<'a> {
    /// Complete proposed pairs, in original slot order; strings/types outlive runtime use.
    pub bindings: &'a [super::CallerSettingBinding<'a>],
    /// Complete proposed SGCB fields, including the five mandatory roles and optional ResvTms.
    pub attributes: &'a [super::CallerSettingAttributeSeed<'a>],
}

pub(in crate::server::setting_group) fn sources(
    transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
    maximum_sources: usize,
) -> Result<(), CallerSettingBindingError> {
    if maximum_sources == 0 || transports.is_empty() || transports.len() > maximum_sources {
        return Err(CallerSettingBindingError::EngineeringSources);
    }
    Ok(())
}
impl CallerMmsSettingGroup<'_, '_, '_, '_> {
    /// Current bound local model lineage, if enabled before installing this runtime.
    pub fn model_version(&self) -> Option<CallerMmsModelVersion> {
        self.identity.version()
    }
    pub(in crate::server::setting_group) fn preflight_rebind(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
    ) -> Result<(), CallerSettingBindingError> {
        self.preflight_rebind_to(model, types, model.storage_identity())
    }
    pub(in crate::server::setting_group) fn preflight_rebind_to(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
        identity: crate::server::model::ModelStorageIdentity,
    ) -> Result<(), CallerSettingBindingError> {
        self.preflight_declaration_to(model, types, identity, None)
    }
    pub(in crate::server::setting_group) fn preflight_declaration_to(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
        identity: crate::server::model::ModelStorageIdentity,
        proposed: Option<CallerSettingGroupDeclaration<'_>>,
    ) -> Result<(), CallerSettingBindingError> {
        use CallerSettingBindingError as Error;
        if self.core.state().has_edit() {
            return Err(Error::EditActive);
        }
        if !self.identity.can_rebind_to(identity) {
            return Err(Error::ModelIdentity);
        }
        let seed = if let Some(proposed) = proposed {
            if proposed.bindings.len() != self.seed.bindings.len() {
                return Err(Error::Configuration);
            }
            super::CallerSettingGroupSeed {
                bindings: proposed.bindings,
                attributes: proposed.attributes,
                ..self.seed
            }
        } else {
            self.seed
        };
        let groups = seed.validate(model, types)?;
        if usize::from(self.core.state().group_count()) != groups {
            return Err(Error::Configuration);
        }
        let active = self.core.state().active_group();
        for (index, binding) in seed.bindings.iter().enumerate() {
            if proposed.is_some() {
                let schema = crate::variable_access::type_description::decode_type_borrowed(
                    binding.encoded_type,
                    types,
                )
                .map_err(|_| Error::Value)?;
                if !self.core.binding_schema_matches(index, schema) {
                    return Err(Error::Configuration);
                }
            }
            if model.get(binding.committed).map(CallerMmsValue::encoded)
                != self
                    .core
                    .committed_value(active, index)
                    .map(CallerMmsValue::encoded)
            {
                return Err(Error::ProcessImage);
            }
        }
        for attribute in seed.attributes {
            if model
                .get(attribute.name)
                .ok_or(Error::Configuration)?
                .value()
                .map_err(|_| Error::Value)?
                != self.scalar(attribute.role, 0)
            {
                return Err(Error::ProcessImage);
            }
        }
        Ok(())
    }
    pub(in crate::server::setting_group) fn commit_rebind(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
    ) {
        self.identity = model.storage_identity();
    }
    /// Revalidate the existing SGCB/SG/SE bindings against an identical original model or a
    /// strictly newer generation in its explicit namespace. Every edit reservation, even an
    /// expired one, must first be explicitly expired/cancelled. The target must retain exact
    /// schemas/permissions, group cardinality, active committed SG bytes and current raw SGCB
    /// metadata; it must not silently replace current settings with the startup seed values.
    /// Preserves every committed/private byte, active group, activation UTC/time and limits.
    /// No activation handler, event producer, callback, clock conversion, allocation or I/O runs.
    /// Include all affected original locally drained source leases and coordinate other
    /// producers, device/kernel/peer drain and event catalogs before resuming services.
    /// # Errors
    /// Source bounds, retained edit, model lineage, schema/permissions or current process image.
    /// Refusal preserves model, runtime, settings and original reservation/activation history.
    pub fn rebind_drained(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        maximum_sources: usize,
        types: TypeLimits,
    ) -> Result<(), CallerSettingBindingError> {
        sources(transports, maximum_sources)?;
        self.preflight_rebind(model, types)?;
        self.commit_rebind(model);
        Ok(())
    }
}
impl<'seed> CallerMmsSettingGroup<'seed, '_, '_, '_> {
    /// Observe current declaration names/types; grants no edit, source or publication authority.
    pub fn declaration(&self) -> CallerSettingGroupDeclaration<'seed> {
        CallerSettingGroupDeclaration {
            bindings: self.seed.bindings,
            attributes: self.seed.attributes,
        }
    }
    pub(in crate::server::setting_group) fn declaration_seed(
        &self,
        proposed: CallerSettingGroupDeclaration<'seed>,
    ) -> super::CallerSettingGroupSeed<'seed> {
        super::CallerSettingGroupSeed {
            bindings: proposed.bindings,
            attributes: proposed.attributes,
            ..self.seed
        }
    }
    pub(in crate::server::setting_group) fn commit_declaration(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        proposed: Option<CallerSettingGroupDeclaration<'seed>>,
    ) {
        if let Some(proposed) = proposed {
            self.seed = self.declaration_seed(proposed);
        }
        self.commit_rebind(model);
    }
    /// Replace exact SG/SE/SGCB declarations over the original retained groups and lifecycle.
    /// All new names/types are retained for the runtime lifetime. Every committed and dormant
    /// working slot must retain its exact schema; count/order identify original slots. The target
    /// must contain the current active image and raw metadata, including supplied activation UTC.
    /// No startup values, private bytes, active group, reservation or activation history are reset.
    /// Original edits, including expired unretired authority, refuse. No allocation, activation,
    /// callback, I/O or implicit expiry occurs. Declare all affected drained sources externally.
    /// # Errors
    /// Source/lineage, retained edit, declaration/schema/cardinality or current-image refusal.
    pub fn reengineer_drained(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        proposed: CallerSettingGroupDeclaration<'seed>,
        transports: &[CallerMmsEngineeringLease<'_, '_, '_>],
        maximum: usize,
        types: TypeLimits,
    ) -> Result<(), CallerSettingBindingError> {
        sources(transports, maximum)?;
        self.preflight_declaration_to(model, types, model.storage_identity(), Some(proposed))?;
        self.commit_declaration(model, Some(proposed));
        Ok(())
    }
}
