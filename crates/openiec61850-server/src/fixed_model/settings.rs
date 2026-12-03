//! Association-isolated setting edits and atomic application activation.
use super::{
    AccessResult, AssociationId, Data, FixedMmsModel, FixedModelError, OBJECT_ACCESS_DENIED,
    OBJECT_NON_EXISTENT, ObjectName, TYPE_INCONSISTENT, VariableSpecification, WriteResult,
    decode_data, object_name_from_reference, replace_selected_data, select_data,
};
use crate::setting_group::{SettingGroupControl, SettingGroupError, SettingGroupHandler};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use openiec61850_mms::data::{DataError, DataLimits, encode_data_with_output_limit};

const OBJECT_VALUE_INVALID: i64 = 11;
const TEMPORARILY_UNAVAILABLE: i64 = 2;

fn edit_write_result(result: &Result<(), SettingGroupError>) -> WriteResult {
    match result {
        Ok(()) => WriteResult::Success,
        Err(SettingGroupError::TotalLimit(_)) => WriteResult::Failure(TEMPORARILY_UNAVAILABLE),
        Err(_) => WriteResult::Failure(OBJECT_ACCESS_DENIED),
    }
}

fn encode_setting_value(
    value: &Data<'_>,
    maximum: usize,
    capacity: usize,
) -> Result<Result<Vec<u8>, i64>, FixedModelError> {
    let mut limits = DataLimits::default();
    limits.max_encoded_size = limits.max_encoded_size.min(maximum);
    limits.max_value_octets = limits.max_value_octets.min(maximum);
    let mut bytes = Vec::new();
    match encode_data_with_output_limit(value, limits, capacity, &mut bytes) {
        Ok(()) => Ok(Ok(bytes)),
        Err(DataError::ResourceLimitExceeded {
            resource: "encoded size" | "value octets",
            limit,
        }) if limit == maximum => Ok(Err(OBJECT_VALUE_INVALID)),
        Err(DataError::BerSlice(openiec61850_ber::SliceEncodeError::BufferTooSmall { .. })) => {
            Ok(Err(TEMPORARILY_UNAVAILABLE))
        }
        Err(error) => Err(FixedModelError::Data(error)),
    }
}

#[cfg(test)]
#[test]
fn setting_encoding_prefers_value_limit_over_remaining_group_quota() {
    assert_eq!(
        encode_setting_value(&Data::Integer(32_768), 4, 3).unwrap(),
        Err(OBJECT_VALUE_INVALID)
    );
    assert_eq!(
        encode_setting_value(&Data::Integer(256), 4, 3).unwrap(),
        Err(TEMPORARILY_UNAVAILABLE)
    );
    assert_eq!(
        encode_setting_value(&Data::Integer(1), 4, 3)
            .unwrap()
            .unwrap()
            .len(),
        3
    );
}

pub(super) struct WireSettings {
    core: SettingGroupControl,
    fields: [Option<usize>; 6],
    bindings: Vec<(usize, usize)>,
    activated: [u8; 8],
    handler: Box<dyn SettingGroupHandler<Error = u16> + Send>,
}
pub(super) struct SettingConfiguration<'a> {
    pub core: &'a SettingGroupControl,
    pub field: usize,
    pub bindings: &'a [(usize, usize)],
}
impl WireSettings {
    pub(super) fn remap_variables(&mut self, mapping: &[usize]) {
        for index in self.fields.iter_mut().flatten() {
            *index = mapping[*index];
        }
        for (committed, editable) in &mut self.bindings {
            *committed = mapping[*committed];
            *editable = mapping[*editable];
        }
    }
    pub(super) fn binds_variable(&self, index: usize) -> bool {
        self.fields.contains(&Some(index))
            || self
                .bindings
                .iter()
                .any(|(sg, se)| *sg == index || *se == index)
    }
    pub(super) fn configuration(&self) -> Option<SettingConfiguration<'_>> {
        Some(SettingConfiguration {
            core: &self.core,
            field: self.fields[0]?,
            bindings: &self.bindings,
        })
    }
    pub(super) fn disconnect(&mut self, owner: AssociationId) {
        self.core.disconnect(owner);
    }
    pub(super) fn expire_edit(&mut self, now: u64) {
        self.core.expire(now);
    }
}
impl FixedMmsModel {
    /// Remove SGCB configuration/metadata and its private SE declarations atomically.
    /// Targets are domain-specific LN$SP$SGCB base names. A live edit session or
    /// references to removed metadata/SE fields from sets/reports/logs/journals/other
    /// services reject the entire batch. Current committed SG values and policies
    /// remain, but SG remote-write permission is disabled after detachment. All other
    /// service caches/indexes are remapped; expired private edit state and inactive
    /// groups are discarded. No activation callback/value event or clock I/O occurs.
    /// Removed Rust handlers are dropped after admission (destructors must not panic);
    /// borrowed C callback contexts remain caller-owned. Synchronize engineering access
    /// and invalidate external metadata/index caches before resuming.
    /// # Errors
    /// More than 64 targets, unknown/duplicate names, live edit or declaration dependencies.
    /// Admission failure preserves handlers, group/edit state, values and permission flags.
    pub fn remove_setting_groups(
        &mut self,
        names: &[ObjectName<'_>],
    ) -> Result<(), FixedModelError> {
        if names.len() > 64 {
            return Err(FixedModelError::ResourceLimit("setting removal batch"));
        }
        let mut removed = Vec::new();
        let mut fields = Vec::new();
        let mut committed = Vec::new();
        for name in names {
            let ObjectName::DomainSpecific { domain_id, item_id } = name else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            let index = self
                .settings
                .iter()
                .position(|setting| {
                    setting.fields[0].is_some_and(|index| {
                        let field = &self.variables[index];
                        field.domain == *domain_id
                            && field.item.strip_suffix(b"$NumOfSG") == Some(*item_id)
                    })
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if removed.contains(&index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let setting = &self.settings[index];
            if setting.core.current_edit(self.now).is_some() {
                return Err(FixedModelError::AccessDenied);
            }
            for field in setting
                .fields
                .iter()
                .flatten()
                .copied()
                .chain(setting.bindings.iter().map(|(_, se)| *se))
            {
                if fields.contains(&field) {
                    return Err(FixedModelError::DuplicateVariable);
                }
                if self.declaration_binding_matches(&self.variables[field], true)
                    || self
                        .controls
                        .iter()
                        .any(|control| control.binds_variable(field))
                    || self.logs.iter().any(|log| log.fields.contains(&field))
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                fields.push(field);
            }
            committed.extend(setting.bindings.iter().map(|(sg, _)| *sg));
            removed.push(index);
        }
        if removed.is_empty() {
            return Ok(());
        }
        if committed.iter().any(|field| fields.contains(field))
            || self.settings.iter().enumerate().any(|(index, setting)| {
                !removed.contains(&index)
                    && fields.iter().any(|field| setting.binds_variable(*field))
            })
        {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        for index in committed {
            self.remote_writable[index] = false;
        }
        removed.sort_unstable();
        for index in removed.into_iter().rev() {
            let setting = self.settings.remove(index);
            for (sg, se) in setting.bindings {
                // An SE-only SCL declaration gets a synthesized committed view.
                // Keep its catalog when the editable declaration is removed.
                if self.enum_rules[sg].is_none() {
                    let rule = self.enum_rules[se].take();
                    self.enum_rules[sg] = rule;
                }
            }
        }
        self.remove_declaration_indexes(fields);
        Ok(())
    }

    /// Replace the model-only activation policy installed by SCL with an application callback.
    /// Configure this before admitting remote clients.
    /// # Errors
    /// The selected SGCB is not installed.
    pub fn set_setting_group_handler(
        &mut self,
        domain: &[u8],
        item: &[u8],
        handler: Box<dyn SettingGroupHandler<Error = u16> + Send>,
    ) -> Result<(), FixedModelError> {
        let mut field = item.to_vec();
        field.extend_from_slice(b"$NumOfSG");
        let index = self
            .position(ObjectName::DomainSpecific {
                domain_id: domain,
                item_id: &field,
            })
            .ok_or(FixedModelError::InvalidIdentifier)?;
        let setting = self
            .settings
            .iter_mut()
            .find(|s| s.fields[0] == Some(index))
            .ok_or(FixedModelError::InvalidIdentifier)?;
        setting.handler = handler;
        Ok(())
    }
    /// Attach an SGCB to existing SP.SGCB fields and matched SG/SE typed variables.
    /// bindings contain canonical MMS references for committed and editable views, in group order.
    /// Activation stages live values and report/log events before calling the application.
    /// Admission failure does not call the handler; handler refusal restores model/event state.
    /// Late attachment publishes changed committed values through the same event admission
    /// path. Installation itself never invokes the activation handler.
    /// A handler returning an error must leave application state unchanged.
    /// # Errors
    /// Missing, incompatible or substituted variables, invalid group shapes, duplicate bindings,
    /// an imported edit session, dependencies on metadata/editable fields or event admission.
    pub fn attach_setting_groups(
        &mut self,
        domain: &[u8],
        item: &[u8],
        core: SettingGroupControl,
        bindings: &[(String, String)],
        handler: Box<dyn SettingGroupHandler<Error = u16> + Send>,
    ) -> Result<(), FixedModelError> {
        self.attach_setting_groups_inner(domain, item, core, bindings, handler, true)
    }

    // The static batch owns the rollback snapshot and publishes once for all rows.
    pub(super) fn attach_setting_groups_inner(
        &mut self,
        domain: &[u8],
        item: &[u8],
        core: SettingGroupControl,
        bindings: &[(String, String)],
        handler: Box<dyn SettingGroupHandler<Error = u16> + Send>,
        publish: bool,
    ) -> Result<(), FixedModelError> {
        if self.settings.len() >= 64 {
            return Err(FixedModelError::ResourceLimit("setting controls"));
        }
        if core.current_edit(0).is_some() {
            return Err(FixedModelError::AccessDenied);
        }
        if !item.ends_with(b"$SP$SGCB") {
            return Err(FixedModelError::InvalidIdentifier);
        }
        let mut fields = [None; 6];
        for (index, name) in ["NumOfSG", "ActSG", "EditSG", "CnfEdit", "LActTm", "ResvTms"]
            .iter()
            .enumerate()
        {
            let mut full = item.to_vec();
            full.push(b'$');
            full.extend_from_slice(name.as_bytes());
            fields[index] = self.position(ObjectName::DomainSpecific {
                domain_id: domain,
                item_id: &full,
            });
            if index < 5 && fields[index].is_none() {
                return Err(FixedModelError::InvalidIdentifier);
            }
        }
        if self.settings.iter().any(|s| s.fields[0] == fields[0]) {
            return Err(FixedModelError::DuplicateVariable);
        }
        if fields
            .iter()
            .flatten()
            .any(|&index| self.substitutions[index].is_some())
        {
            return Err(FixedModelError::AccessDenied);
        }
        let mut resolved = Vec::new();
        for (sg, se) in bindings {
            let committed_name = object_name_from_reference(sg)?;
            let editable_name = object_name_from_reference(se)?;
            let valid_fc = |name: ObjectName<'_>, fc: &[u8]| {
                matches!(name, ObjectName::DomainSpecific { item_id, .. }
                if item_id.split(|b| *b == b'$').nth(1) == Some(fc))
            };
            if !valid_fc(committed_name, b"SG") || !valid_fc(editable_name, b"SE") {
                return Err(FixedModelError::InvalidIdentifier);
            }
            let sg = self
                .position(committed_name)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let se = self
                .position(editable_name)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if self.substitutions[sg].is_some() || self.substitutions[se].is_some() {
                return Err(FixedModelError::AccessDenied);
            }
            if self.variable_types[sg].is_none()
                || self.variable_types[sg] != self.variable_types[se]
                || resolved
                    .iter()
                    .any(|(old_sg, old_se)| *old_sg == sg || *old_se == se)
                || self
                    .settings
                    .iter()
                    .any(|s| s.bindings.iter().any(|(a, b)| *a == sg || *b == se))
            {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            resolved.push((sg, se));
        }
        self.validate_setting_values(&core, &resolved)?;
        if fields
            .iter()
            .flatten()
            .copied()
            .chain(resolved.iter().map(|&(_, se)| se))
            .any(|index| self.declaration_binding_matches(&self.variables[index], true))
        {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        let values = core
            .committed_values(core.active_group())
            .ok_or(FixedModelError::InvalidComponentSchema)?;
        if publish {
            self.publish_attached_setting_values(&resolved, values)?;
        } else {
            for ((sg, _), bytes) in resolved.iter().zip(values) {
                self.variables[*sg].encoded_value.clone_from(bytes);
            }
        }
        self.settings.push(WireSettings {
            core,
            fields,
            bindings: resolved,
            activated: [0, 0, 0, 0, 0, 0, 0, 0x60],
            handler,
        });
        Ok(())
    }

    fn validate_setting_values(
        &self,
        core: &SettingGroupControl,
        bindings: &[(usize, usize)],
    ) -> Result<(), FixedModelError> {
        for group in 1..=core.group_count() {
            let values = core
                .committed_values(group)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if values.len() != bindings.len() {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            for ((sg, se), bytes) in bindings.iter().zip(values) {
                let value = decode_data(bytes).map_err(FixedModelError::Data)?;
                if [sg, se]
                    .into_iter()
                    .filter_map(|i| self.enum_rules[*i].as_ref())
                    .any(|r| !r.accepts(&value))
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                if !self.variable_types[*sg]
                    .as_ref()
                    .ok_or(FixedModelError::InvalidComponentSchema)?
                    .accepts_value(&value)
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
        }
        Ok(())
    }

    fn publish_attached_setting_values(
        &mut self,
        bindings: &[(usize, usize)],
        values: &[Vec<u8>],
    ) -> Result<(), FixedModelError> {
        let mut changed = Vec::new();
        for ((sg, _), bytes) in bindings.iter().zip(values) {
            let variable = &mut self.variables[*sg];
            if variable.encoded_value != *bytes {
                changed.push((*sg, variable.clone()));
                variable.encoded_value.clone_from(bytes);
            }
        }
        if !changed.is_empty() && (!self.reports.is_empty() || !self.logs.is_empty()) {
            let specs: Vec<_> = changed
                .iter()
                .map(|(_, variable)| VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: &variable.domain,
                        item_id: &variable.item,
                    },
                    alternate_access: None,
                })
                .collect();
            if let Err(error) = self.record_process_events(&specs) {
                for (index, variable) in changed {
                    self.variables[index] = variable;
                }
                return Err(error);
            }
        }
        Ok(())
    }
    pub(super) fn read_setting<'a>(
        &'a self,
        spec: &VariableSpecification<'_>,
        owner: AssociationId,
    ) -> Option<AccessResult<'a>> {
        let position = self.position(spec.name)?;
        for setting in &self.settings {
            if let Some(field) = setting.fields.iter().position(|p| *p == Some(position)) {
                if spec.alternate_access.is_some() {
                    return Some(AccessResult::Failure(OBJECT_NON_EXISTENT));
                }
                let edit = setting.core.current_edit(self.now);
                let value = match field {
                    0 => Data::Unsigned(u64::from(setting.core.group_count())),
                    1 => Data::Unsigned(u64::from(setting.core.active_group())),
                    2 => Data::Unsigned(edit.map_or(0, |e| u64::from(e.group))),
                    3 => Data::Boolean(false),
                    4 => Data::UtcTime(&setting.activated),
                    _ => Data::Unsigned(
                        edit.map_or(0, |e| e.deadline.saturating_sub(self.now).div_ceil(1000)),
                    ),
                };
                return Some(AccessResult::Success(value));
            }
            if let Some(member) = setting.bindings.iter().position(|(_, se)| *se == position) {
                let value = setting
                    .core
                    .read_edit(owner, member, self.now)
                    .and_then(|bytes| decode_data(bytes).ok())
                    .and_then(|value| {
                        select_data(
                            value,
                            spec.alternate_access.as_ref(),
                            &self.component_schemas[position],
                        )
                    });
                return Some(value.map_or(
                    AccessResult::Failure(OBJECT_ACCESS_DENIED),
                    AccessResult::Success,
                ));
            }
        }
        None
    }
    pub(super) fn write_setting(
        &mut self,
        spec: &VariableSpecification<'_>,
        value: &Data<'_>,
        owner: AssociationId,
    ) -> Option<Result<WriteResult, FixedModelError>> {
        let position = self.position(spec.name)?;
        let index = self.settings.iter().position(|s| {
            s.fields.contains(&Some(position))
                || s.bindings
                    .iter()
                    .any(|(sg, se)| *sg == position || *se == position)
        })?;
        Some(self.setting_command(index, position, spec, value, owner))
    }
    fn activate_setting_group(
        &mut self,
        index: usize,
        group: u16,
    ) -> Result<WriteResult, FixedModelError> {
        let setting = &mut self.settings[index];
        let Ok(previous_state) = setting.core.stage_activation(group, self.now) else {
            return Ok(WriteResult::Failure(OBJECT_VALUE_INVALID));
        };
        let previous_time = setting.activated;
        let values = setting
            .core
            .committed_values(group)
            .expect("validated group");
        let mut previous: Vec<_> = setting
            .bindings
            .iter()
            .zip(values)
            .map(|((sg, _), value)| (*sg, value.clone()))
            .collect();
        let names: Vec<_> = previous
            .iter()
            .map(|(sg, _)| {
                let variable = &self.variables[*sg];
                (variable.domain.clone(), variable.item.clone())
            })
            .collect();
        let specs: Vec<_> = names
            .iter()
            .map(|(domain, item)| VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: item,
                },
                alternate_access: None,
            })
            .collect();
        self.settings[index].activated = self.utc_time;
        for (sg, value) in &mut previous {
            core::mem::swap(&mut self.variables[*sg].encoded_value, value);
        }
        let result = self.record_process_events_then(&specs, |model| {
            let setting = &mut model.settings[index];
            let values = setting
                .core
                .committed_values(group)
                .expect("validated group");
            setting.handler.activate(group, values).is_ok()
        });
        if !matches!(result, Ok(true)) {
            self.settings[index].core.restore_activation(previous_state);
            self.settings[index].activated = previous_time;
            for (sg, value) in previous {
                self.variables[sg].encoded_value = value;
            }
        }
        result.map(|accepted| {
            if accepted {
                WriteResult::Success
            } else {
                WriteResult::Failure(OBJECT_ACCESS_DENIED)
            }
        })
    }

    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    fn setting_command(
        &mut self,
        index: usize,
        position: usize,
        spec: &VariableSpecification<'_>,
        value: &Data<'_>,
        owner: AssociationId,
    ) -> Result<WriteResult, FixedModelError> {
        let setting = &mut self.settings[index];
        if let Some(member) = setting.bindings.iter().position(|(_, se)| *se == position) {
            let Some((bytes, capacity)) = setting
                .core
                .edit_value_and_capacity(owner, member, self.now)
            else {
                return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
            };
            let mut replacement;
            let value = if let Some(access) = &spec.alternate_access {
                replacement = decode_data(bytes).map_err(FixedModelError::Data)?;
                if !replace_selected_data(
                    &mut replacement,
                    Some(access),
                    &self.component_schemas[position],
                    value,
                ) {
                    return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
                }
                &replacement
            } else {
                value
            };
            if !self.variable_types[position]
                .as_ref()
                .ok_or(FixedModelError::InvalidComponentSchema)?
                .accepts_value(value)
            {
                return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
            }
            let (sg, se) = setting.bindings[member];
            if [sg, se]
                .into_iter()
                .filter_map(|i| self.enum_rules[i].as_ref())
                .any(|rule| !rule.accepts(value))
            {
                return Ok(WriteResult::Failure(OBJECT_VALUE_INVALID));
            }
            let maximum = setting.core.limits().max_value_octets;
            let bytes = match encode_setting_value(value, maximum, capacity)? {
                Ok(bytes) => bytes,
                Err(code) => return Ok(WriteResult::Failure(code)),
            };
            return Ok(edit_write_result(
                &setting.core.write_owned(owner, member, bytes, self.now),
            ));
        }
        let Some(field) = setting.fields.iter().position(|p| *p == Some(position)) else {
            return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
        };
        if spec.alternate_access.is_some() {
            return Ok(WriteResult::Failure(TYPE_INCONSISTENT));
        }
        let succeeded = match (field, value) {
            (1, Data::Unsigned(group)) => {
                let Ok(group) = u16::try_from(*group) else {
                    return Ok(WriteResult::Failure(OBJECT_VALUE_INVALID));
                };
                return self.activate_setting_group(index, group);
            }
            (2, Data::Unsigned(0)) => {
                let has_reservation = setting
                    .core
                    .current_edit(self.now)
                    .is_none_or(|s| s.owner == owner);
                if has_reservation {
                    setting.core.cancel_edit(owner);
                }
                has_reservation
            }
            (2, Data::Unsigned(group)) => {
                if setting
                    .core
                    .current_edit(self.now)
                    .is_some_and(|edit| edit.owner != owner)
                {
                    return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED));
                }
                let Ok(group) = u16::try_from(*group) else {
                    return Ok(WriteResult::Failure(OBJECT_VALUE_INVALID));
                };
                match setting.core.select_edit(owner, group, self.now) {
                    Ok(()) => true,
                    Err(SettingGroupError::UnknownGroup(_)) => {
                        return Ok(WriteResult::Failure(OBJECT_VALUE_INVALID));
                    }
                    Err(SettingGroupError::TotalLimit(_)) => {
                        return Ok(WriteResult::Failure(TEMPORARILY_UNAVAILABLE));
                    }
                    Err(_) => false,
                }
            }
            (3, Data::Boolean(true)) => {
                return Ok(edit_write_result(
                    &setting.core.confirm_edit(owner, self.now),
                ));
            }
            (3, Data::Boolean(false)) => true,
            _ => return Ok(WriteResult::Failure(OBJECT_ACCESS_DENIED)),
        };
        Ok(if succeeded {
            WriteResult::Success
        } else {
            WriteResult::Failure(OBJECT_ACCESS_DENIED)
        })
    }
}
