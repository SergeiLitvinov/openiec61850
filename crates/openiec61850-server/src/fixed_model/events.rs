//! Declaration-aware process events. Local profile; IEC verification remains PROVISIONAL.
use super::{
    Data, FixedMmsModel, FixedModelError, VariableSpecification, decode_data,
    object_name_from_reference, replace_selected_data, select_data,
};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Per-declaration change/update policy, independent of RCB/LCB trigger enablement.
pub use openiec61850_scl::type_model::TriggerOptions as DataAttributeTriggers;

pub(super) type Updates = BTreeMap<usize, Data<'static>>;

pub(crate) fn policy_bits(options: DataAttributeTriggers) -> u8 {
    (u8::from(options.data_change) * 64)
        | (u8::from(options.quality_change) * 32)
        | (u8::from(options.data_update) * 16)
}

/// Preserve array/structure shape while replacing scalar leaves with event masks.
pub(crate) fn mask_shape(value: &Data<'_>, mask: u8) -> Data<'static> {
    match value {
        Data::Array(values) => Data::Array(values.iter().map(|v| mask_shape(v, mask)).collect()),
        Data::Structure(values) => {
            Data::Structure(values.iter().map(|v| mask_shape(v, mask)).collect())
        }
        _ => Data::Unsigned(u64::from(mask)),
    }
}

impl FixedMmsModel {
    /// Set explicit trigger flags for one variable or selected components/elements.
    /// This changes policy without generating process events or changing the value.
    /// SCL construction installs declaration policies automatically; manually declared variables
    /// retain the legacy change-only policy until explicitly configured.
    /// # Errors
    /// Unknown variable, unsupported selection or invalid declaration shape.
    pub fn set_attribute_triggers(
        &mut self,
        specification: &VariableSpecification<'_>,
        options: DataAttributeTriggers,
    ) -> Result<(), FixedModelError> {
        let index = self
            .position(specification.name)
            .ok_or(FixedModelError::InvalidIdentifier)?;
        let mut policy = self.variable_policy(index)?;
        let selected = select_data(
            policy.clone(),
            specification.alternate_access.as_ref(),
            &self.component_schemas[index],
        )
        .ok_or(FixedModelError::InvalidComponentSchema)?;
        if !replace_selected_data(
            &mut policy,
            specification.alternate_access.as_ref(),
            &self.component_schemas[index],
            &mask_shape(&selected, policy_bits(options)),
        ) {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        self.trigger_policies[index] = Some(policy);
        Ok(())
    }

    fn variable_policy(&self, index: usize) -> Result<Data<'static>, FixedModelError> {
        if let Some(policy) = &self.trigger_policies[index] {
            return Ok(policy.clone());
        }
        let value = decode_data(self.effective_value(index)).map_err(FixedModelError::Data)?;
        let mask = if self.variables[index].item.ends_with(b"$q") {
            32
        } else {
            64
        };
        Ok(mask_shape(&value, mask))
    }

    fn update_masks(
        &self,
        specifications: &[VariableSpecification<'_>],
    ) -> Result<Updates, FixedModelError> {
        let mut updates = Updates::new();
        for spec in specifications {
            let index = self
                .position(spec.name)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            // A physical update hidden by an active substitution does not update the effective value.
            if self.substitutions[index].is_some() {
                continue;
            }
            let value = decode_data(self.effective_value(index)).map_err(FixedModelError::Data)?;
            let mask = updates
                .entry(index)
                .or_insert_with(|| mask_shape(&value, 0));
            let selected = select_data(
                mask.clone(),
                spec.alternate_access.as_ref(),
                &self.component_schemas[index],
            )
            .ok_or(FixedModelError::InvalidComponentSchema)?;
            if !replace_selected_data(
                mask,
                spec.alternate_access.as_ref(),
                &self.component_schemas[index],
                &mask_shape(&selected, 16),
            ) {
                return Err(FixedModelError::InvalidComponentSchema);
            }
        }
        Ok(updates)
    }

    /// Commit all event side effects together; callers roll back their process values on error.
    pub(super) fn record_process_events(
        &mut self,
        specs: &[VariableSpecification<'_>],
    ) -> Result<(), FixedModelError> {
        self.record_process_events_then(specs, |_| true).map(|_| ())
    }

    /// Admit event state before an application commit; a refusal restores all event state.
    pub(super) fn record_process_events_then(
        &mut self,
        specs: &[VariableSpecification<'_>],
        commit: impl FnOnce(&mut Self) -> bool,
    ) -> Result<bool, FixedModelError> {
        if self.reports.is_empty() && self.logs.is_empty() {
            return Ok(commit(self));
        }
        let updates = self.update_masks(specs)?;
        let reports = self.reports.clone();
        let mut undo = super::log_controls::LogUndo::default();
        let result = self
            .sample_reports_updated(&updates)
            .and_then(|()| self.poll_logs_updated(self.now, &updates, false, &mut undo))
            .map(|()| commit(self));
        if !matches!(result, Ok(true)) {
            self.reports = reports;
            undo.rollback(self);
        }
        result
    }

    /// Advance each scalar baseline independently, including synthesized aggregate views.
    pub(super) fn report_baseline(
        &self,
        spec: &VariableSpecification<'_>,
        previous: &[u8],
        current: &[u8],
    ) -> Result<Vec<u8>, FixedModelError> {
        let leaf = |index: usize| {
            let value = decode_data(self.effective_value(index)).map_err(FixedModelError::Data)?;
            Ok(self.deadbands[index].map_or_else(
                || mask_shape(&value, 0),
                |threshold| Data::Unsigned(threshold.to_bits()),
            ))
        };
        let (tree, schema) = if let Some(index) = self.position(spec.name) {
            (leaf(index)?, self.component_schemas[index].clone())
        } else {
            (
                self.aggregate_event_tree(spec.name, &leaf)
                    .ok_or(FixedModelError::InvalidIdentifier)??,
                self.aggregate_type(spec.name)
                    .map_or_else(Vec::new, |t| super::type_attributes::schema(&t)),
            )
        };
        let thresholds = select_data(tree, spec.alternate_access.as_ref(), &schema)
            .ok_or(FixedModelError::InvalidComponentSchema)?;
        let old = decode_data(previous).map_err(FixedModelError::Data)?;
        let mut new = decode_data(current).map_err(FixedModelError::Data)?;
        filter_baseline(&old, &mut new, &thresholds)?;
        let mut bytes = Vec::new();
        super::encode_data(&new, &mut bytes).map_err(FixedModelError::Data)?;
        Ok(bytes)
    }

    pub(super) fn member_event_mask(
        &self,
        spec: &VariableSpecification<'_>,
        previous: &[u8],
        current: &[u8],
        updates: &Updates,
        deadband: Option<f64>,
    ) -> Result<u8, FixedModelError> {
        let tree = |updated: bool| {
            if let Some(index) = self.position(spec.name) {
                if updated {
                    let value =
                        decode_data(self.effective_value(index)).map_err(FixedModelError::Data)?;
                    Ok(updates
                        .get(&index)
                        .cloned()
                        .unwrap_or_else(|| mask_shape(&value, 0)))
                } else {
                    self.variable_policy(index)
                }
            } else {
                self.aggregate_event_tree(spec.name, &|index| {
                    if updated {
                        let value = decode_data(self.effective_value(index))
                            .map_err(FixedModelError::Data)?;
                        Ok(updates
                            .get(&index)
                            .cloned()
                            .unwrap_or_else(|| mask_shape(&value, 0)))
                    } else {
                        self.variable_policy(index)
                    }
                })
                .ok_or(FixedModelError::InvalidIdentifier)?
            }
        };
        let project = |value| {
            select_data(
                value,
                spec.alternate_access.as_ref(),
                &self.position(spec.name).map_or_else(
                    || {
                        self.aggregate_type(spec.name)
                            .map_or_else(Vec::new, |t| super::type_attributes::schema(&t))
                    },
                    |i| self.component_schemas[i].clone(),
                ),
            )
            .ok_or(FixedModelError::InvalidComponentSchema)
        };
        let policy = project(tree(false)?)?;
        let footprint = project(tree(true)?)?;
        let old = decode_data(previous).map_err(FixedModelError::Data)?;
        let new = decode_data(current).map_err(FixedModelError::Data)?;
        let changed = deadband
            .is_none_or(|threshold| super::process::outside_deadband(previous, current, threshold));
        Ok(event_mask(&old, &new, &policy, &footprint, changed))
    }

    pub(super) fn data_set_event_masks(
        &self,
        set: &crate::data_set::DataSet,
        old: &[Vec<u8>],
        new: &[Vec<u8>],
        updates: &Updates,
    ) -> Result<Vec<u8>, FixedModelError> {
        set.members_with_access()
            .enumerate()
            .map(|(i, (reference, alternate_access))| {
                self.member_event_mask(
                    &VariableSpecification {
                        name: object_name_from_reference(reference)?,
                        alternate_access,
                    },
                    &old[i],
                    &new[i],
                    updates,
                    None,
                )
            })
            .collect()
    }
}

fn event_mask(
    old: &Data<'_>,
    new: &Data<'_>,
    policy: &Data<'_>,
    updated: &Data<'_>,
    changed: bool,
) -> u8 {
    match (old, new, policy, updated) {
        (Data::Array(a), Data::Array(b), Data::Array(p), Data::Array(u))
        | (Data::Structure(a), Data::Structure(b), Data::Structure(p), Data::Structure(u)) => a
            .iter()
            .zip(b)
            .zip(p)
            .zip(u)
            .fold(0, |mask, (((a, b), p), u)| {
                mask | event_mask(a, b, p, u, changed)
            }),
        (_, _, Data::Unsigned(policy), Data::Unsigned(updated)) => {
            let difference_mask = if changed && old != new { 0x60 } else { 0 };
            u8::try_from(policy & (difference_mask | updated)).unwrap_or(0)
        }
        _ => 0,
    }
}

/// A zero threshold also represents an unconfigured leaf: every value change passes.
fn filter_baseline<'a>(
    old: &Data<'a>,
    new: &mut Data<'a>,
    thresholds: &Data<'_>,
) -> Result<(), FixedModelError> {
    match (old, new, thresholds) {
        (Data::Array(a), Data::Array(b), Data::Array(t))
        | (Data::Structure(a), Data::Structure(b), Data::Structure(t))
            if a.len() == b.len() && a.len() == t.len() =>
        {
            for ((old, new), threshold) in a.iter().zip(b).zip(t) {
                filter_baseline(old, new, threshold)?;
            }
        }
        (old, new, Data::Unsigned(bits)) => {
            let threshold = f64::from_bits(*bits);
            if threshold > 0.0 {
                let mut a = Vec::new();
                let mut b = Vec::new();
                super::encode_data(old, &mut a).map_err(FixedModelError::Data)?;
                super::encode_data(new, &mut b).map_err(FixedModelError::Data)?;
                if !super::process::outside_deadband(&a, &b, threshold) {
                    *new = old.clone();
                }
            }
        }
        _ => return Err(FixedModelError::InvalidComponentSchema),
    }
    Ok(())
}
