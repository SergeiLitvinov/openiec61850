//! Pre-admission setting-group construction over existing typed process variables.
use super::{FixedMmsModel, FixedModelError};
use crate::setting_group::{SettingGroupControl, SettingGroupHandler, SettingGroupLimits};
use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Borrowed SGCB construction seed; no XML, edit ownership or callbacks are retained here.
#[derive(Clone, Copy, Debug)]
pub struct StaticSettingGroup<'a> {
    /// Logical-device domain.
    pub domain: &'a [u8],
    /// Existing SGCB base, ending in $SP$SGCB.
    pub item: &'a [u8],
    /// Initial committed group, one-based.
    pub active_group: u16,
    /// Ordered canonical MMS committed/editable (SG, SE) references.
    pub bindings: &'a [(&'a str, &'a str)],
    /// Groups in one-based order, each containing complete MMS Data values in binding order.
    pub groups: &'a [&'a [&'a [u8]]],
    /// Explicit storage/edit-session limits.
    pub limits: SettingGroupLimits,
}

/// Caller-owned activation policy, transferred only as a Rust owned trait object.
pub type StaticSettingHandler = Box<dyn SettingGroupHandler<Error = u16> + Send>;

impl FixedMmsModel {
    /// Atomically attach SGCB seeds to a model with synchronized engineering access.
    /// Requires existing typed SP.SGCB fields and matched typed SG/SE variables. Initial
    /// group selection updates only model values; supplied application handlers are never
    /// invoked during installation. Later activation uses those explicit handlers.
    /// Existing report/log observers admit changed SG values in one event transaction.
    /// Failure restores changed SG values and removes new controls, preserving existing
    /// controls/handlers. Supplied handlers are consumed/dropped on failure without activation.
    /// No edit session, ownership, saved activation timestamp or application state is imported.
    /// # Errors
    /// Invalid fields/types/bindings/groups, event admission failure, duplicate attachments
    /// or quotas: 64 total controls, 64 groups/control, 4096 bindings/control, 65536 values
    /// and bindings per batch; budget 1..16 MiB includes descriptors, identifiers, values
    /// and rollback copies of affected SG values. No partial installation is published.
    #[allow(
        clippy::too_many_lines,
        reason = "bounded preflight precedes owned core creation and rollback-protected attachment"
    )]
    pub fn apply_static_setting_groups(
        &mut self,
        definitions: &[StaticSettingGroup<'_>],
        handlers: Vec<StaticSettingHandler>,
        max_input_octets: usize,
    ) -> Result<(), FixedModelError> {
        if !(1..=16 * 1024 * 1024).contains(&max_input_octets)
            || definitions.len() > 64usize.saturating_sub(self.settings.len())
        {
            return Err(FixedModelError::ResourceLimit(
                "static setting configuration",
            ));
        }
        if handlers.len() != definitions.len() {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        if definitions.is_empty() {
            return Ok(());
        }
        let mut total = 0usize;
        let mut charge = |amount: usize| -> Result<(), FixedModelError> {
            total = total
                .checked_add(amount)
                .filter(|value| *value <= max_input_octets)
                .ok_or(FixedModelError::ResourceLimit("static setting bytes"))?;
            Ok(())
        };
        charge(core::mem::size_of_val(definitions))?;
        let mut value_count = 0usize;
        let mut binding_count = 0usize;
        let mut affected = BTreeMap::new();
        for row in definitions {
            if row.groups.is_empty()
                || row.groups.len() > 64
                || row.bindings.is_empty()
                || row.bindings.len() > 4096
                || row.active_group == 0
                || usize::from(row.active_group) > row.groups.len()
            {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            binding_count = binding_count
                .checked_add(row.bindings.len())
                .filter(|count| *count <= 65536)
                .ok_or(FixedModelError::ResourceLimit("static setting bindings"))?;
            charge(row.domain.len())?;
            charge(row.item.len())?;
            charge(core::mem::size_of_val(row.bindings))?;
            charge(core::mem::size_of_val(row.groups))?;
            for (sg, se) in row.bindings {
                charge(sg.len())?;
                charge(se.len())?;
                let position = self
                    .position(super::super::object_name_from_reference(sg)?)
                    .ok_or(FixedModelError::InvalidIdentifier)?;
                if let alloc::collections::btree_map::Entry::Vacant(entry) =
                    affected.entry(position)
                {
                    charge(self.variables[position].encoded_value.len())?;
                    entry.insert(self.variables[position].encoded_value.clone());
                }
            }
            for group in row.groups {
                if group.len() != row.bindings.len() {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                value_count = value_count
                    .checked_add(group.len())
                    .filter(|count| *count <= 65536)
                    .ok_or(FixedModelError::ResourceLimit("static setting values"))?;
                charge(core::mem::size_of_val(*group))?;
                for bytes in *group {
                    charge(bytes.len())?;
                }
            }
            // SGCB reads overlay these fields; require compatible declared types up front.
            let values = [
                super::Data::Unsigned(row.groups.len() as u64),
                super::Data::Unsigned(u64::from(row.active_group)),
                super::Data::Unsigned(0),
                super::Data::Boolean(false),
                super::Data::UtcTime(&[0, 0, 0, 0, 0, 0, 0, 0x60]),
                super::Data::Unsigned(row.limits.edit_timeout.div_ceil(1000)),
            ];
            for (index, name) in ["NumOfSG", "ActSG", "EditSG", "CnfEdit", "LActTm", "ResvTms"]
                .iter()
                .enumerate()
            {
                let full = [row.item, b"$", name.as_bytes()].concat();
                let position = self.position(super::ObjectName::DomainSpecific {
                    domain_id: row.domain,
                    item_id: &full,
                });
                if index == 5 && position.is_none() {
                    continue;
                }
                if position
                    .and_then(|position| self.variable_types[position].as_ref())
                    .is_none_or(|kind| !kind.accepts_value(&values[index]))
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
        }
        let original = self.settings.len();
        let result = (|| {
            for (row, handler) in definitions.iter().zip(handlers) {
                let groups = row
                    .groups
                    .iter()
                    .map(|group| group.iter().map(|value| value.to_vec()).collect())
                    .collect();
                let mut core = SettingGroupControl::new(groups, row.limits)
                    .map_err(|_| FixedModelError::InvalidComponentSchema)?;
                // Initial selection is model configuration, not application activation.
                core.activate(row.active_group, 0, &mut |_: u16, _: &[Vec<u8>]| {
                    Ok::<(), u16>(())
                })
                .map_err(|_| FixedModelError::InvalidComponentSchema)?;
                let bindings: Vec<_> = row
                    .bindings
                    .iter()
                    .map(|(sg, se)| ((*sg).to_owned(), (*se).to_owned()))
                    .collect();
                self.attach_setting_groups_inner(
                    row.domain, row.item, core, &bindings, handler, false,
                )?;
            }
            if !self.reports.is_empty() || !self.logs.is_empty() {
                let names: Vec<_> = affected
                    .iter()
                    .filter(|&(&index, previous)| self.variables[index].encoded_value != *previous)
                    .map(|(&index, _)| {
                        let variable = &self.variables[index];
                        (variable.domain.clone(), variable.item.clone())
                    })
                    .collect();
                if !names.is_empty() {
                    let specs: Vec<_> = names
                        .iter()
                        .map(|(domain, item)| super::super::VariableSpecification {
                            name: super::super::ObjectName::DomainSpecific {
                                domain_id: domain,
                                item_id: item,
                            },
                            alternate_access: None,
                        })
                        .collect();
                    self.record_process_events(&specs)?;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            self.settings.truncate(original);
            for (position, bytes) in affected {
                self.variables[position].encoded_value = bytes;
            }
        }
        result
    }
}

#[cfg(test)]
mod tests;

mod c_source;
mod source;
