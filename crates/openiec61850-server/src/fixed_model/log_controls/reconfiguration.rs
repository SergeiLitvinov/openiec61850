//! Trusted engineering rebinding; independent from remote LogControl writes.
use super::{
    Data, FixedMmsModel, FixedModelError, FixedVariable, Vec, decode_data, encode_data,
    journal_metadata,
};

pub(in crate::fixed_model) struct PendingBinding {
    index: usize,
    journal: Option<usize>,
    set: Option<crate::data_set::DataSet>,
    values: Vec<Vec<u8>>,
    metadata: Vec<(usize, Vec<u8>)>,
}

impl FixedMmsModel {
    /// Atomically rename up to 64 disabled LG base names and all nine metadata fields.
    /// Preserve physical indexes, policy columns, sets/journals/history, snapshots,
    /// deadlines/settings and other services. Admit final names together, including swaps;
    /// references to source/destination metadata or aggregate parents reject.
    /// No callbacks/events/I/O; synchronize and update external service/policy names.
    /// # Errors
    /// Missing/duplicate/enabled controls, invalid names, collisions, dependencies or
    /// identifier-size limits. Every failure preserves all names and service state.
    pub fn rename_log_controls(
        &mut self,
        names: &[(super::super::ObjectName<'_>, super::super::ObjectName<'_>)],
    ) -> Result<(), FixedModelError> {
        use super::super::ObjectName;
        if names.len() > 64 {
            return Err(FixedModelError::ResourceLimit("log rename batch"));
        }
        let mut indexes = Vec::new();
        let mut staged: Vec<(usize, Vec<u8>, Vec<u8>)> = Vec::new();
        for (source, destination) in names {
            let ObjectName::DomainSpecific { domain_id, item_id } = source else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            let index = self
                .logs
                .iter()
                .position(|log| {
                    let field = &self.variables[log.fields[0]];
                    field.domain == *domain_id
                        && field.item.strip_suffix(b"$LogEna") == Some(*item_id)
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if indexes.contains(&index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let log = &self.logs[index];
            if decode_data(&self.variables[log.fields[0]].encoded_value)
                .map_err(FixedModelError::Data)?
                != Data::Boolean(false)
            {
                return Err(FixedModelError::AccessDenied);
            }
            let (domain, base) = self.service_destination(*destination, b"LG")?;
            for field in log.fields {
                let source = &self.variables[field];
                let suffix = source
                    .item
                    .rsplit(|byte| *byte == b'$')
                    .next()
                    .ok_or(FixedModelError::InvalidIdentifier)?;
                let mut item = base.clone();
                item.push(b'$');
                item.extend_from_slice(suffix);
                super::super::validate(&item, self.max_type_identifier_length)?;
                let candidate = FixedVariable {
                    domain: domain.clone(),
                    item: item.clone(),
                    encoded_value: Vec::new(),
                };
                if self.declaration_binding_matches(source, true)
                    || self.declaration_binding_matches(&candidate, true)
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                if self
                    .report_type(ObjectName::DomainSpecific {
                        domain_id: &domain,
                        item_id: &item,
                    })
                    .is_some()
                {
                    return Err(FixedModelError::DuplicateVariable);
                }
                staged.push((field, domain.clone(), item));
            }
            indexes.push(index);
        }
        let mut unique = alloc::collections::BTreeSet::new();
        for (index, variable) in self.variables.iter().enumerate() {
            let (domain, item) = staged
                .iter()
                .find(|(target, ..)| *target == index)
                .map_or((&variable.domain, &variable.item), |(_, domain, item)| {
                    (domain, item)
                });
            if !unique.insert((domain, item)) {
                return Err(FixedModelError::DuplicateVariable);
            }
        }
        for (index, domain, item) in staged {
            self.variables[index].domain = domain;
            self.variables[index].item = item;
        }
        Ok(())
    }

    /// Atomically rebind up to 64 disabled LogControls to static sets/existing journals.
    /// Each row is (domain-specific LG base name, set reference, journal reference).
    /// Preserve all history and settings; reseed snapshots and clear periodic deadlines
    /// without producing events or invoking callbacks/I/O. Newly adopted journals must
    /// be empty and seeded with their own reference; tagged runtime journals may retain
    /// history. Application history is never reinterpreted. All rows/dependencies and
    /// bounded snapshots are admitted before committing. Synchronize engineering access
    /// and invalidate external metadata caches before resuming.
    /// # Errors
    /// Unknown/duplicate/enabled controls, nonstatic sets, invalid members/journals,
    /// metadata dependencies, references over 129 bytes or batch snapshots over 16 MiB.
    /// Every failure preserves bindings, values, deadlines, provenance and history.
    /// Empty data-set reference detaches its observer and clears its value baseline.
    /// Empty journal reference detaches a disabled producer and resets its entry metadata;
    /// the previous journal and history remain available to other producers or later binding.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the complete atomic scenario and its ordering checks together"
    )]
    pub fn rebind_log_controls(
        &mut self,
        bindings: &[(super::super::ObjectName<'_>, &str, &str)],
    ) -> Result<(), FixedModelError> {
        let staged = self.stage_log_rebindings(bindings, &self.data_sets)?;
        self.commit_log_rebindings(staged);
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep all staging checks before the commit"
    )]
    pub(in crate::fixed_model) fn stage_log_rebindings(
        &self,
        bindings: &[(super::super::ObjectName<'_>, &str, &str)],
        registry: &crate::data_set::DataSetRegistry,
    ) -> Result<Vec<PendingBinding>, FixedModelError> {
        if bindings.len() > 64 {
            return Err(FixedModelError::ResourceLimit("log rebind batch"));
        }
        let mut staged: Vec<PendingBinding> = Vec::new();
        let mut total = 0usize;
        for (name, set_reference, journal_reference) in bindings {
            let super::super::ObjectName::DomainSpecific { domain_id, item_id } = name else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            for reference in [*set_reference, *journal_reference] {
                if reference.len() > 129
                    || !reference.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
                {
                    return Err(FixedModelError::InvalidIdentifier);
                }
            }
            let index = self
                .logs
                .iter()
                .position(|log| {
                    let field = &self.variables[log.fields[0]];
                    field.domain == *domain_id
                        && field.item.strip_suffix(b"$LogEna") == Some(*item_id)
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if staged.iter().any(|previous| previous.index == index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let log = &self.logs[index];
            if decode_data(&self.variables[log.fields[0]].encoded_value)
                .map_err(FixedModelError::Data)?
                != Data::Boolean(false)
            {
                return Err(FixedModelError::AccessDenied);
            }
            let set = if set_reference.is_empty() {
                None
            } else {
                Some(
                    registry
                        .static_definition(set_reference)
                        .cloned()
                        .ok_or(FixedModelError::InvalidIdentifier)?,
                )
            };
            let values = set
                .as_ref()
                .map(|set| self.log_snapshot(set))
                .transpose()?
                .unwrap_or_default();
            let journal = if journal_reference.is_empty() {
                None
            } else {
                Some(
                    self.journals
                        .iter()
                        .position(|entry| entry.reference == *journal_reference)
                        .ok_or(FixedModelError::InvalidIdentifier)?,
                )
            };
            let entry = journal.map(|index| &self.journals[index]);
            if entry.is_some_and(|entry| {
                entry.variable != *journal_reference
                    || (entry.tagged && !entry.log_control_owned)
                    || (!entry.tagged && entry.store.entries().len() != 0)
            }) {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            let mut metadata = Vec::new();
            for (field, value) in [
                (log.fields[1], *journal_reference),
                (log.fields[2], *set_reference),
            ] {
                let mut bytes = Vec::new();
                encode_data(&Data::VisibleString(value.as_bytes()), &mut bytes)
                    .map_err(FixedModelError::Data)?;
                metadata.push((field, bytes));
            }
            metadata.extend(
                log.fields[3..7]
                    .iter()
                    .copied()
                    .zip(journal_metadata(entry.map(|entry| &entry.store))?),
            );
            for (field, bytes) in &metadata {
                if self.variables[*field].encoded_value != *bytes
                    && self.rebind_metadata_observed(&self.variables[*field], registry)
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
            for bytes in values.iter().chain(metadata.iter().map(|(_, bytes)| bytes)) {
                total = total
                    .checked_add(bytes.len())
                    .filter(|size| *size <= 16 * 1024 * 1024)
                    .ok_or(FixedModelError::ResourceLimit("log rebind snapshots"))?;
            }
            staged.push(PendingBinding {
                index,
                journal,
                set,
                values,
                metadata,
            });
        }
        Ok(staged)
    }

    pub(in crate::fixed_model) fn commit_log_rebindings(&mut self, staged: Vec<PendingBinding>) {
        for PendingBinding {
            index,
            journal,
            set,
            values,
            metadata,
        } in staged
        {
            for (field, bytes) in metadata {
                self.variables[field].encoded_value = bytes;
            }
            if let Some(journal) = journal {
                self.journals[journal].tagged = true;
                self.journals[journal].log_control_owned = true;
            }
            self.logs[index].journal = journal;
            self.logs[index].set = set;
            self.logs[index].values = values;
            self.logs[index].deadline = None;
        }
    }
}
