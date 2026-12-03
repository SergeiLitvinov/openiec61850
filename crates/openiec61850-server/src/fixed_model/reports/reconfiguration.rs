//! Atomic engineering rebinding of inactive reports.
use super::{
    AssociationId, FixedMmsModel, FixedModelError, ObjectName, ReportClass, String, Vec,
    WireReport, format, report_references, validate, vec,
};

use crate::fixed_model::ReportHistoryPolicy;

struct ReportRename {
    index: usize,
    domain: Vec<u8>,
    reference: String,
    names: Vec<Vec<u8>>,
}

impl FixedMmsModel {
    /// Atomically rename up to 16 inactive unowned RP/BR service base names.
    /// Preserve report class, RptID, ConfRev, sets/options/settings, queued events,
    /// buffered history and scheduler indexes. Active segmentation/replay/output or
    /// ownership/reservation reject. Admit final names together, including swaps;
    /// references to source/destination metadata or aggregate parents reject.
    /// No callbacks/events/I/O; synchronize and update external service/policy names.
    /// # Errors
    /// Missing/duplicate/busy controls, invalid/class-changing names, final collisions,
    /// metadata dependencies or identifier-size limits. Failure preserves all state.
    pub fn rename_report_controls(
        &mut self,
        names: &[(ObjectName<'_>, ObjectName<'_>)],
    ) -> Result<(), FixedModelError> {
        if names.len() > 16 {
            return Err(FixedModelError::ResourceLimit("report rename batch"));
        }
        let mut staged: Vec<ReportRename> = Vec::new();
        for (source, destination) in names {
            let index = self
                .reports
                .iter()
                .position(|report| report.is_aggregate(*source))
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if staged.iter().any(|previous| previous.index == index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let report = &self.reports[index];
            if report.core.owner().is_some()
                || report.pending.is_some()
                || !report.core.engine().engineering_removable(true)
                || !report.buffered.engineering_discardable(true)
            {
                return Err(FixedModelError::AccessDenied);
            }
            let fc = if report.core.engine().config().class == ReportClass::Buffered {
                &b"BR"[..]
            } else {
                &b"RP"[..]
            };
            let (domain, base) = self.service_destination(*destination, fc)?;
            if self.position(*destination).is_some() {
                return Err(FixedModelError::DuplicateVariable);
            }
            let mut fields = Vec::new();
            for item in &report.names {
                let suffix = item
                    .rsplit(|byte| *byte == b'$')
                    .next()
                    .ok_or(FixedModelError::InvalidIdentifier)?;
                let mut renamed = base.clone();
                renamed.push(b'$');
                renamed.extend_from_slice(suffix);
                validate(&renamed, self.max_type_identifier_length)?;
                for (field_domain, field_item) in [(&report.domain, item), (&domain, &renamed)] {
                    let candidate = super::super::FixedVariable {
                        domain: field_domain.clone(),
                        item: field_item.clone(),
                        encoded_value: Vec::new(),
                    };
                    if self.declaration_binding_matches(&candidate, true) {
                        return Err(FixedModelError::InvalidComponentSchema);
                    }
                }
                if self
                    .position(ObjectName::DomainSpecific {
                        domain_id: &domain,
                        item_id: &renamed,
                    })
                    .is_some()
                {
                    return Err(FixedModelError::DuplicateVariable);
                }
                fields.push(renamed);
            }
            let reference = format!(
                "{}/{}",
                String::from_utf8_lossy(&domain),
                String::from_utf8_lossy(&base)
            );
            staged.push(ReportRename {
                index,
                domain,
                reference,
                names: fields,
            });
        }
        let mut unique = alloc::collections::BTreeSet::new();
        for (index, report) in self.reports.iter().enumerate() {
            let (domain, fields) = staged
                .iter()
                .find(|rename| rename.index == index)
                .map_or((&report.domain, &report.names), |rename| {
                    (&rename.domain, &rename.names)
                });
            for item in fields {
                if !unique.insert((domain, item)) {
                    return Err(FixedModelError::DuplicateVariable);
                }
            }
        }
        for ReportRename {
            index,
            domain,
            reference,
            names,
        } in staged
        {
            self.reports[index].domain = domain;
            self.reports[index].reference = reference;
            self.reports[index].names = names;
        }
        Ok(())
    }

    /// Rebind up to 16 inactive unowned RCBs to static data sets atomically.
    /// Targets are domain-specific RP/BR base names. Ownership/reservation, active
    /// segmentation/replay and pending transport output reject even with discard=true.
    /// Queued events/retained history require explicit discard_history. Each changed
    /// binding increments ConfRev once, preserves options/settings and reseeds current
    /// values without events/callbacks/I/O. Existing sequence/entry allocation counters
    /// follow the report engine's rebinding rules. Every clone/snapshot/cache is admitted
    /// before commit; callers synchronize and invalidate external report metadata.
    /// # Errors
    /// Unknown/duplicate/busy controls, invalid/nonstatic sets, unsupported DataRef
    /// projections, metadata dependencies or aggregate snapshots/cache over 16 MiB.
    /// Failure preserves all controls, queues, history, snapshots and revisions.
    pub fn rebind_report_controls(
        &mut self,
        bindings: &[(ObjectName<'_>, &str)],
        discard_history: bool,
    ) -> Result<(), FixedModelError> {
        self.rebind_report_controls_policy(bindings, discard_history.into())
    }

    /// Rebind inactive report controls using the specified retained-history policy.
    /// # Errors
    /// Returns an error for busy reports, invalid bindings or insufficient storage.
    pub fn rebind_report_controls_policy(
        &mut self,
        bindings: &[(ObjectName<'_>, &str)],
        history: ReportHistoryPolicy,
    ) -> Result<(), FixedModelError> {
        let staged = self.stage_report_rebindings(bindings, history, &self.data_sets)?;
        for (index, report) in staged {
            self.reports[index] = report;
        }
        Ok(())
    }

    pub(in crate::fixed_model) fn stage_report_rebindings(
        &self,
        bindings: &[(ObjectName<'_>, &str)],
        history: ReportHistoryPolicy,
        registry: &crate::data_set::DataSetRegistry,
    ) -> Result<Vec<(usize, WireReport)>, FixedModelError> {
        if bindings.len() > 16 {
            return Err(FixedModelError::ResourceLimit("report rebind batch"));
        }
        let mut seen = alloc::collections::BTreeSet::new();
        let mut staged: Vec<(usize, WireReport)> = Vec::new();
        let mut total = 0usize;
        for (name, reference) in bindings {
            let ObjectName::DomainSpecific { domain_id, item_id } = name else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            if reference.is_empty()
                || reference.len() > 129
                || !reference.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            {
                return Err(FixedModelError::InvalidIdentifier);
            }
            let index = self
                .reports
                .iter()
                .position(|report| {
                    report.domain == *domain_id
                        && report.names[0].strip_suffix(b"$RptID") == Some(*item_id)
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if !seen.insert(index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let current = &self.reports[index];
            let set = registry
                .static_definition(reference)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let unchanged = current.bound_data_set() == set;
            if current.core.owner().is_some()
                || current.pending.is_some()
                || !current
                    .core
                    .engine()
                    .engineering_removable(unchanged || history == ReportHistoryPolicy::Discard)
                || !current.buffered.engineering_discardable(
                    unchanged || history != ReportHistoryPolicy::RequireEmpty,
                )
            {
                return Err(FixedModelError::AccessDenied);
            }
            if unchanged {
                continue;
            }
            let members = report_references(set, current.options[0] & 0x04 != 0)?;
            // Virtual report fields may themselves feed sets, reports or journals.
            // Rebinding changes revision/queue metadata; do not silently invalidate them.
            for item in &current.names {
                let field = super::super::FixedVariable {
                    domain: current.domain.clone(),
                    item: item.clone(),
                    encoded_value: Vec::new(),
                };
                if self.rebind_metadata_observed(&field, registry) {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
            let mut report = current.clone();
            // Temporary ownership exists only in the staged clone and is released
            // before publication; no association acquires the live RCB.
            let owner = AssociationId(0);
            report
                .core
                .reserve(owner)
                .map_err(FixedModelError::Report)?;
            report
                .core
                .bind_indexed_data_set(owner, set.reference.clone(), members.clone())
                .map_err(FixedModelError::Report)?;
            report
                .core
                .release(owner)
                .map_err(FixedModelError::Report)?;
            report.members = members;
            report.data_set = set.clone();
            report.values = vec![Vec::new(); set.members.len()];
            report.report_time = None;
            if history == ReportHistoryPolicy::Preserve {
                report
                    .buffered
                    .preserve_schema(&current.data_set.members, current.options)?;
            } else {
                report.buffered.clear();
            }
            self.seed_report(&mut report)?;
            report.refresh()?;
            for bytes in report.values.iter().chain(report.cache.iter()) {
                total = total
                    .checked_add(bytes.len())
                    .filter(|size| *size <= 16 * 1024 * 1024)
                    .ok_or(FixedModelError::ResourceLimit("report rebind snapshots"))?;
            }
            staged.push((index, report));
        }
        Ok(staged)
    }
}
