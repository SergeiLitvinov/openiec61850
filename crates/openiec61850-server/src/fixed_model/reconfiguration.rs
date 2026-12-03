//! Trusted in-place engineering replacement with stable indexes and dependency admission.
use super::{
    ComponentSchema, Data, FixedMmsModel, FixedModelError, FixedVariable, ObjectName,
    VariableSpecification, object_name_from_reference,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use openiec61850_mms::variable_access::type_description::TypeDescription;

/// Admission policy for report history when engineering an inactive DataSet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReportHistoryPolicy {
    /// Require both the engine queue and retained history to be empty.
    RequireEmpty,
    /// Retain admitted BRCB records. Unsent events and unfinished reports must drain first.
    Preserve,
    /// Allow queued events and retained records to be discarded on a changed binding.
    Discard,
}

impl From<bool> for ReportHistoryPolicy {
    fn from(discard: bool) -> Self {
        if discard {
            Self::Discard
        } else {
            Self::RequireEmpty
        }
    }
}

type StagedDataSetObservers = (
    Vec<(usize, super::reports::WireReport)>,
    Vec<super::log_controls::reconfiguration::PendingBinding>,
);

struct Staged {
    rule: Option<crate::scl_model::EnumRule>,
    index: usize,
    variable: FixedVariable,
    kind: TypeDescription,
    schema: Vec<ComponentSchema>,
    changed_schema: bool,
}
struct Previous {
    index: usize,
    variable: FixedVariable,
    kind: Option<TypeDescription>,
    schema: Vec<ComponentSchema>,
    policy: Option<DeclarationPolicy>,
}
struct DeclarationPolicy {
    enum_rule: Option<crate::scl_model::EnumRule>,
    substitution: Option<Vec<u8>>,
    deadband: Option<f64>,
    triggers: Option<Data<'static>>,
}
impl FixedMmsModel {
    pub(super) fn service_destination(
        &self,
        name: ObjectName<'_>,
        fc: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), FixedModelError> {
        let ObjectName::DomainSpecific { domain_id, item_id } = name else {
            return Err(FixedModelError::InvalidIdentifier);
        };
        super::validate(domain_id, self.max_type_identifier_length)?;
        super::validate(item_id, self.max_type_identifier_length)?;
        let parts: Vec<_> = item_id.split(|byte| *byte == b'$').collect();
        if parts.len() != 3 || parts[1] != fc || parts.iter().any(|part| part.is_empty()) {
            return Err(FixedModelError::InvalidIdentifier);
        }
        Ok((domain_id.to_vec(), item_id.to_vec()))
    }

    /// Replace existing scoped data-set definitions atomically using MMS definition BER.
    /// Invoke IDs are ignored; identity, scope and owner are preserved. Every selected
    /// domain-specific member must resolve through the current model/profile for that
    /// owner. Branches require explicit experimental policy. Changed sets retained by
    /// reports/logs reject; identical definitions do not change observer state.
    /// Final count/member quotas are admitted after releasing all replaced definitions
    /// in an isolated registry, avoiding temporary quota failures during size swaps.
    /// No callbacks/events/I/O; invalidate external cached data-set metadata before resuming.
    /// # Errors
    /// More than 1024 rows, input budget outside 1..8 MiB, over 65536 bytes per row,
    /// malformed/absent/duplicate definitions, invalid members, dependencies or final quota.
    /// Every failure preserves definitions, process values and service state.
    pub fn replace_data_sets(
        &mut self,
        definitions: &[(crate::data_set::DataSetScope, &[u8])],
        max_total_octets: usize,
    ) -> Result<(), FixedModelError> {
        let Some(registry) = self.stage_data_set_replacements(definitions, max_total_octets)?
        else {
            return Ok(());
        };
        self.admit_data_set_reconfiguration(&registry)?;
        self.data_sets = registry;
        Ok(())
    }

    /// Replace existing data sets and rebind affected inactive RCBs and disabled LCBs atomically.
    /// A changed RCB advances ConfRev. Existing LCB journal history remains attached.
    ///
    /// # Errors
    /// Invalid definitions, stale snapshots, busy observers, or exceeded staging quotas.
    /// Buffered report history requires explicit permission to discard.
    pub fn replace_data_sets_with_observers(
        &mut self,
        definitions: &[(crate::data_set::DataSetScope, &[u8])],
        max_total_octets: usize,
        discard_report_history: bool,
    ) -> Result<(), FixedModelError> {
        self.replace_data_sets_with_observers_policy(
            definitions,
            max_total_octets,
            discard_report_history.into(),
        )
    }

    /// Perform the same atomic transaction with an explicit report-history policy.
    /// # Errors
    /// A busy owner, undrained queue, invalid binding or insufficient history quota refuses the transaction.
    pub fn replace_data_sets_with_observers_policy(
        &mut self,
        definitions: &[(crate::data_set::DataSetScope, &[u8])],
        max_total_octets: usize,
        history: ReportHistoryPolicy,
    ) -> Result<(), FixedModelError> {
        let Some(registry) = self.stage_data_set_replacements(definitions, max_total_octets)?
        else {
            return Ok(());
        };
        let (reports, logs) = self.stage_data_set_observer_changes(&registry, history, |set| {
            let previous = self.data_sets.scoped_definition(set.scope, &set.reference);
            let next = registry.scoped_definition(set.scope, &set.reference);
            if previous != next {
                if set.scope != crate::data_set::DataSetScope::Static || previous != Some(set) {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                return Ok(next.map(|next| next.reference.as_str()));
            }
            Ok(None)
        })?;
        for (index, report) in reports {
            self.reports[index] = report;
        }
        self.commit_log_rebindings(logs);
        self.data_sets = registry;
        Ok(())
    }

    fn stage_data_set_replacements(
        &self,
        definitions: &[(crate::data_set::DataSetScope, &[u8])],
        max_total_octets: usize,
    ) -> Result<Option<crate::data_set::DataSetRegistry>, FixedModelError> {
        use crate::data_set::{DataSetMember, DataSetScope};
        use openiec61850_mms::variable_access::decode_define_named_variable_list_request_with_access;
        if definitions.len() > 1024 || !(1..=8 * 1024 * 1024).contains(&max_total_octets) {
            return Err(FixedModelError::ResourceLimit("data-set replacement batch"));
        }
        let mut total = 0usize;
        for (_, bytes) in definitions {
            total = total
                .checked_add(bytes.len())
                .ok_or(FixedModelError::ResourceLimit("data-set replacement bytes"))?;
            if bytes.len() > 65536 || total > max_total_octets {
                return Err(FixedModelError::ResourceLimit("data-set replacement bytes"));
            }
        }
        if definitions.is_empty() {
            return Ok(None);
        }
        let mut staged = Vec::new();
        for (scope, bytes) in definitions {
            let (_, definition) = decode_define_named_variable_list_request_with_access(bytes)
                .map_err(FixedModelError::VariableAccess)?;
            if *scope == DataSetScope::Static
                && matches!(definition.name, ObjectName::AssociationSpecific(_))
            {
                return Err(FixedModelError::InvalidIdentifier);
            }
            let reference = super::object_reference(definition.name)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let owner = match scope {
                DataSetScope::Static => super::AssociationId(0),
                DataSetScope::AssociationSpecific(owner) => *owner,
            };
            let mut members = Vec::new();
            for spec in &definition.variables {
                if !matches!(spec.name, ObjectName::DomainSpecific { .. })
                    || !matches!(
                        self.read_specification_for(spec, owner),
                        super::AccessResult::Success(_)
                    )
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                members.push(
                    DataSetMember::new(
                        super::object_reference(spec.name)
                            .ok_or(FixedModelError::InvalidIdentifier)?,
                        spec.alternate_access.as_ref(),
                    )
                    .map_err(FixedModelError::DataSet)?,
                );
            }
            staged.push((*scope, reference, members));
        }
        let names: Vec<_> = staged
            .iter()
            .map(|(scope, reference, _)| (*scope, reference.as_str()))
            .collect();
        let mut registry = self
            .data_sets
            .removed_definitions(&names)
            .map_err(FixedModelError::DataSet)?;
        for (scope, reference, members) in staged {
            match scope {
                DataSetScope::Static => registry.define_static_with_access(reference, members),
                DataSetScope::AssociationSpecific(owner) => {
                    registry.define_dynamic_with_access(owner, reference, members)
                }
            }
            .map_err(FixedModelError::DataSet)?;
        }
        Ok(Some(registry))
    }

    /// Delete exact scoped data-set definitions as one trusted engineering transaction.
    /// Static and each association's namespace are distinct, even for the same reference.
    /// Lookup never falls back to a static definition for an absent owner-specific key.
    /// Any retained report/log binding blocks deletion, including when its snapshot
    /// differs from the current registry. Process values/service state remain unchanged;
    /// released count/member quotas are reusable. No events, callbacks or I/O occur.
    /// Synchronize access and invalidate external cached data-set metadata before resuming.
    /// # Errors
    /// More than 1024 targets, duplicate/absent keys or observed definitions. No state changes.
    pub fn remove_data_sets(
        &mut self,
        names: &[(crate::data_set::DataSetScope, &str)],
    ) -> Result<(), FixedModelError> {
        if names.len() > 1024 {
            return Err(FixedModelError::ResourceLimit("data-set removal batch"));
        }
        if names.is_empty() {
            return Ok(());
        }
        for (scope, reference) in names {
            if self.data_set_has_observer(*scope, reference) {
                return Err(FixedModelError::AccessDenied);
            }
        }
        let staged = self
            .data_sets
            .removed_definitions(names)
            .map_err(FixedModelError::DataSet)?;
        self.data_sets = staged;
        Ok(())
    }

    /// Atomically move up to 1024 data-set definitions within their exact scope.
    /// Name swaps preserve members, selections, order and quotas. A retained
    /// report or LogControl snapshot blocks a move from or to its bound key.
    /// Synchronize engineering access and invalidate external name caches.
    /// # Errors
    /// Missing/duplicate sources, invalid or occupied final keys, or a retained
    /// observer on a changed key. Every failure preserves the registry.
    pub fn rename_data_sets(
        &mut self,
        names: &[(crate::data_set::DataSetScope, &str, &str)],
    ) -> Result<(), FixedModelError> {
        if names.is_empty() {
            return Ok(());
        }
        let registry = self.stage_data_set_renames(names)?;
        if names.iter().any(|&(scope, source, destination)| {
            source != destination
                && (self.data_set_has_observer(scope, source)
                    || self.data_set_has_observer(scope, destination))
        }) {
            return Err(FixedModelError::AccessDenied);
        }
        self.data_sets = registry;
        Ok(())
    }

    /// Rename scoped data sets and atomically rebind their inactive report and log observers.
    /// Changed RCBs advance ConfRev and require explicit permission to discard pending events
    /// or buffered history. Disabled LCBs retain their journals and reseed their baselines.
    /// Synchronize engineering access and invalidate external data-set and service metadata.
    /// # Errors
    /// Invalid moves, stale snapshots, busy observers, dependent metadata, or exceeded
    /// rebind limits reject the whole operation, including any unobserved moves.
    pub fn rename_data_sets_with_observers(
        &mut self,
        names: &[(crate::data_set::DataSetScope, &str, &str)],
        discard_report_history: bool,
    ) -> Result<(), FixedModelError> {
        self.rename_data_sets_with_observers_policy(names, discard_report_history.into())
    }

    /// Perform the same atomic transaction with an explicit report-history policy.
    /// # Errors
    /// A busy owner, undrained queue, invalid binding or insufficient history quota refuses the transaction.
    pub fn rename_data_sets_with_observers_policy(
        &mut self,
        names: &[(crate::data_set::DataSetScope, &str, &str)],
        history: ReportHistoryPolicy,
    ) -> Result<(), FixedModelError> {
        if names.is_empty() {
            return Ok(());
        }
        let registry = self.stage_data_set_renames(names)?;
        let scope_owner = |scope| match scope {
            crate::data_set::DataSetScope::Static => None,
            crate::data_set::DataSetScope::AssociationSpecific(owner) => Some(owner),
        };
        let mut sources = BTreeMap::new();
        let mut destinations = BTreeSet::new();
        for &(scope, from, to) in names {
            if from != to {
                let owner = scope_owner(scope);
                sources.insert((owner, from), to);
                destinations.insert((owner, to));
            }
        }
        let destination = |set: &crate::data_set::DataSet| {
            let key = (scope_owner(set.scope), set.reference.as_str());
            if let Some(&to) = sources.get(&key) {
                if self.data_sets.static_definition(&set.reference) != Some(set) {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                return Ok(Some(to));
            }
            if destinations.contains(&key) {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            Ok(None)
        };
        let (reports, logs) =
            self.stage_data_set_observer_changes(&registry, history, destination)?;
        for (index, report) in reports {
            self.reports[index] = report;
        }
        self.commit_log_rebindings(logs);
        self.data_sets = registry;
        Ok(())
    }

    fn stage_data_set_observer_changes<'a>(
        &self,
        registry: &crate::data_set::DataSetRegistry,
        history: ReportHistoryPolicy,
        destination: impl Fn(&crate::data_set::DataSet) -> Result<Option<&'a str>, FixedModelError>,
    ) -> Result<StagedDataSetObservers, FixedModelError> {
        let mut report_rows = Vec::new();
        for report in &self.reports {
            if let Some(reference) = destination(report.bound_data_set())? {
                let seed = report.static_seed();
                report_rows.push((
                    ObjectName::DomainSpecific {
                        domain_id: seed.domain,
                        item_id: seed.item,
                    },
                    reference,
                ));
            }
        }
        let mut log_rows = Vec::new();
        for log in &self.logs {
            if let Some(set) = &log.set
                && let Some(reference) = destination(set)?
            {
                let enabled = &self.variables[log.fields[0]];
                log_rows.push((
                    ObjectName::DomainSpecific {
                        domain_id: &enabled.domain,
                        item_id: enabled
                            .item
                            .strip_suffix(b"$LogEna")
                            .ok_or(FixedModelError::InvalidIdentifier)?,
                    },
                    reference,
                    log.journal
                        .map_or("", |index| self.journals[index].reference.as_str()),
                ));
            }
        }
        let reports = self.stage_report_rebindings(&report_rows, history, registry)?;
        let logs = self.stage_log_rebindings(&log_rows, registry)?;
        Ok((reports, logs))
    }

    fn stage_data_set_renames(
        &self,
        names: &[(crate::data_set::DataSetScope, &str, &str)],
    ) -> Result<crate::data_set::DataSetRegistry, FixedModelError> {
        use crate::data_set::DataSetScope;
        if names.len() > 1024 {
            return Err(FixedModelError::ResourceLimit("data-set rename batch"));
        }
        let validate_identifier = |value: &[u8]| {
            super::validate(value, self.max_type_identifier_length)?;
            if value.contains(&b'/') {
                return Err(FixedModelError::InvalidIdentifier);
            }
            Ok(())
        };
        for &(scope, _, destination) in names {
            match object_name_from_reference(destination)? {
                ObjectName::DomainSpecific { domain_id, item_id } => {
                    validate_identifier(domain_id)?;
                    validate_identifier(item_id)?;
                }
                ObjectName::VmdSpecific(identifier) => validate_identifier(identifier)?,
                ObjectName::AssociationSpecific(identifier) if scope != DataSetScope::Static => {
                    validate_identifier(identifier)?;
                }
                ObjectName::AssociationSpecific(_) => {
                    return Err(FixedModelError::InvalidIdentifier);
                }
            }
        }
        self.data_sets
            .renamed_definitions(names)
            .map_err(FixedModelError::DataSet)
    }

    fn data_set_has_observer(&self, scope: crate::data_set::DataSetScope, reference: &str) -> bool {
        self.reports.iter().any(|report| {
            let bound = report.bound_data_set();
            bound.reference == reference && bound.scope == scope
        }) || self.logs.iter().any(|log| {
            log.set
                .as_ref()
                .is_some_and(|set| set.reference == reference && set.scope == scope)
        })
    }

    /// Atomically replace existing ordinary declarations without renaming or renumbering them.
    ///
    /// Same-type replacements preserve substitutions, trigger/deadband policy and remote-write
    /// permissions. Unbound type changes clear substitution/deadband/trigger state. A schema
    /// change affecting any configured set (including other associations), retained report/log
    /// binding or canonical journal tag is rejected before mutation. Values and process events
    /// commit together. Engineering callers must synchronize access and coordinate cached
    /// client metadata and application handlers before changing an unbound type.
    ///
    /// This does not remove objects, rewrite service-owned state or invoke actuation callbacks.
    /// # Errors
    /// Unknown/duplicate targets, unsupported service-owned declarations, invalid values/types,
    /// bound schema change, limits or report/log admission failure. All prior state is retained.
    pub fn replace_variables(
        &mut self,
        declarations: Vec<(FixedVariable, TypeDescription)>,
    ) -> Result<(), FixedModelError> {
        self.replace_typed_declarations(
            declarations
                .into_iter()
                .map(|(v, kind)| (v, super::StaticVariableType { kind, rule: None })),
        )
    }

    /// Replace declarations from static type metadata. A different explicit Enum
    /// catalog follows the same binding and rollback rules as a type change.
    /// # Errors
    /// Same as `replace_variables`, including values outside the supplied catalog.
    pub fn replace_static_variables(
        &mut self,
        declarations: Vec<(FixedVariable, super::StaticVariableType)>,
    ) -> Result<(), FixedModelError> {
        self.replace_typed_declarations(declarations.into_iter())
    }

    fn replace_typed_declarations(
        &mut self,
        declarations: impl ExactSizeIterator<Item = (FixedVariable, super::StaticVariableType)>,
    ) -> Result<(), FixedModelError> {
        if declarations.len() > self.max_variables {
            return Err(FixedModelError::ResourceLimit("replacement batch"));
        }
        let mut staged = Vec::with_capacity(declarations.len());
        let mut seen = BTreeSet::new();
        for (variable, super::StaticVariableType { kind, rule }) in declarations {
            let index = self
                .position(ObjectName::DomainSpecific {
                    domain_id: &variable.domain,
                    item_id: &variable.item,
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if !seen.insert(index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            if !ordinary(&variable.item) {
                return Err(FixedModelError::AccessDenied);
            }
            let schema = self.declaration_schema(&variable, &kind)?;
            let changed_type = self.variable_types[index].as_ref() != Some(&kind);
            let changed_schema = changed_type || (rule.is_some() && self.enum_rules[index] != rule);
            let effective_rule = if changed_schema {
                rule.as_ref()
            } else {
                self.enum_rules[index].as_ref()
            };
            if let Some(rule) = effective_rule {
                let data =
                    super::decode_data(&variable.encoded_value).map_err(FixedModelError::Data)?;
                if !rule.accepts(&data) {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
            if changed_schema && self.declaration_bound(index) {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            staged.push(Staged {
                rule,
                index,
                variable,
                kind,
                schema,
                changed_schema,
            });
        }
        if staged.is_empty() {
            return Ok(());
        }
        let names: Vec<_> = staged
            .iter()
            .map(|entry| (entry.variable.domain.clone(), entry.variable.item.clone()))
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
        let mut previous = Vec::with_capacity(staged.len());
        for entry in staged {
            let index = entry.index;
            let policy = entry.changed_schema.then(|| DeclarationPolicy {
                substitution: self.substitutions[index].take(),
                deadband: self.deadbands[index].take(),
                triggers: self.trigger_policies[index].take(),
                enum_rule: self.enum_rules[index].take(),
            });
            if entry.changed_schema {
                self.enum_rules[index] = entry.rule;
            }
            previous.push(Previous {
                index,
                variable: core::mem::replace(&mut self.variables[index], entry.variable),
                kind: self.variable_types[index].replace(entry.kind),
                schema: core::mem::replace(&mut self.component_schemas[index], entry.schema),
                policy,
            });
        }
        if let Err(error) = self.record_process_events(&specs) {
            for entry in previous {
                let index = entry.index;
                self.variables[index] = entry.variable;
                self.variable_types[index] = entry.kind;
                self.component_schemas[index] = entry.schema;
                if let Some(policy) = entry.policy {
                    self.substitutions[index] = policy.substitution;
                    self.deadbands[index] = policy.deadband;
                    self.trigger_policies[index] = policy.triggers;
                    self.enum_rules[index] = policy.enum_rule;
                }
            }
            return Err(error);
        }
        Ok(())
    }
    /// Rename unbound ordinary declarations atomically, including swaps of names.
    ///
    /// Values, declaration indexes, types, substitutions and policies remain attached
    /// to the same declaration. The functional constraint cannot change. Both source
    /// dependencies and destination bindings are admitted before mutation; direct,
    /// report and flattened parent/child name collisions are rejected. Callers must
    /// synchronize engineering access and invalidate cached external name metadata.
    /// This does not rewrite data sets, controls, journals or application references.
    /// # Errors
    /// Unknown/duplicate targets, invalid destinations, unsupported FC transitions,
    /// existing dependencies, ambiguous final names or batch bounds. Nothing changes.
    pub fn rename_variables(
        &mut self,
        names: &[(ObjectName<'_>, ObjectName<'_>)],
    ) -> Result<(), FixedModelError> {
        self.rename_variables_inner(names, false)
    }

    /// Atomically rename ordinary declarations and retarget their exact data-set members.
    /// Covers static sets and every association's sets while preserving set identity,
    /// owner, order and AlternateAccess. Name swaps preserve declaration identity and
    /// policies; data-set references follow their original declaration. No events fire.
    /// Report/log/journal/control/setting bindings and flattened aggregate dependencies
    /// still reject the operation; their lifecycle migration is a separate contract.
    /// Synchronize engineering access and invalidate external cached name metadata.
    /// # Errors
    /// Invalid/ambiguous names, FC changes, retained service bindings, aggregate dependencies
    /// or resulting registry reference/duplicate limits. Every failure preserves all state.
    pub fn rename_variables_with_data_sets(
        &mut self,
        names: &[(ObjectName<'_>, ObjectName<'_>)],
    ) -> Result<(), FixedModelError> {
        self.rename_variables_inner(names, true)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep the complete atomic scenario and its ordering checks together"
    )]
    fn rename_variables_inner(
        &mut self,
        names: &[(ObjectName<'_>, ObjectName<'_>)],
        retarget_sets: bool,
    ) -> Result<(), FixedModelError> {
        if names.len() > self.max_variables {
            return Err(FixedModelError::ResourceLimit("rename batch"));
        }
        let mut staged = BTreeMap::new();
        for (source, destination) in names {
            let index = self
                .position(*source)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if staged.contains_key(&index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let ObjectName::DomainSpecific { domain_id, item_id } = destination else {
                return Err(FixedModelError::InvalidIdentifier);
            };
            super::validate(domain_id, self.max_type_identifier_length)?;
            super::validate(item_id, self.max_type_identifier_length)?;
            let variable = &self.variables[index];
            if !ordinary(&variable.item)
                || !ordinary(item_id)
                || variable.item.split(|b| *b == b'$').nth(1)
                    != item_id.split(|b| *b == b'$').nth(1)
            {
                return Err(FixedModelError::AccessDenied);
            }
            if variable.domain != *domain_id || variable.item != *item_id {
                let candidate = FixedVariable {
                    domain: domain_id.to_vec(),
                    item: item_id.to_vec(),
                    encoded_value: Vec::new(),
                };
                if self.declaration_bound_including_sets(index, !retarget_sets)
                    || self.declaration_binding_matches_including_sets(
                        &candidate,
                        true,
                        !retarget_sets,
                    )
                    || (retarget_sets
                        && (self.declaration_binding_matches(variable, false)
                            || self.declaration_binding_matches(&candidate, false)))
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                if self.report_type(*destination).is_some() {
                    return Err(FixedModelError::DuplicateVariable);
                }
            }
            staged.insert(index, (domain_id.to_vec(), item_id.to_vec()));
        }
        if staged.is_empty() {
            return Ok(());
        }
        let mut final_names = BTreeMap::new();
        for (index, variable) in self.variables.iter().enumerate() {
            let (domain, item) = staged
                .get(&index)
                .map_or((&variable.domain, &variable.item), |(domain, item)| {
                    (domain, item)
                });
            *final_names
                .entry((domain.as_slice(), item.as_slice()))
                .or_insert(0usize) += 1;
        }
        for (&index, (domain, item)) in &staged {
            let variable = &self.variables[index];
            if variable.domain == *domain && variable.item == *item {
                continue;
            }
            let domain = domain.as_slice();
            let item = item.as_slice();
            let exact = final_names.get(&(domain, item)).copied().unwrap_or(0);
            let has_ancestor = item
                .iter()
                .enumerate()
                .any(|(i, byte)| *byte == b'$' && final_names.contains_key(&(domain, &item[..i])));
            let mut child_prefix = item.to_vec();
            child_prefix.push(b'$');
            let has_descendant = final_names
                .range((domain, child_prefix.as_slice())..)
                .next()
                .is_some_and(|((other_domain, other_item), _)| {
                    *other_domain == domain && other_item.starts_with(&child_prefix)
                });
            if exact > 1 || has_ancestor || has_descendant {
                return Err(FixedModelError::DuplicateVariable);
            }
        }
        let registry = if retarget_sets {
            let references: Vec<_> = staged
                .iter()
                .map(|(index, (domain, item))| {
                    let variable = &self.variables[*index];
                    let source = super::object_reference(ObjectName::DomainSpecific {
                        domain_id: &variable.domain,
                        item_id: &variable.item,
                    })
                    .ok_or(FixedModelError::InvalidIdentifier)?;
                    let destination = super::object_reference(ObjectName::DomainSpecific {
                        domain_id: domain,
                        item_id: item,
                    })
                    .ok_or(FixedModelError::InvalidIdentifier)?;
                    Ok((source, destination))
                })
                .collect::<Result<Vec<_>, FixedModelError>>()?;
            let registry = self
                .data_sets
                .retargeted_members(&references)
                .map_err(FixedModelError::DataSet)?;
            self.admit_data_set_reconfiguration(&registry)?;
            Some(registry)
        } else {
            None
        };
        for (index, (domain, item)) in staged {
            self.variables[index].domain = domain;
            self.variables[index].item = item;
        }
        if let Some(registry) = registry {
            self.data_sets = registry;
        }
        Ok(())
    }

    /// Remove unbound ordinary declarations as one engineering transaction.
    ///
    /// Every target is admitted before mutation. Configured data sets across all
    /// associations, retained report/log bindings and journal tags prevent deletion.
    /// Surviving declaration policies keep their relative order; internal control,
    /// setting and log indexes are remapped together. Callers must synchronize access
    /// and invalidate any external declaration indexes or cached metadata.
    /// This does not delete service controls or rewrite their dependencies.
    /// # Errors
    /// Unknown/duplicate names, service-owned declarations, bound targets or quota.
    pub fn remove_variables(&mut self, names: &[ObjectName<'_>]) -> Result<(), FixedModelError> {
        self.remove_variables_inner(names, false)
    }

    /// Remove declarations and prune their dependent members from every registry scope.
    /// Prunes exact members and whole flattened aggregate members containing a removed
    /// field, regardless of selection. Set identity, owner and surviving selections/order
    /// remain; an empty set is retained and its member quota reclaimed. No events fire.
    /// Retained reports/logs/journals and control/setting bindings still reject deletion.
    /// No application callbacks or external references are rewritten. Synchronize access
    /// and invalidate cached declaration indexes and data-set metadata before resuming.
    /// # Errors
    /// Unknown/duplicate/service-owned targets, retained service bindings or batch quota.
    /// Every target and affected set is admitted before names, policies or sets change.
    pub fn remove_variables_with_data_sets(
        &mut self,
        names: &[ObjectName<'_>],
    ) -> Result<(), FixedModelError> {
        self.remove_variables_inner(names, true)
    }

    fn remove_variables_inner(
        &mut self,
        names: &[ObjectName<'_>],
        prune_sets: bool,
    ) -> Result<(), FixedModelError> {
        if names.len() > self.max_variables {
            return Err(FixedModelError::ResourceLimit("removal batch"));
        }
        let mut removed = BTreeSet::new();
        for name in names {
            let index = self
                .position(*name)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if !removed.insert(index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            if !ordinary(&self.variables[index].item) {
                return Err(FixedModelError::AccessDenied);
            }
            if self.declaration_bound_including_sets(index, !prune_sets) {
                return Err(FixedModelError::InvalidComponentSchema);
            }
        }
        if removed.is_empty() {
            return Ok(());
        }
        let registry = if prune_sets {
            let mut affected_members = BTreeSet::new();
            for &index in &removed {
                let variable = &self.variables[index];
                let domain = variable.domain.as_slice();
                let item = variable.item.as_slice();
                affected_members.insert((domain, item));
                // A member can name either the declaration or a flattened parent.
                for (offset, _) in item.iter().enumerate().filter(|(_, byte)| **byte == b'$') {
                    affected_members.insert((domain, &item[..offset]));
                }
            }
            let registry = self.data_sets.pruned_members(|reference| {
                let Ok(ObjectName::DomainSpecific { domain_id, item_id }) =
                    object_name_from_reference(reference)
                else {
                    return false;
                };
                affected_members.contains(&(domain_id, item_id))
            });
            self.admit_data_set_reconfiguration(&registry)?;
            Some(registry)
        } else {
            None
        };
        self.remove_declaration_indexes(removed.into_iter().collect());
        if let Some(registry) = registry {
            self.data_sets = registry;
        }
        Ok(())
    }

    // Call only after admitting every target and detaching owning service bindings.
    // All declaration columns and surviving cached service indexes move together.
    pub(super) fn remove_declaration_indexes(&mut self, mut removed: Vec<usize>) {
        fn compact<T>(column: &mut Vec<T>, mapping: &[usize]) {
            debug_assert_eq!(column.len(), mapping.len());
            let mut keep = mapping.iter();
            column.retain(|_| keep.next().copied() != Some(usize::MAX));
        }

        removed.sort_unstable();
        let mut removed = removed.into_iter().peekable();
        let mut next = 0;
        let mapping: Vec<_> = (0..self.variables.len())
            .map(|index| {
                if removed.next_if_eq(&index).is_some() {
                    usize::MAX
                } else {
                    let mapped = next;
                    next += 1;
                    mapped
                }
            })
            .collect();
        // Service-owned indexes cannot be removed; all remapping is infallible after
        // preflight. Apply one stable compaction to every parallel column.
        compact(&mut self.variables, &mapping);
        compact(&mut self.variable_types, &mapping);
        compact(&mut self.component_schemas, &mapping);
        compact(&mut self.substitutions, &mapping);
        compact(&mut self.deadbands, &mapping);
        compact(&mut self.trigger_policies, &mapping);
        compact(&mut self.enum_rules, &mapping);
        compact(&mut self.remote_writable, &mapping);
        for control in &mut self.controls {
            control.remap_variables(&mapping);
        }
        for setting in &mut self.settings {
            setting.remap_variables(&mapping);
        }
        for log in &mut self.logs {
            for field in &mut log.fields {
                *field = mapping[*field];
            }
        }
    }

    // Both registry transformations preserve keys and deterministic definition order.
    // A retained observer's set identity cannot be mutated even when its snapshot
    // differs from the current registry after trusted registry replacement.
    fn admit_data_set_reconfiguration(
        &self,
        staged: &crate::data_set::DataSetRegistry,
    ) -> Result<(), FixedModelError> {
        for previous in self.data_sets.definitions() {
            if self.data_set_has_observer(previous.scope, &previous.reference)
                && staged.scoped_definition(previous.scope, &previous.reference) != Some(previous)
            {
                return Err(FixedModelError::InvalidComponentSchema);
            }
        }
        Ok(())
    }
    pub(super) fn declaration_bound(&self, index: usize) -> bool {
        self.declaration_bound_including_sets(index, true)
    }
    fn declaration_bound_including_sets(&self, index: usize, include_sets: bool) -> bool {
        self.declaration_binding_matches_including_sets(&self.variables[index], true, include_sets)
            || self
                .controls
                .iter()
                .any(|control| control.binds_variable(index))
            || self
                .settings
                .iter()
                .any(|setting| setting.binds_variable(index))
            || self.logs.iter().any(|log| log.fields.contains(&index))
    }
    pub(super) fn aggregate_append_bound(&self, variable: &FixedVariable) -> bool {
        self.declaration_binding_matches(variable, false)
    }
    pub(super) fn declaration_binding_matches(
        &self,
        variable: &FixedVariable,
        include_direct: bool,
    ) -> bool {
        self.declaration_binding_matches_including_sets(variable, include_direct, true)
    }
    fn declaration_binding_matches_including_sets(
        &self,
        variable: &FixedVariable,
        include_direct: bool,
        include_sets: bool,
    ) -> bool {
        self.declaration_binding_matches_registry(
            variable,
            include_direct,
            include_sets.then_some(&self.data_sets).into_iter(),
        )
    }

    pub(super) fn rebind_metadata_observed(
        &self,
        variable: &FixedVariable,
        staged: &crate::data_set::DataSetRegistry,
    ) -> bool {
        let replacement = (!core::ptr::eq(staged, &raw const self.data_sets)).then_some(staged);
        self.declaration_binding_matches_registry(
            variable,
            true,
            core::iter::once(&self.data_sets).chain(replacement),
        )
    }

    fn declaration_binding_matches_registry<'a>(
        &self,
        variable: &FixedVariable,
        include_direct: bool,
        mut registries: impl Iterator<Item = &'a crate::data_set::DataSetRegistry>,
    ) -> bool {
        let contributes = |reference: &str| {
            let Ok(ObjectName::DomainSpecific { domain_id, item_id }) =
                object_name_from_reference(reference)
            else {
                return false;
            };
            if domain_id != variable.domain {
                return false;
            }
            (include_direct && item_id == variable.item)
                || (variable
                    .item
                    .strip_prefix(item_id)
                    .is_some_and(|suffix| suffix.first() == Some(&b'$'))
                    && (include_direct
                        || self
                            .aggregate_type(ObjectName::DomainSpecific { domain_id, item_id })
                            .is_some()))
        };
        registries.any(|sets| {
            sets.definitions()
                .any(|set| set.members.iter().any(|member| contributes(member)))
        }) || self.reports.iter().any(|report| {
            report
                .bound_data_set()
                .members
                .iter()
                .any(|member| contributes(member))
        }) || self.logs.iter().any(|log| {
            log.set
                .as_ref()
                .is_some_and(|set| set.members.iter().any(|member| contributes(member)))
        }) || self
            .journals
            .iter()
            .any(|journal| contributes(&journal.variable))
    }
}
pub(super) fn ordinary(item: &[u8]) -> bool {
    matches!(
        item.split(|b| *b == b'$').nth(1),
        Some(b"ST" | b"MX" | b"CF" | b"DC" | b"SP" | b"SV" | b"EX" | b"SR" | b"OR" | b"BL")
    ) && !item.split(|b| *b == b'$').any(|part| part == b"SGCB")
}
