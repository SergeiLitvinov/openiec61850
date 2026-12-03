//! Stable retained-definition generations and scoped automatic model projections.
use super::{CallerNamedList, CallerNamedListError, CallerNamedListRegistry, ObjectName};
use crate::{
    journal::CallerJournalStore,
    server::{
        CallerMmsJournalRecord, CallerMmsLogControl, CallerMmsLogSampleError, CallerMmsLogSnapshot,
        CallerMmsModel, CallerMmsReadLimits, CallerMmsSnapshotMember, CallerMmsWriteBuffer,
    },
};
/// Local identity of one retained definition, not a wire ConfRev or authorization capability.
/// Use a unique nonzero namespace for fresh/reinitialized slot storage; preserve it on reattach.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerNamedListIdentity {
    /// Caller-selected registry namespace/epoch; never reused for fresh slot storage.
    pub namespace: u64,
    /// Original physical slot position; preserve ordering across reattachment.
    pub slot: usize,
    /// Nonwrapping definition generation, preserved while a slot is empty.
    pub generation: u64,
}
/// Failure before accepting a retained definition as publication engineering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerNamedListBindingError {
    /// Original lookup/codec/visibility failure.
    Registry(CallerNamedListError),
    /// Namespace is absent, zero, or a live registry is already bound to another namespace.
    Namespace,
    /// Wrong namespace, removed/reused slot, or a different retained definition generation.
    Stale,
    /// The original definition does not match the control's exact mapped DatSet reference.
    Reference,
    /// Original control member bound differs from the retained definition.
    Members {
        /// Original retained definition size.
        expected: usize,
        /// Configured control size.
        actual: usize,
    },
    /// LCB LogRef does not identify the supplied original domain journal.
    Journal,
    /// Legacy quiescent snapshot gate requires an empty window; qualified capture is separate.
    PendingChanges,
    /// Caller projection member workspace is too short.
    Workspace {
        /// Complete original member count.
        required: usize,
    },
}
impl core::fmt::Display for CallerNamedListBindingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Registry(error) => error.fmt(f),
            Self::Namespace => f.write_str("named-list namespace is absent or incompatible"),
            Self::Stale => f.write_str("stale named-list definition identity"),
            Self::Reference => f.write_str("control DatSet does not match retained definition"),
            Self::Members { expected, actual } => write!(
                f,
                "control has {actual} members; retained definition has {expected}"
            ),
            Self::Journal => f.write_str("control LogRef does not match original journal"),
            Self::PendingChanges => {
                f.write_str("named snapshot requires a quiescent original change window")
            }
            Self::Workspace { required } => {
                write!(f, "named-list projection requires {required} members")
            }
        }
    }
}
impl core::error::Error for CallerNamedListBindingError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Registry(error) => Some(error),
            _ => None,
        }
    }
}
impl From<CallerNamedListError> for CallerNamedListBindingError {
    fn from(error: CallerNamedListError) -> Self {
        Self::Registry(error)
    }
}
/// Exact retained definition borrowed from a version-checked original registry.
/// The immutable borrow prevents deletion/redefinition while derived projections remain live.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsBoundDataSet<'registry> {
    pub(super) identity: CallerNamedListIdentity,
    pub(super) list: CallerNamedList<'registry>,
}
impl CallerNamedListRegistry<'_, '_> {
    /// Atomically install a model-projected definition and return its new local identity.
    /// Requires an already enabled namespace. The original complete projection/storage preflight
    /// runs before commit; no fallible lookup follows the mutation. Owner/deletion policy is
    /// explicit, and this local operation installs no remote authorization or engineering lease.
    /// # Errors
    /// Missing namespace, original model projection, ownership, duplicate, quota or storage failure.
    /// All failures preserve definitions, generations and namespace.
    pub fn define_projected_bound_identity(
        &mut self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        definition: crate::variable_access::BorrowedNamedVariableList<'_>,
        owner: Option<u64>,
        deletable: bool,
        limits: CallerMmsReadLimits,
    ) -> Result<CallerNamedListIdentity, CallerNamedListBindingError> {
        let namespace = self
            .namespace
            .ok_or(CallerNamedListBindingError::Namespace)?;
        let slot = self.define_projected_bound(model, definition, owner, deletable, limits)?;
        Ok(CallerNamedListIdentity {
            namespace,
            slot,
            generation: self.slots[slot].generation,
        })
    }
    /// Enable local identities with a nonzero caller namespace. Idempotent for the same namespace;
    /// a different namespace requires quiescent detachment/reinitialization. No definition changes.
    /// This is not authentication, standard ConfRev, or automatic global epoch allocation.
    /// # Errors
    /// Zero or a different already installed namespace; state is preserved.
    pub fn enable_bindings(&mut self, namespace: u64) -> Result<(), CallerNamedListBindingError> {
        if namespace == 0 || self.namespace.is_some_and(|old| old != namespace) {
            return Err(CallerNamedListBindingError::Namespace);
        }
        self.namespace = Some(namespace);
        Ok(())
    }
    /// Installed local identity namespace; reattachment must explicitly restore the same value.
    pub const fn binding_namespace(&self) -> Option<u64> {
        self.namespace
    }
    /// Capture the exact visible retained definition's nonwrapping local identity.
    /// # Errors
    /// Missing namespace, invisible/missing definition or retained metadata failure.
    pub fn identity(
        &self,
        name: ObjectName<'_>,
        association: u64,
    ) -> Result<CallerNamedListIdentity, CallerNamedListBindingError> {
        let namespace = self
            .namespace
            .ok_or(CallerNamedListBindingError::Namespace)?;
        let slot = self
            .locate(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        Ok(CallerNamedListIdentity {
            namespace,
            slot,
            generation: self.slots[slot].generation,
        })
    }
    /// Resolve the original identity and association visibility before creating any projection.
    /// Deleting/recreating the same name (even identical bytes) never revives an old identity.
    /// Definition generations survive clearing/detachment; exhausted empty slots are not reused.
    /// # Errors
    /// Absent/wrong namespace, inactive/reused generation, visibility or retained metadata failure.
    pub fn bind(
        &self,
        identity: CallerNamedListIdentity,
        association: u64,
    ) -> Result<CallerMmsBoundDataSet<'_>, CallerNamedListBindingError> {
        let namespace = self
            .namespace
            .ok_or(CallerNamedListBindingError::Namespace)?;
        if identity.namespace != namespace {
            return Err(CallerNamedListBindingError::Stale);
        }
        let slot = self
            .slots
            .get(identity.slot)
            .ok_or(CallerNamedListBindingError::Stale)?;
        if slot.length == 0 || slot.generation != identity.generation {
            return Err(CallerNamedListBindingError::Stale);
        }
        let list = self
            .definition_at(identity.slot)?
            .ok_or(CallerNamedListBindingError::Stale)?;
        if list.owner.is_some_and(|owner| owner != association) {
            return Err(CallerNamedListError::NotFound.into());
        }
        Ok(CallerMmsBoundDataSet { identity, list })
    }

    /// Resolve the current visible definition of an exact installed MMS DatSet reference.
    /// Use `bind` with a retained identity when a particular generation is required.
    /// # Errors
    /// Empty reference parts, absent namespace or invisible/missing definition.
    pub fn bind_mapped_reference(
        &self,
        reference: &str,
        association: u64,
    ) -> Result<CallerMmsBoundDataSet<'_>, CallerNamedListBindingError> {
        let nonempty = |value: &[u8]| {
            if value.is_empty() {
                Err(CallerNamedListBindingError::Reference)
            } else {
                Ok(())
            }
        };
        let name = if let Some(item) = reference.strip_prefix('@') {
            nonempty(item.as_bytes())?;
            ObjectName::AssociationSpecific(item.as_bytes())
        } else if let Some((domain, item)) = reference.split_once('/') {
            nonempty(domain.as_bytes())?;
            nonempty(item.as_bytes())?;
            ObjectName::DomainSpecific {
                domain_id: domain.as_bytes(),
                item_id: item.as_bytes(),
            }
        } else {
            nonempty(reference.as_bytes())?;
            ObjectName::VmdSpecific(reference.as_bytes())
        };
        self.bind(self.identity(name, association)?, association)
    }
}
impl<'registry> CallerMmsBoundDataSet<'registry> {
    /// Validate an exact MMS-mapped control DatSet and member bound, without observing time.
    /// Domain form is `domain/item`, AA form `@item`, VMD form `item`. No dot/dollar conversion,
    /// scope fallback, IED-prefix inference or ConfRev inference occurs here. Convert human IEC
    /// references through the existing data-reference mapper before supplying wire metadata.
    /// # Errors
    /// Different scope/name or member count. Retained participants are unchanged.
    pub fn validate_mapped_reference(
        &self,
        reference: &str,
        members: usize,
    ) -> Result<(), CallerNamedListBindingError> {
        let expected = self.list.definition.variables.len();
        if expected != members {
            return Err(CallerNamedListBindingError::Members {
                expected,
                actual: members,
            });
        }
        let matched = match self.list.definition.name {
            ObjectName::DomainSpecific { domain_id, item_id } => {
                reference.split_once('/').is_some_and(|(domain, item)| {
                    domain.as_bytes() == domain_id && item.as_bytes() == item_id
                })
            }
            ObjectName::AssociationSpecific(item) => reference
                .strip_prefix('@')
                .is_some_and(|name| name.as_bytes() == item),
            ObjectName::VmdSpecific(item) => {
                !reference.starts_with('@')
                    && !reference.contains('/')
                    && reference.as_bytes() == item
            }
        };
        if !matched {
            return Err(CallerNamedListBindingError::Reference);
        }
        Ok(())
    }
    /// Validate current LCB DatSet/member bound and its exact original domain journal.
    /// # Errors
    /// Definition scope/name/size or original LogRef mismatch; no time/history changes.
    pub fn validate_lcb(
        &self,
        binding: crate::server::CallerMmsLcbBinding<'_>,
        control: &CallerMmsLogControl,
        journal: &CallerJournalStore<'_, '_, '_>,
    ) -> Result<(), CallerNamedListBindingError> {
        self.validate_mapped_reference(binding.data_set, control.members())?;
        let Some((domain, item)) = binding.log_reference.split_once('/') else {
            return Err(CallerNamedListBindingError::Journal);
        };
        if journal.name()
            != (ObjectName::DomainSpecific {
                domain_id: domain.as_bytes(),
                item_id: item.as_bytes(),
            })
        {
            return Err(CallerNamedListBindingError::Journal);
        }
        Ok(())
    }
    /// Validate the original RCB's mapped DatSet, fixed member bound and quiescent change window.
    /// This legacy quiescent gate refuses every pending window. Qualified frozen windows use
    /// validate_rcb_provenance instead; legacy windows cannot be retroactively relabelled.
    /// # Errors
    /// Different definition scope/name/size or retained unversioned changes. No owner/time changes.
    pub fn validate_rcb(
        &self,
        binding: crate::server::CallerMmsRcbBinding<'_>,
        runtime: &crate::server::CallerMmsReportRuntime<'_, '_, '_>,
    ) -> Result<(), CallerNamedListBindingError> {
        self.validate_mapped_reference(binding.data_set, runtime.changes().member_count())?;
        if runtime.changes().pending_count() != 0 {
            return Err(CallerNamedListBindingError::PendingChanges);
        }
        Ok(())
    }
    /// Original validated local definition identity.
    ///
    /// See validate_rcb_provenance for a versioned frozen-window validation gate.
    pub const fn identity(&self) -> CallerNamedListIdentity {
        self.identity
    }
    /// Validate this current retained definition, exact versioned model and explicit RCB revision
    /// against a frozen window. Empty windows need no old proof; pending legacy/different-source
    /// windows refuse without being relabelled. The immutable registry borrow pins the definition.
    /// This gate performs no clock observation, allocation, implicit discard or remote authority.
    /// # Errors
    /// Missing model version, mapped DatSet/member mismatch or absent/stale window provenance.
    pub fn validate_rcb_provenance(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        binding: crate::server::CallerMmsRcbBinding<'_>,
        runtime: &crate::server::CallerMmsReportRuntime<'_, '_, '_>,
    ) -> Result<
        crate::server::CallerMmsReportProvenance,
        crate::server::CallerMmsReportProvenanceError,
    > {
        use crate::server::{CallerMmsReportProvenance, CallerMmsReportProvenanceError as Error};
        self.validate_mapped_reference(binding.data_set, runtime.changes().member_count())
            .map_err(Error::Dataset)?;
        let expected = CallerMmsReportProvenance::new(
            model.version().ok_or(Error::ModelVersion)?,
            self.identity,
            binding.configuration_revision,
        );
        if runtime.changes().pending_count() != 0
            && runtime.changes().provenance() != Some(expected)
        {
            return Err(Error::Window);
        }
        Ok(expected)
    }
    /// Original scoped name, ordered members, selections and visibility metadata.
    pub const fn list(&self) -> CallerNamedList<'registry> {
        self.list
    }
    /// Fill ordered positions directly from the original copied definition, including exact
    /// AlternateAccess. No caller member-to-model mapping is guessed. References remain None;
    /// report engineering may supply copied data-reference labels independently.
    /// # Errors
    /// Short workspace, preserved completely. Success preserves its unused tail.
    pub fn snapshot_members_into(
        &self,
        output: &mut [CallerMmsSnapshotMember<'registry>],
    ) -> Result<usize, CallerNamedListBindingError> {
        let count = self.list.definition.variables.len();
        if output.len() < count {
            return Err(CallerNamedListBindingError::Workspace { required: count });
        }
        for (index, variable) in self.list.definition.variables.iter().enumerate() {
            output[index] = CallerMmsSnapshotMember {
                index,
                variable,
                reference: None,
            };
        }
        Ok(count)
    }
    /// Poll the original LCB using this exact retained definition's order/selections and existing
    /// model/journal engines. This local method does not authorize remote access or infer log
    /// references. Bind the cached identity again after releasing registry views between polls.
    /// # Errors
    /// Projection workspace or original snapshot/clock/metadata/history refusal; retained owners
    /// are preserved. Caller member/value scratch may change.
    pub fn poll_log_snapshot(
        &self,
        now: u64,
        control: &mut CallerMmsLogControl,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        journal: &mut CallerJournalStore<'_, '_, '_>,
        snapshot: CallerMmsNamedLogSnapshot<'_, 'registry, '_, '_>,
    ) -> Result<bool, CallerMmsNamedLogSampleError> {
        let CallerMmsNamedLogSnapshot {
            members,
            projection,
            values,
            record,
        } = snapshot;
        let count = self
            .snapshot_members_into(members)
            .map_err(CallerMmsNamedLogSampleError::Binding)?;
        control
            .poll_snapshot(
                now,
                model,
                journal,
                CallerMmsLogSnapshot {
                    members: &members[..count],
                    projection,
                    values,
                    record,
                },
            )
            .map_err(CallerMmsNamedLogSampleError::Sample)
    }
}
/// Caller scratch and per-attempt metadata; member mappings come from the retained definition.
pub struct CallerMmsNamedLogSnapshot<'work, 'registry, 'value, 'record> {
    /// One slot per original definition member. Views cannot outlive the immutable registry borrow.
    pub members: &'work mut [CallerMmsSnapshotMember<'registry>],
    /// Existing model projection budgets.
    pub projection: CallerMmsReadLimits,
    /// Existing encoded value staging slots.
    pub values: &'work mut [CallerMmsWriteBuffer<'value>],
    /// Original journal EntryID/time/key and ordered labels.
    pub record: CallerMmsJournalRecord<'record>,
}
/// Definition binding or existing original periodic snapshot failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsNamedLogSampleError {
    /// Original definition identity/workspace refusal.
    Binding(CallerNamedListBindingError),
    /// Existing LCB/model/journal refusal.
    Sample(CallerMmsLogSampleError),
}
impl core::fmt::Display for CallerMmsNamedLogSampleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Binding(error) => error.fmt(f),
            Self::Sample(error) => error.fmt(f),
        }
    }
}
impl core::error::Error for CallerMmsNamedLogSampleError {}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exhausted_empty_definition_slots_are_retired_without_generation_wrap() {
        let mut bytes = [[0; 128]; 2];
        let mut slots = bytes
            .each_mut()
            .map(|b| super::super::CallerNamedListSlot::new(b));
        slots[0].generation = u64::MAX;
        let mut registry = CallerNamedListRegistry::attach(
            &mut slots,
            super::super::CallerNamedListLimits::default(),
        )
        .unwrap();
        registry.enable_bindings(8).unwrap();
        let name = ObjectName::VmdSpecific(b"set");
        let members = [ObjectName::VmdSpecific(b"a")];
        let definition = crate::variable_access::BorrowedNamedVariableList {
            name,
            variables: crate::variable_access::BorrowedVariables::from_names(&members),
        };
        assert_eq!(registry.define(definition, None, true).unwrap(), 1);
        let identity = registry.identity(name, 0).unwrap();
        registry.remove(name, 0).unwrap();
        registry.slots[1].generation = u64::MAX;
        assert!(matches!(
            registry.define(definition, None, true),
            Err(CallerNamedListError::Storage { .. })
        ));
        assert!(matches!(
            registry.bind(identity, 0),
            Err(CallerNamedListBindingError::Stale)
        ));
        assert!(
            registry
                .slots
                .iter()
                .all(|slot| slot.generation == u64::MAX && slot.length == 0)
        );
    }
}
