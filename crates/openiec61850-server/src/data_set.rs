//! Bounded static and association-specific dynamic data-set registry.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 CSV, Edition 2.1, and IEC
//! 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::ops::Bound::{Excluded, Included, Unbounded};

use openiec61850_mms::data::{Data, DataError, decode_data};

use crate::report_control::{AssociationId, RcbError, ReportControlBlock};
use openiec61850_mms::variable_access::{AlternateAccess, VariableAccessError};
mod member;
pub use member::DataSetMember;

/// Data-set lifetime and visibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataSetScope {
    /// Statically configured, visible to every association.
    Static,
    /// Dynamically defined and visible only to its association.
    AssociationSpecific(AssociationId),
}

/// One resolved server data set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataSet {
    /// MMS/IEC object reference.
    pub reference: String,
    /// Ordered member object references.
    pub members: Vec<String>,
    /// Lifetime and visibility.
    pub scope: DataSetScope,
    selections: Vec<Option<member::OwnedAccess>>,
}

impl DataSet {
    /// Iterates over ordered base references and their preserved selections.
    pub fn members_with_access(&self) -> impl Iterator<Item = (&str, Option<AlternateAccess<'_>>)> {
        self.members
            .iter()
            .zip(&self.selections)
            .map(|(name, access)| {
                (
                    name.as_str(),
                    access.as_ref().map(member::OwnedAccess::borrowed),
                )
            })
    }
}

/// Registry resource limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataSetLimits {
    /// Maximum statically configured data sets.
    pub max_static_data_sets: usize,
    /// Maximum dynamic data sets owned by one association.
    pub max_dynamic_per_association: usize,
    /// Maximum members in one data set.
    pub max_members_per_data_set: usize,
    /// Maximum members across the entire registry.
    pub max_total_members: usize,
    /// Maximum data-set or member reference length.
    pub max_reference_length: usize,
}

impl Default for DataSetLimits {
    fn default() -> Self {
        Self {
            max_static_data_sets: 4096,
            max_dynamic_per_association: 128,
            max_members_per_data_set: 4096,
            max_total_members: 65_536,
            max_reference_length: 1024,
        }
    }
}

/// Data-set registry or RCB binding failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataSetError {
    /// Registry limits are zero or inconsistent.
    InvalidLimits,
    /// A reference is empty, too long, or duplicated within a data set.
    InvalidReference,
    /// Invalid or over-limit MMS AlternateAccess selection.
    AlternateAccess(VariableAccessError),
    /// The reporting engine cannot execute per-member selections yet.
    UnsupportedReportSelection,
    /// A data set with this key already exists.
    AlreadyExists(String),
    /// No visible data set has this reference.
    NotFound(String),
    /// A configured resource limit was reached.
    ResourceLimit {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
    /// MMS Data decoding failed while writing `DatSet`.
    Data(DataError),
    /// Report Control Block rejected rebinding.
    ReportControl(RcbError),
}

impl fmt::Display for DataSetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid data-set registry limits"),
            Self::InvalidReference => formatter.write_str("invalid data-set reference"),
            Self::AlternateAccess(error) => error.fmt(formatter),
            Self::UnsupportedReportSelection => {
                formatter.write_str("report data-set selections are unsupported")
            }
            Self::AlreadyExists(reference) => write!(formatter, "data set {reference} exists"),
            Self::NotFound(reference) => write!(formatter, "data set {reference} not found"),
            Self::ResourceLimit { resource, limit } => {
                write!(formatter, "data-set {resource} exceeds limit {limit}")
            }
            Self::Data(error) => error.fmt(formatter),
            Self::ReportControl(error) => error.fmt(formatter),
        }
    }
}

impl Error for DataSetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AlternateAccess(error) => Some(error),
            Self::Data(error) => Some(error),
            Self::ReportControl(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DataError> for DataSetError {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

impl From<RcbError> for DataSetError {
    fn from(error: RcbError) -> Self {
        Self::ReportControl(error)
    }
}

/// Deterministic registry of static and association-specific dynamic data sets.
#[derive(Clone, Debug)]
pub struct DataSetRegistry {
    limits: DataSetLimits,
    static_data_sets: BTreeMap<String, DataSet>,
    dynamic_data_sets: BTreeMap<(AssociationId, String), DataSet>,
    total_members: usize,
}

impl DataSetRegistry {
    /// Creates an empty registry.
    ///
    /// # Errors
    ///
    /// Returns [`DataSetError::InvalidLimits`] when any limit is zero.
    pub fn new(limits: DataSetLimits) -> Result<Self, DataSetError> {
        if limits.max_static_data_sets == 0
            || limits.max_dynamic_per_association == 0
            || limits.max_members_per_data_set == 0
            || limits.max_total_members == 0
            || limits.max_reference_length == 0
        {
            return Err(DataSetError::InvalidLimits);
        }
        Ok(Self {
            limits,
            static_data_sets: BTreeMap::new(),
            dynamic_data_sets: BTreeMap::new(),
            total_members: 0,
        })
    }

    /// Defines a statically configured data set.
    ///
    /// # Errors
    ///
    /// Returns [`DataSetError`] for invalid/duplicate references or exhausted limits.
    pub fn define_static(
        &mut self,
        reference: String,
        members: Vec<String>,
    ) -> Result<(), DataSetError> {
        self.define_static_with_access(
            reference,
            members
                .into_iter()
                .map(|reference| DataSetMember {
                    reference,
                    access: None,
                })
                .collect(),
        )
    }

    /// Defines a static set preserving each validated member selection.
    ///
    /// # Errors
    ///
    /// Returns invalid/duplicate references or exhausted registry limits atomically.
    pub fn define_static_with_access(
        &mut self,
        reference: String,
        members: Vec<DataSetMember>,
    ) -> Result<(), DataSetError> {
        if reference.starts_with("$AA/") {
            return Err(DataSetError::InvalidReference);
        }
        if self.static_data_sets.contains_key(&reference) {
            return Err(DataSetError::AlreadyExists(reference));
        }
        if self.static_data_sets.len() >= self.limits.max_static_data_sets {
            return Err(DataSetError::ResourceLimit {
                resource: "static count",
                limit: self.limits.max_static_data_sets,
            });
        }
        self.validate_definition(&reference, &members)?;
        self.add_members(members.len())?;
        let (members, selections) = members
            .into_iter()
            .map(|member| (member.reference, member.access))
            .unzip();
        self.static_data_sets.insert(
            reference.clone(),
            DataSet {
                reference,
                members,
                selections,
                scope: DataSetScope::Static,
            },
        );
        Ok(())
    }

    /// Defines an association-specific dynamic data set.
    ///
    /// # Errors
    ///
    /// Returns [`DataSetError`] for invalid/duplicate references or exhausted limits.
    pub fn define_dynamic(
        &mut self,
        owner: AssociationId,
        reference: String,
        members: Vec<String>,
    ) -> Result<(), DataSetError> {
        self.define_dynamic_with_access(
            owner,
            reference,
            members
                .into_iter()
                .map(|reference| DataSetMember {
                    reference,
                    access: None,
                })
                .collect(),
        )
    }

    /// Defines a dynamic set preserving each validated member selection.
    ///
    /// Distinct selections of one base reference are permitted; exact duplicates
    /// are rejected. Ownership and quotas match `define_dynamic`.
    ///
    /// # Errors
    ///
    /// Returns invalid/duplicate references or exhausted registry limits atomically.
    pub fn define_dynamic_with_access(
        &mut self,
        owner: AssociationId,
        reference: String,
        members: Vec<DataSetMember>,
    ) -> Result<(), DataSetError> {
        let key = (owner, reference.clone());
        if self.dynamic_data_sets.contains_key(&key) {
            return Err(DataSetError::AlreadyExists(reference));
        }
        let dynamic_count = self.owned_dynamic(owner).count();
        if dynamic_count >= self.limits.max_dynamic_per_association {
            return Err(DataSetError::ResourceLimit {
                resource: "dynamic association count",
                limit: self.limits.max_dynamic_per_association,
            });
        }
        self.validate_definition(&reference, &members)?;
        self.add_members(members.len())?;
        let (members, selections) = members
            .into_iter()
            .map(|member| (member.reference, member.access))
            .unzip();
        self.dynamic_data_sets.insert(
            key,
            DataSet {
                reference,
                members,
                selections,
                scope: DataSetScope::AssociationSpecific(owner),
            },
        );
        Ok(())
    }

    /// Resolves the owner's dynamic definition first, then a static definition.
    /// Explicit association-specific MMS names never fall back to static storage.
    #[must_use]
    pub fn resolve(&self, owner: AssociationId, reference: &str) -> Option<&DataSet> {
        self.dynamic_data_sets
            .get(&(owner, reference.to_owned()))
            .or_else(|| {
                if reference.starts_with("$AA/") {
                    None
                } else {
                    self.static_data_sets.get(reference)
                }
            })
    }

    /// Iterates over static and owner-visible dynamic data sets in deterministic key order.
    ///
    /// Association-specific sets owned by other peers are never exposed.
    pub fn visible(&self, owner: AssociationId) -> impl Iterator<Item = &DataSet> {
        self.static_data_sets
            .values()
            .chain(self.owned_dynamic(owner))
    }

    /// Seek to the selected scope and strictly past an optional item marker.
    pub(crate) fn visible_with_prefix<'a>(
        &'a self,
        owner: AssociationId,
        prefix: &str,
        after: Option<&str>,
    ) -> impl Iterator<Item = &'a DataSet> {
        let lower = after.map_or_else(
            || Included(String::from(prefix)),
            |marker| Excluded(String::from(prefix) + marker),
        );
        let mut static_sets = self
            .static_data_sets
            .range((lower.clone(), Unbounded))
            .take_while(move |(reference, _)| reference.starts_with(prefix))
            .map(|(_, set)| set)
            .peekable();
        let mut dynamic_sets = self
            .dynamic_data_sets
            .range((lower.map(|key| (owner, key)), Unbounded))
            .take_while(move |((association, reference), _)| {
                *association == owner && reference.starts_with(prefix)
            })
            .map(|(_, set)| set)
            .peekable();
        core::iter::from_fn(move || {
            if prefix.is_empty() {
                return static_sets.next().or_else(|| dynamic_sets.next());
            }
            match (static_sets.peek(), dynamic_sets.peek()) {
                (Some(left), Some(right)) if left.reference <= right.reference => {
                    static_sets.next()
                }
                (_, Some(_)) => dynamic_sets.next(),
                _ => static_sets.next(),
            }
        })
    }

    pub(crate) fn owned_dynamic(&self, owner: AssociationId) -> impl Iterator<Item = &DataSet> {
        self.dynamic_data_sets
            .range((owner, String::new())..)
            .take_while(move |((association, _), _)| *association == owner)
            .map(|(_, data_set)| data_set)
    }

    pub(crate) fn has_dynamic(&self, owner: AssociationId, reference: &str) -> bool {
        self.dynamic_data_sets
            .contains_key(&(owner, reference.to_owned()))
    }

    /// Trusted engineering inspection includes every association without changing visibility.
    pub(crate) fn definitions(&self) -> impl Iterator<Item = &DataSet> {
        self.static_data_sets
            .values()
            .chain(self.dynamic_data_sets.values())
    }

    /// Returns owned references for every dynamic set belonging to one association.
    ///
    /// The bounded copy permits callers to delete selected entries without aliasing the registry.
    #[must_use]
    pub fn dynamic_references(&self, owner: AssociationId) -> Vec<String> {
        self.owned_dynamic(owner)
            .map(|data_set| data_set.reference.clone())
            .collect()
    }

    /// Deletes one dynamic data set owned by the association.
    ///
    /// # Errors
    ///
    /// Returns [`DataSetError::NotFound`] when it does not exist for this owner.
    pub fn delete_dynamic(
        &mut self,
        owner: AssociationId,
        reference: &str,
    ) -> Result<(), DataSetError> {
        let key = (owner, reference.to_owned());
        let removed = self
            .dynamic_data_sets
            .remove(&key)
            .ok_or_else(|| DataSetError::NotFound(reference.to_owned()))?;
        self.total_members = self
            .total_members
            .checked_sub(removed.members.len())
            .ok_or(DataSetError::InvalidLimits)?;
        Ok(())
    }

    /// Deletes every dynamic data set owned by a disconnected association.
    pub fn disconnect(&mut self, owner: AssociationId) {
        for reference in self.dynamic_references(owner) {
            if let Some(set) = self.dynamic_data_sets.remove(&(owner, reference)) {
                self.total_members = self.total_members.saturating_sub(set.members.len());
            }
        }
    }

    /// Resolves an encoded `DatSet` value and atomically rebinds a disabled owned RCB.
    ///
    /// # Errors
    ///
    /// Returns [`DataSetError`] for malformed MMS Data, invisible sets, or RCB access/state errors.
    pub fn bind_report_control(
        &self,
        owner: AssociationId,
        control: &mut ReportControlBlock,
        encoded_data_set: &[u8],
    ) -> Result<(), DataSetError> {
        let Data::VisibleString(reference) = decode_data(encoded_data_set)? else {
            return Err(DataSetError::InvalidReference);
        };
        let reference =
            core::str::from_utf8(reference).map_err(|_| DataSetError::InvalidReference)?;
        let data_set = self
            .resolve(owner, reference)
            .ok_or_else(|| DataSetError::NotFound(reference.to_owned()))?;
        if data_set.selections.iter().any(Option::is_some) {
            return Err(DataSetError::UnsupportedReportSelection);
        }
        control.bind_data_set(owner, data_set.reference.clone(), data_set.members.clone())?;
        Ok(())
    }

    /// Stage exact scoped definition deletion; lookup never falls back across scopes.
    pub(crate) fn removed_definitions(
        &self,
        names: &[(DataSetScope, &str)],
    ) -> Result<Self, DataSetError> {
        let mut staged = self.clone();
        for (index, (scope, reference)) in names.iter().enumerate() {
            if names[..index]
                .iter()
                .any(|previous| previous == &(*scope, *reference))
            {
                return Err(DataSetError::InvalidReference);
            }
            let removed = staged.take_definition(*scope, reference)?;
            staged.total_members = staged
                .total_members
                .checked_sub(removed.members.len())
                .ok_or(DataSetError::InvalidLimits)?;
        }
        Ok(staged)
    }

    fn take_definition(
        &mut self,
        scope: DataSetScope,
        reference: &str,
    ) -> Result<DataSet, DataSetError> {
        match scope {
            DataSetScope::Static => self.static_data_sets.remove(reference),
            DataSetScope::AssociationSpecific(owner) => self
                .dynamic_data_sets
                .remove(&(owner, reference.to_owned())),
        }
        .ok_or_else(|| DataSetError::NotFound(reference.to_owned()))
    }

    pub(crate) fn static_definition(&self, reference: &str) -> Option<&DataSet> {
        self.static_data_sets.get(reference)
    }

    pub(crate) fn scoped_definition(
        &self,
        scope: DataSetScope,
        reference: &str,
    ) -> Option<&DataSet> {
        match scope {
            DataSetScope::Static => self.static_definition(reference),
            DataSetScope::AssociationSpecific(owner) => {
                self.dynamic_data_sets.get(&(owner, reference.to_owned()))
            }
        }
    }

    /// Stage moves within each exact scope. Removing all source keys first permits swaps.
    pub(crate) fn renamed_definitions(
        &self,
        names: &[(DataSetScope, &str, &str)],
    ) -> Result<Self, DataSetError> {
        let mut staged = self.clone();
        let mut moved = Vec::with_capacity(names.len());
        for &(scope, source, destination) in names {
            if destination.is_empty() || destination.len() > self.limits.max_reference_length {
                return Err(DataSetError::InvalidReference);
            }
            let mut definition = staged.take_definition(scope, source)?;
            destination.clone_into(&mut definition.reference);
            moved.push(definition);
        }
        for definition in moved {
            let reference = definition.reference.clone();
            let replaced = match definition.scope {
                DataSetScope::Static => staged
                    .static_data_sets
                    .insert(reference.clone(), definition),
                DataSetScope::AssociationSpecific(owner) => staged
                    .dynamic_data_sets
                    .insert((owner, reference.clone()), definition),
            };
            if replaced.is_some() {
                return Err(DataSetError::AlreadyExists(reference));
            }
        }
        Ok(staged)
    }

    /// Stage pruning while retaining set identity/owner and surviving selections/order.
    /// Empty definitions remain present; the aggregate member quota is reclaimed.
    pub(crate) fn pruned_members(&self, mut remove: impl FnMut(&str) -> bool) -> Self {
        let mut staged = self.clone();
        for set in staged
            .static_data_sets
            .values_mut()
            .chain(staged.dynamic_data_sets.values_mut())
        {
            let mut removed = Vec::new();
            let mut index = 0;
            set.members.retain(|reference| {
                let discard = remove(reference);
                if discard {
                    removed.push(index);
                }
                index += 1;
                !discard
            });
            if !removed.is_empty() {
                staged.total_members -= removed.len();
                let mut removed = removed.into_iter().peekable();
                let mut index = 0;
                set.selections.retain(|_| {
                    let keep = removed.next_if_eq(&index).is_none();
                    index += 1;
                    keep
                });
            }
        }
        staged
    }

    /// Stage exact member-reference retargeting across every scope, retaining access,
    /// owner, set identity/order and quotas. No recursive/prefix reference rewriting.
    pub(crate) fn retargeted_members(
        &self,
        names: &[(String, String)],
    ) -> Result<Self, DataSetError> {
        let mut by_source = BTreeMap::new();
        let mut destinations = BTreeSet::new();
        for (source, destination) in names {
            by_source.entry(source.as_str()).or_insert(destination);
            destinations.insert(destination.as_str());
        }
        let mut staged = self.clone();
        for set in staged
            .static_data_sets
            .values_mut()
            .chain(staged.dynamic_data_sets.values_mut())
        {
            if set.members.iter().any(|reference| {
                destinations.contains(reference.as_str())
                    && !by_source.contains_key(reference.as_str())
            }) {
                return Err(DataSetError::InvalidReference);
            }
            if !set
                .members
                .iter()
                .any(|reference| by_source.contains_key(reference.as_str()))
            {
                continue;
            }
            let members: Vec<_> = set
                .members
                .iter()
                .zip(&set.selections)
                .map(|(reference, access)| DataSetMember {
                    reference: by_source
                        .get(reference.as_str())
                        .map_or(reference, |destination| *destination)
                        .clone(),
                    access: access.clone(),
                })
                .collect();
            self.validate_definition(&set.reference, &members)?;
            set.members = members.into_iter().map(|member| member.reference).collect();
        }
        Ok(staged)
    }

    fn validate_definition(
        &self,
        reference: &str,
        members: &[DataSetMember],
    ) -> Result<(), DataSetError> {
        if reference.is_empty() || reference.len() > self.limits.max_reference_length {
            return Err(DataSetError::InvalidReference);
        }
        if members.len() > self.limits.max_members_per_data_set {
            return Err(DataSetError::ResourceLimit {
                resource: "members per data set",
                limit: self.limits.max_members_per_data_set,
            });
        }
        let mut unique = BTreeSet::new();
        if members.iter().any(|member| {
            member.reference.is_empty()
                || member.reference.len() > self.limits.max_reference_length
                || !unique.insert(member)
        }) {
            return Err(DataSetError::InvalidReference);
        }
        Ok(())
    }

    fn add_members(&mut self, count: usize) -> Result<(), DataSetError> {
        let total = self
            .total_members
            .checked_add(count)
            .ok_or(DataSetError::ResourceLimit {
                resource: "total members",
                limit: self.limits.max_total_members,
            })?;
        if total > self.limits.max_total_members {
            return Err(DataSetError::ResourceLimit {
                resource: "total members",
                limit: self.limits.max_total_members,
            });
        }
        self.total_members = total;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use openiec61850_mms::data::encode_data;

    use super::*;
    use crate::reporting::{ReportConfig, ReportLimits, TriggerOptions};

    #[test]
    fn duplicates_at_full_static_and_dynamic_capacity_preserve_definitions() {
        let owner = AssociationId(1);
        let mut registry = DataSetRegistry::new(DataSetLimits {
            max_static_data_sets: 1,
            max_dynamic_per_association: 1,
            max_total_members: 2,
            ..DataSetLimits::default()
        })
        .unwrap();
        registry
            .define_static("static".into(), vec!["LD0/first".into()])
            .unwrap();
        registry
            .define_dynamic(owner, "dynamic".into(), vec!["LD0/first".into()])
            .unwrap();
        assert_eq!(
            registry.define_static("static".into(), vec!["LD0/other".into()]),
            Err(DataSetError::AlreadyExists("static".into()))
        );
        assert_eq!(
            registry.define_dynamic(owner, "dynamic".into(), vec!["LD0/other".into()]),
            Err(DataSetError::AlreadyExists("dynamic".into()))
        );
        assert_eq!(
            registry.resolve(owner, "static").unwrap().members,
            vec!["LD0/first".to_owned()]
        );
        assert_eq!(
            registry.resolve(owner, "dynamic").unwrap().members,
            vec!["LD0/first".to_owned()]
        );
        assert_eq!(registry.total_members, 2);
    }
    #[test]
    fn association_specific_names_cannot_be_installed_as_static() {
        let mut registry = DataSetRegistry::new(DataSetLimits::default()).unwrap();
        let name = "$AA/private";
        assert_eq!(
            registry.define_static(name.into(), vec![]),
            Err(DataSetError::InvalidReference)
        );
        registry
            .define_dynamic(AssociationId(0), name.into(), vec![])
            .unwrap();
        assert!(registry.resolve(AssociationId(0), name).is_some());
        assert!(registry.resolve(AssociationId(1), name).is_none());
        registry.disconnect(AssociationId(0));
        assert!(registry.resolve(AssociationId(0), name).is_none());
    }

    #[test]
    fn isolates_and_cleans_up_dynamic_data_sets() {
        let mut registry = DataSetRegistry::new(DataSetLimits::default()).expect("registry");
        let first = AssociationId(1);
        let second = AssociationId(2);
        registry
            .define_dynamic(first, "@DS".into(), vec!["LD0/LLN0.Mod.stVal".into()])
            .expect("define");
        assert!(registry.resolve(first, "@DS").is_some());
        assert!(registry.resolve(second, "@DS").is_none());
        registry.disconnect(first);
        assert!(registry.resolve(first, "@DS").is_none());
    }

    #[test]
    fn owner_ranges_preserve_edge_ids_order_and_shared_member_quota() {
        let mut registry = DataSetRegistry::new(DataSetLimits {
            max_dynamic_per_association: 2,
            max_total_members: 4,
            ..DataSetLimits::default()
        })
        .unwrap();
        let last = AssociationId(u64::MAX);
        for (owner, reference) in [
            (last, "$AA/z"),
            (AssociationId(0), "$AA/a"),
            (last, "$AA/a"),
            (AssociationId(2), "$AA/b"),
        ] {
            registry
                .define_dynamic(owner, reference.into(), vec!["LD0/member".into()])
                .unwrap();
        }
        assert_eq!(registry.dynamic_references(last), ["$AA/a", "$AA/z"]);
        assert_eq!(
            registry.dynamic_references(AssociationId(1)),
            [] as [String; 0]
        );
        assert!(
            registry
                .define_dynamic(last, "$AA/full".into(), vec![])
                .is_err()
        );
        registry.disconnect(last);
        assert_eq!(registry.dynamic_references(last), [] as [String; 0]);
        assert_eq!(registry.dynamic_references(AssociationId(0)), ["$AA/a"]);
        assert_eq!(registry.dynamic_references(AssociationId(2)), ["$AA/b"]);
        registry
            .define_dynamic(
                last,
                "$AA/reused".into(),
                vec!["LD0/one".into(), "LD0/two".into()],
            )
            .unwrap();
    }

    #[test]
    fn atomically_rebinds_disabled_owned_report_control() {
        let owner = AssociationId(3);
        let mut registry = DataSetRegistry::new(DataSetLimits::default()).expect("registry");
        registry
            .define_static("LD0/LLN0$NEW".into(), vec!["LD0/LLN0.Beh.stVal".into()])
            .expect("define static");
        let engine = crate::reporting::ReportEngine::new(
            ReportConfig {
                report_id: "LD0/LLN0.RP.R1".into(),
                data_set: "LD0/LLN0$OLD".into(),
                class: crate::reporting::ReportClass::Unbuffered,
                configuration_revision: 7,
                buffer_time: 0,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            vec!["LD0/LLN0.Mod.stVal".into()],
            ReportLimits::default(),
        )
        .expect("engine");
        let mut control = ReportControlBlock::new(engine);
        control.reserve(owner).expect("reserve");
        let mut encoded = Vec::new();
        encode_data(&Data::VisibleString(b"LD0/LLN0$NEW"), &mut encoded).expect("encode");
        registry
            .bind_report_control(owner, &mut control, &encoded)
            .expect("bind");
        assert_eq!(control.engine().config().data_set, "LD0/LLN0$NEW");
        assert_eq!(control.engine().config().configuration_revision, 8);
        assert_eq!(
            registry.bind_report_control(AssociationId(4), &mut control, &encoded),
            Err(DataSetError::ReportControl(RcbError::NotOwner))
        );
        registry
            .define_static_with_access(
                "selected".into(),
                vec![DataSetMember::new("LD0/x".into(), Some(&AlternateAccess::Index(0))).unwrap()],
            )
            .unwrap();
        encoded.clear();
        encode_data(&Data::VisibleString(b"selected"), &mut encoded).unwrap();
        assert_eq!(
            registry.bind_report_control(owner, &mut control, &encoded),
            Err(DataSetError::UnsupportedReportSelection)
        );
        assert_eq!(control.engine().config().data_set, "LD0/LLN0$NEW");
        assert_eq!(control.engine().config().configuration_revision, 8);
    }
}

#[cfg(test)]
mod access_tests {
    use super::*;
    use openiec61850_mms::variable_access::{
        AlternateAccessBranch, AlternateAccessStep, VariableAccessLimits,
    };

    #[test]
    fn selections_distinguish_members_and_failures_do_not_consume_quota() {
        let owner = AssociationId(1);
        let mut registry = DataSetRegistry::new(DataSetLimits {
            max_total_members: 2,
            ..DataSetLimits::default()
        })
        .unwrap();
        let first = DataSetMember::new("LD0/x".into(), Some(&AlternateAccess::Index(0))).unwrap();
        let second = DataSetMember::new("LD0/x".into(), Some(&AlternateAccess::Index(1))).unwrap();
        assert_eq!(
            registry.define_dynamic_with_access(
                owner,
                "bad".into(),
                vec![first.clone(), first.clone()]
            ),
            Err(DataSetError::InvalidReference)
        );
        assert!(registry.resolve(owner, "bad").is_none());
        registry
            .define_dynamic_with_access(owner, "good".into(), vec![first.clone(), second])
            .unwrap();
        assert!(
            registry
                .define_static_with_access("full".into(), vec![first.clone()])
                .is_err()
        );
        assert!(registry.resolve(owner, "full").is_none());
        assert_eq!(
            registry
                .resolve(owner, "good")
                .unwrap()
                .members_with_access()
                .collect::<Vec<_>>(),
            vec![
                ("LD0/x", Some(AlternateAccess::Index(0))),
                ("LD0/x", Some(AlternateAccess::Index(1)))
            ]
        );
        registry.disconnect(owner);
        registry
            .define_static_with_access("reused".into(), vec![first])
            .unwrap();
    }

    #[test]
    fn member_owns_names_and_rejects_malformed_and_oversized_paths() {
        let member = {
            let name = b"component".to_vec();
            DataSetMember::new("LD0/x".into(), Some(&AlternateAccess::Component(&name))).unwrap()
        };
        assert_eq!(
            member.alternate_access(),
            Some(AlternateAccess::Component(b"component"))
        );
        let limits = VariableAccessLimits::default();
        let long_name = vec![b'x'; limits.max_identifier_length + 1];
        for access in [
            AlternateAccess::Component(&long_name),
            AlternateAccess::IndexRange {
                low_index: 0,
                number_of_elements: 0,
            },
            AlternateAccess::Path(vec![AlternateAccessStep::Index(0)]),
            AlternateAccess::Path(vec![
                AlternateAccessStep::Index(0);
                limits.max_alternate_access_depth + 1
            ]),
            AlternateAccess::Branches(vec![]),
            AlternateAccess::Branches(vec![
                AlternateAccessBranch::Named {
                    component_name: b"x",
                    path: vec![AlternateAccessStep::Index(0)]
                };
                limits.max_items + 1
            ]),
        ] {
            assert!(DataSetMember::new("LD0/x".into(), Some(&access)).is_err());
        }
    }
}
