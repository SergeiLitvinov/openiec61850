//! Live bounded LogControl dispatch and periodic/change-driven recording.
//! IEC 61850-7-2/8-1 Ed.2.1; PROVISIONAL. Each retained record carries one EntryData.
use super::{
    AccessResult, Data, FixedMmsModel, FixedModelError, FixedVariable, OBJECT_ACCESS_DENIED,
    TYPE_INCONSISTENT, VariableSpecification, WriteResult, decode_data, encode_data, journals,
    object_name_from_reference,
};
use crate::logging::{LogLimits, LogStore};
use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::{
    BitString, journal::JournalLimits, variable_access::type_description::TypeDescription as T,
};
pub(super) mod reconfiguration;

#[derive(Clone)]
pub(super) struct WireLogControl {
    pub(super) include_reason: bool,
    pub(super) fields: [usize; 9],
    pub(super) journal: Option<usize>,
    pub(super) set: Option<crate::data_set::DataSet>,
    pub(super) values: Vec<Vec<u8>>,
    pub(super) deadline: Option<u64>,
}
/// Original journal and LCB state retained only when a transaction changes it.
#[derive(Default)]
pub(super) struct LogUndo {
    stores: BTreeMap<usize, LogStore>,
    metadata: Vec<(usize, Vec<u8>)>,
    baselines: Vec<(usize, Vec<Vec<u8>>, Option<u64>)>,
}

impl LogUndo {
    fn advance(
        &mut self,
        log: &mut WireLogControl,
        index: usize,
        values: Vec<Vec<u8>>,
        deadline: Option<u64>,
    ) {
        self.baselines.push((
            index,
            core::mem::replace(&mut log.values, values),
            core::mem::replace(&mut log.deadline, deadline),
        ));
    }

    pub(super) fn rollback(self, model: &mut FixedMmsModel) {
        for (index, store) in self.stores {
            model.journals[index].store = store;
        }
        for (index, bytes) in self.metadata {
            model.variables[index].encoded_value = bytes;
        }
        for (index, values, deadline) in self.baselines.into_iter().rev() {
            model.logs[index].values = values;
            model.logs[index].deadline = deadline;
        }
    }
}

impl FixedMmsModel {
    /// Atomically remove disabled LogControls and their nine LG metadata declarations.
    /// Base names are domain-specific LN$LG$name. Enabled targets and references to
    /// their fields from data sets/reports/logs/journals/other services reject removal.
    /// Every target is admitted first. Shared journals and all retained history remain,
    /// including after the final producer detaches. Runtime-created journal provenance
    /// permits later producer attachment without reinterpreting application history.
    /// Surviving service indexes/policies are remapped; no callbacks/events/clock I/O.
    /// Synchronize engineering access and invalidate external metadata/index caches.
    /// # Errors
    /// Unknown/duplicate targets, more than 64 names, enabled controls or dependencies.
    pub fn remove_log_controls(
        &mut self,
        names: &[super::ObjectName<'_>],
    ) -> Result<(), FixedModelError> {
        if names.len() > 64 {
            return Err(FixedModelError::ResourceLimit("log removal batch"));
        }
        let mut removed = Vec::new();
        let mut fields = Vec::new();
        for name in names {
            let super::ObjectName::DomainSpecific { domain_id, item_id } = name else {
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
            if removed.contains(&index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let log = &self.logs[index];
            match decode_data(&self.variables[log.fields[0]].encoded_value)
                .map_err(FixedModelError::Data)?
            {
                Data::Boolean(false) => {}
                Data::Boolean(true) => return Err(FixedModelError::AccessDenied),
                _ => return Err(FixedModelError::InvalidComponentSchema),
            }
            for field in log.fields {
                if fields.contains(&field) {
                    return Err(FixedModelError::DuplicateVariable);
                }
                if self.declaration_binding_matches(&self.variables[field], true)
                    || self
                        .controls
                        .iter()
                        .any(|control| control.binds_variable(field))
                    || self
                        .settings
                        .iter()
                        .any(|setting| setting.binds_variable(field))
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                fields.push(field);
            }
            removed.push(index);
        }
        if removed.is_empty() {
            return Ok(());
        }
        // Existing public binders require disjoint LG fields. Admit again here so
        // an unexpected shared field cannot invalidate a surviving producer cache.
        if self.logs.iter().enumerate().any(|(index, log)| {
            !removed.contains(&index) && log.fields.iter().any(|field| fields.contains(field))
        }) {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        removed.sort_unstable();
        for index in removed.into_iter().rev() {
            self.logs.remove(index);
        }
        self.remove_declaration_indexes(fields);
        Ok(())
    }

    /// Install a LogControl and its journal over a static data set. UTC is supplied explicitly.
    /// The initial log is disabled; enable it after configuring the application clock.
    /// Reuses an empty application journal seeded with its own reference or a tagged
    /// journal already bound to another LogControl, including another domain. Existing
    /// tagged history is preserved and all producers expose the same entry metadata.
    /// Empty data-set or journal reference creates an unbound, disabled control.
    /// No placeholder data set or journal store is created; both bindings are required to enable.
    /// Enable is refused until trusted rebind supplies a journal; no implicit default.
    /// # Errors
    /// Unresolved names, duplicate declarations, journal or snapshot resource limits.
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the complete atomic scenario and its ordering checks together"
    )]
    pub fn add_log_control(
        &mut self,
        domain: &[u8],
        item: &[u8],
        data_set: &str,
        journal: &str,
        period_ms: u32,
        trigger_bits: u8,
    ) -> Result<(), FixedModelError> {
        self.add_log_control_with_reason(
            domain,
            item,
            data_set,
            journal,
            period_ms,
            trigger_bits,
            true,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Keep explicit arguments and the existing call signature. Keep the ordered steps together"
    )]
    pub(crate) fn add_log_control_with_reason(
        &mut self,
        domain: &[u8],
        item: &[u8],
        data_set: &str,
        journal: &str,
        period_ms: u32,
        trigger_bits: u8,
        include_reason: bool,
    ) -> Result<(), FixedModelError> {
        if self.logs.len() >= 64 || trigger_bits & 0x87 != 0 {
            return Err(FixedModelError::InvalidIdentifier);
        }
        if item.split(|b| *b == b'$').nth(1) != Some(b"LG".as_slice()) {
            return Err(FixedModelError::InvalidIdentifier);
        }
        let set = if data_set.is_empty() {
            None
        } else {
            Some(
                self.data_sets
                    .static_definition(data_set)
                    .cloned()
                    .ok_or(FixedModelError::InvalidIdentifier)?,
            )
        };
        let values = set
            .as_ref()
            .map(|set| self.log_snapshot(set))
            .transpose()?
            .unwrap_or_default();
        let mut declarations = Vec::new();
        for (suffix, kind, value) in [
            ("LogEna", T::Boolean, Data::Boolean(false)),
            (
                "LogRef",
                T::VisibleString(-129),
                Data::VisibleString(journal.as_bytes()),
            ),
            (
                "DatSet",
                T::VisibleString(-129),
                Data::VisibleString(data_set.as_bytes()),
            ),
            ("OldEntrTm", T::BinaryTime(true), Data::BinaryTime(&[0; 6])),
            ("NewEntrTm", T::BinaryTime(true), Data::BinaryTime(&[0; 6])),
            ("OldEntr", T::OctetString(8), Data::OctetString(&[0; 8])),
            ("NewEntr", T::OctetString(8), Data::OctetString(&[0; 8])),
            (
                "TrgOps",
                T::BitString(6),
                Data::BitString(BitString {
                    unused_bits: 2,
                    bytes: &[trigger_bits],
                }),
            ),
            (
                "IntgPd",
                T::Unsigned(32),
                Data::Unsigned(u64::from(period_ms)),
            ),
        ] {
            let mut encoded_value = Vec::new();
            encode_data(&value, &mut encoded_value).map_err(FixedModelError::Data)?;
            let mut name = item.to_vec();
            name.push(b'$');
            name.extend_from_slice(suffix.as_bytes());
            declarations.push((
                FixedVariable {
                    domain: domain.to_vec(),
                    item: name,
                    encoded_value,
                },
                kind,
            ));
        }
        // Existing application journals may become LogControl journals only when
        // empty and seeded with their own reference. Already tagged runtime journals
        // may be shared; untagged application history is never reinterpreted.
        let existing = self
            .journals
            .iter()
            .position(|entry| entry.reference == journal);
        if let Some(index) = existing {
            let entry = &self.journals[index];
            let owned = entry.log_control_owned;
            if entry.variable != journal
                || (entry.tagged && !owned)
                || (!entry.tagged && entry.store.entries().len() != 0)
            {
                return Err(FixedModelError::InvalidComponentSchema);
            }
        }
        if let Some(index) = existing {
            let metadata = journal_metadata(Some(&self.journals[index].store))?;
            for (attribute, bytes) in (3..7).zip(metadata) {
                declarations[attribute].0.encoded_value = bytes;
            }
        }
        let journal_index = (!journal.is_empty()).then(|| existing.unwrap_or(self.journals.len()));
        if journal_index.is_some() && existing.is_none() {
            let store = LogStore::new(LogLimits::default())
                .map_err(|_| FixedModelError::ResourceLimit("log store"))?;
            self.add_journal(
                journal.to_owned(),
                journal.to_owned(),
                store,
                JournalLimits::default(),
            )?;
        }
        let first = self.variables.len();
        if let Err(error) = self.add_variables(declarations) {
            if journal_index.is_some() && existing.is_none() {
                self.journals.pop();
            }
            return Err(error);
        }
        if let Some(index) = journal_index {
            self.journals[index].tagged = true;
            self.journals[index].log_control_owned = true;
        }
        self.logs.push(WireLogControl {
            include_reason,
            fields: core::array::from_fn(|i| first + i),
            journal: journal_index,
            set,
            values,
            deadline: None,
        });
        Ok(())
    }
    pub(super) fn log_snapshot(
        &self,
        set: &crate::data_set::DataSet,
    ) -> Result<Vec<Vec<u8>>, FixedModelError> {
        let mut bytes_total = 0usize;
        set.members_with_access()
            .map(|(reference, alternate_access)| {
                let name = object_name_from_reference(reference)?;
                let AccessResult::Success(value) = self.read_local(&VariableSpecification {
                    name,
                    alternate_access,
                }) else {
                    return Err(FixedModelError::InvalidIdentifier);
                };
                let mut bytes = Vec::new();
                encode_data(&value, &mut bytes).map_err(FixedModelError::Data)?;
                bytes_total = bytes_total
                    .checked_add(bytes.len())
                    .filter(|n| *n <= 16 * 1024 * 1024)
                    .ok_or(FixedModelError::ResourceLimit("log snapshot"))?;
                Ok(bytes)
            })
            .collect()
    }
    pub(super) fn write_log(
        &mut self,
        spec: &VariableSpecification<'_>,
        value: &Data<'_>,
    ) -> Option<Result<WriteResult, FixedModelError>> {
        let position = self.position(spec.name)?;
        let index = self
            .logs
            .iter()
            .position(|log| log.fields.contains(&position))?;
        Some((|| {
            let previous = self.variables[position].encoded_value.clone();
            let deadline = self.logs[index].deadline;
            let result = self.write_specification(spec, value)?;
            if result == WriteResult::Success {
                if self.variables[position].encoded_value != previous {
                    self.logs[index].deadline = None;
                }
                let mut undo = LogUndo::default();
                if let Err(error) = self.poll_selected_logs(
                    index..index + 1,
                    &super::events::Updates::new(),
                    true,
                    &mut undo,
                ) {
                    undo.rollback(self);
                    self.variables[position].encoded_value = previous;
                    self.logs[index].deadline = deadline;
                    return Err(error);
                }
            }
            Ok(result)
        })())
    }

    pub(super) fn log_write_refusal(
        &self,
        position: usize,
        selected: bool,
        value: &Data<'_>,
    ) -> Result<Option<WriteResult>, FixedModelError> {
        let Some((log, attribute)) = self.logs.iter().find_map(|log| {
            log.fields
                .iter()
                .position(|field| *field == position)
                .map(|attribute| (log, attribute))
        }) else {
            return Ok(None);
        };
        if selected
            || !matches!(attribute, 0 | 7 | 8)
            || (attribute == 0
                && *value == Data::Boolean(true)
                && (log.journal.is_none() || log.set.is_none()))
            || (attribute != 0
                && decode_data(&self.variables[log.fields[0]].encoded_value)
                    .map_err(FixedModelError::Data)?
                    == Data::Boolean(true))
        {
            return Ok(Some(WriteResult::Failure(OBJECT_ACCESS_DENIED)));
        }
        if let (7, Data::BitString(bits)) = (attribute, value)
            && (bits.bytes.len() != 1 || bits.unused_bits != 2 || bits.bytes[0] & 0x87 != 0)
        {
            return Ok(Some(WriteResult::Failure(TYPE_INCONSISTENT)));
        }
        Ok(None)
    }
    /// Record due integrity snapshots and changed values. Caller-owned loops may invoke this even
    /// with no connected clients. Errors preserve unrecorded baselines for an explicit retry.
    /// # Errors
    /// Missing UTC, encoding or bounded storage failure.
    pub fn poll_logs(&mut self, now: u64) -> Result<(), FixedModelError> {
        let mut undo = LogUndo::default();
        if let Err(error) =
            self.poll_logs_updated(now, &super::events::Updates::new(), true, &mut undo)
        {
            undo.rollback(self);
            return Err(error);
        }
        Ok(())
    }
    // Prepare all fallible metadata encodings before committing a shared store.
    pub(super) fn commit_log_store(
        &mut self,
        journal: usize,
        store: LogStore,
        undo: Option<&mut LogUndo>,
    ) -> Result<(), FixedModelError> {
        let metadata = journal_metadata(Some(&store))?;
        let mut first = undo.filter(|undo| !undo.stores.contains_key(&journal));
        self.apply_log_metadata(journal, &metadata, first.as_deref_mut());
        let previous = core::mem::replace(&mut self.journals[journal].store, store);
        if let Some(undo) = first {
            undo.stores.insert(journal, previous);
        }
        Ok(())
    }

    fn apply_log_metadata(
        &mut self,
        journal: usize,
        metadata: &[Vec<u8>; 4],
        mut original: Option<&mut LogUndo>,
    ) {
        for log in self.logs.iter().filter(|log| log.journal == Some(journal)) {
            for (field, bytes) in log.fields[3..7].iter().zip(metadata) {
                let current = &mut self.variables[*field].encoded_value;
                if let Some(undo) = original.as_deref_mut() {
                    undo.metadata
                        .push((*field, core::mem::replace(current, bytes.clone())));
                } else {
                    current.clone_from(bytes);
                }
            }
        }
    }
    pub(super) fn poll_logs_updated(
        &mut self,
        now: u64,
        updates: &super::events::Updates,
        periodic: bool,
        undo: &mut LogUndo,
    ) -> Result<(), FixedModelError> {
        self.set_time(now);
        self.poll_selected_logs(0..self.logs.len(), updates, periodic, undo)
    }

    fn poll_selected_logs(
        &mut self,
        selected: core::ops::Range<usize>,
        updates: &super::events::Updates,
        periodic: bool,
        undo: &mut LogUndo,
    ) -> Result<(), FixedModelError> {
        let now = self.current_time();
        for index in selected {
            let fields = self.logs[index].fields;
            let set = self.logs[index].set.as_ref();
            let snapshots = set
                .map(|set| self.log_snapshot(set))
                .transpose()?
                .unwrap_or_default();
            if decode_data(&self.variables[fields[0]].encoded_value)
                .map_err(FixedModelError::Data)?
                != Data::Boolean(true)
            {
                undo.advance(&mut self.logs[index], index, snapshots, None);
                continue;
            }
            let journal = self.logs[index]
                .journal
                .ok_or(FixedModelError::InvalidComponentSchema)?;
            let set = set.ok_or(FixedModelError::InvalidComponentSchema)?;
            let Data::Unsigned(period) = decode_data(&self.variables[fields[8]].encoded_value)
                .map_err(FixedModelError::Data)?
            else {
                return Err(FixedModelError::InvalidComponentSchema);
            };
            let Data::BitString(bits) = decode_data(&self.variables[fields[7]].encoded_value)
                .map_err(FixedModelError::Data)?
            else {
                return Err(FixedModelError::InvalidComponentSchema);
            };
            let triggers = bits.bytes[0];
            let deadline = self.logs[index]
                .deadline
                .unwrap_or_else(|| now.saturating_add(period));
            let integrity = periodic && period != 0 && triggers & 8 != 0 && now >= deadline;
            let reasons =
                self.data_set_event_masks(set, &self.logs[index].values, &snapshots, updates)?;
            if !integrity && !reasons.iter().any(|reason| reason & triggers != 0) {
                undo.advance(&mut self.logs[index], index, snapshots, Some(deadline));
                continue;
            }
            let timestamp = super::usable_utc_millis(self.utc_time)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if journals::binary_time(timestamp).is_none() {
                return Err(FixedModelError::InvalidIdentifier);
            }
            // Once the original is in the undo record, later producers can
            // append directly to the transaction's existing working store.
            let mut staged =
                (!undo.stores.contains_key(&journal)).then(|| self.journals[journal].store.clone());
            let store = staged.as_mut().unwrap_or(&mut self.journals[journal].store);
            for (member, bytes) in snapshots.iter().enumerate() {
                let reference = &set.members[member];
                let reason = if integrity {
                    8u8
                } else {
                    reasons[member] & triggers
                };
                if reason == 0 {
                    continue;
                }
                let value = decode_data(bytes).map_err(FixedModelError::Data)?;
                let mut entry = Vec::new();
                let mut fields = vec![Data::VisibleString(reference.as_bytes()), value];
                // Existing two-field records include the reason. Persist an explicit opt-out
                // on the record so rebinding or removing the producer cannot change history.
                if !self.logs[index].include_reason {
                    fields.push(Data::Boolean(false));
                }
                encode_data(&Data::Structure(fields), &mut entry).map_err(FixedModelError::Data)?;
                store
                    .append(timestamp, u16::from(reason), &entry)
                    .map_err(|_| FixedModelError::ResourceLimit("log append"))?;
            }
            if let Some(store) = staged {
                self.commit_log_store(journal, store, Some(undo))?;
            } else {
                let metadata = journal_metadata(Some(&self.journals[journal].store))?;
                self.apply_log_metadata(journal, &metadata, None);
            }
            let deadline = if integrity {
                now.saturating_add(period)
            } else {
                deadline
            };
            undo.advance(&mut self.logs[index], index, snapshots, Some(deadline));
        }
        Ok(())
    }
    /// Number of automatic journal polls that failed. Explicit poll_logs retains the typed error.
    pub fn log_poll_failures(&self) -> u64 {
        self.log_failures
    }
    pub(crate) fn poll_logs_automatic(&mut self, now: u64) {
        if self.poll_logs(now).is_err() {
            self.log_failures = self.log_failures.saturating_add(1);
        }
    }
}

fn journal_metadata(store: Option<&LogStore>) -> Result<[Vec<u8>; 4], FixedModelError> {
    let mut metadata: [Vec<u8>; 4] = core::array::from_fn(|_| Vec::new());
    for (time_index, id_index, entry) in [
        (0, 2, store.and_then(|store| store.entries().next())),
        (1, 3, store.and_then(|store| store.entries().next_back())),
    ] {
        let time = entry
            .map(|entry| {
                journals::binary_time(entry.timestamp).ok_or(FixedModelError::InvalidIdentifier)
            })
            .transpose()?
            .unwrap_or([0; 6]);
        let id = entry.map_or([0; 8], |entry| entry.entry_id.to_be_bytes());
        encode_data(&Data::BinaryTime(&time), &mut metadata[time_index])
            .map_err(FixedModelError::Data)?;
        encode_data(&Data::OctetString(&id), &mut metadata[id_index])
            .map_err(FixedModelError::Data)?;
    }
    Ok(metadata)
}
