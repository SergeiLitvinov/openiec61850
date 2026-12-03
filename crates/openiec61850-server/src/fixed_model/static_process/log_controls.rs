//! Pre-admission bindings over typed LG fields, static data sets and empty journals.
use super::super::log_controls::WireLogControl;
use super::{
    Data, FixedMmsModel, FixedModelError, GeneratorLimits, Language, ObjectName, Source,
    StaticProcessError, decode_data, encode_data,
};
use crate::data_set::DataSetScope;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
const SUFFIXES: [&[u8]; 9] = [
    b"LogEna",
    b"LogRef",
    b"DatSet",
    b"OldEntrTm",
    b"NewEntrTm",
    b"OldEntr",
    b"NewEntr",
    b"TrgOps",
    b"IntgPd",
];
/// Initial disabled LogControl binding. The journal must already exist and be empty.
#[derive(Clone, Copy)]
pub struct StaticLogControl<'a> {
    /// Existing logical-device domain, at most 256 bytes.
    pub domain: &'a [u8],
    /// Base LN$LG$name; nine typed fields must already exist, each at most 256 bytes.
    pub item: &'a [u8],
    /// Existing static data-set reference, at most 129 bytes; empty leaves DatSet unbound.
    pub data_set: &'a str,
    /// Existing empty journal reference, at most 129 bytes; empty leaves LogRef unbound.
    pub journal: &'a str,
    /// Initial integrity interval in milliseconds; zero disables periodic recording.
    pub period_ms: u32,
    /// TrgOps in bits 0x78. Set OMIT_REASON to omit the reason in journal entries.
    pub trigger_bits: u8,
}

impl StaticLogControl<'_> {
    /// Static descriptor option for LogControl.reasonCode=false. Never sent as TrgOps.
    pub const OMIT_REASON: u8 = 0x01;

    /// Allowed descriptor bits, including the four MMS trigger flags.
    pub const VALID_BITS: u8 = 0x78 | Self::OMIT_REASON;
}

impl core::fmt::Debug for StaticLogControl<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StaticLogControl")
            .field("period_ms", &self.period_ms)
            .field("trigger_bits", &self.trigger_bits)
            .field("has_data_set", &!self.data_set.is_empty())
            .field("has_journal", &!self.journal.is_empty())
            .finish_non_exhaustive()
    }
}
fn initial_value(attribute: usize) -> Option<Data<'static>> {
    match attribute {
        0 => Some(Data::Boolean(false)),
        3 | 4 => Some(Data::BinaryTime(&[0; 6])),
        5 | 6 => Some(Data::OctetString(&[0; 8])),
        _ => None,
    }
}
impl FixedMmsModel {
    fn log_fields(&self, row: &StaticLogControl<'_>) -> Result<[usize; 9], FixedModelError> {
        super::validate(row.domain, 256)?;
        super::validate(row.item, 256)?;
        if !row.data_set.is_empty() {
            super::validate(row.data_set.as_bytes(), 129)?;
        }
        if !row.journal.is_empty() {
            super::validate(row.journal.as_bytes(), 129)?;
        }
        if row.item.split(|b| *b == b'$').nth(1) != Some(b"LG".as_slice())
            || row.trigger_bits & !StaticLogControl::VALID_BITS != 0
        {
            return Err(FixedModelError::InvalidIdentifier);
        }
        let mut fields = [0; 9];
        let triggers = row.trigger_bits & !StaticLogControl::OMIT_REASON;
        for (attribute, suffix) in SUFFIXES.iter().enumerate() {
            let mut item = row.item.to_vec();
            item.push(b'$');
            item.extend_from_slice(suffix);
            super::validate(&item, 256)?;
            let index = self
                .position(ObjectName::DomainSpecific {
                    domain_id: row.domain,
                    item_id: &item,
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let expected = match attribute {
                1 => Data::VisibleString(row.journal.as_bytes()),
                2 => Data::VisibleString(row.data_set.as_bytes()),
                7 => Data::BitString(openiec61850_mms::BitString {
                    unused_bits: 2,
                    bytes: core::slice::from_ref(&triggers),
                }),
                8 => Data::Unsigned(u64::from(row.period_ms)),
                _ => initial_value(attribute).ok_or(FixedModelError::InvalidComponentSchema)?,
            };
            if self.variable_types[index]
                .as_ref()
                .is_none_or(|kind| !kind.accepts_value(&expected))
                || self.substitutions[index].is_some()
                || self.deadbands[index].is_some()
            {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            let actual =
                decode_data(&self.variables[index].encoded_value).map_err(FixedModelError::Data)?;
            if matches!(attribute, 1 | 2 | 7 | 8) && actual != expected {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            fields[attribute] = index;
        }
        Ok(fields)
    }
    /// Atomically bind typed LG fields to static data sets and empty journals before serving.
    /// New controls start disabled; entry metadata/deadlines/history are not restored.
    /// No callbacks/events or I/O. Existing controls, snapshots and journals survive rejection.
    /// # Errors
    /// At most 64 controls; 1..8 MiB descriptor/identifier budget, invalid/duplicate bindings,
    /// missing/mismatched typed fields, nonstatic sets, populated/bound/tag-mismatched journals,
    /// installed reports or data sets depending on LogControl fields reset by this batch.
    #[allow(
        clippy::too_many_lines,
        reason = "One atomic admission covers typed metadata, bound/unbound targets and staged resets"
    )]
    pub fn apply_static_log_controls(
        &mut self,
        rows: &[StaticLogControl<'_>],
        budget: usize,
    ) -> Result<(), FixedModelError> {
        if !self.reports.is_empty() {
            return Err(FixedModelError::AccessDenied);
        }
        if !(1..=8 * 1024 * 1024).contains(&budget)
            || rows.len() > 64usize.saturating_sub(self.logs.len())
        {
            return Err(FixedModelError::ResourceLimit("static log controls"));
        }
        let mut total = core::mem::size_of_val(rows);
        if total > budget {
            return Err(FixedModelError::ResourceLimit("static log bytes"));
        }
        let mut used_fields = BTreeSet::new();
        let mut staged = Vec::new();
        for row in rows {
            for bytes in [
                row.domain,
                row.item,
                row.data_set.as_bytes(),
                row.journal.as_bytes(),
            ] {
                total = total
                    .checked_add(bytes.len())
                    .filter(|n| *n <= budget)
                    .ok_or(FixedModelError::ResourceLimit("static log bytes"))?;
            }
            let fields = self.log_fields(row)?;
            if fields.iter().any(|f| {
                !used_fields.insert(*f) || self.logs.iter().any(|log| log.fields.contains(f))
            }) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let journal = if row.journal.is_empty() {
                None
            } else {
                Some(
                    self.journals
                        .iter()
                        .position(|j| j.reference == row.journal)
                        .ok_or(FixedModelError::InvalidIdentifier)?,
                )
            };
            let store = journal.map(|index| &self.journals[index]);
            if store.is_some_and(|store| {
                (store.tagged && !store.log_control_owned)
                    || store.variable != row.journal
                    || store.store.entries().len() != 0
            }) {
                return Err(FixedModelError::InvalidComponentSchema);
            }
            let set = if row.data_set.is_empty() {
                None
            } else {
                Some(
                    self.data_sets
                        .static_definition(row.data_set)
                        .cloned()
                        .ok_or(FixedModelError::InvalidIdentifier)?,
                )
            };
            let values = set
                .as_ref()
                .map(|set| self.log_snapshot(set))
                .transpose()?
                .unwrap_or_default();
            let mut resets = Vec::new();
            for (attribute, index) in fields.iter().enumerate() {
                if let Some(value) = initial_value(attribute) {
                    let mut bytes = Vec::new();
                    encode_data(&value, &mut bytes).map_err(FixedModelError::Data)?;
                    resets.push((*index, bytes));
                }
            }
            staged.push((
                WireLogControl {
                    include_reason: row.trigger_bits & StaticLogControl::OMIT_REASON == 0,
                    fields,
                    journal,
                    set,
                    values,
                    deadline: None,
                },
                resets,
            ));
        }
        for log in self.logs.iter().chain(staged.iter().map(|(log, _)| log)) {
            for (reference, _) in log
                .set
                .iter()
                .flat_map(crate::data_set::DataSet::members_with_access)
            {
                let name = super::super::object_name_from_reference(reference)?;
                let index = self
                    .position(name)
                    .ok_or(FixedModelError::InvalidIdentifier)?;
                if staged
                    .iter()
                    .any(|(_, resets)| resets.iter().any(|(field, _)| *field == index))
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
            }
        }
        for (log, resets) in staged {
            for (index, value) in resets {
                self.variables[index].encoded_value = value;
            }
            if let Some(journal) = log.journal {
                self.journals[journal].tagged = true;
                self.journals[journal].log_control_owned = true;
            }
            self.logs.push(log);
        }
        Ok(())
    }
    /// Export current LogControl configuration, excluding enable/history/deadlines and cursors.
    /// Bind after loading process/static-data-set and paired empty journal seeds.
    /// # Errors
    /// Invalid/nonstatic/mismatched configuration, limits, field overrides or output quota.
    #[allow(
        clippy::too_many_lines,
        reason = "One validated Rust/C source export preserves every binding and its reset policy"
    )]
    pub fn generate_static_log_control_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {Language::Rust=>"// Generated disabled LogControl bindings; no history/deadlines.\nuse openiec61850_server::fixed_model::StaticLogControl;\n",Language::C=>"/* Generated disabled LogControl bindings; no history/deadlines. */\n#include \"openiec61850.h\"\n"})?;
        let mut rows = Vec::new();
        if self.logs.len() > 64 {
            return Err(FixedModelError::ResourceLimit("static log controls").into());
        }
        for log in &self.logs {
            let row = self.static_log_seed(log)?;
            for (reference, _) in log
                .set
                .iter()
                .flat_map(crate::data_set::DataSet::members_with_access)
            {
                let index = self
                    .position(super::super::object_name_from_reference(reference)?)
                    .ok_or(FixedModelError::InvalidIdentifier)?;
                if self.logs.iter().any(|log| {
                    log.fields
                        .iter()
                        .enumerate()
                        .any(|(a, f)| *f == index && initial_value(a).is_some())
                }) {
                    return Err(StaticProcessError::UnsupportedConfiguration(
                        "log-control metadata data-set",
                    ));
                }
            }
            rows.push(row);
        }
        rows.sort_by(|a, b| (a.domain, a.item).cmp(&(b.domain, b.item)));
        for (index, row) in rows.iter().enumerate() {
            for (role, bytes) in [
                ("log_domain", row.domain),
                ("log_item", row.item),
                ("log_set", row.data_set.as_bytes()),
                ("log_journal", row.journal.as_bytes()),
            ] {
                source.blob(language, index, role, bytes)?;
            }
        }
        source.push(match language {
            Language::Rust => "pub static STATIC_LOG_CONTROLS: &[StaticLogControl<'static>] = &[\n",
            Language::C => {
                "static const OpenIec61850StaticLogControl openiec61850_static_log_controls[] = {\n"
            }
        })?;
        if rows.is_empty() && language == Language::C {
            source.push("{ { NULL, 0 }, { NULL, 0 }, { NULL, 0 }, { NULL, 0 }, 0, 0 },\n")?;
        }
        for (index, row) in rows.iter().enumerate() {
            match language {
                Language::Rust=>source.line(format_args!("StaticLogControl {{ domain: PROCESS_{index}_log_domain, item: PROCESS_{index}_log_item, data_set: match core::str::from_utf8(PROCESS_{index}_log_set) {{ Ok(s) => s, Err(_) => panic!(\"validated set\") }}, journal: match core::str::from_utf8(PROCESS_{index}_log_journal) {{ Ok(s) => s, Err(_) => panic!(\"validated journal\") }}, period_ms: {}, trigger_bits: {} }},",row.period_ms,row.trigger_bits))?,
                Language::C=>source.line(format_args!("{{ {{ PROCESS_{index}_log_domain, {} }}, {{ PROCESS_{index}_log_item, {} }}, {{ PROCESS_{index}_log_set, {} }}, {{ PROCESS_{index}_log_journal, {} }}, {}, {} }},",row.domain.len(),row.item.len(),row.data_set.len(),row.journal.len(),row.period_ms,row.trigger_bits))?,
            }
        }
        source.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            source.line(format_args!(
                "static const size_t openiec61850_static_log_control_count = {};",
                rows.len()
            ))?;
        }
        Ok(source.text)
    }
    pub(in crate::fixed_model) fn static_log_seed<'a>(
        &'a self,
        log: &'a WireLogControl,
    ) -> Result<StaticLogControl<'a>, StaticProcessError> {
        let v = &self.variables[log.fields[0]];
        let item = v
            .item
            .strip_suffix(b"$LogEna")
            .ok_or(FixedModelError::InvalidIdentifier)?;
        let Data::Unsigned(period) = decode_data(&self.variables[log.fields[8]].encoded_value)
            .map_err(FixedModelError::Data)?
        else {
            return Err(FixedModelError::InvalidComponentSchema.into());
        };
        let Data::BitString(bits) = decode_data(&self.variables[log.fields[7]].encoded_value)
            .map_err(FixedModelError::Data)?
        else {
            return Err(FixedModelError::InvalidComponentSchema.into());
        };
        if bits.bytes.len() != 1
            || bits.unused_bits != 2
            || log
                .set
                .as_ref()
                .is_some_and(|set| set.scope != DataSetScope::Static)
        {
            return Err(FixedModelError::InvalidComponentSchema.into());
        }
        let row = StaticLogControl {
            domain: &v.domain,
            item,
            data_set: log.set.as_ref().map_or("", |set| &set.reference),
            journal: log
                .journal
                .map_or("", |index| &self.journals[index].reference),
            period_ms: u32::try_from(period)
                .map_err(|_| FixedModelError::InvalidComponentSchema)?,
            trigger_bits: bits.bytes[0]
                | if log.include_reason {
                    0
                } else {
                    StaticLogControl::OMIT_REASON
                },
        };
        if self.log_fields(&row)? != log.fields
            || log
                .journal
                .is_some_and(|index| !self.journals[index].tagged)
        {
            return Err(FixedModelError::InvalidComponentSchema.into());
        }
        Ok(row)
    }
    pub(in crate::fixed_model) fn static_log_value(
        &self,
        index: usize,
    ) -> Result<Option<Vec<u8>>, FixedModelError> {
        for log in &self.logs {
            if let Some(attribute) = log.fields.iter().position(|f| *f == index)
                && let Some(value) = initial_value(attribute)
            {
                let mut bytes = Vec::new();
                encode_data(&value, &mut bytes).map_err(FixedModelError::Data)?;
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }
}
#[cfg(test)]
mod tests;
