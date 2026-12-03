//! Empty application journals: explicit configuration without retained events.
use super::{
    FixedMmsModel, FixedModelError, GeneratorLimits, Language, Source, StaticProcessError,
};
use crate::logging::{LogLimits, LogStore};
use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use openiec61850_mms::journal::{JournalLimits, JournalVariableEncoding};

/// Empty data-form journal construction seed. No LogControl or history is embedded.
#[derive(Clone, Copy, Debug)]
pub struct StaticJournal<'a> {
    /// Domain/item MMS reference; each identifier at most 256 bytes.
    pub reference: &'a str,
    /// Explicit application variable tag, at most 256 bytes.
    pub variable: &'a str,
    /// Retention/query bounds, within the static profile ceilings.
    pub storage: LogLimits,
    /// Wire/data budgets and explicit variable encoding, within profile ceilings.
    pub wire: JournalLimits,
}
pub(super) fn limit_values(row: &StaticJournal<'_>) -> [usize; 13] {
    let s = row.storage;
    let w = row.wire;
    let d = w.data;
    [
        s.max_entries,
        s.max_entry_octets,
        s.max_total_octets,
        s.max_query_entries,
        w.max_pdu_size,
        w.max_entries,
        w.max_variables,
        w.max_entry_id,
        w.max_text,
        d.max_encoded_size,
        d.max_depth,
        d.max_values,
        d.max_value_octets,
    ]
}
fn validate_row(row: &StaticJournal<'_>) -> Result<(), FixedModelError> {
    let name = super::super::object_name_from_reference(row.reference)?;
    let super::ObjectName::DomainSpecific { domain_id, item_id } = name else {
        return Err(FixedModelError::InvalidIdentifier);
    };
    super::validate(domain_id, 256)?;
    super::validate(item_id, 256)?;
    super::validate(row.variable.as_bytes(), row.wire.max_text.min(256))?;
    let ceilings = [
        4096,
        1024 * 1024,
        16 * 1024 * 1024,
        1024,
        65536,
        256,
        256,
        64,
        256,
        16 * 1024 * 1024,
        32,
        4096,
        1024 * 1024,
    ];
    if limit_values(row)
        .into_iter()
        .zip(ceilings)
        .any(|(value, max)| value == 0 || value > max)
        || row.storage.max_total_octets < row.storage.max_entry_octets
    {
        return Err(FixedModelError::ResourceLimit("static journal limits"));
    }
    Ok(())
}
impl FixedMmsModel {
    /// Atomically install empty journals before serving. Existing histories/counters survive errors.
    /// Identifiers are copied; no callbacks, process events, XML or I/O. Storage is heap-backed.
    /// # Errors
    /// At most 64 total journals, 256-byte identifier/tag fields, 1..8 MiB descriptor/string
    /// budget, malformed/duplicate references or invalid retention/wire/data profile limits.
    pub fn apply_static_journals(
        &mut self,
        rows: &[StaticJournal<'_>],
        budget: usize,
    ) -> Result<(), FixedModelError> {
        if !(1..=8 * 1024 * 1024).contains(&budget)
            || rows.len() > 64usize.saturating_sub(self.journals.len())
        {
            return Err(FixedModelError::ResourceLimit("static journals"));
        }
        let mut total = core::mem::size_of_val(rows);
        if total > budget {
            return Err(FixedModelError::ResourceLimit("static journal bytes"));
        }
        let mut names = BTreeSet::new();
        for row in rows {
            validate_row(row)?;
            for bytes in [row.reference.as_bytes(), row.variable.as_bytes()] {
                total = total
                    .checked_add(bytes.len())
                    .filter(|n| *n <= budget)
                    .ok_or(FixedModelError::ResourceLimit("static journal bytes"))?;
            }
            if !names.insert(row.reference)
                || self.journals.iter().any(|j| j.reference == row.reference)
            {
                return Err(FixedModelError::DuplicateVariable);
            }
        }
        let original = self.journals.len();
        for row in rows {
            let result = LogStore::new(row.storage)
                .map_err(|_| FixedModelError::ResourceLimit("static journal storage"))
                .and_then(|store| {
                    self.add_journal(
                        row.reference.to_owned(),
                        row.variable.to_owned(),
                        store,
                        row.wire,
                    )
                });
            if let Err(error) = result {
                self.journals.truncate(original);
                return Err(error);
            }
        }
        Ok(())
    }
    /// Export empty journal configuration, excluding events, IDs, overflow and cursors.
    /// LogControl-owned tagged journals are unsupported, never silently flattened.
    /// # Errors
    /// Invalid fields/limits, more than 64 journals, LogControl journal, output quota.
    pub fn generate_static_journal_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        self.static_journal_source(language, limits, false)
    }
    /// Export empty application and LogControl journals for paired static construction.
    /// Install these seeds, then the matching generate_static_log_control_source rows.
    /// The unified model constructor performs both stages. No histories are exported.
    /// # Errors
    /// Invalid log configuration, orphan tagged journal, profile limits or output quota.
    pub fn generate_static_log_journal_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        self.generate_static_log_control_source(
            language,
            GeneratorLimits {
                max_output_size: usize::MAX,
            },
        )?;
        self.static_journal_source(language, limits, true)
    }
    fn static_journal_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
        paired: bool,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {
            Language::Rust=>"// Generated empty application journals; no history/cursors.\nuse openiec61850_server::{fixed_model::StaticJournal, logging::LogLimits};\nuse openiec61850_mms::{journal::{JournalLimits, JournalVariableEncoding}, data::DataLimits};\n",
            Language::C=>"/* Generated empty application journals; no history/cursors. */\n#include \"openiec61850.h\"\n",
        })?;
        if self.journals.len() > 64 {
            return Err(FixedModelError::ResourceLimit("static journals").into());
        }
        let mut rows = Vec::new();
        for (index, journal) in self.journals.iter().enumerate() {
            if journal.tagged
                && (!paired || !self.logs.iter().any(|log| log.journal == Some(index)))
            {
                return Err(StaticProcessError::UnsupportedConfiguration(
                    "log-control journal",
                ));
            }
            let row = StaticJournal {
                reference: &journal.reference,
                variable: &journal.variable,
                storage: journal.store.limits(),
                wire: journal.limits,
            };
            validate_row(&row)?;
            rows.push(row);
        }
        rows.sort_by_key(|row| row.reference);
        for (index, row) in rows.iter().enumerate() {
            source.blob(
                language,
                index,
                "journal_reference",
                row.reference.as_bytes(),
            )?;
            source.blob(language, index, "journal_variable", row.variable.as_bytes())?;
        }
        source.push(match language {
            Language::Rust => "pub static STATIC_JOURNALS: &[StaticJournal<'static>] = &[\n",
            Language::C => {
                "static const OpenIec61850StaticJournal openiec61850_static_journals[] = {\n"
            }
        })?;
        if rows.is_empty() && language == Language::C {
            source.push(
                "{ { NULL, 0 }, { NULL, 0 }, { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } },\n",
            )?;
        }
        for (index, row) in rows.iter().enumerate() {
            let [
                entries,
                entry,
                total,
                query,
                pdu,
                page,
                variables,
                id,
                text,
                encoded,
                depth,
                values,
                octets,
            ] = limit_values(row);
            let encoding = match row.wire.encoding {
                JournalVariableEncoding::Untagged => 0,
                JournalVariableEncoding::ContextTagged => 1,
            };
            match language {
                Language::Rust=> {
                    let mode=if encoding==0 {"Untagged"}else{"ContextTagged"};
                    source.line(format_args!("StaticJournal {{ reference: match core::str::from_utf8(PROCESS_{index}_journal_reference) {{ Ok(s) => s, Err(_) => panic!(\"validated journal reference\") }}, variable: match core::str::from_utf8(PROCESS_{index}_journal_variable) {{ Ok(s) => s, Err(_) => panic!(\"validated journal tag\") }}, storage: LogLimits {{ max_entries: {entries}, max_entry_octets: {entry}, max_total_octets: {total}, max_query_entries: {query} }}, wire: JournalLimits {{ max_pdu_size: {pdu}, max_entries: {page}, max_variables: {variables}, max_entry_id: {id}, max_text: {text}, data: DataLimits {{ max_encoded_size: {encoded}, max_depth: {depth}, max_values: {values}, max_value_octets: {octets} }}, encoding: JournalVariableEncoding::{mode} }} }},"))?;
                }
                Language::C=> source.line(format_args!("{{ {{ PROCESS_{index}_journal_reference, {} }}, {{ PROCESS_{index}_journal_variable, {} }}, {{ {entries}, {entry}, {total}, {query}, {pdu}, {page}, {variables}, {id}, {text}, {encoded}, {depth}, {values}, {octets}, {encoding} }} }},",row.reference.len(),row.variable.len()))?,
            }
        }
        source.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            source.line(format_args!(
                "static const size_t openiec61850_static_journal_count = {};",
                rows.len()
            ))?;
        }
        Ok(source.text)
    }
}
#[cfg(test)]
mod tests;
