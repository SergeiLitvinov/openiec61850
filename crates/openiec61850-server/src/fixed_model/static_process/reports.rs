//! Atomic pre-admission report configuration over materialized process/data-set stores.
use super::{
    FixedMmsModel, FixedModelError, GeneratorLimits, Language, Source, StaticProcessError,
};
use crate::reporting::{ReportClass, ReportConfig, ReportLimits, TriggerOptions};
use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Borrowed report-control construction seed. No XML or session state is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaticReportControl<'a> {
    /// Logical-device MMS domain.
    pub domain: &'a [u8],
    /// Control name: LN$RP$instance or LN$BR$instance.
    pub item: &'a [u8],
    /// Initial report identifier.
    pub report_id: &'a str,
    /// Existing static data-set reference.
    pub data_set: &'a str,
    /// Buffered or unbuffered report class.
    pub class: ReportClass,
    /// Initial configuration revision.
    pub configuration_revision: u32,
    /// Coalescing interval in caller-defined monotonic units.
    pub buffer_time: u64,
    /// Optional integrity interval in the same units.
    pub integrity_period: Option<u64>,
    /// Initially enabled trigger classes.
    pub triggers: TriggerOptions,
    /// Explicit per-engine resource limits.
    pub limits: ReportLimits,
    /// Initial OptFlds octets; bit zero/padding must remain zero.
    pub options: [u8; 2],
}

impl FixedMmsModel {
    /// Atomically install report-control seeds after process/data-set construction.
    /// Configure before admitting clients. Controls start disabled/unowned with no
    /// session history; values are seeded from the current local data-set values.
    /// Existing controls, cursors and histories are unchanged on failure. No XML,
    /// callbacks or I/O; borrowed identifiers are copied and not retained.
    /// # Errors
    /// At most 16 total controls and a caller identifier budget of 1..8 MiB.
    /// Invalid/duplicate names, absent or unsupported data-set selections, incompatible
    /// options, timing ranges and report-engine limits use the existing report checks.
    pub fn apply_static_report_controls(
        &mut self,
        definitions: &[StaticReportControl<'_>],
        max_identifier_octets: usize,
    ) -> Result<(), FixedModelError> {
        let original = self.reports.len();
        if !(1..=8 * 1024 * 1024).contains(&max_identifier_octets)
            || definitions.len() > 16usize.saturating_sub(original)
        {
            return Err(FixedModelError::ResourceLimit(
                "static report configuration",
            ));
        }
        let mut total = 0usize;
        for row in definitions {
            for bytes in [
                row.domain,
                row.item,
                row.report_id.as_bytes(),
                row.data_set.as_bytes(),
            ] {
                total = total
                    .checked_add(bytes.len())
                    .ok_or(FixedModelError::ResourceLimit("static report identifiers"))?;
                if total > max_identifier_octets {
                    return Err(FixedModelError::ResourceLimit("static report identifiers"));
                }
            }
        }
        let result = (|| {
            for row in definitions {
                self.add_report_control(
                    row.domain,
                    row.item,
                    ReportConfig {
                        report_id: row.report_id.to_owned(),
                        data_set: row.data_set.to_owned(),
                        class: row.class,
                        configuration_revision: row.configuration_revision,
                        buffer_time: row.buffer_time,
                        integrity_period: row.integrity_period,
                        triggers: row.triggers,
                    },
                    row.limits,
                )?;
                let reference = format!(
                    "{}/{}",
                    String::from_utf8_lossy(row.domain),
                    String::from_utf8_lossy(row.item)
                );
                self.configure_report_options(&reference, row.options)?;
            }
            Ok(())
        })();
        if result.is_err() {
            // Only new controls were appended; installation never mutates older engines.
            self.reports.truncate(original);
        }
        result
    }
}

#[cfg(test)]
mod tests;

impl FixedMmsModel {
    /// Export current report configuration as deterministic Rust/C tables, without XML.
    /// Load after process/data-set seeds. Owners, enabled state, cursors, sequence numbers,
    /// buffered history and pending reports are excluded. Import creates fresh engines.
    /// C rows use OpenIec61850StaticReportControl and its bounded ABI resource profile.
    /// # Errors
    /// Output quota, non-static data-set binding, or C limits beyond the ABI profile.
    pub fn generate_static_report_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {
            Language::Rust=>"// Generated report configuration; no live session state.\nuse openiec61850_server::fixed_model::StaticReportControl;\n",
            Language::C=>"/* Generated report configuration; no live session state. */\n#include \"openiec61850.h\"\n",
        })?;
        let mut rows: Vec<_> = self
            .reports
            .iter()
            .map(|report| {
                if report.bound_data_set().scope != crate::data_set::DataSetScope::Static {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                Ok(report.static_seed())
            })
            .collect::<Result<_, _>>()?;
        rows.sort_by(|a, b| (a.domain, a.item).cmp(&(b.domain, b.item)));
        if language == Language::Rust && !rows.is_empty() {
            source.push("use openiec61850_server::reporting::{ReportClass, ReportLimits, TriggerOptions};\n")?;
        }
        for (index, row) in rows.iter().enumerate() {
            super::validate(row.report_id.as_bytes(), 129)?;
            super::validate(row.data_set.as_bytes(), 129)?;
            if row.buffer_time > u64::from(u32::MAX)
                || row
                    .integrity_period
                    .is_some_and(|period| period > u64::from(u32::MAX))
            {
                return Err(FixedModelError::InvalidIdentifier.into());
            }
            if self.data_sets.static_definition(row.data_set).is_none() {
                return Err(FixedModelError::InvalidComponentSchema.into());
            }
            source.blob(language, index, "report_domain", row.domain)?;
            source.blob(language, index, "report_item", row.item)?;
            if language == Language::C {
                if row.domain.len() > 256 || row.item.len() > 256 {
                    return Err(FixedModelError::ResourceLimit("C report identifiers").into());
                }
                let ceiling = ReportLimits::default();
                let actual = row.limits;
                for (value, max) in [
                    (actual.max_members, ceiling.max_members),
                    (actual.max_reference_length, ceiling.max_reference_length),
                    (actual.max_value_size, ceiling.max_value_size),
                    (actual.max_pending_events, ceiling.max_pending_events),
                    (actual.max_pending_bytes, ceiling.max_pending_bytes),
                    (actual.max_report_entries, ceiling.max_report_entries),
                    (actual.max_checkpoint_size, ceiling.max_checkpoint_size),
                ] {
                    if value == 0 || value > max {
                        return Err(FixedModelError::ResourceLimit("C report limits").into());
                    }
                }
                source.blob(language, index, "report_id", row.report_id.as_bytes())?;
                source.blob(language, index, "report_dataset", row.data_set.as_bytes())?;
            }
        }
        source.push(match language {
            Language::Rust => "pub static STATIC_REPORTS: &[StaticReportControl<'static>] = &[\n",
            Language::C => {
                "static const OpenIec61850StaticReportControl openiec61850_static_reports[] = {\n"
            }
        })?;
        if rows.is_empty() && language == Language::C {
            source.push("{ { NULL, 0 }, { NULL, 0 }, { NULL, 0 }, { NULL, 0 }, 0, 0, 0, 0, 0, 0, { 0, 0 }, { 0, 0, 0, 0, 0, 0, 0 } },\n")?;
        }
        for (index, row) in rows.iter().enumerate() {
            match language {
                Language::Rust=> source.line(format_args!("StaticReportControl {{ domain: PROCESS_{index}_report_domain, item: PROCESS_{index}_report_item, report_id: {:?}, data_set: {:?}, class: ReportClass::{:?}, configuration_revision: {}, buffer_time: {}, integrity_period: {:?}, triggers: TriggerOptions::from_encoded_bits({}).unwrap(), options: {:?}, limits: {:?} }},",row.report_id,row.data_set,row.class,row.configuration_revision,row.buffer_time,row.integrity_period,row.triggers.encoded_bits(),row.options,row.limits))?,
                Language::C=> {
                    let l=row.limits;
                    source.line(format_args!("{{ {{ PROCESS_{index}_report_domain, {} }}, {{ PROCESS_{index}_report_item, {} }}, {{ PROCESS_{index}_report_id, {} }}, {{ PROCESS_{index}_report_dataset, {} }}, {}, {}, {}, {}, {}, {}, {{ {}, {} }}, {{ {}, {}, {}, {}, {}, {}, {} }} }},",row.domain.len(),row.item.len(),row.report_id.len(),row.data_set.len(),u8::from(row.class==ReportClass::Buffered),row.configuration_revision,row.buffer_time,row.integrity_period.unwrap_or(0),u8::from(row.integrity_period.is_some()),row.triggers.encoded_bits(),row.options[0],row.options[1],l.max_members,l.max_reference_length,l.max_value_size,l.max_pending_events,l.max_pending_bytes,l.max_report_entries,l.max_checkpoint_size))?;
                }
            }
        }
        source.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            source.line(format_args!(
                "static const size_t openiec61850_static_report_count = {};",
                rows.len()
            ))?;
        }
        Ok(source.text)
    }
}
