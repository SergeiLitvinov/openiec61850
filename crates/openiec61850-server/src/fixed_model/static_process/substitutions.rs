//! Explicit trusted initial effective values; physical seeds remain separate.
use super::{
    FixedMmsModel, FixedModelError, GeneratorLimits, Language, ObjectName, Source,
    StaticProcessError, decode_data,
};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

/// Application-selected substitution, copied before observers/clients are installed.
#[derive(Clone, Copy, Debug)]
pub struct StaticSubstitution<'a> {
    /// Existing variable domain, at most 256 bytes.
    pub domain: &'a [u8],
    /// Existing explicitly typed variable item, at most 256 bytes.
    pub item: &'a [u8],
    /// Complete MMS Data BER matching the variable schema, at most 65536 bytes.
    pub encoded_value: &'a [u8],
}
impl FixedMmsModel {
    /// Atomically copy trusted substitutions before reports/logs and clients.
    /// Physical process seeds and existing policies survive rejection. No callbacks/events.
    /// Quality is separate application data; this does not infer normative CDC sub* attributes.
    /// # Errors
    /// Invalid/untyped/missing/duplicate/already configured targets, schema mismatch,
    /// malformed MMS Data, incompatible existing numeric deadband, installed observers,
    /// more than 1024 rows, fields over profile limits or budget outside 1..8 MiB.
    /// Budget covers Rust descriptors and identifier/value bytes; storage is heap-backed.
    pub fn apply_static_substitutions(
        &mut self,
        rows: &[StaticSubstitution<'_>],
        budget: usize,
    ) -> Result<(), FixedModelError> {
        if !(1..=8 * 1024 * 1024).contains(&budget) || rows.len() > 1024 {
            return Err(FixedModelError::ResourceLimit("static substitutions"));
        }
        if !self.reports.is_empty() || !self.logs.is_empty() {
            return Err(FixedModelError::AccessDenied);
        }
        let mut total = core::mem::size_of_val(rows);
        if total > budget {
            return Err(FixedModelError::ResourceLimit("static substitution bytes"));
        }
        let mut targets = BTreeSet::new();
        let mut staged = Vec::with_capacity(rows.len());
        for row in rows {
            super::validate(row.domain, 256)?;
            super::validate(row.item, 256)?;
            if row.encoded_value.len() > 65536 {
                return Err(FixedModelError::ResourceLimit("static substitution value"));
            }
            for bytes in [row.domain, row.item, row.encoded_value] {
                total = total
                    .checked_add(bytes.len())
                    .filter(|n| *n <= budget)
                    .ok_or(FixedModelError::ResourceLimit("static substitution bytes"))?;
            }
            let index = self
                .position(ObjectName::DomainSpecific {
                    domain_id: row.domain,
                    item_id: row.item,
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            self.validate_static_substitution(index, row.encoded_value)?;
            if !targets.insert(index) || self.substitutions[index].is_some() {
                return Err(FixedModelError::DuplicateVariable);
            }
            staged.push((index, row.encoded_value.to_vec()));
        }
        for (index, value) in staged {
            self.substitutions[index] = Some(value);
        }
        Ok(())
    }
    fn validate_static_substitution(
        &self,
        index: usize,
        bytes: &[u8],
    ) -> Result<(), FixedModelError> {
        let value = decode_data(bytes).map_err(FixedModelError::Data)?;
        if self.variable_types[index]
            .as_ref()
            .is_none_or(|kind| !kind.accepts_value(&value))
            || self.enum_rules[index]
                .as_ref()
                .is_some_and(|rule| !rule.accepts(&value))
            || (self.deadbands[index].is_some() && super::super::process::numeric(bytes).is_none())
        {
            return Err(FixedModelError::InvalidComponentSchema);
        }
        Ok(())
    }
    /// Export explicit initial substitutions separately from physical process values.
    /// No quality policy, callbacks, report history or live association state is included.
    /// # Errors
    /// Invalid schema/value, field/row profile limits or aggregate output quota.
    pub fn generate_static_substitution_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {Language::Rust=>"// Generated explicit substitutions; physical seeds are separate.\nuse openiec61850_server::fixed_model::StaticSubstitution;\n",Language::C=>"/* Generated explicit substitutions; physical seeds are separate. */\n#include \"openiec61850.h\"\n"})?;
        let mut rows = Vec::new();
        for (index, value) in self.substitutions.iter().enumerate() {
            if let Some(value) = value {
                let v = &self.variables[index];
                super::validate(&v.domain, 256)?;
                super::validate(&v.item, 256)?;
                if value.len() > 65536 {
                    return Err(FixedModelError::ResourceLimit("static substitution value").into());
                }
                self.validate_static_substitution(index, value)?;
                rows.push((v, value));
            }
        }
        if rows.len() > 1024 {
            return Err(FixedModelError::ResourceLimit("static substitutions").into());
        }
        rows.sort_by(|a, b| (&a.0.domain, &a.0.item).cmp(&(&b.0.domain, &b.0.item)));
        for (index, (v, value)) in rows.iter().enumerate() {
            source.blob(language, index, "substitution_domain", &v.domain)?;
            source.blob(language, index, "substitution_item", &v.item)?;
            source.blob(language, index, "substitution_value", value)?;
        }
        source.push(match language {Language::Rust=>"pub static STATIC_SUBSTITUTIONS: &[StaticSubstitution<'static>] = &[\n",Language::C=>"static const OpenIec61850StaticSubstitution openiec61850_static_substitutions[] = {\n"})?;
        if rows.is_empty() && language == Language::C {
            source.push("{ { NULL, 0 }, { NULL, 0 }, { NULL, 0 } },\n")?;
        }
        for (index, (v, value)) in rows.iter().enumerate() {
            match language {
                Language::Rust=>source.line(format_args!("StaticSubstitution {{ domain: PROCESS_{index}_substitution_domain, item: PROCESS_{index}_substitution_item, encoded_value: PROCESS_{index}_substitution_value }},"))?,
                Language::C=>source.line(format_args!("{{ {{ PROCESS_{index}_substitution_domain, {} }}, {{ PROCESS_{index}_substitution_item, {} }}, {{ PROCESS_{index}_substitution_value, {} }} }},",v.domain.len(),v.item.len(),value.len()))?,
            }
        }
        source.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            source.line(format_args!(
                "static const size_t openiec61850_static_substitution_count = {};",
                rows.len()
            ))?;
        }
        Ok(source.text)
    }
}
#[cfg(test)]
mod tests;
