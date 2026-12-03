//! Static process seeds, independent of XML loading. Local provisional model format.
use super::{
    Data, FixedMmsModel, FixedModelError, FixedModelLimits, FixedVariable, ObjectName, decode_data,
    encode_data, validate,
};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use openiec61850_mms::variable_access::type_description::{TypeLimits, decode_type, encode_type};
use openiec61850_scl::generator::{GeneratorLimits, Language};
mod enum_metadata;

/// Resolved type and optional Enum catalog from a static process declaration.
pub struct StaticVariableType {
    pub(super) kind: openiec61850_mms::variable_access::type_description::TypeDescription,
    pub(super) rule: Option<crate::scl_model::EnumRule>,
}

impl StaticVariableType {
    /// Decode the type field of a generated row or a bare MMS TypeDescription.
    /// # Errors
    /// Invalid or unsupported encoded metadata.
    pub fn decode(bytes: &[u8]) -> Result<Self, StaticProcessError> {
        let (kind, rule) = enum_metadata::decode(bytes)?;
        Ok(Self { kind, rule })
    }
}

/// Borrowed pre-materialized process variable. Empty metadata slices mean absent metadata.
/// Byte fields contain process data and resolved metadata.
#[derive(Clone, Copy, Debug)]
pub struct StaticProcessVariable<'a> {
    /// Domain identifier.
    pub domain: &'a [u8],
    /// Item identifier.
    pub item: &'a [u8],
    /// Physical process value (before substitution).
    pub encoded_value: &'a [u8],
    /// Optional resolved MMS type or versioned type with SCL Enum restrictions.
    pub encoded_type: &'a [u8],
    /// Optional Data-shaped trigger mask: scalar leaves are Unsigned masks using only 0x70.
    pub encoded_triggers: &'a [u8],
    /// Whether remote writes are enabled for this variable.
    pub remote_writable: bool,
}

/// Static process import/export error. No partial model or source is returned.
#[derive(Debug)]
pub enum StaticProcessError {
    /// Invalid process value, metadata or configuration.
    Fixed(FixedModelError),
    /// Source would exceed the caller's byte quota.
    OutputLimit(usize),
    /// Model uses metadata or configuration outside the selected static format.
    UnsupportedMetadata,
    /// Configured behavior cannot be retained by this static construction profile.
    UnsupportedConfiguration(&'static str),
    /// Source formatting failed.
    Formatting,
}
impl fmt::Display for StaticProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fixed(error) => error.fmt(f),
            Self::OutputLimit(limit) => write!(f, "static process source exceeds {limit} bytes"),
            Self::UnsupportedMetadata => {
                f.write_str("untyped named-component metadata cannot be exported")
            }
            Self::UnsupportedConfiguration(name) => write!(f, "static model cannot retain {name}"),
            Self::Formatting => f.write_str("static process formatting failed"),
        }
    }
}
impl core::error::Error for StaticProcessError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Fixed(error) => Some(error),
            _ => None,
        }
    }
}
impl From<FixedModelError> for StaticProcessError {
    fn from(error: FixedModelError) -> Self {
        Self::Fixed(error)
    }
}

fn policy_matches(value: &Data<'_>, policy: &Data<'_>) -> bool {
    match (value, policy) {
        (Data::Array(values), Data::Array(policies))
        | (Data::Structure(values), Data::Structure(policies)) => {
            values.len() == policies.len()
                && values
                    .iter()
                    .zip(policies)
                    .all(|(v, p)| policy_matches(v, p))
        }
        (Data::Array(_) | Data::Structure(_), _) => false,
        (_, Data::Unsigned(mask)) => mask & !0x70 == 0,
        _ => false,
    }
}
// All accepted policy leaves own only integers; collections recursively own their children.
fn own_policy(policy: Data<'_>) -> Data<'static> {
    match policy {
        Data::Array(values) => Data::Array(values.into_iter().map(own_policy).collect()),
        Data::Structure(values) => Data::Structure(values.into_iter().map(own_policy).collect()),
        Data::Unsigned(mask) => Data::Unsigned(mask),
        _ => unreachable!("policy shape validated"),
    }
}

impl FixedMmsModel {
    /// Construct a fresh process store from static seeds without SCL/XML parsing.
    /// Values, types, named components, trigger masks and remote-write flags are retained.
    /// Identities are caller supplied. Service configuration, substitutions, deadbands,
    /// clocks, datasets, reports, controls and live association state are not part of this format.
    /// MMS value/type decoders retain their ordinary default resource budgets.
    /// # Errors
    /// Invalid identifiers, duplicates, quotas, values, types or trigger masks.
    /// Construction is atomic; input is borrowed only during the call.
    pub fn from_static_process_variables(
        vendor: &[u8],
        model: &[u8],
        revision: &[u8],
        rows: &[StaticProcessVariable<'_>],
        limits: FixedModelLimits,
    ) -> Result<Self, StaticProcessError> {
        if limits.max_variables == 0
            || rows.len() > limits.max_variables
            || limits.max_identifier_length == 0
            || limits.max_identity_length == 0
        {
            return Err(FixedModelError::ResourceLimit("configuration").into());
        }
        for identity in [vendor, model, revision] {
            validate(identity, limits.max_identity_length)?;
        }
        // Validate per-row extents/encodings before cloning any process bytes.
        let mut types = Vec::with_capacity(rows.len());
        for row in rows {
            validate(row.domain, limits.max_identifier_length)?;
            validate(row.item, limits.max_identifier_length)?;
            let value = decode_data(row.encoded_value).map_err(FixedModelError::Data)?;
            types.push(if row.encoded_type.is_empty() {
                None
            } else {
                let (kind, rule) = enum_metadata::decode(row.encoded_type)?;
                if !kind.accepts_value(&value) || rule.as_ref().is_some_and(|r| !r.accepts(&value))
                {
                    return Err(FixedModelError::InvalidComponentSchema.into());
                }
                Some((kind, rule))
            });
            if !row.encoded_triggers.is_empty() {
                let policy = decode_data(row.encoded_triggers).map_err(FixedModelError::Data)?;
                if !policy_matches(&value, &policy) {
                    return Err(FixedModelError::InvalidComponentSchema.into());
                }
            }
        }
        let variables = rows
            .iter()
            .map(|row| FixedVariable {
                domain: row.domain.to_vec(),
                item: row.item.to_vec(),
                encoded_value: row.encoded_value.to_vec(),
            })
            .collect();
        let mut result = Self::new_variables(vendor, model, revision, variables, limits)?;
        for (index, (row, metadata)) in rows.iter().zip(types).enumerate() {
            if let Some((description, rule)) = metadata {
                result.set_variable_type(
                    ObjectName::DomainSpecific {
                        domain_id: row.domain,
                        item_id: row.item,
                    },
                    description,
                )?;
                result.enum_rules[index] = rule;
            }
            if !row.encoded_triggers.is_empty() {
                result.trigger_policies[index] = Some(own_policy(
                    decode_data(row.encoded_triggers).map_err(FixedModelError::Data)?,
                ));
            }
            result.remote_writable[index] = row.remote_writable;
        }
        Ok(result)
    }

    /// Emit deterministic Rust or C11 process seed tables from current physical values.
    /// Rust tables directly use [`StaticProcessVariable`]; C tables use pointer/length fields
    /// and include the library C ABI header for the shared row layout.
    /// Values are materialized before export; neither table contains XML or reparses SCL.
    /// This exports process data only, not server/service state. Call before serving for
    /// initial-value artifacts. Caller controls output size; no file or network I/O occurs.
    /// # Errors
    /// Output quota, malformed metadata or untyped named-component schemas.
    pub fn generate_static_process_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut output = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        match language {
            Language::Rust => output.push("// Generated process seeds; no XML loading.\nuse openiec61850_server::fixed_model::StaticProcessVariable;\n")?,
            Language::C => output.push("/* Generated process seeds; no XML loading. */\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include \"openiec61850.h\"\ntypedef OpenIec61850StaticProcessVariable openiec61850_static_process_variable;\n")?,
        }
        let mut metadata_lengths = Vec::with_capacity(self.variables.len());
        // Emit one blob per field: numeric bytes preserve binary data and avoid string escaping.
        for (index, variable) in self.variables.iter().enumerate() {
            if self.variable_types[index].is_none() && !self.component_schemas[index].is_empty() {
                return Err(StaticProcessError::UnsupportedMetadata);
            }
            let encoded_type = self.variable_types[index]
                .as_ref()
                .map(|kind| enum_metadata::encode(kind, self.enum_rules[index].as_ref()))
                .transpose()?
                .unwrap_or_default();
            let mut encoded_triggers = Vec::new();
            if let Some(policy) = &self.trigger_policies[index] {
                encode_data(policy, &mut encoded_triggers).map_err(FixedModelError::Data)?;
            }
            let initial = self.static_log_value(index)?;
            let value = initial.as_deref().unwrap_or(&variable.encoded_value);
            metadata_lengths.push((encoded_type.len(), encoded_triggers.len(), value.len()));
            for (field, bytes) in [
                ("domain", variable.domain.as_slice()),
                ("item", &variable.item),
                ("value", value),
                ("type", &encoded_type),
                ("triggers", &encoded_triggers),
            ] {
                output.blob(language, index, field, bytes)?;
            }
        }
        match language {
            Language::Rust => output.push("pub static PROCESS_VARIABLES: &[StaticProcessVariable<'static>] = &[\n")?,
            Language::C => output.push("static const openiec61850_static_process_variable openiec61850_process_variables[] = {\n")?,
        }
        if self.variables.is_empty() && language == Language::C {
            output.push("{ NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0, false },\n")?;
        }
        for (index, (variable, (type_len, triggers_len, value_len))) in
            self.variables.iter().zip(metadata_lengths).enumerate()
        {
            match language {
                Language::Rust => output.line(format_args!("StaticProcessVariable {{ domain: PROCESS_{index}_domain, item: PROCESS_{index}_item, encoded_value: PROCESS_{index}_value, encoded_type: PROCESS_{index}_type, encoded_triggers: PROCESS_{index}_triggers, remote_writable: {} }},", self.remote_writable[index]))?,
                Language::C => output.line(format_args!("{{ PROCESS_{index}_domain, {}, PROCESS_{index}_item, {}, PROCESS_{index}_value, {}, PROCESS_{index}_type, {}, PROCESS_{index}_triggers, {}, {} }},", variable.domain.len(), variable.item.len(), value_len, type_len, triggers_len, self.remote_writable[index]))?,
            }
        }
        output.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            output.line(format_args!(
                "static const size_t openiec61850_process_variable_count = {};",
                self.variables.len()
            ))?;
        }
        Ok(output.text)
    }
}

pub(super) struct Source {
    pub(super) text: String,
    pub(super) limit: usize,
}
impl Source {
    pub(super) fn push(&mut self, text: &str) -> Result<(), StaticProcessError> {
        if self.text.len().saturating_add(text.len()) > self.limit {
            return Err(StaticProcessError::OutputLimit(self.limit));
        }
        self.text.push_str(text);
        Ok(())
    }
    pub(super) fn line(&mut self, arguments: fmt::Arguments<'_>) -> Result<(), StaticProcessError> {
        let mut line = String::new();
        line.write_fmt(arguments)
            .map_err(|_| StaticProcessError::Formatting)?;
        line.push('\n');
        self.push(&line)
    }
    pub(super) fn blob(
        &mut self,
        language: Language,
        index: usize,
        field: &str,
        bytes: &[u8],
    ) -> Result<(), StaticProcessError> {
        match language {
            Language::Rust => self.line(format_args!(
                "#[allow(non_upper_case_globals)] static PROCESS_{index}_{field}: &[u8] = &["
            ))?,
            Language::C => self.line(format_args!(
                "static const uint8_t PROCESS_{index}_{field}[] = {{"
            ))?,
        }
        if bytes.is_empty() && language == Language::C {
            self.push("0,")?;
        }
        for byte in bytes {
            self.line(format_args!("{byte},"))?;
        }
        self.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })
    }
}

mod data_sets;
mod deadbands;
mod model_source;
pub use deadbands::StaticDeadband;
mod substitutions;
pub use substitutions::StaticSubstitution;
mod journals;
pub use journals::StaticJournal;
mod log_controls;
pub use log_controls::StaticLogControl;
mod tracking;
pub use tracking::StaticServiceTracking;
mod branch_policy;
mod files;
pub use files::{StaticFileService, StaticFileServiceProfile};
mod controls;
pub use controls::{StaticControl, StaticControlHandler};
mod reports;
pub use reports::StaticReportControl;
mod settings;
pub use settings::{StaticSettingGroup, StaticSettingHandler};
#[cfg(test)]
mod tests;
