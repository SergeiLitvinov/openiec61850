//! Static data-set configuration through the existing bounded MMS definition codec.
use super::super::{object_name_from_reference, object_reference};
use super::{
    FixedMmsModel, FixedModelError, GeneratorLimits, Language, Source, StaticProcessError,
};
use crate::{
    data_set::{DataSetMember, DataSetScope},
    report_control::AssociationId,
};
use alloc::string::String;
use alloc::vec::Vec;
use openiec61850_mms::variable_access::{
    AccessResult, NamedVariableListWithAccess, ObjectName, VariableSpecification,
    decode_define_named_variable_list_request_with_access,
    encode_define_named_variable_list_request_with_access,
};

impl FixedMmsModel {
    /// Atomically add a batch of statically configured data sets without SCL parsing.
    /// Inputs are complete MMS DefineNamedVariableList requests; invoke IDs are ignored.
    /// Name/member order and AlternateAccess selections are preserved. Every member must
    /// resolve through local model reads. Association-specific names are rejected.
    /// Existing static/dynamic sets and registry quotas are preserved; duplicate names fail.
    /// # Errors
    /// Invalid/unresolved definitions, duplicates, unsupported selections or resource limits.
    /// At most 4096 definitions, 65536 bytes each, and a caller budget of 1..8 MiB.
    /// The registry is unchanged on any failure; no input references are retained.
    pub fn apply_static_data_sets(
        &mut self,
        definitions: &[&[u8]],
        max_total_octets: usize,
    ) -> Result<(), FixedModelError> {
        if !(1..=8 * 1024 * 1024).contains(&max_total_octets) || definitions.len() > 4096 {
            return Err(FixedModelError::ResourceLimit(
                "static data-set configuration",
            ));
        }
        let mut total = 0usize;
        for bytes in definitions {
            total = total
                .checked_add(bytes.len())
                .ok_or(FixedModelError::ResourceLimit("static data-set bytes"))?;
            if bytes.len() > 65536 || total > max_total_octets {
                return Err(FixedModelError::ResourceLimit("static data-set bytes"));
            }
        }
        if definitions.is_empty() {
            return Ok(());
        }
        let mut registry = self.data_sets.clone();
        for bytes in definitions {
            let (_, definition) = decode_define_named_variable_list_request_with_access(bytes)
                .map_err(FixedModelError::VariableAccess)?;
            if matches!(definition.name, ObjectName::AssociationSpecific(_)) {
                return Err(FixedModelError::InvalidIdentifier);
            }
            let reference =
                object_reference(definition.name).ok_or(FixedModelError::InvalidIdentifier)?;
            let mut members = Vec::with_capacity(definition.variables.len());
            for spec in &definition.variables {
                if !matches!(spec.name, ObjectName::DomainSpecific { .. })
                    || !matches!(self.read_local(spec), AccessResult::Success(_))
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                members.push(
                    DataSetMember::new(
                        object_reference(spec.name).ok_or(FixedModelError::InvalidIdentifier)?,
                        spec.alternate_access.as_ref(),
                    )
                    .map_err(FixedModelError::DataSet)?,
                );
            }
            registry
                .define_static_with_access(reference, members)
                .map_err(FixedModelError::DataSet)?;
        }
        self.data_sets = registry;
        Ok(())
    }

    /// Export static data sets as deterministic Rust/C byte tables, without XML.
    /// Uses the MMS definition codec, preserving ordered members and selections.
    /// Dynamic association-owned sets are excluded. Rust output is `STATIC_DATA_SETS`
    /// (`&[&[u8]]`); C output uses `OpenIec61850Bytes` rows and a separate count.
    /// Import after process seeds via apply_static_data_sets or the equivalent C ABI.
    /// # Errors
    /// Output quota, unsupported scope/reference, or codec/definition resource limits.
    pub fn generate_static_data_set_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut output = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        output.push(match language {
            Language::Rust => "// Generated static data sets; no XML loading.\n",
            Language::C => {
                "/* Generated static data sets; no XML loading. */\n#include \"openiec61850.h\"\n"
            }
        })?;
        let mut lengths = Vec::new();
        let mut total = 0usize;
        for set in self
            .data_sets
            .visible(AssociationId(0))
            .filter(|set| set.scope == DataSetScope::Static)
        {
            if lengths.len() >= 4096 {
                return Err(FixedModelError::ResourceLimit("static data-set count").into());
            }
            let name = object_name_from_reference(&set.reference)?;
            if matches!(name, ObjectName::AssociationSpecific(_)) {
                return Err(FixedModelError::InvalidIdentifier.into());
            }
            let variables = set
                .members_with_access()
                .map(|(member, access)| {
                    let spec = VariableSpecification {
                        name: object_name_from_reference(member)?,
                        alternate_access: access,
                    };
                    if !matches!(spec.name, ObjectName::DomainSpecific { .. })
                        || !matches!(self.read_local(&spec), AccessResult::Success(_))
                    {
                        return Err(FixedModelError::InvalidComponentSchema);
                    }
                    Ok(spec)
                })
                .collect::<Result<Vec<_>, FixedModelError>>()?;
            let mut encoded = Vec::new();
            encode_define_named_variable_list_request_with_access(
                0,
                &NamedVariableListWithAccess { name, variables },
                &mut encoded,
            )
            .map_err(FixedModelError::VariableAccess)?;
            total = total
                .checked_add(encoded.len())
                .ok_or(FixedModelError::ResourceLimit("static data-set bytes"))?;
            if encoded.len() > 65536 || total > 8 * 1024 * 1024 {
                return Err(FixedModelError::ResourceLimit("static data-set bytes").into());
            }
            output.blob(language, lengths.len(), "dataset", &encoded)?;
            lengths.push(encoded.len());
        }
        output.push(match language {
            Language::Rust => "pub static STATIC_DATA_SETS: &[&[u8]] = &[\n",
            Language::C => "static const OpenIec61850Bytes openiec61850_static_data_sets[] = {\n",
        })?;
        if lengths.is_empty() && language == Language::C {
            output.push("{ NULL, 0 },\n")?;
        }
        for (index, length) in lengths.iter().enumerate() {
            match language {
                Language::Rust => output.line(format_args!("PROCESS_{index}_dataset,"))?,
                Language::C => {
                    output.line(format_args!("{{ PROCESS_{index}_dataset, {length} }},"))?;
                }
            }
        }
        output.push(match language {
            Language::Rust => "];\n",
            Language::C => "};\n",
        })?;
        if language == Language::C {
            output.line(format_args!(
                "static const size_t openiec61850_static_data_set_count = {};",
                lengths.len()
            ))?;
        }
        Ok(output.text)
    }
}
#[cfg(test)]
mod tests;
