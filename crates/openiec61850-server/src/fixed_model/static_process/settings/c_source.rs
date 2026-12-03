//! C ABI tables with explicit application callbacks supplied separately at import.
use super::super::{GeneratorLimits, Language, Source, StaticProcessError};
use super::{FixedMmsModel, FixedModelError, SettingGroupLimits};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

impl FixedMmsModel {
    /// Export committed SGCB configuration as C11/C++17 ABI tables, no callbacks/session state.
    /// Values use group-major binding order. Supply explicit activation entries at import;
    /// load process first, settings before reports/logs and clients. Engine limits and
    /// identifier widths must fit the bounded C setting profile.
    /// # Errors
    /// Output quota, invalid references/shapes, identifiers or limits beyond the C profile.
    #[allow(
        clippy::too_many_lines,
        reason = "bounded ordered C serialization with explicit ABI profile checks"
    )]
    pub fn generate_static_setting_c_source(
        &self,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push("/* Generated committed settings; callbacks supplied separately. */\n#include \"openiec61850.h\"\n")?;
        let mut rows = Vec::new();
        for setting in &self.settings {
            let row = setting
                .configuration()
                .ok_or(FixedModelError::InvalidComponentSchema)?;
            let field = self
                .variables
                .get(row.field)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let item = field
                .item
                .strip_suffix(b"$NumOfSG")
                .ok_or(FixedModelError::InvalidIdentifier)?;
            rows.push((field.domain.as_slice(), item, row));
        }
        rows.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        if rows.len() > 64 {
            return Err(FixedModelError::ResourceLimit("C setting controls").into());
        }
        let mut members = 0usize;
        let mut values = 0usize;
        for (index, (domain, item, row)) in rows.iter().enumerate() {
            let l = row.core.limits();
            let max = SettingGroupLimits::default();
            for (actual, ceiling) in [
                (l.max_groups, max.max_groups),
                (l.max_settings_per_group, max.max_settings_per_group),
                (l.max_value_octets, max.max_value_octets),
                (l.max_total_octets, max.max_total_octets),
            ] {
                if actual == 0 || actual > ceiling {
                    return Err(FixedModelError::ResourceLimit("C setting limits").into());
                }
            }
            if l.edit_timeout == 0
                || l.max_total_octets < l.max_value_octets
                || row.bindings.is_empty()
                || row.bindings.len() > 4096
                || row.core.group_count() > 64
            {
                return Err(FixedModelError::InvalidComponentSchema.into());
            }
            members = members
                .checked_add(row.bindings.len())
                .filter(|n| *n <= 65536)
                .ok_or(FixedModelError::ResourceLimit("C setting bindings"))?;
            super::super::validate(domain, 256)?;
            super::super::validate(item, 256)?;
            source.blob(Language::C, index, "setting_domain", domain)?;
            source.blob(Language::C, index, "setting_item", item)?;
            let mut lengths = Vec::new();
            for (binding, (sg, se)) in row.bindings.iter().enumerate() {
                let mut sizes = [0; 2];
                for (which, (position, name)) in [(*sg, "sg"), (*se, "se")].iter().enumerate() {
                    let variable = self
                        .variables
                        .get(*position)
                        .ok_or(FixedModelError::InvalidIdentifier)?;
                    let bytes =
                        [variable.domain.as_slice(), b"/", variable.item.as_slice()].concat();
                    super::super::validate(&bytes, 513)?;
                    sizes[which] = bytes.len();
                    source.blob(
                        Language::C,
                        index,
                        &format!("setting_{name}_{binding}"),
                        &bytes,
                    )?;
                }
                lengths.push(sizes);
            }
            source.line(format_args!(
                "static const OpenIec61850SettingBinding SETTING_{index}_BINDINGS[] = {{"
            ))?;
            for (binding, sizes) in lengths.iter().enumerate() {
                source.line(format_args!("{{ {{ PROCESS_{index}_setting_sg_{binding}, {} }}, {{ PROCESS_{index}_setting_se_{binding}, {} }} }},",sizes[0],sizes[1]))?;
            }
            source.push("};\n")?;
            for group in 1..=row.core.group_count() {
                let committed = row
                    .core
                    .committed_values(group)
                    .ok_or(FixedModelError::InvalidComponentSchema)?;
                if committed.len() != row.bindings.len() {
                    return Err(FixedModelError::InvalidComponentSchema.into());
                }
                values = values
                    .checked_add(committed.len())
                    .filter(|n| *n <= 65536)
                    .ok_or(FixedModelError::ResourceLimit("C setting values"))?;
                for (member, bytes) in committed.iter().enumerate() {
                    source.blob(
                        Language::C,
                        index,
                        &format!("setting_value_{group}_{member}"),
                        bytes,
                    )?;
                }
            }
            source.line(format_args!(
                "static const OpenIec61850Bytes SETTING_{index}_VALUES[] = {{"
            ))?;
            for group in 1..=row.core.group_count() {
                for (member, bytes) in row
                    .core
                    .committed_values(group)
                    .ok_or(FixedModelError::InvalidComponentSchema)?
                    .iter()
                    .enumerate()
                {
                    source.line(format_args!(
                        "{{ PROCESS_{index}_setting_value_{group}_{member}, {} }},",
                        bytes.len()
                    ))?;
                }
            }
            source.push("};\n")?;
        }
        source.push(
            "static const OpenIec61850StaticSettingGroup openiec61850_static_settings[] = {\n",
        )?;
        if rows.is_empty() {
            source.push(
                "{ { NULL, 0 }, { NULL, 0 }, NULL, 0, NULL, 0, 0, 0, { 0, 0, 0, 0, 0 } },\n",
            )?;
        }
        for (index, (domain, item, row)) in rows.iter().enumerate() {
            let l = row.core.limits();
            source.line(format_args!("{{ {{ PROCESS_{index}_setting_domain, {} }}, {{ PROCESS_{index}_setting_item, {} }}, SETTING_{index}_BINDINGS, {}, SETTING_{index}_VALUES, {}, {}, {}, {{ {}, {}, {}, {}, {}ULL }} }},",domain.len(),item.len(),row.bindings.len(),row.bindings.len()*usize::from(row.core.group_count()),row.core.group_count(),row.core.active_group(),l.max_groups,l.max_settings_per_group,l.max_value_octets,l.max_total_octets,l.edit_timeout))?;
        }
        source.push("};\n")?;
        source.line(format_args!(
            "static const size_t openiec61850_static_setting_count = {};",
            rows.len()
        ))?;
        Ok(source.text)
    }
}
