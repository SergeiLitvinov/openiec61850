//! Rust configuration tables, excluding editable/session/application state.
use super::super::{GeneratorLimits, Language, Source, StaticProcessError};
use super::{FixedMmsModel, FixedModelError};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

impl FixedMmsModel {
    /// Export committed setting groups, active selection, SG/SE bindings and limits as Rust.
    /// Stable control-name ordering preserves group and member order. Working edits,
    /// owners, deadlines, activation timestamps and application handlers are excluded.
    /// Load process seeds first, then `STATIC_SETTINGS` using explicit owned handlers
    /// and an input budget, before installing reports/logs or admitting clients.
    /// This method generates Rust; [`Self::generate_static_setting_c_source`] uses the C ABI profile.
    /// # Errors
    /// Output quota, invalid model references or shapes outside static loader ceilings.
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered output pass with explicit source quota"
    )]
    pub fn generate_static_setting_source(
        &self,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push("// Generated committed setting configuration; no edit/session/application state.\nuse openiec61850_server::fixed_model::StaticSettingGroup;\n")?;
        let mut rows = Vec::new();
        for settings in &self.settings {
            let configuration = settings
                .configuration()
                .ok_or(FixedModelError::InvalidComponentSchema)?;
            let field = self
                .variables
                .get(configuration.field)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let item = field
                .item
                .strip_suffix(b"$NumOfSG")
                .ok_or(FixedModelError::InvalidIdentifier)?;
            rows.push((field.domain.as_slice(), item, configuration));
        }
        rows.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        if rows.len() > 64 {
            return Err(FixedModelError::ResourceLimit("static setting configuration").into());
        }
        if !rows.is_empty() {
            source.push("use openiec61850_server::setting_group::SettingGroupLimits;\n")?;
        }
        let mut members = 0usize;
        let mut values = 0usize;
        for (index, (domain, item, configuration)) in rows.iter().enumerate() {
            let core = configuration.core;
            let bindings = configuration.bindings;
            if core.group_count() > 64 || bindings.is_empty() || bindings.len() > 4096 {
                return Err(FixedModelError::InvalidComponentSchema.into());
            }
            members = members
                .checked_add(bindings.len())
                .filter(|n| *n <= 65536)
                .ok_or(FixedModelError::ResourceLimit("static setting bindings"))?;
            source.blob(Language::Rust, index, "setting_domain", domain)?;
            source.blob(Language::Rust, index, "setting_item", item)?;
            source.line(format_args!(
                "static SETTING_{index}_BINDINGS: &[(&str, &str)] = &["
            ))?;
            for (sg, se) in bindings {
                let reference = |position: usize| -> Result<String, FixedModelError> {
                    let variable = self
                        .variables
                        .get(position)
                        .ok_or(FixedModelError::InvalidIdentifier)?;
                    let domain = core::str::from_utf8(&variable.domain)
                        .map_err(|_| FixedModelError::InvalidIdentifier)?;
                    let item = core::str::from_utf8(&variable.item)
                        .map_err(|_| FixedModelError::InvalidIdentifier)?;
                    Ok(format!("{domain}/{item}"))
                };
                source.line(format_args!(
                    "({:?}, {:?}),",
                    reference(*sg)?,
                    reference(*se)?
                ))?;
            }
            source.push("];\n")?;
            for group in 1..=core.group_count() {
                let committed = core
                    .committed_values(group)
                    .ok_or(FixedModelError::InvalidComponentSchema)?;
                if committed.len() != bindings.len() {
                    return Err(FixedModelError::InvalidComponentSchema.into());
                }
                values = values
                    .checked_add(committed.len())
                    .filter(|n| *n <= 65536)
                    .ok_or(FixedModelError::ResourceLimit("static setting values"))?;
                for (member, bytes) in committed.iter().enumerate() {
                    source.blob(
                        Language::Rust,
                        index,
                        &format!("setting_value_{group}_{member}"),
                        bytes,
                    )?;
                }
                source.line(format_args!(
                    "static SETTING_{index}_GROUP_{group}: &[&[u8]] = &["
                ))?;
                for member in 0..committed.len() {
                    source.line(format_args!(
                        "PROCESS_{index}_setting_value_{group}_{member},"
                    ))?;
                }
                source.push("];\n")?;
            }
            source.line(format_args!(
                "static SETTING_{index}_GROUPS: &[&[&[u8]]] = &["
            ))?;
            for group in 1..=core.group_count() {
                source.line(format_args!("SETTING_{index}_GROUP_{group},"))?;
            }
            source.push("];\n")?;
        }
        source.push("pub static STATIC_SETTINGS: &[StaticSettingGroup<'static>] = &[\n")?;
        for (index, (_, _, configuration)) in rows.iter().enumerate() {
            source.line(format_args!("StaticSettingGroup {{ domain: PROCESS_{index}_setting_domain, item: PROCESS_{index}_setting_item, active_group: {}, bindings: SETTING_{index}_BINDINGS, groups: SETTING_{index}_GROUPS, limits: {:?} }},",configuration.core.active_group(),configuration.core.limits()))?;
        }
        source.push("];\n")?;
        Ok(source.text)
    }
}
