//! Deterministic Rust policies; no saved selection, command or actuation handler.
use super::super::{GeneratorLimits, Language, Source, StaticProcessError};
use super::{FixedMmsModel, FixedModelError, StaticControl, validate};
use crate::control::ControlModel;
use alloc::string::String;
use alloc::vec::Vec;

impl FixedMmsModel {
    /// Export control configuration as Rust STATIC_CONTROLS in stable domain/item order.
    /// Load after process seeds with explicit owned actuation handlers. New controls start
    /// idle: selections, owners, pending/scheduled commands, diagnostics, termination and
    /// application state are excluded. Physical actuation handlers are supplied separately.
    /// # Errors
    /// Output quota, invalid references or policy outside static construction bounds,
    /// or a current CF.ctlModel value inconsistent with the attached policy.
    pub fn generate_static_control_source(
        &self,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push("// Generated control configuration; no command/session/application state.\nuse openiec61850_server::fixed_model::StaticControl;\n")?;
        let rows = self.static_control_rows()?;
        if !rows.is_empty() {
            source.push("use openiec61850_server::control::{ControlModel, ControlPolicy};\n")?;
        }
        for (index, row) in rows.iter().enumerate() {
            source.blob(Language::Rust, index, "control_domain", row.domain)?;
            source.blob(Language::Rust, index, "control_item", row.item)?;
        }
        source.push("pub static STATIC_CONTROLS: &[StaticControl<'static>] = &[\n")?;
        for (index, row) in rows.iter().enumerate() {
            let p = row.policy;
            source.line(format_args!("StaticControl {{ domain: PROCESS_{index}_control_domain, item: PROCESS_{index}_control_item, policy: ControlPolicy {{ model: ControlModel::{:?}, selection_timeout: {}, max_value_size: {}, max_origin_size: {}, cancel_scheduled_on_disconnect: {} }} }},", p.model, p.selection_timeout, p.max_value_size, p.max_origin_size, p.cancel_scheduled_on_disconnect))?;
        }
        source.push("];\n")?;
        Ok(source.text)
    }
    pub(super) fn static_control_rows(&self) -> Result<Vec<StaticControl<'_>>, StaticProcessError> {
        let mut rows = Vec::new();
        for control in &self.controls {
            let (oper, policy) = control.configuration();
            let variable = self
                .variables
                .get(oper)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let item = variable
                .item
                .strip_suffix(b"$Oper")
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let row = StaticControl {
                domain: &variable.domain,
                item,
                policy,
            };
            validate(&row)?;
            let mut parts = item.split(|byte| *byte == b'$');
            let node = parts.next().ok_or(FixedModelError::InvalidIdentifier)?;
            if parts.next() != Some(b"CO") {
                return Err(FixedModelError::InvalidIdentifier.into());
            }
            let mut cf = [node, b"$CF"].concat();
            for part in parts {
                cf.push(b'$');
                cf.extend_from_slice(part);
            }
            cf.extend_from_slice(b"$ctlModel");
            let position = self
                .position(super::super::ObjectName::DomainSpecific {
                    domain_id: row.domain,
                    item_id: &cf,
                })
                .ok_or(FixedModelError::InvalidIdentifier)?;
            let expected = match policy.model {
                ControlModel::Direct => 1,
                ControlModel::SelectBeforeOperate => 2,
                ControlModel::DirectEnhanced => 3,
                ControlModel::SelectBeforeOperateEnhanced => 4,
            };
            if super::super::decode_data(&self.variables[position].encoded_value)
                .map_err(FixedModelError::Data)?
                != super::super::Data::Integer(expected)
            {
                return Err(FixedModelError::InvalidComponentSchema.into());
            }
            rows.push(row);
        }
        if rows.len() > 128 {
            return Err(FixedModelError::ResourceLimit("static control configuration").into());
        }
        rows.sort_by(|a, b| (a.domain, a.item).cmp(&(b.domain, b.item)));
        Ok(rows)
    }
}
