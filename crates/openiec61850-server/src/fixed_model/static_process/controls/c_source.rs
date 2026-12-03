//! Control policies for the bounded C ABI; actuation remains application supplied.
use super::super::{GeneratorLimits, Language, Source, StaticProcessError};
use super::FixedMmsModel;
use crate::control::ControlModel;
use alloc::string::String;

impl FixedMmsModel {
    /// Export C11/C++17 control rows in stable domain/item order, excluding handlers and
    /// live state. Load after process seeds with a separate actuation entry per row.
    /// # Errors
    /// Output quota, invalid references/policies or inconsistent current CF.ctlModel.
    pub fn generate_static_control_c_source(
        &self,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let rows = self.static_control_rows()?;
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push("/* Generated control policies; callbacks supplied separately. */\n#include \"openiec61850.h\"\n")?;
        for (index, row) in rows.iter().enumerate() {
            source.blob(Language::C, index, "control_domain", row.domain)?;
            source.blob(Language::C, index, "control_item", row.item)?;
        }
        source
            .push("static const OpenIec61850StaticControl openiec61850_static_controls[] = {\n")?;
        if rows.is_empty() {
            source.push("{ { NULL, 0 }, { NULL, 0 }, { 0, 0, 0, 0, 0 } },\n")?;
        }
        for (index, row) in rows.iter().enumerate() {
            let p = row.policy;
            let mode = match p.model {
                ControlModel::Direct => 1,
                ControlModel::SelectBeforeOperate => 2,
                ControlModel::DirectEnhanced => 3,
                ControlModel::SelectBeforeOperateEnhanced => 4,
            };
            source.line(format_args!("{{ {{ PROCESS_{index}_control_domain, {} }}, {{ PROCESS_{index}_control_item, {} }}, {{ {}, {}ULL, {}, {}, {} }} }},", row.domain.len(), row.item.len(), mode, p.selection_timeout, p.max_value_size, p.max_origin_size, u8::from(p.cancel_scheduled_on_disconnect)))?;
        }
        source.push("};\n")?;
        source.line(format_args!(
            "static const size_t openiec61850_static_control_count = {};",
            rows.len()
        ))?;
        Ok(source.text)
    }
}
