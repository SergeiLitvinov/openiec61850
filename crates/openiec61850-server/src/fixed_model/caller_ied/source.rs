//! Single freestanding artifact with original process rows and supported service declarations.
use super::CallerIedPlan;
mod producers;
mod settings;
mod startup;
use crate::fixed_model::{StaticProcessError, static_process::Source};
use alloc::string::String;
use openiec61850_scl::generator::{GeneratorLimits, Language};
impl CallerIedPlan {
    /// Generate resolved process seeds, all static list seeds and CO declaration modules.
    /// PROCESS_COUNT defines the exact caller buffer/row array cardinality. Runtime uses
    /// initialize_caller_model, install_caller_data_sets and control_plans(...).install(...).
    /// No allocator, XML parser, owned server or target-specific driver is referenced. Memory
    /// sizes, policies, associations, poll schedule and hardware handlers remain explicit.
    /// Generated initialize_process/install_data_sets and per-SGCB storage helpers use the
    /// original target initializers. REMAINING_SERVICES counts unsupported source instances.
    /// # Errors
    /// Whole-artifact byte quota/formatting failure; no partial artifact returned.
    pub fn generate_rust_source(
        &self,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut out = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        out.push("// Generated resolved caller IED startup. PROVISIONAL; no authentication or live state.\nuse openiec61850_mms::server::{CallerMmsVariableSeed,CallerMmsDataSetSeed};\nuse openiec61850_mms::variable_access::ObjectName;\n")?;
        for (i, row) in self.rows.iter().enumerate() {
            for (field, bytes) in [
                ("ied_domain", &row.domain),
                ("ied_item", &row.item),
                ("ied_value", &row.value),
                ("ied_schema", &row.schema),
            ] {
                out.blob(Language::Rust, i, field, bytes)?;
            }
        }
        out.line(format_args!(
            "pub const PROCESS_COUNT: usize = {};",
            self.rows.len()
        ))?;
        out.push("pub const PROCESS_SEEDS: [CallerMmsVariableSeed<'static>; PROCESS_COUNT] = [\n")?;
        for (i, row) in self.rows.iter().enumerate() {
            out.line(format_args!("CallerMmsVariableSeed {{name:ObjectName::DomainSpecific{{domain_id:PROCESS_{i}_ied_domain,item_id:PROCESS_{i}_ied_item}},encoded_value:PROCESS_{i}_ied_value,encoded_type:PROCESS_{i}_ied_schema,writable:{}}},",row.writable))?;
        }
        out.push("];\n")?;
        for (i, set) in self.data_sets.iter().enumerate() {
            out.blob(
                Language::Rust,
                i,
                "ied_definition",
                set.encoded_definition(),
            )?;
            for (j, schema) in set.schemas().iter().enumerate() {
                out.blob(Language::Rust, i, &alloc::format!("ied_member_{j}"), schema)?;
            }
            out.line(format_args!("static DATA_SET_TYPES_{i}: &[&[u8]] = &["))?;
            for j in 0..set.schemas().len() {
                out.line(format_args!("PROCESS_{i}_ied_member_{j},"))?;
            }
            out.push("];\n")?;
        }
        out.line(format_args!(
            "pub const DATA_SET_SEEDS: [CallerMmsDataSetSeed<'static>; {}] = [",
            self.data_sets.len()
        ))?;
        for i in 0..self.data_sets.len() {
            out.line(format_args!("CallerMmsDataSetSeed{{encoded_definition:PROCESS_{i}_ied_definition,encoded_types:DATA_SET_TYPES_{i}}},"))?;
        }
        out.push("];\n")?;
        for (i, control) in self.controls.iter().enumerate() {
            out.line(format_args!("pub mod control_{i} {{"))?;
            out.push(&control.generate_rust_source(GeneratorLimits {
                max_output_size: limits.max_output_size.saturating_sub(out.text.len()),
            })?)?;
            out.push("}\n")?;
        }
        out.line(format_args!(
            "pub const CONTROL_COUNT: usize = {};",
            self.controls.len()
        ))?;
        out.push("pub fn control_plans(limits:openiec61850_mms::server::control_service::ControlBindingPlanLimits)->Result<[openiec61850_mms::server::control_service::ControlBindingPlan<'static>;CONTROL_COUNT],openiec61850_mms::server::control_service::ControlBindingPlanError>{\n")?;
        if self.controls.is_empty() {
            out.push("let _ = limits;\n")?;
        }
        out.push("Ok([\n")?;
        for i in 0..self.controls.len() {
            out.line(format_args!("openiec61850_mms::server::control_service::ControlBindingPlan::attach(control_{i}::CONTROL_ATTRIBUTES,control_{i}::CONTROL_MODE,limits)?,"))?;
        }
        out.push("])\n}\n")?;
        self.producer_source(&mut out)?;
        self.setting_source(&mut out)?;
        self.startup_source(&mut out)?;
        out.line(format_args!("pub const REMAINING_SERVICES: [usize;4] = [{},{},{},{}]; // reports, LCBs, journals, setting groups",self.remaining.reports,self.remaining.log_controls,self.remaining.journals,self.remaining.setting_groups))?;
        Ok(out.text)
    }
}
