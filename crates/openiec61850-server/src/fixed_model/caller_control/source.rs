//! Freestanding Rust declarations; no heap-backed server dependency in the generated artifact.
use super::CallerControlPlan;
use crate::fixed_model::{StaticProcessError, static_process::Source};
use alloc::string::String;
use openiec61850_scl::generator::{GeneratorLimits, Language};
impl CallerControlPlan {
    /// Generate immutable Rust attribute/schema declarations and the source control model.
    /// The artifact references only openiec61850-mms. On the target, attach CONTROL_ATTRIBUTES
    /// with explicit ControlBindingPlanLimits, then bind the actual caller model. Process values,
    /// authority, limits, live state and callbacks are deliberately application inputs.
    /// No generated artifact is certified normative IEC source or authenticated engineering.
    /// # Errors
    /// Complete output quota or bounded source formatting fails; no partial source returned.
    pub fn generate_rust_source(
        &self,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut out = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        out.push("// Generated immutable control declarations; no process/session/permission state.\nuse openiec61850_mms::server::{control::ControlModel, control_service::{ControlBindingPlanAttribute, ControlBindingRole}};\nuse openiec61850_mms::variable_access::ObjectName;\n")?;
        for (index, row) in self.attributes.iter().enumerate() {
            out.blob(Language::Rust, index, "control_domain", &row.domain)?;
            out.blob(Language::Rust, index, "control_item", &row.item)?;
            out.blob(Language::Rust, index, "control_schema", &row.schema)?;
        }
        out.line(format_args!(
            "pub const CONTROL_MODE: ControlModel = ControlModel::{:?};",
            self.mode
        ))?;
        out.push("pub const CONTROL_ATTRIBUTES: &[ControlBindingPlanAttribute<'static>] = &[\n")?;
        for (index, row) in self.attributes.iter().enumerate() {
            out.line(format_args!("ControlBindingPlanAttribute {{ role: ControlBindingRole::{:?}, name: ObjectName::DomainSpecific {{ domain_id: PROCESS_{index}_control_domain, item_id: PROCESS_{index}_control_item }}, encoded_type: PROCESS_{index}_control_schema }},",row.role))?;
        }
        out.push("];\n")?;
        Ok(out.text)
    }
}
