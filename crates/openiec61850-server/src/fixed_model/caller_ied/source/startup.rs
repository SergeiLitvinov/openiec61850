//! Typed entry points over original initializers, with explicit application memory and policies.
use super::{CallerIedPlan, Source, StaticProcessError};
impl CallerIedPlan {
    pub(super) fn startup_source(&self, out: &mut Source) -> Result<(), StaticProcessError> {
        out.push(
            "/// Minimum initial encoded lengths, not runtime growth capacities or total RAM.\n",
        )?;
        out.line(format_args!(
            "pub const PROCESS_INITIAL_CAPACITIES: [usize; PROCESS_COUNT] = {:?};",
            self.rows
                .iter()
                .map(|r| r.value.len())
                .collect::<alloc::vec::Vec<_>>()
        ))?;
        for (name, count) in [
            ("DATA_SET_COUNT", self.data_sets.len()),
            ("REPORT_COUNT", self.reports.len()),
            ("LOG_COUNT", self.logs.len()),
            ("JOURNAL_COUNT", self.journals.len()),
            ("SETTING_COUNT", self.settings.len()),
        ] {
            out.line(format_args!("pub const {name}: usize = {count};"))?;
        }
        out.push(r#"
/// Initialize every original process row atomically; failure recovers untouched buffers.
/// Attach the returned rows with the same limits.model before installing services.
#[allow(clippy::result_large_err, reason = "Recover every original caller buffer without allocation")]
pub fn initialize_process<'m>(
    buffers: [&'m mut [u8]; PROCESS_COUNT],
    limits: openiec61850_mms::server::CallerMmsInitializationLimits,
) -> Result<[openiec61850_mms::server::CallerMmsVariable<'static,'static,'m>;PROCESS_COUNT],openiec61850_mms::server::CallerMmsInitializationFailure<'m,PROCESS_COUNT>> {
    openiec61850_mms::server::initialize_caller_model(&PROCESS_SEEDS,buffers,limits)
}
/// Install every original static dataset in one registry transaction after model attachment.
/// No report enabling, live history restoration or peer authority is implicit.
#[allow(clippy::too_many_arguments, reason = "Independent original stores, quotas and staging")]
pub fn install_data_sets(
    model: &openiec61850_mms::server::CallerMmsModel<'_,'_,'_,'_>,
    registry: &mut openiec61850_mms::server::CallerNamedListRegistry<'_,'_>,
    variables: openiec61850_mms::variable_access::VariableAccessLimits,
    types: openiec61850_mms::variable_access::type_description::TypeLimits,
    read: openiec61850_mms::server::CallerMmsReadLimits,
    maximum: usize,
    staging: &mut [openiec61850_mms::server::CallerNamedListUpdateSlot<'_>],
    output: &mut [Option<openiec61850_mms::server::CallerNamedListIdentity>],
) -> Result<usize,openiec61850_mms::server::CallerMmsServiceInstallationError> {
    openiec61850_mms::server::install_caller_data_sets(&DATA_SET_SEEDS,model,registry,variables,types,read,maximum,staging,output)
}
"#)?;
        for i in 0..self.controls.len() {
            out.line(format_args!(r"
/// Install original CO endpoint {i}; actuator policy and all retained buffers are explicit.
pub fn install_control_{i}<'out,'name:'out,'memory>(
    model: &openiec61850_mms::server::CallerMmsModel<'_,'name,'_,'_>,
    references: &'out mut [u8],
    installation: openiec61850_mms::server::control_service::ControlPlanInstallation<'memory>,
    limits: openiec61850_mms::server::control_service::ControlBindingPlanLimits,
) -> Result<openiec61850_mms::server::control_service::CallerMmsControlService<'out,'memory>,openiec61850_mms::server::control_service::ControlBindingPlanError> {{
    openiec61850_mms::server::control_service::ControlBindingPlan::attach(control_{i}::CONTROL_ATTRIBUTES,control_{i}::CONTROL_MODE,limits)?.install(model,references,installation)
}}
"))?;
        }
        out.push(r#"
/// Install the whole original CO table; failure returns every application resource for retry.
#[allow(clippy::result_large_err, reason = "Recover original caller memory without allocation")]
pub fn install_controls<'out,'name:'out,'memory>(
    model: &openiec61850_mms::server::CallerMmsModel<'_,'name,'_,'_>,
    references: [&'out mut [u8];CONTROL_COUNT],
    installations: [openiec61850_mms::server::control_service::ControlPlanInstallation<'memory>;CONTROL_COUNT],
    limits: openiec61850_mms::server::control_service::ControlBindingPlanLimits,
) -> Result<[openiec61850_mms::server::control_service::CallerMmsControlService<'out,'memory>;CONTROL_COUNT],openiec61850_mms::server::control_service::ControlPlansStartupFailure<'out,'memory,CONTROL_COUNT>> {
"#)?;
        if self.controls.is_empty() {
            out.push("let _ = limits;\n")?;
        }
        for i in 0..self.controls.len() {
            out.line(format_args!(r"let plan_{i} = match openiec61850_mms::server::control_service::ControlBindingPlan::attach(control_{i}::CONTROL_ATTRIBUTES,control_{i}::CONTROL_MODE,limits) {{
    Ok(plan) => plan,
    Err(error) => return Err(openiec61850_mms::server::control_service::ControlPlansStartupFailure{{index:{i},error,references,installations}}),
}};"))?;
        }
        out.push("let plans = [")?;
        for i in 0..self.controls.len() {
            out.line(format_args!("plan_{i},"))?;
        }
        out.push("];\nopeniec61850_mms::server::control_service::install_control_plans(&plans,model,references,installations)\n}\n")?;
        self.memory_source(out)?;
        Ok(())
    }

    fn memory_source(&self, out: &mut Source) -> Result<(), StaticProcessError> {
        out.push("/// Exact initial Data lengths, excluding schemas, stack and runtime growth.\n")?;
        out.line(format_args!(
            "pub const PROCESS_INITIAL_BYTES: usize = {};",
            self.rows.iter().map(|r| r.value.len()).sum::<usize>()
        ))?;
        out.line(format_args!("/// Canonical domain/Oper reference storage per control, in source order.\npub const CONTROL_REFERENCE_CAPACITIES: [usize;CONTROL_COUNT] = {:?};",self.controls.iter().map(|c| c.attributes().find(|a|a.role==openiec61850_mms::server::control_service::ControlBindingRole::Operate).map_or(0, |a| match a.name { openiec61850_mms::variable_access::ObjectName::DomainSpecific{domain_id,item_id} => domain_id.len()+1+item_id.len(),_=>0})).collect::<alloc::vec::Vec<_>>()))?;
        out.line(format_args!("/// Change-buffer member cardinalities per report, not byte capacities.\npub const REPORT_MEMBER_COUNTS: [usize;REPORT_COUNT] = {:?};",self.reports.iter().map(|r|r.references.len()).collect::<alloc::vec::Vec<_>>()))?;
        out.line(format_args!("/// Committed plus private working value slots per SGCB.\npub const SETTING_STORAGE_COUNTS: [usize;SETTING_COUNT] = {:?};", self.settings.iter().map(|s|s.groups.len()+s.bindings.len()).collect::<alloc::vec::Vec<_>>()))?;
        out.line(format_args!("/// Model writes required by each original SGCB activation.\npub const SETTING_ACTIVATION_COUNTS: [usize;SETTING_COUNT] = {:?};", self.settings.iter().map(|s|s.bindings.len()+2).collect::<alloc::vec::Vec<_>>()))?;
        Ok(())
    }
}
