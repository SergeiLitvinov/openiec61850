//! Freestanding committed setting tables; all working/session state is target-owned.
use super::{CallerIedPlan, Language, Source, StaticProcessError};
impl CallerIedPlan {
    #[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
    pub(super) fn setting_source(&self, out: &mut Source) -> Result<(), StaticProcessError> {
        for (i, s) in self.settings.iter().enumerate() {
            out.line(format_args!("pub mod setting_{i} {{"))?;
            out.push("use openiec61850_mms::{server::{CallerMmsValueSeed,setting_group::{CallerSettingBinding,CallerSettingAttribute,CallerSettingAttributeSeed,CallerSettingGroupSeed}},variable_access::ObjectName};\n")?;
            for (j, b) in s.bindings.iter().enumerate() {
                for (role, bytes) in [
                    ("sg_domain", &b.committed.0),
                    ("sg_item", &b.committed.1),
                    ("se_domain", &b.editable.0),
                    ("se_item", &b.editable.1),
                    ("type", &b.schema),
                ] {
                    out.blob(Language::Rust, j, role, bytes)?;
                }
            }
            out.line(format_args!(
                "pub const BINDINGS: [CallerSettingBinding<'static>;{}] = [",
                s.bindings.len()
            ))?;
            for j in 0..s.bindings.len() {
                out.line(format_args!("CallerSettingBinding{{committed:ObjectName::DomainSpecific{{domain_id:PROCESS_{j}_sg_domain,item_id:PROCESS_{j}_sg_item}},editable:ObjectName::DomainSpecific{{domain_id:PROCESS_{j}_se_domain,item_id:PROCESS_{j}_se_item}},encoded_type:PROCESS_{j}_type}},"))?;
            }
            out.push("];\n")?;
            for (j, a) in s.attributes.iter().enumerate() {
                for (role, bytes) in [
                    ("attr_domain", &a.name.0),
                    ("attr_item", &a.name.1),
                    ("attr_type", &a.schema),
                ] {
                    out.blob(Language::Rust, j, role, bytes)?;
                }
            }
            out.line(format_args!(
                "pub const ATTRIBUTES: [CallerSettingAttributeSeed<'static>;{}] = [",
                s.attributes.len()
            ))?;
            for (j, a) in s.attributes.iter().enumerate() {
                out.line(format_args!("CallerSettingAttributeSeed{{role:CallerSettingAttribute::{:?},name:ObjectName::DomainSpecific{{domain_id:PROCESS_{j}_attr_domain,item_id:PROCESS_{j}_attr_item}},encoded_type:PROCESS_{j}_attr_type}},",a.role))?;
            }
            out.push("];\n")?;
            for (j, v) in s.groups.iter().enumerate() {
                out.blob(Language::Rust, j, "value", v)?;
            }
            out.line(format_args!(
                "pub const VALUES: [CallerMmsValueSeed<'static>;{}] = [",
                s.groups.len()
            ))?;
            for j in 0..s.groups.len() {
                out.line(format_args!("CallerMmsValueSeed{{encoded_value:PROCESS_{j}_value,encoded_type:PROCESS_{}_type}},",j%s.bindings.len()))?;
            }
            out.push("];\n")?;
            out.line(format_args!(
                "pub const WORKING: [CallerMmsValueSeed<'static>;{}] = [",
                s.bindings.len()
            ))?;
            for j in 0..s.bindings.len() {
                out.line(format_args!("VALUES[{j}],"))?;
            }
            out.push("];\n")?;
            out.line(format_args!("pub const SEED: CallerSettingGroupSeed<'static> = CallerSettingGroupSeed{{bindings:&BINDINGS,attributes:&ATTRIBUTES,groups:&VALUES,working:&WORKING,active_group:{}}};",s.active))?;
            out.line(format_args!(
                "pub const STORAGE_COUNT: usize = {};",
                s.groups.len() + s.bindings.len()
            ))?;
            out.line(format_args!(
                "pub const ACTIVATION_COUNT: usize = {};",
                s.bindings.len() + 2
            ))?;
            let capacities = s
                .groups
                .iter()
                .chain(s.groups.iter().take(s.bindings.len()))
                .map(alloc::vec::Vec::len)
                .collect::<alloc::vec::Vec<_>>();
            out.line(format_args!("/// Initial lengths only; allow runtime growth independently.\npub const INITIAL_CAPACITIES: [usize; STORAGE_COUNT] = {capacities:?};"))?;
            out.line(format_args!(
                "pub const EDIT_TIMEOUT_MS: u64 = {};",
                s.edit_timeout_ms
            ))?;
            storage_helpers(out)?;
            out.push("}\n")?;
        }
        out.line(format_args!("pub const SETTING_SEEDS: [openiec61850_mms::server::setting_group::CallerSettingGroupSeed<'static>;{}] = [",self.settings.len()))?;
        for i in 0..self.settings.len() {
            out.line(format_args!("setting_{i}::SEED,"))?;
        }
        out.push("];\n")?;
        out.push(r"
/// Bind all SCL setting controls in declaration order with their individual edit deadlines.
/// A refusal identifies the declaration and leaves all initialized value storage reusable.
pub fn install_settings<'slots,'memory>(
    model:&openiec61850_mms::server::CallerMmsModel<'_,'_,'_,'_>,
    storage:[&'slots mut [openiec61850_mms::server::CallerMmsValue<'static,'memory>];SETTING_COUNT],
    types:openiec61850_mms::variable_access::type_description::TypeLimits,
    limits:openiec61850_mms::server::setting_group::CallerSettingGroupLimits,
) -> Result<[openiec61850_mms::server::setting_group::CallerMmsSettingGroup<'static,'slots,'static,'memory>;SETTING_COUNT],(usize,openiec61850_mms::server::setting_group::CallerSettingBindingError)> {
")?;
        if self.settings.is_empty() {
            return out.push("let _ = (model, storage, types, limits); Ok([])\n}\n");
        }
        out.push("let [")?;
        for i in 0..self.settings.len() {
            out.line(format_args!("slots_{i},"))?;
        }
        out.push("] = storage;\nOk([\n")?;
        for i in 0..self.settings.len() {
            out.line(format_args!("setting_{i}::SEED.install_storage(model, slots_{i}, types, setting_{i}::configured_limits(limits)).map_err(|error| ({i}, error))?,"))?;
        }
        out.push("])\n}\n")
    }
}

fn storage_helpers(out: &mut Source) -> Result<(), StaticProcessError> {
    out.push(r"
/// Apply the source edit deadline to the target's selected storage limits.
pub fn configured_limits(mut limits: openiec61850_mms::server::setting_group::CallerSettingGroupLimits)
-> openiec61850_mms::server::setting_group::CallerSettingGroupLimits {
    limits.edit_timeout = EDIT_TIMEOUT_MS;
    limits
}
/// Initialize committed groups and private working slots atomically in original order.
pub fn initialize_storage<'m>(buffers:[&'m mut [u8];STORAGE_COUNT],limits:openiec61850_mms::server::CallerMmsInitializationLimits)
-> Result<[openiec61850_mms::server::CallerMmsValue<'static,'m>;STORAGE_COUNT],openiec61850_mms::server::CallerMmsInitializationFailure<'m,STORAGE_COUNT>> {
    SEED.initialize_storage(buffers,limits)
}
/// Install the original SGCB over the exact generated storage array; no editing owner is restored.
pub fn install<'slots,'memory>(
    model:&openiec61850_mms::server::CallerMmsModel<'_,'_,'_,'_>,
    storage:&'slots mut [openiec61850_mms::server::CallerMmsValue<'static,'memory>;STORAGE_COUNT],
    types:openiec61850_mms::variable_access::type_description::TypeLimits,
    limits:openiec61850_mms::server::setting_group::CallerSettingGroupLimits,
) -> Result<openiec61850_mms::server::setting_group::CallerMmsSettingGroup<'static,'slots,'static,'memory>,openiec61850_mms::server::setting_group::CallerSettingBindingError> {
    SEED.install_storage(model,storage,types,limits)
}
/// Borrow a heterogeneous-table endpoint with this source's exact activation cardinality.
pub fn endpoint<'r,'slots,'memory,H,A>(
    runtime:&'r mut openiec61850_mms::server::setting_group::CallerMmsSettingGroup<'static,'slots,'static,'memory>,
    handler:&'r mut H,activation:&'r mut A,
) -> openiec61850_mms::server::setting_group::CallerSettingEndpoint<'r,'static,'slots,'static,'memory,ACTIVATION_COUNT,H,A>
where H:openiec61850_mms::server::setting_group::CallerSettingGroupHandler<Error=u16>,
    A:openiec61850_mms::server::setting_group::CallerSettingServiceActivation<ACTIVATION_COUNT,H> {
    openiec61850_mms::server::setting_group::CallerSettingEndpoint::new(runtime,handler,activation)
}
")
}
