//! Offline complete process startup and supported caller service catalog.
use super::{
    CallerControlPlan, CallerControlPlanError, CallerControlPlanLimits, CallerDataSetPlan,
    CallerDataSetPlanError, CallerDataSetPlanLimits, FixedMmsModel,
};
use alloc::{format, vec::Vec};
use openiec61850_mms::{
    server::{CallerMmsInitializationLimits, CallerMmsVariableSeed},
    variable_access::{ObjectName, VariableAccessError, type_description::encode_type},
};
mod producers;
mod settings;
mod source;
use producers::{Journal, Log, Report};
/// Explicit bounded export profile; target attachment has independent quotas.
#[derive(Clone, Copy, Debug)]
pub struct CallerIedPlanLimits {
    /// Process row/Data/type/aggregate source quotas.
    pub initialization: CallerMmsInitializationLimits,
    /// Each original CO declaration plan.
    pub control: CallerControlPlanLimits,
    /// Each static list definition and full member schemas.
    pub data_set: CallerDataSetPlanLimits,
    /// Maximum discovered supported CO endpoints.
    pub maximum_controls: usize,
    /// Maximum static dataset definitions.
    pub maximum_data_sets: usize,
    /// Complete retained process/control/list source bytes, including duplicated schemas.
    pub maximum_encoded_bytes: usize,
}
impl Default for CallerIedPlanLimits {
    fn default() -> Self {
        Self {
            initialization: CallerMmsInitializationLimits::default(),
            control: CallerControlPlanLimits::default(),
            data_set: CallerDataSetPlanLimits::default(),
            maximum_controls: 64,
            maximum_data_sets: 128,
            maximum_encoded_bytes: 16 * 1024 * 1024,
        }
    }
}
/// Configured services outside the supported startup declaration/installer profile.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CallerIedRemainingServices {
    /// Report instances outside the supported startup profile.
    pub reports: usize,
    /// LogControl instances outside the supported bound startup profile.
    pub log_controls: usize,
    /// Journal instances outside the supported startup profile.
    pub journals: usize,
    /// Setting-group instances outside the supported startup profile.
    pub setting_groups: usize,
}
/// Complete export refusal; no partial plan or live runtime modification is published.
#[derive(Debug)]
pub enum CallerIedPlanError {
    /// Row/count/byte quotas or size overflow.
    Limits,
    /// A full source schema is absent at this original row.
    SourceSchema(usize),
    /// Raw peer-write permission requested for protected CO/ctlModel or LG/RP/BR fields.
    ControlPermission(usize),
    /// Bound-service profile, identifier mapping or original source metadata refused.
    Service(super::StaticProcessError),
    /// Shared source Data/schema validation failure.
    Value(openiec61850_mms::server::CallerMmsValueError),
    /// Shared full schema codec failure.
    Codec(VariableAccessError),
    /// Shared original control resolver/export failure.
    Control(CallerControlPlanError),
    /// Shared original dataset exporter failure.
    DataSet(CallerDataSetPlanError),
}
impl core::fmt::Display for CallerIedPlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "caller IED export: {self:?}")
    }
}
impl core::error::Error for CallerIedPlanError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Value(e) => Some(e),
            Self::Service(e) => Some(e),
            Self::Codec(e) => Some(e),
            Self::Control(e) => Some(e),
            Self::DataSet(e) => Some(e),
            _ => None,
        }
    }
}
#[derive(Debug)]
struct ProcessRow {
    domain: Vec<u8>,
    item: Vec<u8>,
    value: Vec<u8>,
    schema: Vec<u8>,
    writable: bool,
}
/// Owned engineering artifact; only construction/generation needs an allocator.
/// Generated targets depend on the common no-default-features MMS layer alone.
#[derive(Debug)]
pub struct CallerIedPlan {
    rows: Vec<ProcessRow>,
    controls: Vec<CallerControlPlan>,
    data_sets: Vec<CallerDataSetPlan>,
    reports: Vec<Report>,
    logs: Vec<Log>,
    journals: Vec<Journal>,
    settings: Vec<settings::Settings>,
    remaining: CallerIedRemainingServices,
}
/// Borrowed immutable report declaration from the original complete caller export.
/// Contains no live owner, history, sequence, target authority or runtime pointers.
#[derive(Clone, Copy, Debug)]
pub struct CallerIedReportPlan<'a> {
    /// Original logical-device domain.
    pub domain: &'a str,
    /// Original logical node.
    pub logical_node: &'a str,
    /// Original indexed/nonindexed RCB name.
    pub name: &'a str,
    /// Original RP/BR class.
    pub class: openiec61850_mms::caller_ied::report::ReportClass,
    /// Original report identifier.
    pub report_id: &'a str,
    /// Index in the complete plan's static dataset catalog.
    pub data_set: usize,
    /// Original ConfRev.
    pub configuration_revision: u32,
    /// Original BufTm in milliseconds.
    pub buffer_time: u32,
    /// Original IntgPd in milliseconds; zero disables it.
    pub integrity_period: u32,
    /// Original TrgOps wire octet.
    pub trigger_bits: u8,
    /// Original OptFlds wire octets.
    pub options: [u8; 2],
    /// Ordered producer references, not inferred from current process values.
    pub references: &'a [alloc::string::String],
}
impl CallerIedPlan {
    /// Borrow original SG/SE bindings, SGCB attributes and group-major committed seeds.
    pub fn setting_groups(&self) -> impl ExactSizeIterator<Item = CallerIedSettingPlan<'_>> {
        self.settings
            .iter()
            .map(|inner| CallerIedSettingPlan { inner })
    }
    /// Original supported LCB declarations; no live control, history or authority is copied.
    pub fn log_controls(&self) -> impl ExactSizeIterator<Item = CallerIedLogPlan<'_>> {
        self.logs.iter().map(|l| CallerIedLogPlan {
            domain: &l.domain,
            logical_node: &l.node,
            name: &l.name,
            data_set: l.set,
            log_reference: &l.journal,
            integrity_period: l.period,
            trigger_bits: l.triggers,
        })
    }
    /// Original journal names and application tags, independent of generated source text.
    pub fn journals(&self) -> impl ExactSizeIterator<Item = CallerIedJournalPlan<'_>> {
        self.journals.iter().map(|j| CallerIedJournalPlan {
            domain: &j.domain,
            item: &j.item,
            variable: &j.variable,
        })
    }
    /// Inspect every supported original report declaration without parsing generated source.
    pub fn reports(&self) -> impl ExactSizeIterator<Item = CallerIedReportPlan<'_>> {
        self.reports.iter().map(|r| CallerIedReportPlan {
            domain: &r.domain,
            logical_node: &r.node,
            name: &r.name,
            class: r.class,
            report_id: &r.id,
            data_set: r.set,
            configuration_revision: r.revision,
            buffer_time: r.buffer,
            integrity_period: r.period,
            trigger_bits: r.triggers,
            options: r.options,
            references: &r.references,
        })
    }
    /// Original process declarations, initial values, schemas and explicit raw write gates.
    pub fn seeds(&self) -> impl ExactSizeIterator<Item = CallerMmsVariableSeed<'_>> {
        self.rows.iter().map(|r| CallerMmsVariableSeed {
            name: ObjectName::DomainSpecific {
                domain_id: &r.domain,
                item_id: &r.item,
            },
            encoded_value: &r.value,
            encoded_type: &r.schema,
            writable: r.writable,
        })
    }
    /// Discovered original CO configurations, in process declaration order.
    pub fn controls(&self) -> &[CallerControlPlan] {
        &self.controls
    }
    /// All original static datasets, with exact ordered member selections and schemas.
    pub fn data_sets(&self) -> &[CallerDataSetPlan] {
        &self.data_sets
    }
    /// Number of fresh RCB declarations in generated REPORT_SEEDS.
    pub fn report_count(&self) -> usize {
        self.reports.len()
    }
    /// Number of fresh bound LCB declarations in generated LOG_SEEDS.
    pub fn log_count(&self) -> usize {
        self.logs.len()
    }
    /// Number of fresh journal declarations in generated JOURNAL_SEEDS.
    pub fn journal_count(&self) -> usize {
        self.journals.len()
    }
    /// Number of fresh SGCB declarations in generated SETTING_SEEDS.
    pub fn setting_group_count(&self) -> usize {
        self.settings.len()
    }
    /// Configured services outside this startup installer's supported scope.
    /// Zero counts do not certify that every source feature has normative acceptance.
    pub const fn remaining_services(&self) -> CallerIedRemainingServices {
        self.remaining
    }
}
/// Original setting startup catalog; contains no live edit state or application handler.
#[derive(Clone, Copy)]
pub struct CallerIedSettingPlan<'a> {
    inner: &'a settings::Settings,
}
impl<'a> CallerIedSettingPlan<'a> {
    /// Source initial active group, one based.
    pub fn active_group(&self) -> u16 {
        self.inner.active
    }
    /// Configured edit reservation duration in milliseconds.
    pub fn edit_timeout_ms(&self) -> u64 {
        self.inner.edit_timeout_ms
    }
    /// Original SG/SE pair count.
    pub fn binding_count(&self) -> usize {
        self.inner.bindings.len()
    }
    /// Original group count; zero for an empty unsupported topology.
    pub fn group_count(&self) -> usize {
        self.inner
            .groups
            .len()
            .checked_div(self.binding_count())
            .unwrap_or(0)
    }
    /// Original SG/SE identities and complete shared schemas.
    pub fn bindings(
        &self,
    ) -> impl ExactSizeIterator<
        Item = openiec61850_mms::server::setting_group::CallerSettingBinding<'a>,
    > + 'a {
        self.inner.bindings.iter().map(|b| {
            openiec61850_mms::server::setting_group::CallerSettingBinding {
                committed: ObjectName::DomainSpecific {
                    domain_id: &b.committed.0,
                    item_id: &b.committed.1,
                },
                editable: ObjectName::DomainSpecific {
                    domain_id: &b.editable.0,
                    item_id: &b.editable.1,
                },
                encoded_type: &b.schema,
            }
        })
    }
    /// Original SGCB roles, names and complete schemas.
    pub fn attributes(
        &self,
    ) -> impl ExactSizeIterator<
        Item = openiec61850_mms::server::setting_group::CallerSettingAttributeSeed<'a>,
    > + 'a {
        self.inner.attributes.iter().map(|a| {
            openiec61850_mms::server::setting_group::CallerSettingAttributeSeed {
                role: a.role,
                name: ObjectName::DomainSpecific {
                    domain_id: &a.name.0,
                    item_id: &a.name.1,
                },
                encoded_type: &a.schema,
            }
        })
    }
    /// Immutable initial values in group-major/binding order.
    pub fn values(&self) -> impl ExactSizeIterator<Item = &'a [u8]> + 'a {
        self.inner.groups.iter().map(alloc::vec::Vec::as_slice)
    }
}
/// Borrowed original fresh LCB declaration. Metadata/record schema remains an explicit runtime profile.
#[derive(Clone, Copy, Debug)]
pub struct CallerIedLogPlan<'a> {
    /// Original MMS domain.
    pub domain: &'a str,
    /// Original logical node.
    pub logical_node: &'a str,
    /// Original LG name.
    pub name: &'a str,
    /// Original static DataSet catalog index.
    pub data_set: usize,
    /// Exact domain/item journal reference.
    pub log_reference: &'a str,
    /// Original IntgPd milliseconds, zero disables it.
    pub integrity_period: u32,
    /// Original logging TrgOps wire octet, excluding GI.
    pub trigger_bits: u8,
}
/// Borrowed original fresh journal declaration; no history or next EntryID is inferred.
#[derive(Clone, Copy, Debug)]
pub struct CallerIedJournalPlan<'a> {
    /// Original domain bytes.
    pub domain: &'a [u8],
    /// Original journal item bytes.
    pub item: &'a [u8],
    /// Original application variable tag for explicitly supplied records.
    pub variable: &'a str,
}
fn add(total: &mut usize, amount: usize, maximum: usize) -> Result<(), CallerIedPlanError> {
    *total = total
        .checked_add(amount)
        .filter(|n| *n <= maximum)
        .ok_or(CallerIedPlanError::Limits)?;
    Ok(())
}
impl FixedMmsModel {
    /// Export fresh process seeds, static datasets, CO plans and supported report/log/journal seeds.
    /// Calls the original declaration/type/CO/list exporters. Substitution, running selections,
    /// queued outcomes, report/history state and authentication are not startup seeds. Raw peer
    /// rights are supplied by an explicit offline policy, never inherited from source defaults;
    /// requesting raw CO/ctlModel writes fails closed. Unsupported service instance counts are
    /// retained for separate explicit installation, rather than advertised as working services.
    /// # Errors
    /// Missing schemas, unsafe raw CO permission, unsupported controls or export quotas.
    #[allow(
        clippy::too_many_lines,
        reason = "Publish one complete bounded original-model export"
    )]
    pub fn caller_ied_plan(
        &self,
        limits: CallerIedPlanLimits,
        mut writable: impl FnMut(ObjectName<'_>) -> bool,
    ) -> Result<CallerIedPlan, CallerIedPlanError> {
        use CallerIedPlanError as E;
        if self.variables.len() > limits.initialization.model.max_variables
            || limits.maximum_encoded_bytes == 0
        {
            return Err(E::Limits);
        }
        let mut total = 0;
        let mut process_total = 0;
        let mut rows = Vec::new();
        let mut controls = Vec::new();
        for (index, row) in self.variables.iter().enumerate() {
            let schema = self.variable_types[index]
                .as_ref()
                .ok_or(E::SourceSchema(index))?;
            if row.domain.len() > limits.initialization.model.max_identifier_length
                || row.item.len() > limits.initialization.model.max_identifier_length
            {
                return Err(E::Limits);
            }
            // Conservative name TLV overhead; runtime checks the exact complete encoding.
            for size in [
                row.domain.len(),
                row.item.len(),
                32,
                row.encoded_value.len(),
            ] {
                add(
                    &mut process_total,
                    size,
                    limits.initialization.maximum_encoded_bytes,
                )?;
                add(&mut total, size, limits.maximum_encoded_bytes)?;
            }
            let mut encoded = Vec::new();
            let mut encoding_limits = limits.initialization.types;
            encoding_limits.max_pdu_size = encoding_limits
                .max_pdu_size
                .min(limits.initialization.maximum_encoded_bytes - process_total)
                .min(limits.maximum_encoded_bytes - total);
            encode_type(schema, encoding_limits, &mut encoded).map_err(E::Codec)?;
            add(
                &mut process_total,
                encoded.len(),
                limits.initialization.maximum_encoded_bytes,
            )?;
            add(&mut total, encoded.len(), limits.maximum_encoded_bytes)?;
            let name = ObjectName::DomainSpecific {
                domain_id: &row.domain,
                item_id: &row.item,
            };
            let allow = writable(name);
            let item = core::str::from_utf8(&row.item).map_err(|_| E::SourceSchema(index))?;
            let fc = item.split('$').nth(1);
            if allow
                && (matches!(fc, Some("CO" | "LG" | "RP" | "BR" | "SG" | "SE"))
                    || (fc == Some("CF") && item.ends_with("$ctlModel"))
                    || (fc == Some("SP") && item.split('$').nth(2) == Some("SGCB")))
            {
                return Err(E::ControlPermission(index));
            }
            if fc == Some("CO") && item.ends_with("$Oper") {
                if controls.len() >= limits.maximum_controls {
                    return Err(E::Limits);
                }
                let domain =
                    core::str::from_utf8(&row.domain).map_err(|_| E::SourceSchema(index))?;
                let control = self
                    .caller_control_plan(&format!("{domain}/{item}"), limits.control)
                    .map_err(E::Control)?;
                add(
                    &mut total,
                    control.reference().len(),
                    limits.maximum_encoded_bytes,
                )?;
                for a in control.attributes() {
                    if let ObjectName::DomainSpecific { domain_id, item_id } = a.name {
                        for size in [domain_id.len(), item_id.len(), a.encoded_type.len()] {
                            add(&mut total, size, limits.maximum_encoded_bytes)?;
                        }
                    }
                }
                controls.push(control);
            }
            let setting_value = self.caller_setting_value(index)?;
            let mut value = setting_value
                .or(self
                    .static_log_value(index)
                    .map_err(|e| E::Service(e.into()))?)
                .unwrap_or_else(|| row.encoded_value.clone());
            let typed = openiec61850_mms::variable_access::type_description::decode_type_borrowed(
                &encoded,
                limits.initialization.types,
            )
            .map_err(E::Codec)?;
            let length = value.len();
            openiec61850_mms::server::CallerMmsValue::attach(
                &mut value,
                length,
                Some(typed),
                limits.initialization.data,
                limits.initialization.types,
            )
            .map_err(|e| E::Value(e.into_parts().1))?;
            rows.push(ProcessRow {
                domain: row.domain.clone(),
                item: row.item.clone(),
                value,
                schema: encoded,
                writable: allow,
            });
        }
        let mut data_sets = Vec::new();
        for set in self
            .data_sets
            .definitions()
            .filter(|s| s.scope == crate::data_set::DataSetScope::Static)
        {
            if data_sets.len() >= limits.maximum_data_sets {
                return Err(E::Limits);
            }
            let set = self
                .caller_data_set_plan(&set.reference, limits.data_set)
                .map_err(E::DataSet)?;
            add(
                &mut total,
                set.encoded_definition().len(),
                limits.maximum_encoded_bytes,
            )?;
            add(
                &mut total,
                set.reference().len(),
                limits.maximum_encoded_bytes,
            )?;
            for schema in set.schemas() {
                add(&mut total, schema.len(), limits.maximum_encoded_bytes)?;
            }
            data_sets.push(set);
        }
        let (reports, logs, journals) =
            producers::export(self, &data_sets, &mut total, limits.maximum_encoded_bytes)?;
        let settings = settings::export(self, &mut total, &limits)?;
        let remaining_logs = self.logs.len() - logs.len();
        Ok(CallerIedPlan {
            rows,
            controls,
            data_sets,
            reports,
            logs,
            journals,
            settings,
            remaining: CallerIedRemainingServices {
                reports: 0,
                log_controls: remaining_logs,
                journals: 0,
                setting_groups: 0,
            },
        })
    }
}
