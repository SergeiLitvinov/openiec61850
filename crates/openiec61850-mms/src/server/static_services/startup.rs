//! Fresh producer startup over original definitions, clocks, buffers and history stores.
use super::{CallerMmsDataSetSeed, CallerMmsServiceInstallationError};
use crate::{
    caller_ied::{
        rcb::{CallerRcbReference, ReportOptions, TriggerOptions},
        report::ReportClass,
    },
    journal::{CallerJournalRecordSlot, CallerJournalStore, CallerJournalStoreLimits},
    server::{
        CallerMmsLcbAttribute, CallerMmsLcbBinding, CallerMmsLcbDestinationConfig,
        CallerMmsLcbMetadata, CallerMmsLcbServiceError, CallerMmsLogControl,
        CallerMmsLogControlError, CallerMmsModel, CallerMmsModelError, CallerMmsRcbBinding,
        CallerMmsReadLimits, CallerMmsReportChangeBuffer, CallerMmsReportRuntime,
        CallerMmsReportSampleConfig, CallerMmsReportSampleError, CallerNamedListBindingError,
        CallerNamedListIdentity, CallerNamedListRegistry,
    },
    variable_access::{
        BorrowedNamedVariableList, ObjectName, VariableAccessLimits, type_description::TypeLimits,
    },
};
/// Independent original definition/schema/projection quotas used during installation.
#[derive(Clone, Copy, Debug, Default)]
pub struct CallerMmsProducerStartupLimits {
    /// Immutable source definitions and names.
    pub variables: VariableAccessLimits,
    /// Full source/target schemas.
    pub types: TypeLimits,
    /// Current projected dataset validation.
    pub read: CallerMmsReadLimits,
}
/// Startup failure, without changes to original model/registry/journal owners.
#[derive(Debug)]
pub enum CallerMmsProducerStartupError {
    /// Invalid identity, fresh-state contract, configuration or original metadata.
    Configuration,
    /// Immutable source or full target-schema refusal.
    DataSet(CallerMmsServiceInstallationError),
    /// Original retained version, source definition or projection refused.
    Binding(CallerNamedListBindingError),
    /// Original projection refused.
    Model(CallerMmsModelError),
    /// Original scalar RCB profile refused.
    Rcb(crate::caller_ied::rcb::CallerRcbError),
    /// Original report runtime construction refused.
    Runtime(CallerMmsReportSampleError),
    /// Original LG/journal binding refused.
    Log(CallerMmsLcbServiceError),
    /// Original log clock refused.
    Clock(CallerMmsLogControlError),
    /// Original fresh journal attachment refused.
    Journal(crate::variable_access::VariableAccessError),
}
impl core::fmt::Display for CallerMmsProducerStartupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "caller producer startup: {self:?}")
    }
}
impl core::error::Error for CallerMmsProducerStartupError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Configuration => None,
            Self::DataSet(e) => Some(e),
            Self::Binding(e) => Some(e),
            Self::Model(e) => Some(e),
            Self::Rcb(e) => Some(e),
            Self::Runtime(e) => Some(e),
            Self::Log(e) => Some(e),
            Self::Clock(e) => Some(e),
            Self::Journal(e) => Some(e),
        }
    }
}
fn data_set(
    seed: CallerMmsDataSetSeed<'_>,
    reference: &str,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    lists: &CallerNamedListRegistry<'_, '_>,
    limits: CallerMmsProducerStartupLimits,
) -> Result<(CallerNamedListIdentity, usize), CallerMmsProducerStartupError> {
    use CallerMmsProducerStartupError as E;
    let expected = seed
        .definition_for_model(model, limits.variables, limits.types)
        .map_err(E::DataSet)?;
    validate_caller_static_data_set(expected, reference, model, lists, limits.read)
}
/// Validate a complete source definition against the original static registry and model projection.
/// Caller must independently validate declaration-derived base schemas (as the static seed and
/// owned source-plan constructors do). No definition, owner, permissions or process state changes.
/// Returned identity is local lineage metadata, not source authenticity or live authorization.
/// # Errors
/// Missing namespace/definition, owner/deletion policy, exact ordered definition/reference or projection refusal.
pub fn validate_caller_static_data_set(
    expected: BorrowedNamedVariableList<'_>,
    reference: &str,
    model: &CallerMmsModel<'_, '_, '_, '_>,
    lists: &CallerNamedListRegistry<'_, '_>,
    read: CallerMmsReadLimits,
) -> Result<(CallerNamedListIdentity, usize), CallerMmsProducerStartupError> {
    use CallerMmsProducerStartupError as E;
    let identity = lists.identity(expected.name, 0).map_err(E::Binding)?;
    let actual = lists.bind(identity, 0).map_err(E::Binding)?;
    let list = actual.list();
    if list.owner.is_some() || list.deletable || list.definition != expected {
        return Err(E::Configuration);
    }
    let members = expected.variables.len();
    actual
        .validate_mapped_reference(reference, members)
        .map_err(E::Binding)?;
    model
        .measure_read_response(0, expected.variables, read)
        .map_err(E::Model)?;
    Ok((identity, members))
}
/// Immutable report configuration generated offline, excluding live owner/history/sequence.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsReportSeed<'a> {
    /// Original logical-device domain.
    pub domain: &'a str,
    /// Original LN identifier.
    pub logical_node: &'a str,
    /// Original indexed/non-indexed RCB name.
    pub name: &'a str,
    /// Original RP/BR class; does not assert full BRCB history support.
    pub class: ReportClass,
    /// Configured RptID.
    pub report_id: &'a str,
    /// Exact mapped static DatSet.
    pub data_set_reference: &'a str,
    /// Complete original definition and ordered base schemas.
    pub data_set: CallerMmsDataSetSeed<'a>,
    /// Ordered complete producer references; no inference from current values.
    pub references: &'a [&'a str],
    /// Original ConfRev, not a source-authenticity claim.
    pub configuration_revision: u32,
    /// Millisecond BufTm.
    pub buffer_time: u32,
    /// Millisecond IntgPd; zero disables periodic integrity.
    pub integrity_period: u32,
    /// Shared six-bit TrgOps wire octet.
    pub trigger_bits: u8,
    /// Shared ten-bit OptFlds wire octets.
    pub options: [u8; 2],
}
/// Constructed original runtime and its engineering identity; no second producer engine.
#[derive(Debug)]
pub struct CallerMmsInstalledReport<'a, 'slots, 'name, 'memory> {
    /// Original disabled/unreserved stream with sequence zero.
    pub runtime: CallerMmsReportRuntime<'slots, 'name, 'memory>,
    /// Original scalar endpoint metadata for CallerMmsRcbService::new.
    pub binding: CallerMmsRcbBinding<'a>,
    /// Captured original definition version for projection/reconfiguration APIs.
    pub identity: CallerNamedListIdentity,
}
/// Failed report startup returns the entire original change buffer unchanged.
#[derive(Debug)]
pub struct CallerMmsReportStartupFailure<'slots, 'name, 'memory> {
    /// Detailed preflight refusal.
    pub error: CallerMmsProducerStartupError,
    /// Original empty/pending buffer; no bytes or references were changed.
    pub buffer: CallerMmsReportChangeBuffer<'slots, 'name, 'memory>,
}
impl<'a> CallerMmsReportSeed<'a> {
    /// Resolve original static engineering and build a fresh disabled shared runtime.
    /// The original buffer must be empty, have matching BufTm/member count and every ordered
    /// source reference. Failure preserves it, all value bytes and the model/list owners.
    /// No reservation, enable, network destination, authentication, history or I/O is implicit.
    /// # Errors
    /// Source/target/version/configuration/buffer refusal with original buffer recovery.
    #[allow(
        clippy::result_large_err,
        reason = "Return original caller buffer without allocation"
    )]
    pub fn install<'slots, 'name, 'memory>(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        changes: CallerMmsReportChangeBuffer<'slots, 'name, 'memory>,
        limits: CallerMmsProducerStartupLimits,
    ) -> Result<
        CallerMmsInstalledReport<'a, 'slots, 'name, 'memory>,
        CallerMmsReportStartupFailure<'slots, 'name, 'memory>,
    > {
        use CallerMmsProducerStartupError as E;
        let preflight = (|| {
            let (identity, members) =
                data_set(self.data_set, self.data_set_reference, model, lists, limits)?;
            if members != self.references.len()
                || changes.member_count() != members
                || !changes.is_fresh()
                || changes.buffer_time() != u64::from(self.buffer_time)
                || self
                    .references
                    .iter()
                    .enumerate()
                    .any(|(i, r)| changes.member_reference(i) != Some(*r))
            {
                return Err(E::Configuration);
            }
            let binding = CallerMmsRcbBinding {
                reference: CallerRcbReference::new(
                    self.domain,
                    self.logical_node,
                    self.name,
                    self.class,
                )
                .map_err(E::Rcb)?,
                report_id: self.report_id,
                data_set: self.data_set_reference,
                options: ReportOptions::from_wire(self.options).map_err(|_| E::Configuration)?,
                configuration_revision: self.configuration_revision,
            };
            if [self.report_id, self.data_set_reference].iter().any(|s| {
                s.is_empty() || s.len() > 129 || !s.bytes().all(|b| (0x20..=0x7e).contains(&b))
            }) {
                return Err(E::Configuration);
            }
            let config = CallerMmsReportSampleConfig {
                class: self.class,
                triggers: TriggerOptions::from_wire(self.trigger_bits)
                    .map_err(|_| E::Configuration)?,
                integrity_period: (self.integrity_period != 0)
                    .then_some(u64::from(self.integrity_period)),
            };
            Ok((binding, identity, config))
        })();
        let (binding, identity, config) = match preflight {
            Ok(p) => p,
            Err(error) => {
                return Err(CallerMmsReportStartupFailure {
                    error,
                    buffer: changes,
                });
            }
        };
        let runtime = CallerMmsReportRuntime::new(config, 0, changes).map_err(|e| {
            CallerMmsReportStartupFailure {
                error: E::Runtime(e.error),
                buffer: e.buffer,
            }
        })?;
        Ok(CallerMmsInstalledReport {
            runtime,
            binding,
            identity,
        })
    }
}
/// Immutable fresh journal declaration; record buffers and retention limits are application inputs.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsJournalSeed<'a> {
    /// Exact original journal name.
    pub name: ObjectName<'a>,
    /// Original application variable tag; used when constructing records, not copied into history.
    pub variable: &'a str,
}
impl<'a> CallerMmsJournalSeed<'a> {
    /// Validate the original application variable tag without attaching or clearing storage.
    /// The tag is source metadata, not an inferred history record or permission.
    /// # Errors
    /// Empty/non-printable tag or the explicit text quota is exceeded.
    pub fn validate_variable(
        &self,
        maximum_text: usize,
    ) -> Result<(), CallerMmsProducerStartupError> {
        if self.variable.is_empty()
            || self.variable.len() > maximum_text
            || !self.variable.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(CallerMmsProducerStartupError::Configuration);
        }
        Ok(())
    }
    /// Attach a fresh empty original journal without clearing any application bytes.
    /// Retained records are refused: use original explicit restoration APIs for existing history.
    /// # Errors
    /// Nonempty slots, invalid source variable/name or original attachment quotas.
    pub fn install<'slots, 'memory>(
        &self,
        slots: &'slots mut [CallerJournalRecordSlot<'memory>],
        limits: CallerJournalStoreLimits,
    ) -> Result<CallerJournalStore<'a, 'slots, 'memory>, CallerMmsProducerStartupError> {
        use CallerMmsProducerStartupError as E;
        self.validate_variable(limits.entries.max_text)?;
        if slots.iter().any(|s| !s.encoded().is_empty()) {
            return Err(E::Configuration);
        }
        CallerJournalStore::attach(self.name, slots, limits).map_err(E::Journal)
    }
}
/// Immutable LG producer declaration with exact original static definition and journal name.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsLogSeed<'a> {
    /// Original LG endpoint and mapped DatSet/LogRef texts.
    pub binding: CallerMmsLcbBinding<'a>,
    /// Original complete dataset definition and full member schemas.
    pub data_set: CallerMmsDataSetSeed<'a>,
    /// Millisecond IntgPd; zero disables periodic recording.
    pub integrity_period: u32,
    /// TrgOps bits 0x78 and an optional integrity reason format set by with_integrity_reason.
    pub trigger_bits: u8,
    /// Explicit ID/time schema independent of retained records.
    pub metadata: CallerMmsLcbMetadata,
}
/// Fresh original LG control and checked original engineering, without borrowing history.
pub struct CallerMmsInstalledLog<'a> {
    /// Disabled original producer, counters zero and no armed integrity deadline.
    pub control: CallerMmsLogControl,
    /// Original wire endpoint identity.
    pub binding: CallerMmsLcbBinding<'a>,
    /// Copied references/schema for original catalog-backed services and projections.
    pub destination: CallerMmsLcbDestinationConfig,
    /// Captured static dataset version.
    pub identity: CallerNamedListIdentity,
}
impl<'a> CallerMmsLogSeed<'a> {
    /// Select whether periodic journal values include the integrity reason.
    /// Existing hand-authored seeds default to plain values.
    #[must_use]
    pub const fn with_integrity_reason(mut self, enabled: bool) -> Self {
        self.trigger_bits = (self.trigger_bits & !1) | enabled as u8;
        self
    }

    /// Select reason encoding for both periodic and change-driven journal entries.
    #[must_use]
    pub const fn with_reason_code(mut self, enabled: bool) -> Self {
        self.trigger_bits = (self.trigger_bits & !3) | if enabled { 3 } else { 0 };
        self
    }

    /// Resolve the complete original dataset and actual empty journal, then construct the
    /// shared disabled producer. Raw LG model fields must be protected from ordinary Write.
    /// All original stores survive refusal; no enable, deadline, eviction or I/O is implicit.
    /// # Errors
    /// Source/target/version/journal/schema/permission or original configuration refusal.
    pub fn install(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        journal: &CallerJournalStore<'_, '_, '_>,
        limits: CallerMmsProducerStartupLimits,
    ) -> Result<CallerMmsInstalledLog<'a>, CallerMmsProducerStartupError> {
        if !journal.is_empty() {
            return Err(CallerMmsProducerStartupError::Configuration);
        }
        self.install_with_history(model, lists, journal, limits)
    }

    /// Install a disabled producer for an application-verified restored journal.
    /// Validates the retained records against the configured log metadata profile.
    /// # Errors
    /// Incompatible retained records or any model, dataset, or configuration refusal.
    pub fn install_with_history(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        lists: &CallerNamedListRegistry<'_, '_>,
        journal: &CallerJournalStore<'_, '_, '_>,
        limits: CallerMmsProducerStartupLimits,
    ) -> Result<CallerMmsInstalledLog<'a>, CallerMmsProducerStartupError> {
        use CallerMmsProducerStartupError as E;
        let (identity, members) =
            data_set(self.data_set, self.binding.data_set, model, lists, limits)?;
        if self.trigger_bits & 0x84 != 0 {
            return Err(E::Configuration);
        }
        let mut item = [0; 256];
        for attribute in [
            CallerMmsLcbAttribute::Enabled,
            CallerMmsLcbAttribute::DataSet,
            CallerMmsLcbAttribute::LogReference,
            CallerMmsLcbAttribute::Triggers,
            CallerMmsLcbAttribute::Period,
            CallerMmsLcbAttribute::OldEntry,
            CallerMmsLcbAttribute::NewEntry,
            CallerMmsLcbAttribute::OldTime,
            CallerMmsLcbAttribute::NewTime,
        ] {
            let name = self
                .binding
                .attribute_into(attribute, limits.variables.max_identifier_length, &mut item)
                .map_err(E::Log)?;
            if model.writable(name) != Some(false) {
                return Err(E::Configuration);
            }
        }
        let destination = CallerMmsLcbDestinationConfig::new(
            self.binding.data_set,
            self.binding.log_reference,
            members,
            Some(self.metadata),
        )
        .map_err(E::Log)?;
        destination.resolve(journal).map_err(E::Log)?;
        let mut control = CallerMmsLogControl::new(
            members,
            TriggerOptions::from_wire(self.trigger_bits & !3).map_err(|_| E::Configuration)?,
        );
        control.integrity_reason = self.trigger_bits & 1 != 0;
        control.change_reason = self.trigger_bits & 2 != 0;
        control
            .configure_period(
                0,
                (self.integrity_period != 0).then_some(u64::from(self.integrity_period)),
            )
            .map_err(E::Clock)?;
        Ok(CallerMmsInstalledLog {
            control,
            binding: self.binding,
            destination,
            identity,
        })
    }
}

mod reports;
pub use reports::{CallerMmsReportsStartupFailure, install_caller_reports};
mod logs;
pub use logs::{CallerMmsLogsStartupError, install_caller_logs};
mod journals;
pub use journals::{CallerMmsJournalsStartupFailure, install_caller_journals};
