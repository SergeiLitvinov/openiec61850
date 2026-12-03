//! One pre-materialized construction artifact with a single output quota.
use super::{FixedMmsModel, GeneratorLimits, Language, Source, StaticProcessError};
use alloc::string::String;

impl FixedMmsModel {
    /// Export identity, process, settings, controls, substitutions, deadbands, data sets,
    /// reports, empty journals, LogControls, tracking and file limits as one Rust/C artifact.
    /// Construction uses explicit handlers and caller resource limits;
    /// explicit experimental branch policy is preserved, without promoting its semantics.
    /// no XML, application handlers or live association state are embedded.
    /// Rust build_static_model and C openiec61850_static_model_create publish only after
    /// all stages succeed. Generation performs no file/network I/O and never actuates.
    /// Run before serving to retain initial process values. Resource budget at construction
    /// is checked independently at each stage; output quota covers the entire artifact.
    /// # Errors
    /// Invalid table configuration or aggregate output quota.
    /// C additionally requires identity strings within the 256-byte ABI profile.
    pub fn generate_static_model_source(
        &self,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        let mut source = Source {
            text: String::new(),
            limit: limits.max_output_size,
        };
        source.push(match language {
            Language::Rust => "// Generated static model; no XML parsing or saved sessions.\n",
            Language::C => "/* Generated static model; no XML parsing or saved sessions. */\n#include \"openiec61850.h\"\n",
        })?;
        let policy = match self.branch_access {
            crate::fixed_model::BranchAccessPolicy::Disabled => ("Disabled", 0),
            crate::fixed_model::BranchAccessPolicy::OrderedStructure => ("OrderedStructure", 1),
        };
        match language {
            Language::Rust => source.line(format_args!("pub const BRANCH_ACCESS_POLICY: openiec61850_server::fixed_model::BranchAccessPolicy = openiec61850_server::fixed_model::BranchAccessPolicy::{};",policy.0))?,
            Language::C => source.line(format_args!("static const uint8_t openiec61850_branch_access_policy = {}; /* 1: experimental ordered Structure; no report rebinding */",policy.1))?,
        }
        for (field, bytes) in [
            ("identity_vendor", &self.vendor),
            ("identity_model", &self.model),
            ("identity_revision", &self.revision),
        ] {
            if language == Language::C {
                super::validate(bytes, 256)?;
            }
            source.blob(language, 0, field, bytes)?;
        }
        for (index, name) in [
            "process",
            "settings",
            "controls",
            "data_sets",
            "reports",
            "deadbands",
            "substitutions",
            "journals",
            "log_controls",
            "tracking",
            "files",
        ]
        .iter()
        .enumerate()
        {
            if language == Language::Rust {
                source.line(format_args!("pub mod {name} {{"))?;
            }
            let remaining = GeneratorLimits {
                max_output_size: limits.max_output_size - source.text.len(),
            };
            let component = self
                .static_model_component(index, language, remaining)
                .map_err(|e| match e {
                    StaticProcessError::OutputLimit(_) => {
                        StaticProcessError::OutputLimit(limits.max_output_size)
                    }
                    other => other,
                })?;
            source.push(&component)?;
            if language == Language::Rust {
                source.push("}\n")?;
            }
        }
        source.push(match language {
            Language::Rust => RUST_CONSTRUCTOR,
            Language::C => C_CONSTRUCTOR,
        })?;
        Ok(source.text)
    }
    fn static_model_component(
        &self,
        index: usize,
        language: Language,
        limits: GeneratorLimits,
    ) -> Result<String, StaticProcessError> {
        match (index, language) {
            (0, _) => self.generate_static_process_source(language, limits),
            (1, Language::Rust) => self.generate_static_setting_source(limits),
            (1, Language::C) => self.generate_static_setting_c_source(limits),
            (2, Language::Rust) => self.generate_static_control_source(limits),
            (2, Language::C) => self.generate_static_control_c_source(limits),
            (3, _) => self.generate_static_data_set_source(language, limits),
            (4, _) => self.generate_static_report_source(language, limits),
            (5, _) => self.generate_static_deadband_source(language, limits),
            (6, _) => self.generate_static_substitution_source(language, limits),
            (7, _) => self.generate_static_log_journal_source(language, limits),
            (8, _) => self.generate_static_log_control_source(language, limits),
            (9, _) => self.generate_static_service_tracking_source(language, limits),
            (10, _) => self.generate_static_file_service_profile_source(language, limits),
            _ => unreachable!("fixed component list"),
        }
    }
}
const RUST_CONSTRUCTOR: &str = r#"
/// Construct a model with no file-service binding. File-configured artifacts require
/// build_static_model_with_files; omission is rejected rather than dropping behavior.
pub fn build_static_model(
    limits: openiec61850_server::fixed_model::FixedModelLimits,
    max_input_octets: usize,
    setting_handlers: Vec<openiec61850_server::fixed_model::StaticSettingHandler>,
    control_handlers: Vec<openiec61850_server::fixed_model::StaticControlHandler>,
) -> Result<openiec61850_server::fixed_model::FixedMmsModel, openiec61850_server::fixed_model::StaticProcessError> {
    build_static_model_with_files(limits, max_input_octets, setting_handlers, control_handlers, None)
}

/// Construct without XML. Supply one owned setting/control handler per respective row.
/// A failed stage drops the isolated model and all handlers without installation actuation.
/// Limits/budget are caller-selected; budget is checked independently per stage.
/// File storage transfers on call, including failure; methods are never called during construction.
pub fn build_static_model_with_files(
    limits: openiec61850_server::fixed_model::FixedModelLimits,
    max_input_octets: usize,
    setting_handlers: Vec<openiec61850_server::fixed_model::StaticSettingHandler>,
    control_handlers: Vec<openiec61850_server::fixed_model::StaticControlHandler>,
    file_store: Option<Box<dyn openiec61850_server::files::FileStore>>,
) -> Result<openiec61850_server::fixed_model::FixedMmsModel, openiec61850_server::fixed_model::StaticProcessError> {
    if files::STATIC_FILE_SERVICE_PROFILE.is_empty() != file_store.is_none() {
        return Err(openiec61850_server::fixed_model::StaticProcessError::UnsupportedConfiguration("file service storage binding"));
    }
    let mut model = openiec61850_server::fixed_model::FixedMmsModel::from_static_process_variables(
        PROCESS_0_identity_vendor, PROCESS_0_identity_model, PROCESS_0_identity_revision,
        process::PROCESS_VARIABLES, limits)?;
    model.apply_static_branch_access_policy(BRANCH_ACCESS_POLICY)?;
    model.apply_static_setting_groups(settings::STATIC_SETTINGS, setting_handlers, max_input_octets)?;
    model.apply_static_controls(controls::STATIC_CONTROLS, control_handlers, max_input_octets)?;
    model.apply_static_substitutions(substitutions::STATIC_SUBSTITUTIONS, max_input_octets)?;
    model.apply_static_deadbands(deadbands::STATIC_DEADBANDS, max_input_octets)?;
    model.apply_static_data_sets(data_sets::STATIC_DATA_SETS, max_input_octets)?;
    model.apply_static_journals(journals::STATIC_JOURNALS, max_input_octets)?;
    model.apply_static_log_controls(log_controls::STATIC_LOG_CONTROLS, max_input_octets)?;
    model.apply_static_report_controls(reports::STATIC_REPORTS, max_input_octets)?;
    model.apply_static_service_tracking(tracking::STATIC_SERVICE_TRACKING, max_input_octets)?;
    if let Some(store) = file_store {
        model.apply_static_file_service_profile(files::STATIC_FILE_SERVICE_PROFILE[0], store, max_input_octets)?;
        model.set_file_upload_timeout(core::num::NonZeroU64::new(files::STATIC_FILE_UPLOAD_TIMEOUT_MS)
            .expect("generated upload timeout is positive"))
            .expect("file service was installed");
    }
    Ok(model)
}
"#;
const C_CONSTRUCTOR: &str = r"
/* Caller supplies readable callback arrays (one per respective row) and exclusive
 * writable out disjoint from configuration/callback storage. Callback contexts must
 * outlive a successful model; no callback ownership transfer or installation calls.
 * File builder contents transfer only on success, after every other stage. out must
 * be disjoint from that opaque builder. File contents/backend/live state are not embedded.
 * Budget is config.max_input_octets, checked independently by each loader.
 * Failure destroys only the unpublished candidate and preserves *out. */
static inline int32_t openiec61850_static_model_create_impl(
    OpenIec61850StaticProcessConfig config,
    const OpenIec61850SettingActivation *settings,
    const OpenIec61850ControlActuation *controls,
    OpenIec61850MemoryFiles *files,
    const OpenIec61850FileStoreDriver *driver,
    OpenIec61850Model **out)
{
    const OpenIec61850StaticProcessInput input = {
        { PROCESS_0_identity_vendor, sizeof(PROCESS_0_identity_vendor) },
        { PROCESS_0_identity_model, sizeof(PROCESS_0_identity_model) },
        { PROCESS_0_identity_revision, sizeof(PROCESS_0_identity_revision) },
        openiec61850_process_variables, openiec61850_process_variable_count
    };
    OpenIec61850Model *candidate = NULL;
    if (out == NULL) return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    if (files != NULL && driver != NULL) return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    if ((openiec61850_static_file_service_profile_count != 0) !=
        (files != NULL || driver != NULL)) return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    if ((files != NULL || driver != NULL) && openiec61850_static_file_upload_timeout_ms == 0)
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    if (driver != NULL && (driver->snapshot == NULL || driver->commit == NULL ||
        driver->delete_ == NULL || driver->rename == NULL || driver->next == NULL ||
        driver->destroy == NULL)) return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    int32_t status = openiec61850_model_create_static(input, config, &candidate);
    if (status != OPENIEC61850_STATUS_OK) return status;
    status = openiec61850_model_apply_static_branch_access_policy(candidate, openiec61850_branch_access_policy);
    if (status != OPENIEC61850_STATUS_OK) { openiec61850_model_destroy(candidate); return status; }
    status = openiec61850_model_apply_static_settings(candidate, openiec61850_static_settings,
        openiec61850_static_setting_count, settings, config.max_input_octets);
    if (status == OPENIEC61850_STATUS_OK)
        status = openiec61850_model_apply_static_controls(candidate, openiec61850_static_controls,
            openiec61850_static_control_count, controls, config.max_input_octets);
    if (status == OPENIEC61850_STATUS_OK)
        status = openiec61850_model_apply_static_substitutions(candidate, openiec61850_static_substitutions,
            openiec61850_static_substitution_count, config.max_input_octets);
    if (status == OPENIEC61850_STATUS_OK)
        status = openiec61850_model_apply_static_deadbands(candidate, openiec61850_static_deadbands,
            openiec61850_static_deadband_count, config.max_input_octets);
    if (status == OPENIEC61850_STATUS_OK)
        status = openiec61850_model_apply_static_data_sets(candidate, openiec61850_static_data_sets,
            openiec61850_static_data_set_count, config.max_input_octets);
    if (status == OPENIEC61850_STATUS_OK)
        status = openiec61850_model_apply_static_journals(candidate, openiec61850_static_journals,
            openiec61850_static_journal_count, config.max_input_octets);
    if (status == OPENIEC61850_STATUS_OK)
        status = openiec61850_model_apply_static_log_controls(candidate, openiec61850_static_log_controls,
            openiec61850_static_log_control_count, config.max_input_octets);
    if (status == OPENIEC61850_STATUS_OK)
        status = openiec61850_model_apply_static_reports(candidate, openiec61850_static_reports,
            openiec61850_static_report_count, config.max_input_octets);
    if (status != OPENIEC61850_STATUS_OK) { openiec61850_model_destroy(candidate); return status; }
    status = openiec61850_model_apply_static_service_tracking(candidate, openiec61850_static_service_tracking,
        openiec61850_static_service_tracking_count, config.max_input_octets);
    if (status != OPENIEC61850_STATUS_OK) { openiec61850_model_destroy(candidate); return status; }
    if (files != NULL)
        status = openiec61850_model_apply_static_file_service_profile(candidate,
            openiec61850_static_file_service_profile[0], files, config.max_input_octets);
    else if (driver != NULL)
        status = openiec61850_model_attach_file_store(candidate,
            openiec61850_static_file_service_profile[0], *driver, config.max_input_octets);
    if (status == OPENIEC61850_STATUS_OK && (files != NULL || driver != NULL))
        status = openiec61850_model_set_file_upload_timeout(candidate,
            openiec61850_static_file_upload_timeout_ms);
    if (status != OPENIEC61850_STATUS_OK) { openiec61850_model_destroy(candidate); return status; }
    *out = candidate;
    return OPENIEC61850_STATUS_OK;
}

/* Explicit memory storage. Contents transfer only after all model stages succeed.
 * Exclusive valid settings/control spans, builder and writable aligned out. out must
 * be disjoint from inputs/handles. Failure preserves builder and *out. */
static inline int32_t openiec61850_static_model_create_with_files(
    OpenIec61850StaticProcessConfig config,
    const OpenIec61850SettingActivation *settings,
    const OpenIec61850ControlActuation *controls,
    OpenIec61850MemoryFiles *files,
    OpenIec61850Model **out)
{
    return openiec61850_static_model_create_impl(config, settings, controls, files, NULL, out);
}

/* Explicit caller storage for a file-configured artifact. The complete profile,
 * including protected directory scan quota, is generated with the model. All other
 * stages finish before driver ownership transfers. Failure invokes no driver
 * callbacks/destroy and preserves *out. On success model destruction calls destroy.
 * Driver context must satisfy OpenIec61850FileStoreDriver's transferable, atomic,
 * bounded and nonreentrant contract. Exclusive valid settings/control inputs and
 * aligned writable out; out must be disjoint from those inputs and driver context.
 * No storage methods, actuation callbacks or I/O run during construction. */
static inline int32_t openiec61850_static_model_create_with_file_store(
    OpenIec61850StaticProcessConfig config,
    const OpenIec61850SettingActivation *settings,
    const OpenIec61850ControlActuation *controls,
    OpenIec61850FileStoreDriver driver,
    OpenIec61850Model **out)
{
    return openiec61850_static_model_create_impl(config, settings, controls, NULL, &driver, out);
}

/* Compatibility wrapper: a configured file service requires an explicit builder. */
static inline int32_t openiec61850_static_model_create(
    OpenIec61850StaticProcessConfig config,
    const OpenIec61850SettingActivation *settings,
    const OpenIec61850ControlActuation *controls,
    OpenIec61850Model **out)
{
    return openiec61850_static_model_create_with_files(config, settings, controls, NULL, out);
}
";

#[cfg(test)]
mod tests;
