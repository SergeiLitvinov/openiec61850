//! Export process seeds for a selected authored SCL fixture; generated values need no XML.
use openiec61850_mms::{
    data::{Data, encode_data},
    variable_access::type_description::{TypeComponent, TypeDescription},
};
use openiec61850_scl::{
    generator::{GeneratorLimits, Language},
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::scl_model::{
    SclBuildLimits, SclServerSelection, fixed_model_from_document,
};
use openiec61850_server::{
    control::{ControlModel, ControlOperation, ControlPolicy},
    fixed_model::{FixedMmsModel, FixedVariable},
};

// Original typed controls illustrating all four modes, separate from SCL conversion.
// The example handlers do no physical work and must be replaced by the application.
fn add_example_controls(model: &mut FixedMmsModel) -> Result<(), Box<dyn std::error::Error>> {
    let field = |name: &[u8], description| TypeComponent {
        name: Some(name.to_vec()),
        description,
    };
    let schema = TypeDescription::Structure(vec![
        field(b"ctlVal", TypeDescription::Boolean),
        field(
            b"origin",
            TypeDescription::Structure(vec![
                field(b"orCat", TypeDescription::Integer(8)),
                field(b"orIdent", TypeDescription::OctetString(-64)),
            ]),
        ),
        field(b"ctlNum", TypeDescription::Unsigned(8)),
        field(b"Test", TypeDescription::Boolean),
        field(b"T", TypeDescription::UtcTime),
        field(b"operTm", TypeDescription::UtcTime),
    ]);
    for (index, mode) in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ]
    .into_iter()
    .enumerate()
    {
        let base = format!("LLN0$CO$Pos{}", index + 1);
        let command = Data::Structure(vec![
            Data::Boolean(false),
            Data::Structure(vec![Data::Integer(1), Data::OctetString(b"example")]),
            Data::Unsigned(0),
            Data::Boolean(false),
            Data::UtcTime(&[0; 8]),
            Data::UtcTime(&[0; 8]),
        ]);
        let mut add =
            |item: &str, value: &Data<'_>, kind| -> Result<(), Box<dyn std::error::Error>> {
                let mut encoded_value = Vec::new();
                encode_data(value, &mut encoded_value)?;
                model.add_variable(
                    FixedVariable {
                        domain: b"CONTROL".to_vec(),
                        item: item.as_bytes().to_vec(),
                        encoded_value,
                    },
                    kind,
                )?;
                Ok(())
            };
        for suffix in ["Oper", "SBOw", "Cancel"] {
            add(&format!("{base}${suffix}"), &command, schema.clone())?;
        }
        add(
            &format!("{base}$SBO"),
            &Data::VisibleString(b""),
            TypeDescription::VisibleString(-128),
        )?;
        add(
            &format!("LLN0$CF$Pos{}$ctlModel", index + 1),
            &Data::Integer(i64::try_from(index)? + 1),
            TypeDescription::Integer(8),
        )?;
        model.attach_control(
            b"CONTROL",
            base.as_bytes(),
            ControlPolicy {
                model: mode,
                ..ControlPolicy::default()
            },
            Box::new(|_: ControlOperation<'_>| Ok::<(), u16>(())),
        )?;
    }
    Ok(())
}
fn add_example_process_policy(model: &mut FixedMmsModel) -> Result<(), Box<dyn std::error::Error>> {
    model.apply_static_service_tracking(
        &[openiec61850_server::fixed_model::StaticServiceTracking {
            limits: openiec61850_server::service_tracking::ServiceTrackingLimits::default(),
        }],
        4096,
    )?;
    // Explicit application policy, separate from the SCL fixture and physical process seed.
    model.apply_static_file_service(
        openiec61850_server::fixed_model::StaticFileService {
            limits: openiec61850_server::files::FileServiceLimits::default(),
        },
        Box::new(openiec61850_server::files::MemoryFileStore::new(16, 1024)?),
        4096,
    )?;
    model.set_file_upload_timeout(core::num::NonZeroU64::new(5_000).unwrap())?;
    model.add_variable(
        FixedVariable {
            domain: b"PROCESS".to_vec(),
            item: b"LLN0$MX$Example$mag".to_vec(),
            encoded_value: vec![0x85, 1, 10],
        },
        TypeDescription::Integer(16),
    )?;
    model.set_substitution(
        openiec61850_mms::variable_access::ObjectName::DomainSpecific {
            domain_id: b"PROCESS",
            item_id: b"LLN0$MX$Example$mag",
        },
        Some(&Data::Integer(20)),
    )?;
    model.apply_static_journals(
        &[openiec61850_server::fixed_model::StaticJournal {
            reference: "PROCESS/events",
            variable: "application",
            storage: openiec61850_server::logging::LogLimits::default(),
            wire: openiec61850_mms::journal::JournalLimits::default(),
        }],
        4096,
    )?;
    model.add_log_control(
        b"TestIEDLD0",
        b"LLN0$LG$events",
        "TestIEDLD0/LLN0$events",
        "TestIEDLD0/LLN0$eventsLog",
        250,
        0x48,
    )?;
    Ok(())
}
fn write_tables(
    model: &FixedMmsModel,
    output: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(output)?;
    for (language, name) in [
        (Language::Rust, "log_controls.rs"),
        (Language::C, "log_controls.c"),
    ] {
        std::fs::write(
            output.join(name),
            model.generate_static_log_control_source(language, GeneratorLimits::default())?,
        )?;
    }
    for (language, name) in [(Language::Rust, "journals.rs"), (Language::C, "journals.c")] {
        std::fs::write(
            output.join(name),
            model.generate_static_log_journal_source(language, GeneratorLimits::default())?,
        )?;
    }
    for (language, name) in [
        (Language::Rust, "substitutions.rs"),
        (Language::C, "substitutions.c"),
    ] {
        std::fs::write(
            output.join(name),
            model.generate_static_substitution_source(language, GeneratorLimits::default())?,
        )?;
    }
    for (language, name) in [
        (Language::Rust, "deadbands.rs"),
        (Language::C, "deadbands.c"),
    ] {
        std::fs::write(
            output.join(name),
            model.generate_static_deadband_source(language, GeneratorLimits::default())?,
        )?;
    }
    for (language, name) in [(Language::Rust, "process.rs"), (Language::C, "process.c")] {
        std::fs::write(
            output.join(name),
            model.generate_static_process_source(language, GeneratorLimits::default())?,
        )?;
    }
    for (language, name) in [
        (Language::Rust, "data_sets.rs"),
        (Language::C, "data_sets.c"),
    ] {
        std::fs::write(
            output.join(name),
            model.generate_static_data_set_source(language, GeneratorLimits::default())?,
        )?;
    }
    for (language, name) in [(Language::Rust, "reports.rs"), (Language::C, "reports.c")] {
        std::fs::write(
            output.join(name),
            model.generate_static_report_source(language, GeneratorLimits::default())?,
        )?;
    }
    std::fs::write(
        output.join("settings.rs"),
        model.generate_static_setting_source(GeneratorLimits::default())?,
    )?;
    std::fs::write(
        output.join("settings.c"),
        model.generate_static_setting_c_source(GeneratorLimits::default())?,
    )?;
    std::fs::write(
        output.join("controls.rs"),
        model.generate_static_control_source(GeneratorLimits::default())?,
    )?;
    std::fs::write(
        output.join("controls.c"),
        model.generate_static_control_c_source(GeneratorLimits::default())?,
    )?;
    for (language, name) in [(Language::Rust, "model.rs"), (Language::C, "model.c")] {
        std::fs::write(
            output.join(name),
            model.generate_static_model_source(language, GeneratorLimits::default())?,
        )?;
    }
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = std::env::args_os()
        .nth(1)
        .ok_or("usage: static_process_codegen OUTPUT_DIRECTORY")?;
    let output = std::path::Path::new(&output);
    // Add original setting data to the authored fixture; this is not a conformance vector.
    let input = include_str!("../../openiec61850-scl/tests/fixtures/v1/ed2_0.icd")
        .replace("<DataSet name=", "<SettingControl numOfSGs=\"2\" actSG=\"2\"/><DataSet name=")
        .replace("<DO name=\"Mod\" type=\"sps\"/>", "<DO name=\"Mod\" type=\"sps\"/><DO name=\"Setting\" type=\"setting\"/>")
        .replace("</DataTypeTemplates>", r#"<DOType id="setting" cdc="ING"><DA name="setVal" bType="INT32" fc="SG"><Val sGroup="1">11</Val><Val sGroup="2">22</Val></DA><DA name="mode" bType="Enum" type="Mode" fc="CF"><Val>normal</Val></DA></DOType><EnumType id="Mode"><EnumVal ord="-3">normal</EnumVal><EnumVal ord="7">alternate</EnumVal></EnumType></DataTypeTemplates>"#);
    let mut model = fixed_model_from_document(
        input.as_bytes(),
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        SclServerSelection {
            ied_name: "TestIED",
            access_point_name: "AP1",
        },
        b"openiec61850",
        b"static-process",
        b"1",
        SclBuildLimits::default(),
    )?;
    add_example_controls(&mut model)?;
    model.set_branch_access_policy(
        openiec61850_server::fixed_model::BranchAccessPolicy::OrderedStructure,
    );
    add_example_process_policy(&mut model)?;
    model.set_deadband(
        openiec61850_mms::variable_access::ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: b"LLN0$SG$Setting$setVal",
        },
        Some(0.25),
    )?;
    write_tables(&model, output)
}
