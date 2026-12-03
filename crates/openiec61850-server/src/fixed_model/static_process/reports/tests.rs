use super::*;
use crate::fixed_model::{FixedModelLimits, FixedVariable};
use crate::report_control::AssociationId;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::{
    data::Data,
    variable_access::{AccessResult, ObjectName, VariableSpecification},
};

fn model() -> FixedMmsModel {
    let mut model = FixedMmsModel::new_variables(
        b"v",
        b"m",
        b"r",
        vec![FixedVariable {
            domain: b"D".to_vec(),
            item: b"LLN0$ST$A$v".to_vec(),
            encoded_value: vec![0x83, 1, 0xff],
        }],
        FixedModelLimits::default(),
    )
    .unwrap();
    model
        .data_sets_mut()
        .define_static("D/LLN0$events".into(), vec!["D/LLN0$ST$A$v".into()])
        .unwrap();
    model
}
fn row(item: &'static [u8], class: ReportClass) -> StaticReportControl<'static> {
    StaticReportControl {
        domain: b"D",
        item,
        report_id: "report",
        data_set: "D/LLN0$events",
        class,
        configuration_revision: 7,
        buffer_time: 0,
        integrity_period: Some(100),
        triggers: TriggerOptions::all(),
        limits: ReportLimits::default(),
        options: [0x58, 0x80],
    }
}
fn read<'a>(model: &'a FixedMmsModel, item: &[u8]) -> AccessResult<'a> {
    model.read_local(&VariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"D",
            item_id: item,
        },
        alternate_access: None,
    })
}
#[test]
fn installs_disabled_urcb_and_brcb_without_xml_and_owns_identifiers() {
    let mut model = model();
    let report_id = String::from("owned-report");
    let urcb = StaticReportControl {
        report_id: &report_id,
        ..row(b"LLN0$RP$events", ReportClass::Unbuffered)
    };
    model
        .apply_static_report_controls(
            &[urcb, row(b"LLN0$BR$history", ReportClass::Buffered)],
            1024,
        )
        .unwrap();
    drop(report_id);
    assert_eq!(
        read(&model, b"LLN0$RP$events$RptID"),
        AccessResult::Success(Data::VisibleString(b"owned-report"))
    );
    for item in [
        b"LLN0$RP$events$RptEna".as_slice(),
        b"LLN0$BR$history$RptEna",
    ] {
        assert_eq!(
            read(&model, item),
            AccessResult::Success(Data::Boolean(false))
        );
    }
    assert_eq!(
        read(&model, b"LLN0$BR$history$ConfRev"),
        AccessResult::Success(Data::Unsigned(7))
    );
    assert_eq!(model.reports.len(), 2);
    model.disconnect(AssociationId(1));
    assert_eq!(
        read(&model, b"LLN0$RP$events$RptID"),
        AccessResult::Success(Data::VisibleString(b"owned-report"))
    );
}

#[test]
fn reinstalled_rcb_and_lcb_bind_static_set_even_when_owner_zero_shadows_it() {
    let mut model = model();
    let restored = row(b"LLN0$RP$restore", ReportClass::Unbuffered);
    let survivor = row(b"LLN0$BR$history", ReportClass::Buffered);
    model
        .apply_static_report_controls(&[restored, survivor], 1024)
        .unwrap();
    model
        .remove_report_controls(
            &[ObjectName::DomainSpecific {
                domain_id: b"D",
                item_id: restored.item,
            }],
            false,
        )
        .unwrap();
    model
        .data_sets_mut()
        .define_dynamic(AssociationId(0), restored.data_set.into(), vec![])
        .unwrap();
    assert_eq!(
        model
            .data_sets
            .resolve(AssociationId(0), restored.data_set)
            .unwrap()
            .members,
        [] as [alloc::string::String; 0]
    );
    model
        .apply_static_report_controls(&[restored], 1024)
        .unwrap();
    model
        .add_log_control(b"D", b"LLN0$LG$events", restored.data_set, "", 0, 0x40)
        .unwrap();
    let set = model
        .data_sets
        .static_definition(restored.data_set)
        .unwrap();
    assert_eq!(model.reports.len(), 2);
    assert_eq!(model.reports[0].static_seed().item, survivor.item);
    assert_eq!(model.reports[1].static_seed().item, restored.item);
    assert!(
        model
            .reports
            .iter()
            .all(|report| report.bound_data_set() == set)
    );
    assert_eq!(model.logs[0].set.as_ref(), Some(set));
    assert!(
        model
            .generate_static_report_source(Language::C, GeneratorLimits::default())
            .is_ok()
    );
}
#[test]
fn failed_batches_preserve_existing_reports_and_allow_retry() {
    let mut model = model();
    model
        .data_sets_mut()
        .define_dynamic(
            AssociationId(0),
            "$AA/dynamic".into(),
            vec!["D/LLN0$ST$A$v".into()],
        )
        .unwrap();
    let existing = row(b"LLN0$RP$existing", ReportClass::Unbuffered);
    model
        .apply_static_report_controls(&[existing], 1024)
        .unwrap();
    let good = row(b"LLN0$RP$new", ReportClass::Unbuffered);
    for bad in [
        good,
        StaticReportControl {
            data_set: "$AA/dynamic",
            ..row(b"LLN0$RP$bad", ReportClass::Unbuffered)
        },
        StaticReportControl {
            data_set: "D/missing",
            ..row(b"LLN0$RP$bad", ReportClass::Unbuffered)
        },
        StaticReportControl {
            options: [0x80, 0],
            ..row(b"LLN0$RP$bad", ReportClass::Unbuffered)
        },
        row(b"LLN0$RP$bad", ReportClass::Buffered),
        StaticReportControl {
            limits: ReportLimits {
                max_members: 0,
                ..ReportLimits::default()
            },
            ..row(b"LLN0$RP$bad", ReportClass::Unbuffered)
        },
    ] {
        assert!(
            model
                .apply_static_report_controls(&[good, bad], 1024)
                .is_err()
        );
        assert_eq!(model.reports.len(), 1);
        assert_eq!(
            read(&model, b"LLN0$RP$existing$ConfRev"),
            AccessResult::Success(Data::Unsigned(7))
        );
        assert!(matches!(
            read(&model, b"LLN0$RP$new$RptID"),
            AccessResult::Failure(_)
        ));
    }
    assert!(model.apply_static_report_controls(&[good], 1).is_err());
    assert!(model.apply_static_report_controls(&[], 0).is_err());
    assert!(
        model
            .apply_static_report_controls(&[good; 16], 1024)
            .is_err()
    );
    assert_eq!(model.reports.len(), 1);
    model.apply_static_report_controls(&[good], 1024).unwrap();
    assert_eq!(model.reports.len(), 2);
}

#[test]
fn exports_stable_config_tables_with_exact_quotas_and_explicit_c_limits() {
    let mut original = model();
    let rows = [
        row(b"LLN0$RP$z", ReportClass::Unbuffered),
        StaticReportControl {
            report_id: "quoted\"\\id",
            integrity_period: None,
            limits: ReportLimits {
                max_members: 16,
                max_pending_bytes: 4096,
                ..ReportLimits::default()
            },
            ..row(b"LLN0$BR$a", ReportClass::Buffered)
        },
    ];
    original.apply_static_report_controls(&rows, 4096).unwrap();
    let seeds: Vec<_> = original
        .reports
        .iter()
        .map(crate::fixed_model::reports::WireReport::static_seed)
        .collect();
    let mut restored = model();
    restored.apply_static_report_controls(&seeds, 4096).unwrap();
    for language in [Language::Rust, Language::C] {
        let source = original
            .generate_static_report_source(language, GeneratorLimits::default())
            .unwrap();
        assert_eq!(
            source,
            restored
                .generate_static_report_source(language, GeneratorLimits::default())
                .unwrap()
        );
        assert_eq!(
            source,
            original
                .generate_static_report_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len()
                    }
                )
                .unwrap()
        );
        assert!(matches!(
            original.generate_static_report_source(
                language,
                GeneratorLimits {
                    max_output_size: source.len() - 1
                }
            ),
            Err(StaticProcessError::OutputLimit(_))
        ));
    }
    assert!(
        original
            .generate_static_report_source(Language::Rust, GeneratorLimits::default())
            .unwrap()
            .contains("quoted\\\"\\\\id")
    );
    let mut large = model();
    large
        .apply_static_report_controls(
            &[StaticReportControl {
                limits: ReportLimits {
                    max_pending_bytes: usize::MAX,
                    ..ReportLimits::default()
                },
                ..row(b"LLN0$RP$large", ReportClass::Unbuffered)
            }],
            4096,
        )
        .unwrap();
    assert!(
        large
            .generate_static_report_source(Language::C, GeneratorLimits::default())
            .is_err()
    );
    assert!(
        large
            .generate_static_report_source(Language::Rust, GeneratorLimits::default())
            .is_ok()
    );
    let empty = model();
    assert!(
        empty
            .generate_static_report_source(Language::C, GeneratorLimits::default())
            .unwrap()
            .contains("openiec61850_static_report_count = 0")
    );
    assert!(
        empty
            .generate_static_report_source(Language::Rust, GeneratorLimits::default())
            .unwrap()
            .contains("STATIC_REPORTS")
    );
}
