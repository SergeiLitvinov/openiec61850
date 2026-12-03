use crate::{
    control::ControlModel,
    fixed_model::controls::tests::{model, operate},
};
use alloc::format;
use alloc::vec;
use openiec61850_scl::generator::GeneratorLimits;
use std::sync::atomic::Ordering;

#[test]
fn policy_export_excludes_live_commands_and_detects_ctl_model_drift() {
    for mode in [
        ControlModel::Direct,
        ControlModel::SelectBeforeOperate,
        ControlModel::DirectEnhanced,
        ControlModel::SelectBeforeOperateEnhanced,
    ] {
        let (mut model, calls) = model(mode);
        let source = model
            .generate_static_control_source(GeneratorLimits::default())
            .unwrap();
        assert!(source.contains(&format!("model: ControlModel::{mode:?}")));
        assert!(source.contains("selection_timeout: 10000"));
        assert!(source.contains("cancel_scheduled_on_disconnect: true"));
        let c_source = model
            .generate_static_control_c_source(GeneratorLimits::default())
            .unwrap();
        assert!(c_source.contains("openiec61850_static_control_count = 1;"));
        assert_eq!(
            c_source,
            model
                .generate_static_control_c_source(GeneratorLimits {
                    max_output_size: c_source.len()
                })
                .unwrap()
        );
        assert!(
            model
                .generate_static_control_c_source(GeneratorLimits {
                    max_output_size: c_source.len() - 1
                })
                .is_err()
        );
        assert_eq!(
            source,
            model
                .generate_static_control_source(GeneratorLimits {
                    max_output_size: source.len()
                })
                .unwrap()
        );
        assert!(
            model
                .generate_static_control_source(GeneratorLimits {
                    max_output_size: source.len() - 1
                })
                .is_err()
        );
        operate(&mut model, 1, true);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            c_source,
            model
                .generate_static_control_c_source(GeneratorLimits::default())
                .unwrap()
        );
        assert_eq!(
            source,
            model
                .generate_static_control_source(GeneratorLimits::default())
                .unwrap()
        );
        let position = model
            .variables
            .iter()
            .position(|v| v.item == b"LLN0$CF$Pos$ctlModel")
            .unwrap();
        let previous = model.variables[position].encoded_value.clone();
        model.variables[position].encoded_value = vec![0x85, 1, 99];
        assert!(
            model
                .generate_static_control_c_source(GeneratorLimits::default())
                .is_err()
        );
        assert!(
            model
                .generate_static_control_source(GeneratorLimits::default())
                .is_err()
        );
        model.variables[position].encoded_value = previous;
        model.set_time(1000);
        model.control_output(crate::report_control::AssociationId(41), &mut |_, _| true);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            source,
            model
                .generate_static_control_source(GeneratorLimits::default())
                .unwrap()
        );
    }
}

#[test]
fn empty_export_has_no_unused_policy_import_and_enforces_quota() {
    let (mut model, _) = model(ControlModel::Direct);
    model.controls.clear();
    let source = model
        .generate_static_control_source(GeneratorLimits::default())
        .unwrap();
    assert!(source.contains("pub static STATIC_CONTROLS: &[StaticControl<'static>] = &[\n];"));
    assert!(!source.contains("use openiec61850_server::control"));
    let c_source = model
        .generate_static_control_c_source(GeneratorLimits::default())
        .unwrap();
    assert!(c_source.contains("openiec61850_static_control_count = 0;"));
    assert!(c_source.contains("{ { NULL, 0 }, { NULL, 0 }, { 0, 0, 0, 0, 0 } }"));
    assert!(
        model
            .generate_static_control_source(GeneratorLimits { max_output_size: 0 })
            .is_err()
    );
}
