use super::*;
use crate::fixed_model::FixedModelLimits;
use alloc::vec;
fn model() -> FixedMmsModel {
    FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default()).unwrap()
}
fn row() -> StaticServiceTracking {
    StaticServiceTracking {
        limits: ServiceTrackingLimits {
            max_records: 1,
            max_object_reference_octets: 64,
            max_query_records: 1,
        },
    }
}
const IDENTIFY: &[u8] = &[0xa0, 5, 2, 1, 1, 0x82, 0];
#[test]
fn rejected_or_empty_batches_preserve_history_sequence_and_failures() {
    let mut model = model();
    model.apply_static_service_tracking(&[row()], 4096).unwrap();
    for _ in 0..3 {
        model.dispatch(IDENTIFY).unwrap();
    }
    model.tracking_failures = 11;
    assert!(model.apply_static_service_tracking(&[row()], 4096).is_err());
    model.apply_static_service_tracking(&[], 4096).unwrap();
    assert_eq!(
        model.service_tracking().unwrap().latest().unwrap().sequence,
        3
    );
    assert_eq!(model.service_tracking_failures(), 11);
    model.dispatch(IDENTIFY).unwrap();
    assert_eq!(
        model.service_tracking().unwrap().latest().unwrap().sequence,
        4
    );
}
#[test]
fn invalid_profile_and_budget_never_install() {
    let mut model = model();
    for limits in [
        ServiceTrackingLimits {
            max_records: 0,
            ..row().limits
        },
        ServiceTrackingLimits {
            max_records: 4097,
            ..row().limits
        },
        ServiceTrackingLimits {
            max_object_reference_octets: 1025,
            ..row().limits
        },
        ServiceTrackingLimits {
            max_query_records: 1025,
            ..row().limits
        },
    ] {
        assert!(
            model
                .apply_static_service_tracking(&[StaticServiceTracking { limits }], 4096)
                .is_err()
        );
    }
    for budget in [0, 1, 8 * 1024 * 1024 + 1] {
        assert!(
            model
                .apply_static_service_tracking(&[row()], budget)
                .is_err()
        );
    }
    assert!(
        model
            .apply_static_service_tracking(&[row(), row()], 4096)
            .is_err()
    );
    assert!(model.service_tracking().is_none());
}
#[test]
fn generation_exact_quota_excludes_records_and_counters() {
    let mut model = model();
    model.apply_static_service_tracking(&[row()], 4096).unwrap();
    for language in [Language::Rust, Language::C] {
        let source = model
            .generate_static_service_tracking_source(language, GeneratorLimits::default())
            .unwrap();
        assert_eq!(
            source,
            model
                .generate_static_service_tracking_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len()
                    }
                )
                .unwrap()
        );
        assert!(matches!(
            model.generate_static_service_tracking_source(
                language,
                GeneratorLimits {
                    max_output_size: source.len() - 1
                }
            ),
            Err(StaticProcessError::OutputLimit(_))
        ));
        let complete = model
            .generate_static_model_source(language, GeneratorLimits::default())
            .unwrap();
        model.dispatch(IDENTIFY).unwrap();
        assert_eq!(
            complete,
            model
                .generate_static_model_source(language, GeneratorLimits::default())
                .unwrap()
        );
    }
}
