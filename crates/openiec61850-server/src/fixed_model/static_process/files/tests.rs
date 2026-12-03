use super::*;
use crate::{
    files::{FilePath, MemoryFileStore},
    fixed_model::FixedModelLimits,
};
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use openiec61850_mms::file_service as wire;
use std::sync::Arc;
fn model() -> FixedMmsModel {
    FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default()).unwrap()
}
fn row() -> StaticFileService {
    StaticFileService {
        limits: FileServiceLimits {
            chunk_bytes: 2,
            ..FileServiceLimits::default()
        },
    }
}
#[test]
fn explicit_store_and_duplicate_preserve_open_read_position() {
    let mut model = model();
    let mut store = MemoryFileStore::new(4, 64).unwrap();
    store
        .commit(
            &FilePath::new("seed.bin").unwrap(),
            Arc::from(&b"abcd"[..]),
            false,
        )
        .unwrap();
    model
        .apply_static_file_service(row(), Box::new(store), 4096)
        .unwrap();
    let sources: Vec<_> = [Language::Rust, Language::C]
        .into_iter()
        .map(|language| {
            (
                language,
                model
                    .generate_static_model_source(language, GeneratorLimits::default())
                    .unwrap(),
            )
        })
        .collect();
    let service = model.files.as_mut().unwrap();
    assert_eq!(service.limits().chunk_bytes, 2);
    let mut request = Vec::new();
    wire::encode_file_open_request(
        1,
        &wire::FileName {
            components: vec![b"seed.bin"],
        },
        0,
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    let response = service
        .dispatch(&request, crate::report_control::AssociationId(1), |_, _| {
            true
        })
        .unwrap();
    let handle = wire::decode_file_open_response(&response)
        .unwrap()
        .1
        .frsm_id;
    let mut read = Vec::new();
    wire::encode_file_read_request(2, handle, &mut read);
    let response = service
        .dispatch(&read, crate::report_control::AssociationId(1), |_, _| true)
        .unwrap();
    assert_eq!(
        wire::decode_file_read_response(&response, wire::FileLimits::default())
            .unwrap()
            .1
            .data,
        b"ab"
    );
    assert!(
        model
            .apply_static_file_service(row(), Box::new(MemoryFileStore::new(4, 64).unwrap()), 4096)
            .is_err()
    );
    let response = model
        .files
        .as_mut()
        .unwrap()
        .dispatch(&read, crate::report_control::AssociationId(1), |_, _| true)
        .unwrap();
    assert_eq!(
        wire::decode_file_read_response(&response, wire::FileLimits::default())
            .unwrap()
            .1
            .data,
        b"cd"
    );
    for (language, source) in sources {
        assert_eq!(
            source,
            model
                .generate_static_model_source(language, GeneratorLimits::default())
                .unwrap()
        );
    }
}
#[test]
fn preflight_rejects_invalid_profiles_without_installation() {
    let model = model();
    for budget in [0, 1, 8 * 1024 * 1024 + 1] {
        assert!(model.validate_static_file_service(row(), budget).is_err());
    }
    for limits in [
        FileServiceLimits {
            handles: 0,
            ..row().limits
        },
        FileServiceLimits {
            handles: 1025,
            ..row().limits
        },
        FileServiceLimits {
            handles_per_association: 65,
            ..row().limits
        },
        FileServiceLimits {
            file_bytes: 0,
            ..row().limits
        },
        FileServiceLimits {
            file_bytes: 16 * 1024 * 1024 + 1,
            ..row().limits
        },
        FileServiceLimits {
            snapshot_bytes: 1,
            ..row().limits
        },
        FileServiceLimits {
            snapshot_bytes: 64 * 1024 * 1024 + 1,
            ..row().limits
        },
        FileServiceLimits {
            chunk_bytes: 65501,
            ..row().limits
        },
        FileServiceLimits {
            directory_entries: 4097,
            ..row().limits
        },
    ] {
        assert!(
            model
                .validate_static_file_service(StaticFileService { limits }, 4096)
                .is_err()
        );
    }
    assert!(model.files.is_none());
}

#[test]
fn file_generation_has_exact_quota_and_empty_sentinel() {
    let mut model = model();
    for configured in [false, true] {
        if configured {
            model
                .apply_static_file_service(
                    row(),
                    Box::new(MemoryFileStore::new(4, 64).unwrap()),
                    4096,
                )
                .unwrap();
        }
        for language in [Language::Rust, Language::C] {
            let source = model
                .generate_static_file_service_source(language, GeneratorLimits::default())
                .unwrap();
            assert_eq!(
                source,
                model
                    .generate_static_file_service_source(
                        language,
                        GeneratorLimits {
                            max_output_size: source.len()
                        }
                    )
                    .unwrap()
            );
            assert!(matches!(
                model.generate_static_file_service_source(
                    language,
                    GeneratorLimits {
                        max_output_size: source.len() - 1
                    }
                ),
                Err(StaticProcessError::OutputLimit(_))
            ));
            if language == Language::C {
                assert!(source.contains(if configured {
                    "_count = 1;"
                } else {
                    "_count = 0;"
                }));
            }
        }
    }
}

#[test]
fn runtime_limits_outside_static_profile_are_not_silently_exported() {
    let mut model = model();
    model.set_file_service(
        FileService::new(
            Box::new(MemoryFileStore::new(4, 64).unwrap()),
            FileServiceLimits {
                handles: 1025,
                ..row().limits
            },
        )
        .unwrap(),
    );
    for language in [Language::Rust, Language::C] {
        assert!(
            model
                .generate_static_file_service_source(language, GeneratorLimits::default())
                .is_err()
        );
        assert!(
            model
                .generate_static_model_source(language, GeneratorLimits::default())
                .is_err()
        );
    }
}

#[test]
fn static_file_profiles_preserve_upload_timeout_without_changing_the_row() {
    let mut model = model();
    assert_eq!(model.file_upload_timeout_ms(), None);
    let timeout = core::num::NonZeroU64::new(500).unwrap();
    assert_eq!(
        model.set_file_upload_timeout(timeout),
        Err(crate::files::FileFailure::Invalid)
    );
    model
        .apply_static_file_service(row(), Box::new(MemoryFileStore::new(4, 64).unwrap()), 4096)
        .unwrap();
    model.set_file_upload_timeout(timeout).unwrap();
    for language in [Language::Rust, Language::C] {
        let limits = GeneratorLimits::default();
        assert!(
            model
                .generate_static_file_service_source(language, limits)
                .is_err()
        );
        let (constant, setter) = match language {
            Language::Rust => (
                "STATIC_FILE_UPLOAD_TIMEOUT_MS: u64 = 500;",
                "model.set_file_upload_timeout(",
            ),
            Language::C => (
                "openiec61850_static_file_upload_timeout_ms = UINT64_C(500);",
                "openiec61850_model_set_file_upload_timeout(candidate,",
            ),
        };
        let profile = model
            .generate_static_file_service_profile_source(language, limits)
            .unwrap();
        let complete = model
            .generate_static_model_source(language, limits)
            .unwrap();
        assert!(profile.contains(constant));
        assert!(complete.contains(constant) && complete.contains(setter));
    }
    assert_eq!(model.file_upload_timeout_ms(), Some(500));
}

#[test]
fn complete_profile_replays_nondefault_directory_scan_and_rejects_before_install() {
    let mut original = model();
    let profile = StaticFileServiceProfile {
        service: row(),
        directory_scan_entries: 32,
    };
    let bad = StaticFileServiceProfile {
        directory_scan_entries: 16,
        ..profile
    };
    assert!(
        original
            .validate_static_file_service_profile(bad, 4096)
            .is_err()
    );
    assert!(
        original
            .apply_static_file_service_profile(
                bad,
                Box::new(MemoryFileStore::new(4, 64).unwrap()),
                4096
            )
            .is_err()
    );
    assert_eq!(original.file_directory_scan_entries(), None);
    original
        .apply_static_file_service_profile(
            profile,
            Box::new(MemoryFileStore::new(4, 64).unwrap()),
            4096,
        )
        .unwrap();
    assert_eq!(original.file_directory_scan_entries(), Some(32));
    for language in [Language::Rust, Language::C] {
        let standalone = original
            .generate_static_file_service_profile_source(language, GeneratorLimits::default())
            .unwrap();
        let complete = original
            .generate_static_model_source(language, GeneratorLimits::default())
            .unwrap();
        assert!(standalone.contains("32"));
        assert!(complete.contains("32"));
        assert!(complete.contains("apply_static_file_service_profile"));
        assert!(
            original
                .generate_static_file_service_source(language, GeneratorLimits::default())
                .is_err()
        );
        assert!(
            original
                .generate_static_file_service_profile_source(
                    language,
                    GeneratorLimits { max_output_size: 1 }
                )
                .is_err()
        );
    }
    assert!(
        original
            .apply_static_file_service_profile(
                profile,
                Box::new(MemoryFileStore::new(4, 64).unwrap()),
                4096
            )
            .is_err()
    );
    assert_eq!(original.file_directory_scan_entries(), Some(32));
}
