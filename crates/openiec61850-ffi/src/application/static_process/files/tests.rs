use super::*;
use crate::OPENIEC61850_STATUS_OK;
use openiec61850_server::{
    files::{FilePath, FileStore, MemoryFileStore},
    fixed_model::FixedModelLimits,
};
use std::{ptr, sync::Arc};
#[test]
fn explicit_limits_validate_before_consuming_builder() {
    let mut owned = Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: Vec::new(),
    });
    let mut store = MemoryFileStore::new(4, 64).unwrap();
    let path = FilePath::new("seed.bin").unwrap();
    store.commit(&path, Arc::from(&b"seed"[..]), false).unwrap();
    let mut files = Box::new(OpenIec61850MemoryFiles { store: Some(store) });
    let dest = &raw mut *owned;
    let builder = &raw mut *files;
    let config = OpenIec61850StaticFileService {
        handles: 4,
        handles_per_association: 2,
        snapshot_bytes: 64,
        file_bytes: 64,
        chunk_bytes: 2,
        directory_entries: 4,
    };
    for bad in [
        ptr::null_mut(),
        dest.cast(),
        builder.cast::<u8>().wrapping_add(1).cast(),
    ] {
        assert_eq!(
            unsafe { openiec61850_model_apply_static_file_service(dest, config, bad, 4096) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
    }
    assert_eq!(
        unsafe { openiec61850_model_apply_static_file_service(dest, config, builder, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    let invalid = OpenIec61850StaticFileService {
        handles: 0,
        ..config
    };
    assert_eq!(
        unsafe { openiec61850_model_apply_static_file_service(dest, invalid, builder, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        &*files.store.as_ref().unwrap().snapshot(&path, 64).unwrap(),
        b"seed"
    );
    assert_eq!(
        unsafe { openiec61850_model_apply_static_file_service(dest, config, builder, 4096) },
        OPENIEC61850_STATUS_OK
    );
    assert!(files.store.is_none());
    files.store = Some(MemoryFileStore::new(4, 64).unwrap());
    files
        .store
        .as_mut()
        .unwrap()
        .commit(&path, Arc::from(&b"second"[..]), false)
        .unwrap();
    assert_eq!(
        unsafe { openiec61850_model_apply_static_file_service(dest, config, builder, 4096) },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert_eq!(
        &*files.store.as_ref().unwrap().snapshot(&path, 64).unwrap(),
        b"second"
    );
}

#[test]
fn directory_scan_configuration_requires_service_and_preserves_quota_on_failure() {
    let mut model = Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: b"retained".to_vec(),
    });
    let handle = &raw mut *model;
    assert_eq!(
        unsafe { openiec61850_model_set_file_upload_timeout(handle, 100) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_model_set_file_directory_scan_entries(std::ptr::null_mut(), 32) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_model_set_file_directory_scan_entries(handle, 32) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    model.model.set_file_service(
        openiec61850_server::files::FileService::new(
            Box::new(MemoryFileStore::new(4, 64).unwrap()),
            FileServiceLimits::default(),
        )
        .unwrap(),
    );
    assert_eq!(
        unsafe { openiec61850_model_set_file_directory_scan_entries(handle, 32) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe { openiec61850_model_set_file_upload_timeout(handle, 100) },
        OPENIEC61850_STATUS_OK
    );
    assert_eq!(
        unsafe { openiec61850_model_set_file_upload_timeout(handle, 0) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(model.model.file_upload_timeout_ms(), Some(100));
    for maximum in [0, 16, 1_048_577] {
        assert_eq!(
            unsafe { openiec61850_model_set_file_directory_scan_entries(handle, maximum) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(model.model.file_directory_scan_entries(), Some(32));
    }
    assert_eq!(model.result, b"retained");
}

#[test]
fn complete_profile_admission_does_not_consume_storage_on_failure() {
    let mut model = Box::new(OpenIec61850Model {
        origin: None,
        model: FixedMmsModel::new_variables(b"v", b"m", b"r", vec![], FixedModelLimits::default())
            .unwrap(),
        result: Vec::new(),
    });
    let mut files = Box::new(OpenIec61850MemoryFiles {
        store: Some(MemoryFileStore::new(4, 64).unwrap()),
    });
    let profile = OpenIec61850StaticFileServiceProfile {
        service: OpenIec61850StaticFileService {
            handles: 4,
            handles_per_association: 2,
            snapshot_bytes: 64,
            file_bytes: 64,
            chunk_bytes: 2,
            directory_entries: 4,
        },
        directory_scan_entries: 32,
    };
    let dest = &raw mut *model;
    let builder = &raw mut *files;
    assert_eq!(
        unsafe { openiec61850_model_apply_static_file_service_profile(dest, profile, builder, 1) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    let bad = OpenIec61850StaticFileServiceProfile {
        directory_scan_entries: 4,
        ..profile
    };
    assert_eq!(
        unsafe { openiec61850_model_apply_static_file_service_profile(dest, bad, builder, 4096) },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert!(files.store.is_some());
    assert_eq!(model.model.file_directory_scan_entries(), None);
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_file_service_profile(dest, profile, builder, 4096)
        },
        OPENIEC61850_STATUS_OK
    );
    assert!(files.store.is_none());
    assert_eq!(model.model.file_directory_scan_entries(), Some(32));
    files.store = Some(MemoryFileStore::new(4, 64).unwrap());
    assert_eq!(
        unsafe {
            openiec61850_model_apply_static_file_service_profile(dest, profile, builder, 4096)
        },
        OPENIEC61850_STATUS_MALFORMED_INPUT
    );
    assert!(files.store.is_some());
    assert_eq!(model.model.file_directory_scan_entries(), Some(32));
}
