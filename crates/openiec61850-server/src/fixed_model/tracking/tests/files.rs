//! Original end-to-end file identity tracking with denied and stale owner-scoped handles.
use super::*;
use crate::files::{FileBytes, FilePath, FileStore};
use openiec61850_mms::file_service as wire;

fn file_model() -> FixedMmsModel {
    let mut model = model();
    let mut store = MemoryFileStore::new(8, 512).unwrap();
    store
        .commit(
            &FilePath::new("folder/original").unwrap(),
            FileBytes::from(&b"data"[..]),
            false,
        )
        .unwrap();
    model.files = Some(FileService::new(Box::new(store), FileServiceLimits::default()).unwrap());
    model
}
fn records(model: &FixedMmsModel) -> Vec<&crate::service_tracking::ServiceRecord> {
    model
        .service_tracking()
        .unwrap()
        .query(0, None, 20)
        .unwrap()
}

#[test]
fn file_directory_audits_root_without_disclosing_continuation() {
    let mut model = file_model();
    let owner = AssociationId(1);
    let mut request = Vec::new();
    wire::encode_file_directory_request(
        1,
        None,
        Some(&wire::FileName {
            components: vec![b"private-cursor"],
        }),
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();
    let records = records(&model);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].object_reference, "$MMS/FileDirectory");
    assert_eq!(records[0].service, TrackedService::File);
    assert!(matches!(records[0].result, ServiceResult::Failure { .. }));
}

#[test]
fn file_read_and_close_capture_owner_identity_before_handle_removal() {
    let mut model = file_model();
    let owner = AssociationId(1);
    let stranger = AssociationId(2);
    let mut request = Vec::new();
    wire::encode_file_open_request(
        1,
        &wire::FileName {
            components: vec![b"folder/", b"original"],
        },
        0,
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    let response = model.dispatch_association(&request, owner).unwrap();
    let handle = wire::decode_file_open_response(&response)
        .unwrap()
        .1
        .frsm_id;
    request.clear();
    wire::encode_file_read_request(2, handle, &mut request);
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();
    model.dispatch_association(&request, stranger).unwrap();
    model.dispatch_association(&request, owner).unwrap();
    request.clear();
    wire::encode_file_close_request(3, handle, &mut request);
    model.dispatch_association(&request, owner).unwrap();
    model.dispatch_association(&request, owner).unwrap();
    let records = records(&model);
    assert_eq!(records.len(), 6);
    for index in [0, 1, 3, 4] {
        assert_eq!(records[index].object_reference, "folder/original");
    }
    assert_eq!(records[2].object_reference, "$MMS/FileRead");
    assert_eq!(records[2].association, stranger);
    assert_eq!(records[5].object_reference, "$MMS/FileClose");
    for index in [0, 3, 4] {
        assert_eq!(records[index].result, ServiceResult::Success);
    }
    for index in [1, 2, 5] {
        assert!(matches!(
            records[index].result,
            ServiceResult::Failure { .. }
        ));
    }
    assert!(
        records
            .iter()
            .all(|record| record.service == TrackedService::File)
    );
}

#[test]
fn file_close_denial_and_short_reply_budget_preserve_snapshot_until_retry() {
    let mut model = file_model();
    let owner = AssociationId(1);
    let mut request = Vec::new();
    wire::encode_file_open_request(
        127,
        &wire::FileName {
            components: vec![b"folder/original"],
        },
        0,
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    let reply = model.dispatch_association(&request, owner).unwrap();
    let handle = wire::decode_file_open_response(&reply).unwrap().1.frsm_id;
    request.clear();
    wire::encode_file_close_request(128, handle, &mut request);
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();

    let mut expected = Vec::new();
    wire::encode_file_close_response(128, &mut expected);
    assert!(matches!(
        model.dispatch_association_with_response_limit(&request, owner, expected.len() - 1),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    let mut read = Vec::new();
    wire::encode_file_read_request(129, handle, &mut read);
    let reply = model.dispatch_association(&read, owner).unwrap();
    let (_, contents) =
        wire::decode_file_read_response(&reply, wire::FileLimits::default()).unwrap();
    assert_eq!(contents.data, b"data");
    assert!(!contents.more_follows);

    assert_eq!(
        model
            .dispatch_association_with_response_limit(&request, owner, expected.len())
            .unwrap(),
        expected
    );
    model.dispatch_association(&request, owner).unwrap();
    let records = records(&model);
    assert_eq!(records.len(), 6);
    for (record, result) in records[..5].iter().zip([
        ServiceResult::Success,
        ServiceResult::Failure {
            error_class: 11,
            error_code: 6,
        },
        ServiceResult::Failure {
            error_class: 11,
            error_code: 9,
        },
        ServiceResult::Success,
        ServiceResult::Success,
    ]) {
        assert_eq!(record.association, owner);
        assert_eq!(record.service, TrackedService::File);
        assert_eq!(record.object_reference, "folder/original");
        assert_eq!(record.result, result);
    }
    assert_eq!(records[5].object_reference, "$MMS/FileClose");
    assert_eq!(
        records[5].result,
        ServiceResult::Failure {
            error_class: 11,
            error_code: 5
        }
    );
}

#[test]
fn rename_keeps_both_names_and_delete_directory_keep_their_requested_target() {
    let mut model = file_model();
    let owner = AssociationId(3);
    let source = wire::FileName {
        components: vec![b"folder/original"],
    };
    let target = wire::FileName {
        components: vec![b"folder/new"],
    };
    let mut request = Vec::new();
    wire::encode_file_rename_request(
        1,
        &source,
        &target,
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();
    model.dispatch_association(&request, owner).unwrap();
    request.clear();
    wire::encode_file_delete_request(2, &target, wire::FileLimits::default(), &mut request)
        .unwrap();
    model.dispatch_association(&request, owner).unwrap();
    request.clear();
    wire::encode_file_directory_request(
        3,
        Some(&wire::FileName {
            components: vec![b"folder"],
        }),
        None,
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    model.dispatch_association(&request, owner).unwrap();
    let records = records(&model);
    assert_eq!(
        records
            .iter()
            .map(|r| r.object_reference.as_str())
            .collect::<Vec<_>>(),
        [
            "folder/original",
            "folder/new",
            "folder/original",
            "folder/new",
            "folder/new",
            "folder"
        ]
    );
    for record in &records[..2] {
        assert!(matches!(record.result, ServiceResult::Failure { .. }));
    }
    for record in &records[2..] {
        assert_eq!(record.result, ServiceResult::Success);
    }
    assert!(
        records
            .iter()
            .all(|record| record.association == owner && record.service == TrackedService::File)
    );
}

#[test]
fn malformed_directory_audits_service_without_recording_request_bytes() {
    use openiec61850_mms::confirmed::{ConfirmedPdu, ConfirmedService, encode_confirmed_request};

    let mut model = file_model();
    let owner = AssociationId(3);
    let mut request = Vec::new();
    encode_confirmed_request(
        ConfirmedPdu {
            invoke_id: 1,
            service: ConfirmedService {
                tag_number: 77,
                constructed: true,
                contents: &[0xff],
            },
        },
        &mut request,
    );
    assert!(model.dispatch_association(&request, owner).is_err());
    let records = records(&model);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].association, owner);
    assert_eq!(records[0].service, TrackedService::File);
    assert_eq!(
        records[0].object_reference,
        "$MMS/FileDirectory/malformed-request"
    );
    assert!(matches!(records[0].result, ServiceResult::Failure { .. }));
}

#[test]
fn directory_audits_invalid_specification_without_exposing_it() {
    let mut model = file_model();
    let owner = AssociationId(3);
    let mut request = Vec::new();
    wire::encode_file_directory_request(
        1,
        Some(&wire::FileName {
            components: vec![b"../private"],
        }),
        None,
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    model.dispatch_association(&request, owner).unwrap();
    let records = records(&model);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].association, owner);
    assert_eq!(records[0].service, TrackedService::File);
    assert_eq!(
        records[0].object_reference,
        "$MMS/FileDirectory/invalid-specification"
    );
    assert!(matches!(records[0].result, ServiceResult::Failure { .. }));
}

#[test]
fn directory_audits_requested_prefix_and_preserves_resource_failure_without_wire_reply() {
    let mut model = file_model();
    let owner = AssociationId(3);
    let mut request = Vec::new();
    wire::encode_file_directory_request(
        128,
        Some(&wire::FileName {
            components: vec![b"folder"],
        }),
        Some(&wire::FileName {
            components: vec![b"folder/marker"],
        }),
        wire::FileLimits::default(),
        &mut request,
    )
    .unwrap();
    let denied = model
        .dispatch_authorized(&request, subject(owner), &DenyAll)
        .unwrap();
    assert!(matches!(
        model.dispatch_for_connection(
            &request,
            owner,
            Some((subject(owner), &DenyAll)),
            denied.len() - 1
        ),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    assert!(matches!(
        model.dispatch_association_with_response_limit(&request, owner, 0),
        Err(FixedModelError::ResourceLimit("negative response bytes"))
    ));
    let _page = model.dispatch_association(&request, owner).unwrap();
    let records = records(&model);
    assert_eq!(records.len(), 4);
    assert!(records.iter().all(|record| {
        record.association == owner
            && record.service == TrackedService::File
            && record.object_reference == "folder"
    }));
    for (record, error_code) in records.iter().zip([6, 6, 9]) {
        assert_eq!(
            record.result,
            ServiceResult::Failure {
                error_class: 11,
                error_code,
            }
        );
    }
    assert_eq!(records[3].result, ServiceResult::Success);
}
