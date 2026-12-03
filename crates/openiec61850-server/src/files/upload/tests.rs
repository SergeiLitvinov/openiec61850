//! Reverse-file codec/budget refusal must preserve the original transfer and quotas.
use super::*;
use crate::files::{FileServiceLimits, MemoryFileStore};
use alloc::boxed::Box;
const OWNER: AssociationId = AssociationId(1);
fn service() -> FileService {
    FileService::new(
        Box::new(MemoryFileStore::new(8, 512).unwrap()),
        FileServiceLimits {
            file_bytes: 128,
            snapshot_bytes: 256,
            ..FileServiceLimits::default()
        },
    )
    .unwrap()
}
fn request(action: UploadAction) -> (u32, wire::FileRequest) {
    let UploadAction::Request(bytes) = action else {
        panic!("reverse request");
    };
    wire::decode_file_request(&bytes, wire::FileLimits::default()).unwrap()
}

#[test]
fn final_close_reports_a_destination_created_during_the_transfer() {
    let mut service = service();
    let destination = FilePath::new("destination").unwrap();
    service
        .store
        .commit(&destination, Arc::from(&b"previous"[..]), false)
        .unwrap();
    service.uploads.insert(
        OWNER,
        Upload {
            cancelled: false,
            original_id: 128,
            expected_id: 129,
            destination: destination.clone(),
            stage: Stage::Close(None),
            size: 4,
            bytes: b"data".to_vec(),
            deadline: 100,
        },
    );
    service.retained = 4;
    let mut close = Vec::new();
    wire::encode_file_close_response(129, &mut close);
    let expected = failure_response(128, FileFailure::Exists).unwrap();
    let UploadAction::Complete(reply) = service
        .advance_upload(OWNER, &close, true, expected.len())
        .unwrap()
    else {
        panic!("expected final storage error");
    };
    assert_eq!(reply, expected);
    assert_eq!(
        service.store.snapshot(&destination, 128).unwrap().as_ref(),
        b"previous"
    );
    assert_eq!(service.retained, 0);
    assert!(service.uploads.is_empty());
}

#[test]
fn revoked_write_at_final_close_releases_storage_only_after_reply_admission() {
    let mut service = service();
    let destination = FilePath::new("destination").unwrap();
    service.uploads.insert(
        OWNER,
        Upload {
            cancelled: false,
            original_id: 128,
            expected_id: 129,
            destination: destination.clone(),
            stage: Stage::Close(None),
            size: 4,
            bytes: b"data".to_vec(),
            deadline: 100,
        },
    );
    service.retained = 4;
    let mut close = Vec::new();
    wire::encode_file_close_response(129, &mut close);
    let expected = failure_response(128, FileFailure::Denied).unwrap();
    assert!(
        service
            .advance_upload(OWNER, &close, false, expected.len() - 1)
            .is_err()
    );
    assert_eq!(service.retained, 4);
    assert_eq!(service.uploads[&OWNER].expected_id, 129);
    let UploadAction::Complete(reply) = service
        .advance_upload(OWNER, &close, false, expected.len())
        .unwrap()
    else {
        panic!("expected correlated file denial");
    };
    assert_eq!(reply, expected);
    assert_eq!(
        service.store.snapshot(&destination, 128),
        Err(FileFailure::Missing)
    );
    assert_eq!(service.retained, 0);
    assert!(service.uploads.is_empty());
    assert!(service.advance_upload(OWNER, &close, true, 128).is_err());
}

#[test]
fn disconnect_before_final_close_frees_only_the_original_upload_slot() {
    let mut service = service();
    service.limits.handles = 2;
    service.limits.handles_per_association = 1;
    let other = AssociationId(2);
    let begin = |service: &mut FileService, owner, destination| {
        service
            .begin_upload(
                owner,
                7,
                wire::BorrowedFileName::from_component(b"source"),
                wire::BorrowedFileName::from_component(destination),
                true,
                0,
                128,
            )
            .unwrap()
    };
    let (open_id, _) = request(begin(&mut service, OWNER, b"destination"));
    let (other_id, _) = request(begin(&mut service, other, b"other"));
    let mut reply = Vec::new();
    wire::encode_file_open_response(
        open_id,
        wire::FileOpenResponse {
            frsm_id: 17,
            attributes: wire::FileAttributes {
                size: 4,
                last_modified: None,
            },
        },
        &mut reply,
    );
    let (read_id, _) = request(service.advance_upload(OWNER, &reply, true, 128).unwrap());
    reply.clear();
    wire::encode_file_read_response(
        read_id,
        wire::FileReadResponse {
            data: b"data",
            more_follows: false,
        },
        &mut reply,
    );
    let (close_id, _) = request(service.advance_upload(OWNER, &reply, true, 128).unwrap());
    assert_eq!(service.retained, 132);
    service.disconnect(OWNER);
    assert_eq!(service.retained, 128);
    assert_eq!(service.uploads[&other].expected_id, other_id);
    let replacement = AssociationId(3);
    let (replacement_open, _) = request(begin(&mut service, replacement, b"destination"));
    reply.clear();
    wire::encode_file_close_response(close_id, &mut reply);
    for owner in [OWNER, replacement, other] {
        assert!(service.advance_upload(owner, &reply, true, 128).is_err());
    }
    assert_eq!(service.uploads[&replacement].expected_id, replacement_open);
    assert_eq!(service.uploads[&other].expected_id, other_id);
    assert_eq!(service.retained, 256);
    let destination = FilePath::new("destination").unwrap();
    assert!(matches!(
        service.store.snapshot(&destination, 128),
        Err(FileFailure::Missing)
    ));
}

#[test]
fn reverse_open_error_preserves_revoked_access_as_terminal_reason() {
    use openiec61850_mms::error_pdu::{RejectPdu, RejectReason, encode_reject};

    for (allowed, failure, reject) in [
        (true, FileFailure::Io, false),
        (false, FileFailure::Denied, false),
        (true, FileFailure::Io, true),
        (false, FileFailure::Denied, true),
    ] {
        let mut service = service();
        let (open_id, _) = request(
            service
                .begin_upload(
                    OWNER,
                    7,
                    openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                    openiec61850_mms::file_service::BorrowedFileName::from_component(
                        b"destination",
                    ),
                    true,
                    1,
                    128,
                )
                .unwrap(),
        );
        let response = if reject {
            let mut response = Vec::new();
            encode_reject(
                RejectPdu {
                    original_invoke_id: Some(open_id),
                    reason: RejectReason {
                        pdu_type: 1,
                        value: 1,
                    },
                },
                &mut response,
            )
            .unwrap();
            response
        } else {
            failure_response(open_id, FileFailure::Missing).unwrap()
        };
        let UploadAction::Complete(reply) = service
            .advance_upload(OWNER, &response, allowed, 128)
            .unwrap()
        else {
            panic!("final reply");
        };
        assert_eq!(reply, failure_response(7, failure).unwrap());
        assert!(service.uploads.is_empty());
        assert_eq!(service.retained, 0);
    }
}

#[test]
fn final_close_and_cancel_publish_only_when_close_completes_first() {
    for cancel_first in [true, false] {
        let mut service = service();
        let destination = FilePath::new("destination").unwrap();
        service.uploads.insert(
            OWNER,
            Upload {
                cancelled: false,
                original_id: 7,
                expected_id: 19,
                destination: destination.clone(),
                stage: Stage::Close(None),
                size: 4,
                bytes: b"data".to_vec(),
                deadline: 100,
            },
        );
        service.retained = 4;
        if cancel_first {
            assert!(service.cancel_upload(OWNER, 7));
            assert_eq!(service.retained, 0);
            assert_eq!(service.uploads[&OWNER].bytes, [] as [u8; 0]);
        }

        let mut reply = Vec::new();
        wire::encode_file_close_response(19, &mut reply);
        let result = service.advance_upload(OWNER, &reply, true, 128).unwrap();
        if cancel_first {
            assert!(matches!(result, UploadAction::Finished));
            assert_eq!(
                service.store.snapshot(&destination, 4),
                Err(FileFailure::Missing)
            );
        } else {
            let UploadAction::Complete(reply) = result else {
                panic!("expected ObtainFile completion");
            };
            assert_eq!(wire::decode_obtain_file_response(&reply).unwrap(), 7);
            assert_eq!(&*service.store.snapshot(&destination, 4).unwrap(), b"data");
        }
        assert!(!service.cancel_upload(OWNER, 7));
        assert!(service.advance_upload(OWNER, &reply, true, 128).is_err());
        assert!(service.uploads.is_empty());
        assert_eq!(service.retained, 0);
    }
}

#[test]
fn accepted_cancel_retains_reverse_close_without_committing_or_repeating_completion() {
    let mut service = service();
    service.limits.snapshot_bytes = 128;
    let (open_id, _) = request(
        service
            .begin_upload(
                OWNER,
                8,
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"destination"),
                true,
                1,
                128,
            )
            .unwrap(),
    );
    assert!(!service.cancel_upload(OWNER, 9));
    assert_eq!(
        service.pending_upload_destination(OWNER),
        Some("destination")
    );
    assert!(service.cancel_upload(OWNER, 8));
    assert!(!service.cancel_upload(OWNER, 8));
    assert_eq!(service.pending_upload_destination(OWNER), None);
    assert_eq!(service.retained, 0);
    assert_eq!(service.uploads[&OWNER].bytes.capacity(), 0);
    let other = AssociationId(2);
    request(
        service
            .begin_upload(
                other,
                9,
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"other"),
                true,
                1,
                128,
            )
            .unwrap(),
    );
    let mut response = Vec::new();
    wire::encode_file_open_response(
        open_id,
        wire::FileOpenResponse {
            frsm_id: 17,
            attributes: wire::FileAttributes {
                size: 4,
                last_modified: None,
            },
        },
        &mut response,
    );
    let (close_id, close) = request(service.advance_upload(OWNER, &response, true, 128).unwrap());
    assert!(matches!(
        close,
        wire::FileRequest::Source(wire::FileSourceRequest::Close(17))
    ));
    assert_eq!(service.retained, 128);
    assert_eq!(service.uploads[&OWNER].bytes, [] as [u8; 0]);
    response.clear();
    wire::encode_file_close_response(close_id, &mut response);
    assert!(matches!(
        service.advance_upload(OWNER, &response, true, 128).unwrap(),
        UploadAction::Finished
    ));
    assert_eq!(service.retained, 128);
    assert_eq!(service.pending_upload_destination(other), Some("other"));
    service.disconnect(other);
    assert_eq!(service.retained, 0);
    assert!(service.uploads.is_empty());
    assert!(
        service
            .store
            .snapshot(&FilePath::new("destination").unwrap(), 128)
            .is_err()
    );
}
#[test]
fn unfittable_reverse_source_returns_correlated_error_without_consuming_transfer_quota_or_id() {
    let mut service = service();
    let next = service.next_request;
    let action = service
        .begin_upload(
            OWNER,
            7,
            openiec61850_mms::file_service::BorrowedFileName::from_component(&[b'a'; 80]),
            openiec61850_mms::file_service::BorrowedFileName::from_component(b"destination"),
            true,
            1,
            32,
        )
        .unwrap();
    let UploadAction::Complete(bytes) = action else {
        panic!("correlated refusal");
    };
    assert!(bytes.len() <= 32);
    assert_eq!(decode_confirmed_error(&bytes).unwrap().invoke_id, 7);
    assert!(service.uploads.is_empty());
    assert_eq!(service.retained, 0);
    assert_eq!(service.next_request, next);
    assert!(
        service
            .begin_upload(
                OWNER,
                7,
                openiec61850_mms::file_service::BorrowedFileName::from_component(&[b'a'; 80]),
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"destination"),
                true,
                1,
                0
            )
            .is_err()
    );
    assert!(service.uploads.is_empty());
    assert_eq!(service.next_request, next);
    let (id, _) = request(
        service
            .begin_upload(
                OWNER,
                7,
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"destination"),
                true,
                1,
                128,
            )
            .unwrap(),
    );
    assert_eq!(id, next);
    assert_eq!(service.retained, 128);
}

#[test]
fn upload_refuses_before_open_when_original_final_error_cannot_fit() {
    let mut service = service();
    let next = service.next_request;
    let source = wire::BorrowedFileName::from_component(b"x");
    let destination = wire::BorrowedFileName::from_component(b"destination");
    let id = u32::MAX;
    let maximum = failure_response(id, FileFailure::Resource).unwrap().len() - 1;
    assert!(matches!(
        service.begin_upload(OWNER, id, source, destination, true, 1, maximum),
        Err(wire::FileError::ResourceLimitExceeded { limit, .. }) if limit == maximum
    ));
    assert!(service.uploads.is_empty());
    assert_eq!(service.retained, 0);
    assert_eq!(service.next_request, next);
    assert_eq!(
        request(
            service
                .begin_upload(OWNER, id, source, destination, true, 1, maximum + 1)
                .unwrap()
        )
        .0,
        next
    );
}

#[test]
fn oversized_reverse_read_releases_reservation_and_reports_resource_failure() {
    let mut service = service();
    let destination = FilePath::new("destination").unwrap();
    service.uploads.insert(
        OWNER,
        Upload {
            cancelled: false,
            original_id: 7,
            expected_id: 19,
            destination: destination.clone(),
            stage: Stage::Read(17),
            size: 128,
            bytes: Vec::new(),
            deadline: 100,
        },
    );
    service.retained = 128;
    let mut response = Vec::new();
    wire::encode_file_read_response(
        19,
        wire::FileReadResponse {
            data: &[0; 129],
            more_follows: false,
        },
        &mut response,
    );
    let (close_id, close) = request(service.advance_upload(OWNER, &response, true, 128).unwrap());
    assert_eq!(
        close,
        wire::FileRequest::Source(wire::FileSourceRequest::Close(17))
    );
    assert_eq!(service.retained, 0);
    response.clear();
    wire::encode_file_close_response(close_id, &mut response);
    let UploadAction::Complete(bytes) =
        service.advance_upload(OWNER, &response, true, 128).unwrap()
    else {
        panic!("final failure");
    };
    assert_eq!(bytes, failure_response(7, FileFailure::Resource).unwrap());
    assert_eq!(
        service.store.snapshot(&destination, 128),
        Err(FileFailure::Missing)
    );
}

#[test]
fn correlated_wrong_service_during_read_or_close_never_commits() {
    for wrong_read in [true, false] {
        let mut service = service();
        let destination = FilePath::new("destination").unwrap();
        service.uploads.insert(
            OWNER,
            Upload {
                cancelled: false,
                original_id: 7,
                expected_id: 19,
                destination: destination.clone(),
                stage: if wrong_read {
                    Stage::Read(17)
                } else {
                    Stage::Close(None)
                },
                size: 4,
                bytes: b"data".to_vec(),
                deadline: 100,
            },
        );
        service.retained = 4;
        let mut response = Vec::new();
        wire::encode_obtain_file_response(19, &mut response);
        let mut result = service.advance_upload(OWNER, &response, true, 128).unwrap();
        if wrong_read {
            let (close_id, close) = request(result);
            assert!(matches!(
                close,
                wire::FileRequest::Source(wire::FileSourceRequest::Close(17))
            ));
            assert_eq!(service.uploads[&OWNER].bytes.len(), 0);
            assert_eq!(service.retained, 0);
            response.clear();
            wire::encode_file_close_response(close_id, &mut response);
            result = service.advance_upload(OWNER, &response, true, 128).unwrap();
        }
        let UploadAction::Complete(bytes) = result else {
            panic!("final failure")
        };
        assert_eq!(bytes, failure_response(7, FileFailure::Invalid).unwrap());
        assert!(service.uploads.is_empty());
        assert_eq!(service.retained, 0);
        assert_eq!(
            service.store.snapshot(&destination, 128),
            Err(FileFailure::Missing)
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one fixture follows the full reverse transfer and cleanup"
)]
fn interrupted_or_invalid_upload_drains_source_without_commit() {
    for failure in [None, Some(FileFailure::Denied), Some(FileFailure::Invalid)] {
        let cancel = failure.is_none();
        let allowed = failure != Some(FileFailure::Denied);
        let mut service = service();
        service.limits.snapshot_bytes = 128;
        let (open_id, _) = request(
            service
                .begin_upload(
                    OWNER,
                    7,
                    openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                    openiec61850_mms::file_service::BorrowedFileName::from_component(
                        b"destination",
                    ),
                    true,
                    1,
                    128,
                )
                .unwrap(),
        );
        let mut response = Vec::new();
        wire::encode_file_open_response(
            open_id,
            wire::FileOpenResponse {
                frsm_id: 17,
                attributes: wire::FileAttributes {
                    size: 4,
                    last_modified: None,
                },
            },
            &mut response,
        );
        let (read_id, _) = request(service.advance_upload(OWNER, &response, true, 128).unwrap());
        assert_eq!(service.uploads[&OWNER].bytes.capacity(), 0);
        response.clear();
        wire::encode_file_read_response(
            read_id,
            wire::FileReadResponse {
                data: b"da",
                more_follows: true,
            },
            &mut response,
        );
        let (read_id, _) = request(service.advance_upload(OWNER, &response, true, 128).unwrap());
        assert_eq!(service.uploads[&OWNER].bytes, b"da");
        assert_eq!(service.uploads[&OWNER].bytes.capacity(), 2);
        if cancel {
            assert!(service.cancel_upload(OWNER, 7));
            assert!(!service.upload_requires_write_permission(OWNER));
            assert_eq!(service.uploads[&OWNER].bytes.capacity(), 0);
            assert_eq!(service.retained, 0);
        }
        response.clear();
        wire::encode_file_read_response(
            read_id,
            wire::FileReadResponse {
                data: b"ta",
                more_follows: failure == Some(FileFailure::Invalid),
            },
            &mut response,
        );
        // After cancellation or revocation, a correlated but unusable Read
        // body must still lead to Close and preserve the terminal reason.
        if cancel || !allowed {
            response.clear();
            wire::encode_file_close_response(read_id, &mut response);
        }
        let (close_id, close) = request(
            service
                .advance_upload(OWNER, &response, allowed, 128)
                .unwrap(),
        );
        assert!(matches!(
            close,
            wire::FileRequest::Source(wire::FileSourceRequest::Close(17))
        ));
        assert_eq!(service.uploads[&OWNER].bytes.capacity(), 0);
        assert_eq!(service.retained, 0);
        assert!(!service.upload_requires_write_permission(OWNER));
        let other = AssociationId(2);
        request(
            service
                .begin_upload(
                    other,
                    8,
                    openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                    openiec61850_mms::file_service::BorrowedFileName::from_component(b"other"),
                    true,
                    2,
                    128,
                )
                .unwrap(),
        );
        response.clear();
        wire::encode_file_close_response(close_id, &mut response);
        match service
            .advance_upload(OWNER, &response, allowed, 128)
            .unwrap()
        {
            UploadAction::Finished if cancel => {}
            UploadAction::Complete(bytes) => {
                assert_eq!(bytes, failure_response(7, failure.unwrap()).unwrap());
            }
            _ => panic!("unexpected terminal upload action"),
        }
        assert_eq!(service.retained, 128);
        service.disconnect(OWNER);
        assert_eq!(service.retained, 128);
        service.disconnect(other);
        assert_eq!(service.retained, 0);
        assert!(
            service
                .store
                .snapshot(&FilePath::new("destination").unwrap(), 128)
                .is_err()
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one fixture checks state across retries and final commit"
)]
fn malformed_and_unfittable_source_replies_preserve_original_state_until_valid_close_commit() {
    let mut service = service();
    service.limits.snapshot_bytes = 128;
    let (open_id, _) = request(
        service
            .begin_upload(
                OWNER,
                7,
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"destination"),
                true,
                1,
                128,
            )
            .unwrap(),
    );
    let mut response = Vec::new();
    wire::encode_file_read_response(
        open_id + 1,
        wire::FileReadResponse {
            data: b"data",
            more_follows: false,
        },
        &mut response,
    );
    assert!(service.advance_upload(OWNER, &response, true, 128).is_err());
    assert!(matches!(service.uploads[&OWNER].stage, Stage::Open));
    assert_eq!(service.retained, 128);
    assert_eq!(service.uploads[&OWNER].expected_id, open_id);
    response.clear();
    wire::encode_file_open_response(
        open_id,
        wire::FileOpenResponse {
            frsm_id: 17,
            attributes: wire::FileAttributes {
                size: 4,
                last_modified: None,
            },
        },
        &mut response,
    );
    let next = service.next_request;
    assert!(service.advance_upload(OWNER, &response, true, 0).is_err());
    assert_eq!(service.next_request, next);
    assert_eq!(service.retained, 128);
    let (read_id, _) = request(service.advance_upload(OWNER, &response, true, 128).unwrap());
    assert_eq!(service.retained, 4);
    let other = AssociationId(2);
    let (other_open_id, _) = request(
        service
            .begin_upload(
                other,
                8,
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"source"),
                openiec61850_mms::file_service::BorrowedFileName::from_component(b"other"),
                true,
                2,
                128,
            )
            .unwrap(),
    );
    response.clear();
    wire::encode_file_read_response(
        read_id,
        wire::FileReadResponse {
            data: b"data",
            more_follows: false,
        },
        &mut response,
    );
    assert!(
        service
            .advance_upload(OWNER, &response[..response.len() - 1], true, 128)
            .is_err()
    );
    assert!(service.advance_upload(OWNER, &response, true, 0).is_err());
    assert_eq!(service.uploads[&OWNER].expected_id, read_id);
    assert_eq!(service.uploads[&OWNER].bytes, [] as [u8; 0]);
    assert_eq!(service.retained, 128);
    let (close_id, _) = request(service.advance_upload(OWNER, &response, true, 128).unwrap());
    assert_eq!(service.uploads[&OWNER].bytes, b"data");
    response.clear();
    wire::encode_file_close_response(close_id, &mut response);
    assert!(
        service
            .advance_upload(OWNER, &response[..response.len() - 1], true, 128)
            .is_err()
    );
    assert!(service.advance_upload(OWNER, &response, true, 0).is_err());
    let destination = FilePath::new("destination").unwrap();
    assert!(service.store.snapshot(&destination, 128).is_err());
    let mut success = Vec::new();
    wire::encode_obtain_file_response(7, &mut success);
    assert!(failure_response(7, FileFailure::Resource).unwrap().len() > success.len());
    assert!(
        service
            .advance_upload(OWNER, &response, true, success.len())
            .is_err()
    );
    assert!(service.store.snapshot(&destination, 128).is_err());
    assert_eq!(service.uploads[&OWNER].expected_id, close_id);
    assert_eq!(service.uploads[&OWNER].bytes, b"data");
    assert_eq!(service.retained, 128);
    let UploadAction::Complete(bytes) =
        service.advance_upload(OWNER, &response, true, 128).unwrap()
    else {
        panic!("final reply");
    };
    assert_eq!(wire::decode_obtain_file_response(&bytes).unwrap(), 7);
    assert_eq!(
        service.store.snapshot(&destination, 128).unwrap().as_ref(),
        b"data"
    );
    assert!(service.advance_upload(OWNER, &response, true, 128).is_err());
    assert_eq!(service.retained, 124);
    response.clear();
    wire::encode_file_open_response(
        other_open_id,
        wire::FileOpenResponse {
            frsm_id: 18,
            attributes: wire::FileAttributes {
                size: 125,
                last_modified: None,
            },
        },
        &mut response,
    );
    let (other_close_id, close) =
        request(service.advance_upload(other, &response, true, 128).unwrap());
    assert!(matches!(
        close,
        wire::FileRequest::Source(wire::FileSourceRequest::Close(18))
    ));
    assert_eq!(service.retained, 0);
    response.clear();
    wire::encode_file_close_response(other_close_id, &mut response);
    // Closing an already exhausted reverse namespace needs no new reverse invoke ID.
    service.next_request = u32::MAX;
    let UploadAction::Complete(bytes) =
        service.advance_upload(other, &response, true, 128).unwrap()
    else {
        panic!("final reply");
    };
    assert_eq!(bytes, failure_response(8, FileFailure::Resource).unwrap());
    assert!(service.uploads.is_empty());
    assert_eq!(service.retained, 0);
}
