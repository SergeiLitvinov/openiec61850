//! Local TCP evidence for bounded file replies, cursors and reverse upload cleanup.
use super::*;
use crate::files::{
    FileBytes, FilePath, FileService, FileServiceLimits, FileStore, MemoryFileStore,
};
use alloc::boxed::Box;
use openiec61850_mms::file_service::{FileLimits, FileName};

#[test]
fn malformed_obtain_file_is_audited_without_reserving_upload_storage() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};
    use openiec61850_mms::confirmed::{ConfirmedPdu, ConfirmedService, encode_confirmed_request};

    let mut network = Network::new(false);
    network
        .model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    network.model.set_file_service(
        FileService::new(
            Box::new(MemoryFileStore::new(2, 128).unwrap()),
            FileServiceLimits::default(),
        )
        .unwrap(),
    );
    let mut peer = network.connect_with_limit(Some(512));
    let owner = peer.id.association_id();
    let mut request = Vec::new();
    encode_confirmed_request(
        ConfirmedPdu {
            invoke_id: INVOKE,
            service: ConfirmedService {
                tag_number: 46,
                constructed: true,
                contents: &[],
            },
        },
        &mut request,
    );
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&request)
        .unwrap();
    loop {
        network.checkpoint();
        peer.client.pump(context(), network.now).unwrap();
        if let ServerPoll::Closed { id, .. } = network
            .set
            .poll_unsecured(&mut network.model, context(), network.now)
            .unwrap()
        {
            assert_eq!(id, peer.id);
            break;
        }
        std::thread::yield_now();
    }
    let records = network
        .model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 4)
        .unwrap();
    let mut files = records
        .iter()
        .filter(|record| record.service == TrackedService::File);
    let record = files.next().unwrap();
    assert_eq!(record.object_reference, "$MMS/ObtainFile");
    assert!(matches!(record.result, ServiceResult::Failure { .. }));
    assert!(files.next().is_none());
    assert!(
        network
            .model
            .files
            .as_ref()
            .unwrap()
            .upload_destination(owner)
            .is_none()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One TCP transcript ties Cancel to its original request and reverse Close"
)]
fn cancelled_upload_drains_late_read_and_reuses_original_invoke_on_same_tcp_connection() {
    use crate::service_tracking::{ServiceTrackingLimits, TrackedService};
    use openiec61850_mms::{
        error_pdu::{decode_cancel_error, decode_cancel_response, encode_cancel_request},
        file_service as wire,
    };

    let mut network = Network::new(false);
    network
        .model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    network.model.set_file_service(
        FileService::new(
            Box::new(MemoryFileStore::new(1, 4).unwrap()),
            FileServiceLimits {
                handles: 1,
                snapshot_bytes: 4,
                file_bytes: 4,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let mut peer = network.connect_with_limit(Some(64));
    let limits = FileLimits::default();
    let source = FileName {
        components: vec![b"source"],
    };
    let destination = FileName {
        components: vec![b"destination"],
    };
    let path = FilePath::new("destination").unwrap();
    let mut reply = Vec::new();

    peer.client
        .runner_mut()
        .queue_obtain_file::<TcpError>(INVOKE, 90, &source, &destination, limits)
        .unwrap();
    let bytes = network.data(&mut peer);
    let (open, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
    assert!(matches!(request, wire::BorrowedFileRequest::Open { .. }));
    wire::encode_file_open_response(
        open,
        wire::FileOpenResponse {
            frsm_id: 3,
            attributes: wire::FileAttributes {
                size: 4,
                last_modified: None,
            },
        },
        &mut reply,
    );
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&reply)
        .unwrap();
    let bytes = network.data(&mut peer);
    let (first, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
    assert_eq!(request, wire::BorrowedFileRequest::Read(3));
    reply.clear();
    wire::encode_file_read_response(
        first,
        wire::FileReadResponse {
            data: b"ab",
            more_follows: true,
        },
        &mut reply,
    );
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&reply)
        .unwrap();
    let bytes = network.data(&mut peer);
    let (pending, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
    assert_eq!(request, wire::BorrowedFileRequest::Read(3));

    reply.clear();
    encode_cancel_request(INVOKE + 1, &mut reply);
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&reply)
        .unwrap();
    assert_eq!(
        decode_cancel_error(&network.data(&mut peer))
            .unwrap()
            .invoke_id,
        INVOKE + 1
    );

    reply.clear();
    encode_cancel_request(INVOKE, &mut reply);
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&reply)
        .unwrap();
    assert_eq!(
        decode_cancel_response(&network.data(&mut peer)).unwrap(),
        INVOKE
    );
    peer.client
        .runner_mut()
        .cancel_operation::<TcpError>(INVOKE)
        .unwrap();

    // The original invocation is already retired, even though cleanup is pending.
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&reply)
        .unwrap();
    assert_eq!(
        decode_cancel_error(&network.data(&mut peer))
            .unwrap()
            .invoke_id,
        INVOKE
    );

    // Cancel retired the incoming ID, while the independently tracked Read is still live.
    peer.client
        .runner_mut()
        .queue_identify::<TcpError>(INVOKE, 90)
        .unwrap();
    let bytes = network.data(&mut peer);
    peer.client
        .runner_mut()
        .accept_identify_response::<TcpError>(&bytes, 1)
        .unwrap();

    // A duplicate of the preceding Read response cannot retire the pending Read.
    reply.clear();
    wire::encode_file_read_response(
        first,
        wire::FileReadResponse {
            data: b"ab",
            more_follows: true,
        },
        &mut reply,
    );
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&reply)
        .unwrap();

    reply.clear();
    wire::encode_file_read_response(
        pending,
        wire::FileReadResponse {
            data: b"cd",
            more_follows: false,
        },
        &mut reply,
    );
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&reply)
        .unwrap();
    let bytes = network.data(&mut peer);
    let (close, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
    assert_eq!(request, wire::BorrowedFileRequest::Close(3));
    reply.clear();
    wire::encode_file_close_response(close, &mut reply);
    peer.client
        .runner_mut()
        .queue_data::<TcpError>(&reply)
        .unwrap();

    // Identify after the Close also detects a second, spurious ObtainFile completion.
    peer.client
        .runner_mut()
        .queue_identify::<TcpError>(INVOKE, 90)
        .unwrap();
    let bytes = network.data(&mut peer);
    peer.client
        .runner_mut()
        .accept_identify_response::<TcpError>(&bytes, 1)
        .unwrap();
    assert_eq!(
        network
            .model
            .files
            .as_mut()
            .unwrap()
            .storage()
            .snapshot(&path, 4),
        Err(crate::files::FileFailure::Missing),
    );
    let owner = peer.id.association_id();
    network.release(peer);
    let records = network
        .model
        .service_tracking()
        .unwrap()
        .query(0, Some(owner), 16)
        .unwrap();
    let mut files = records
        .iter()
        .filter(|record| record.service == TrackedService::File);
    assert_eq!(files.next().unwrap().object_reference, "destination");
    assert!(files.next().is_none());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the full lifecycle with the same retained state"
)]
fn upload_deadline_discards_staged_data_and_releases_only_its_owner() {
    check_upload_deadline_cleanup(false);
    check_upload_deadline_cleanup(true);
}

#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the complete service lifecycle"
)]
fn check_upload_deadline_cleanup(simultaneous: bool) {
    use openiec61850_mms::file_service as wire;

    let mut network = Network::new(false);
    network.model.set_file_service(
        FileService::new(
            Box::new(MemoryFileStore::new(1, 4).unwrap()),
            FileServiceLimits {
                handles: 1,
                snapshot_bytes: 4,
                file_bytes: 4,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let mut expired = network.connect();
    let mut survivor = network.connect();
    for peer in [&expired, &survivor] {
        assert!(network.set.set_deadline(peer.id, 60_000));
    }
    let limits = FileLimits::default();
    let destination = FileName {
        components: vec![b"destination"],
    };
    let path = FilePath::new("destination").unwrap();
    let stage = |network: &mut Network, peer: &mut Peer, payload| {
        let source = FileName {
            components: vec![b"source"],
        };
        peer.client
            .runner_mut()
            .queue_obtain_file::<TcpError>(INVOKE, 90, &source, &destination, limits)
            .unwrap();
        let bytes = network.data(peer);
        let (open, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
        assert!(matches!(request, wire::BorrowedFileRequest::Open { .. }));
        let mut reply = Vec::new();
        wire::encode_file_open_response(
            open,
            wire::FileOpenResponse {
                frsm_id: 3,
                attributes: wire::FileAttributes {
                    size: 4,
                    last_modified: None,
                },
            },
            &mut reply,
        );
        peer.client
            .runner_mut()
            .queue_data::<TcpError>(&reply)
            .unwrap();
        let bytes = network.data(peer);
        let (read, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
        assert_eq!(request, wire::BorrowedFileRequest::Read(3));
        reply.clear();
        wire::encode_file_read_response(
            read,
            wire::FileReadResponse {
                data: payload,
                more_follows: false,
            },
            &mut reply,
        );
        peer.client
            .runner_mut()
            .queue_data::<TcpError>(&reply)
            .unwrap();
        let bytes = network.data(peer);
        let (close, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
        assert_eq!(request, wire::BorrowedFileRequest::Close(3));
        reply.clear();
        wire::encode_file_close_response(close, &mut reply);
        reply
    };

    let late = stage(&mut network, &mut expired, b"late");
    assert_eq!(network.model.file_upload_timeout_ms(), Some(30_000));
    network
        .model
        .set_file_upload_timeout(core::num::NonZeroU64::new(10).unwrap())
        .unwrap();
    assert_eq!(network.model.file_upload_timeout_ms(), Some(10));
    let files = network.model.files.as_ref().unwrap();
    assert!(!files.upload_expired(expired.id.association_id(), 30_000));
    expired
        .client
        .runner_mut()
        .queue_data::<TcpError>(&late)
        .unwrap();
    while expired.client.flush_transmit(context()).unwrap()
        == openiec61850_mms::connection::TpktTransmitStatus::Progress
    {}
    network.now = 30_001;
    if simultaneous {
        assert!(network.set.set_deadline(expired.id, network.now));
    }
    let closed = (0..2).any(|_| {
        match network
            .set
            .poll_unsecured(&mut network.model, context(), network.now)
            .unwrap()
        {
            ServerPoll::Closed { id, reason } if id == expired.id => {
                if simultaneous {
                    assert!(matches!(reason, ConnectionClosed::DeadlineElapsed));
                } else {
                    assert!(matches!(reason, ConnectionClosed::Failed(_)));
                }
                true
            }
            _ => false,
        }
    });
    assert!(closed);
    assert!(network.set.connection_mut(expired.id).is_none());
    assert_eq!(network.admission.snapshot().connections, 1);
    assert_eq!(
        network
            .model
            .files
            .as_mut()
            .unwrap()
            .storage()
            .snapshot(&path, 4),
        Err(crate::files::FileFailure::Missing),
    );

    let close = stage(&mut network, &mut survivor, b"good");
    let files = network.model.files.as_ref().unwrap();
    assert!(!files.upload_expired(survivor.id.association_id(), network.now + 9));
    assert!(files.upload_expired(survivor.id.association_id(), network.now + 10));
    survivor
        .client
        .runner_mut()
        .queue_data::<TcpError>(&close)
        .unwrap();
    let bytes = network.data(&mut survivor);
    survivor
        .client
        .runner_mut()
        .accept_obtain_file::<TcpError>(&bytes, 1)
        .unwrap();
    assert_eq!(
        network
            .model
            .files
            .as_mut()
            .unwrap()
            .storage()
            .snapshot(&path, 4)
            .unwrap()
            .as_ref(),
        b"good",
    );
    network.release(survivor);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Three transfers reuse the same TCP association and original invoke ID"
)]
fn reverse_upload_ignores_stale_reply_and_recovers_from_bad_read_and_close() {
    use crate::service_tracking::{ServiceResult, ServiceTrackingLimits, TrackedService};
    use openiec61850_mms::error_pdu::{
        ErrorClass, decode_cancel_error, decode_cancel_response, encode_cancel_request,
    };
    use openiec61850_mms::file_service as wire;
    use openiec61850_mms::runner::NegativeResponse;

    let mut network = Network::new(false);
    network
        .model
        .enable_service_tracking(ServiceTrackingLimits::default())
        .unwrap();
    network.model.set_file_service(
        FileService::new(
            Box::new(MemoryFileStore::new(3, 16).unwrap()),
            FileServiceLimits {
                handles: 1,
                file_bytes: 4,
                snapshot_bytes: 4,
                ..FileServiceLimits::default()
            },
        )
        .unwrap(),
    );
    let mut peer = network.connect_with_limit(Some(64));
    let limits = FileLimits::default();
    let source = FileName {
        components: vec![b"source"],
    };
    let mut reply = Vec::new();
    let mut previous_close = None;
    for (bad_read, bad_close, conflict, data, destination) in [
        (true, false, false, &b"data"[..], "destination"),
        (false, true, false, &b"data"[..], "destination"),
        (false, false, true, &b"data"[..], "conflict"),
        (false, false, false, &b"extra"[..], "destination"),
        (false, false, false, &b"data"[..], "destination"),
        (false, false, false, &b""[..], "empty"),
        (false, false, false, &b"data"[..], "cancel-before-close"),
    ] {
        let path = FilePath::new(destination).unwrap();
        let cancel_before_close = destination == "cancel-before-close";
        let oversized = data.len() > 4;
        let destination = FileName {
            components: vec![destination.as_bytes()],
        };
        peer.client
            .runner_mut()
            .queue_obtain_file::<TcpError>(INVOKE, 90, &source, &destination, limits)
            .unwrap();
        let bytes = network.data(&mut peer);
        let (open, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
        assert_eq!(
            request,
            wire::BorrowedFileRequest::Open {
                name: wire::BorrowedFileName::from_component(b"source"),
                position: 0,
            }
        );
        reply.clear();
        wire::encode_file_open_response(
            open,
            wire::FileOpenResponse {
                frsm_id: 17,
                attributes: wire::FileAttributes {
                    size: u32::try_from(data.len().min(4)).unwrap(),
                    last_modified: None,
                },
            },
            &mut reply,
        );
        peer.client
            .runner_mut()
            .queue_data::<TcpError>(&reply)
            .unwrap();
        let bytes = network.data(&mut peer);
        let (read, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
        assert_eq!(request, wire::BorrowedFileRequest::Read(17));
        // An old Open arrives while Read is live. It cannot retire the pending Read.
        peer.client
            .runner_mut()
            .queue_data::<TcpError>(&reply)
            .unwrap();
        if let Some(id) = previous_close {
            reply.clear();
            wire::encode_file_close_response(id, &mut reply);
            peer.client
                .runner_mut()
                .queue_data::<TcpError>(&reply)
                .unwrap();
        }
        reply.clear();
        if bad_read {
            wire::encode_file_close_response(read, &mut reply);
        } else {
            wire::encode_file_read_response(
                read,
                wire::FileReadResponse {
                    data,
                    more_follows: false,
                },
                &mut reply,
            );
        }
        peer.client
            .runner_mut()
            .queue_data::<TcpError>(&reply)
            .unwrap();
        let bytes = network.data(&mut peer);
        let (close, request) = wire::decode_file_request_borrowed(&bytes, limits).unwrap();
        assert_eq!(request, wire::BorrowedFileRequest::Close(17));
        assert_eq!(
            network
                .model
                .files
                .as_mut()
                .unwrap()
                .storage()
                .snapshot(&path, 16),
            Err(crate::files::FileFailure::Missing),
        );
        reply.clear();
        if cancel_before_close {
            encode_cancel_request(INVOKE, &mut reply);
            peer.client
                .runner_mut()
                .queue_data::<TcpError>(&reply)
                .unwrap();
            assert_eq!(
                decode_cancel_response(&network.data(&mut peer)).unwrap(),
                INVOKE
            );
            peer.client
                .runner_mut()
                .cancel_operation::<TcpError>(INVOKE)
                .unwrap();
            reply.clear();
        }
        if conflict {
            network
                .model
                .files
                .as_mut()
                .unwrap()
                .storage()
                .commit(&path, FileBytes::from(&b"old"[..]), false)
                .unwrap();
        }
        if bad_close {
            wire::encode_obtain_file_response(close, &mut reply);
        } else {
            wire::encode_file_close_response(close, &mut reply);
        }
        peer.client
            .runner_mut()
            .queue_data::<TcpError>(&reply)
            .unwrap();
        if cancel_before_close {
            peer.client
                .runner_mut()
                .queue_identify::<TcpError>(INVOKE, 90)
                .unwrap();
            let bytes = network.data(&mut peer);
            peer.client
                .runner_mut()
                .accept_identify_response::<TcpError>(&bytes, 1)
                .unwrap();
            assert_eq!(
                network
                    .model
                    .files
                    .as_mut()
                    .unwrap()
                    .storage()
                    .snapshot(&path, 16),
                Err(crate::files::FileFailure::Missing),
            );
            break;
        }
        let bytes = network.data(&mut peer);
        if bad_read || bad_close || conflict || oversized {
            let (id, negative) = peer
                .client
                .runner_mut()
                .accept_negative_response::<TcpError>(&bytes, 1)
                .unwrap();
            assert_eq!(id, INVOKE);
            assert!(matches!(
                negative,
                NegativeResponse::Service {
                    error_class: ErrorClass {
                        class: 11,
                        value
                    },
                    ..
                } if value == if conflict { 8 } else if oversized { 9 } else { 5 }
            ));
            assert_eq!(
                network
                    .model
                    .files
                    .as_mut()
                    .unwrap()
                    .storage()
                    .snapshot(&path, 16),
                if conflict {
                    Ok(FileBytes::from(&b"old"[..]))
                } else {
                    Err(crate::files::FileFailure::Missing)
                },
            );
        } else {
            peer.client
                .runner_mut()
                .accept_obtain_file::<TcpError>(&bytes, 1)
                .unwrap();
            assert_eq!(
                network
                    .model
                    .files
                    .as_mut()
                    .unwrap()
                    .storage()
                    .snapshot(&path, 16)
                    .unwrap()
                    .as_ref(),
                data,
            );
            reply.clear();
            encode_cancel_request(INVOKE, &mut reply);
            peer.client
                .runner_mut()
                .queue_data::<TcpError>(&reply)
                .unwrap();
            assert_eq!(
                decode_cancel_error(&network.data(&mut peer))
                    .unwrap()
                    .invoke_id,
                INVOKE
            );
        }
        previous_close = Some(close);
    }
    let records = network
        .model
        .service_tracking()
        .unwrap()
        .query(0, None, 20)
        .unwrap();
    let files: Vec<_> = records
        .into_iter()
        .filter(|record| record.service == TrackedService::File)
        .collect();
    assert_eq!(files.len(), 7);
    assert_eq!(files[2].object_reference, "conflict");
    assert_eq!(
        files[2].result,
        ServiceResult::Failure {
            error_class: 11,
            error_code: 8
        }
    );
    assert_eq!(
        files[3].result,
        ServiceResult::Failure {
            error_class: 11,
            error_code: 9
        }
    );
    assert_eq!(files[4].result, ServiceResult::Success);
    assert_eq!(files[5].result, ServiceResult::Success);
    assert_eq!(files[6].object_reference, "cancel-before-close");
    network.release(peer);
    assert!(network.set.is_empty());
}

#[test]
fn different_peer_budgets_share_snapshot_but_keep_cursors_and_handles_separate() {
    let expected = (0..3500)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect::<Vec<_>>();
    for authorized in [false, true] {
        let mut network = Network::new(authorized);
        let mut store = MemoryFileStore::new(4, 4096).unwrap();
        store
            .commit(
                &FilePath::new("file.bin").unwrap(),
                FileBytes::from(expected.as_slice()),
                false,
            )
            .unwrap();
        network.model.set_file_service(
            FileService::new(
                Box::new(store),
                FileServiceLimits {
                    chunk_bytes: 512,
                    ..FileServiceLimits::default()
                },
            )
            .unwrap(),
        );
        let mut small = network.connect_with_limit(Some(256));
        let mut large = network.connect_with_limit(Some(1024));
        let name = FileName {
            components: vec![b"file.bin"],
        };
        let mut handles = Vec::new();
        for (peer, position) in [(&mut small, 0), (&mut large, 37)] {
            peer.client
                .runner_mut()
                .queue_file_open::<TcpError>(INVOKE, 90, &name, position, FileLimits::default())
                .unwrap();
            let bytes = network.data(peer);
            let opened = peer
                .client
                .runner_mut()
                .accept_file_open::<TcpError>(&bytes, 1)
                .unwrap();
            assert_eq!(opened.attributes.size, 3500);
            handles.push(opened.frsm_id);
        }
        assert_ne!(handles[0], handles[1]);
        large
            .client
            .runner_mut()
            .queue_file_read::<TcpError>(INVOKE, 90, handles[0])
            .unwrap();
        let bytes = network.data(&mut large);
        large
            .client
            .runner_mut()
            .accept_negative_response::<TcpError>(&bytes, 1)
            .unwrap();
        let mut received = [Vec::new(), Vec::new()];
        let mut finished = [false, false];
        while !finished.iter().all(|done| *done) {
            for (index, peer, maximum) in [(0, &mut small, 256), (1, &mut large, 1024)] {
                if finished[index] {
                    continue;
                }
                peer.client
                    .runner_mut()
                    .queue_file_read::<TcpError>(INVOKE, 90, handles[index])
                    .unwrap();
                let bytes = network.data(peer);
                assert!(bytes.len() <= maximum);
                let chunk = peer
                    .client
                    .runner_mut()
                    .accept_file_read::<TcpError>(&bytes, 1, FileLimits::default())
                    .unwrap();
                assert_ne!(chunk.data, []);
                assert!(chunk.data.len() <= 512);
                received[index].extend_from_slice(chunk.data);
                finished[index] = !chunk.more_follows;
            }
        }
        assert_eq!(received[0], expected);
        assert_eq!(received[1], expected[37..]);
        for (index, peer) in [(0, &mut small), (1, &mut large)] {
            peer.client
                .runner_mut()
                .queue_file_close::<TcpError>(INVOKE, 90, handles[index])
                .unwrap();
            let bytes = network.data(peer);
            peer.client
                .runner_mut()
                .accept_file_close::<TcpError>(&bytes, 1)
                .unwrap();
        }
        network.release(small);
        network.release(large);
        assert!(network.set.is_empty());
        assert_eq!(network.admission.snapshot().connections, 0);
    }
}
