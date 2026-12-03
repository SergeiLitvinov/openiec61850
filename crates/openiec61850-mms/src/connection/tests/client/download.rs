//! Original fragmented wire regressions for bounded download continuations.
use super::*;
use crate::{
    file_service::{
        self as file, FileAttributes, FileOpenResponse, FileReadResponse,
        FileSourceRequest as FileRequest,
    },
    ied::{
        IedClient,
        blocking::IedError,
        files::{DownloadContinuation, DownloadEvent, FileTransferLimits, RemoteFilePath},
    },
};
type Download = DownloadContinuation<std::io::Error>;
fn request(
    download: &mut Download,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> (u32, FileRequest) {
    for _ in 0..10000 {
        assert!(matches!(
            download.poll(client, context(), 1).unwrap(),
            DownloadEvent::Progress | DownloadEvent::WouldBlock
        ));
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            return file::decode_file_source_request(&data, file::FileLimits::default()).unwrap();
        }
    }
    panic!("file request");
}
fn respond(server: &mut MmsConnection<Pipe>, encode: impl FnOnce(&mut Vec<u8>)) {
    let mut bytes = Vec::new();
    encode(&mut bytes);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(&bytes)
        .unwrap();
}
fn reject_close(server: &mut MmsConnection<Pipe>, id: u32) {
    use crate::error_pdu::{ConfirmedErrorPdu, ErrorClass, ServiceError, encode_confirmed_error};

    respond(server, |out| {
        encode_confirmed_error(
            ConfirmedErrorPdu {
                invoke_id: id,
                modifier_position: None,
                service_error: ServiceError {
                    error_class: ErrorClass { class: 7, value: 2 },
                    additional_code: None,
                    additional_description: None,
                    service_specific_information: None,
                },
            },
            out,
        )
        .unwrap();
    });
}
fn finish(
    download: &mut Download,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
) -> Result<Vec<u8>, IedError<std::io::Error>> {
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        match download.poll(client, context(), 1)? {
            DownloadEvent::Progress | DownloadEvent::WouldBlock => {}
            DownloadEvent::Complete(data) => return Ok(data),
            DownloadEvent::InformationReport(_) => panic!("unexpected report"),
        }
    }
    panic!("download completion");
}
fn begin(client: MmsClient<Pipe>, maximum: u64) -> (IedClient<Pipe>, Download) {
    let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
    let download = client
        .begin_download(
            &RemoteFilePath::parse("dir/value.bin").unwrap(),
            FileTransferLimits {
                max_bytes: maximum,
                ..FileTransferLimits::default()
            },
            70,
        )
        .unwrap();
    (client, download)
}
fn open(
    download: &mut Download,
    client: &mut IedClient<Pipe>,
    server: &mut MmsConnection<Pipe>,
    size: u32,
) {
    let (id, message) = request(download, client, server);
    assert_eq!(id, download.initial_invoke_id());
    assert!(matches!(message, FileRequest::Open { .. }));
    respond(server, |out| {
        file::encode_file_open_response(
            id,
            FileOpenResponse {
                frsm_id: 7,
                attributes: FileAttributes {
                    size,
                    last_modified: None,
                },
            },
            out,
        );
    });
}
#[derive(Clone, Copy)]
enum CleanupCondition {
    Available,
    Expired,
    AllocationStillRefused,
}

#[test]
fn download_allocation_refusal_preserves_the_error_through_cleanup() {
    use CleanupCondition::*;
    for condition in [Available, Expired, AllocationStillRefused] {
        download_allocation_refusal_cleanup(condition);
    }
}

fn download_allocation_refusal_cleanup(condition: CleanupCondition) {
    use CleanupCondition::*;
    let (mms, mut server, stats) = pair();
    let (mut client, mut download) = begin(mms, 3);
    if matches!(condition, Expired) {
        assert!(matches!(
            download.poll(&mut client, context().with_deadline(40), 1),
            Ok(DownloadEvent::Progress | DownloadEvent::WouldBlock)
        ));
    }
    open(&mut download, &mut client, &mut server, 3);
    let (id, message) = request(&mut download, &mut client, &mut server);
    assert_eq!(message, FileRequest::Read(7));
    respond(&mut server, |out| {
        file::encode_file_read_response(
            id,
            FileReadResponse {
                data: b"abc",
                more_follows: false,
            },
            out,
        );
    });
    let event = next(client.mms_mut(), &mut server).unwrap();
    assert!(matches!(
        openiec61850_alloc_profile::fail_after(0, || download.accept_event(&mut client, event)),
        Ok(DownloadEvent::Progress)
    ));
    assert_eq!(download.progress().0, 0);
    assert_eq!(client.state(), MmsClientState::Ready);

    let writes = stats.writes.get();
    let result = match condition {
        Available => {
            let (id, message) = request(&mut download, &mut client, &mut server);
            assert_eq!(message, FileRequest::Close(7));
            respond(&mut server, |out| file::encode_file_close_response(id, out));
            finish(&mut download, &mut client, &mut server).map(|_| ())
        }
        Expired => download.poll(&mut client, context(), 40).map(|_| ()),
        AllocationStillRefused => openiec61850_alloc_profile::fail_after(0, || {
            download.poll(&mut client, context(), 1).map(|_| ())
        }),
    };
    assert!(matches!(
        result,
        Err(IedError::Client(MmsClientError::Protocol(
            crate::runner::MmsRunnerError::File(file::FileError::AllocationFailed)
        )))
    ));
    if matches!(condition, Available) {
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(stats.drops.get(), 0);
    } else {
        assert_eq!(client.state(), MmsClientState::Disconnected);
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.drops.get(), 1);
    }
    assert!(download.poll(&mut client, context(), 1).is_err());
}

#[test]
fn download_publishes_only_after_close_and_is_bound_to_original_client() {
    let (client, mut server, stats) = pair();
    let writes = stats.writes.get();
    let (mut client, mut download) = begin(client, 3);
    assert_eq!(stats.writes.get(), writes);
    let (other, _, _) = pair();
    let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
    assert!(download.poll(&mut other, context(), 1).is_err());
    assert!(download.abandon(&mut other).is_err());
    assert_eq!(other.state(), MmsClientState::Ready);
    open(&mut download, &mut client, &mut server, 3);
    let (id, message) = request(&mut download, &mut client, &mut server);
    assert!(matches!(message, FileRequest::Read(7)));
    respond(&mut server, |out| {
        file::encode_file_read_response(
            id,
            FileReadResponse {
                data: b"abc",
                more_follows: false,
            },
            out,
        );
    });
    let (id, message) = request(&mut download, &mut client, &mut server);
    assert!(matches!(message, FileRequest::Close(7)));
    assert_eq!(download.progress(), (3, Some(3)));
    respond(&mut server, |out| file::encode_file_close_response(id, out));
    assert_eq!(
        finish(&mut download, &mut client, &mut server).unwrap(),
        b"abc"
    );
    let writes = stats.writes.get();
    assert!(download.poll(&mut client, context(), 1).is_err());
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(client.state(), MmsClientState::Ready);
    assert_eq!(stats.drops.get(), 0);
    download.abandon(&mut client).unwrap();
    assert_eq!(client.state(), MmsClientState::Ready);
}

#[test]
fn reports_do_not_extend_deadline_and_expiry_discards_unclosed_download() {
    let (mut client, mut server, stats) = pair();
    client
        .enable_information_reports(
            crate::variable_access::information_report::InformationReportLimits::default(),
        )
        .unwrap();
    let (mut client, mut download) = begin(client, 3);
    open(&mut download, &mut client, &mut server, 3);
    let _ = request(&mut download, &mut client, &mut server);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01")
        .unwrap();
    let mut delivered = false;
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        if matches!(
            download.poll(&mut client, context(), 1).unwrap(),
            DownloadEvent::InformationReport(_)
        ) {
            delivered = true;
            break;
        }
    }
    assert!(delivered);
    assert!(download.poll(&mut client, context(), 71).is_err());
    assert_eq!(download.progress().0, 0);
    assert_eq!(stats.drops.get(), 1);
}
#[test]
fn invalid_chunks_cleanup_without_publishing_or_losing_connection() {
    for (size, chunk, more) in [
        (3, b"".as_slice(), true),
        (2, b"abc", false),
        (3, b"ab", false),
        (3, b"abc", true),
    ] {
        let (client, mut server, stats) = pair();
        let (mut client, mut download) = begin(client, 4);
        open(&mut download, &mut client, &mut server, size);
        let (id, _) = request(&mut download, &mut client, &mut server);
        respond(&mut server, |out| {
            file::encode_file_read_response(
                id,
                FileReadResponse {
                    data: chunk,
                    more_follows: more,
                },
                out,
            );
        });
        let (id, message) = request(&mut download, &mut client, &mut server);
        assert!(matches!(message, FileRequest::Close(7)));
        respond(&mut server, |out| file::encode_file_close_response(id, out));
        assert!(matches!(
            finish(&mut download, &mut client, &mut server),
            Err(IedError::Invalid(_))
        ));
        assert_eq!(download.progress().0, 0);
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(stats.drops.get(), 0);
    }
}
#[test]
fn blocking_download_does_not_write_a_chunk_with_inconsistent_eof() {
    for (bytes, more_follows) in [(b"ab".as_slice(), false), (b"abc".as_slice(), true)] {
        let mut opened = Vec::new();
        file::encode_file_open_response(
            1,
            FileOpenResponse {
                frsm_id: 7,
                attributes: FileAttributes {
                    size: 3,
                    last_modified: None,
                },
            },
            &mut opened,
        );
        let mut read = Vec::new();
        file::encode_file_read_response(
            2,
            FileReadResponse {
                data: bytes,
                more_follows,
            },
            &mut read,
        );
        let mut closed = Vec::new();
        file::encode_file_close_response(3, &mut closed);
        let (mut client, transcript) = super::upload::client(vec![opened, read, closed]);
        client.blocking().associate(context()).unwrap();
        let mut sink = Vec::new();
        let result = client.blocking().download_to(
            &RemoteFilePath::parse("file.bin").unwrap(),
            &mut sink,
            FileTransferLimits::default(),
            context(),
            |_, _| panic!("invalid chunk reported as progress"),
        );
        assert!(matches!(
            result,
            Err(IedError::Invalid("file size and EOF disagree"))
        ));
        assert_eq!(sink, [] as [u8; 0]);
        let trace = transcript.borrow();
        assert_eq!(
            file::decode_file_source_request(trace.last().unwrap(), file::FileLimits::default()),
            Ok((3, FileRequest::Close(7)))
        );
        assert_eq!(client.state(), MmsClientState::Ready);
    }
}
#[test]
fn blocking_download_stops_between_partial_sink_writes() {
    use openiec61850_platform::{CancellationToken, OperationStop, SystemMonotonicClock};
    use std::io::{self, Write};

    struct CancellingSink<'a> {
        cancel: &'a CancellationToken,
        calls: usize,
    }
    impl Write for CancellingSink<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            assert_eq!(bytes, b"abc");
            self.calls += 1;
            self.cancel.cancel();
            Ok(1)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut opened = Vec::new();
    file::encode_file_open_response(
        1,
        FileOpenResponse {
            frsm_id: 7,
            attributes: FileAttributes {
                size: 3,
                last_modified: None,
            },
        },
        &mut opened,
    );
    let mut read = Vec::new();
    file::encode_file_read_response(
        2,
        FileReadResponse {
            data: b"abc",
            more_follows: false,
        },
        &mut read,
    );
    let (mut client, transcript) = super::upload::client(vec![opened, read]);
    let cancel = CancellationToken::default();
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(5000, &clock, &cancel);
    client.blocking().associate(context).unwrap();
    let mut sink = CancellingSink {
        cancel: &cancel,
        calls: 0,
    };
    let result = client.blocking().download_to(
        &RemoteFilePath::parse("file.bin").unwrap(),
        &mut sink,
        FileTransferLimits::default(),
        context,
        |_, _| panic!("partial write reported as chunk progress"),
    );
    assert!(matches!(
        result,
        Err(IedError::Client(MmsClientError::Stopped(
            OperationStop::Cancelled
        )))
    ));
    assert_eq!(sink.calls, 1);
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert_eq!(transcript.borrow().len(), 2);
}

#[test]
fn failed_close_preserves_the_original_download_error() {
    for rejected in [false, true] {
        let (client, mut server, stats) = pair();
        let (mut client, mut download) = begin(client, 3);
        open(&mut download, &mut client, &mut server, 3);
        for (bytes_before, data) in [(0, b"a".as_slice()), (1, b"bc".as_slice())] {
            let (id, message) = request(&mut download, &mut client, &mut server);
            assert_eq!(message, FileRequest::Read(7));
            assert_eq!(download.progress().0, bytes_before);
            assert_eq!(download.payload_capacity(), bytes_before);
            respond(&mut server, |out| {
                file::encode_file_read_response(
                    id,
                    FileReadResponse {
                        data,
                        more_follows: true,
                    },
                    out,
                );
            });
        }
        let (id, message) = request(&mut download, &mut client, &mut server);
        assert_eq!(message, FileRequest::Close(7));
        assert_eq!(download.progress().0, 0);
        assert_eq!(download.payload_capacity(), 0);
        if rejected {
            reject_close(&mut server, id);
            assert!(matches!(
                finish(&mut download, &mut client, &mut server),
                Err(IedError::Invalid("file size and EOF disagree"))
            ));
        } else {
            assert!(matches!(
                download.poll(&mut client, context(), 70),
                Err(IedError::Invalid("file size and EOF disagree"))
            ));
        }
        assert_eq!(download.progress().0, 0);
        assert_eq!(stats.drops.get(), 1);
    }
}

#[test]
fn advertised_quota_closes_without_read_and_close_failure_discards_bytes() {
    for (max_bytes, max_chunks, max_read_size, close_failure) in
        [(1, 2, 3, false), (3, 1, 2, false), (3, 1, 3, true)]
    {
        let (client, mut server, stats) = pair();
        let mut client = IedClient::from_mms(client, VariableAccessLimits::default());
        let mut download = client
            .begin_download(
                &RemoteFilePath::parse("dir/value.bin").unwrap(),
                FileTransferLimits {
                    max_bytes,
                    max_chunks,
                    wire: file::FileLimits {
                        max_read_size,
                        ..file::FileLimits::default()
                    },
                },
                70,
            )
            .unwrap();
        open(&mut download, &mut client, &mut server, 3);
        if close_failure {
            let (id, _) = request(&mut download, &mut client, &mut server);
            respond(&mut server, |out| {
                file::encode_file_read_response(
                    id,
                    FileReadResponse {
                        data: b"abc",
                        more_follows: false,
                    },
                    out,
                );
            });
        }
        let (id, message) = request(&mut download, &mut client, &mut server);
        assert!(matches!(message, FileRequest::Close(7)));
        if close_failure {
            reject_close(&mut server, id);
        } else {
            respond(&mut server, |out| file::encode_file_close_response(id, out));
        }
        assert!(finish(&mut download, &mut client, &mut server).is_err());
        assert_eq!(download.progress().0, 0);
        assert_eq!(stats.drops.get(), usize::from(close_failure));
    }
}
