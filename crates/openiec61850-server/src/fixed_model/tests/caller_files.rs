//! Streaming destination contract against the separately built public-API upstream peer.
include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../openiec61850-mms/tests/support/borrowed_mms.rs"
));
use openiec61850_mms::{
    caller_ied::{CallerIedClient, files::*},
    file_service::{BorrowedFileName, FileLimits},
    variable_access::VariableAccessLimits,
};
use openiec61850_platform::{MonotonicClock, StdTcpStream, SystemMonotonicClock};

#[derive(Debug, Eq, PartialEq)]
struct DestinationFault;
struct Destination {
    mode: String,
    bytes: usize,
    chunks: usize,
    polls: usize,
    publications: usize,
    published: bool,
    waiting: bool,
}
impl CallerDownloadSink for Destination {
    type Error = DestinationFault;
    fn begin_chunk(
        &mut self,
        offset: usize,
        bytes: &[u8],
    ) -> Result<CallerDownloadSinkStatus, Self::Error> {
        assert!(!self.waiting && !self.published);
        assert_eq!(offset, self.bytes);
        self.chunks += 1;
        if self.mode == "chunk-error" {
            return Err(DestinationFault);
        }
        for (index, byte) in bytes.iter().enumerate() {
            assert_eq!(usize::from(*byte), (offset + index) % 251);
        }
        self.bytes += bytes.len();
        self.waiting = true;
        Ok(CallerDownloadSinkStatus::Pending)
    }
    fn poll_chunk(&mut self) -> Result<CallerDownloadSinkStatus, Self::Error> {
        assert!(self.waiting);
        self.polls += 1;
        if self.polls % 2 == 1 {
            return Ok(CallerDownloadSinkStatus::Pending);
        }
        self.waiting = false;
        Ok(CallerDownloadSinkStatus::Ready)
    }
    fn begin_publish(&mut self, length: usize) -> Result<CallerDownloadSinkStatus, Self::Error> {
        assert_eq!(length, self.bytes);
        assert!(!self.waiting);
        assert_eq!(self.publications, 0);
        self.publications += 1;
        if self.mode == "publish-error" {
            return Err(DestinationFault);
        }
        self.waiting = true;
        Ok(CallerDownloadSinkStatus::Pending)
    }
    fn poll_publish(&mut self) -> Result<CallerDownloadSinkStatus, Self::Error> {
        assert!(self.waiting && !self.published);
        self.waiting = false;
        self.published = true;
        Ok(CallerDownloadSinkStatus::Ready)
    }
}

#[test]
#[ignore = "Requires run-streaming-peer-test.py and its pinned independent peer"]
#[allow(
    clippy::too_many_lines,
    reason = "One original association tests exact streaming delivery, failure and explicit Close recovery"
)]
fn pinned_upstream_streaming_download() {
    let address: std::net::SocketAddr = std::env::var("OPENIEC61850_FILE_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mode = std::env::var("OPENIEC61850_FILE_MODE").unwrap();
    assert!(matches!(
        mode.as_str(),
        "empty" | "small" | "large" | "chunk-error" | "publish-error" | "cancel-pending"
    ));
    let size = if mode == "empty" {
        0
    } else if mode == "large" {
        65_539
    } else {
        512
    };
    let filename = format!("source-{size}.bin");
    let names = [filename.as_bytes()];
    let clock = SystemMonotonicClock::default();
    let cancel = NeverCancel;
    let deadline = clock.now_ms().checked_add(15_000).unwrap();
    let context = OperationContext::new(deadline, &clock, &cancel);
    let mut stream = StdTcpStream::connect(address, context).unwrap();
    let (mut storage, mut upper) = (Storage::new(), UpperStorage::<2048>::new());
    let mut runner = client_with_tsdu_limit(&mut storage, &mut upper, true, deadline, 2048);
    runner
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    macro_rules! wait {
        ($client:expr, $event:pat) => {
            loop {
                assert!(clock.now_ms() < deadline, "Peer operation timed out");
                let turn = $client.poll_next(&mut stream, context).unwrap();
                assert_ne!(turn.io.receive, Some(TpktReceiveStatus::EndOfStream));
                if let Some(event) = turn.event {
                    assert!(matches!(event, $event), "Unexpected event: {event:?}");
                    if mode == "empty"
                        && let BorrowedMmsEvent::Data(bytes) = event
                    {
                        let error =
                            openiec61850_mms::error_pdu::decode_confirmed_error(bytes).unwrap();
                        assert_eq!(error.invoke_id, 7);
                        assert_eq!(
                            error.service_error.error_class,
                            openiec61850_mms::error_pdu::ErrorClass {
                                class: 11,
                                value: 5
                            }
                        );
                    }
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
    }
    wait!(runner, BorrowedMmsEvent::Associated { .. });
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        runner,
        &mut slots,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let sink = Destination {
        mode: mode.clone(),
        bytes: 0,
        chunks: 0,
        polls: 0,
        publications: 0,
        published: false,
        waiting: false,
    };
    let limits = CallerDownloadLimits {
        max_bytes: size,
        max_chunks: 1024,
        wire: FileLimits {
            max_read_size: 1024,
            ..FileLimits::default()
        },
    };
    let mut download = CallerStreamingDownload::new(
        client,
        BorrowedFileName::from_slice(&names),
        sink,
        limits,
        deadline,
    )
    .unwrap();
    let mut failed = false;
    loop {
        download
            .advance::<Infallible>(clock.now_ms())
            .unwrap()
            .unwrap();
        wait!(download, BorrowedMmsEvent::Data(_));
        match download.accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default()) {
            Ok(_) => {}
            Err(CallerStreamingDownloadError::Sink(DestinationFault)) => {
                failed = true;
                break;
            }
            Err(CallerStreamingDownloadError::Transfer(CallerDownloadError::Negative))
                if mode == "empty" =>
            {
                failed = true;
                break;
            }
            error => panic!("Unexpected response: {error:?}"),
        }
        if mode == "cancel-pending" && download.phase() == CallerStreamingDownloadPhase::Draining {
            download.cancel::<Infallible>().unwrap();
            failed = true;
            break;
        }
        while matches!(
            download.phase(),
            CallerStreamingDownloadPhase::Draining | CallerStreamingDownloadPhase::Publishing
        ) {
            assert!(clock.now_ms() < deadline);
            let pending = download.recovery().transfer.pending;
            assert_eq!(pending, None);
            assert!(download.advance::<Infallible>(clock.now_ms()).is_err());
            assert_eq!(download.recovery().transfer.pending, pending);
            download.poll_sink::<Infallible>(clock.now_ms()).unwrap();
        }
        if download.complete().is_some() {
            break;
        }
    }
    if failed {
        assert_eq!(download.phase(), CallerStreamingDownloadPhase::Failed);
        assert!(!download.sink().published);
        assert_eq!(download.complete(), None);
        if download.recovery().transfer.handle.is_some() {
            download.begin_cleanup(deadline).unwrap();
            download
                .advance::<Infallible>(clock.now_ms())
                .unwrap()
                .unwrap();
            wait!(download, BorrowedMmsEvent::Data(_));
            assert_eq!(
                download
                    .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
                    .unwrap(),
                CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Aborted)
            );
        }
        assert_eq!(download.recovery().transfer.handle, None);
        assert_eq!(
            download.sink().publications,
            usize::from(mode == "publish-error")
        );
        assert_eq!(
            download.recovery().publication_uncertain,
            mode == "publish-error"
        );
        assert_eq!(
            download.sink().polls,
            usize::from(mode == "publish-error") * 2
        );
        assert_eq!(download.sink().chunks, usize::from(mode != "empty"));
    } else {
        assert_eq!(download.complete(), Some(size));
        assert_eq!(download.sink().bytes, size);
        assert!(download.sink().published);
        assert_eq!(download.sink().publications, 1);
        assert_eq!(download.sink().polls, download.sink().chunks * 2);
        assert_eq!(download.recovery().transfer.handle, None);
        assert!(!download.recovery().publication_uncertain);
        if mode == "large" {
            assert!(download.sink().chunks > 64);
        }
    }
    let (_, sink, recovery) = download.into_parts();
    assert_eq!(
        recovery.transfer.completed_length,
        (!failed).then_some(size)
    );
    assert_eq!(sink.published, !failed);
}

#[test]
#[ignore = "Requires run-streaming-peer-test.py and its pinned independent peer"]
#[allow(
    clippy::too_many_lines,
    reason = "Real peer Close and local worker publication/abort are checked on the original association"
)]
fn pinned_upstream_streaming_filesystem() {
    let address: std::net::SocketAddr = std::env::var("OPENIEC61850_FILE_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mode = std::env::var("OPENIEC61850_FILE_MODE").unwrap();
    let destination =
        std::path::PathBuf::from(std::env::var("OPENIEC61850_FILE_DESTINATION").unwrap());
    if mode == "fs-concurrent" {
        std::fs::create_dir(&destination).unwrap();
        let opened = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let completed = scope.spawn(|| {
                streaming_filesystem_peer(
                    address,
                    "fs-large",
                    &destination.join("complete"),
                    Some(&opened),
                );
            });
            let cancelled = scope.spawn(|| {
                streaming_filesystem_peer(
                    address,
                    "fs-cancel",
                    &destination.join("cancelled"),
                    Some(&opened),
                );
            });
            completed.join().unwrap();
            cancelled.join().unwrap();
        });
    } else {
        streaming_filesystem_peer(address, &mode, &destination, None);
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Original association, worker state and both recovery paths form one end-to-end profile"
)]
fn streaming_filesystem_peer(
    address: std::net::SocketAddr,
    mode: &str,
    destination: &std::path::Path,
    opened: Option<&std::sync::Barrier>,
) {
    assert!(matches!(
        mode,
        "fs-small"
            | "fs-large"
            | "fs-capacity"
            | "fs-publish-error"
            | "fs-cancel"
            | "fs-cancel-publish"
    ));
    let size = if mode == "fs-large" { 65_539 } else { 512 };
    let sentinel = if mode == "fs-publish-error" {
        std::fs::create_dir(destination).unwrap();
        destination.join("marker")
    } else {
        destination.to_path_buf()
    };
    std::fs::write(&sentinel, b"previous destination").unwrap();
    let clock = SystemMonotonicClock::default();
    let cancel = NeverCancel;
    let deadline = clock.now_ms() + 15_000;
    let ctx = OperationContext::new(deadline, &clock, &cancel);
    let mut stream = StdTcpStream::connect(address, ctx).unwrap();
    let (mut storage, mut upper) = (Storage::new(), UpperStorage::<2048>::new());
    let mut runner = client_with_tsdu_limit(&mut storage, &mut upper, true, deadline, 2048);
    runner
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    macro_rules! wait {
        ($client:expr, $event:pat) => {
            loop {
                assert!(clock.now_ms() < deadline);
                let turn = $client.poll_next(&mut stream, ctx).unwrap();
                assert_ne!(turn.io.receive, Some(TpktReceiveStatus::EndOfStream));
                if let Some(event) = turn.event {
                    assert!(matches!(event, $event));
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
    }
    wait!(runner, BorrowedMmsEvent::Associated { .. });
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let typed = BorrowedMmsClient::new_with_invoke_sequence(
        runner,
        &mut slots,
        CallerMmsInvokeSequence::new(7),
    )
    .unwrap();
    let mut item = [];
    let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
    let filename = format!("source-{size}.bin");
    let names = [filename.as_bytes()];
    let sink = StdFileDownloadSink::new(destination, if mode == "fs-capacity" { 64 } else { 1024 })
        .unwrap();
    let staging = sink.staging_path().to_path_buf();
    let limits = CallerDownloadLimits {
        max_bytes: size,
        max_chunks: 1024,
        wire: FileLimits {
            max_read_size: 1024,
            ..FileLimits::default()
        },
    };
    let mut download = CallerStreamingDownload::new(
        client,
        BorrowedFileName::from_slice(&names),
        sink,
        limits,
        deadline,
    )
    .unwrap();
    let mut failed = false;
    let mut synchronized_open = false;
    'transfer: loop {
        download
            .advance::<Infallible>(clock.now_ms())
            .unwrap()
            .unwrap();
        wait!(download, BorrowedMmsEvent::Data(_));
        match download.accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default()) {
            Ok(_) => {}
            Err(CallerStreamingDownloadError::Sink(error)) if mode == "fs-capacity" => {
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
                failed = true;
                break;
            }
            result => panic!("Unexpected response: {result:?}"),
        }
        if !synchronized_open && let Some(opened) = opened {
            assert_eq!(
                download.phase(),
                CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Read)
            );
            assert!(download.recovery().transfer.handle.is_some());
            assert_eq!(
                download.client().mms().invoke_sequence().unwrap().next_id(),
                Some(8)
            );
            synchronized_open = true;
            opened.wait();
        }
        if mode == "fs-cancel-publish"
            && download.phase() == CallerStreamingDownloadPhase::Publishing
        {
            assert_eq!(download.recovery().transfer.handle, None);
            download.cancel::<Infallible>().unwrap();
            assert_eq!(download.phase(), CallerStreamingDownloadPhase::Failed);
            assert_eq!(download.complete(), None);
            failed = true;
            break;
        }
        if download.phase() == CallerStreamingDownloadPhase::Draining {
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"previous destination");
            if mode == "fs-cancel" {
                download.cancel::<Infallible>().unwrap();
                failed = true;
                break;
            }
        }
        while matches!(
            download.phase(),
            CallerStreamingDownloadPhase::Draining | CallerStreamingDownloadPhase::Publishing
        ) {
            assert!(clock.now_ms() < deadline);
            assert!(download.advance::<Infallible>(clock.now_ms()).is_err());
            match download.poll_sink::<Infallible>(clock.now_ms()) {
                Ok(_) => {}
                Err(CallerStreamingDownloadError::Sink(_)) if mode == "fs-publish-error" => {
                    failed = true;
                    break 'transfer;
                }
                result => panic!("Unexpected sink result: {result:?}"),
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        if download.complete().is_some() {
            break;
        }
    }
    if failed && download.recovery().transfer.handle.is_some() {
        download.begin_cleanup(deadline).unwrap();
        download
            .advance::<Infallible>(clock.now_ms())
            .unwrap()
            .unwrap();
        wait!(download, BorrowedMmsEvent::Data(_));
        assert_eq!(
            download
                .accept_response::<Infallible>(clock.now_ms(), MmsResponseLimits::default())
                .unwrap(),
            CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Aborted)
        );
    }
    let (_, mut sink, recovery) = download.into_parts();
    assert_eq!(recovery.transfer.handle, None);
    assert_eq!(
        recovery.transfer.completed_length,
        (!failed).then_some(size)
    );
    assert_eq!(
        recovery.publication_uncertain,
        matches!(mode, "fs-publish-error" | "fs-cancel-publish")
    );
    if mode == "fs-cancel-publish" {
        assert!(sink.begin_abort().is_err());
        while sink.poll_publish().unwrap() == CallerDownloadSinkStatus::Pending {
            assert!(clock.now_ms() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(sink.phase(), StdFileDownloadPhase::Published);
        assert!(sink.begin_abort().is_err());
        assert_eq!(recovery.transfer.completed_length, None);
        assert!(recovery.publication_uncertain);
    } else if failed {
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"previous destination");
        if sink.phase() == StdFileDownloadPhase::Writing {
            while sink.poll_chunk().unwrap() == CallerDownloadSinkStatus::Pending {
                assert!(clock.now_ms() < deadline);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        sink.begin_abort().unwrap();
        while sink.poll_abort().unwrap() == CallerDownloadSinkStatus::Pending {
            assert!(clock.now_ms() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(sink.phase(), StdFileDownloadPhase::Aborted);
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"previous destination");
    }
    if !failed || mode == "fs-cancel-publish" {
        assert_eq!(sink.phase(), StdFileDownloadPhase::Published);
        assert_eq!(sink.written(), size);
        let bytes = std::fs::read(destination).unwrap();
        assert_eq!(bytes.len(), size);
        for (index, byte) in bytes.iter().enumerate() {
            assert_eq!(usize::from(*byte), index % 251);
        }
    }
    assert!(!staging.exists());
}
