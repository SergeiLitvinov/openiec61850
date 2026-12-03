//! High-level reverse-upload failure paths over fragmented full-stack byte streams.
use super::*;
use crate::file_service as f;
use crate::ied::{
    IedClient,
    blocking::IedError,
    files::{FileTransferLimits, RemoteFilePath},
};
use openiec61850_platform::{CancellationToken, SystemMonotonicClock};
use std::{cell::RefCell, collections::VecDeque, io::Cursor};

pub(super) struct Peer {
    pipe: Pipe,
    server: MmsConnection<Pipe>,
    messages: VecDeque<Vec<u8>>,
    received: Rc<RefCell<Vec<Vec<u8>>>>,
    blocked: Rc<Cell<bool>>,
    pipeline_open_and_read: bool,
    delayed_writes: Rc<Cell<usize>>,
}
impl ByteStream for Peer {
    type Error = std::io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        self.pipe.peer_metadata()
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        for _ in 0..1000 {
            match self.server.pump(context(), 1).unwrap() {
                MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. }) => {
                    answer_association(&mut self.server, true);
                }
                MmsPumpStatus::Event(MmsEvent::Data(data)) => {
                    if data == [0x04, 0] {
                        continue;
                    }
                    self.received.borrow_mut().push(data);
                    let count = if self.pipeline_open_and_read {
                        self.pipeline_open_and_read = false;
                        self.delayed_writes.set(32);
                        2
                    } else {
                        1
                    };
                    for message in self.messages.drain(..count.min(self.messages.len())) {
                        if message.is_empty() {
                            continue;
                        }
                        self.server
                            .runner_mut()
                            .queue_data::<std::io::Error>(&message)
                            .unwrap();
                    }
                }
                MmsPumpStatus::WouldBlock => break,
                _ => {}
            }
        }
        self.pipe.receive(output)
    }
    fn transmit(&mut self, bytes: &[u8]) -> Result<TransmitStatus, Self::Error> {
        if let Some(remaining) = self.delayed_writes.get().checked_sub(1) {
            self.delayed_writes.set(remaining);
            return Ok(TransmitStatus::WouldBlock);
        }
        if self.blocked.get() {
            return Ok(TransmitStatus::WouldBlock);
        }
        self.pipe.transmit(bytes)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.pipe.shutdown_write()
    }
}

pub(super) fn open(name: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    f::encode_file_open_request(
        1,
        &f::FileName {
            components: vec![name],
        },
        0,
        f::FileLimits::default(),
        &mut bytes,
    )
    .unwrap();
    bytes
}
pub(super) fn read(handle: i32) -> Vec<u8> {
    let mut bytes = Vec::new();
    f::encode_file_read_request(1, handle, &mut bytes);
    bytes
}
pub(super) fn close_file() -> Vec<u8> {
    let mut bytes = Vec::new();
    f::encode_file_close_request(1, 1, &mut bytes);
    bytes
}
pub(super) fn ack() -> Vec<u8> {
    let mut bytes = Vec::new();
    f::encode_obtain_file_response(1, &mut bytes);
    bytes
}

type Transcript = Rc<RefCell<Vec<Vec<u8>>>>;
pub(super) fn client(messages: Vec<Vec<u8>>) -> (IedClient<Peer>, Transcript) {
    client_with_blocking(messages, Rc::new(Cell::new(false)))
}

fn client_with_blocking(
    messages: Vec<Vec<u8>>,
    blocked: Rc<Cell<bool>>,
) -> (IedClient<Peer>, Transcript) {
    upload_peer(messages, blocked, false, Rc::default())
}

pub(super) fn upload_peer(
    messages: Vec<Vec<u8>>,
    blocked: Rc<Cell<bool>>,
    pipeline_open_and_read: bool,
    delayed_writes: Rc<Cell<usize>>,
) -> (IedClient<Peer>, Transcript) {
    let (connection, server, _) = unassociated(false);
    let (pipe, runner) = connection.into_parts();
    let received = Rc::new(RefCell::new(Vec::new()));
    let stream = Peer {
        pipe,
        server,
        messages: messages.into(),
        received: received.clone(),
        blocked,
        pipeline_open_and_read,
        delayed_writes,
    };
    let client = IedClient::connect(
        stream,
        runner,
        ClientConnectOptions::default(),
        VariableAccessLimits::default(),
        5000,
    )
    .unwrap();
    (client, received)
}

#[test]
fn blocking_upload_drains_open_reply_before_reading_source() {
    struct Reader<F>(F);
    impl<F: FnMut(&mut [u8]) -> std::io::Result<usize>> std::io::Read for Reader<F> {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            (self.0)(output)
        }
    }
    let delayed = Rc::new(Cell::new(0));
    let (mut client, transcript) = upload_peer(
        vec![open(b"source"), read(1), vec![], close_file(), ack()],
        Rc::default(),
        true,
        delayed.clone(),
    );
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(5000, &clock, &NeverCancel);
    client.blocking().associate(context).unwrap();
    let mut reads = 0;
    let mut source = Reader(|output: &mut [u8]| {
        assert_eq!(delayed.get(), 0);
        reads += 1;
        std::io::Read::read(&mut Cursor::new(b"abc"), output)
    });
    let mut progress = Vec::new();
    assert_eq!(
        client
            .blocking()
            .upload_from(
                &RemoteFilePath::parse("source").unwrap(),
                &RemoteFilePath::parse("destination").unwrap(),
                &mut source,
                3,
                FileTransferLimits::default(),
                context,
                |sent, size| progress.push((sent, size)),
            )
            .unwrap(),
        3
    );
    assert_eq!(reads, 1);
    assert_eq!(progress, [(3, 3)]);
    let transcript = transcript.borrow();
    assert_eq!(transcript.len(), 4);
    let (_, reply) =
        f::decode_file_read_response(&transcript[2], f::FileLimits::default()).unwrap();
    assert_eq!(reply.data, b"abc");
}

#[test]
fn polling_upload_retains_reverse_read_during_transmit_backpressure() {
    check_blocked_reverse_read(None);
}

#[test]
fn polling_upload_stops_with_a_reverse_read_waiting_for_transmit() {
    for stop in [StopBlockedUpload::Cancel, StopBlockedUpload::Deadline] {
        check_blocked_reverse_read(Some(stop));
    }
}

enum StopBlockedUpload {
    Cancel,
    Deadline,
}

fn check_blocked_reverse_read(stop: Option<StopBlockedUpload>) {
    use crate::ied::files::{UploadEvent, UploadOutcome};

    let blocked = Rc::new(Cell::new(false));
    let (mut client, transcript) = client_with_blocking(
        vec![open(b"source"), read(1), close_file(), ack()],
        blocked.clone(),
    );
    let clock = SystemMonotonicClock::new();
    let cancel = CancellationToken::default();
    let context = OperationContext::new(5000, &clock, &cancel);
    client.blocking().associate(context).unwrap();
    let mut upload = client
        .begin_upload(
            &RemoteFilePath::parse("source").unwrap(),
            &RemoteFilePath::parse("destination").unwrap(),
            b"abc".to_vec(),
            FileTransferLimits::default(),
            5000,
        )
        .unwrap();
    for _ in 0..1000 {
        upload.poll(&mut client, context, 1).unwrap();
        if transcript.borrow().len() == 2 {
            break;
        }
    }
    assert_eq!(transcript.borrow().len(), 2);
    assert_eq!(upload.progress(), (0, 3));
    client.mms_mut().queue_test_output(&[0x04, 0]);
    blocked.set(true);
    for _ in 0..100 {
        let event = upload.poll(&mut client, context, 1).unwrap();
        if client.mms_mut().test_reverse_file_pending() {
            assert!(matches!(event, UploadEvent::WouldBlock));
            break;
        }
    }
    assert!(client.mms_mut().test_reverse_file_pending());
    for _ in 0..3 {
        assert!(matches!(
            upload.poll(&mut client, context, 1).unwrap(),
            UploadEvent::WouldBlock
        ));
        assert_eq!(upload.progress(), (0, 3));
        assert_eq!(transcript.borrow().len(), 2);
    }
    if let Some(stop) = stop {
        let error = match stop {
            StopBlockedUpload::Cancel => {
                cancel.cancel();
                upload.poll(&mut client, context, 1).err().unwrap()
            }
            StopBlockedUpload::Deadline => upload.poll(&mut client, context, 5000).err().unwrap(),
        };
        match stop {
            StopBlockedUpload::Cancel => {
                assert!(matches!(
                    error,
                    IedError::Client(MmsClientError::Stopped(_))
                ));
            }
            StopBlockedUpload::Deadline => assert!(matches!(
                error,
                IedError::Client(MmsClientError::RequestTimeout(1))
            )),
        }
        assert_eq!(client.state(), MmsClientState::Disconnected);
        let recovery = upload.recovery();
        assert_eq!(recovery.outcome, UploadOutcome::Failed);
        assert_eq!(recovery.bytes_supplied, 0);
        assert_eq!(recovery.deadline_ms, 5000);
        assert!(recovery.source_opened && !recovery.source_close_queued);
        assert!(recovery.destination_uncertain);
        assert_eq!(transcript.borrow().len(), 2);
        return;
    }
    blocked.set(false);
    for _ in 0..1000 {
        if let UploadEvent::Complete(size) = upload.poll(&mut client, context, 1).unwrap() {
            assert_eq!(size, 3);
            let transcript = transcript.borrow();
            assert_eq!(transcript.len(), 4);
            let (_, response) =
                f::decode_file_read_response(&transcript[2], f::FileLimits::default()).unwrap();
            assert_eq!(response.data, b"abc");
            assert!(!response.more_follows);
            return;
        }
    }
    panic!("upload did not complete after unblocking transmit");
}

#[test]
fn upload_rejects_wrong_source_handle_order_and_early_ack() {
    let scripts = [
        vec![ack()],
        vec![open(b"another-source")],
        vec![read(1)],
        vec![open(b"source"), read(7)],
        vec![open(b"source"), open(b"source")],
        vec![open(b"source"), close_file(), ack()],
        vec![open(b"source"), read(1), ack()],
        vec![open(b"source"), read(1), read(1), close_file(), ack()],
        vec![open(b"source"), read(1), close_file(), read(1)],
    ];
    for script in scripts {
        let (mut client, _) = client(script);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(5000, &clock, &NeverCancel);
        client.blocking().associate(context).unwrap();
        let result = client.blocking().upload_from(
            &RemoteFilePath::parse("source").unwrap(),
            &RemoteFilePath::parse("destination").unwrap(),
            &mut Cursor::new(b"abc"),
            3,
            FileTransferLimits::default(),
            context,
            |_, _| {},
        );
        assert!(matches!(result, Err(IedError::Invalid(_))), "{result:?}");
        assert_eq!(client.state(), MmsClientState::Disconnected);
    }
}

#[test]
fn correlated_upload_failure_after_early_close_allows_retry_on_same_association() {
    use crate::error_pdu::{ConfirmedErrorPdu, ErrorClass, ServiceError, encode_confirmed_error};
    use crate::ied::files::{UploadEvent, UploadOutcome};

    let mut negative = Vec::new();
    encode_confirmed_error(
        ConfirmedErrorPdu {
            invoke_id: 1,
            modifier_position: None,
            service_error: ServiceError {
                error_class: ErrorClass {
                    class: 11,
                    value: 9,
                },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
        },
        &mut negative,
    )
    .unwrap();
    let mut success = Vec::new();
    f::encode_obtain_file_response(2, &mut success);
    for polling in [false, true] {
        let (mut client, transcript) = client(vec![
            open(b"source"),
            read(1),
            close_file(),
            negative.clone(),
            open(b"source"),
            read(1),
            close_file(),
            success.clone(),
        ]);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(5000, &clock, &NeverCancel);
        client.blocking().associate(context).unwrap();
        let source = RemoteFilePath::parse("source").unwrap();
        let destination = RemoteFilePath::parse("destination").unwrap();
        let mut limits = FileTransferLimits::default();
        limits.wire.max_read_size = 2;
        if polling {
            let mut upload = client
                .begin_upload(&source, &destination, b"abc".to_vec(), limits, 5000)
                .unwrap();
            let mut failed = false;
            for _ in 0..10000 {
                match upload.poll(&mut client, context, 1) {
                    Ok(UploadEvent::Progress | UploadEvent::WouldBlock) => {}
                    Err(IedError::Negative(_)) => {
                        failed = true;
                        break;
                    }
                    Err(error) => panic!("unexpected upload error: {error:?}"),
                    Ok(_) => panic!("unexpected upload event"),
                }
            }
            assert!(failed);
            let recovery = upload.recovery();
            assert_eq!(recovery.outcome, UploadOutcome::Failed);
            assert_eq!(recovery.bytes_supplied, 2);
            assert!(recovery.source_close_queued && recovery.destination_uncertain);
        } else {
            assert!(matches!(
                client.blocking().upload_from(
                    &source,
                    &destination,
                    &mut Cursor::new(b"abc"),
                    3,
                    limits,
                    context,
                    |_, _| {},
                ),
                Err(IedError::Negative(_))
            ));
        }
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(
            client
                .blocking()
                .upload_from(
                    &source,
                    &destination,
                    &mut Cursor::new(b"x"),
                    1,
                    FileTransferLimits::default(),
                    context,
                    |_, _| {},
                )
                .unwrap(),
            1
        );
        assert_eq!(transcript.borrow().len(), 8);
    }
}

#[test]
fn upload_short_reader_quota_and_cancel_disconnect_without_success() {
    for case in 0..3 {
        let (mut client, _) = client(vec![open(b"source"), read(1), read(1), close_file(), ack()]);
        let clock = SystemMonotonicClock::new();
        let cancel = CancellationToken::default();
        let context = OperationContext::new(5000, &clock, &cancel);
        client.blocking().associate(context).unwrap();
        let mut limits = FileTransferLimits::default();
        limits.wire.max_read_size = 2;
        if case == 1 {
            limits.max_chunks = 1;
        }
        let mut source = Cursor::new(if case == 0 { &b"a"[..] } else { &b"abcd"[..] });
        let result = client.blocking().upload_from(
            &RemoteFilePath::parse("source").unwrap(),
            &RemoteFilePath::parse("destination").unwrap(),
            &mut source,
            4,
            limits,
            context,
            |_, _| {
                if case == 2 {
                    cancel.cancel();
                }
            },
        );
        match case {
            0 => assert!(matches!(result, Err(IedError::Io(_))), "{result:?}"),
            1 => assert!(matches!(
                result,
                Err(IedError::Invalid("upload chunk budget exceeded"))
            )),
            _ => assert!(matches!(
                result,
                Err(IedError::Client(MmsClientError::Stopped(_)))
            )),
        }
        assert_eq!(client.state(), MmsClientState::Disconnected);
    }
}

#[test]
fn upload_waits_for_close_and_final_ack_after_all_chunks() {
    for size in [0, 4] {
        let mut messages = vec![open(b"sub/source"), read(1)];
        if size != 0 {
            messages.push(read(1));
        }
        messages.extend([close_file(), ack()]);
        let (mut client, received) = client(messages);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(5000, &clock, &NeverCancel);
        client.blocking().associate(context).unwrap();
        let mut limits = FileTransferLimits::default();
        limits.wire.max_read_size = 2;
        let result = client
            .blocking()
            .upload_from(
                &RemoteFilePath::parse("sub/source").unwrap(),
                &RemoteFilePath::parse("destination").unwrap(),
                &mut Cursor::new(b"abcd"),
                size,
                limits,
                context,
                |_, _| {},
            )
            .unwrap();
        assert_eq!(result, size);
        assert_eq!(client.state(), MmsClientState::Ready);
        let received = received.borrow();
        let chunks: Vec<_> = received
            .iter()
            .filter_map(|data| {
                f::decode_file_read_response(data, f::FileLimits::default())
                    .ok()
                    .map(|(_, value)| value)
            })
            .collect();
        let bytes: Vec<_> = chunks
            .iter()
            .flat_map(|value| value.data.iter().copied())
            .collect();
        assert_eq!(bytes, if size == 0 { &b""[..] } else { &b"abcd"[..] });
        assert!(!chunks.last().unwrap().more_follows);
        assert!(f::decode_file_close_response(received.last().unwrap()).is_ok());
    }
}

#[test]
fn upload_uses_the_declared_chunk_size_in_polling_and_blocking_apis() {
    use crate::ied::files::UploadEvent;
    const CHUNK: usize = 1024;
    let data: Vec<u8> = (0..2049)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    for polling in [false, true] {
        let (mut client, transcript) = client(vec![
            open(b"source"),
            read(1),
            read(1),
            read(1),
            close_file(),
            ack(),
        ]);
        let clock = SystemMonotonicClock::new();
        let ctx = OperationContext::new(5000, &clock, &NeverCancel);
        client.blocking().associate(ctx).unwrap();
        let source = RemoteFilePath::parse("source").unwrap();
        let destination = RemoteFilePath::parse("destination").unwrap();
        let limits = FileTransferLimits {
            max_chunks: 3,
            wire: f::FileLimits {
                max_read_size: CHUNK,
                ..Default::default()
            },
            ..Default::default()
        };
        if polling {
            let mut upload = client
                .begin_upload(&source, &destination, data.clone(), limits, 5000)
                .unwrap();
            let mut completed = false;
            for _ in 0..10000 {
                if matches!(
                    upload.poll(&mut client, ctx, 1).unwrap(),
                    UploadEvent::Complete(2049)
                ) {
                    completed = true;
                    break;
                }
            }
            assert!(completed);
        } else {
            let mut source_bytes = Cursor::new(&data);
            assert_eq!(
                client
                    .blocking()
                    .upload_from(
                        &source,
                        &destination,
                        &mut source_bytes,
                        2049,
                        limits,
                        ctx,
                        |_, _| {},
                    )
                    .unwrap(),
                2049
            );
            assert_eq!(source_bytes.position(), 2049);
        }
        let packets = transcript.borrow();
        let chunks: Vec<_> = packets
            .iter()
            .filter_map(|packet| {
                f::decode_file_read_response(packet, limits.wire)
                    .ok()
                    .map(|(_, chunk)| chunk)
            })
            .collect();
        assert_eq!(
            chunks
                .iter()
                .map(|chunk| chunk.data.len())
                .collect::<Vec<_>>(),
            [CHUNK, CHUNK, 1]
        );
        assert_eq!(
            chunks
                .iter()
                .flat_map(|chunk| chunk.data.iter().copied())
                .collect::<Vec<_>>(),
            data
        );
        assert!(!chunks.last().unwrap().more_follows);
    }
}

#[test]
fn upload_storage_refusal_does_not_register_obtain_file_or_touch_the_source() {
    use openiec61850_alloc_profile::fail_after;
    let (mms, _server, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let source = RemoteFilePath::parse("source").unwrap();
    let destination = RemoteFilePath::parse("destination").unwrap();
    let writes = stats.writes.get();
    for allowed in 0..4 {
        let bytes = vec![1; 1024];
        assert!(matches!(
            fail_after(allowed, || {
                client.begin_upload(
                    &source,
                    &destination,
                    bytes,
                    FileTransferLimits::default(),
                    70,
                )
            }),
            Err(IedError::Client(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::File(f::FileError::AllocationFailed)
            )))
        ));
        assert_eq!(client.state(), MmsClientState::Ready);
    }
    let mut bytes = Cursor::new([1; 1024]);
    assert!(matches!(
        fail_after(2, || {
            client.blocking().upload_from(
                &source,
                &destination,
                &mut bytes,
                1024,
                FileTransferLimits::default(),
                context(),
                |_, _| {},
            )
        }),
        Err(IedError::Client(MmsClientError::Protocol(
            crate::runner::MmsRunnerError::File(f::FileError::AllocationFailed)
        )))
    ));
    assert_eq!(bytes.position(), 0);
    assert_eq!(stats.writes.get(), writes);
    let mut upload = client
        .begin_upload(
            &source,
            &destination,
            vec![1; 1024],
            FileTransferLimits::default(),
            70,
        )
        .unwrap();
    assert_eq!(upload.invoke_id(), 1);
    upload.abandon(&mut client).unwrap();
}

#[test]
fn polling_upload_preserves_bytes_and_completes_once_after_close() {
    use crate::ied::files::UploadEvent;
    for data in [Vec::new(), b"abcd".to_vec()] {
        let mut messages = vec![open(b"source"), read(1)];
        if !data.is_empty() {
            messages.push(read(1));
        }
        messages.extend([close_file(), ack()]);
        let (mut client, received) = client(messages);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(5000, &clock, &NeverCancel);
        client.blocking().associate(context).unwrap();
        let before = received.borrow().len();
        let mut limits = FileTransferLimits::default();
        limits.wire.max_read_size = 2;
        let mut upload = client
            .begin_upload(
                &RemoteFilePath::parse("source").unwrap(),
                &RemoteFilePath::parse("destination").unwrap(),
                data.clone(),
                limits,
                5000,
            )
            .unwrap();
        assert_eq!(received.borrow().len(), before);
        assert_eq!(upload.progress(), (0, data.len()));
        let mut completed = false;
        for _ in 0..10000 {
            match upload.poll(&mut client, context, 1).unwrap() {
                UploadEvent::Complete(size) => {
                    assert_eq!(usize::try_from(size).unwrap(), data.len());
                    let recovery = upload.recovery();
                    assert_eq!(
                        recovery.outcome,
                        crate::ied::files::UploadOutcome::Confirmed
                    );
                    assert!(!recovery.destination_uncertain);
                    assert!(recovery.source_opened && recovery.source_close_queued);
                    assert_eq!(recovery.bytes_supplied, data.len());
                    completed = true;
                    break;
                }
                UploadEvent::Progress | UploadEvent::WouldBlock => {}
                UploadEvent::InformationReport(_) => panic!("unexpected report"),
            }
        }
        assert!(completed);
        let transcript = received.borrow();
        let chunks: Vec<_> = transcript
            .iter()
            .filter_map(|bytes| {
                f::decode_file_read_response(bytes, f::FileLimits::default())
                    .ok()
                    .map(|(_, chunk)| chunk)
            })
            .collect();
        assert_eq!(
            chunks
                .iter()
                .flat_map(|chunk| chunk.data.iter().copied())
                .collect::<Vec<_>>(),
            data
        );
        assert!(!chunks.last().unwrap().more_follows);
        assert!(f::decode_file_close_response(transcript.last().unwrap()).is_ok());
        let count = transcript.len();
        drop(transcript);
        assert!(upload.poll(&mut client, context, 1).is_err());
        upload.abandon(&mut client).unwrap();
        assert_eq!(client.state(), MmsClientState::Ready);
        assert_eq!(received.borrow().len(), count);
    }
}

#[test]
fn polling_upload_rejects_unauthorized_order_and_unclosed_completion() {
    use crate::ied::files::UploadEvent;
    for script in [
        vec![ack()],
        vec![open(b"other")],
        vec![read(1)],
        vec![open(b"source"), read(7)],
        vec![open(b"source"), open(b"source")],
        vec![open(b"source"), close_file(), ack()],
        vec![open(b"source"), read(1), ack()],
        vec![open(b"source"), read(1), read(1)],
        vec![open(b"source"), read(1), close_file(), read(1)],
    ] {
        let (mut client, _) = client(script);
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(5000, &clock, &NeverCancel);
        client.blocking().associate(context).unwrap();
        let mut upload = client
            .begin_upload(
                &RemoteFilePath::parse("source").unwrap(),
                &RemoteFilePath::parse("destination").unwrap(),
                b"abc".to_vec(),
                FileTransferLimits::default(),
                5000,
            )
            .unwrap();
        let mut rejected = false;
        for _ in 0..10000 {
            match upload.poll(&mut client, context, 1) {
                Err(IedError::Invalid(_)) => {
                    rejected = true;
                    break;
                }
                Ok(UploadEvent::Progress | UploadEvent::WouldBlock) => {}
                _ => panic!("unexpected upload outcome"),
            }
        }
        assert!(rejected);
        assert_eq!(client.state(), MmsClientState::Disconnected);
    }
}

#[test]
fn polling_upload_chunk_limit_and_cancel_discard_unfinished_transfer() {
    for cancelled in [false, true] {
        let (mut client, _) = client(vec![open(b"source"), read(1), read(1), close_file(), ack()]);
        let clock = SystemMonotonicClock::new();
        let token = CancellationToken::default();
        let context = OperationContext::new(5000, &clock, &token);
        client.blocking().associate(context).unwrap();
        let mut limits = FileTransferLimits::default();
        limits.wire.max_read_size = 2;
        limits.max_chunks = 1;
        let mut upload = client
            .begin_upload(
                &RemoteFilePath::parse("source").unwrap(),
                &RemoteFilePath::parse("destination").unwrap(),
                b"abcd".to_vec(),
                limits,
                5000,
            )
            .unwrap();
        let mut failed = false;
        for _ in 0..10000 {
            if cancelled && upload.progress().0 > 0 {
                token.cancel();
            }
            if let Err(error) = upload.poll(&mut client, context, 1) {
                if cancelled {
                    assert!(matches!(
                        error,
                        IedError::Client(MmsClientError::Stopped(_))
                    ));
                } else {
                    assert!(matches!(
                        error,
                        IedError::Invalid("upload chunk budget exceeded")
                    ));
                }
                failed = true;
                break;
            }
        }
        assert!(failed);
        assert_eq!(
            client.state(),
            if cancelled {
                MmsClientState::Failed
            } else {
                MmsClientState::Disconnected
            }
        );
    }
}

#[test]
fn polling_upload_validates_before_queue_and_is_bound_to_original_client() {
    let (mms, _, stats) = pair();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let source = RemoteFilePath::parse("source").unwrap();
    let destination = RemoteFilePath::parse("destination").unwrap();
    let writes = stats.writes.get();
    for case in 0..3 {
        let mut limits = FileTransferLimits::default();
        match case {
            0 => limits.max_bytes = 1,
            1 => limits.max_chunks = 0,
            _ => limits.wire.max_read_size = 0,
        }
        assert!(
            client
                .begin_upload(&source, &destination, b"abc".to_vec(), limits, 70)
                .is_err()
        );
        assert_eq!(client.state(), MmsClientState::Ready);
    }
    let mut upload = client
        .begin_upload(
            &source,
            &destination,
            b"abc".to_vec(),
            FileTransferLimits::default(),
            70,
        )
        .unwrap();
    assert_eq!(upload.invoke_id(), 1);
    assert_eq!(stats.writes.get(), writes);
    let recovery = upload.recovery();
    let (other, _, other_stats) = pair();
    let mut other = IedClient::from_mms(other, VariableAccessLimits::default());
    assert!(upload.poll(&mut other, context(), 1).is_err());
    assert!(upload.abandon(&mut other).is_err());
    assert_eq!(upload.recovery(), recovery);
    assert_eq!(other.state(), MmsClientState::Ready);
    assert_eq!(other_stats.drops.get(), 0);
    upload.abandon(&mut client).unwrap();
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(client.state(), MmsClientState::Disconnected);
    assert_eq!(
        upload.recovery().outcome,
        crate::ied::files::UploadOutcome::Abandoned
    );
}

#[test]
fn polling_upload_keeps_detached_recovery_after_close_without_final_ack() {
    use crate::ied::files::{UploadEvent, UploadOutcome};
    for empty in [false, true] {
        for terminal in 0..3 {
            let data = if empty { Vec::new() } else { b"abcd".to_vec() };
            let mut messages = vec![open(b"source"), read(1)];
            if !empty {
                messages.push(read(1));
            }
            messages.push(close_file());
            let (mut client, received) = client(messages);
            let clock = SystemMonotonicClock::new();
            let cancel = CancellationToken::default();
            let context = OperationContext::new(5000, &clock, &cancel);
            client.blocking().associate(context).unwrap();
            let destination = RemoteFilePath::parse("sub/destination").unwrap();
            let mut limits = FileTransferLimits::default();
            limits.wire.max_read_size = 2;
            let mut upload = client
                .begin_upload(
                    &RemoteFilePath::parse("source").unwrap(),
                    &destination,
                    data.clone(),
                    limits,
                    5000,
                )
                .unwrap();
            let initial = upload.recovery();
            assert_eq!(initial.outcome, UploadOutcome::InProgress);
            assert!(initial.destination_uncertain);
            assert!(!initial.source_opened && !initial.source_close_queued);
            let mut closed = false;
            for _ in 0..10000 {
                assert!(matches!(
                    upload.poll(&mut client, context, 1).unwrap(),
                    UploadEvent::Progress | UploadEvent::WouldBlock
                ));
                if received
                    .borrow()
                    .last()
                    .is_some_and(|bytes| f::decode_file_close_response(bytes).is_ok())
                {
                    closed = true;
                    break;
                }
            }
            assert!(closed, "original source Close was delivered");
            let supplied = upload.recovery();
            assert_eq!(supplied.outcome, UploadOutcome::InProgress);
            assert!(
                supplied.destination_uncertain
                    && supplied.source_close_queued
                    && supplied.source_opened
            );
            assert_eq!(supplied.bytes_supplied, data.len());
            assert_eq!(supplied.total_bytes, data.len());
            let outcome = match terminal {
                0 => {
                    assert!(upload.poll(&mut client, context, 5001).is_err());
                    UploadOutcome::Failed
                }
                1 => {
                    cancel.cancel();
                    assert!(upload.poll(&mut client, context, 1).is_err());
                    UploadOutcome::Failed
                }
                _ => {
                    upload.abandon(&mut client).unwrap();
                    UploadOutcome::Abandoned
                }
            };
            let recovery = upload.recovery();
            assert_eq!(recovery.outcome, outcome);
            assert!(recovery.destination_uncertain);
            assert_eq!(recovery.invoke_id, initial.invoke_id);
            assert_eq!(recovery.deadline_ms, 5000);
            assert!(recovery.source_close_queued && recovery.source_opened);
            assert_eq!(upload.destination(), &destination);
            assert!(matches!(
                client.state(),
                MmsClientState::Disconnected | MmsClientState::Failed
            ));
            let count = received.borrow().len();
            upload.abandon(&mut client).unwrap();
            assert!(upload.poll(&mut client, context, 1).is_err());
            assert_eq!(upload.recovery(), recovery);
            assert_eq!(received.borrow().len(), count);
            drop(upload);
            assert_eq!(recovery.bytes_supplied, data.len());
        }
    }
}

#[test]
fn polling_upload_reports_preserve_shortened_deadline_and_original_recovery_deadline() {
    use crate::ied::files::UploadEvent;
    let (mut mms, mut server, stats) = pair();
    mms.enable_information_reports(
        crate::variable_access::information_report::InformationReportLimits::default(),
    )
    .unwrap();
    let mut client = IedClient::from_mms(mms, VariableAccessLimits::default());
    let mut upload = client
        .begin_upload(
            &RemoteFilePath::parse("source").unwrap(),
            &RemoteFilePath::parse("destination").unwrap(),
            b"abc".to_vec(),
            FileTransferLimits::default(),
            70,
        )
        .unwrap();
    let mut requested = false;
    for _ in 0..10000 {
        upload
            .poll(&mut client, context().with_deadline(40), 1)
            .unwrap();
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::Data(_))
        ) {
            requested = true;
            break;
        }
    }
    assert!(requested);
    server
        .runner_mut()
        .queue_data::<std::io::Error>(b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01")
        .unwrap();
    let mut delivered = false;
    for _ in 0..10000 {
        server.pump(context(), 1).unwrap();
        if matches!(
            upload.poll(&mut client, context(), 1).unwrap(),
            UploadEvent::InformationReport(_)
        ) {
            delivered = true;
            break;
        }
    }
    assert!(delivered);
    let writes = stats.writes.get();
    assert!(matches!(
        upload.poll(&mut client, context(), 40),
        Err(IedError::Client(MmsClientError::RequestTimeout(1)))
    ));
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(upload.recovery().deadline_ms, 70);
    assert!(upload.recovery().destination_uncertain);
    assert_eq!(upload.progress(), (0, 3));
    assert_eq!(stats.drops.get(), 1);
}
