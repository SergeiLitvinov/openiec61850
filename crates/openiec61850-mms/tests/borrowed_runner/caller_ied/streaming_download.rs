//! Streaming destination backpressure, exact publication and explicit recovery.
use super::*;
use openiec61850_mms::{caller_ied::files::*, file_service::*};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SinkFault(u8);
impl core::fmt::Display for SinkFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}
impl core::error::Error for SinkFault {}
struct Sink {
    mode: u8,
    bytes: usize,
    checksum: u64,
    begins: usize,
    polls: usize,
    publish_begins: usize,
    publish_polls: usize,
    published: bool,
}
impl CallerDownloadSink for Sink {
    type Error = SinkFault;
    fn begin_chunk(
        &mut self,
        offset: usize,
        data: &[u8],
    ) -> Result<CallerDownloadSinkStatus, SinkFault> {
        assert_eq!(offset, self.bytes);
        assert!(!self.published);
        self.begins += 1;
        if self.mode == 2 {
            return Err(SinkFault(2));
        }
        self.bytes += data.len();
        for byte in data {
            self.checksum += u64::from(*byte);
        }
        Ok(if matches!(self.mode, 1 | 3 | 6) {
            CallerDownloadSinkStatus::Pending
        } else {
            CallerDownloadSinkStatus::Ready
        })
    }
    fn poll_chunk(&mut self) -> Result<CallerDownloadSinkStatus, SinkFault> {
        self.polls += 1;
        if self.mode == 3 {
            Err(SinkFault(3))
        } else {
            Ok(CallerDownloadSinkStatus::Ready)
        }
    }
    fn begin_publish(&mut self, length: usize) -> Result<CallerDownloadSinkStatus, SinkFault> {
        assert_eq!(length, self.bytes);
        assert_eq!(self.publish_begins, 0);
        self.publish_begins += 1;
        if self.mode == 4 {
            return Err(SinkFault(4));
        }
        if matches!(self.mode, 1 | 5 | 15 | 16) {
            Ok(CallerDownloadSinkStatus::Pending)
        } else {
            self.published = true;
            Ok(CallerDownloadSinkStatus::Ready)
        }
    }
    fn poll_publish(&mut self) -> Result<CallerDownloadSinkStatus, SinkFault> {
        self.publish_polls += 1;
        if self.mode == 5 {
            Err(SinkFault(5))
        } else {
            self.published = true;
            Ok(CallerDownloadSinkStatus::Ready)
        }
    }
}
struct NoIo;
struct Eof;
impl ByteStream for Eof {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        Ok(ReceiveStatus::EndOfStream)
    }
    fn transmit(&mut self, _: &[u8]) -> Result<TransmitStatus, Self::Error> {
        panic!("Close is already sent")
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        panic!("No implicit shutdown")
    }
}
impl ByteStream for NoIo {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        panic!("No I/O under sink pressure")
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        panic!("No receive")
    }
    fn transmit(&mut self, _: &[u8]) -> Result<TransmitStatus, Self::Error> {
        panic!("No replay")
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        panic!("No implicit close")
    }
}
fn step(
    download: &mut CallerStreamingDownload<'_, '_, '_, '_, '_, Sink>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    expected: BorrowedFileRequest<'_>,
    response: BorrowedFileResponse<'_>,
    wrong_id: bool,
) -> Result<CallerStreamingDownloadPhase, CallerStreamingDownloadError<Infallible, SinkFault>> {
    let id = download.advance::<Infallible>(1).unwrap().unwrap();
    let mut wire = SubscriptionTransmit(Wire {
        chunk: 1,
        ..Wire::default()
    });
    loop {
        let turn = download.poll_next(&mut wire, context()).unwrap();
        assert!(turn.event.is_none());
        if turn.io.transmit == TpktTransmitStatus::Idle {
            break;
        }
    }
    let BorrowedMmsEvent::Data(bytes) = event(server, &mut wire.0) else {
        panic!("request")
    };
    assert_eq!(
        decode_file_request_borrowed(bytes, FileLimits::default()).unwrap(),
        (id, expected)
    );
    let mut output = [0; 256];
    let length = encode_file_response_into(
        id + u32::from(wrong_id),
        response,
        FileLimits::default(),
        &mut output,
    )
    .unwrap();
    server.queue_data::<Infallible>(&output[..length]).unwrap();
    let mut wire = drain(server, 1);
    loop {
        if let Some(event) = download.poll_next(&mut wire, context()).unwrap().event {
            assert!(matches!(event, BorrowedMmsEvent::Data(_)));
            break;
        }
    }
    download.accept_response::<Infallible>(1, MmsResponseLimits::default())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Real fragmented protocol exchanges verify typed sink errors, pressure and remote cleanup in one matrix"
)]
fn streaming_download_owns_chunks_once_and_publishes_only_after_close() {
    for mode in 0..18 {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let mut operations = [MmsOperationSlot::EMPTY; 1];
        let typed = BorrowedMmsClient::new_with_invoke_sequence(
            left,
            &mut operations,
            CallerMmsInvokeSequence::new(7),
        )
        .unwrap();
        let mut item = [];
        let client = CallerIedClient::from_mms(typed, VariableAccessLimits::default(), &mut item);
        let names = [b"config.cid".as_slice()];
        let name = BorrowedFileName::from_slice(&names);
        let sink = Sink {
            mode,
            bytes: 0,
            checksum: 0,
            begins: 0,
            polls: 0,
            publish_begins: 0,
            publish_polls: 0,
            published: false,
        };
        let limits = CallerDownloadLimits {
            max_bytes: 1025,
            max_chunks: if mode == 11 { 2 } else { 300 },
            wire: FileLimits {
                max_read_size: if mode == 11 { 6 } else { 4 },
                ..FileLimits::default()
            },
        };
        let refused = CallerStreamingDownload::new(
            client,
            name,
            sink,
            CallerDownloadLimits {
                max_chunks: 0,
                ..limits
            },
            50,
        )
        .err()
        .unwrap();
        assert_eq!(refused.reason(), &CallerDownloadError::Limit);
        let (client, sink) = refused.into_parts();
        assert_eq!(sink.begins, 0);
        assert_eq!(client.mms().invoke_sequence().unwrap().next_id(), Some(7));
        let mut download = CallerStreamingDownload::new(client, name, sink, limits, 50).unwrap();
        let mut data = [0u8; 1025];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = u8::try_from(index % 251).unwrap();
        }
        let bytes = if mode == 0 {
            &data[..0]
        } else if mode == 1 {
            &data[..]
        } else if mode == 11 {
            &data[..8]
        } else {
            &data[..4]
        };
        step(
            &mut download,
            &mut right,
            BorrowedFileRequest::Open { name, position: 0 },
            BorrowedFileResponse::Open(FileOpenResponse {
                frsm_id: 19,
                attributes: FileAttributes {
                    size: u32::try_from(bytes.len()).unwrap(),
                    last_modified: None,
                },
            }),
            false,
        )
        .unwrap();
        let mut result = Ok(download.phase());
        for (index, chunk) in bytes
            .chunks(4)
            .enumerate()
            .chain((mode == 0).then_some((0, &bytes[..0])))
        {
            let more = mode == 12 || (index + 1) * 4 < bytes.len();
            result = step(
                &mut download,
                &mut right,
                BorrowedFileRequest::Read(19),
                BorrowedFileResponse::Read(FileReadResponse {
                    data: if matches!(mode, 7 | 11) {
                        &chunk[..1]
                    } else if mode == 10 {
                        &data[..5]
                    } else {
                        chunk
                    },
                    more_follows: more,
                }),
                false,
            );
            assert!(download.complete().is_none());
            assert!(!download.sink().published);
            if result.is_err() {
                break;
            }
            if download.phase() == CallerStreamingDownloadPhase::Draining {
                assert!(download.poll_next(&mut NoIo, context()).is_err());
                assert!(download.advance::<Infallible>(1).is_err());
                result = download.poll_sink::<Infallible>(if mode == 6 { 50 } else { 1 });
                if result.is_err() {
                    break;
                }
            }
        }
        if matches!(mode, 9 | 13 | 14 | 17) {
            let id = download.advance::<Infallible>(1).unwrap().unwrap();
            let mut wire = SubscriptionTransmit(Wire {
                chunk: 1,
                ..Wire::default()
            });
            let send_context = if mode == 17 {
                context().with_deadline(2)
            } else {
                context()
            };
            loop {
                let turn = download.poll_next(&mut wire, send_context).unwrap();
                assert!(turn.event.is_none());
                if turn.io.transmit == TpktTransmitStatus::Idle {
                    break;
                }
            }
            let BorrowedMmsEvent::Data(request) = event(&mut right, &mut wire.0) else {
                panic!("Close")
            };
            assert_eq!(
                decode_file_request_borrowed(request, FileLimits::default()).unwrap(),
                (id, BorrowedFileRequest::Close(19))
            );
            if mode == 9 {
                assert_eq!(
                    download.poll_next(&mut Eof, context()).unwrap().io.receive,
                    Some(TpktReceiveStatus::EndOfStream)
                );
            } else {
                let mut output = [0; 64];
                let length = encode_file_response_into(
                    id,
                    BorrowedFileResponse::Closed,
                    FileLimits::default(),
                    &mut output,
                )
                .unwrap();
                right.queue_data::<Infallible>(&output[..length]).unwrap();
                let mut ack = drain(&mut right, 1);
                if mode == 17 {
                    loop {
                        if download
                            .poll_next(&mut ack, context())
                            .unwrap()
                            .event
                            .is_some()
                        {
                            break;
                        }
                    }
                    assert_eq!(
                        download.accept_response::<Infallible>(2, MmsResponseLimits::default()),
                        Err(CallerStreamingDownloadError::Transfer(
                            CallerDownloadError::Deadline
                        ))
                    );
                    assert_eq!(download.recovery().transfer.pending, None);
                    assert_eq!(download.recovery().transfer.handle, Some(19));
                    assert_eq!(download.phase(), CallerStreamingDownloadPhase::Failed);
                    assert_eq!(download.sink().publish_begins, 0);
                    continue;
                }
                let cancellation = openiec61850_platform::CancellationToken::default();
                let (stopped_context, stop) = if mode == 13 {
                    (
                        context().with_deadline(1),
                        openiec61850_platform::OperationStop::DeadlineElapsed,
                    )
                } else {
                    cancellation.cancel();
                    (
                        OperationContext::new(100, &Clock, &cancellation),
                        openiec61850_platform::OperationStop::Cancelled,
                    )
                };
                assert_eq!(
                    download.poll_next(&mut ack, stopped_context),
                    Err(openiec61850_mms::runner::CallerMmsPollError::Stream(
                        openiec61850_osi::TpktStreamError::Stopped(stop),
                    )),
                );
                assert_eq!(ack.offset, 0);
            }
            assert_eq!(download.phase(), CallerStreamingDownloadPhase::Failed);
            assert_eq!(download.recovery().transfer.pending, Some(id));
            assert_eq!(download.recovery().transfer.handle, Some(19));
            assert_eq!(download.sink().publish_begins, 0);
            assert_eq!(download.begin_cleanup(100), Err(CallerDownloadError::State));
            assert!(download.poll_next(&mut NoIo, context()).is_err());
            download.cancel::<Infallible>().unwrap();
            assert_eq!(download.recovery().transfer.pending, None);
            if mode == 9 {
                assert_eq!(download.begin_cleanup(100), Err(CallerDownloadError::State));
            }
            let (_, sink, recovery) = download.into_parts();
            assert!(!sink.published && recovery.transfer.completed_length.is_none());
            continue;
        }
        if result.is_ok() {
            result = step(
                &mut download,
                &mut right,
                BorrowedFileRequest::Close(19),
                BorrowedFileResponse::Closed,
                mode == 8,
            );
            if download.phase() == CallerStreamingDownloadPhase::Publishing {
                assert_eq!(download.recovery().transfer.handle, None);
                assert!(download.complete().is_none());
                assert!(download.recovery().publication_uncertain);
                assert!(download.poll_next(&mut NoIo, context()).is_err());
                result = match mode {
                    15 => download.poll_sink::<Infallible>(50),
                    16 => download.cancel::<Infallible>().map(|()| download.phase()),
                    _ => download.poll_sink::<Infallible>(1),
                };
                if matches!(mode, 15 | 16) {
                    let recovery = download.recovery();
                    assert_eq!(recovery.transfer.pending, None);
                    assert_eq!(recovery.transfer.handle, None);
                    assert_eq!(download.sink().publish_begins, 1);
                    assert_eq!(download.sink().publish_polls, 0);
                    assert!(download.poll_sink::<Infallible>(1).is_err());
                    assert_eq!(download.begin_cleanup(100), Err(CallerDownloadError::State));
                }
            }
        }
        if mode <= 1 {
            assert_eq!(result.unwrap(), CallerStreamingDownloadPhase::Complete);
            assert_eq!(download.complete(), Some(bytes.len()));
            assert_eq!(
                download.sink().checksum,
                bytes.iter().map(|byte| u64::from(*byte)).sum::<u64>()
            );
            assert_eq!(download.sink().begins, bytes.len().div_ceil(4).max(1));
            assert_eq!(download.sink().publish_begins, 1);
            assert!(download.sink().published);
            assert!(!download.recovery().publication_uncertain);
        } else {
            if matches!(mode, 2..=5) {
                assert_eq!(
                    result,
                    Err(CallerStreamingDownloadError::Sink(SinkFault(mode)))
                );
            }
            if matches!(mode, 6 | 15) {
                assert_eq!(
                    result,
                    Err(CallerStreamingDownloadError::Transfer(
                        CallerDownloadError::Deadline
                    ))
                );
            }
            if matches!(mode, 7 | 12) {
                assert_eq!(
                    result,
                    Err(CallerStreamingDownloadError::Transfer(
                        CallerDownloadError::SizeMismatch
                    ))
                );
                assert_eq!(download.sink().begins, 0);
            }
            if mode == 11 {
                assert_eq!(
                    result,
                    Err(CallerStreamingDownloadError::Transfer(
                        CallerDownloadError::Limit
                    ))
                );
                assert_eq!(download.sink().begins, 0);
            }
            assert_eq!(download.phase(), CallerStreamingDownloadPhase::Failed);
            assert!(download.complete().is_none());
            assert!(download.poll_next(&mut NoIo, context()).is_err());
            assert_eq!(
                download.recovery().publication_uncertain,
                matches!(mode, 4 | 5 | 15 | 16)
            );
            download.cancel::<Infallible>().unwrap();
            if download.recovery().transfer.handle.is_some() {
                download.begin_cleanup(100).unwrap();
                assert_eq!(
                    step(
                        &mut download,
                        &mut right,
                        BorrowedFileRequest::Close(19),
                        BorrowedFileResponse::Closed,
                        false
                    )
                    .unwrap(),
                    CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Aborted)
                );
                download.cancel::<Infallible>().unwrap();
                assert_eq!(
                    download.phase(),
                    CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Aborted)
                );
                assert_eq!(
                    download.poll_next(&mut Eof, context()).unwrap().io.receive,
                    Some(TpktReceiveStatus::EndOfStream)
                );
                assert_eq!(
                    download.phase(),
                    CallerStreamingDownloadPhase::Transfer(CallerDownloadPhase::Aborted)
                );
            }
            assert!(download.complete().is_none());
            assert!(!download.sink().published);
        }
        let (client, mut sink, recovery) = download.into_parts();
        assert_eq!(sink.published, mode <= 1);
        assert_eq!(
            recovery.transfer.completed_length,
            if mode <= 1 { Some(bytes.len()) } else { None }
        );
        if mode <= 1 {
            let borrowed =
                CallerStreamingDownload::new(client, name, &mut sink, limits, 50).unwrap();
            assert_eq!(borrowed.sink().begins, bytes.len().div_ceil(4).max(1));
            let (_, _, state) = borrowed.into_parts();
            assert!(!state.sink_started && !state.publication_uncertain);
        }
    }
}
