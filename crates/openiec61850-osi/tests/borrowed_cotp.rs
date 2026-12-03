//! Project-authored polling scenarios; independent peer/device acceptance remains open.
use core::convert::Infallible;
use openiec61850_osi::*;
use openiec61850_platform::{
    ByteStream, MonotonicClock, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus,
    TransmitStatus,
};

struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}
fn context() -> OperationContext<'static> {
    OperationContext::new(100, &Clock, &NeverCancel)
}
fn limits() -> TpktStreamLimits {
    TpktStreamLimits {
        maximum_packet_len: 512,
        maximum_pending_transmit: 1024,
    }
}
struct Storage {
    rx: [u8; 512],
    tx: [u8; 1024],
    tsdu: [u8; 512],
}
impl Storage {
    fn new() -> Self {
        Self {
            rx: [0xa5; 512],
            tx: [0xa5; 1024],
            tsdu: [0xa5; 512],
        }
    }
    fn buffers(&mut self) -> CotpBuffers<'_> {
        CotpBuffers {
            receive_frame: &mut self.rx,
            transmit_frame: &mut self.tx,
            receive_tsdu: &mut self.tsdu,
        }
    }
}
struct Wire {
    bytes: [u8; 4096],
    length: usize,
    offset: usize,
    chunk: usize,
}
impl Wire {
    fn new(chunk: usize) -> Self {
        Self {
            bytes: [0; 4096],
            length: 0,
            offset: 0,
            chunk,
        }
    }
    fn append(&mut self, data: &[u8]) {
        self.bytes[self.length..self.length + data.len()].copy_from_slice(data);
        self.length += data.len();
    }
    fn data(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}
impl ByteStream for Wire {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        let n = output.len().min(self.chunk).min(self.length - self.offset);
        if n == 0 {
            return Ok(ReceiveStatus::WouldBlock);
        }
        output[..n].copy_from_slice(&self.bytes[self.offset..self.offset + n]);
        self.offset += n;
        Ok(ReceiveStatus::Data(n))
    }
    fn transmit(&mut self, data: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let n = data.len().min(self.chunk);
        if n == 0 {
            return Ok(TransmitStatus::WouldBlock);
        }
        self.append(&data[..n]);
        Ok(TransmitStatus::Data(n))
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}
fn drain(runner: &mut BorrowedCotpRunner<'_>, chunk: usize) -> Wire {
    let mut wire = Wire::new(chunk);
    while runner.framing_mut().pending_transmit_len() > 0 {
        assert_eq!(
            runner
                .framing_mut()
                .pump_transmit(&mut wire, context())
                .unwrap(),
            TpktTransmitStatus::Progress
        );
    }
    wire
}
fn packet<'r>(
    runner: &'r mut BorrowedCotpRunner<'_>,
    wire: &mut Wire,
) -> Result<Option<BorrowedCotpEvent<'r>>, CotpRunnerError<Infallible>> {
    while runner
        .framing_mut()
        .peek_payload::<Infallible>()
        .unwrap()
        .is_none()
    {
        assert_eq!(
            runner.framing_mut().pump_receive(wire, context()).unwrap(),
            TpktReceiveStatus::Progress
        );
    }
    runner.process_next()
}
fn negotiate(client: &mut BorrowedCotpRunner<'_>, server: &mut BorrowedCotpRunner<'_>) {
    client
        .begin::<Infallible>(Some(&[1, 0]), Some(&[1, 2]), Some(7))
        .unwrap();
    assert!(
        matches!(packet(server, &mut drain(client, 2)).unwrap(), Some(BorrowedCotpEvent::Established(connection)) if connection.maximum_tpdu_size == 128)
    );
    assert!(
        matches!(packet(client, &mut drain(server, 3)).unwrap(), Some(BorrowedCotpEvent::Established(connection)) if connection.maximum_tpdu_size == 128)
    );
}
#[test]
fn caller_runner_negotiates_segments_and_borrows_reassembly_storage() {
    let mut a = Storage::new();
    let mut b = Storage::new();
    let data_pointer = b.tsdu.as_ptr();
    let mut client =
        BorrowedCotpRunner::initiator::<Infallible>(1, limits(), 512, a.buffers()).unwrap();
    let mut server =
        BorrowedCotpRunner::responder::<Infallible>(2, limits(), 512, b.buffers()).unwrap();
    negotiate(&mut client, &mut server);
    let mut payload = [0; 300];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = u8::try_from(index % 251).unwrap();
    }
    client
        .queue_tsdus::<Infallible>(&[&payload, &[], &[7, 8]])
        .unwrap();
    assert_eq!(client.framing_mut().pending_transmit_len(), 337);
    let mut data = drain(&mut client, 2);
    let mut frames = data.data();
    let mut lengths = Vec::new();
    let mut ends = Vec::new();
    while !frames.is_empty() {
        let (tpdu, rest) = decode_data_packet(frames).unwrap();
        lengths.push(tpdu.user_data.len());
        ends.push(tpdu.end_of_tsd);
        frames = rest;
    }
    assert_eq!(lengths, [125, 125, 50, 0, 2]);
    assert_eq!(ends, [false, false, true, true, true]);
    assert_eq!(packet(&mut server, &mut data).unwrap(), None);
    assert_eq!(packet(&mut server, &mut data).unwrap(), None);
    let Some(BorrowedCotpEvent::Data(value)) = packet(&mut server, &mut data).unwrap() else {
        panic!("TSDU expected");
    };
    assert_eq!(value, &payload);
    assert_eq!(value.as_ptr(), data_pointer);
    assert_eq!(
        packet(&mut server, &mut data).unwrap(),
        Some(BorrowedCotpEvent::Data(&[]))
    );
    assert_eq!(
        packet(&mut server, &mut data).unwrap(),
        Some(BorrowedCotpEvent::Data(&[7, 8]))
    );
    let buffers = server.into_buffers();
    let mut reused =
        BorrowedCotpRunner::responder::<Infallible>(3, limits(), 512, buffers).unwrap();
    assert_eq!(reused.phase(), CotpPhase::Idle);
    assert_eq!(reused.process_next::<Infallible>().unwrap(), None);
    assert_eq!(reused.framing_mut().pending_transmit_len(), 0);
}
#[test]
fn queue_failure_preserves_pending_batch_and_reuses_partial_send_prefix() {
    let mut a = Storage::new();
    let mut b = Storage::new();
    let mut client =
        BorrowedCotpRunner::initiator::<Infallible>(1, limits(), 512, a.buffers()).unwrap();
    let mut server =
        BorrowedCotpRunner::responder::<Infallible>(2, limits(), 512, b.buffers()).unwrap();
    negotiate(&mut client, &mut server);
    let payload = [0x5a; 300];
    client.queue_tsdu::<Infallible>(&payload).unwrap();
    let mut data = Wire::new(5);
    client
        .framing_mut()
        .pump_transmit(&mut data, context())
        .unwrap();
    assert_eq!(client.framing_mut().pending_transmit_len(), 316);
    assert!(matches!(
        client.queue_tsdus::<Infallible>(&[&payload, &payload, &payload]),
        Err(CotpRunnerError::Stream(
            TpktStreamError::TransmitQueueFull { .. }
        ))
    ));
    assert_eq!(client.framing_mut().pending_transmit_len(), 316);
    let too_large = [1; 513];
    assert!(matches!(
        client.queue_tsdus::<Infallible>(&[&[7], &too_large]),
        Err(CotpRunnerError::TsduTooLarge {
            actual: 513,
            maximum: 512
        })
    ));
    assert_eq!(client.framing_mut().pending_transmit_len(), 316);
    client
        .queue_tsdus::<Infallible>(&[&payload, &payload])
        .unwrap();
    assert_eq!(client.framing_mut().pending_transmit_len(), 958);
    data.chunk = usize::MAX;
    while client.framing_mut().pending_transmit_len() > 0 {
        client
            .framing_mut()
            .pump_transmit(&mut data, context())
            .unwrap();
    }
    for _ in 0..3 {
        assert_eq!(packet(&mut server, &mut data).unwrap(), None);
        assert_eq!(packet(&mut server, &mut data).unwrap(), None);
        assert_eq!(
            packet(&mut server, &mut data).unwrap(),
            Some(BorrowedCotpEvent::Data(&payload))
        );
    }
    assert_eq!(data.offset, data.length);
}
fn feed_data(
    runner: &mut BorrowedCotpRunner<'_>,
    end: bool,
    bytes: &[u8],
) -> Result<Option<Vec<u8>>, CotpRunnerError<Infallible>> {
    let mut output = [0; 520];
    let n = encode_data_packet_into(end, bytes, &mut output).unwrap();
    let mut wire = Wire::new(3);
    wire.append(&output[..n]);
    Ok(packet(runner, &mut wire)?.map(|event| match event {
        BorrowedCotpEvent::Data(data) => data.to_vec(),
        BorrowedCotpEvent::Established(_) => panic!("unexpected negotiation"),
    }))
}
#[test]
fn reassembly_failures_keep_prefix_and_offending_frame_unconsumed() {
    let mut a = Storage::new();
    let mut b = Storage::new();
    let mut client =
        BorrowedCotpRunner::initiator::<Infallible>(1, limits(), 512, a.buffers()).unwrap();
    let mut server =
        BorrowedCotpRunner::responder::<Infallible>(2, limits(), 4, b.buffers()).unwrap();
    negotiate(&mut client, &mut server);
    assert_eq!(feed_data(&mut server, false, &[1, 2, 3]).unwrap(), None);
    assert_eq!(
        feed_data(&mut server, true, &[0; 126]),
        Err(CotpRunnerError::TpduTooLarge {
            actual: 129,
            maximum: 128
        })
    );
    assert_eq!(
        server
            .framing_mut()
            .peek_payload::<Infallible>()
            .unwrap()
            .unwrap()
            .len(),
        129
    );
    assert!(
        server
            .framing_mut()
            .consume_payload::<Infallible>()
            .unwrap()
    );
    assert_eq!(
        feed_data(&mut server, false, &[]),
        Err(CotpRunnerError::EmptyNonFinalData)
    );
    assert_eq!(
        server.framing_mut().peek_payload::<Infallible>().unwrap(),
        Some(&[2, 0xf0, 0][..])
    );
    assert!(
        server
            .framing_mut()
            .consume_payload::<Infallible>()
            .unwrap()
    );
    assert_eq!(
        feed_data(&mut server, true, &[4, 5]),
        Err(CotpRunnerError::TsduTooLarge {
            actual: 5,
            maximum: 4
        })
    );
    assert_eq!(
        server.framing_mut().peek_payload::<Infallible>().unwrap(),
        Some(&[2, 0xf0, 0x80, 4, 5][..])
    );
    assert!(
        server
            .framing_mut()
            .consume_payload::<Infallible>()
            .unwrap()
    );
    assert_eq!(
        feed_data(&mut server, true, &[6]).unwrap(),
        Some(vec![1, 2, 3, 6])
    );
    assert_eq!(feed_data(&mut server, true, &[]).unwrap(), Some(vec![]));
}
#[test]
fn begin_and_responder_admission_failures_do_not_commit_handshake() {
    let mut a = Storage::new();
    let mut b = Storage::new();
    let mut client =
        BorrowedCotpRunner::initiator::<Infallible>(1, limits(), 512, a.buffers()).unwrap();
    let mut server =
        BorrowedCotpRunner::responder::<Infallible>(2, limits(), 512, b.buffers()).unwrap();
    for _ in 0..2 {
        client
            .framing_mut()
            .queue_payload::<Infallible>(&[0; 508])
            .unwrap();
    }
    assert!(matches!(
        client.begin::<Infallible>(None, None, Some(7)),
        Err(CotpRunnerError::Stream(
            TpktStreamError::TransmitQueueFull { .. }
        ))
    ));
    assert_eq!(client.phase(), CotpPhase::Idle);
    assert_eq!(client.established(), None);
    let _discarded = drain(&mut client, usize::MAX);
    client.begin::<Infallible>(None, None, Some(7)).unwrap();
    for _ in 0..2 {
        server
            .framing_mut()
            .queue_payload::<Infallible>(&[0; 508])
            .unwrap();
    }
    let mut request = drain(&mut client, 2);
    assert!(matches!(
        packet(&mut server, &mut request),
        Err(CotpRunnerError::Stream(
            TpktStreamError::TransmitQueueFull { .. }
        ))
    ));
    assert_eq!(server.phase(), CotpPhase::Idle);
    assert_eq!(server.established(), None);
    assert!(
        server
            .framing_mut()
            .peek_payload::<Infallible>()
            .unwrap()
            .is_some()
    );
    let _discarded = drain(&mut server, usize::MAX);
    assert!(matches!(
        server.process_next::<Infallible>().unwrap(),
        Some(BorrowedCotpEvent::Established(_))
    ));
    assert_eq!(server.framing_mut().pending_transmit_len(), 14);
    assert_eq!(server.process_next::<Infallible>().unwrap(), None);
    assert_eq!(server.framing_mut().pending_transmit_len(), 14);
    assert!(matches!(
        packet(&mut client, &mut drain(&mut server, 3)).unwrap(),
        Some(BorrowedCotpEvent::Established(_))
    ));
}
#[test]
fn caller_tsdu_storage_validation_is_non_destructive() {
    let mut storage = Storage::new();
    let summary = format!("{:?}", storage.buffers());
    assert!(summary.contains("receive_frame_octets: 512"));
    assert!(!summary.contains('['));
    assert!(!summary.contains("165"));
    assert!(matches!(
        BorrowedCotpRunner::responder::<Infallible>(2, limits(), 513, storage.buffers()),
        Err(CotpRunnerError::TsduStorageTooSmall {
            available: 512,
            required: 513
        })
    ));
    assert_eq!(storage.rx, [0xa5; 512]);
    assert_eq!(storage.tx, [0xa5; 1024]);
    assert_eq!(storage.tsdu, [0xa5; 512]);
    assert!(matches!(
        BorrowedCotpRunner::initiator::<Infallible>(1, limits(), 0, storage.buffers()),
        Err(CotpRunnerError::ZeroMaximumTsdu)
    ));
    let mut invalid = storage.buffers();
    invalid.receive_frame = &mut invalid.receive_frame[..511];
    assert!(matches!(
        BorrowedCotpRunner::initiator::<Infallible>(1, limits(), 512, invalid),
        Err(CotpRunnerError::FramingLimits(
            TpktStreamLimitError::StorageTooSmall { .. }
        ))
    ));
    assert_eq!(storage.rx, [0xa5; 512]);
    assert_eq!(storage.tx, [0xa5; 1024]);
    assert_eq!(storage.tsdu, [0xa5; 512]);
}

#[test]
fn caller_extended_offers_are_explicit_and_bounded_by_local_framing() {
    let mut storage = Storage::new();
    let mut server =
        BorrowedCotpRunner::responder::<Infallible>(2, limits(), 512, storage.buffers()).unwrap();
    // Original strict request, with an intentionally nonstandard 8192-byte offer.
    let request = [3, 0, 0, 14, 9, 0xe0, 0, 0, 0, 1, 0, 0xc0, 1, 13];
    let mut wire = Wire::new(2);
    wire.append(&request);
    assert!(matches!(
        packet(&mut server, &mut wire),
        Err(CotpRunnerError::Handshake(
            HandshakeError::InvalidTpduSizeParameter
        ))
    ));
    assert_eq!(server.phase(), CotpPhase::Idle);
    server
        .set_extended_peer_size_offers::<Infallible>(true)
        .unwrap();
    assert!(
        matches!(server.process_next::<Infallible>().unwrap(), Some(BorrowedCotpEvent::Established(connection)) if connection.maximum_tpdu_size == 256)
    );
    let confirm = drain(&mut server, 3);
    let (confirm, _) = decode_connection_packet(confirm.data()).unwrap();
    assert_eq!(confirm.parameter(0xc0).unwrap(), Some(&[8][..]));
    assert!(
        server
            .set_extended_peer_size_offers::<Infallible>(false)
            .is_err()
    );
}

#[test]
fn local_drain_distinguishes_incomplete_tsdu_and_delivered_view() {
    let (mut first, mut second) = (Storage::new(), Storage::new());
    let mut client =
        BorrowedCotpRunner::initiator::<Infallible>(1, limits(), 512, first.buffers()).unwrap();
    let mut server =
        BorrowedCotpRunner::responder::<Infallible>(2, limits(), 512, second.buffers()).unwrap();
    assert!(!server.is_locally_drained());
    negotiate(&mut client, &mut server);
    assert!(server.is_locally_drained());
    client.queue_tsdu::<Infallible>(&[7; 200]).unwrap();
    let mut wire = drain(&mut client, 2);
    assert!(packet(&mut server, &mut wire).unwrap().is_none());
    assert_eq!(server.framing_mut().pending_receive_len(), 0);
    assert!(!server.is_locally_drained());
    assert!(
        matches!(packet(&mut server,&mut wire).unwrap(),Some(BorrowedCotpEvent::Data(data)) if data==[7;200])
    );
    assert!(server.is_locally_drained());
    client
        .framing_mut()
        .queue_payload::<Infallible>(&[2, 0xf0, 0])
        .unwrap();
    let mut malformed = drain(&mut client, 1);
    assert!(matches!(
        packet(&mut server, &mut malformed),
        Err(CotpRunnerError::EmptyNonFinalData)
    ));
    assert!(!server.is_locally_drained());
}
