//! Complete caller-storage Session/COTP exchange with original project-authored inputs.
use core::convert::Infallible;
use openiec61850_osi::*;
use openiec61850_platform::{
    ByteStream, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus, TransmitStatus,
};

struct Clock;
impl openiec61850_platform::MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}
fn context() -> OperationContext<'static> {
    static CLOCK: Clock = Clock;
    static CANCEL: NeverCancel = NeverCancel;
    OperationContext::new(100, &CLOCK, &CANCEL)
}
#[derive(Default)]
struct Wire {
    bytes: Vec<u8>,
    offset: usize,
    chunk: usize,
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
        let len = output
            .len()
            .min(self.chunk)
            .min(self.bytes.len() - self.offset);
        if len == 0 {
            return Ok(ReceiveStatus::WouldBlock);
        }
        output[..len].copy_from_slice(&self.bytes[self.offset..self.offset + len]);
        self.offset += len;
        Ok(ReceiveStatus::Data(len))
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let len = input.len().min(self.chunk);
        self.bytes.extend_from_slice(&input[..len]);
        Ok(TransmitStatus::Data(len))
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}
struct Storage {
    rx: [u8; 512],
    tx: [u8; 4096],
    tsdu: [u8; 512],
    ssdu: [u8; 1024],
    connection: [u8; 512],
    scratch: [u8; 512],
}
impl Storage {
    fn new() -> Self {
        Self {
            rx: [0xa5; 512],
            tx: [0xa5; 4096],
            tsdu: [0xa5; 512],
            ssdu: [0xa5; 1024],
            connection: [0xa5; 512],
            scratch: [0xa5; 512],
        }
    }
    fn buffers(&mut self) -> SessionBuffers<'_> {
        SessionBuffers {
            cotp: CotpBuffers {
                receive_frame: &mut self.rx,
                transmit_frame: &mut self.tx,
                receive_tsdu: &mut self.tsdu,
            },
            receive_ssdu: &mut self.ssdu,
            connection: &mut self.connection,
            transmit_session: &mut self.scratch,
        }
    }
    fn unchanged(&self) -> bool {
        [
            &self.rx[..],
            &self.tx,
            &self.tsdu,
            &self.ssdu,
            &self.connection,
            &self.scratch,
        ]
        .into_iter()
        .all(|buffer| buffer.iter().all(|value| *value == 0xa5))
    }
}
fn limits() -> TpktStreamLimits {
    TpktStreamLimits {
        maximum_packet_len: 512,
        maximum_pending_transmit: 4096,
    }
}
fn config(mms: bool) -> SessionRunnerConfig {
    SessionRunnerConfig {
        maximum_ssdu_len: 1024,
        maximum_segment_payload: if mms { 256 } else { 124 },
        give_tokens_prefix: mms,
        ..Default::default()
    }
}
fn options() -> SessionConnectionOptions<'static> {
    SessionConnectionOptions {
        version: 3,
        session_requirements: Some(2),
        calling_selector: Some(&[1, 2]),
        called_selector: Some(&[3, 4]),
        user_data: Some(&[0x31, 0]),
        ..Default::default()
    }
}
fn drain(sender: &mut BorrowedSessionRunner<'_>, chunk: usize) -> Wire {
    let mut wire = Wire {
        chunk,
        ..Default::default()
    };
    while sender.cotp_mut().framing_mut().pending_transmit_len() > 0 {
        sender
            .cotp_mut()
            .framing_mut()
            .pump_transmit(&mut wire, context())
            .unwrap();
    }
    wire
}
fn event<'a>(
    receiver: &'a mut BorrowedSessionRunner<'_>,
    wire: &mut Wire,
) -> BorrowedSessionEvent<'a> {
    // Pump all available bytes through bounded frame storage without taking an
    // event borrow until the final call; intermediate fragment calls return None.
    loop {
        receiver
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap();
        let ready = wire.offset == wire.bytes.len();
        if ready {
            break;
        }
        // The receive buffer holds only one packet, so process buffered fragments.
        // All test wires except handshake end with exactly one final event.
        if let Some(next) = receiver.process_next::<Infallible>().unwrap() {
            // Returning directly here triggers the loop borrow limitation. These
            // paths are only transport handshakes and are pumped as one frame below.
            panic!("event before final bytes: {next:?}");
        }
    }
    receiver
        .process_next::<Infallible>()
        .unwrap()
        .expect("complete event")
}
fn establish(client: &mut BorrowedSessionRunner<'_>, server: &mut BorrowedSessionRunner<'_>) {
    client
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    let mut wire = drain(client, 2);
    assert!(matches!(
        event(server, &mut wire),
        BorrowedSessionEvent::TransportEstablished(_)
    ));
    let mut wire = drain(server, 3);
    assert!(matches!(
        event(client, &mut wire),
        BorrowedSessionEvent::TransportEstablished(_)
    ));
    let mut wire = drain(client, 5);
    assert_eq!(
        event(server, &mut wire),
        BorrowedSessionEvent::ConnectReceived {
            user_data: Some(&[0x31, 0])
        }
    );
    let server_session = server
        .accept_connect::<Infallible>(Some(&[3, 4]), Some(&[0x61, 0]))
        .unwrap();
    let mut wire = drain(server, 7);
    assert_eq!(
        event(client, &mut wire),
        BorrowedSessionEvent::Established {
            session: server_session,
            user_data: Some(&[0x61, 0])
        }
    );
}

#[test]
fn caller_runner_negotiates_segments_and_reuses_original_storage() {
    for mms in [false, true] {
        let mut client_store = Storage::new();
        let mut server_store = Storage::new();
        let original_ptr = server_store.ssdu.as_ptr();
        let mut client = BorrowedSessionRunner::initiator::<Infallible>(
            1,
            limits(),
            512,
            config(mms),
            options(),
            client_store.buffers(),
        )
        .unwrap();
        let mut server = BorrowedSessionRunner::responder::<Infallible>(
            2,
            limits(),
            512,
            config(mms),
            server_store.buffers(),
        )
        .unwrap();
        establish(&mut client, &mut server);
        for size in [0, 1, 123, 124, 125, 248, 250] {
            let input = vec![0x82; size];
            client.queue_ssdu::<Infallible>(&input).unwrap();
            let mut wire = drain(&mut client, 3);
            let BorrowedSessionEvent::Data(data) = event(&mut server, &mut wire) else {
                panic!("data event")
            };
            assert_eq!(data, input);
            assert_eq!(data.as_ptr(), original_ptr);
        }
        assert!(client.queue_ssdu::<Infallible>(&[0; 1025]).is_err());
        let buffers = server.into_buffers();
        assert_eq!(buffers.receive_ssdu.as_ptr(), original_ptr);
        let next =
            BorrowedSessionRunner::responder::<Infallible>(2, limits(), 512, config(mms), buffers)
                .unwrap();
        assert_eq!(next.phase(), SessionPhase::Transport);
        assert!(!next.uses_mms_session_profile() || mms);
    }
}

#[test]
fn constructor_failure_preserves_all_caller_bytes() {
    let mut storage = Storage::new();
    let invalid = SessionRunnerConfig {
        maximum_ssdu_len: 0,
        ..config(false)
    };
    assert!(matches!(
        BorrowedSessionRunner::responder::<Infallible>(
            1,
            limits(),
            512,
            invalid,
            storage.buffers()
        ),
        Err(SessionRunnerError::InvalidDataLimit)
    ));
    assert!(storage.unchanged());
    assert!(
        BorrowedSessionRunner::responder::<Infallible>(
            0,
            limits(),
            512,
            config(false),
            storage.buffers()
        )
        .is_err()
    );
    assert!(storage.unchanged());
    let invalid = SessionConnectionOptions {
        version: 0,
        ..options()
    };
    assert!(
        BorrowedSessionRunner::initiator::<Infallible>(
            1,
            limits(),
            512,
            config(false),
            invalid,
            storage.buffers()
        )
        .is_err()
    );
    assert!(storage.unchanged());
    let oversized = [0; 512];
    let connect = SessionConnectionOptions {
        user_data: Some(&oversized),
        ..options()
    };
    assert!(matches!(
        BorrowedSessionRunner::initiator::<Infallible>(
            1,
            limits(),
            512,
            config(false),
            connect,
            storage.buffers()
        ),
        Err(SessionRunnerError::Cotp(
            CotpRunnerError::TsduTooLarge { .. }
        ))
    ));
    assert!(storage.unchanged());
    let buffers = storage.buffers();
    let small = SessionBuffers {
        transmit_session: &mut buffers.transmit_session[..511],
        ..buffers
    };
    assert!(matches!(
        BorrowedSessionRunner::responder::<Infallible>(1, limits(), 512, config(false), small),
        Err(SessionRunnerError::StorageTooSmall { .. })
    ));
    assert!(storage.unchanged());
    let debug = format!("{:?}", storage.buffers());
    assert!(!debug.contains("[165"));
}

#[test]
fn caller_release_refusal_resume_disconnect_and_abort_preserve_lifecycle() {
    let mut client_store = Storage::new();
    let mut server_store = Storage::new();
    let mut client = BorrowedSessionRunner::initiator::<Infallible>(
        1,
        limits(),
        512,
        config(true),
        options(),
        client_store.buffers(),
    )
    .unwrap();
    let mut server = BorrowedSessionRunner::responder::<Infallible>(
        2,
        limits(),
        512,
        config(true),
        server_store.buffers(),
    )
    .unwrap();
    establish(&mut client, &mut server);
    assert!(
        server
            .queue_release::<Infallible>(SessionReleaseKind::Disconnect, b"early")
            .is_err()
    );
    client
        .queue_release::<Infallible>(SessionReleaseKind::Finish, &[0x62; 256])
        .unwrap();
    let mut wire = drain(&mut client, 1);
    assert_eq!(
        event(&mut server, &mut wire),
        BorrowedSessionEvent::Release {
            kind: SessionReleaseKind::Finish,
            data: &[0x62; 256]
        }
    );
    assert!(client.queue_ssdu::<Infallible>(b"blocked").is_err());
    assert!(server.queue_ssdu::<Infallible>(b"blocked").is_err());
    server
        .queue_release::<Infallible>(SessionReleaseKind::NotFinished, &[0x63, 0])
        .unwrap();
    let mut wire = drain(&mut server, 2);
    assert_eq!(
        event(&mut client, &mut wire),
        BorrowedSessionEvent::Release {
            kind: SessionReleaseKind::NotFinished,
            data: &[0x63, 0]
        }
    );
    client.queue_ssdu::<Infallible>(b"resumed").unwrap();
    let mut wire = drain(&mut client, 3);
    assert_eq!(
        event(&mut server, &mut wire),
        BorrowedSessionEvent::Data(b"resumed")
    );
    client
        .queue_release::<Infallible>(SessionReleaseKind::Finish, &[])
        .unwrap();
    let mut wire = drain(&mut client, 5);
    assert!(matches!(
        event(&mut server, &mut wire),
        BorrowedSessionEvent::Release {
            kind: SessionReleaseKind::Finish,
            ..
        }
    ));
    server
        .queue_release::<Infallible>(SessionReleaseKind::Disconnect, &[0x63, 0])
        .unwrap();
    let mut wire = drain(&mut server, 7);
    assert!(matches!(
        event(&mut client, &mut wire),
        BorrowedSessionEvent::Release {
            kind: SessionReleaseKind::Disconnect,
            ..
        }
    ));
    assert!(client.queue_ssdu::<Infallible>(b"closed").is_err());
    client.queue_abort::<Infallible>(&[0xa0, 0]).unwrap();
    let mut wire = drain(&mut client, 2);
    assert_eq!(
        event(&mut server, &mut wire),
        BorrowedSessionEvent::Aborted(&[0xa0, 0])
    );
    assert_eq!(client.phase(), SessionPhase::Aborted);
    assert_eq!(server.phase(), SessionPhase::Aborted);
    assert!(server.queue_abort::<Infallible>(&[]).is_err());
}

fn fill_transmit(runner: &mut BorrowedSessionRunner<'_>) {
    for _ in 0..8 {
        runner
            .cotp_mut()
            .framing_mut()
            .queue_payload::<Infallible>(&[0xaa; 508])
            .unwrap();
    }
    assert_eq!(runner.cotp_mut().framing_mut().pending_transmit_len(), 4096);
}
fn pump_until_input_end(runner: &mut BorrowedSessionRunner<'_>, wire: &mut Wire) {
    while wire.offset < wire.bytes.len() {
        runner
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap();
        if wire.offset < wire.bytes.len() {
            assert!(runner.process_next::<Infallible>().unwrap().is_none());
        }
    }
}
#[test]
fn transport_and_accept_backpressure_retry_without_replaying_input() {
    let mut client_store = Storage::new();
    let mut server_store = Storage::new();
    let mut client = BorrowedSessionRunner::initiator::<Infallible>(
        1,
        limits(),
        512,
        config(false),
        options(),
        client_store.buffers(),
    )
    .unwrap();
    let mut server = BorrowedSessionRunner::responder::<Infallible>(
        2,
        limits(),
        512,
        config(false),
        server_store.buffers(),
    )
    .unwrap();
    client.begin::<Infallible>(None, None, Some(7)).unwrap();
    let mut cr = drain(&mut client, 2);
    assert!(matches!(
        event(&mut server, &mut cr),
        BorrowedSessionEvent::TransportEstablished(_)
    ));
    fill_transmit(&mut client);
    let mut cc = drain(&mut server, 3);
    pump_until_input_end(&mut client, &mut cc);
    for _ in 0..2 {
        assert!(matches!(
            client.process_next::<Infallible>(),
            Err(SessionRunnerError::Cotp(CotpRunnerError::Stream(
                TpktStreamError::TransmitQueueFull { .. }
            )))
        ));
        assert_eq!(client.phase(), SessionPhase::Idle);
        assert_eq!(client.cotp_mut().framing_mut().pending_transmit_len(), 4096);
    }
    let filler = drain(&mut client, 11);
    assert_eq!(filler.bytes.len(), 4096);
    assert!(matches!(
        client.process_next::<Infallible>().unwrap(),
        Some(BorrowedSessionEvent::TransportEstablished(_))
    ));
    assert_eq!(client.phase(), SessionPhase::AwaitingAccept);
    let mut cn = drain(&mut client, 5);
    assert!(matches!(
        event(&mut server, &mut cn),
        BorrowedSessionEvent::ConnectReceived { .. }
    ));
    fill_transmit(&mut server);
    for _ in 0..2 {
        assert!(
            server
                .accept_connect::<Infallible>(None, Some(&[0x61, 0]))
                .is_err()
        );
        assert_eq!(server.phase(), SessionPhase::AwaitingResponse);
        assert_eq!(server.cotp_mut().framing_mut().pending_transmit_len(), 4096);
    }
    drain(&mut server, 11);
    let selected = server
        .accept_connect::<Infallible>(None, Some(&[0x61, 0]))
        .unwrap();
    let mut ac = drain(&mut server, 7);
    assert_eq!(
        event(&mut client, &mut ac),
        BorrowedSessionEvent::Established {
            session: selected,
            user_data: Some(&[0x61, 0])
        }
    );
}

#[test]
fn nested_segment_batch_rejection_preserves_pending_bytes_and_lifecycle() {
    let mut client_store = Storage::new();
    let mut server_store = Storage::new();
    let mut client = BorrowedSessionRunner::initiator::<Infallible>(
        1,
        limits(),
        512,
        config(true),
        options(),
        client_store.buffers(),
    )
    .unwrap();
    let mut server = BorrowedSessionRunner::responder::<Infallible>(
        2,
        limits(),
        512,
        config(true),
        server_store.buffers(),
    )
    .unwrap();
    establish(&mut client, &mut server);
    fill_transmit(&mut client);
    let mut sent = Wire {
        chunk: 11,
        ..Default::default()
    };
    client
        .cotp_mut()
        .framing_mut()
        .pump_transmit(&mut sent, context())
        .unwrap();
    let remaining = client.cotp_mut().framing_mut().pending_transmit_len();
    assert_eq!(remaining, 4085);
    assert!(client.queue_ssdu::<Infallible>(&[0; 250]).is_err());
    assert!(
        client
            .queue_release::<Infallible>(SessionReleaseKind::Finish, b"release")
            .is_err()
    );
    assert!(client.queue_abort::<Infallible>(b"abort").is_err());
    assert_eq!(client.phase(), SessionPhase::Established);
    assert_eq!(
        client.cotp_mut().framing_mut().pending_transmit_len(),
        remaining
    );
    let mut tail = drain(&mut client, 13);
    sent.bytes.append(&mut tail.bytes);
    let packet: Vec<u8> = [3, 0, 2, 0]
        .into_iter()
        .chain(core::iter::repeat_n(0xaa, 508))
        .collect();
    assert_eq!(sent.bytes, packet.repeat(8));
    client.queue_ssdu::<Infallible>(b"retry").unwrap();
    let mut wire = drain(&mut client, 3);
    assert_eq!(
        event(&mut server, &mut wire),
        BorrowedSessionEvent::Data(b"retry")
    );
    // Explicit Session segmentation also preflights the whole nested batch.
    let buffers = client.into_buffers();
    let mut fresh = BorrowedSessionRunner::initiator::<Infallible>(
        1,
        limits(),
        512,
        config(false),
        options(),
        buffers,
    )
    .unwrap();
    let buffers = server.into_buffers();
    let mut fresh_server =
        BorrowedSessionRunner::responder::<Infallible>(2, limits(), 512, config(false), buffers)
            .unwrap();
    establish(&mut fresh, &mut fresh_server);
    fill_transmit(&mut fresh);
    assert!(fresh.queue_ssdu::<Infallible>(&[0; 1000]).is_err());
    assert_eq!(fresh.cotp_mut().framing_mut().pending_transmit_len(), 4096);
    drain(&mut fresh, 3);
    fresh.queue_ssdu::<Infallible>(&[0x91; 1000]).unwrap();
    let mut wire = drain(&mut fresh, 3);
    assert_eq!(
        event(&mut fresh_server, &mut wire),
        BorrowedSessionEvent::Data(&[0x91; 1000])
    );
}

#[test]
fn malformed_pending_input_is_retained_until_explicit_discard_without_losing_ssdu_prefix() {
    let mut client_store = Storage::new();
    let mut server_store = Storage::new();
    let mut client = BorrowedSessionRunner::initiator::<Infallible>(
        1,
        limits(),
        512,
        config(false),
        options(),
        client_store.buffers(),
    )
    .unwrap();
    let mut server = BorrowedSessionRunner::responder::<Infallible>(
        2,
        limits(),
        512,
        config(false),
        server_store.buffers(),
    )
    .unwrap();
    establish(&mut client, &mut server);
    client
        .cotp_mut()
        .queue_tsdu::<Infallible>(&[1, 3, 25, 1, 1, b'h', b'e'])
        .unwrap();
    let mut prefix = drain(&mut client, 3);
    pump_until_input_end(&mut server, &mut prefix);
    assert!(server.process_next::<Infallible>().unwrap().is_none());
    assert!(!server.is_locally_drained());
    client
        .cotp_mut()
        .queue_tsdu::<Infallible>(&[1, 3, 25, 1, 3, 0x82])
        .unwrap();
    let mut bad = drain(&mut client, 2);
    pump_until_input_end(&mut server, &mut bad);
    for _ in 0..2 {
        assert!(matches!(
            server.process_next::<Infallible>(),
            Err(SessionRunnerError::Data(
                SessionDataError::UnexpectedSegment(_)
            ))
        ));
        assert_eq!(server.phase(), SessionPhase::Established);
        assert!(!server.is_locally_drained());
    }
    assert!(server.discard_pending_tsdu());
    assert!(!server.discard_pending_tsdu());
    assert!(!server.is_locally_drained());
    client
        .cotp_mut()
        .queue_tsdu::<Infallible>(&[1, 3, 25, 1, 2, b'l', b'l', b'o'])
        .unwrap();
    let mut end = drain(&mut client, 3);
    assert_eq!(
        event(&mut server, &mut end),
        BorrowedSessionEvent::Data(b"hello")
    );
    assert!(server.is_locally_drained());
}

#[test]
fn unsolicited_accept_cannot_be_reinterpreted_as_responder_connect() {
    let mut client_store = Storage::new();
    let mut server_store = Storage::new();
    let mut client = BorrowedSessionRunner::initiator::<Infallible>(
        1,
        limits(),
        512,
        config(false),
        options(),
        client_store.buffers(),
    )
    .unwrap();
    let mut server = BorrowedSessionRunner::responder::<Infallible>(
        2,
        limits(),
        512,
        config(false),
        server_store.buffers(),
    )
    .unwrap();
    client.begin::<Infallible>(None, None, Some(7)).unwrap();
    let mut cr = drain(&mut client, 2);
    assert!(matches!(
        event(&mut server, &mut cr),
        BorrowedSessionEvent::TransportEstablished(_)
    ));
    let mut cc = drain(&mut server, 3);
    assert!(matches!(
        event(&mut client, &mut cc),
        BorrowedSessionEvent::TransportEstablished(_)
    ));
    // Hold the genuine CN back, then inject an AC first through the established transport.
    let mut genuine_cn = drain(&mut client, 5);
    client
        .cotp_mut()
        .queue_tsdu::<Infallible>(&[14, 0])
        .unwrap();
    let mut ac = drain(&mut client, 2);
    pump_until_input_end(&mut server, &mut ac);
    for _ in 0..2 {
        assert_eq!(
            server.process_next::<Infallible>(),
            Err(SessionRunnerError::Handshake(
                SessionHandshakeError::UnexpectedSpduKind(SpduKind::Accept)
            ))
        );
        assert_eq!(server.phase(), SessionPhase::Idle);
        assert!(server.accept_connect::<Infallible>(None, None).is_err());
    }
    assert!(server.discard_pending_tsdu());
    assert!(matches!(
        event(&mut server, &mut genuine_cn),
        BorrowedSessionEvent::ConnectReceived { .. }
    ));
    server.accept_connect::<Infallible>(None, None).unwrap();
}
