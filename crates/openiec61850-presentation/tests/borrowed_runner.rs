//! Complete caller-storage Session/COTP exchange with original project-authored inputs.
use core::convert::Infallible;
use openiec61850_ber::ObjectIdentifierRef;
use openiec61850_osi::*;
use openiec61850_platform::{
    ByteStream, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus, TransmitStatus,
};
use openiec61850_presentation::{runner::*, *};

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
    session_scratch: [u8; 512],
    contexts: [u8; 128],
    ppdu_rx: [u8; 1024],
    ppdu_tx: [u8; 1024],
}
impl Storage {
    fn new() -> Self {
        Self {
            rx: [0xa5; 512],
            tx: [0xa5; 4096],
            tsdu: [0xa5; 512],
            ssdu: [0xa5; 1024],
            connection: [0xa5; 512],
            session_scratch: [0xa5; 512],
            contexts: [0xa5; 128],
            ppdu_rx: [0xa5; 1024],
            ppdu_tx: [0xa5; 1024],
        }
    }
    fn buffers(&mut self) -> PresentationBuffers<'_> {
        PresentationBuffers {
            session: SessionBuffers {
                cotp: CotpBuffers {
                    receive_frame: &mut self.rx,
                    transmit_frame: &mut self.tx,
                    receive_tsdu: &mut self.tsdu,
                },
                receive_ssdu: &mut self.ssdu,
                connection: &mut self.connection,
                transmit_session: &mut self.session_scratch,
            },
            proposed_contexts: &mut self.contexts,
            receive_presentation: &mut self.ppdu_rx,
            transmit_presentation: &mut self.ppdu_tx,
        }
    }
    fn unchanged(&self) -> bool {
        [
            &self.rx[..],
            &self.tx,
            &self.tsdu,
            &self.ssdu,
            &self.connection,
            &self.session_scratch,
            &self.contexts,
            &self.ppdu_rx,
            &self.ppdu_tx,
        ]
        .into_iter()
        .all(|bytes| bytes.iter().all(|byte| *byte == 0xa5))
    }
}
fn framing() -> TpktStreamLimits {
    TpktStreamLimits {
        maximum_packet_len: 512,
        maximum_pending_transmit: 4096,
    }
}
fn session_config(mms: bool) -> SessionRunnerConfig {
    SessionRunnerConfig {
        give_tokens_prefix: mms,
        maximum_ssdu_len: 1024,
        maximum_segment_payload: if mms { 400 } else { 124 },
        ..Default::default()
    }
}
fn options() -> SessionConnectionOptions<'static> {
    SessionConnectionOptions {
        version: 2,
        session_requirements: Some(2),
        calling_selector: Some(&[1, 2]),
        called_selector: Some(&[3, 4]),
        ..Default::default()
    }
}
fn oid(arcs: &[u32]) -> ObjectIdentifierRef<'_> {
    ObjectIdentifierRef::from_arcs(arcs).unwrap()
}
fn contexts<'a>(syntax: &'a [ObjectIdentifierRef<'a>]) -> [BorrowedContextDefinition<'a>; 1] {
    [BorrowedContextDefinition {
        identifier: 3,
        abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
        transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(syntax),
    }]
}
fn request<'a>(contexts: &'a [BorrowedContextDefinition<'a>]) -> BorrowedConnectRequest<'a> {
    BorrowedConnectRequest {
        calling_selector: Some(&[1]),
        called_selector: Some(&[2]),
        contexts: BorrowedContexts::from_slice(contexts),
        user_data: Some(PresentationData {
            context_identifier: 3,
            single_asn1_type: &[0x60, 0],
        }),
    }
}
fn data(bytes: &[u8]) -> PresentationData<'_> {
    PresentationData {
        context_identifier: 3,
        single_asn1_type: bytes,
    }
}
fn results() -> [BorrowedContextResult<'static>; 1] {
    [BorrowedContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(oid(&[2, 1, 1])),
        provider_reason: None,
    }]
}
fn accept<'a>(results: &'a [BorrowedContextResult<'a>]) -> BorrowedConnectAccept<'a> {
    BorrowedConnectAccept {
        responding_selector: Some(&[2]),
        context_results: BorrowedContextResults::from_slice(results),
        user_data: Some(data(&[0x61, 0])),
    }
}
fn pair<'a>(
    left: &'a mut Storage,
    right: &'a mut Storage,
    mms: bool,
) -> (
    BorrowedPresentationRunner<'a>,
    BorrowedPresentationRunner<'a>,
) {
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    let client = BorrowedPresentationRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(mms),
        options(),
        DecodeLimits::default(),
        request(&contexts),
        left.buffers(),
    )
    .unwrap();
    let server = BorrowedPresentationRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(mms),
        DecodeLimits::default(),
        right.buffers(),
    )
    .unwrap();
    (client, server)
}
fn drain(sender: &mut BorrowedPresentationRunner<'_>, chunk: usize) -> Wire {
    let mut wire = Wire {
        chunk,
        ..Default::default()
    };
    while sender
        .session_mut()
        .cotp_mut()
        .framing_mut()
        .pending_transmit_len()
        > 0
    {
        sender
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_transmit(&mut wire, context())
            .unwrap();
    }
    wire
}
fn pump(receiver: &mut BorrowedPresentationRunner<'_>, wire: &mut Wire) {
    loop {
        receiver
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap();
        if wire.offset == wire.bytes.len() {
            break;
        }
        assert!(receiver.process_next::<Infallible>().unwrap().is_none());
    }
}
fn event<'a>(
    receiver: &'a mut BorrowedPresentationRunner<'_>,
    wire: &mut Wire,
) -> BorrowedPresentationEvent<'a> {
    pump(receiver, wire);
    receiver
        .process_next::<Infallible>()
        .unwrap()
        .expect("complete PPDU event")
}
fn connect(
    client: &mut BorrowedPresentationRunner<'_>,
    server: &mut BorrowedPresentationRunner<'_>,
) {
    client
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    let mut cr = drain(client, 2);
    pump(server, &mut cr);
    assert!(server.process_next::<Infallible>().unwrap().is_none());
    let mut cc = drain(server, 3);
    pump(client, &mut cc);
    assert!(client.process_next::<Infallible>().unwrap().is_none());
    assert_eq!(client.phase(), PresentationPhase::AwaitingAccept);
    let mut cp = drain(client, 5);
    let BorrowedPresentationEvent::ConnectReceived(request) = event(server, &mut cp) else {
        panic!("CP");
    };
    assert_eq!(request.contexts.iter().next().unwrap().identifier, 3);
    assert_eq!(request.user_data.unwrap().single_asn1_type, &[0x60, 0]);
    assert_eq!(server.phase(), PresentationPhase::AwaitingResponse);
}
fn establish(
    client: &mut BorrowedPresentationRunner<'_>,
    server: &mut BorrowedPresentationRunner<'_>,
) {
    connect(client, server);
    server
        .accept_connect::<Infallible>(Some(&[3, 4]), accept(&results()))
        .unwrap();
    let mut cpa = drain(server, 7);
    let BorrowedPresentationEvent::Established(accept) = event(client, &mut cpa) else {
        panic!("CPA");
    };
    assert_eq!(accept.user_data.unwrap().single_asn1_type, &[0x61, 0]);
    assert_eq!(client.phase(), PresentationPhase::Established);
    assert_eq!(server.phase(), PresentationPhase::Established);
}
#[test]
fn fragmented_complete_stack_delivers_views_and_reuses_original_storage() {
    for mms in [false, true] {
        let mut left = Storage::new();
        let mut right = Storage::new();
        let pointer = right.ppdu_rx.as_ptr();
        let (mut client, mut server) = pair(&mut left, &mut right, mms);
        establish(&mut client, &mut server);
        for size in [0, 1, 123, 124, 125, 248] {
            let input = vec![0x82; size];
            client.queue_data::<Infallible>(data(&input)).unwrap();
            let mut wire = drain(&mut client, 3);
            let BorrowedPresentationEvent::Data(payload) = event(&mut server, &mut wire) else {
                panic!("DATA");
            };
            assert_eq!(payload.single_asn1_type, input);
            let offset = payload.single_asn1_type.as_ptr() as usize - pointer as usize;
            assert!(offset < 1024);
        }
        let buffers = server.into_buffers();
        assert_eq!(buffers.receive_presentation.as_ptr(), pointer);
        assert!(
            buffers.receive_presentation[500..]
                .iter()
                .all(|byte| *byte == 0xa5)
        );
        let reused = BorrowedPresentationRunner::responder::<Infallible>(
            2,
            framing(),
            512,
            session_config(mms),
            DecodeLimits::default(),
            buffers,
        )
        .unwrap();
        assert_eq!(reused.phase(), PresentationPhase::Session);
    }
}
fn fill_queue(runner: &mut BorrowedPresentationRunner<'_>) {
    for _ in 0..8 {
        runner
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .queue_payload::<Infallible>(&[0x5a; 508])
            .unwrap();
    }
}
#[test]
fn accept_backpressure_and_semantic_errors_allow_retry_without_state_commit() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let (mut client, mut server) = pair(&mut left, &mut right, false);
    connect(&mut client, &mut server);
    fill_queue(&mut server);
    assert!(
        server
            .accept_connect::<Infallible>(Some(&[3, 4]), accept(&results()))
            .is_err()
    );
    assert_eq!(server.phase(), PresentationPhase::AwaitingResponse);
    assert_eq!(server.session_mut().phase(), SessionPhase::AwaitingResponse);
    assert_eq!(
        server
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pending_transmit_len(),
        4096
    );
    assert_eq!(drain(&mut server, 13).bytes.len(), 4096);
    let unoffered = [BorrowedContextResult {
        transfer_syntax: Some(oid(&[1, 2, 3])),
        ..results()[0]
    }];
    assert!(
        server
            .accept_connect::<Infallible>(None, accept(&unoffered))
            .is_err()
    );
    assert_eq!(server.phase(), PresentationPhase::AwaitingResponse);
    server
        .accept_connect::<Infallible>(Some(&[3, 4]), accept(&results()))
        .unwrap();
    let mut wire = drain(&mut server, 2);
    assert!(matches!(
        event(&mut client, &mut wire),
        BorrowedPresentationEvent::Established(_)
    ));
}
#[test]
fn bad_ppdu_is_retained_and_explicit_discard_preserves_following_data() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let (mut client, mut server) = pair(&mut left, &mut right, false);
    establish(&mut client, &mut server);
    client
        .session_mut()
        .queue_ssdu::<Infallible>(&[0x61, 0])
        .unwrap();
    let mut bad = drain(&mut client, 2);
    pump(&mut server, &mut bad);
    for _ in 0..2 {
        assert!(server.process_next::<Infallible>().is_err());
    }
    assert_eq!(server.pending_ppdu(), Some(&[0x61, 0][..]));
    assert_eq!(server.phase(), PresentationPhase::Established);
    client.queue_data::<Infallible>(data(&[0xa0, 0])).unwrap();
    let mut good = drain(&mut client, 512);
    while good.offset < good.bytes.len() {
        server
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(&mut good, context())
            .unwrap();
    }
    assert!(server.process_next::<Infallible>().is_err());
    assert_eq!(server.pending_ppdu(), Some(&[0x61, 0][..]));
    assert!(server.discard_pending_ppdu());
    assert!(!server.discard_pending_ppdu());
    assert_eq!(
        server.process_next::<Infallible>().unwrap(),
        Some(BorrowedPresentationEvent::Data(data(&[0xa0, 0])))
    );
    assert_eq!(server.pending_ppdu(), None);
}
#[test]
fn release_refusal_resumes_data_then_disconnect_prevents_further_data() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let (mut client, mut server) = pair(&mut left, &mut right, true);
    establish(&mut client, &mut server);
    for reply in [
        SessionReleaseKind::NotFinished,
        SessionReleaseKind::Disconnect,
    ] {
        client
            .queue_release::<Infallible>(SessionReleaseKind::Finish, data(&[0x62, 0]))
            .unwrap();
        let mut wire = drain(&mut client, 2);
        assert_eq!(
            event(&mut server, &mut wire),
            BorrowedPresentationEvent::Release {
                kind: SessionReleaseKind::Finish,
                payload: data(&[0x62, 0]),
            }
        );
        assert!(client.queue_data::<Infallible>(data(&[0xa0, 0])).is_err());
        server
            .queue_release::<Infallible>(reply, data(&[0x63, 0]))
            .unwrap();
        let mut wire = drain(&mut server, 3);
        assert_eq!(
            event(&mut client, &mut wire),
            BorrowedPresentationEvent::Release {
                kind: reply,
                payload: data(&[0x63, 0])
            }
        );
        if reply == SessionReleaseKind::NotFinished {
            client.queue_data::<Infallible>(data(&[0xa0, 0])).unwrap();
            let mut wire = drain(&mut client, 2);
            assert_eq!(
                event(&mut server, &mut wire),
                BorrowedPresentationEvent::Data(data(&[0xa0, 0]))
            );
        }
    }
    assert_eq!(client.session_mut().phase(), SessionPhase::Established);
    assert_eq!(server.session_mut().phase(), SessionPhase::Established);
    assert!(client.queue_data::<Infallible>(data(&[0xa0, 0])).is_err());
}
#[test]
fn abort_backpressure_preserves_active_session_and_terminal_retry() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let (mut client, mut server) = pair(&mut left, &mut right, true);
    establish(&mut client, &mut server);
    fill_queue(&mut client);
    assert!(client.queue_abort::<Infallible>(data(&[0x64, 0])).is_err());
    assert_eq!(client.phase(), PresentationPhase::Established);
    assert_eq!(client.session_mut().phase(), SessionPhase::Established);
    assert_eq!(
        client
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pending_transmit_len(),
        4096
    );
    drain(&mut client, 17);
    client.queue_abort::<Infallible>(data(&[0x64, 0])).unwrap();
    let mut wire = drain(&mut client, 2);
    assert_eq!(
        event(&mut server, &mut wire),
        BorrowedPresentationEvent::Aborted(data(&[0x64, 0]))
    );
    assert_eq!(client.phase(), PresentationPhase::Aborted);
    assert_eq!(server.phase(), PresentationPhase::Aborted);
    assert!(client.queue_data::<Infallible>(data(&[0xa0, 0])).is_err());
    assert!(
        server
            .queue_release::<Infallible>(SessionReleaseKind::Finish, data(&[0x62, 0]))
            .is_err()
    );
}
#[test]
fn invalid_constructor_preserves_all_caller_bytes() {
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    for case in 0..8 {
        let mut store = Storage::new();
        let mut buffers = store.buffers();
        let mut config = session_config(false);
        let mut options = options();
        let mut framing = framing();
        let mut reference = 1;
        let mut tsdu = 512;
        match case {
            0 => config.maximum_ssdu_len = 0,
            1 => reference = 0,
            2 => framing.maximum_packet_len = 3,
            3 => buffers.receive_presentation = &mut buffers.receive_presentation[..1],
            4 => buffers.proposed_contexts = &mut buffers.proposed_contexts[..1],
            5 => buffers.transmit_presentation = &mut buffers.transmit_presentation[..1],
            6 => options.version = 0,
            _ => tsdu = 16,
        }
        assert!(
            BorrowedPresentationRunner::initiator::<Infallible>(
                reference,
                framing,
                tsdu,
                config,
                options,
                DecodeLimits::default(),
                request(&contexts),
                buffers
            )
            .is_err()
        );
        assert!(store.unchanged(), "case {case}");
    }
}

#[test]
fn data_and_release_admission_failure_preserves_complete_queued_bytes() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let (mut client, mut server) = pair(&mut left, &mut right, true);
    establish(&mut client, &mut server);
    fill_queue(&mut client);
    assert!(client.queue_data::<Infallible>(data(&[0xa0, 0])).is_err());
    assert!(
        client
            .queue_release::<Infallible>(SessionReleaseKind::Finish, data(&[0x62, 0]))
            .is_err()
    );
    assert_eq!(client.phase(), PresentationPhase::Established);
    let junk = drain(&mut client, 1);
    let mut expected = Vec::new();
    for _ in 0..8 {
        expected.extend_from_slice(&[3, 0, 2, 0]);
        expected.extend_from_slice(&[0x5a; 508]);
    }
    assert_eq!(junk.bytes, expected);
    client.queue_data::<Infallible>(data(&[0xa0, 0])).unwrap();
    let mut wire = drain(&mut client, 1);
    assert_eq!(
        event(&mut server, &mut wire),
        BorrowedPresentationEvent::Data(data(&[0xa0, 0]))
    );
    client
        .queue_release::<Infallible>(SessionReleaseKind::Finish, data(&[0x62, 0]))
        .unwrap();
    let mut wire = drain(&mut client, 2);
    assert!(matches!(
        event(&mut server, &mut wire),
        BorrowedPresentationEvent::Release {
            kind: SessionReleaseKind::Finish,
            ..
        }
    ));
}
#[test]
fn configured_transmit_quota_precedes_lower_admission() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    let limits = DecodeLimits {
        max_pdu_size: 64,
        ..DecodeLimits::default()
    };
    let mut client = BorrowedPresentationRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(true),
        options(),
        limits,
        request(&contexts),
        left.buffers(),
    )
    .unwrap();
    let mut server = BorrowedPresentationRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(true),
        limits,
        right.buffers(),
    )
    .unwrap();
    establish(&mut client, &mut server);
    let too_large = [0x5a; 70];
    assert!(matches!(
        client.queue_data::<Infallible>(data(&too_large)),
        Err(BorrowedPresentationRunnerError::Presentation(_))
    ));
    assert!(matches!(
        client.queue_release::<Infallible>(SessionReleaseKind::Finish, data(&too_large)),
        Err(BorrowedPresentationRunnerError::Presentation(_))
    ));
    assert!(matches!(
        client.queue_abort::<Infallible>(data(&too_large)),
        Err(BorrowedPresentationRunnerError::Presentation(_))
    ));
    assert_eq!(
        client
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pending_transmit_len(),
        0
    );
    assert_eq!(client.phase(), PresentationPhase::Established);
    client.queue_data::<Infallible>(data(&[0xa0, 0])).unwrap();
    let mut wire = drain(&mut client, 3);
    assert_eq!(
        event(&mut server, &mut wire),
        BorrowedPresentationEvent::Data(data(&[0xa0, 0]))
    );
}
#[test]
fn unsupported_abort_context_profile_is_retained_without_upper_commit() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let (mut client, mut server) = pair(&mut left, &mut right, true);
    establish(&mut client, &mut server);
    let mappings = [BorrowedContextIdentifierMapping {
        context_identifier: 3,
        transfer_syntax: oid(&[2, 1, 1]),
    }];
    let mut output = [0; 64];
    let length = encode_user_abort_into(
        BorrowedUserAbort {
            contexts: BorrowedContextMappings::from_slice(&mappings),
            user_data: Some(data(&[0x64, 0])),
        },
        &mut output,
    )
    .unwrap();
    client
        .session_mut()
        .queue_abort::<Infallible>(&output[..length])
        .unwrap();
    let mut wire = drain(&mut client, 2);
    pump(&mut server, &mut wire);
    for _ in 0..2 {
        assert_eq!(
            server.process_next::<Infallible>(),
            Err(BorrowedPresentationRunnerError::UnexpectedEvent)
        );
    }
    assert_eq!(server.phase(), PresentationPhase::Established);
    assert_eq!(server.session_mut().phase(), SessionPhase::Aborted);
    assert_eq!(server.pending_ppdu(), Some(&output[..length]));
    assert!(server.discard_pending_ppdu());
    assert_eq!(server.session_mut().phase(), SessionPhase::Aborted);
}

#[cfg(feature = "alloc")]
fn owned_event(receiver: &mut PresentationRunner, wire: &mut Wire) -> Option<PresentationEvent> {
    loop {
        if let Some(event) = receiver.process_next::<Infallible>().unwrap() {
            return Some(event);
        }
        if receiver
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap()
            == TpktReceiveStatus::WouldBlock
        {
            return None;
        }
    }
}
#[cfg(feature = "alloc")]
fn owned_drain(sender: &mut PresentationRunner) -> Wire {
    let mut wire = Wire {
        chunk: 3,
        ..Default::default()
    };
    while sender
        .session_mut()
        .cotp_mut()
        .framing_mut()
        .pending_transmit_len()
        > 0
    {
        sender
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_transmit(&mut wire, context())
            .unwrap();
    }
    wire
}
#[cfg(feature = "alloc")]
#[test]
fn caller_client_exchanges_with_owned_server_and_both_apply_transmit_quota() {
    let mut storage = Storage::new();
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    let limits = DecodeLimits {
        max_pdu_size: 64,
        ..DecodeLimits::default()
    };
    let mut client = BorrowedPresentationRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(true),
        options(),
        limits,
        request(&contexts),
        storage.buffers(),
    )
    .unwrap();
    let mut server = PresentationRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(true),
        limits,
    )
    .unwrap();
    client
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    assert!(owned_event(&mut server, &mut drain(&mut client, 2)).is_none());
    let mut wire = owned_drain(&mut server);
    pump(&mut client, &mut wire);
    assert!(client.process_next::<Infallible>().unwrap().is_none());
    let Some(PresentationEvent::ConnectReceived {
        contexts: offered,
        user_data: Some(payload),
        ..
    }) = owned_event(&mut server, &mut drain(&mut client, 2))
    else {
        panic!("CP");
    };
    assert_eq!(offered[0].identifier, 3);
    assert_eq!(payload.bytes, &[0x60, 0]);
    let results = [ContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(oid(&[2, 1, 1]).to_owned()),
        provider_reason: None,
    }];
    server
        .accept_connect::<Infallible>(
            Some(&[3, 4]),
            ConnectAccept {
                responding_selector: Some(&[2]),
                context_results: &results,
                user_data: Some(data(&[0x61, 0])),
            },
        )
        .unwrap();
    let mut wire = owned_drain(&mut server);
    assert!(matches!(
        event(&mut client, &mut wire),
        BorrowedPresentationEvent::Established(_)
    ));
    verify_owned_quotas(&mut server);
    server.queue_data::<Infallible>(data(&[0xa0, 0])).unwrap();
    let mut wire = owned_drain(&mut server);
    assert_eq!(
        event(&mut client, &mut wire),
        BorrowedPresentationEvent::Data(data(&[0xa0, 0]))
    );
    client.queue_data::<Infallible>(data(&[0xa1, 0])).unwrap();
    let Some(PresentationEvent::Data(payload)) =
        owned_event(&mut server, &mut drain(&mut client, 1))
    else {
        panic!("DATA");
    };
    assert_eq!(payload.bytes, &[0xa1, 0]);
}
#[cfg(feature = "alloc")]
fn verify_owned_quotas(server: &mut PresentationRunner) {
    let too_large = [0x5a; 70];
    assert!(matches!(
        server.queue_data::<Infallible>(data(&too_large)),
        Err(PresentationRunnerError::Presentation(_))
    ));
    assert!(matches!(
        server.queue_release::<Infallible>(SessionReleaseKind::NotFinished, data(&too_large)),
        Err(PresentationRunnerError::Presentation(_))
    ));
    assert!(matches!(
        server.queue_abort::<Infallible>(data(&too_large)),
        Err(PresentationRunnerError::Presentation(_))
    ));
    assert_eq!(
        server
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pending_transmit_len(),
        0
    );
    assert_eq!(server.phase(), PresentationPhase::Established);
}

#[test]
fn complete_cpa_scratch_capacity_error_preserves_response_state_and_bytes() {
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    for capacity in 0..34 {
        let mut left = Storage::new();
        let mut right = Storage::new();
        let mut client = BorrowedPresentationRunner::initiator::<Infallible>(
            1,
            framing(),
            512,
            session_config(false),
            options(),
            DecodeLimits::default(),
            request(&contexts),
            left.buffers(),
        )
        .unwrap();
        let mut buffers = right.buffers();
        buffers.transmit_presentation = &mut buffers.transmit_presentation[..capacity];
        let mut server = BorrowedPresentationRunner::responder::<Infallible>(
            2,
            framing(),
            512,
            session_config(false),
            DecodeLimits::default(),
            buffers,
        )
        .unwrap();
        connect(&mut client, &mut server);
        assert_eq!(
            server.accept_connect::<Infallible>(Some(&[3, 4]), accept(&results())),
            Err(BorrowedPresentationRunnerError::Connection(
                openiec61850_presentation::connection::BorrowedConnectionError::Encoding(
                    PresentationSliceError::Output(
                        openiec61850_ber::SliceEncodeError::BufferTooSmall { required: 34 }
                    )
                )
            ))
        );
        assert_eq!(server.phase(), PresentationPhase::AwaitingResponse);
        assert_eq!(server.session_mut().phase(), SessionPhase::AwaitingResponse);
        assert_eq!(
            server
                .session_mut()
                .cotp_mut()
                .framing_mut()
                .pending_transmit_len(),
            0
        );
        let buffers = server.into_buffers();
        assert!(
            buffers
                .transmit_presentation
                .iter()
                .all(|byte| *byte == 0xa5)
        );
    }
}
