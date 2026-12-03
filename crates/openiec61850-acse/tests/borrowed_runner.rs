//! Project-authored complete caller-storage ACSE polling regressions.
use core::convert::Infallible;
use openiec61850_acse::{
    AbortDiagnostic, AbortSource, AssociateDiagnostic, AssociateResult, BorrowedAbort,
    BorrowedAssociateRequest, BorrowedAssociateResponse, BorrowedAuthentication,
    BorrowedAuthenticationValue, BorrowedContextNames, BorrowedExternal, BorrowedExternals,
    BorrowedReleaseRequest, BorrowedReleaseResponse, DecodeLimits as AcseLimits,
    ReleaseRequestReason, ReleaseResponseReason, runner::*,
};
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
    application_context: [u8; 32],
    acse_rx: [u8; 1024],
    acse_tx: [u8; 1024],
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
            application_context: [0xa5; 32],
            acse_rx: [0xa5; 1024],
            acse_tx: [0xa5; 1024],
        }
    }
    fn buffers(&mut self) -> AcseBuffers<'_> {
        AcseBuffers {
            presentation: PresentationBuffers {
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
            },
            application_context: &mut self.application_context,
            receive_acse: &mut self.acse_rx,
            transmit_acse: &mut self.acse_tx,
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
            &self.application_context,
            &self.acse_rx,
            &self.acse_tx,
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
fn contexts<'a>(syntax: &'a [ObjectIdentifierRef<'a>]) -> [BorrowedContextDefinition<'a>; 2] {
    [
        BorrowedContextDefinition {
            identifier: 1,
            abstract_syntax: oid(&[2, 2, 1, 0, 1]),
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(syntax),
        },
        BorrowedContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
            transfer_syntaxes: BorrowedTransferSyntaxes::from_slice(syntax),
        },
    ]
}
fn results() -> [BorrowedContextResult<'static>; 2] {
    [BorrowedContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(oid(&[2, 1, 1])),
        provider_reason: None,
    }; 2]
}
const INFORMATION: [BorrowedExternal<'static>; 1] = [BorrowedExternal {
    direct_reference: None,
    indirect_reference: Some(3),
    single_asn1_type: &[0xa8, 0],
}];
fn request() -> BorrowedAssociateRequest<'static> {
    BorrowedAssociateRequest {
        application_context: oid(&[1, 0, 9506, 2, 3]),
        called: None,
        calling: None,
        authentication: Some(BorrowedAuthentication {
            mechanism: oid(&[2, 2, 3, 1]),
            value: BorrowedAuthenticationValue::Charstring(b"policy"),
        }),
        application_context_names: BorrowedContextNames::default(),
        implementation_information: Some(b"caller"),
        user_information: BorrowedExternals::from_slice(&INFORMATION),
    }
}
fn response(result: AssociateResult) -> BorrowedAssociateResponse<'static> {
    BorrowedAssociateResponse {
        application_context: oid(&[1, 0, 9506, 2, 3]),
        result,
        diagnostic: AssociateDiagnostic::User(0),
        responding: None,
        authentication: None,
        application_context_names: BorrowedContextNames::default(),
        implementation_information: None,
        user_information: BorrowedExternals::from_slice(&INFORMATION),
    }
}
fn release_request() -> BorrowedReleaseRequest<'static> {
    BorrowedReleaseRequest {
        reason: Some(ReleaseRequestReason::Normal),
        user_information: BorrowedExternals::from_slice(&INFORMATION),
    }
}
fn release_response(reason: ReleaseResponseReason) -> BorrowedReleaseResponse<'static> {
    BorrowedReleaseResponse {
        reason: Some(reason),
        user_information: BorrowedExternals::from_slice(&INFORMATION),
    }
}
fn abort() -> BorrowedAbort<'static> {
    BorrowedAbort {
        source: AbortSource::User,
        diagnostic: Some(AbortDiagnostic::ProtocolError),
        user_information: BorrowedExternals::from_slice(&INFORMATION),
    }
}
fn pair<'a>(
    left: &'a mut Storage,
    right: &'a mut Storage,
    mms: bool,
) -> (BorrowedAcseRunner<'a>, BorrowedAcseRunner<'a>) {
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    let client = BorrowedAcseRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(mms),
        options(),
        DecodeLimits::default(),
        Some(&[1]),
        Some(&[2]),
        BorrowedContexts::from_slice(&contexts),
        1,
        3,
        AcseLimits::default(),
        &request(),
        left.buffers(),
    )
    .unwrap();
    let server = BorrowedAcseRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(mms),
        DecodeLimits::default(),
        1,
        3,
        AcseLimits::default(),
        right.buffers(),
    )
    .unwrap();
    (client, server)
}
fn drain_lower(sender: &mut BorrowedPresentationRunner<'_>, chunk: usize) -> Wire {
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
fn drain(sender: &mut BorrowedAcseRunner<'_>, chunk: usize) -> Wire {
    drain_lower(sender.presentation_mut(), chunk)
}
fn pump(receiver: &mut BorrowedAcseRunner<'_>, wire: &mut Wire) {
    loop {
        receiver
            .presentation_mut()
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
fn event<'a>(receiver: &'a mut BorrowedAcseRunner<'_>, wire: &mut Wire) -> BorrowedAcseEvent<'a> {
    pump(receiver, wire);
    receiver
        .process_next::<Infallible>()
        .unwrap()
        .expect("complete ACSE event")
}
fn connect(client: &mut BorrowedAcseRunner<'_>, server: &mut BorrowedAcseRunner<'_>) {
    client
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    let mut cr = drain(client, 2);
    pump(server, &mut cr);
    assert!(server.process_next::<Infallible>().unwrap().is_none());
    let mut cc = drain(server, 3);
    pump(client, &mut cc);
    assert!(client.process_next::<Infallible>().unwrap().is_none());
    let mut cp = drain(client, 5);
    let BorrowedAcseEvent::AssociateRequest {
        decoded,
        encoded_apdu,
    } = event(server, &mut cp)
    else {
        panic!("AARQ");
    };
    assert_eq!(decoded.application_context, request().application_context);
    assert!(decoded.authentication.is_some());
    assert_eq!(decoded.user_information.len(), 1);
    assert!(
        encoded_apdu
            .windows(b"policy".len())
            .any(|value| value == b"policy")
    );
    let summary = format!(
        "{:#?}",
        BorrowedAcseEvent::AssociateRequest {
            decoded,
            encoded_apdu
        }
    );
    assert!(summary.contains("authentication_present: true"));
    for field in ["encoded_apdu:", "decoded:", "112, 111, 108, 105, 99, 121"] {
        assert!(!summary.contains(field), "{summary}");
    }
    assert_eq!(
        decoded
            .user_information
            .iter()
            .next()
            .unwrap()
            .single_asn1_type,
        &[0xa8, 0]
    );
    assert_eq!(encoded_apdu[0], 0x60);
    assert_eq!(server.phase(), AcsePhase::AwaitingResponse);
}
fn establish(client: &mut BorrowedAcseRunner<'_>, server: &mut BorrowedAcseRunner<'_>) {
    connect(client, server);
    server
        .respond::<Infallible>(
            Some(&[3, 4]),
            Some(&[2]),
            BorrowedContextResults::from_slice(&results()),
            &response(AssociateResult::Accepted),
        )
        .unwrap();
    let mut cpa = drain(server, 7);
    let BorrowedAcseEvent::AssociateResponse { decoded, .. } = event(client, &mut cpa) else {
        panic!("AARE");
    };
    assert_eq!(decoded.result, AssociateResult::Accepted);
    assert_eq!(client.phase(), AcsePhase::Associated);
    assert_eq!(server.phase(), AcsePhase::Associated);
}
fn fill_queue(runner: &mut BorrowedAcseRunner<'_>) {
    for _ in 0..8 {
        runner
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .queue_payload::<Infallible>(&[0x5a; 508])
            .unwrap();
    }
}
fn discard_full_queue(runner: &mut BorrowedAcseRunner<'_>) {
    let queued = drain(runner, 1);
    let mut expected = Vec::new();
    for _ in 0..8 {
        expected.extend_from_slice(&[3, 0, 2, 0]);
        expected.extend_from_slice(&[0x5a; 508]);
    }
    assert_eq!(queued.bytes, expected);
}
fn pdu(bytes: &[u8]) -> PresentationData<'_> {
    PresentationData {
        context_identifier: 1,
        single_asn1_type: bytes,
    }
}
#[test]
fn fragmented_full_exchange_both_session_profiles_and_borrowed_data_storage() {
    for mms in [false, true] {
        let mut left = Storage::new();
        let mut right = Storage::new();
        let pointer = right.acse_rx.as_ptr();
        let (mut client, mut server) = pair(&mut left, &mut right, mms);
        establish(&mut client, &mut server);
        let backing = [0x5a; 700];
        let bytes = &backing[..if mms { 300 } else { 700 }];
        client.queue_data::<Infallible>(bytes).unwrap();
        let mut wire = drain(&mut client, 1);
        let BorrowedAcseEvent::Data(decoded) = event(&mut server, &mut wire) else {
            panic!("DATA");
        };
        assert_eq!(decoded, bytes);
        assert_eq!(decoded.as_ptr(), pointer);
        server.queue_data::<Infallible>(&[0xa1, 0]).unwrap();
        let mut wire = drain(&mut server, 2);
        assert_eq!(
            event(&mut client, &mut wire),
            BorrowedAcseEvent::Data(&[0xa1, 0])
        );
        for reason in [
            ReleaseResponseReason::NotFinished,
            ReleaseResponseReason::Normal,
        ] {
            client
                .begin_release::<Infallible>(release_request())
                .unwrap();
            let mut wire = drain(&mut client, 2);
            assert!(matches!(
                event(&mut server, &mut wire),
                BorrowedAcseEvent::ReleaseRequested(_)
            ));
            assert_eq!(client.phase(), AcsePhase::Releasing);
            assert_eq!(server.phase(), AcsePhase::Releasing);
            server
                .respond_release::<Infallible>(release_response(reason))
                .unwrap();
            let mut wire = drain(&mut server, 3);
            let BorrowedAcseEvent::Released(response) = event(&mut client, &mut wire) else {
                panic!("RLRE");
            };
            assert_eq!(response.reason, Some(reason));
            let phase = if reason == ReleaseResponseReason::NotFinished {
                AcsePhase::Associated
            } else {
                AcsePhase::Closed
            };
            assert_eq!(client.phase(), phase);
            assert_eq!(server.phase(), phase);
        }
        let buffers = server.into_buffers();
        assert_eq!(buffers.receive_acse.as_ptr(), pointer);
        assert!(
            buffers.application_context[5..]
                .iter()
                .all(|byte| *byte == 0xa5)
        );
        assert!(buffers.receive_acse[700..].iter().all(|byte| *byte == 0xa5));
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "table covers independent lower/upper buffers and configuration errors"
)]
fn every_constructor_failure_preserves_all_caller_bytes() {
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    for case in 0..18 {
        let mut store = Storage::new();
        let mut buffers = store.buffers();
        let mut config = session_config(false);
        let mut options = options();
        let mut framing = framing();
        let mut reference = 1;
        let mut tsdu = 512;
        let mut req = request();
        match case {
            0 => config.maximum_ssdu_len = 0,
            1 => reference = 0,
            2 => framing.maximum_packet_len = 3,
            3 => buffers.receive_acse = &mut buffers.receive_acse[..1],
            4 => buffers.application_context = &mut buffers.application_context[..1],
            5 => buffers.transmit_acse = &mut buffers.transmit_acse[..1],
            6 => {
                buffers.presentation.receive_presentation =
                    &mut buffers.presentation.receive_presentation[..1];
            }
            7 => {
                buffers.presentation.proposed_contexts =
                    &mut buffers.presentation.proposed_contexts[..1];
            }
            8 => {
                buffers.presentation.transmit_presentation =
                    &mut buffers.presentation.transmit_presentation[..1];
            }
            9 => options.version = 0,
            10 => tsdu = 16,
            11 => {
                buffers.presentation.session.cotp.receive_frame =
                    &mut buffers.presentation.session.cotp.receive_frame[..1];
            }
            12 => {
                buffers.presentation.session.cotp.transmit_frame =
                    &mut buffers.presentation.session.cotp.transmit_frame[..1];
            }
            13 => {
                buffers.presentation.session.cotp.receive_tsdu =
                    &mut buffers.presentation.session.cotp.receive_tsdu[..1];
            }
            14 => {
                buffers.presentation.session.connection =
                    &mut buffers.presentation.session.connection[..1];
            }
            16 => {
                buffers.presentation.session.receive_ssdu =
                    &mut buffers.presentation.session.receive_ssdu[..1];
            }
            17 => {
                buffers.presentation.session.transmit_session =
                    &mut buffers.presentation.session.transmit_session[..1];
            }
            _ => {
                req.authentication = Some(BorrowedAuthentication {
                    mechanism: oid(&[1, 2, 3]),
                    value: BorrowedAuthenticationValue::Other {
                        mechanism: oid(&[1, 2, 4]),
                        value: &[5, 0],
                    },
                });
            }
        }
        assert!(
            BorrowedAcseRunner::initiator::<Infallible>(
                reference,
                framing,
                tsdu,
                config,
                options,
                DecodeLimits::default(),
                None,
                None,
                BorrowedContexts::from_slice(&contexts),
                1,
                3,
                AcseLimits::default(),
                &req,
                buffers
            )
            .is_err(),
            "case {case}"
        );
        assert!(store.unchanged(), "case {case}");
    }
    let mut store = Storage::new();
    let buffers = store.buffers();
    let runner = BorrowedAcseRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(false),
        DecodeLimits::default(),
        1,
        3,
        AcseLimits::default(),
        buffers,
    )
    .unwrap();
    let _ = runner.into_buffers();
    assert!(store.unchanged());
}
#[test]
fn accept_semantics_backpressure_and_abort_before_presentation_allow_retry() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let (mut client, mut server) = pair(&mut left, &mut right, true);
    connect(&mut client, &mut server);
    assert!(server.abort::<Infallible>(abort()).is_err());
    assert_eq!(server.phase(), AcsePhase::AwaitingResponse);
    let mut bad = response(AssociateResult::Accepted);
    bad.application_context = oid(&[1, 2, 3]);
    assert!(matches!(
        server.respond::<Infallible>(
            None,
            None,
            BorrowedContextResults::from_slice(&results()),
            &bad
        ),
        Err(BorrowedAcseRunnerError::Association(_))
    ));
    let mut bad_results = results();
    bad_results[0].transfer_syntax = Some(oid(&[1, 2, 3]));
    assert!(
        server
            .respond::<Infallible>(
                None,
                None,
                BorrowedContextResults::from_slice(&bad_results),
                &response(AssociateResult::Accepted)
            )
            .is_err()
    );
    assert_eq!(server.phase(), AcsePhase::AwaitingResponse);
    assert_eq!(
        server.presentation_mut().phase(),
        PresentationPhase::AwaitingResponse
    );
    fill_queue(&mut server);
    assert!(
        server
            .respond::<Infallible>(
                None,
                None,
                BorrowedContextResults::from_slice(&results()),
                &response(AssociateResult::Accepted)
            )
            .is_err()
    );
    assert_eq!(server.phase(), AcsePhase::AwaitingResponse);
    discard_full_queue(&mut server);
    server
        .respond::<Infallible>(
            None,
            None,
            BorrowedContextResults::from_slice(&results()),
            &response(AssociateResult::RejectedPermanent),
        )
        .unwrap();
    let mut wire = drain(&mut server, 2);
    let BorrowedAcseEvent::AssociateResponse { decoded, .. } = event(&mut client, &mut wire) else {
        panic!("AARE");
    };
    assert_eq!(decoded.result, AssociateResult::RejectedPermanent);
    assert_eq!(client.phase(), AcsePhase::Rejected);
    assert_eq!(server.phase(), AcsePhase::Rejected);
    assert!(client.queue_data::<Infallible>(&[0xa0, 0]).is_err());
}
#[test]
fn data_release_and_abort_queue_failure_preserve_bytes_and_state_then_retry() {
    for operation in 0..3 {
        let mut left = Storage::new();
        let mut right = Storage::new();
        let (mut client, mut server) = pair(&mut left, &mut right, true);
        establish(&mut client, &mut server);
        fill_queue(&mut client);
        let result = match operation {
            0 => client.queue_data::<Infallible>(&[0xa0, 0]),
            1 => client.begin_release::<Infallible>(release_request()),
            _ => client.abort::<Infallible>(abort()),
        };
        assert!(result.is_err());
        assert_eq!(client.phase(), AcsePhase::Associated);
        assert_eq!(
            client.presentation_mut().phase(),
            PresentationPhase::Established
        );
        discard_full_queue(&mut client);
        match operation {
            0 => client.queue_data::<Infallible>(&[0xa0, 0]).unwrap(),
            1 => client
                .begin_release::<Infallible>(release_request())
                .unwrap(),
            _ => client.abort::<Infallible>(abort()).unwrap(),
        }
        let mut wire = drain(&mut client, 2);
        match operation {
            0 => assert_eq!(
                event(&mut server, &mut wire),
                BorrowedAcseEvent::Data(&[0xa0, 0])
            ),
            1 => assert!(matches!(
                event(&mut server, &mut wire),
                BorrowedAcseEvent::ReleaseRequested(_)
            )),
            _ => assert!(matches!(
                event(&mut server, &mut wire),
                BorrowedAcseEvent::Aborted(_)
            )),
        }
    }
}
#[test]
fn response_release_and_server_abort_commit_only_after_lower_admission() {
    for abort_reply in [false, true] {
        let mut left = Storage::new();
        let mut right = Storage::new();
        let (mut client, mut server) = pair(&mut left, &mut right, true);
        establish(&mut client, &mut server);
        client
            .begin_release::<Infallible>(release_request())
            .unwrap();
        let mut wire = drain(&mut client, 2);
        assert!(matches!(
            event(&mut server, &mut wire),
            BorrowedAcseEvent::ReleaseRequested(_)
        ));
        fill_queue(&mut server);
        let result = if abort_reply {
            server.abort::<Infallible>(abort())
        } else {
            server
                .respond_release::<Infallible>(release_response(ReleaseResponseReason::NotFinished))
        };
        assert!(result.is_err());
        assert_eq!(server.phase(), AcsePhase::Releasing);
        discard_full_queue(&mut server);
        if abort_reply {
            server.abort::<Infallible>(abort()).unwrap();
        } else {
            server
                .respond_release::<Infallible>(release_response(ReleaseResponseReason::NotFinished))
                .unwrap();
        }
        let mut wire = drain(&mut server, 1);
        if abort_reply {
            assert!(matches!(
                event(&mut client, &mut wire),
                BorrowedAcseEvent::Aborted(_)
            ));
            assert_eq!(client.phase(), AcsePhase::Aborted);
        } else {
            assert!(matches!(
                event(&mut client, &mut wire),
                BorrowedAcseEvent::Released(_)
            ));
            assert_eq!(client.phase(), AcsePhase::Associated);
        }
    }
}
#[test]
fn invalid_upper_data_retains_bytes_and_explicit_discard_allows_next_event() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let (mut client, mut server) = pair(&mut left, &mut right, true);
    establish(&mut client, &mut server);
    let invalid = [0x62, 3, 0x80, 1, 0];
    server
        .presentation_mut()
        .queue_data::<Infallible>(pdu(&invalid))
        .unwrap();
    let mut wire = drain(&mut server, 2);
    pump(&mut client, &mut wire);
    for _ in 0..2 {
        assert_eq!(
            client.process_next::<Infallible>(),
            Err(BorrowedAcseRunnerError::UnexpectedPresentation)
        );
        assert_eq!(client.pending_apdu(), Some(&invalid[..]));
        assert_eq!(client.phase(), AcsePhase::Associated);
    }
    assert!(client.discard_pending_apdu());
    assert!(!client.discard_pending_apdu());
    server.queue_data::<Infallible>(&[0xa1, 0]).unwrap();
    let mut wire = drain(&mut server, 1);
    assert_eq!(
        event(&mut client, &mut wire),
        BorrowedAcseEvent::Data(&[0xa1, 0])
    );
}
#[test]
fn incoming_acse_quota_failure_is_retained_before_upper_state_changes() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    let mut client = BorrowedAcseRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(true),
        options(),
        DecodeLimits::default(),
        None,
        None,
        BorrowedContexts::from_slice(&contexts),
        1,
        3,
        AcseLimits::default(),
        &request(),
        left.buffers(),
    )
    .unwrap();
    let mut server = BorrowedAcseRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(true),
        DecodeLimits::default(),
        1,
        3,
        AcseLimits {
            max_apdu_size: 1,
            ..Default::default()
        },
        right.buffers(),
    )
    .unwrap();
    client.begin::<Infallible>(None, None, Some(7)).unwrap();
    let mut wire = drain(&mut client, 2);
    pump(&mut server, &mut wire);
    assert!(server.process_next::<Infallible>().unwrap().is_none());
    let mut wire = drain(&mut server, 3);
    pump(&mut client, &mut wire);
    assert!(client.process_next::<Infallible>().unwrap().is_none());
    let mut wire = drain(&mut client, 4);
    pump(&mut server, &mut wire);
    for _ in 0..2 {
        assert!(matches!(
            server.process_next::<Infallible>(),
            Err(BorrowedAcseRunnerError::Association(_))
        ));
    }
    assert_eq!(server.phase(), AcsePhase::Presentation);
    assert_eq!(
        server.presentation_mut().phase(),
        PresentationPhase::AwaitingResponse
    );
    assert_eq!(server.pending_apdu().unwrap()[0], 0x60);
    let buffers = server.into_buffers();
    assert!(buffers.application_context.iter().all(|byte| *byte == 0xa5));
}
#[test]
fn release_carrier_reason_mismatch_and_bad_abort_do_not_commit_acse() {
    for bad_abort in [false, true] {
        let mut left = Storage::new();
        let mut right = Storage::new();
        let (mut client, mut server) = pair(&mut left, &mut right, true);
        establish(&mut client, &mut server);
        let invalid = if bad_abort {
            vec![0x64, 0]
        } else {
            client
                .begin_release::<Infallible>(release_request())
                .unwrap();
            let mut wire = drain(&mut client, 2);
            assert!(matches!(
                event(&mut server, &mut wire),
                BorrowedAcseEvent::ReleaseRequested(_)
            ));
            vec![0x63, 3, 0x80, 1, 0]
        };
        if bad_abort {
            server
                .presentation_mut()
                .queue_abort::<Infallible>(pdu(&invalid))
                .unwrap();
        } else {
            server
                .presentation_mut()
                .queue_release::<Infallible>(SessionReleaseKind::NotFinished, pdu(&invalid))
                .unwrap();
        }
        let mut wire = drain(&mut server, 1);
        pump(&mut client, &mut wire);
        for _ in 0..2 {
            assert!(client.process_next::<Infallible>().is_err());
            assert_eq!(client.pending_apdu(), Some(&invalid[..]));
        }
        let phase = if bad_abort {
            AcsePhase::Associated
        } else {
            AcsePhase::Releasing
        };
        assert_eq!(client.phase(), phase);
        if bad_abort {
            assert_eq!(
                client.presentation_mut().phase(),
                PresentationPhase::Aborted
            );
        }
        assert!(client.discard_pending_apdu());
    }
}
#[test]
fn exact_outgoing_acse_scratch_capacity_error_preserves_pending_response() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    let mut client = BorrowedAcseRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(true),
        options(),
        DecodeLimits::default(),
        None,
        None,
        BorrowedContexts::from_slice(&contexts),
        1,
        3,
        AcseLimits::default(),
        &request(),
        left.buffers(),
    )
    .unwrap();
    let mut buffers = right.buffers();
    buffers.transmit_acse = &mut buffers.transmit_acse[..8];
    let mut server = BorrowedAcseRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(true),
        DecodeLimits::default(),
        1,
        3,
        AcseLimits::default(),
        buffers,
    )
    .unwrap();
    connect(&mut client, &mut server);
    let mut expected = [0; 128];
    let required = openiec61850_acse::encode_associate_response_into(
        &response(AssociateResult::Accepted),
        &mut expected,
    )
    .unwrap();
    let error = server
        .respond::<Infallible>(
            None,
            None,
            BorrowedContextResults::from_slice(&results()),
            &response(AssociateResult::Accepted),
        )
        .unwrap_err();
    assert_eq!(
        error,
        BorrowedAcseRunnerError::Association(
            openiec61850_acse::connection::BorrowedAssociationError::Encoding(
                openiec61850_acse::AcseSliceError::Output(
                    openiec61850_ber::SliceEncodeError::BufferTooSmall { required }
                )
            )
        )
    );
    assert_eq!(server.phase(), AcsePhase::AwaitingResponse);
    assert_eq!(
        server.presentation_mut().phase(),
        PresentationPhase::AwaitingResponse
    );
    assert_eq!(
        server
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pending_transmit_len(),
        0
    );
    let before = server.into_buffers();
    assert_eq!(before.transmit_acse, &[0xa5; 8]);
}

fn pump_lower(receiver: &mut BorrowedPresentationRunner<'_>, wire: &mut Wire) {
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
#[test]
fn malformed_complete_aarq_is_retained_after_lower_connect_transition() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    let mut raw = BorrowedPresentationRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(true),
        options(),
        DecodeLimits::default(),
        BorrowedConnectRequest {
            calling_selector: None,
            called_selector: None,
            contexts: BorrowedContexts::from_slice(&contexts),
            user_data: Some(pdu(&[0x60, 0])),
        },
        left.buffers().presentation,
    )
    .unwrap();
    let mut server = BorrowedAcseRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(true),
        DecodeLimits::default(),
        1,
        3,
        AcseLimits::default(),
        right.buffers(),
    )
    .unwrap();
    raw.begin::<Infallible>(None, None, Some(7)).unwrap();
    let mut wire = drain_lower(&mut raw, 1);
    pump(&mut server, &mut wire);
    assert!(server.process_next::<Infallible>().unwrap().is_none());
    let mut wire = drain(&mut server, 2);
    pump_lower(&mut raw, &mut wire);
    assert!(raw.process_next::<Infallible>().unwrap().is_none());
    let mut wire = drain_lower(&mut raw, 3);
    pump(&mut server, &mut wire);
    for _ in 0..2 {
        assert_eq!(
            server.process_next::<Infallible>(),
            Err(BorrowedAcseRunnerError::Association(
                openiec61850_acse::connection::BorrowedAssociationError::Acse(
                    openiec61850_acse::AcseError::MissingField("application context")
                )
            ))
        );
        assert_eq!(server.pending_apdu(), Some(&[0x60, 0][..]));
        assert_eq!(server.phase(), AcsePhase::Presentation);
    }
    assert_eq!(
        server.presentation_mut().phase(),
        PresentationPhase::AwaitingResponse
    );
    let buffers = server.into_buffers();
    assert!(buffers.application_context.iter().all(|byte| *byte == 0xa5));
}
#[test]
fn lower_preflight_success_is_non_destructive_and_legacy_shared_context_releases() {
    let mut left = Storage::new();
    let mut right = Storage::new();
    let syntax = [oid(&[2, 1, 1])];
    let contexts = contexts(&syntax);
    let request = BorrowedConnectRequest {
        calling_selector: None,
        called_selector: None,
        contexts: BorrowedContexts::from_slice(&contexts),
        user_data: Some(pdu(&[0x60, 0])),
    };
    {
        let mut buffers = left.buffers();
        assert!(
            BorrowedPresentationRunner::preflight_initiator::<Infallible>(
                1,
                framing(),
                512,
                session_config(false),
                options(),
                DecodeLimits::default(),
                request,
                &mut buffers.presentation
            )
            .unwrap()
                > 0
        );
    }
    assert!(left.unchanged());
    let mut client = BorrowedAcseRunner::initiator::<Infallible>(
        1,
        framing(),
        512,
        session_config(false),
        options(),
        DecodeLimits::default(),
        None,
        None,
        BorrowedContexts::from_slice(&contexts),
        1,
        1,
        AcseLimits::default(),
        &self::request(),
        left.buffers(),
    )
    .unwrap();
    let mut server = BorrowedAcseRunner::responder::<Infallible>(
        2,
        framing(),
        512,
        session_config(false),
        DecodeLimits::default(),
        1,
        1,
        AcseLimits::default(),
        right.buffers(),
    )
    .unwrap();
    establish(&mut client, &mut server);
    client
        .begin_release::<Infallible>(release_request())
        .unwrap();
    let mut wire = drain(&mut client, 2);
    assert!(matches!(
        event(&mut server, &mut wire),
        BorrowedAcseEvent::ReleaseRequested(_)
    ));
    server
        .respond_release::<Infallible>(release_response(ReleaseResponseReason::Normal))
        .unwrap();
    let mut wire = drain(&mut server, 1);
    assert!(matches!(
        event(&mut client, &mut wire),
        BorrowedAcseEvent::Released(_)
    ));
    assert_eq!(client.phase(), AcsePhase::Closed);
    assert_eq!(server.phase(), AcsePhase::Closed);
}

#[cfg(feature = "alloc")]
fn drain_owned(sender: &mut AcseRunner, chunk: usize) -> Wire {
    let mut wire = Wire {
        chunk,
        ..Default::default()
    };
    while sender
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut()
        .pending_transmit_len()
        > 0
    {
        sender
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_transmit(&mut wire, context())
            .unwrap();
    }
    wire
}
#[cfg(feature = "alloc")]
fn consume_owned(receiver: &mut AcseRunner, wire: &mut Wire) -> Option<AcseEvent> {
    loop {
        if let Some(event) = receiver.process_next::<Infallible>().unwrap() {
            return Some(event);
        }
        if receiver
            .presentation_mut()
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
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "bidirectional complete core/owned interoperation, including MMS and legacy shared-context regression"
)]
fn complete_core_owned_interoperation_in_both_directions_and_profiles() {
    use openiec61850_acse::{
        AssociateRequest, AssociateResponse, Authentication, AuthenticationValue, External,
        ReleaseRequest, ReleaseResponse,
    };
    let context = request().application_context.to_owned();
    let mechanism = oid(&[2, 2, 3, 1]).to_owned();
    let transfer = oid(&[2, 1, 1]).to_owned();
    let context_definitions = [
        ContextDefinition {
            identifier: 1,
            abstract_syntax: oid(&[2, 2, 1, 0, 1]).to_owned(),
            transfer_syntaxes: vec![transfer.clone()],
        },
        ContextDefinition {
            identifier: 3,
            abstract_syntax: oid(&[1, 0, 9506, 2, 1]).to_owned(),
            transfer_syntaxes: vec![transfer.clone()],
        },
    ];
    let results = [ContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(transfer),
        provider_reason: None,
    }];
    let context_results = [results[0].clone(), results[0].clone()];
    let information = [External {
        direct_reference: None,
        indirect_reference: Some(3),
        single_asn1_type: &[0xa8, 0],
    }];
    for mms in [true, false] {
        let data_context = if mms { 3 } else { 1 };
        let mut storage = Storage::new();
        let syntax = [oid(&[2, 1, 1])];
        let definitions = contexts(&syntax);
        let mut core = BorrowedAcseRunner::initiator::<Infallible>(
            1,
            framing(),
            512,
            session_config(mms),
            options(),
            DecodeLimits::default(),
            None,
            None,
            BorrowedContexts::from_slice(&definitions),
            1,
            data_context,
            AcseLimits::default(),
            &request(),
            storage.buffers(),
        )
        .unwrap();
        let mut owned = AcseRunner::responder::<Infallible>(
            2,
            framing(),
            512,
            session_config(mms),
            DecodeLimits::default(),
            1,
            data_context,
            AcseLimits::default(),
        )
        .unwrap();
        core.begin::<Infallible>(None, None, Some(7)).unwrap();
        let mut wire = drain(&mut core, 1);
        assert!(consume_owned(&mut owned, &mut wire).is_none());
        let mut wire = drain_owned(&mut owned, 2);
        pump(&mut core, &mut wire);
        assert!(core.process_next::<Infallible>().unwrap().is_none());
        let mut wire = drain(&mut core, 3);
        let request = consume_owned(&mut owned, &mut wire).expect("AARQ");
        assert!(matches!(
            request,
            AcseEvent::AssociateRequest {
                authentication_present: true,
                ..
            }
        ));
        let summary = format!("{request:#?}");
        assert!(summary.contains("authentication_present: true"));
        assert!(!summary.contains("encoded_apdu:"));
        assert!(!summary.contains("user_information:"));
        owned
            .respond::<Infallible>(
                Some(&[3, 4]),
                None,
                &context_results,
                AssociateResponse {
                    application_context: &context,
                    result: AssociateResult::Accepted,
                    diagnostic: AssociateDiagnostic::User(0),
                    responding: None,
                    authentication: None,
                    application_context_names: &[],
                    implementation_information: None,
                    user_information: &information,
                },
            )
            .unwrap();
        let mut wire = drain_owned(&mut owned, 1);
        assert!(matches!(
            event(&mut core, &mut wire),
            BorrowedAcseEvent::AssociateResponse { .. }
        ));
        core.queue_data::<Infallible>(&[0xa0, 0]).unwrap();
        let mut wire = drain(&mut core, 2);
        assert_eq!(
            consume_owned(&mut owned, &mut wire),
            Some(AcseEvent::Data(vec![0xa0, 0]))
        );
        owned.queue_data::<Infallible>(&[0xa1, 0]).unwrap();
        let mut wire = drain_owned(&mut owned, 3);
        assert_eq!(
            event(&mut core, &mut wire),
            BorrowedAcseEvent::Data(&[0xa1, 0])
        );
        core.begin_release::<Infallible>(release_request()).unwrap();
        let mut wire = drain(&mut core, 1);
        assert!(matches!(
            consume_owned(&mut owned, &mut wire),
            Some(AcseEvent::ReleaseRequested { .. })
        ));
        owned
            .respond_release::<Infallible>(ReleaseResponse {
                reason: Some(ReleaseResponseReason::Normal),
                user_information: &[],
            })
            .unwrap();
        let mut wire = drain_owned(&mut owned, 2);
        assert!(matches!(
            event(&mut core, &mut wire),
            BorrowedAcseEvent::Released(_)
        ));
        assert_eq!(core.phase(), AcsePhase::Closed);
        assert_eq!(owned.phase(), AcsePhase::Closed);

        let mut storage = Storage::new();
        let mut core = BorrowedAcseRunner::responder::<Infallible>(
            2,
            framing(),
            512,
            session_config(mms),
            DecodeLimits::default(),
            1,
            data_context,
            AcseLimits::default(),
            storage.buffers(),
        )
        .unwrap();
        let mut owned = AcseRunner::initiator::<Infallible>(
            1,
            framing(),
            512,
            session_config(mms),
            options(),
            DecodeLimits::default(),
            None,
            None,
            &context_definitions,
            1,
            data_context,
            AcseLimits::default(),
            AssociateRequest {
                application_context: &context,
                called: None,
                calling: None,
                authentication: Some(Authentication {
                    mechanism: &mechanism,
                    value: AuthenticationValue::Charstring(b"policy"),
                }),
                application_context_names: &[],
                implementation_information: None,
                user_information: &information,
            },
        )
        .unwrap();
        owned.begin::<Infallible>(None, None, Some(7)).unwrap();
        let mut wire = drain_owned(&mut owned, 1);
        pump(&mut core, &mut wire);
        assert!(core.process_next::<Infallible>().unwrap().is_none());
        let mut wire = drain(&mut core, 2);
        assert!(consume_owned(&mut owned, &mut wire).is_none());
        let mut wire = drain_owned(&mut owned, 3);
        assert!(matches!(
            event(&mut core, &mut wire),
            BorrowedAcseEvent::AssociateRequest { .. }
        ));
        core.respond::<Infallible>(
            Some(&[3, 4]),
            None,
            BorrowedContextResults::from_slice(&self::results()),
            &response(AssociateResult::Accepted),
        )
        .unwrap();
        let mut wire = drain(&mut core, 1);
        assert!(matches!(
            consume_owned(&mut owned, &mut wire),
            Some(AcseEvent::AssociateResponse {
                result: AssociateResult::Accepted,
                ..
            })
        ));
        owned.queue_data::<Infallible>(&[0xa0, 0]).unwrap();
        let mut wire = drain_owned(&mut owned, 2);
        assert_eq!(
            event(&mut core, &mut wire),
            BorrowedAcseEvent::Data(&[0xa0, 0])
        );
        owned
            .begin_release::<Infallible>(ReleaseRequest {
                reason: Some(ReleaseRequestReason::Normal),
                user_information: &[],
            })
            .unwrap();
        let mut wire = drain_owned(&mut owned, 3);
        assert!(matches!(
            event(&mut core, &mut wire),
            BorrowedAcseEvent::ReleaseRequested(_)
        ));
        core.respond_release::<Infallible>(release_response(ReleaseResponseReason::NotFinished))
            .unwrap();
        let mut wire = drain(&mut core, 1);
        assert!(matches!(
            consume_owned(&mut owned, &mut wire),
            Some(AcseEvent::Released {
                reason: Some(ReleaseResponseReason::NotFinished),
                ..
            })
        ));
        assert_eq!(core.phase(), AcsePhase::Associated);
        assert_eq!(owned.phase(), AcsePhase::Associated);
        core.abort::<Infallible>(abort()).unwrap();
        let mut wire = drain(&mut core, 2);
        assert!(matches!(
            consume_owned(&mut owned, &mut wire),
            Some(AcseEvent::Aborted { .. })
        ));
        assert_eq!(core.phase(), AcsePhase::Aborted);
        assert_eq!(owned.phase(), AcsePhase::Aborted);
    }
}
