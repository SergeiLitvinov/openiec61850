use super::*;
use openiec61850_acse::ReleaseResponseReason;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

#[derive(Default)]
struct Direction {
    bytes: VecDeque<u8>,
    eof: bool,
}
#[derive(Default)]
pub(super) struct Stats {
    pub(super) drops: Cell<usize>,
    shutdowns: Cell<usize>,
    pub(super) writes: Cell<usize>,
    pub(super) fail_shutdown: Cell<bool>,

    pub(super) pending_shutdown: Cell<bool>,
}
pub(super) struct Pipe {
    input: Rc<RefCell<Direction>>,
    output: Rc<RefCell<Direction>>,
    stats: Rc<Stats>,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.stats.drops.set(self.stats.drops.get() + 1);
        self.output.borrow_mut().eof = true;
    }
}
impl ByteStream for Pipe {
    type Error = std::io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        let mut input = self.input.borrow_mut();
        let count = output.len().min(3).min(input.bytes.len());
        for byte in &mut output[..count] {
            *byte = input.bytes.pop_front().unwrap();
        }
        Ok(if count > 0 {
            ReceiveStatus::Data(count)
        } else if input.eof {
            ReceiveStatus::EndOfStream
        } else {
            ReceiveStatus::WouldBlock
        })
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let count = input.len().min(2);
        self.output.borrow_mut().bytes.extend(&input[..count]);
        self.stats.writes.set(self.stats.writes.get() + 1);
        Ok(TransmitStatus::Data(count))
    }
    fn poll_shutdown_write(
        &mut self,
    ) -> Result<openiec61850_platform::ShutdownStatus, Self::Error> {
        if self.stats.pending_shutdown.get() {
            Ok(openiec61850_platform::ShutdownStatus::Pending { pending_octets: 1 })
        } else {
            self.shutdown_write()?;
            Ok(openiec61850_platform::ShutdownStatus::Complete)
        }
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        if self.stats.fail_shutdown.get() {
            return Err(std::io::Error::other("injected shutdown failure"));
        }
        self.stats.shutdowns.set(self.stats.shutdowns.get() + 1);
        self.output.borrow_mut().eof = true;
        Ok(())
    }
}
pub(super) fn context() -> OperationContext<'static> {
    OperationContext::new(100, &Clock, &NeverCancel)
}
pub(super) fn unassociated(start: bool) -> (MmsConnection<Pipe>, MmsConnection<Pipe>, Rc<Stats>) {
    unassociated_with_responder(start, responder())
}

pub(super) fn unassociated_with_responder(
    start: bool,
    server_runner: MmsRunner,
) -> (MmsConnection<Pipe>, MmsConnection<Pipe>, Rc<Stats>) {
    let c2s = Rc::new(RefCell::new(Direction::default()));
    let s2c = Rc::new(RefCell::new(Direction::default()));
    let stats = Rc::new(Stats::default());
    let mut runner = initiator();
    if start {
        runner.begin::<std::io::Error>(None, None, Some(8)).unwrap();
    }
    let client = MmsConnection::new(
        Pipe {
            input: s2c.clone(),
            output: c2s.clone(),
            stats: stats.clone(),
        },
        runner,
    );
    let server = MmsConnection::new(
        Pipe {
            input: c2s,
            output: s2c,
            stats: Rc::new(Stats::default()),
        },
        server_runner,
    );
    (client, server, stats)
}
fn pair() -> (MmsConnection<Pipe>, MmsConnection<Pipe>, Rc<Stats>) {
    let (mut client, mut server, stats) = unassociated(true);
    for _ in 0..10000 {
        if matches!(
            client.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::Associated(_))
        ) {
            return (client, server, stats);
        }
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. })
        ) {
            let app = oid(&[1, 0, 9506, 2, 3]);
            let results = [1, 3].map(|_| ContextResult {
                result: ContextResultKind::Acceptance,
                transfer_syntax: Some(oid(&[2, 1, 1])),
                provider_reason: None,
            });
            server
                .respond_association(
                    None,
                    None,
                    &results,
                    AssociateResponse {
                        application_context: &app,
                        result: AssociateResult::Accepted,
                        diagnostic: AssociateDiagnostic::User(0),
                        responding: None,
                        authentication: None,
                        application_context_names: &[],
                        implementation_information: None,
                        user_information: &[],
                    },
                )
                .unwrap();
        }
    }
    panic!("association did not complete");
}

#[test]
fn stopped_pump_keeps_a_complete_buffered_file_request_for_resume() {
    use crate::file_service::{self as wire, FileLimits, FileName};
    use openiec61850_platform::OperationStop;

    let (mut client, mut server, _) = pair();
    let source = FileName {
        components: vec![b"source"],
    };
    let destination = FileName {
        components: vec![b"destination"],
    };
    let limits = FileLimits::default();
    client
        .runner_mut()
        .queue_obtain_file::<std::io::Error>(7, 90, &source, &destination, limits)
        .unwrap();
    while client.flush_transmit(context()).unwrap() == TpktTransmitStatus::Progress {}
    let retained = {
        let MmsConnection { stream, runner, .. } = &mut server;
        let framing = runner
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut();
        while framing.pump_receive(stream, context()).unwrap() == TpktReceiveStatus::Progress {}
        framing.pending_receive_len()
    };
    assert!(retained > 4);
    let cancelled = CancellationToken::default();
    cancelled.cancel();
    for (stopped, expected) in [
        (
            OperationContext::new(0, &Clock, &NeverCancel),
            OperationStop::DeadlineElapsed,
        ),
        (
            OperationContext::new(100, &Clock, &cancelled),
            OperationStop::Cancelled,
        ),
    ] {
        assert_eq!(
            server.pump(stopped, 1).unwrap_err().operation_stop(),
            Some(expected)
        );
    }
    let MmsPumpStatus::Event(MmsEvent::Data(bytes)) = server.pump(context(), 1).unwrap() else {
        panic!("buffered ObtainFile request");
    };
    assert_eq!(
        wire::decode_file_request_borrowed(&bytes, limits).unwrap(),
        (
            7,
            wire::BorrowedFileRequest::Obtain {
                source: wire::BorrowedFileName::from_slice(&source.components),
                destination: wire::BorrowedFileName::from_slice(&destination.components),
            }
        ),
    );
    assert_eq!(
        server.pump(context(), 1).unwrap(),
        MmsPumpStatus::WouldBlock
    );
}
fn complete(close: &mut MmsClientClose<Pipe>, server: &mut MmsConnection<Pipe>) {
    let mut release = false;
    let mut shutdown = false;
    for _ in 0..10000 {
        if close.poll(context(), 1).unwrap() == ClientCloseStatus::Closed {
            return;
        }
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
        ) {
            server
                .runner_mut()
                .respond_release::<std::io::Error>(None)
                .unwrap();
            release = true;
        }
        if release && !shutdown {
            shutdown = server.shutdown_write().unwrap() == MmsShutdownStatus::Shutdown;
        }
    }
    panic!("close did not complete");
}
#[test]
fn polling_conclude_recovers_only_after_a_valid_refusal() {
    use crate::error_pdu::{ConcludeErrorEncoding, ErrorClass, ServiceError};
    use crate::runner::MmsRunnerError;

    for encoding in [
        ConcludeErrorEncoding::Standard,
        ConcludeErrorEncoding::PrimitiveTagCompatibility,
    ] {
        let (client, mut server, stats) = pair();
        let mut close = MmsClientClose::with_conclude(client, 80);
        let mut requested = false;
        let mut finished = false;
        for _ in 0..10000 {
            match close.poll(context(), 1) {
                Ok(ClientCloseStatus::Progress | ClientCloseStatus::WouldBlock) => {}
                Ok(ClientCloseStatus::ConcludeRefused)
                    if encoding == ConcludeErrorEncoding::Standard =>
                {
                    finished = true;
                    break;
                }
                Err(ClientCloseError::Connection(MmsConnectionError::Runner(
                    MmsRunnerError::InvalidConcludePdu,
                ))) if encoding == ConcludeErrorEncoding::PrimitiveTagCompatibility => {
                    finished = true;
                    break;
                }
                other => panic!("unexpected close outcome: {other:?}"),
            }
            match server.pump(context(), 1).unwrap() {
                MmsPumpStatus::Event(MmsEvent::ConcludeRequested) => {
                    assert!(!requested);
                    requested = true;
                    server
                        .runner_mut()
                        .reject_conclude_with_encoding::<std::io::Error>(
                            ServiceError {
                                error_class: ErrorClass { class: 9, value: 1 },
                                additional_code: None,
                                additional_description: None,
                                service_specific_information: None,
                            },
                            encoding,
                        )
                        .unwrap();
                }
                MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
                other => panic!("unexpected server outcome: {other:?}"),
            }
        }
        assert!(requested && finished);
        assert_eq!(stats.shutdowns.get(), 0);
        let writes = stats.writes.get();
        if encoding == ConcludeErrorEncoding::Standard {
            assert_eq!(stats.drops.get(), 0);
            let (mut client, error) = close.take_conclude_refusal().unwrap();
            assert_eq!(error.error_class, ErrorClass { class: 9, value: 1 });
            assert!(close.take_conclude_refusal().is_none());
            assert_eq!(
                close.poll(context(), 1000).unwrap(),
                ClientCloseStatus::ConcludeRefused
            );
            assert_eq!(stats.writes.get(), writes);
            client
                .runner_mut()
                .queue_identify::<std::io::Error>(7, 70)
                .unwrap();
            let mut received = false;
            for _ in 0..1000 {
                client.pump(context(), 1).unwrap();
                if let MmsPumpStatus::Event(MmsEvent::Data(data)) =
                    server.pump(context(), 1).unwrap()
                {
                    assert_eq!(decode_confirmed_request(&data).unwrap().invoke_id, 7);
                    received = true;
                    break;
                }
            }
            assert!(
                received,
                "the recovered association must carry another MMS request"
            );
            client
                .runner_mut()
                .cancel_operation::<std::io::Error>(7)
                .unwrap();
            complete(&mut MmsClientClose::new(client, 80), &mut server);
        } else {
            assert!(close.take_conclude_refusal().is_none());
            assert!(matches!(
                close.poll(context(), 1000),
                Err(ClientCloseError::AlreadyFailed)
            ));
            assert_eq!(stats.writes.get(), writes);
        }
        assert_eq!(stats.drops.get(), 1);
    }
}

#[test]
fn polling_conclude_reports_require_opt_in_and_respect_bounds_and_deadline() {
    use crate::runner::MmsRunnerError;
    use crate::variable_access::{AccessResult, information_report::InformationReportLimits};
    use openiec61850_platform::OperationStop;

    const REPORT: &[u8] = b"\xa3\x11\xa0\x0f\xa1\x08\x80\x06events\xa0\x03\x83\x01\x01";
    for capacity in [None, Some(REPORT.len() - 1), Some(REPORT.len())] {
        let (client, mut server, stats) = pair();
        let mut close = match capacity {
            None => MmsClientClose::with_conclude(client, 80),
            Some(max_pdu_size) => MmsClientClose::with_conclude_and_reports(
                client,
                80,
                InformationReportLimits {
                    max_pdu_size,
                    ..Default::default()
                },
            ),
        };
        server
            .runner_mut()
            .queue_data::<std::io::Error>(REPORT)
            .unwrap();
        let mut outcome = None;
        for _ in 0..10000 {
            match close.poll(context(), 79) {
                Ok(ClientCloseStatus::Progress | ClientCloseStatus::WouldBlock) => {}
                result => {
                    outcome = Some(result);
                    break;
                }
            }
            assert!(matches!(
                server.pump(context(), 79).unwrap(),
                MmsPumpStatus::Progress
                    | MmsPumpStatus::WouldBlock
                    | MmsPumpStatus::Event(MmsEvent::ConcludeRequested)
            ));
        }
        let writes = stats.writes.get();
        match (capacity, outcome.expect("report must reach the client")) {
            (None, Err(ClientCloseError::Unexpected(event))) => {
                assert!(matches!(*event, MmsPumpStatus::Event(MmsEvent::Data(_))));
            }
            (
                Some(limit),
                Err(ClientCloseError::Connection(MmsConnectionError::Runner(
                    MmsRunnerError::VariableAccess(_),
                ))),
            ) if limit < REPORT.len() => {}
            (Some(limit), Ok(ClientCloseStatus::InformationReport(report)))
                if limit == REPORT.len() =>
            {
                assert_eq!(stats.drops.get(), 0);
                assert!(matches!(
                    close.poll(context(), 80),
                    Err(ClientCloseError::Stopped(OperationStop::DeadlineElapsed))
                ));
                assert_eq!(
                    report.as_borrowed().results,
                    [AccessResult::Success(crate::data::Data::Boolean(true))]
                );
            }
            other => panic!("unexpected report outcome: {other:?}"),
        }
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.shutdowns.get(), 0);
        assert_eq!(stats.drops.get(), 1);
    }
}

#[test]
fn polling_conclude_stops_on_cancellation_or_eof_while_waiting_for_response() {
    use openiec61850_platform::OperationStop;

    for cancel in [false, true] {
        let (client, mut server, stats) = pair();
        let mut close = MmsClientClose::with_conclude(client, 80);
        let mut requested = false;
        for _ in 0..10000 {
            assert!(matches!(
                close.poll(context(), 1).unwrap(),
                ClientCloseStatus::Progress | ClientCloseStatus::WouldBlock
            ));
            if matches!(
                server.pump(context(), 1).unwrap(),
                MmsPumpStatus::Event(MmsEvent::ConcludeRequested)
            ) {
                requested = true;
                break;
            }
        }
        assert!(requested);
        let writes = stats.writes.get();
        if cancel {
            let cancellation = CancellationToken::default();
            cancellation.cancel();
            assert!(matches!(
                close.poll(OperationContext::new(100, &Clock, &cancellation), 2),
                Err(ClientCloseError::Stopped(OperationStop::Cancelled))
            ));
        } else {
            server.shutdown_write().unwrap();
            assert!(matches!(
                close.poll(context(), 2),
                Err(ClientCloseError::Unexpected(event)) if *event == MmsPumpStatus::EndOfStream
            ));
        }
        assert!(matches!(
            close.poll(context(), 3),
            Err(ClientCloseError::AlreadyFailed)
        ));
        assert!(close.take_conclude_refusal().is_none());
        assert_eq!(stats.shutdowns.get(), 0);
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.drops.get(), 1);
    }
}

#[test]
fn polling_conclude_preserves_deadline_and_cannot_recover_after_release_refusal() {
    use openiec61850_platform::OperationStop;

    for refuse in [false, true] {
        let (client, mut server, stats) = pair();
        let mut close = MmsClientClose::with_conclude(client, 80);
        let mut released = false;
        for _ in 0..10000 {
            assert!(matches!(
                close.poll(context(), 79).unwrap(),
                ClientCloseStatus::Progress | ClientCloseStatus::WouldBlock
            ));
            match server.pump(context(), 79).unwrap() {
                MmsPumpStatus::Event(MmsEvent::ConcludeRequested) => {
                    server
                        .runner_mut()
                        .respond_conclude::<std::io::Error>()
                        .unwrap();
                }
                MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. }) => {
                    released = true;
                    break;
                }
                MmsPumpStatus::Progress | MmsPumpStatus::WouldBlock => {}
                other => panic!("unexpected server outcome: {other:?}"),
            }
        }
        assert!(released);
        let writes = stats.writes.get();
        if refuse {
            server
                .runner_mut()
                .respond_release::<std::io::Error>(Some(ReleaseResponseReason::NotFinished))
                .unwrap();
            let mut failure = None;
            for _ in 0..10000 {
                server.pump(context(), 79).unwrap();
                if let Err(error) = close.poll(context(), 79) {
                    failure = Some(error);
                    break;
                }
            }
            assert!(matches!(
                failure,
                Some(ClientCloseError::Unexpected(event))
                    if matches!(*event, MmsPumpStatus::Event(MmsEvent::ReleaseRefused))
            ));
        } else {
            assert!(matches!(
                close.poll(context(), 80),
                Err(ClientCloseError::Stopped(OperationStop::DeadlineElapsed))
            ));
        }
        assert!(close.take_refused_connection().is_none());
        assert!(close.take_conclude_refusal().is_none());
        assert_eq!(stats.shutdowns.get(), 0);
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.drops.get(), 1);
    }
}

#[test]
fn fragmented_release_waits_for_eof_and_drops_once() {
    let (client, mut server, stats) = pair();
    let mut close = MmsClientClose::new(client, 80);
    let mut replied = false;
    for _ in 0..10000 {
        assert_ne!(close.poll(context(), 1).unwrap(), ClientCloseStatus::Closed);
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
        ) {
            server
                .runner_mut()
                .respond_release::<std::io::Error>(None)
                .unwrap();
            replied = true;
        }
        if stats.shutdowns.get() == 1 {
            break;
        }
    }
    assert!(replied);
    assert_eq!(stats.shutdowns.get(), 1);
    assert_eq!(stats.drops.get(), 0);
    assert_eq!(
        close.poll(context(), 1).unwrap(),
        ClientCloseStatus::WouldBlock
    );
    server.shutdown_write().unwrap();
    for _ in 0..100 {
        if close.poll(context(), 1).unwrap() == ClientCloseStatus::Closed {
            break;
        }
    }
    assert_eq!(stats.drops.get(), 1);
    let writes = stats.writes.get();
    assert_eq!(
        close.poll(context(), 1000).unwrap(),
        ClientCloseStatus::Closed
    );
    assert_eq!(stats.writes.get(), writes);
    assert_eq!(stats.shutdowns.get(), 1);
}
#[test]
fn refusal_recovers_a_usable_connection_then_closes() {
    let (client, mut server, stats) = pair();
    let mut close = MmsClientClose::new(client, 80);
    for _ in 0..10000 {
        if close.poll(context(), 1).unwrap() == ClientCloseStatus::Refused {
            break;
        }
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
        ) {
            server
                .runner_mut()
                .respond_release::<std::io::Error>(Some(ReleaseResponseReason::NotFinished))
                .unwrap();
        }
    }
    assert_eq!(
        close.poll(context(), 1000).unwrap(),
        ClientCloseStatus::Refused
    );
    assert_eq!(stats.shutdowns.get(), 0);
    let mut client = close.take_refused_connection().expect("refused connection");
    assert!(close.take_refused_connection().is_none());
    client
        .runner_mut()
        .queue_identify::<std::io::Error>(7, 70)
        .unwrap();
    let mut received = false;
    for _ in 0..1000 {
        client.pump(context(), 1).unwrap();
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            assert_eq!(decode_confirmed_request(&data).unwrap().invoke_id, 7);
            received = true;
            break;
        }
    }
    assert!(received);
    client
        .runner_mut()
        .cancel_operation::<std::io::Error>(7)
        .unwrap();
    let mut close = MmsClientClose::new(client, 80);
    complete(&mut close, &mut server);
    assert_eq!(stats.drops.get(), 1);
}
#[test]
fn deadline_cancellation_eof_and_shutdown_failure_are_terminal() {
    for mode in 0..4 {
        let (client, mut server, stats) = pair();
        let mut close = MmsClientClose::new(client, 80);
        let cancellation = CancellationToken::default();
        let result = match mode {
            0 => close.poll(context(), 80),
            1 => {
                cancellation.cancel();
                close.poll(OperationContext::new(100, &Clock, &cancellation), 1)
            }
            2 => {
                server.shutdown_write().unwrap();
                close.poll(context(), 1).unwrap();
                close.poll(context(), 1)
            }
            _ => {
                stats.fail_shutdown.set(true);
                let mut error = None;
                for _ in 0..10000 {
                    match close.poll(context(), 1) {
                        Ok(_) => {}
                        Err(err) => {
                            error = Some(err);
                            break;
                        }
                    }
                    if matches!(
                        server.pump(context(), 1).unwrap(),
                        MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. })
                    ) {
                        server
                            .runner_mut()
                            .respond_release::<std::io::Error>(None)
                            .unwrap();
                    }
                }
                Err(error.expect("shutdown failure"))
            }
        };
        match (mode, result.unwrap_err()) {
            (
                0,
                ClientCloseError::Stopped(openiec61850_platform::OperationStop::DeadlineElapsed),
            )
            | (1, ClientCloseError::Stopped(openiec61850_platform::OperationStop::Cancelled))
            | (2, ClientCloseError::Unexpected(_))
            | (3, ClientCloseError::Connection(MmsConnectionError::Shutdown(_))) => {}
            _ => panic!("wrong close failure"),
        }
        assert_eq!(stats.drops.get(), 1);
        assert!(matches!(
            close.poll(context(), 1),
            Err(ClientCloseError::AlreadyFailed)
        ));
        assert!(close.take_refused_connection().is_none());
    }
}

#[test]
fn stalled_release_deadline_cannot_be_extended_and_cancel_drops_in_flight() {
    for cancel in [false, true] {
        let (client, _silent_server, stats) = pair();
        let mut close = MmsClientClose::new(client, 20);
        assert_eq!(
            close.poll(context(), 1).unwrap(),
            ClientCloseStatus::Progress
        );
        close.poll(context(), 2).unwrap();
        assert_eq!(stats.drops.get(), 0);
        let writes = stats.writes.get();
        let cancellation = CancellationToken::default();
        if cancel {
            cancellation.cancel();
        }
        let result = close.poll(OperationContext::new(1000, &Clock, &cancellation), 20);
        let expected = if cancel {
            openiec61850_platform::OperationStop::Cancelled
        } else {
            openiec61850_platform::OperationStop::DeadlineElapsed
        };
        assert!(matches!(result, Err(ClientCloseError::Stopped(stop)) if stop == expected));
        assert_eq!(stats.drops.get(), 1);
        assert_eq!(stats.writes.get(), writes);
        assert_eq!(stats.shutdowns.get(), 0);
    }
}

#[test]
fn connect_driver_hands_off_negotiated_connection_for_read_and_close() {
    let (client, mut server, stats) = unassociated(false);
    let (stream, runner) = client.into_parts();
    let mut connecting =
        MmsClientConnect::new(stream, runner, ClientConnectOptions::default(), 80).unwrap();
    assert!(connecting.take_associated_connection().is_none());
    for _ in 0..10000 {
        if connecting.poll(context(), 1).unwrap() == ClientConnectStatus::Associated {
            break;
        }
        if matches!(
            server.pump(context(), 1).unwrap(),
            MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. })
        ) {
            answer_association(&mut server, true);
        }
    }
    let writes = stats.writes.get();
    assert_eq!(
        connecting.poll(context(), 1000).unwrap(),
        ClientConnectStatus::Associated
    );
    assert_eq!(stats.writes.get(), writes);
    let (mut client, negotiated) = connecting.take_associated_connection().expect("associated");
    assert_eq!(negotiated.max_outstanding_calling, 1);
    assert_eq!(negotiated.version, 1);
    assert!(connecting.take_associated_connection().is_none());
    drop(connecting);
    assert_eq!(stats.drops.get(), 0);
    let limits = VariableAccessLimits::default();
    client
        .runner_mut()
        .queue_read::<std::io::Error>(
            7,
            70,
            &ReadRequest {
                specification_with_result: false,
                variables: VariableAccess::ListOfVariables(vec![ObjectName::VmdSpecific(b"value")]),
            },
            limits,
        )
        .unwrap();
    let mut read = false;
    for _ in 0..10000 {
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = server.pump(context(), 1).unwrap() {
            assert_eq!(decode_read_request(&data).unwrap().0, 7);
            let mut response = Vec::new();
            encode_read_response(
                7,
                &ReadResponse {
                    results: vec![AccessResult::Success(Data::Boolean(false))],
                },
                &mut response,
            )
            .unwrap();
            server
                .runner_mut()
                .queue_data::<std::io::Error>(&response)
                .unwrap();
        }
        if let MmsPumpStatus::Event(MmsEvent::Data(data)) = client.pump(context(), 1).unwrap() {
            assert_eq!(
                client
                    .runner_mut()
                    .accept_read_response::<std::io::Error>(&data, 1, limits)
                    .unwrap(),
                vec![ReadResult::Success(OwnedData::Boolean(false))]
            );
            read = true;
            break;
        }
    }
    assert!(read);
    let mut close = MmsClientClose::new(client, 80);
    complete(&mut close, &mut server);
    assert_eq!(stats.drops.get(), 1);
}

pub(super) fn answer_association(server: &mut MmsConnection<Pipe>, accepted: bool) {
    let app = oid(&[1, 0, 9506, 2, 3]);
    let results = [1, 3].map(|_| ContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(oid(&[2, 1, 1])),
        provider_reason: None,
    });
    server
        .respond_association(
            None,
            None,
            &results,
            AssociateResponse {
                application_context: &app,
                result: if accepted {
                    AssociateResult::Accepted
                } else {
                    AssociateResult::RejectedPermanent
                },
                diagnostic: AssociateDiagnostic::User(i64::from(!accepted)),
                responding: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
        )
        .unwrap();
}

#[test]
fn connect_rejection_eof_malformed_input_and_stops_drop_transport() {
    for mode in 0..5 {
        let (client, mut server, stats) = unassociated(false);
        let (stream, runner) = client.into_parts();
        let mut connecting =
            MmsClientConnect::new(stream, runner, ClientConnectOptions::default(), 20).unwrap();
        connecting.poll(context(), 1).unwrap(); // begin transmitting CR
        let cancellation = CancellationToken::default();
        let result = match mode {
            0 => connecting.poll(OperationContext::new(1000, &Clock, &NeverCancel), 20),
            1 => {
                cancellation.cancel();
                connecting.poll(OperationContext::new(100, &Clock, &cancellation), 1)
            }
            _ => {
                if mode == 2 {
                    server.shutdown_write().unwrap();
                }
                if mode == 3 {
                    server.stream.output.borrow_mut().bytes.extend([3, 1, 0, 7]);
                }
                let mut failure = None;
                for _ in 0..10000 {
                    match connecting.poll(context(), 1) {
                        Err(error) => {
                            failure = Some(error);
                            break;
                        }
                        Ok(outcome) => assert_ne!(outcome, ClientConnectStatus::Associated),
                    }
                    if mode == 4
                        && matches!(
                            server.pump(context(), 1).unwrap(),
                            MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. })
                        )
                    {
                        answer_association(&mut server, false);
                    }
                }
                Err(failure.expect("terminal failure"))
            }
        };
        match (mode, result.unwrap_err()) {
            (
                0,
                ClientConnectError::Stopped(openiec61850_platform::OperationStop::DeadlineElapsed),
            )
            | (1, ClientConnectError::Stopped(openiec61850_platform::OperationStop::Cancelled))
            | (2, ClientConnectError::Unexpected(_))
            | (3, ClientConnectError::Connection(_))
            | (4, ClientConnectError::Rejected) => {}
            _ => panic!("wrong connect failure"),
        }
        assert_eq!(stats.drops.get(), 1);
        assert!(connecting.take_associated_connection().is_none());
        let writes = stats.writes.get();
        assert!(matches!(
            connecting.poll(context(), 1),
            Err(ClientConnectError::AlreadyFailed)
        ));
        assert_eq!(stats.writes.get(), writes);
    }
}

#[test]
fn invalid_connect_proposal_drops_stream_without_io() {
    let (client, _server, stats) = unassociated(false);
    let (stream, runner) = client.into_parts();
    assert!(matches!(
        MmsClientConnect::new(
            stream,
            runner,
            ClientConnectOptions {
                tpdu_size_exponent: Some(6),
                ..ClientConnectOptions::default()
            },
            80
        ),
        Err(ClientConnectError::Configure(_))
    ));
    assert_eq!(stats.drops.get(), 1);
    assert_eq!(stats.writes.get(), 0);
    // Invalid configuration must be diagnosed before any TCP connect attempt.
    assert!(matches!(
        StdMmsClientConnect::connect(
            "127.0.0.1:0".parse().unwrap(),
            context(),
            initiator(),
            ClientConnectOptions {
                tpdu_size_exponent: Some(6),
                ..ClientConnectOptions::default()
            }
        ),
        Err(ClientConnectError::Configure(_))
    ));
}
