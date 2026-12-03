//! Injected listener ownership, admission and deadline regressions.
use super::*;
use crate::authorization::{AuthorizationDecision, AuthorizationRequest};
use crate::fixed_model::FixedModelLimits;
use openiec61850_mms::{BitString, server::ServerPolicy, stack::MmsStackConfig};
use openiec61850_platform::{
    AcceptStatus, CancellationToken, MonotonicClock, NeverCancel, ReceiveStatus, TransmitStatus,
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    convert::Infallible,
    rc::Rc,
};
mod live;

struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}
fn context() -> OperationContext<'static> {
    OperationContext::new(10_000, &Clock, &NeverCancel)
}

fn limits() -> FixedServerLimits {
    FixedServerLimits {
        admission: AdmissionLimits {
            max_connections: 2,
            max_handshakes: 2,
            max_buffered_octets: 16 * 1024 * 1024,
        },
        buffered_octets_per_connection: 8 * 1024 * 1024,
        handshake_timeout_ms: 100,
        association_timeout_ms: 1_000,
        close_timeout_ms: 50,
    }
}
fn model() -> FixedMmsModel {
    FixedMmsModel::new_variables(b"test", b"model", b"1", vec![], FixedModelLimits::default())
        .unwrap()
}
fn responder<E>(files: bool) -> Result<MmsRunner, MmsRunnerError<E>> {
    let services = crate::services::ServerServices::fixed_model(files);
    let bits = BitString {
        unused_bits: 4,
        bytes: &[0xf0],
    };
    MmsStackConfig::default().responder(
        1,
        ServerPolicy {
            max_confirmed_pdu_size: 1024,
            local_detail_called: files.then_some(512),
            max_outstanding_calling: 2,
            max_outstanding_called: 1,
            max_nesting_level: Some(8),
            version: 1,
            parameter_cbb: bits,
            services_supported: services.bit_string(),
        },
    )
}
#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent injected authentication, authorization and lifecycle faults"
)]
struct Application {
    events: RefCell<Vec<ServerAuditEvent>>,
    factories: usize,
    files: bool,
    authentications: usize,
    deny_write: bool,
    deny_object: Option<&'static str>,
    deny_conclude: bool,
    reject: bool,
    reject_conclude: bool,
    conclude_requests: usize,
}
impl AuthorizationPolicy for Application {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        use crate::authorization::{AuthorizationDenyReason, AuthorizedService};
        assert!(request.subject.principal.is_none());
        assert_eq!(request.subject.evidence, AuthenticationEvidence::default());
        if self.deny_object == Some(request.object_reference)
            || (self.deny_write && request.service == AuthorizedService::Write)
            || (self.deny_conclude && request.service == AuthorizedService::AssociationClose)
        {
            AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny)
        } else {
            AuthorizationDecision::Permit
        }
    }
}
impl<S: ByteStream> FixedServerApplication<S> for Application {
    fn security_event(&self, event: ServerAuditEvent) {
        let mut events = self.events.borrow_mut();
        if events.len() < 256 {
            events.push(event);
        }
    }
    fn responder(&mut self, _peer: PeerMetadata) -> Result<MmsRunner, MmsRunnerError<S::Error>> {
        self.factories += 1;
        responder(self.files)
    }
    fn conclude_refusal(
        &mut self,
        _id: ServerConnectionId,
        identity: &ServerIdentity,
    ) -> Option<openiec61850_mms::error_pdu::ConcludeErrorEncoding> {
        assert!(identity.principal.is_none());
        self.conclude_requests += 1;
        self.reject_conclude
            .then_some(openiec61850_mms::error_pdu::ConcludeErrorEncoding::Standard)
    }
    fn authenticate(&mut self, _stream: &S) -> Option<ServerIdentity> {
        self.authentications += 1;
        (!self.reject).then(ServerIdentity::anonymous)
    }
}
struct Stream {
    dropped: Rc<Cell<usize>>,
    malformed: bool,
    reads: Rc<Cell<usize>>,
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.dropped.set(self.dropped.get() + 1);
    }
}
impl ByteStream for Stream {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, buffer: &mut [u8]) -> Result<ReceiveStatus, Infallible> {
        self.reads.set(self.reads.get() + 1);
        if self.malformed {
            buffer[..4].copy_from_slice(&[0xff, 0, 0, 7]);
            self.malformed = false;
            Ok(ReceiveStatus::Data(4))
        } else {
            Ok(ReceiveStatus::WouldBlock)
        }
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Infallible> {
        Ok(TransmitStatus::Data(input.len().min(1)))
    }
    fn shutdown_write(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
struct Listener {
    queue: RefCell<VecDeque<Stream>>,
    dropped: Rc<Cell<usize>>,
    accepts: Rc<Cell<usize>>,
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.dropped.set(self.dropped.get() + 1);
    }
}
impl ByteListener for Listener {
    type Stream = Stream;
    type Error = Infallible;
    fn local_address(&self) -> Option<SocketAddr> {
        None
    }
    fn accept(&self) -> Result<AcceptStatus<Stream>, Infallible> {
        self.accepts.set(self.accepts.get() + 1);
        Ok(self
            .queue
            .borrow_mut()
            .pop_front()
            .map_or(AcceptStatus::WouldBlock, AcceptStatus::Accepted))
    }
}
fn listener(
    queue: Vec<Stream>,
    dropped: &Rc<Cell<usize>>,
    accepts: &Rc<Cell<usize>>,
) -> MmsListener<Listener> {
    MmsListener::new(Listener {
        queue: RefCell::new(queue.into()),
        dropped: dropped.clone(),
        accepts: accepts.clone(),
    })
}
fn stream(dropped: &Rc<Cell<usize>>, reads: &Rc<Cell<usize>>, malformed: bool) -> Stream {
    Stream {
        dropped: dropped.clone(),
        reads: reads.clone(),
        malformed,
    }
}

#[test]
fn cancellation_preserves_ownership_and_shutdown_drops_listener_before_draining() {
    let (dropped, listeners, accepts, reads) =
        (Rc::default(), Rc::default(), Rc::default(), Rc::default());
    let mut server = FixedMmsServer::new(
        listener(vec![stream(&dropped, &reads, false)], &listeners, &accepts),
        model(),
        Application::default(),
        limits(),
    )
    .unwrap();
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    assert!(
        server
            .poll(OperationContext::new(100, &Clock, &cancellation), 1)
            .is_err()
    );
    assert_eq!(accepts.get(), 0);
    assert!(matches!(
        server.poll(context(), 1).unwrap(),
        FixedServerEvent::Accepted(_)
    ));
    assert_eq!(server.usage().handshakes, 1);
    server.begin_shutdown(20);
    server.begin_shutdown(30);
    assert_eq!(listeners.get(), 1);
    assert_eq!(
        server.shutdown_state(),
        ServerShutdown::Draining { deadline_ms: 20 }
    );
    assert!(matches!(
        server.poll(context(), 20).unwrap(),
        FixedServerEvent::Closed {
            reason: FixedServerClose::Connection(ConnectionClosed::ShutdownDeadlineElapsed),
            ..
        }
    ));
    assert_eq!(dropped.get(), 1);
    assert_eq!(server.usage().buffered_octets, 0);
    assert_eq!(server.shutdown_state(), ServerShutdown::Stopped);
}

#[test]
fn accept_flood_and_bad_peer_do_not_starve_retained_peer() {
    let (dropped, listeners, accepts, reads) =
        (Rc::default(), Rc::default(), Rc::default(), Rc::default());
    let queue = vec![
        stream(&dropped, &reads, false),
        stream(&dropped, &reads, true),
    ];
    let mut server = FixedMmsServer::new(
        listener(queue, &listeners, &accepts),
        model(),
        Application::default(),
        limits(),
    )
    .unwrap();
    let mut failed = false;
    for _ in 0..12 {
        if matches!(
            server.poll(context(), 1).unwrap(),
            FixedServerEvent::Closed {
                reason: FixedServerClose::Connection(ConnectionClosed::Failed(_)),
                ..
            }
        ) {
            failed = true;
        }
    }
    assert!(failed);
    assert!(reads.get() >= 4);
    assert_eq!(server.usage().connections, 1);
    assert_eq!(server.application.factories, 2);
    drop(server);
    assert_eq!(dropped.get(), 2);
    assert_eq!(listeners.get(), 1);
}

#[test]
fn handshake_quota_rejects_before_factory_and_expiration_releases_reservation() {
    let (dropped, listeners, accepts, reads) =
        (Rc::default(), Rc::default(), Rc::default(), Rc::default());
    let queue = vec![
        stream(&dropped, &reads, false),
        stream(&dropped, &reads, false),
    ];
    let mut bounds = limits();
    bounds.admission.max_handshakes = 1;
    let mut server = FixedMmsServer::new(
        listener(queue, &listeners, &accepts),
        model(),
        Application::default(),
        bounds,
    )
    .unwrap();
    server.poll(context(), 1).unwrap();
    server.poll(context(), 1).unwrap();
    assert!(matches!(
        server.poll(context(), 1).unwrap(),
        FixedServerEvent::AcceptFailed(MmsAcceptError::Admission(AdmissionError::HandshakeLimit))
    ));
    assert_eq!(server.application.factories, 1);
    assert_eq!(dropped.get(), 1);
    assert!(matches!(
        server.poll(context(), 101).unwrap(),
        FixedServerEvent::Closed {
            reason: FixedServerClose::Connection(ConnectionClosed::DeadlineElapsed),
            ..
        }
    ));
    assert_eq!(dropped.get(), 2);
    assert_eq!(server.usage().buffered_octets, 0);
}

#[test]
fn invalid_limits_drop_listener_without_accepting_and_identity_is_bounded() {
    let (listeners, accepts) = (Rc::default(), Rc::default());
    let mut bounds = limits();
    bounds.close_timeout_ms = 0;
    assert!(
        FixedMmsServer::new(
            listener(vec![], &listeners, &accepts),
            model(),
            Application::default(),
            bounds
        )
        .is_err()
    );
    assert_eq!(listeners.get(), 1);
    assert_eq!(accepts.get(), 0);
    assert!(ServerIdentity::authenticated_tls("").is_none());
    assert!(ServerIdentity::authenticated_tls("bad\nname").is_none());
    assert!(ServerIdentity::authenticated_tls(&"a".repeat(257)).is_none());
    assert!(ServerIdentity::authenticated_tls("validated-peer").is_some());
}
