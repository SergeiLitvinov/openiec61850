//! Shutdown and admission integration; parent's PROVISIONAL standard baseline applies.
use super::*;
use openiec61850_platform::{AcceptStatus, AdmissionLimits};

struct Listener {
    attempts: Rc<Cell<usize>>,
    dropped: Rc<Cell<usize>>,
    ready: bool,
}
impl ByteListener for Listener {
    type Stream = Stream;
    type Error = Infallible;
    fn local_address(&self) -> Option<std::net::SocketAddr> {
        None
    }
    fn accept(&self) -> Result<AcceptStatus<Stream>, Infallible> {
        self.attempts.set(self.attempts.get() + 1);
        Ok(if self.ready {
            AcceptStatus::Accepted(Stream {
                input: Input::Idle,
                dropped: self.dropped.clone(),
                sent: Rc::default(),
                reads: Rc::default(),
            })
        } else {
            AcceptStatus::WouldBlock
        })
    }
}
fn admission() -> AdmissionController {
    AdmissionController::new(AdmissionLimits {
        max_connections: 2,
        max_handshakes: 2,
        max_buffered_octets: 20,
    })
    .unwrap()
}

#[test]
fn drain_is_irreversible_shortenable_and_bounded_per_poll() {
    let dropped = Rc::default();
    let mut set = set(2);
    assert_eq!(set.shutdown_state(), ServerShutdown::Running);
    let first = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    let second = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    set.begin_shutdown(50);
    set.begin_shutdown(60);
    assert_eq!(
        set.shutdown_state(),
        ServerShutdown::Draining { deadline_ms: 50 }
    );
    set.begin_shutdown(10);
    assert_eq!(
        set.shutdown_state(),
        ServerShutdown::Draining { deadline_ms: 10 }
    );
    assert_eq!(
        set.insert(connection(Input::Idle, &dropped), 90),
        Err(ConnectionInsertError::ShuttingDown)
    );
    let mut model = model();
    assert!(set.set_deadline(first, 100)); // Per-peer renewal cannot extend shutdown.
    assert!(
        matches!(set.poll_unsecured(&mut model, context(), 9).unwrap(), ServerPoll::Active {id, ..} if id == first)
    );
    let cancel = CancellationToken::default();
    cancel.cancel();
    assert!(matches!(
        set.poll_unsecured(&mut model, OperationContext::new(100, &Clock, &cancel), 10),
        Err(OperationStop::Cancelled)
    ));
    assert_eq!(set.len(), 2);
    assert!(
        matches!(set.poll_unsecured(&mut model, context(), 10).unwrap(), ServerPoll::Closed {id, reason: ConnectionClosed::ShutdownDeadlineElapsed} if id == second)
    );
    assert_eq!(set.len(), 1);
    assert!(
        matches!(set.poll_unsecured(&mut model, context(), 10).unwrap(), ServerPoll::Closed {id, reason: ConnectionClosed::ShutdownDeadlineElapsed} if id == first)
    );
    assert_eq!(set.shutdown_state(), ServerShutdown::Stopped);
    assert_eq!(dropped.get(), 3);
    set.begin_shutdown(500);
    assert_eq!(
        set.insert(connection(Input::Idle, &dropped), 600),
        Err(ConnectionInsertError::ShuttingDown)
    );
}

#[test]
fn empty_shutdown_is_immediately_stopped() {
    let mut set = set(1);
    set.begin_shutdown(100);
    assert_eq!(set.shutdown_state(), ServerShutdown::Stopped);
    assert!(matches!(
        set.poll_unsecured(&mut model(), context(), 1).unwrap(),
        ServerPoll::Empty
    ));
}

#[test]
fn integrated_accept_skips_listener_when_full_or_stopping() {
    let dropped = Rc::<Cell<usize>>::default();
    let attempts = Rc::<Cell<usize>>::default();
    let listener = MmsListener::new(Listener {
        attempts: attempts.clone(),
        dropped: dropped.clone(),
        ready: true,
    });
    let gate = admission();
    let mut set = set(1);
    let accepted = set
        .accept_with(&listener, &gate, 10, 90, |_| {
            Ok::<_, Infallible>(responder())
        })
        .unwrap();
    let ServerAccept::Accepted(id) = accepted else {
        panic!("expected accepted peer")
    };
    assert_eq!(attempts.get(), 1);
    assert_eq!(gate.snapshot().connections, 1);
    let reject_factory = |_| -> Result<MmsRunner, Infallible> { panic!("factory must not run") };
    assert_eq!(
        set.accept_with(&listener, &gate, 10, 90, reject_factory)
            .unwrap(),
        ServerAccept::NotAccepting(ConnectionInsertError::Full)
    );
    set.begin_shutdown(5);
    assert_eq!(
        set.accept_with(&listener, &gate, 10, 90, reject_factory)
            .unwrap(),
        ServerAccept::NotAccepting(ConnectionInsertError::ShuttingDown)
    );
    assert_eq!(attempts.get(), 1);
    assert!(
        matches!(set.poll_unsecured(&mut model(), context(), 5).unwrap(), ServerPoll::Closed {id: closed, reason: ConnectionClosed::ShutdownDeadlineElapsed} if closed == id)
    );
    assert_eq!(gate.snapshot().connections, 0);
    assert_eq!(gate.snapshot().handshakes, 0);
    assert_eq!(gate.snapshot().buffered_octets, 0);
}

#[test]
fn failed_factory_and_admission_release_resources_without_insertion() {
    let dropped = Rc::<Cell<usize>>::default();
    let listener = MmsListener::new(Listener {
        attempts: Rc::default(),
        dropped: dropped.clone(),
        ready: true,
    });
    let gate = admission();
    let mut set = set(1);
    let result = set.accept_with(&listener, &gate, 10, 90, |_| {
        Err::<MmsRunner, _>("factory failure")
    });
    assert!(matches!(
        result,
        Err(MmsAcceptError::Configure("factory failure"))
    ));
    assert!(set.is_empty());
    assert_eq!(gate.snapshot().connections, 0);
    assert_eq!(gate.snapshot().buffered_octets, 0);
    let result = set.accept_with(
        &listener,
        &gate,
        21,
        90,
        |_| -> Result<MmsRunner, Infallible> { panic!("admission must precede factory") },
    );
    assert!(matches!(result, Err(MmsAcceptError::Admission(_))));
    assert_eq!(dropped.get(), 2);
    assert_eq!(gate.snapshot().connections, 0);
    assert_eq!(gate.snapshot().handshakes, 0);
}

#[test]
fn listener_would_block_does_not_construct_a_runner() {
    let listener = MmsListener::new(Listener {
        attempts: Rc::default(),
        dropped: Rc::default(),
        ready: false,
    });
    let mut set = set(1);
    assert_eq!(
        set.accept_with(
            &listener,
            &admission(),
            10,
            90,
            |_| -> Result<MmsRunner, Infallible> { panic!("no accepted peer") }
        )
        .unwrap(),
        ServerAccept::WouldBlock
    );
    assert!(set.is_empty());
}
