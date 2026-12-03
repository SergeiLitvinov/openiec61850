//! Injected-transport scheduling tests. Same PROVISIONAL baseline as the parent module.
use super::*;
use crate::fixed_model::FixedModelLimits;
use openiec61850_mms::BitString;
use openiec61850_mms::server::ServerPolicy;
use openiec61850_mms::stack::MmsStackConfig;
use openiec61850_platform::{
    CancellationToken, MonotonicClock, NeverCancel, PeerMetadata, ReceiveStatus, TransmitStatus,
};
use std::cell::Cell;
use std::convert::Infallible;
use std::rc::Rc;

mod live;
mod shutdown;

#[derive(Clone, Copy)]
enum Input {
    Idle,
    Eof,
    Malformed,
}
struct Stream {
    input: Input,
    dropped: Rc<Cell<usize>>,
    sent: Rc<Cell<usize>>,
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
        Ok(match self.input {
            Input::Idle => ReceiveStatus::WouldBlock,
            Input::Eof => ReceiveStatus::EndOfStream,
            Input::Malformed => {
                buffer[..4].copy_from_slice(&[0xff, 0, 0, 7]);
                self.input = Input::Idle;
                ReceiveStatus::Data(4)
            }
        })
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Infallible> {
        let n = input.len().min(1);
        self.sent.set(self.sent.get() + n);
        Ok(TransmitStatus::Data(n))
    }
    fn shutdown_write(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}
fn context() -> OperationContext<'static> {
    OperationContext::new(100, &Clock, &NeverCancel)
}
fn model() -> FixedMmsModel {
    FixedMmsModel::new_variables(b"test", b"model", b"1", vec![], FixedModelLimits::default())
        .unwrap()
}
fn connection(input: Input, dropped: &Rc<Cell<usize>>) -> MmsConnection<Stream> {
    MmsConnection::new(
        Stream {
            input,
            dropped: dropped.clone(),
            sent: Rc::default(),
            reads: Rc::default(),
        },
        responder(),
    )
}
fn responder() -> openiec61850_mms::runner::MmsRunner {
    let bits = BitString {
        unused_bits: 4,
        bytes: &[0xf0],
    };
    MmsStackConfig::default()
        .responder::<Infallible>(
            1,
            ServerPolicy {
                max_confirmed_pdu_size: 1024,
                local_detail_called: None,
                max_outstanding_calling: 2,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: bits,
                services_supported: bits,
            },
        )
        .unwrap()
}
fn set(maximum: usize) -> MmsServerConnections<Stream> {
    MmsServerConnections::new(NonZeroUsize::new(maximum).unwrap())
}

#[test]
fn round_robin_capacity_and_stale_identity() {
    let dropped = Rc::default();
    let mut set = set(2);
    let a = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    let b = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    assert_eq!(
        set.insert(connection(Input::Idle, &dropped), 90),
        Err(ConnectionInsertError::Full)
    );
    assert_eq!(dropped.get(), 1);
    let mut model = model();
    for expected in [a, b, a, b] {
        assert!(
            matches!(set.poll_unsecured(&mut model, context(), 1).unwrap(), ServerPoll::Active {id, status: MmsPumpStatus::WouldBlock} if id == expected)
        );
    }
    drop(set.remove(a).unwrap());
    let c = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    assert_ne!(a, c);
    assert!(set.connection_mut(a).is_none());
    assert!(!set.set_deadline(a, 100));
    assert!(set.remove(a).is_none());
    assert_eq!(set.len(), 2);
}

#[test]
fn per_peer_deadline_does_not_remove_healthy_peer() {
    let dropped = Rc::default();
    let mut set = set(2);
    let expired = set.insert(connection(Input::Idle, &dropped), 1).unwrap();
    let healthy = set.insert(connection(Input::Idle, &dropped), 1).unwrap();
    assert!(set.set_deadline(healthy, 90));
    let mut model = model();
    assert!(
        matches!(set.poll_unsecured(&mut model, context(), 1).unwrap(), ServerPoll::Closed {id, reason: ConnectionClosed::DeadlineElapsed} if id == expired)
    );
    assert_eq!(dropped.get(), 1);
    assert!(
        matches!(set.poll_unsecured(&mut model, context(), 1).unwrap(), ServerPoll::Active {id, ..} if id == healthy)
    );
}

#[test]
fn global_stop_preserves_connections_and_order() {
    let dropped = Rc::default();
    let mut set = set(1);
    let a = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    let cancel = CancellationToken::default();
    cancel.cancel();
    let mut model = model();
    assert!(matches!(
        set.poll_unsecured(&mut model, OperationContext::new(100, &Clock, &cancel), 1),
        Err(OperationStop::Cancelled)
    ));
    assert!(matches!(
        set.poll_unsecured(
            &mut model,
            OperationContext::new(1, &Clock, &NeverCancel),
            1
        ),
        Err(OperationStop::DeadlineElapsed)
    ));
    assert_eq!(dropped.get(), 0);
    assert!(
        matches!(set.poll_unsecured(&mut model, context(), 1).unwrap(), ServerPoll::Active {id, ..} if id == a)
    );
    let stop = set.poll_with(&mut model, context(), 1, |_, _| {
        Err(FixedConnectionError::Connection(
            openiec61850_mms::connection::MmsConnectionError::Framing(
                openiec61850_osi::TpktStreamError::Stopped(OperationStop::Cancelled),
            ),
        ))
    });
    assert!(matches!(stop, Err(OperationStop::Cancelled)));
    assert_eq!(set.len(), 1);
}

#[test]
fn eof_drains_partial_output_before_removal_and_error_isolated() {
    let dropped = Rc::default();
    let mut set = set(2);
    let mut peer = connection(Input::Eof, &dropped);
    peer.runner_mut()
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut()
        .queue_payload::<Infallible>(&[2, 0xf0, 0x80])
        .unwrap();
    let (stream, runner) = peer.into_parts();
    let transmitted = stream.sent.clone();
    let a = set.insert(MmsConnection::new(stream, runner), 90).unwrap();
    let b = set
        .insert(connection(Input::Malformed, &dropped), 90)
        .unwrap();
    let mut model = model();
    assert!(
        matches!(set.poll_unsecured(&mut model, context(), 1).unwrap(), ServerPoll::Active {id, ..} if id == a)
    );
    assert_eq!(dropped.get(), 0);
    model
        .data_sets_mut()
        .define_dynamic(a.association_id(), "pending".into(), vec!["LD0/x".into()])
        .unwrap();
    assert!(
        matches!(set.poll_unsecured(&mut model, context(), 1).unwrap(), ServerPoll::Closed {id, reason: ConnectionClosed::Failed(_)} if id == b)
    );
    assert_eq!(
        model
            .data_sets_mut()
            .dynamic_references(a.association_id())
            .len(),
        1
    );
    for _ in 0..10 {
        if matches!(set.poll_unsecured(&mut model, context(), 1).unwrap(), ServerPoll::Closed {id, reason: ConnectionClosed::EndOfStream} if id == a)
        {
            break;
        }
        assert_eq!(
            model
                .data_sets_mut()
                .dynamic_references(a.association_id())
                .len(),
            1
        );
    }
    assert!(set.is_empty());
    assert_eq!(
        model.data_sets_mut().dynamic_references(a.association_id()),
        [] as [std::string::String; 0]
    );
    assert_eq!(transmitted.get(), 7);
    assert_eq!(dropped.get(), 2);
    assert!(matches!(
        set.poll_unsecured(&mut model, context(), 1).unwrap(),
        ServerPoll::Empty
    ));
}

#[test]
fn identities_never_wrap() {
    let dropped = Rc::default();
    let mut set = set(1);
    set.next_id = Some(u64::MAX);
    let last = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    drop(set.remove(last));
    assert_eq!(
        set.insert(connection(Input::Idle, &dropped), 90),
        Err(ConnectionInsertError::IdentityExhausted)
    );
}

#[test]
fn authorization_resolves_only_the_selected_live_peer() {
    use crate::authorization::{AuthenticationEvidence, DenyAll};
    use crate::report_control::AssociationId;
    let dropped = Rc::default();
    let mut set = set(2);
    let first = set.insert(connection(Input::Idle, &dropped), 1).unwrap();
    let second = set.insert(connection(Input::Idle, &dropped), 90).unwrap();
    let mut model = model();
    assert!(
        matches!(set.poll_authorized(&mut model, context(), 1, |_| panic!("expired peer must not resolve identity"), &DenyAll).unwrap(), ServerPoll::Closed {id, ..} if id == first)
    );
    let calls = Cell::new(0);
    let result = set
        .poll_authorized(
            &mut model,
            context(),
            1,
            |id| {
                assert_eq!(id, second);
                calls.set(calls.get() + 1);
                AuthorizationSubject {
                    association: AssociationId(2),
                    principal: None,
                    evidence: AuthenticationEvidence {
                        acse: false,
                        tls: false,
                    },
                }
            },
            &DenyAll,
        )
        .unwrap();
    assert!(matches!(result, ServerPoll::Active {id, ..} if id == second));
    assert_eq!(calls.get(), 1);
}

mod cleanup;
