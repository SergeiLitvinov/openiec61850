//! Public listener deployment: authored peers prove local ownership, not vendor conformance.
use super::*;
use openiec61850_platform::{
    AcceptStatus, AdmissionError, AdmissionLimits, ByteListener, Cancellation, OperationStop,
};

struct Listener {
    pending: RefCell<VecDeque<Device>>,
    calls: Cell<usize>,
    fail: Cell<bool>,
}
impl Listener {
    fn new(streams: impl IntoIterator<Item = Device>) -> Self {
        Self {
            pending: RefCell::new(streams.into_iter().collect()),
            calls: Cell::new(0),
            fail: Cell::new(false),
        }
    }
}
impl ByteListener for Listener {
    type Stream = Device;
    type Error = std::io::Error;
    fn local_address(&self) -> Option<core::net::SocketAddr> {
        None
    }
    fn accept(&self) -> Result<AcceptStatus<Device>, Self::Error> {
        self.calls.set(self.calls.get() + 1);
        if self.fail.get() {
            return Err(std::io::Error::other("private backend detail"));
        }
        Ok(self
            .pending
            .borrow_mut()
            .pop_front()
            .map_or(AcceptStatus::WouldBlock, AcceptStatus::Accepted))
    }
}
fn limits(connections: usize, handshakes: usize, bytes: usize) -> AdmissionLimits {
    AdmissionLimits {
        max_connections: connections,
        max_handshakes: handshakes,
        max_buffered_octets: bytes,
    }
}

#[test]
fn listener_refusals_preserve_transport_owners_quotas_and_clock() {
    let (mut storage, mut upper) = (Storage::new(), Upper::new());
    let mut slots = [None, None];
    let mut group = CallerMmsListenerGroup::try_new(&mut slots, 100, limits(2, 1, 128)).unwrap();
    let (stream, _) = Device::pair(1);
    let listener = Listener::new([stream]);
    assert!(matches!(
        group.try_accept(&listener, context(), 50, 0, |_| -> Result<_, ()> {
            panic!("factory before positive charge")
        }),
        Err(CallerMmsListenError::Admission(
            AdmissionError::InvalidLimits
        ))
    ));
    assert_eq!(listener.calls.get(), 0);
    assert!(matches!(
        group.try_accept(&listener, context(), 50, 64, |_| Ok::<_, ()>(server(
            &mut storage,
            &mut upper,
            true
        ))),
        Ok(CallerMmsListenStatus::Accepted(0))
    ));
    let observed = group.admission_snapshot().unwrap();
    assert_eq!(
        (
            observed.connections,
            observed.handshakes,
            observed.buffered_octets
        ),
        (1, 1, 64)
    );
    assert!(matches!(
        group.try_accept(&listener, context(), 50, 64, |_| -> Result<_, ()> {
            panic!("factory before admission")
        }),
        Err(CallerMmsListenError::Admission(
            AdmissionError::HandshakeLimit
        ))
    ));
    group.connection_mut(0).unwrap().stop();
    assert!(matches!(
        group.try_accept(&listener, context(), 50, usize::MAX, |_| -> Result<_, ()> {
            panic!("factory before byte quota")
        }),
        Err(CallerMmsListenError::Admission(
            AdmissionError::BufferedOctetLimit
        ))
    ));
    assert_eq!(listener.calls.get(), 1);
    let original = group.detach(0).unwrap();
    assert!(!original.is_running());
    assert_eq!(original.endpoint().phase(), MmsPhase::Starting);
    assert_eq!(group.admission_snapshot().unwrap().connections, 0);
    // An exhausted/empty listener never constructs or silently retires an endpoint.
    assert!(matches!(
        group.try_accept(&listener, context(), 50, 64, |_| -> Result<_, ()> {
            panic!("factory on WouldBlock")
        }),
        Ok(CallerMmsListenStatus::WouldBlock)
    ));
    listener.fail.set(true);
    let error = group
        .try_accept(&listener, context(), 50, 64, |_| -> Result<_, ()> {
            panic!("factory on listener error")
        })
        .err()
        .unwrap();
    assert!(matches!(error, CallerMmsListenError::Transport(_)));
    assert!(!format!("{error:?} {error}").contains("private backend"));
    assert!(group.poll_next(context()).unwrap().is_none());
    let (owner, stream) = original.into_parts();
    assert_eq!(owner.phase(), MmsPhase::Starting);
    assert_eq!((stream.receives, stream.transmits), (0, 0));
}

#[test]
fn configure_failure_returns_the_exact_stream_and_sticky_stops_do_no_accept() {
    struct Clock(Cell<u64>);
    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            self.0.get()
        }
    }
    struct Cancel(Cell<bool>);
    impl Cancellation for Cancel {
        fn is_cancelled(&self) -> bool {
            self.0.get()
        }
    }
    let clock = Clock(Cell::new(10));
    let cancel = Cancel(Cell::new(false));
    let ctx = || OperationContext::new(200, &clock, &cancel);
    let mut slots: [Option<CallerMmsConnection<'_, '_, Device>>; 1] = [None];
    let mut group = CallerMmsListenerGroup::try_new(&mut slots, 100, limits(1, 1, 128)).unwrap();
    let (mut stream, _) = Device::pair(3);
    stream.receives = 42;
    let listener = Listener::new([stream]);
    let result = group
        .try_accept(&listener, ctx(), 50, 64, |_| {
            Err::<BorrowedMmsRunner<'_, '_>, _>(17)
        })
        .unwrap();
    let CallerMmsListenStatus::ConfigureFailed { error, stream } = result else {
        panic!("missing original stream")
    };
    assert_eq!(error, 17);
    assert_eq!((stream.receives, stream.transmits), (42, 0));
    assert_eq!(group.admission_snapshot().unwrap().connections, 0);
    clock.0.set(20);
    assert!(matches!(
        group.try_accept(&listener, ctx(), 50, 129, |_| -> Result<_, ()> {
            panic!("factory before quota")
        }),
        Err(CallerMmsListenError::Admission(
            AdmissionError::BufferedOctetLimit
        ))
    ));
    clock.0.set(10);
    assert!(group.poll_next(ctx()).unwrap().is_none());
    assert!(matches!(
        group.try_accept(&listener, ctx(), 10, 64, |_| -> Result<_, ()> { panic!() }),
        Err(CallerMmsListenError::MemberStopped(
            OperationStop::DeadlineElapsed
        ))
    ));
    assert_eq!(listener.calls.get(), 1);
    assert!(group.poll_next(ctx()).unwrap().is_none());
    clock.0.set(9);
    assert!(matches!(
        group.try_accept(&listener, ctx(), 50, 64, |_| -> Result<_, ()> { panic!() }),
        Err(CallerMmsListenError::Stopped(CallerMmsGroupStop::Clock))
    ));
    clock.0.set(20);
    assert!(matches!(
        group.try_accept(&listener, ctx(), 50, 64, |_| -> Result<_, ()> { panic!() }),
        Err(CallerMmsListenError::Stopped(CallerMmsGroupStop::Clock))
    ));
    assert_eq!(listener.calls.get(), 1);
    let mut group =
        CallerMmsListenerGroup::try_new(group.into_slots(), 100, limits(1, 1, 128)).unwrap();
    cancel.0.set(true);
    assert!(matches!(
        group.poll_next(ctx()),
        Err(CallerMmsGroupStop::Context(OperationStop::Cancelled))
    ));
    cancel.0.set(false);
    assert!(matches!(
        group.try_accept(&listener, ctx(), 50, 64, |_| -> Result<_, ()> { panic!() }),
        Err(CallerMmsListenError::Stopped(CallerMmsGroupStop::Context(
            OperationStop::Cancelled
        )))
    ));
    assert_eq!(listener.calls.get(), 1);
    let mut group =
        CallerMmsListenerGroup::try_new(group.into_slots(), 100, limits(1, 1, 128)).unwrap();
    clock.0.set(100);
    assert!(matches!(
        group.try_accept(&listener, ctx(), 150, 64, |_| -> Result<_, ()> { panic!() }),
        Err(CallerMmsListenError::Stopped(CallerMmsGroupStop::Context(
            OperationStop::DeadlineElapsed
        )))
    ));
    assert_eq!(listener.calls.get(), 1);
}

#[allow(
    clippy::too_many_lines,
    reason = "one bounded public consumer follows both original associations and identical invoke IDs through sparse listener admission and replies"
)]
fn exchange_two<L: ByteListener>(listener: &L, mut streams: [L::Stream; 2]) {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut clients = [
        client(&mut ls, &mut lu, true),
        client(&mut rs, &mut ru, true),
    ];
    for endpoint in &mut clients {
        endpoint
            .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
            .unwrap();
    }
    let (mut a, mut b, mut au, mut bu) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut endpoints = [
        Some(server(&mut a, &mut au, true)),
        Some(server(&mut b, &mut bu, true)),
    ];
    let mut slots = [None, None, None];
    let mut group = CallerMmsListenerGroup::try_new(&mut slots, 100, limits(2, 2, 2048)).unwrap();
    let bound = std::time::Instant::now();
    for (i, endpoint) in endpoints.iter_mut().enumerate() {
        loop {
            assert!(bound.elapsed() < std::time::Duration::from_secs(5));
            let status = group
                .try_accept(listener, context(), 90, 1024, |metadata| {
                    // The deployment policy sees original transport metadata, not invented identity.
                    assert_eq!(
                        metadata.local_address.is_some(),
                        listener.local_address().is_some()
                    );
                    Ok::<_, Infallible>(endpoint.take().unwrap())
                })
                .unwrap();
            match status {
                CallerMmsListenStatus::Accepted(index) => {
                    assert_eq!(index, i);
                    break;
                }
                CallerMmsListenStatus::WouldBlock => std::thread::yield_now(),
                CallerMmsListenStatus::ConfigureFailed { .. } => panic!("configuration failed"),
            }
        }
    }
    assert!(matches!(
        group.try_accept(listener, context(), 90, 1, |_| -> Result<_, ()> {
            panic!()
        }),
        Err(CallerMmsListenError::Admission(
            AdmissionError::ConnectionLimit
        ))
    ));
    let mut queued = [false; 2];
    let mut received = [false; 2];
    let mut calls = [0; 2];
    for _ in 0..100_000 {
        assert!(bound.elapsed() < std::time::Duration::from_secs(5));
        for i in 0..2 {
            let event = clients[i]
                .poll_next(&mut streams[i], context())
                .unwrap()
                .event;
            if matches!(event, Some(BorrowedMmsEvent::Data(_))) {
                let (id, identity) = clients[i]
                    .accept_received_identify_response::<Infallible>(1)
                    .unwrap();
                assert_eq!(id, 7);
                assert_eq!(identity.model_name, &[b'0' + u8::try_from(i).unwrap()]);
                received[i] = true;
            }
            if clients[i].phase() == MmsPhase::Associated && !queued[i] {
                clients[i].queue_identify::<Infallible>(7, 50).unwrap();
                queued[i] = true;
            }
        }
        let (index, kind) = {
            let turn = group.poll_next(context()).unwrap().unwrap();
            let event = turn.result.unwrap().event;
            (
                turn.connection,
                match event {
                    Some(BorrowedMmsEvent::AssociationRequested { .. }) => 1,
                    Some(BorrowedMmsEvent::Data(_)) => 2,
                    None => 0,
                    _ => panic!("unexpected event"),
                },
            )
        };
        let row = group.connection_mut(index).unwrap();
        match kind {
            1 => {
                row.endpoint_mut()
                    .respond::<Infallible>(
                        Some(&[3, 4]),
                        Some(&[2]),
                        BorrowedContextResults::from_slice(&results()),
                        &response(AssociateResult::Accepted),
                    )
                    .unwrap();
                assert!(row.acknowledge_event());
            }
            2 => {
                let mut handler = |input: &[u8], output: &mut [u8]| {
                    calls[index] += 1;
                    let id = decode_confirmed_request(input).unwrap().invoke_id;
                    Ok::<_, Infallible>(
                        encode_identify_response_into(
                            id,
                            IdentifyResponse {
                                vendor_name: b"v",
                                model_name: &[b'0' + u8::try_from(index).unwrap()],
                                revision: b"r",
                            },
                            output,
                        )
                        .unwrap(),
                    )
                };
                row.endpoint_mut()
                    .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
                    .unwrap();
                assert!(row.acknowledge_event());
            }
            _ => {}
        }
        if received == [true, true] {
            break;
        }
        std::thread::yield_now();
    }
    assert_eq!(received, [true, true]);
    assert_eq!(calls, [1, 1]);
    assert_eq!(group.admission_snapshot().unwrap().handshakes, 0);
    group.connection_mut(0).unwrap().stop();
    assert_eq!(group.admission_snapshot().unwrap().connections, 2);
    for _ in 0..4 {
        assert_eq!(group.poll_next(context()).unwrap().unwrap().connection, 1);
    }
    let original = group.detach(0).unwrap();
    assert!(!original.is_running());
    assert_eq!(original.endpoint().phase(), MmsPhase::Associated);
    assert_eq!(group.admission_snapshot().unwrap().buffered_octets, 1024);
    let slots = group.into_slots();
    assert!(slots[0].is_none() && slots[1].is_some() && slots[2].is_none());
}

#[test]
fn sparse_listener_group_uses_original_fragmented_mms_owners_and_fair_polling() {
    let (first, first_peer) = Device::pair(1);
    let (second, second_peer) = Device::pair(1);
    exchange_two(&Listener::new([first_peer, second_peer]), [first, second]);
}

#[cfg(feature = "std")]
#[test]
fn sparse_listener_public_consumer_exchanges_two_identical_invoke_ids_over_real_tcp() {
    use openiec61850_platform::{StdTcpListener, StdTcpStream};
    let listener = StdTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = listener.local_address().unwrap();
    let first = StdTcpStream::connect(address, context()).unwrap();
    let second = StdTcpStream::connect(address, context()).unwrap();
    exchange_two(&listener, [first, second]);
}
