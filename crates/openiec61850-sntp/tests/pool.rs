//! Fixed-peer round lifecycle, failure isolation, immutable deadlines and remote admission.
use core::cell::Cell;
use openiec61850_platform::{
    Cancellation, DatagramPort, DatagramReceive, DatagramTransmit, MonotonicClock,
    OperationContext, OperationStop,
};
use openiec61850_sntp::{
    Client, ClientError, ClientLimits, ClientPool, ClientState, NtpTimestamp, NtpVersion,
    PollEvent, PoolEvent, SelectionPolicy, TimestampClock,
};

#[derive(Default)]
struct Clock {
    mono: Cell<u64>,
    wall: Cell<u64>,
    cancelled: Cell<bool>,
}
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.mono.get()
    }
}
impl TimestampClock for Clock {
    fn timestamp(&self) -> NtpTimestamp {
        let v = self.wall.get().wrapping_add(1 << 32);
        self.wall.set(v);
        NtpTimestamp(v)
    }
}
impl Cancellation for Clock {
    fn is_cancelled(&self) -> bool {
        self.cancelled.get()
    }
}
impl Clock {
    fn context(&self, d: u64) -> OperationContext<'_> {
        OperationContext::new(d, self, self)
    }
}
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent injected transport and callback faults"
)]
struct Port<'a> {
    clock: &'a Clock,
    request: [u8; 48],
    sends: &'a Cell<usize>,
    calls: &'a Cell<usize>,
    kod: Option<[u8; 4]>,
    blocked: bool,
    fail: bool,
    transport_fail: bool,
    cancel_receive: bool,
    post_receive_ms: Option<u64>,
}
impl DatagramPort for Port<'_> {
    type Error = std::io::Error;
    fn transmit(&mut self, bytes: &[u8]) -> Result<DatagramTransmit, Self::Error> {
        self.calls.set(self.calls.get() + 1);
        if self.transport_fail {
            return Err(std::io::Error::other("injected peer failure"));
        }
        if self.blocked {
            return Ok(DatagramTransmit::WouldBlock);
        }
        self.request.copy_from_slice(bytes);
        self.sends.set(self.sends.get() + 1);
        Ok(DatagramTransmit::Sent)
    }
    fn receive(&mut self, bytes: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
        self.calls.set(self.calls.get() + 1);
        if self.fail {
            return Ok(DatagramReceive::WouldBlock);
        }
        let mut reply = [0; 48];
        reply[0] = (self.request[0] & !7) | 4;
        reply[1] = 1;
        reply[24..32].copy_from_slice(&self.request[40..48]);
        let origin = u64::from_be_bytes(self.request[40..48].try_into().unwrap());
        reply[32..40].copy_from_slice(&(origin + (1 << 30)).to_be_bytes());
        reply[40..48].copy_from_slice(&(origin + (1 << 31)).to_be_bytes());
        if let Some(code) = self.kod {
            reply[1] = 0;
            reply[12..16].copy_from_slice(&code);
        }
        bytes[..48].copy_from_slice(&reply);
        if self.cancel_receive {
            self.clock.cancelled.set(true);
        }
        if let Some(time) = self.post_receive_ms {
            self.clock.mono.set(time);
        }
        Ok(DatagramReceive::Data {
            length: 48,
            truncated: false,
        })
    }
}
fn client<'a>(
    c: &'a Clock,
    sends: &'a Cell<usize>,
    calls: &'a Cell<usize>,
    kod: Option<[u8; 4]>,
    blocked: bool,
) -> Client<Port<'a>> {
    Client::new(
        Port {
            clock: c,
            request: [0; 48],
            sends,
            calls,
            kod,
            blocked,
            fail: false,
            transport_fail: false,
            cancel_receive: false,
            post_receive_ms: None,
        },
        ClientLimits::default(),
    )
    .unwrap()
}
fn policy(quorum: usize) -> SelectionPolicy {
    SelectionPolicy {
        min_agree: quorum,
        max_age_ms: 1000,
        max_distance_q32: 2 << 32,
        oscillator_ppm: 15,
    }
}

#[test]
fn collection_has_one_io_per_poll_and_no_old_samples_across_rounds() {
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let peers = [
        client(&c, &sends, &calls, None, false),
        client(&c, &sends, &calls, None, false),
        client(&c, &sends, &calls, None, false),
    ];
    let mut pool = ClientPool::new(peers, policy(2), 100).unwrap();
    pool.start(c.context(1000)).unwrap();
    assert!(matches!(
        pool.start(c.context(1000)),
        Err(ClientError::Busy)
    ));
    for i in 0..3 {
        let before = calls.get();
        assert!(
            matches!(pool.poll(&c,c.context(2000)).unwrap(),PoolEvent::Started{source,..} if source == i)
        );
        assert_eq!(calls.get(), before);
        assert!(matches!(
            pool.poll(&c, c.context(2000)).unwrap(),
            PoolEvent::Query {
                event: PollEvent::Sent,
                ..
            }
        ));
        assert_eq!(calls.get(), before + 1);
        assert!(matches!(
            pool.poll(&c, c.context(2000)).unwrap(),
            PoolEvent::Query {
                event: PollEvent::Sample(_),
                ..
            }
        ));
        assert_eq!(calls.get(), before + 2);
    }
    let PoolEvent::Complete(Ok(selected)) = pool.poll(&c, c.context(2000)).unwrap() else {
        panic!("missing selection")
    };
    assert_eq!((selected.source, selected.agreeing, sends.get()), (0, 3, 3));
    assert!(!pool.is_running());
    let completed = *pool.observations();
    let before = calls.get();
    assert!(matches!(
        pool.poll(&c, c.context(1000)),
        Err(ClientError::Idle)
    ));
    assert_eq!(*pool.observations(), completed);
    assert_eq!(calls.get(), before);
    assert!(matches!(
        pool.start(c.context(c.mono.get())),
        Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    c.cancelled.set(true);
    assert!(matches!(
        pool.start(c.context(1000)),
        Err(ClientError::Stopped(OperationStop::Cancelled))
    ));
    c.cancelled.set(false);
    assert!(!pool.is_running());
    assert_eq!(*pool.observations(), completed);
    pool.start(c.context(1000)).unwrap();
    assert!(pool.observations().iter().all(Option::is_none));
    for i in 0..3 {
        assert!(
            matches!(pool.poll(&c,c.context(1000)).unwrap(),PoolEvent::PeerFailed{source,error:ClientError::RateLimited(15000)} if source == i)
        );
    }
    assert!(matches!(
        pool.poll(&c, c.context(1000)).unwrap(),
        PoolEvent::Complete(Err(_))
    ));
    assert_eq!(sends.get(), 3);
}

#[test]
fn final_selection_checks_deadline_before_publication() {
    struct FinalClock(Cell<u8>);
    impl MonotonicClock for FinalClock {
        fn now_ms(&self) -> u64 {
            let reads = self.0.get();
            self.0.set(reads + 1);
            if reads >= 2 { 100 } else { 99 }
        }
    }
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut pool =
        ClientPool::new([client(&c, &sends, &calls, None, false)], policy(1), 100).unwrap();
    pool.start(c.context(100)).unwrap();
    for _ in 0..3 {
        pool.poll(&c, c.context(100)).unwrap();
    }
    assert!(pool.observations()[0].is_some());
    let clock = FinalClock(Cell::new(0));
    assert!(matches!(
        pool.poll(&c, OperationContext::new(100, &clock, &c)),
        Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    assert!(!pool.is_running());
    assert!(pool.observations()[0].is_none());
    assert_eq!(calls.get(), 2);
}

#[test]
fn cancellation_during_selection_discards_the_measurement() {
    struct CancelAtPublication(Cell<bool>);
    impl Cancellation for CancelAtPublication {
        fn is_cancelled(&self) -> bool {
            self.0.replace(true)
        }
    }
    let clock = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut pool = ClientPool::new(
        [client(&clock, &sends, &calls, None, false)],
        policy(1),
        100,
    )
    .unwrap();
    pool.start(clock.context(100)).unwrap();
    for _ in 0..3 {
        pool.poll(&clock, clock.context(100)).unwrap();
    }
    assert!(pool.observations()[0].is_some());
    let cancellation = CancelAtPublication(Cell::new(false));
    assert!(matches!(
        pool.poll(&clock, OperationContext::new(100, &clock, &cancellation)),
        Err(ClientError::Stopped(OperationStop::Cancelled))
    ));
    assert!(!pool.is_running());
    assert!(pool.observations()[0].is_none());
    assert_eq!(calls.get(), 2);
}

#[test]
fn observation_age_includes_time_spent_processing_the_reply() {
    struct DelayedClock<'a>(&'a Clock);
    impl TimestampClock for DelayedClock<'_> {
        fn timestamp(&self) -> NtpTimestamp {
            self.0.mono.set(30);
            self.0.timestamp()
        }
    }
    let clock = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut policy = policy(1);
    policy.max_age_ms = 10;
    let mut pool =
        ClientPool::new([client(&clock, &sends, &calls, None, false)], policy, 100).unwrap();
    pool.start(clock.context(100)).unwrap();
    pool.poll(&clock, clock.context(100)).unwrap();
    pool.poll(&clock, clock.context(100)).unwrap();
    clock.mono.set(5);
    assert!(matches!(
        pool.poll(&DelayedClock(&clock), clock.context(100))
            .unwrap(),
        PoolEvent::Query {
            event: PollEvent::Sample(_),
            ..
        }
    ));
    assert_eq!(pool.observations()[0].unwrap().received_ms, 5);
    assert!(matches!(
        pool.poll(&clock, clock.context(100)).unwrap(),
        PoolEvent::Complete(Err(openiec61850_sntp::SelectionError::Insufficient))
    ));
}

#[test]
fn shared_wall_clock_crosses_the_ntp_era_between_sources() {
    let c = Clock::default();
    c.wall.set(0_u64.wrapping_sub(5 << 31));
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut pool = ClientPool::new(
        [
            client(&c, &sends, &calls, None, false),
            client(&c, &sends, &calls, None, false),
        ],
        policy(2),
        100,
    )
    .unwrap();
    pool.start(c.context(1000)).unwrap();
    for i in 0..2 {
        assert!(
            matches!(pool.poll(&c, c.context(1000)).unwrap(), PoolEvent::Started { source, .. } if source == i)
        );
        pool.poll(&c, c.context(1000)).unwrap();
        assert!(
            matches!(pool.poll(&c, c.context(1000)).unwrap(), PoolEvent::Query { source, event: PollEvent::Sample(_) } if source == i)
        );
    }
    let [Some(before), Some(after)] = *pool.observations() else {
        panic!("missing measurements across era rollover")
    };
    assert!(after.sample.destination.0 < before.sample.destination.0);
    assert!(
        matches!(pool.poll(&c, c.context(1000)).unwrap(), PoolEvent::Complete(Ok(selection)) if selection.agreeing == 2)
    );
}

#[test]
fn shared_wall_clock_regression_discards_the_round_before_sending_to_the_next_peer() {
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let peers = [
        client(&c, &sends, &calls, None, false),
        client(&c, &sends, &calls, None, false),
    ];
    let mut pool = ClientPool::new(peers, policy(1), 100).unwrap();
    pool.start(c.context(1000)).unwrap();
    assert!(matches!(
        pool.poll(&c, c.context(1000)).unwrap(),
        PoolEvent::Started { source: 0, .. }
    ));
    pool.poll(&c, c.context(1000)).unwrap();
    assert!(matches!(
        pool.poll(&c, c.context(1000)).unwrap(),
        PoolEvent::Query {
            source: 0,
            event: PollEvent::Sample(_)
        }
    ));
    assert!(pool.observations()[0].is_some());
    assert!(matches!(
        pool.poll(&c, c.context(1000)).unwrap(),
        PoolEvent::Started { source: 1, .. }
    ));
    c.wall.set(0);
    let before = calls.get();
    assert!(matches!(
        pool.poll(&c, c.context(1000)),
        Err(ClientError::Timestamp)
    ));
    assert_eq!(calls.get(), before);
    assert!(!pool.is_running());
    assert!(pool.observations().iter().all(Option::is_none));
    assert_eq!(pool.clients()[0].next_allowed_ms(), 15_000);
    assert_eq!(pool.clients()[1].next_allowed_ms(), 0);
    pool.start(c.context(1000)).unwrap();
    assert!(matches!(
        pool.poll(&c, c.context(1000)).unwrap(),
        PoolEvent::PeerFailed {
            source: 0,
            error: ClientError::RateLimited(15_000)
        }
    ));
    assert!(matches!(
        pool.poll(&c, c.context(1000)).unwrap(),
        PoolEvent::Started { source: 1, .. }
    ));
    c.wall.set(0);
    assert!(matches!(
        pool.poll(&c, c.context(1000)),
        Err(ClientError::Timestamp)
    ));
    assert_eq!(calls.get(), before);
    assert!(!pool.is_running());
}

#[test]
fn peer_expiry_at_the_pool_checkpoint_does_not_end_the_round() {
    struct ScriptClock<'a>(Cell<usize>, &'a [u64]);
    impl MonotonicClock for ScriptClock<'_> {
        fn now_ms(&self) -> u64 {
            let index = self.0.get();
            self.0.set(index + 1);
            self.1[index]
        }
    }

    for (ticks, send_first) in [(&[0, 0, 10][..], false), (&[1, 2, 3, 4, 10], true)] {
        let c = Clock::default();
        let sends = Cell::new(0);
        let calls = Cell::new(0);
        let mut pool = ClientPool::new(
            [
                client(&c, &sends, &calls, None, false),
                client(&c, &sends, &calls, None, false),
            ],
            policy(1),
            10,
        )
        .unwrap();
        pool.start(c.context(100)).unwrap();
        if send_first {
            pool.poll(&c, c.context(100)).unwrap();
            pool.poll(&c, c.context(100)).unwrap();
        }
        let clock = ScriptClock(Cell::new(0), ticks);
        assert!(matches!(
            pool.poll(&c, OperationContext::new(100, &clock, &c))
                .unwrap(),
            PoolEvent::PeerFailed {
                source: 0,
                error: ClientError::Stopped(OperationStop::DeadlineElapsed)
            }
        ));
        assert_eq!(sends.get(), usize::from(send_first));
        assert_eq!(pool.clients()[0].state(), ClientState::Idle);
        assert!(pool.observations()[0].is_none());
        assert!(pool.is_running());
        c.mono.set(10);
        for _ in 0..3 {
            pool.poll(&c, c.context(100)).unwrap();
        }
        assert!(matches!(
            pool.poll(&c, c.context(100)).unwrap(),
            PoolEvent::Complete(Ok(selection)) if selection.source == 1
        ));
    }
}

#[test]
fn admitted_denial_survives_pool_deadline_after_receive() {
    struct DeadlineClock(Cell<usize>);
    impl MonotonicClock for DeadlineClock {
        fn now_ms(&self) -> u64 {
            let tick = self.0.get();
            self.0.set(tick + 1);
            if tick < 3 { 5 } else { 10 }
        }
    }

    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut pool = ClientPool::new(
        [
            client(&c, &sends, &calls, Some(*b"DENY"), false),
            client(&c, &sends, &calls, None, false),
        ],
        policy(1),
        10,
    )
    .unwrap();
    pool.start(c.context(100)).unwrap();
    pool.poll(&c, c.context(100)).unwrap();
    pool.poll(&c, c.context(100)).unwrap();
    let clock = DeadlineClock(Cell::new(0));
    assert!(matches!(
        pool.poll(&c, OperationContext::new(100, &clock, &c))
            .unwrap(),
        PoolEvent::PeerFailed {
            source: 0,
            error: ClientError::Stopped(OperationStop::DeadlineElapsed),
        }
    ));
    assert_eq!(pool.clients()[0].state(), ClientState::Disabled);
    assert!(pool.observations()[0].is_none());
    c.mono.set(10);
    for _ in 0..3 {
        pool.poll(&c, c.context(100)).unwrap();
    }
    assert!(matches!(
        pool.poll(&c, c.context(100)).unwrap(),
        PoolEvent::Complete(Ok(selection)) if selection.source == 1
    ));
    pool.start(c.context(100)).unwrap();
    assert!(matches!(
        pool.poll(&c, c.context(100)).unwrap(),
        PoolEvent::PeerFailed {
            source: 0,
            error: ClientError::Disabled
        }
    ));
    assert_eq!((sends.get(), calls.get()), (2, 4));
}

#[test]
fn denial_and_timeout_allow_other_peers_without_resetting_admission() {
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut timeout = client(&c, &sends, &calls, None, false);
    timeout = Client::new(
        {
            let mut p = timeout.into_port();
            p.fail = true;
            p
        },
        ClientLimits::default(),
    )
    .unwrap();
    let mut pool = ClientPool::new(
        [
            client(&c, &sends, &calls, Some(*b"DENY"), false),
            timeout,
            client(&c, &sends, &calls, None, false),
        ],
        policy(1),
        10,
    )
    .unwrap();
    pool.start(c.context(100)).unwrap();
    for _ in 0..3 {
        pool.poll(&c, c.context(100)).unwrap();
    }
    assert_eq!(pool.clients()[0].state(), ClientState::Disabled);
    pool.poll(&c, c.context(100)).unwrap();
    pool.poll(&c, c.context(100)).unwrap();
    c.mono.set(10);
    assert!(matches!(
        pool.poll(&c, c.context(100)).unwrap(),
        PoolEvent::PeerFailed {
            source: 1,
            error: ClientError::Stopped(OperationStop::DeadlineElapsed)
        }
    ));
    for _ in 0..3 {
        pool.poll(&c, c.context(100)).unwrap();
    }
    assert!(
        matches!(pool.poll(&c,c.context(100)).unwrap(),PoolEvent::Complete(Ok(s)) if s.source == 2)
    );
    pool.start(c.context(100)).unwrap();
    assert!(matches!(
        pool.poll(&c, c.context(100)).unwrap(),
        PoolEvent::PeerFailed {
            source: 0,
            error: ClientError::Disabled
        }
    ));
    pool.stop();
    assert_eq!(pool.into_clients()[0].state(), ClientState::Disabled);
}

#[test]
fn global_stops_and_post_callback_expiry_invalidate_collected_samples() {
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let peer = client(&c, &sends, &calls, None, false);
    let mut p = peer.into_port();
    p.post_receive_ms = Some(20);
    let mut pool = ClientPool::new(
        [Client::new_with_version(p, ClientLimits::default(), NtpVersion::V3).unwrap()],
        policy(1),
        100,
    )
    .unwrap();
    pool.start(c.context(20)).unwrap();
    pool.poll(&c, c.context(1000)).unwrap();
    pool.poll(&c, c.context(1000)).unwrap();
    assert!(matches!(
        pool.poll(&c, c.context(1000)),
        Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    assert!(!pool.is_running());
    assert!(pool.observations()[0].is_none());
    assert_eq!(sends.get(), 1);
    c.mono.set(30);
    pool.start(c.context(100)).unwrap();
    c.cancelled.set(true);
    assert!(matches!(
        pool.poll(&c, c.context(100)),
        Err(ClientError::Stopped(OperationStop::Cancelled))
    ));
    c.cancelled.set(false);
    c.mono.set(1);
    assert!(matches!(
        pool.start(c.context(100)),
        Err(ClientError::ClockRegression)
    ));
}

#[test]
fn rate_and_transport_failure_do_not_reset_or_block_other_peers() {
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut broken = client(&c, &sends, &calls, None, false).into_port();
    broken.transport_fail = true;
    let mut pool = ClientPool::new(
        [
            client(&c, &sends, &calls, Some(*b"RATE"), false),
            Client::new(broken, ClientLimits::default()).unwrap(),
            client(&c, &sends, &calls, None, false),
        ],
        policy(1),
        100,
    )
    .unwrap();
    pool.start(c.context(1000)).unwrap();
    for _ in 0..3 {
        pool.poll(&c, c.context(1000)).unwrap();
    }
    assert_eq!(pool.clients()[0].next_allowed_ms(), 30000);
    pool.poll(&c, c.context(1000)).unwrap();
    assert!(matches!(
        pool.poll(&c, c.context(1000)).unwrap(),
        PoolEvent::PeerFailed {
            source: 1,
            error: ClientError::Transport(_)
        }
    ));
    for _ in 0..3 {
        pool.poll(&c, c.context(1000)).unwrap();
    }
    assert!(
        matches!(pool.poll(&c, c.context(1000)).unwrap(), PoolEvent::Complete(Ok(s)) if s.source == 2)
    );
    c.mono.set(15000);
    pool.start(c.context(16000)).unwrap();
    assert!(matches!(
        pool.poll(&c, c.context(16000)).unwrap(),
        PoolEvent::PeerFailed {
            source: 0,
            error: ClientError::RateLimited(30000)
        }
    ));
    pool.stop();
    assert_eq!(pool.into_clients()[0].next_allowed_ms(), 30000);
}

#[test]
fn pool_adoption_and_return_preserve_the_latest_monotonic_observation_for_all_peers() {
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut first = client(&c, &sends, &calls, None, false);
    c.mono.set(20);
    first.begin(c.context(100)).unwrap();
    first.cancel();
    let mut pool = ClientPool::new(
        [first, client(&c, &sends, &calls, None, false)],
        policy(2),
        100,
    )
    .unwrap();
    c.mono.set(19);
    assert!(matches!(
        pool.start(c.context(100)),
        Err(ClientError::ClockRegression)
    ));
    c.mono.set(30);
    pool.start(c.context(100)).unwrap();
    let mut peers = pool.into_clients();
    c.mono.set(29);
    for peer in &mut peers {
        assert!(matches!(
            peer.begin(c.context(100)),
            Err(ClientError::ClockRegression)
        ));
    }
    c.mono.set(30);
    for peer in &mut peers {
        peer.begin(c.context(100)).unwrap();
    }
    assert_eq!(calls.get(), 0);
}

#[test]
fn cancellation_shortened_deadline_and_regression_discard_partial_rounds() {
    for scenario in 0..3 {
        let c = Clock::default();
        let sends = Cell::new(0);
        let calls = Cell::new(0);
        let mut second = client(&c, &sends, &calls, None, false).into_port();
        second.cancel_receive = scenario == 0;
        second.post_receive_ms = (scenario == 2).then_some(1);
        let mut pool = ClientPool::new(
            [
                client(&c, &sends, &calls, None, false),
                Client::new(second, ClientLimits::default()).unwrap(),
            ],
            policy(2),
            100,
        )
        .unwrap();
        c.mono.set(2);
        pool.start(c.context(1000)).unwrap();
        for _ in 0..3 {
            pool.poll(&c, c.context(1000)).unwrap();
        }
        assert!(pool.observations()[0].is_some());
        let deadline = if scenario == 1 { 10 } else { 1000 };
        pool.poll(&c, c.context(deadline)).unwrap();
        pool.poll(&c, c.context(2000)).unwrap();
        if scenario == 1 {
            c.mono.set(10);
        }
        let failure = pool.poll(&c, c.context(2000));
        match scenario {
            0 => assert!(matches!(
                failure,
                Err(ClientError::Stopped(OperationStop::Cancelled))
            )),
            1 => assert!(matches!(
                failure,
                Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
            )),
            _ => assert!(matches!(failure, Err(ClientError::ClockRegression))),
        }
        assert!(!pool.is_running());
        assert!(pool.observations().iter().all(Option::is_none));
    }
}

#[test]
fn construction_rejects_empty_quorum_and_busy_peers_without_io() {
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let peers: [Client<Port<'_>>; 0] = [];
    assert!(matches!(
        ClientPool::new(peers, policy(1), 100),
        Err(ClientError::Limits)
    ));
    assert!(matches!(
        ClientPool::new([client(&c, &sends, &calls, None, false)], policy(0), 100),
        Err(ClientError::Limits)
    ));
    let mut busy = client(&c, &sends, &calls, None, false);
    busy.begin(c.context(100)).unwrap();
    assert!(matches!(
        ClientPool::new([busy], policy(1), 100),
        Err(ClientError::Busy)
    ));
    assert_eq!(calls.get(), 0);
}

#[test]
fn borrowed_runtime_storage_uses_the_same_engine_and_preserves_clients() {
    use openiec61850_sntp::SourcePool;
    let c = Clock::default();
    let sends = Cell::new(0);
    let calls = Cell::new(0);
    let mut clients = [
        client(&c, &sends, &calls, None, false),
        client(&c, &sends, &calls, None, false),
    ];
    let mut observations = [None; 2];
    {
        let mut pool =
            SourcePool::with_storage(&mut clients[..], &mut observations[..], policy(2), 100)
                .unwrap();
        pool.start(c.context(1000)).unwrap();
        for _ in 0..6 {
            pool.poll(&c, c.context(1000)).unwrap();
        }
        assert!(
            matches!(pool.poll(&c, c.context(1000)).unwrap(), PoolEvent::Complete(Ok(s)) if s.agreeing == 2)
        );
        pool.stop();
    }
    assert!(observations.iter().all(Option::is_none));
    assert_eq!(clients[0].next_allowed_ms(), 15000);
    let mut empty = [];
    assert!(matches!(
        SourcePool::with_storage(&mut clients[..], &mut empty[..], policy(1), 100),
        Err(ClientError::Limits)
    ));
}
