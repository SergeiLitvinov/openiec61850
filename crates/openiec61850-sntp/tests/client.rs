//! Injected polling lifecycle, clock, deadline and resource-bound checks.
use core::{cell::Cell, fmt};
use openiec61850_platform::{
    Cancellation, DatagramPort, DatagramReceive, DatagramTransmit, MonotonicClock,
    OperationContext, OperationStop,
};
use openiec61850_sntp::{
    Client, ClientError, ClientLimits, ClientState, NtpTimestamp, PollEvent, ProtocolError,
    RecurringClient, ScheduleEvent, ScheduleLimits, TimestampClock,
};
use std::collections::VecDeque;
#[derive(Default)]
struct Clock {
    mono: Cell<u64>,
    wall: Cell<u64>,
    wall_calls: Cell<usize>,
    cancelled: Cell<bool>,
    blocked: Cell<bool>,
}
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.mono.get()
    }
}
impl TimestampClock for Clock {
    fn timestamp(&self) -> NtpTimestamp {
        self.wall_calls.set(self.wall_calls.get() + 1);
        NtpTimestamp(self.wall.get())
    }
}
impl Cancellation for Clock {
    fn is_cancelled(&self) -> bool {
        self.cancelled.get()
    }
}
impl Clock {
    fn context(&self, deadline: u64) -> OperationContext<'_> {
        OperationContext::new(deadline, self, self)
    }
}
#[derive(Debug)]
struct IoError;
impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fixture I/O failure")
    }
}
impl std::error::Error for IoError {}
struct Port<'a> {
    clock: &'a Clock,
    sends: Vec<Vec<u8>>,
    replies: VecDeque<(Vec<u8>, bool)>,
    blocked: bool,
    fail: bool,
    send_time: Option<u64>,
    receive_time: Option<u64>,
    cancel_send: bool,
    receive_calls: usize,
    claimed: Option<usize>,
}
impl<'a> Port<'a> {
    fn new(clock: &'a Clock) -> Self {
        Self {
            clock,
            sends: Vec::new(),
            replies: VecDeque::new(),
            blocked: false,
            fail: false,
            send_time: None,
            receive_time: None,
            cancel_send: false,
            receive_calls: 0,
            claimed: None,
        }
    }
}
impl DatagramPort for Port<'_> {
    type Error = IoError;
    fn transmit(&mut self, bytes: &[u8]) -> Result<DatagramTransmit, IoError> {
        if self.fail {
            if let Some(time) = self.send_time {
                self.clock.mono.set(time);
            }
            return Err(IoError);
        }
        if self.blocked || self.clock.blocked.get() {
            return Ok(DatagramTransmit::WouldBlock);
        }
        self.sends.push(bytes.to_vec());
        if let Some(time) = self.send_time {
            self.clock.mono.set(time);
        }
        if self.cancel_send {
            self.clock.cancelled.set(true);
        }
        Ok(DatagramTransmit::Sent)
    }
    fn receive(&mut self, buffer: &mut [u8]) -> Result<DatagramReceive, IoError> {
        self.receive_calls += 1;
        if let Some(time) = self.receive_time {
            self.clock.mono.set(time);
        }
        if self.fail {
            return Err(IoError);
        }
        if let Some(length) = self.claimed {
            return Ok(DatagramReceive::Data {
                length,
                truncated: false,
            });
        }
        let Some((bytes, truncated)) = self.replies.pop_front() else {
            return Ok(DatagramReceive::WouldBlock);
        };
        let length = bytes.len().min(buffer.len());
        buffer[..length].copy_from_slice(&bytes[..length]);
        Ok(DatagramReceive::Data {
            length,
            truncated: truncated || bytes.len() > buffer.len(),
        })
    }
}
fn response(origin: u64) -> Vec<u8> {
    let mut p = vec![0; 48];
    p[0] = 0x24;
    p[1] = 1;
    p[24..32].copy_from_slice(&origin.to_be_bytes());
    p[32..40].copy_from_slice(&(origin + (1 << 30)).to_be_bytes());
    p[40..48].copy_from_slice(&(origin + (1 << 31)).to_be_bytes());
    p
}
fn kiss(origin: u64, code: [u8; 4], poll: u8) -> Vec<u8> {
    let mut p = response(origin);
    p[0] = 0xe4;
    p[1] = 0;
    p[2] = poll;
    p[12..16].copy_from_slice(&code);
    p[32..48].fill(0);
    p
}
fn clock() -> Clock {
    let c = Clock::default();
    c.wall.set(100 << 32);
    c
}
#[test]
fn explicit_version3_survives_manual_scheduling_cooldown_and_permanent_denial() {
    use openiec61850_sntp::{NtpVersion, RecurringClient, ScheduleEvent, ScheduleLimits};
    let c = clock();
    let mut port = Port::new(&c);
    port.replies.push_back((response(100 << 32), false));
    let mut valid = response(100 << 32);
    valid[0] = 0x1c;
    port.replies.push_back((valid, false));
    let mut deny = kiss(102 << 32, *b"RSTR", 4);
    deny[0] = 0xdc;
    port.replies.push_back((deny, false));
    let mut client =
        Client::new_with_version(port, ClientLimits::default(), NtpVersion::V3).unwrap();
    client.begin(c.context(1000)).unwrap();
    assert_eq!(client.poll(&c, c.context(1000)).unwrap(), PollEvent::Sent);
    c.wall.set(101 << 32);
    assert_eq!(
        client.poll(&c, c.context(1000)).unwrap(),
        PollEvent::Discarded(ProtocolError::Header)
    );
    assert!(matches!(
        client.poll(&c, c.context(1000)).unwrap(),
        PollEvent::Sample(_)
    ));
    let earliest = client.next_allowed_ms();
    client.cancel();
    assert_eq!(client.next_allowed_ms(), earliest);
    let mut schedule = RecurringClient::new(
        client,
        ScheduleLimits {
            period_ms: 15000,
            timeout_ms: 1000,
        },
    )
    .unwrap();
    schedule.start(0).unwrap();
    assert_eq!(
        schedule.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::WaitingUntil(earliest)
    );
    c.mono.set(15000);
    c.wall.set(102 << 32);
    assert!(matches!(
        schedule.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Started { .. }
    ));
    assert_eq!(
        schedule.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Query(PollEvent::Sent)
    );
    c.wall.set(103 << 32);
    assert_eq!(
        schedule.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Query(PollEvent::Kiss(*b"RSTR"))
    );
    assert!(!schedule.is_running());
    let client = schedule.into_client();
    assert_eq!(client.version(), NtpVersion::V3);
    assert_eq!(client.state(), ClientState::Disabled);
    let port = client.into_port();
    assert_eq!(port.sends.len(), 2);
    assert!(port.sends.iter().all(|packet| packet[0] == 0x1b));
}
#[test]
fn manual_and_recurring_modes_share_clock_history_without_network_io() {
    let c = clock();
    let client = Client::new(Port::new(&c), ClientLimits::default()).unwrap();
    let mut schedule = RecurringClient::new(
        client,
        ScheduleLimits {
            period_ms: 15000,
            timeout_ms: 1000,
        },
    )
    .unwrap();

    schedule.start(100).unwrap();
    c.mono.set(10);
    assert_eq!(
        schedule.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::WaitingUntil(100)
    );
    schedule.stop();
    let manual = schedule.manual_client().unwrap();
    c.mono.set(9);
    assert!(matches!(
        manual.begin(c.context(100)),
        Err(ClientError::ClockRegression)
    ));
    c.mono.set(20);
    manual.begin(c.context(100)).unwrap();
    manual.cancel();

    schedule.start(100).unwrap();
    c.mono.set(19);
    assert!(matches!(
        schedule.poll(&c, &c, &c),
        Err(ClientError::ClockRegression)
    ));
    assert!(!schedule.is_running());
    schedule.start(100).unwrap();
    c.mono.set(20);
    assert_eq!(
        schedule.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::WaitingUntil(100)
    );
    let port = schedule.into_client().into_port();
    assert_eq!(port.sends, [] as [Vec<u8>; 0]);
    assert_eq!(port.receive_calls, 0);
    assert_eq!(c.wall_calls.get(), 0);
}

#[test]
fn recurring_schedule_checks_deadline_and_clock_before_exposing_sample() {
    struct ReceiveClock(Cell<usize>, [u64; 5]);
    impl MonotonicClock for ReceiveClock {
        fn now_ms(&self) -> u64 {
            let index = self.0.get();
            self.0.set(index + 1);
            self.1[index]
        }
    }

    for completion in [3, 5, 1000] {
        let c = clock();
        let mut port = Port::new(&c);
        port.replies.push_back((response(100 << 32), false));
        let client = Client::new(port, ClientLimits::default()).unwrap();
        let mut schedule = RecurringClient::new(
            client,
            ScheduleLimits {
                period_ms: 15000,
                timeout_ms: 1000,
            },
        )
        .unwrap();
        schedule.start(0).unwrap();
        assert_eq!(
            schedule.poll(&c, &c, &c).unwrap(),
            ScheduleEvent::Started { deadline_ms: 1000 }
        );
        assert_eq!(
            schedule.poll(&c, &c, &c).unwrap(),
            ScheduleEvent::Query(PollEvent::Sent)
        );
        c.wall.set(101 << 32);
        let receive = ReceiveClock(Cell::new(0), [1, 2, 3, 4, completion]);
        let result = schedule.poll(&receive, &c, &c);
        match completion {
            3 => assert!(matches!(result, Err(ClientError::ClockRegression))),
            5 => {
                assert!(matches!(
                    result,
                    Ok(ScheduleEvent::Query(PollEvent::Sample(_)))
                ));
                assert_eq!(schedule.next_due_ms(), Some(15005));
            }
            _ => assert!(matches!(
                result,
                Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
            )),
        }
        assert_eq!(schedule.is_running(), completion == 5);
        assert_eq!(schedule.deadline_ms(), None);
        assert_eq!(schedule.client().state(), ClientState::Idle);
    }
}

#[test]
fn query_sends_once_discards_wrong_origin_and_completes_without_borrowed_storage() {
    let c = clock();
    let mut p = Port::new(&c);
    p.replies.push_back((response(99 << 32), false));
    p.replies.push_back((response(100 << 32), false));
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(5000)).unwrap();
    assert_eq!(client.state(), ClientState::Ready);
    assert!(matches!(
        client.begin(c.context(5000)),
        Err(ClientError::Busy)
    ));
    assert_eq!(client.poll(&c, c.context(5000)).unwrap(), PollEvent::Sent);
    c.wall.set(101 << 32);
    assert_eq!(
        client.poll(&c, c.context(5000)).unwrap(),
        PollEvent::Discarded(ProtocolError::Origin)
    );
    let PollEvent::Sample(sample) = client.poll(&c, c.context(5000)).unwrap() else {
        panic!()
    };
    assert_eq!(sample.delay_q32, 3 << 30);
    assert_eq!(sample.offset_q32, -(1 << 29));
    assert_eq!(client.state(), ClientState::Idle);
    assert!(matches!(
        client.begin(c.context(50_000)),
        Err(ClientError::RateLimited(15_000))
    ));
    let p = client.into_port();
    assert_eq!(p.sends.len(), 1);
    assert_eq!(p.receive_calls, 2);
    assert_eq!(sample.stratum, 1);
}
#[test]
fn would_block_retries_refresh_transmit_timestamp_but_never_retransmit_sent_query() {
    let c = clock();
    let p = Port::new(&c);
    c.blocked.set(true);
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(5000)).unwrap();
    assert_eq!(
        client.poll(&c, c.context(5000)).unwrap(),
        PollEvent::Pending
    );
    assert_eq!(client.state(), ClientState::Ready);
    c.blocked.set(false);
    c.wall.set(101 << 32);
    assert_eq!(client.poll(&c, c.context(5000)).unwrap(), PollEvent::Sent);
    for _ in 0..3 {
        assert_eq!(
            client.poll(&c, c.context(5000)).unwrap(),
            PollEvent::Pending
        );
    }
    let p = client.into_port();
    assert_eq!(p.sends.len(), 1);
    assert_eq!(&p.sends[0][40..48], &(101_u64 << 32).to_be_bytes());
}
#[test]
fn original_and_shortened_deadlines_cannot_be_extended_and_cancel_does_not_send() {
    let c = clock();
    let mut client = Client::new(Port::new(&c), ClientLimits::default()).unwrap();
    client.begin(c.context(100)).unwrap();
    c.mono.set(100);
    assert!(matches!(
        client.poll(&c, c.context(5000)),
        Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    c.mono.set(110);
    client.begin(c.context(1000)).unwrap();
    assert_eq!(client.poll(&c, c.context(200)).unwrap(), PollEvent::Sent);
    c.mono.set(200);
    assert!(matches!(
        client.poll(&c, c.context(1000)),
        Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    c.mono.set(20_000);
    c.cancelled.set(true);
    assert!(matches!(
        client.begin(c.context(25_000)),
        Err(ClientError::Stopped(OperationStop::Cancelled))
    ));
    assert_eq!(client.into_port().sends.len(), 1);
}
#[test]
fn post_send_stop_preserves_cooldown_and_post_receive_stop_never_publishes_sample() {
    for cancelled in [false, true] {
        let c = clock();
        let mut p = Port::new(&c);
        if cancelled {
            p.cancel_send = true;
        } else {
            p.send_time = Some(100);
        }
        let mut client = Client::new(p, ClientLimits::default()).unwrap();
        client.begin(c.context(100)).unwrap();
        assert!(matches!(
            client.poll(&c, c.context(100)),
            Err(ClientError::Stopped(_))
        ));
        assert_eq!(client.state(), ClientState::Idle);
        assert!(client.next_allowed_ms() >= 15_000);
        assert_eq!(client.into_port().sends.len(), 1);
    }
    let c = clock();
    let mut p = Port::new(&c);
    p.receive_time = Some(100);
    p.replies.push_back((response(100 << 32), false));
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(100)).unwrap();
    client.poll(&c, c.context(100)).unwrap();
    c.wall.set(101 << 32);
    assert!(matches!(
        client.poll(&c, c.context(5000)),
        Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    assert_eq!(c.wall_calls.get(), 1);
}
#[test]
fn receive_timestamp_is_sampled_only_when_a_complete_datagram_arrives() {
    let c = clock();
    let mut p = Port::new(&c);
    p.replies.push_back((vec![0; 48], true));
    p.replies.push_back((vec![0; 47], false));
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(100)).unwrap();
    assert_eq!(client.poll(&c, c.context(100)).unwrap(), PollEvent::Sent);
    for expected in [
        PollEvent::Discarded(ProtocolError::Length),
        PollEvent::Discarded(ProtocolError::Length),
        PollEvent::Pending,
    ] {
        assert_eq!(client.poll(&c, c.context(100)).unwrap(), expected);
        assert_eq!(c.wall_calls.get(), 1);
    }
}

#[test]
fn correlated_measurement_requires_local_time_but_kiss_does_not() {
    for destination in [0, 99 << 32] {
        let c = clock();
        let mut p = Port::new(&c);
        p.replies.push_back((response(100 << 32), false));
        let mut client = Client::new(p, ClientLimits::default()).unwrap();
        client.begin(c.context(100)).unwrap();
        assert_eq!(client.poll(&c, c.context(100)).unwrap(), PollEvent::Sent);
        c.wall.set(destination);
        assert!(matches!(
            client.poll(&c, c.context(100)),
            Err(ClientError::Timestamp)
        ));
        assert_eq!(client.state(), ClientState::Idle);
        assert_eq!(client.next_allowed_ms(), 15_000);
    }

    let c = clock();
    let mut p = Port::new(&c);
    p.replies.push_back((response(99 << 32), false));
    p.replies.push_back((kiss(100 << 32, *b"DENY", 4), false));
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(100)).unwrap();
    assert_eq!(client.poll(&c, c.context(100)).unwrap(), PollEvent::Sent);
    c.wall.set(0);
    assert_eq!(
        client.poll(&c, c.context(100)).unwrap(),
        PollEvent::Discarded(ProtocolError::Origin)
    );
    assert_eq!(
        client.poll(&c, c.context(100)).unwrap(),
        PollEvent::Kiss(*b"DENY")
    );
    assert_eq!(c.wall_calls.get(), 1);
    assert_eq!(client.state(), ClientState::Disabled);
}

#[test]
fn transport_error_checks_stop_and_retains_the_observed_clock() {
    let c = clock();
    let mut p = Port::new(&c);
    p.fail = true;
    p.send_time = Some(25);
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(100)).unwrap();
    assert!(matches!(
        client.poll(&c, c.context(100)),
        Err(ClientError::Transport(_))
    ));
    assert_eq!(client.next_allowed_ms(), 0);
    c.mono.set(24);
    assert!(matches!(
        client.begin(c.context(100)),
        Err(ClientError::ClockRegression)
    ));
    c.mono.set(25);
    client.begin(c.context(30)).unwrap();
    let mut p = Port::new(&c);
    p.fail = true;
    p.send_time = Some(30);
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(30)).unwrap();
    assert!(matches!(
        client.poll(&c, c.context(100)),
        Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    assert_eq!(client.state(), ClientState::Idle);
}

#[test]
fn rate_doubles_persistently_honors_server_poll_and_deny_cannot_be_reset() {
    let c = clock();
    let mut p = Port::new(&c);
    p.replies.push_back((kiss(100 << 32, *b"RATE", 6), false));
    p.replies.push_back((kiss(101 << 32, *b"RATE", 0), false));
    p.replies.push_back((kiss(102 << 32, *b"DENY", 0), false));
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(1000)).unwrap();
    client.poll(&c, c.context(1000)).unwrap();
    assert_eq!(
        client.poll(&c, c.context(1000)).unwrap(),
        PollEvent::Kiss(*b"RATE")
    );
    assert_eq!(client.next_allowed_ms(), 64_000);
    client.cancel();
    assert!(matches!(
        client.begin(c.context(1000)),
        Err(ClientError::RateLimited(64_000))
    ));
    c.mono.set(64_000);
    c.wall.set(101 << 32);
    client.begin(c.context(65_000)).unwrap();
    client.poll(&c, c.context(65_000)).unwrap();
    client.poll(&c, c.context(65_000)).unwrap();
    assert_eq!(client.next_allowed_ms(), 192_000);
    c.mono.set(192_000);
    c.wall.set(102 << 32);
    client.begin(c.context(193_000)).unwrap();
    client.poll(&c, c.context(193_000)).unwrap();
    assert_eq!(
        client.poll(&c, c.context(193_000)).unwrap(),
        PollEvent::Kiss(*b"DENY")
    );
    client.cancel();
    assert_eq!(client.state(), ClientState::Disabled);
    assert!(matches!(
        client.begin(c.context(500_000)),
        Err(ClientError::Disabled)
    ));
}
#[test]
fn unknown_kiss_truncation_and_bad_packets_share_finite_budget() {
    let c = clock();
    let mut p = Port::new(&c);
    p.replies.push_back((kiss(100 << 32, *b"XNEW", 0), false));
    p.replies.push_back((response(100 << 32), true));
    p.replies.push_back((vec![0; 49], false));
    let mut client = Client::new(
        p,
        ClientLimits {
            max_rejected_packets: 3,
            ..ClientLimits::default()
        },
    )
    .unwrap();
    client.begin(c.context(1000)).unwrap();
    client.poll(&c, c.context(1000)).unwrap();
    assert_eq!(
        client.poll(&c, c.context(1000)).unwrap(),
        PollEvent::IgnoredKiss(*b"XNEW")
    );
    assert_eq!(
        client.poll(&c, c.context(1000)).unwrap(),
        PollEvent::Discarded(ProtocolError::Length)
    );
    assert!(matches!(
        client.poll(&c, c.context(1000)),
        Err(ClientError::ReplyBudget)
    ));
    assert_eq!(client.state(), ClientState::Idle);
}
#[test]
fn time_policy_nonadvancing_timestamp_and_clock_regression_fail_explicitly() {
    let c = clock();
    let mut p = Port::new(&c);
    p.replies.push_back((response(100 << 32), false));
    let mut client = Client::new(
        p,
        ClientLimits {
            max_delay_ms: 1,
            ..ClientLimits::default()
        },
    )
    .unwrap();
    client.begin(c.context(1000)).unwrap();
    client.poll(&c, c.context(1000)).unwrap();
    c.wall.set(101 << 32);
    assert_eq!(
        client.poll(&c, c.context(1000)).unwrap(),
        PollEvent::Discarded(ProtocolError::TimeLimit)
    );
    client.cancel();
    c.mono.set(15_000);
    c.wall.set(100 << 32);
    client.begin(c.context(16_000)).unwrap();
    assert!(matches!(
        client.poll(&c, c.context(16_000)),
        Err(ClientError::Timestamp)
    ));
    assert_eq!(client.state(), ClientState::Idle);
    c.wall.set(102 << 32);
    client.begin(c.context(16_000)).unwrap();
    c.mono.set(14_999);
    assert!(matches!(
        client.poll(&c, c.context(16_000)),
        Err(ClientError::ClockRegression)
    ));
}
#[test]
fn invalid_limits_adapter_errors_and_capacity_lies_are_not_retried() {
    let c = clock();
    for limits in [
        ClientLimits {
            min_interval_ms: 1,
            ..ClientLimits::default()
        },
        ClientLimits {
            max_rejected_packets: 0,
            ..ClientLimits::default()
        },
        ClientLimits {
            max_delay_ms: 0,
            ..ClientLimits::default()
        },
        ClientLimits {
            max_offset_seconds: 0,
            ..ClientLimits::default()
        },
        ClientLimits {
            max_offset_seconds: 1 << 30,
            ..ClientLimits::default()
        },
    ] {
        assert!(matches!(
            Client::new(Port::new(&c), limits),
            Err(ClientError::Limits)
        ));
    }
    let mut p = Port::new(&c);
    p.fail = true;
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(1000)).unwrap();
    assert!(matches!(
        client.poll(&c, c.context(1000)),
        Err(ClientError::Transport(_))
    ));
    assert_eq!(client.state(), ClientState::Idle);
    let mut p = Port::new(&c);
    p.claimed = Some(50);
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(1000)).unwrap();
    client.poll(&c, c.context(1000)).unwrap();
    assert!(matches!(
        client.poll(&c, c.context(1000)),
        Err(ClientError::TransportContract)
    ));
}

#[test]
fn extreme_rate_exponent_saturates_and_rstr_is_permanent() {
    for code in [*b"RATE", *b"RSTR"] {
        let c = clock();
        let mut p = Port::new(&c);
        p.replies.push_back((kiss(99 << 32, code, 127), false));
        p.replies.push_back((kiss(100 << 32, code, 127), false));
        let mut client = Client::new(p, ClientLimits::default()).unwrap();
        client.begin(c.context(1000)).unwrap();
        client.poll(&c, c.context(1000)).unwrap();
        assert_eq!(
            client.poll(&c, c.context(1000)).unwrap(),
            PollEvent::Discarded(ProtocolError::Origin)
        );
        assert_eq!(client.state(), ClientState::Waiting);
        assert_eq!(client.next_allowed_ms(), 15_000);
        assert_eq!(
            client.poll(&c, c.context(1000)).unwrap(),
            PollEvent::Kiss(code)
        );
        client.cancel();
        if &code == b"RATE" {
            assert_eq!(client.next_allowed_ms(), u64::MAX);
            assert!(matches!(
                client.begin(c.context(1000)),
                Err(ClientError::RateLimited(u64::MAX))
            ));
        } else {
            assert_eq!(client.state(), ClientState::Disabled);
            assert!(matches!(
                client.begin(c.context(1000)),
                Err(ClientError::Disabled)
            ));
        }
    }
}
#[test]
fn successful_send_fences_a_rollback_between_post_send_clock_reads() {
    struct SendClock(Cell<usize>);
    impl MonotonicClock for SendClock {
        fn now_ms(&self) -> u64 {
            let read = self.0.get();
            self.0.set(read + 1);
            [0, 1, 50, 49][read]
        }
    }
    let c = clock();
    let mut client = Client::new(Port::new(&c), ClientLimits::default()).unwrap();
    client.begin(c.context(1000)).unwrap();
    let send_clock = SendClock(Cell::new(0));
    assert!(matches!(
        client.poll(&c, OperationContext::new(1000, &send_clock, &c)),
        Err(ClientError::ClockRegression)
    ));
    assert_eq!(client.next_allowed_ms(), 15_050);
    assert_eq!(client.state(), ClientState::Idle);
    c.mono.set(49);
    assert!(matches!(
        client.begin(c.context(1000)),
        Err(ClientError::ClockRegression)
    ));
    assert_eq!(client.into_port().sends.len(), 1);
}

#[test]
fn clock_regression_after_successful_send_cannot_erase_or_shorten_cooldown() {
    let c = clock();
    c.mono.set(100);
    let mut p = Port::new(&c);
    p.send_time = Some(1);
    let mut client = Client::new(p, ClientLimits::default()).unwrap();
    client.begin(c.context(1000)).unwrap();
    assert!(matches!(
        client.poll(&c, c.context(1000)),
        Err(ClientError::ClockRegression)
    ));
    assert_eq!(client.next_allowed_ms(), 15_100);
    assert_eq!(client.state(), ClientState::Idle);
    c.mono.set(100);
    assert!(matches!(
        client.begin(c.context(1000)),
        Err(ClientError::RateLimited(15_100))
    ));
    assert_eq!(client.into_port().sends.len(), 1);
}

// Recurring policy scenarios are queued for the combined verification pass.
#[test]
fn recurring_timer_overflow_rejects_admission_but_preserves_a_completed_sample() {
    let limits = ScheduleLimits {
        period_ms: 15_000,
        timeout_ms: 100,
    };
    let c = clock();
    let mut port = Port::new(&c);
    port.replies.push_back((response(100 << 32), false));
    let client = Client::new(port, ClientLimits::default()).unwrap();
    let mut recurring = RecurringClient::new(client, limits).unwrap();

    c.mono.set(u64::MAX - 99);
    recurring.start(0).unwrap();
    assert!(matches!(
        recurring.poll(&c, &c, &c),
        Err(ClientError::Limits)
    ));
    assert!(!recurring.is_running());
    assert_eq!(recurring.deadline_ms(), None);
    assert_eq!(c.wall_calls.get(), 0);

    recurring
        .configure(ScheduleLimits {
            timeout_ms: 99,
            ..limits
        })
        .unwrap();
    recurring.start(0).unwrap();
    assert_eq!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Started {
            deadline_ms: u64::MAX
        }
    );
    assert_eq!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Query(PollEvent::Sent)
    );
    c.mono.set(u64::MAX - 1);
    c.wall.set(101 << 32);
    assert!(matches!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Query(PollEvent::Sample(_))
    ));
    assert!(!recurring.is_running());
    assert_eq!(recurring.next_due_ms(), None);
    assert_eq!(recurring.client().next_allowed_ms(), u64::MAX);
    assert_eq!(recurring.poll(&c, &c, &c).unwrap(), ScheduleEvent::Stopped);
    assert_eq!(recurring.into_client().into_port().sends.len(), 1);
}

#[test]
fn recurring_queries_have_fixed_deadlines_and_skip_missed_periods() {
    let c = clock();
    let mut p = Port::new(&c);
    p.replies.push_back((response(100 << 32), false));
    let client = Client::new(p, ClientLimits::default()).unwrap();
    let mut recurring = RecurringClient::new(
        client,
        ScheduleLimits {
            period_ms: 15000,
            timeout_ms: 1000,
        },
    )
    .unwrap();
    assert_eq!(recurring.poll(&c, &c, &c).unwrap(), ScheduleEvent::Stopped);
    recurring.start(10).unwrap();
    assert_eq!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::WaitingUntil(10)
    );
    c.mono.set(10);
    assert_eq!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Started { deadline_ms: 1010 }
    );
    assert!(matches!(recurring.start(20), Err(ClientError::Busy)));
    assert_eq!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Query(PollEvent::Sent)
    );
    c.mono.set(20);
    c.wall.set(101 << 32);
    assert!(matches!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Query(PollEvent::Sample(_))
    ));
    assert_eq!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::WaitingUntil(15020)
    );
    c.mono.set(50000);
    assert_eq!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Started { deadline_ms: 51000 }
    );
    recurring.stop();
    assert_eq!(recurring.into_client().into_port().sends.len(), 1);
}
#[test]
fn recurring_stop_restart_preserves_rate_and_permanent_denial() {
    for code in [*b"RATE", *b"DENY"] {
        let c = clock();
        let mut p = Port::new(&c);
        p.replies.push_back((kiss(100 << 32, code, 0), false));
        let mut recurring = RecurringClient::new(
            Client::new(p, ClientLimits::default()).unwrap(),
            ScheduleLimits {
                period_ms: 15000,
                timeout_ms: 1000,
            },
        )
        .unwrap();
        recurring.start(0).unwrap();
        recurring.poll(&c, &c, &c).unwrap();
        recurring.poll(&c, &c, &c).unwrap();
        assert_eq!(
            recurring.poll(&c, &c, &c).unwrap(),
            ScheduleEvent::Query(PollEvent::Kiss(code))
        );
        let admission = recurring.client().next_allowed_ms();
        recurring.stop();
        if code == *b"DENY" {
            assert!(matches!(recurring.start(0), Err(ClientError::Disabled)));
        } else {
            recurring.start(0).unwrap();
            assert!(admission >= 30000);
            assert_eq!(
                recurring.poll(&c, &c, &c).unwrap(),
                ScheduleEvent::WaitingUntil(admission)
            );
        }
    }
}
#[test]
fn recurring_timeout_cancellation_and_clock_regression_stop_without_retry() {
    let c = clock();
    c.blocked.set(true);
    let mut recurring = RecurringClient::new(
        Client::new(Port::new(&c), ClientLimits::default()).unwrap(),
        ScheduleLimits {
            period_ms: 15000,
            timeout_ms: 100,
        },
    )
    .unwrap();
    recurring.start(0).unwrap();
    recurring.poll(&c, &c, &c).unwrap();
    assert_eq!(
        recurring.poll(&c, &c, &c).unwrap(),
        ScheduleEvent::Query(PollEvent::Pending)
    );
    c.mono.set(100);
    assert!(matches!(
        recurring.poll(&c, &c, &c),
        Err(ClientError::Stopped(OperationStop::DeadlineElapsed))
    ));
    assert!(!recurring.is_running());
    recurring.start(1000).unwrap();
    c.mono.set(101);
    recurring.poll(&c, &c, &c).unwrap();
    c.mono.set(100);
    assert!(matches!(
        recurring.poll(&c, &c, &c),
        Err(ClientError::ClockRegression)
    ));
    c.mono.set(102);
    recurring.start(1000).unwrap();
    c.cancelled.set(true);
    assert!(matches!(
        recurring.poll(&c, &c, &c),
        Err(ClientError::Stopped(OperationStop::Cancelled))
    ));
    assert_eq!(recurring.poll(&c, &c, &c).unwrap(), ScheduleEvent::Stopped);
    assert_eq!(
        recurring.into_client().into_port().sends,
        Vec::<Vec<u8>>::new()
    );
}
