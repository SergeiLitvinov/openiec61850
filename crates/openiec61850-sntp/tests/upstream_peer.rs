//! Authored packet oracle and a separately linked public peer. No peer implementation is reused.
#![cfg(feature = "std")]
use openiec61850_platform::{NeverCancel, OperationContext, StdUdpPort, SystemMonotonicClock};
use openiec61850_sntp::{
    Client, ClientLimits, ClientState, NtpTimestamp, NtpVersion, PollEvent, ProtocolError,
    TimestampClock,
};
use std::{
    cell::Cell,
    net::UdpSocket,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const CASES: &[&str] = &[
    "valid",
    "leap1",
    "leap2",
    "root-quality",
    "era-wrap",
    "origin",
    "header-v3",
    "header-v4",
    "mode",
    "leap3",
    "stratum16",
    "short",
    "tail",
    "zero-rx",
    "zero-tx",
    "backwards",
    "rate",
    "deny",
    "rstr",
    "unknown-kod",
    "rogue",
];
struct Wall(Cell<u64>);
impl TimestampClock for Wall {
    fn timestamp(&self) -> NtpTimestamp {
        NtpTimestamp(self.0.get())
    }
}
fn epoch(case: &str) -> (u64, u32) {
    if case == "era-wrap" {
        (2_085_978_495, 875_000_000)
    } else {
        (1_800_000_000, 0)
    }
}
fn base(case: &str) -> NtpTimestamp {
    let (s, n) = epoch(case);
    NtpTimestamp::from_unix(s, n).unwrap()
}
fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
}
fn response(request: &[u8], case: &str, step: u64) -> Vec<u8> {
    assert_eq!(request.len(), 48);
    let origin = u64::from_be_bytes(request[40..48].try_into().unwrap());
    let origin = if origin == 0 { base(case).0 } else { origin };
    let mut packet = vec![0_u8; 48];
    packet[0] = (request[0] & 0x38) | 4;
    packet[1] = 2;
    packet[2] = 4;
    packet[3] = 236; // signed precision -20; no library encoder constructs the oracle.
    packet[4..8].copy_from_slice(&32768_i32.to_be_bytes());
    packet[8..12].copy_from_slice(&16384_u32.to_be_bytes());
    packet[12..16].copy_from_slice(b"GPS\0");
    packet[16..24].copy_from_slice(&origin.wrapping_sub(1 << 32).to_be_bytes());
    packet[24..32].copy_from_slice(&request[40..48]);
    packet[32..40].copy_from_slice(&origin.wrapping_add(step).to_be_bytes());
    packet[40..48].copy_from_slice(&origin.wrapping_add(step * 2).to_be_bytes());
    match case {
        "leap1" => packet[0] |= 0x40,
        "leap2" => packet[0] |= 0x80,
        "root-quality" => {
            packet[4..8].copy_from_slice(&(-65536_i32).to_be_bytes());
            packet[8..12].fill(255);
        }
        "origin" => packet[31] ^= 1,
        "header-v3" => packet[0] = 0x1c,
        "header-v4" => packet[0] = 0x24,
        "mode" => packet[0] = (packet[0] & 0xf8) | 5,
        "leap3" => packet[0] |= 0xc0,
        "stratum16" => packet[1] = 16,
        "short" => {
            packet.pop();
        }
        "tail" => packet.push(0),
        "zero-rx" => packet[32..40].fill(0),
        "zero-tx" => packet[40..48].fill(0),
        "backwards" => packet[40..48].copy_from_slice(&origin.to_be_bytes()),
        "rate" | "deny" | "rstr" | "unknown-kod" => {
            packet[1] = 0;
            packet[12..16].copy_from_slice(match case {
                "rate" => b"RATE",
                "deny" => b"DENY",
                "rstr" => b"RSTR",
                _ => b"XXXX",
            });
        }
        "valid" | "era-wrap" | "rogue" => (),
        _ => panic!("unknown case"),
    }
    packet
}
fn poll(client: &mut Client<StdUdpPort>, wall: &Wall, context: OperationContext<'_>) -> PollEvent {
    loop {
        match client.poll(wall, context).unwrap() {
            PollEvent::Pending => std::thread::sleep(Duration::from_millis(1)),
            event => return event,
        }
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Keep each connected-peer exchange and validation/control/repair outcome in one fixture"
)]
fn native(case: &str, version: NtpVersion) -> &'static str {
    let server = socket();
    let port =
        StdUdpPort::bind("127.0.0.1:0".parse().unwrap(), server.local_addr().unwrap()).unwrap();
    let mut client = Client::new_with_version(port, ClientLimits::default(), version).unwrap();
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(2000, &clock, &NeverCancel);
    let wall = Wall(Cell::new(base(case).0));
    client.begin(context).unwrap();
    assert_eq!(poll(&mut client, &wall, context), PollEvent::Sent);
    let mut request = [0; 128];
    let (length, peer) = server.recv_from(&mut request).unwrap();
    assert_eq!(length, 48);
    assert_eq!(request[0], (version.number() << 3) | 3);
    wall.0.set(base(case).0.wrapping_add(1 << 32));
    let packet = response(&request[..length], case, 1 << 30);
    if case == "rogue" {
        socket().send_to(&packet, peer).unwrap();
        let until = Instant::now() + Duration::from_millis(30);
        while Instant::now() < until {
            assert_eq!(client.poll(&wall, context).unwrap(), PollEvent::Pending);
            std::thread::sleep(Duration::from_millis(1));
        }
        server
            .send_to(&response(&request[..length], "valid", 1 << 30), peer)
            .unwrap();
        assert!(matches!(
            poll(&mut client, &wall, context),
            PollEvent::Sample(_)
        ));
        return "peer-filter";
    }
    server.send_to(&packet, peer).unwrap();
    let event = poll(&mut client, &wall, context);
    let sample_case = matches!(
        case,
        "valid" | "leap1" | "leap2" | "root-quality" | "era-wrap"
    ) || (case == "header-v3" && version == NtpVersion::V3)
        || (case == "header-v4" && version == NtpVersion::V4);
    match case {
        _ if sample_case => {
            let PollEvent::Sample(sample) = event else {
                panic!("{case}: {event:?}");
            };
            assert_eq!(sample.delay_q32, 3 << 30);
            assert_eq!(sample.offset_q32, -(1 << 29));
            assert_eq!(
                sample.leap,
                match case {
                    "leap1" => 1,
                    "leap2" => 2,
                    _ => 0,
                }
            );
            assert_eq!(sample.stratum, 2);
            assert_eq!(sample.reference_id, *b"GPS\0");
            assert_eq!(
                sample.root_delay_q16,
                if case == "root-quality" {
                    -65536
                } else {
                    32768
                }
            );
            assert_eq!(
                sample.root_dispersion_q16,
                if case == "root-quality" {
                    u32::MAX
                } else {
                    16384
                }
            );
            assert_eq!(client.state(), ClientState::Idle);
            "sample"
        }
        "rate" | "deny" | "rstr" => {
            assert!(matches!(event, PollEvent::Kiss(_)));
            assert_eq!(
                client.state(),
                if case == "rate" {
                    ClientState::Idle
                } else {
                    ClientState::Disabled
                }
            );
            if case == "rate" {
                assert!(client.next_allowed_ms() >= 30_000);
            }
            "kiss"
        }
        _ => {
            let expected = match case {
                "origin" => ProtocolError::Origin,
                "header-v3" | "header-v4" | "mode" => ProtocolError::Header,
                "leap3" | "stratum16" => ProtocolError::Unsynchronized,
                "short" | "tail" => ProtocolError::Length,
                _ => ProtocolError::Timestamp,
            };
            if case == "unknown-kod" {
                assert_eq!(event, PollEvent::IgnoredKiss(*b"XXXX"));
            } else {
                assert_eq!(event, PollEvent::Discarded(expected));
            }
            assert_eq!(client.state(), ClientState::Waiting);
            server
                .send_to(&response(&request[..length], "valid", 1 << 30), peer)
                .unwrap();
            assert!(matches!(
                poll(&mut client, &wall, context),
                PollEvent::Sample(_)
            ));
            "discard-then-sample"
        }
    }
}
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn upstream(binary: &str, case: &str, ip_only: bool, multiple: bool) -> (bool, bool, u8, u64) {
    let server = socket();
    let (seconds, nanos) = epoch(case);
    let alternates: Vec<_> = (0..if multiple { 2 } else { 0 })
        .map(|_| socket())
        .collect();
    let mut child = Command::new(binary)
        .args([
            server.local_addr().unwrap().port().to_string(),
            seconds.to_string(),
            nanos.to_string(),
            if ip_only {
                "ip-only".to_owned()
            } else {
                "raw".to_owned()
            },
        ])
        .args(
            alternates
                .iter()
                .map(|socket| socket.local_addr().unwrap().port().to_string()),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut request = [0; 128];
    let receive = server.recv_from(&mut request);
    if receive.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let (mut length, mut peer) = receive.unwrap();
    if multiple {
        // Drop the first request. Observe which configured endpoint gets the retry.
        assert_eq!(request[0], 0x1b);
        let retry = server
            .recv_from(&mut request)
            .expect("retry on last registered endpoint");
        assert_eq!(retry.1, peer);
        (length, peer) = retry;
    }
    let packet = response(&request[..length], case, (1_u64 << 32) / 1000);
    std::thread::sleep(Duration::from_millis(if multiple { 80 } else { 5 }));
    if case == "rogue" {
        socket().send_to(&packet, peer).unwrap();
    } else {
        server.send_to(&packet, peer).unwrap();
    }
    let until = Instant::now() + Duration::from_secs(4);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("peer timeout: {case}");
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for alternate in alternates {
        alternate.set_nonblocking(true).unwrap();
        assert_eq!(
            alternate.recv_from(&mut request).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(
        output
            .lines()
            .any(|line| line == "SNTP-CLOCK-CAPTURE 1234567890123456789")
    );
    let record = output
        .lines()
        .find(|line| line.starts_with("SNTP-RESULT "))
        .unwrap();
    let field = |name: &str| -> u64 {
        record
            .split_whitespace()
            .find_map(|item| item.strip_prefix(name))
            .unwrap()
            .parse()
            .unwrap()
    };
    let set = field("sets=") != 0;
    let synchronized = field("synced=") != 0;
    if case == "valid" && ip_only {
        assert!(
            set && synchronized,
            "positive peer baseline: {output}, request={:02x?}",
            &request[..length]
        );
    }
    if !ip_only {
        assert!(output.contains("ignoring response from unexpected source"));
    }
    (set, synchronized, request[0], field("target="))
}

#[test]
#[ignore = "requires separately built pinned public SNTP peer; never sets a host clock"]
fn independent_public_peer_matrix() {
    let peer =
        std::env::var("OPENIEC61850_SNTP_PEER").expect("use tests/interop/run-sntp-peer-test.py");
    let raw = upstream(&peer, "valid", false, false);
    assert!(!raw.0 && !raw.1);
    println!("SNTP RAW HAL SOURCE REFUSAL CONFIRMED");
    for case in CASES {
        let result = native(case, NtpVersion::V4);
        let legacy = native(case, NtpVersion::V3);
        let (set, synchronized, header, target) = upstream(&peer, case, true, false);
        let expected = !matches!(*case, "mode" | "leap3" | "stratum16" | "short");
        assert_eq!(
            (set, synchronized),
            (expected, expected),
            "pinned public peer changed: {case}"
        );
        assert_eq!(header, 0x1b);
        // This controlled Windows/HAL profile reports zero to the clock setter; flags alone
        // are not acceptance of absolute time or clock discipline. Calibration above is exact.
        assert_eq!(target, 0, "pinned clock-write observation changed: {case}");
        println!(
            "SNTP-OBS {case} native4={result} native3={legacy} peer_set={} peer_synced={} request={header} target={target}",
            u8::from(set),
            u8::from(synchronized)
        );
    }
    for (version, case) in [(NtpVersion::V3, "header-v3"), (NtpVersion::V4, "header-v4")] {
        native_pool_rounds(version);
        let (set, synced, header, _) = upstream(&peer, case, true, true);
        assert!(set && synced);
        assert_eq!(header, 0x1b);
        println!(
            "SNTP-MULTI v{} Rust quorum/loss/recovery PASS upstream last-server retry/delayed reply PASS",
            version.number()
        );
    }
    println!("SNTP PUBLIC PEER MATRIX PASS profiles={}", CASES.len());
}
struct ScenarioTime(Cell<u64>);

impl openiec61850_platform::MonotonicClock for ScenarioTime {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}
impl TimestampClock for ScenarioTime {
    fn timestamp(&self) -> NtpTimestamp {
        NtpTimestamp(base("valid").0.wrapping_add((self.0.get() << 32) / 1000))
    }
}

// UDP carries the actual queries. A shared test clock makes timeout boundaries and
// measured round trips independent of scheduler jitter on the host.
#[allow(clippy::cast_possible_wrap, reason = "Bounded signed range")]
fn native_pool_rounds(version: NtpVersion) {
    use openiec61850_platform::OperationStop;
    use openiec61850_sntp::{ClientError, ClientPool, PoolEvent, SelectionError, SelectionPolicy};

    let servers = [socket(), socket(), socket()];
    let clients = servers.each_ref().map(|server| {
        let port =
            StdUdpPort::bind("127.0.0.1:0".parse().unwrap(), server.local_addr().unwrap()).unwrap();
        Client::new_with_version(port, ClientLimits::default(), version).unwrap()
    });
    let mut pool = ClientPool::new(
        clients,
        SelectionPolicy {
            min_agree: 2,
            max_age_ms: 1000,
            max_distance_q32: 1 << 32,
            oscillator_ppm: 0,
        },
        200,
    )
    .unwrap();
    let clock = ScenarioTime(Cell::new(0));
    let mut late = None;
    // Round 1 loses A; round 2 has only A within dispersion policy; round 3 recovers all.
    for (round, delays) in [
        [None, Some(96), Some(16)],
        [Some(16), None, Some(16)],
        [Some(12), Some(48), Some(72)],
    ]
    .into_iter()
    .enumerate()
    {
        clock.0.set(20_000 * round as u64);
        let ctx = OperationContext::new(clock.0.get() + 1000, &clock, &NeverCancel);
        pool.start(ctx).unwrap();
        assert!(pool.observations().iter().all(Option::is_none));
        for (source, delay) in delays.into_iter().enumerate() {
            assert!(
                matches!(pool.poll(&clock,ctx).unwrap(),PoolEvent::Started {source:i,..} if i==source)
            );
            assert!(
                matches!(pool.poll(&clock,ctx).unwrap(),PoolEvent::Query {source:i,event:PollEvent::Sent} if i==source)
            );
            let server = &servers[source];
            let mut wire = [0; 128];
            let (size, addr) = server.recv_from(&mut wire).unwrap();
            assert_eq!(wire[0], version.number() << 3 | 3);
            let mut reply = response(&wire[..size], "valid", 0);
            let Some(ms) = delay else {
                if round == 0 {
                    late = Some(reply);
                }
                clock.0.set(clock.0.get() + 200);
                assert!(
                    matches!(pool.poll(&clock,ctx).unwrap(),PoolEvent::PeerFailed {source:i,error:ClientError::Stopped(OperationStop::DeadlineElapsed)} if i==source)
                );
                continue;
            };
            if round == 1 && source == 0 {
                server.send_to(&late.take().unwrap(), addr).unwrap();
                assert!(matches!(
                    pool.poll(&clock, ctx).unwrap(),
                    PoolEvent::Query {
                        source: 0,
                        event: PollEvent::Discarded(ProtocolError::Origin)
                    }
                ));
            }
            if round == 1 && source == 2 {
                reply[8..12].copy_from_slice(&(2_u32 << 16).to_be_bytes());
            }
            clock.0.set(clock.0.get() + ms);
            server.send_to(&reply, addr).unwrap();
            let PoolEvent::Query {
                source: i,
                event: PollEvent::Sample(sample),
            } = pool.poll(&clock, ctx).unwrap()
            else {
                panic!("missing round {round} source {source} sample")
            };
            assert_eq!(i, source);
            assert!(sample.delay_q32.abs_diff(((ms << 32) / 1000) as i64) <= 1);
        }
        let PoolEvent::Complete(outcome) = pool.poll(&clock, ctx).unwrap() else {
            panic!("missing round result")
        };
        if round == 1 {
            assert_eq!(outcome, Err(SelectionError::Insufficient));
        } else {
            let selected = outcome.unwrap();
            assert_eq!(
                (selected.source, selected.agreeing),
                if round == 0 { (2, 2) } else { (0, 3) }
            );
        }
    }
}
