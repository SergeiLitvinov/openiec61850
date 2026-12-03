//! Real local UDP client/server exchange; independent-peer acceptance remains separate.
#![cfg(feature = "std")]
use openiec61850_platform::{
    DatagramPort, DatagramReceive, MonotonicClock, NeverCancel, OperationContext, StdUdpPort,
    SystemMonotonicClock,
};
use openiec61850_sntp::{
    BorrowedClient, Client, ClientError, ClientLimits, ClientPool, NtpTimestamp, NtpVersion,
    PollEvent, PoolEvent, SelectionPolicy, TimestampClock,
};
use std::{
    cell::Cell,
    net::UdpSocket,
    time::{Duration, Instant},
};
struct Wall(Cell<u64>);
impl TimestampClock for Wall {
    fn timestamp(&self) -> NtpTimestamp {
        NtpTimestamp(self.0.get())
    }
}

struct Clock(Cell<u64>);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}

#[test]
fn connected_udp_pool_selects_mixed_versions_despite_loss_delay_and_excess_dispersion() {
    let servers: [UdpSocket; 4] = std::array::from_fn(|_| {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
    });
    let versions = [
        NtpVersion::V3,
        NtpVersion::V4,
        NtpVersion::V4,
        NtpVersion::V4,
    ];
    let clients = std::array::from_fn(|index| {
        let port = StdUdpPort::bind(
            "127.0.0.1:0".parse().unwrap(),
            servers[index].local_addr().unwrap(),
        )
        .unwrap();
        Client::new_with_version(port, ClientLimits::default(), versions[index]).unwrap()
    });
    let mut pool = ClientPool::<_, 4>::new(
        clients,
        SelectionPolicy {
            min_agree: 2,
            max_age_ms: 100,
            max_distance_q32: 1 << 32,
            oscillator_ppm: 0,
        },
        25,
    )
    .unwrap();
    let clock = Clock(Cell::new(0));
    let context = OperationContext::new(100, &clock, &NeverCancel);
    let wall = Wall(Cell::new(0));
    pool.start(context).unwrap();
    for (index, server) in servers.iter().enumerate() {
        let origin = (100 + index as u64) << 32;
        wall.0.set(origin);
        assert!(
            matches!(pool.poll(&wall, context).unwrap(), PoolEvent::Started { source, .. } if source == index)
        );
        assert!(
            matches!(pool.poll(&wall, context).unwrap(), PoolEvent::Query { source, event: PollEvent::Sent } if source == index)
        );
        let mut request = [0; 49];
        let (length, peer) = server.recv_from(&mut request).unwrap();
        assert_eq!(length, 48);
        assert_eq!(request[0], if index == 0 { 0x1b } else { 0x23 });
        assert_eq!(request[40..48], origin.to_be_bytes());
        if index == 1 {
            clock.0.set(25);
            assert!(matches!(
                pool.poll(&wall, context).unwrap(),
                PoolEvent::PeerFailed { source: 1, .. }
            ));
            continue;
        }
        if index == 2 {
            // Deliver this peer's response one monotonic millisecond before its deadline.
            clock.0.set(49);
        }
        let mut reply = [0; 48];
        reply[0] = request[0] + 1;
        reply[1] = if index == 3 { 1 } else { 2 };
        if index == 3 {
            reply[8..12].copy_from_slice(&(2_u32 << 16).to_be_bytes());
        }
        reply[24..32].copy_from_slice(&request[40..48]);
        reply[32..40].copy_from_slice(&(origin + (1 << 30)).to_be_bytes());
        reply[40..48].copy_from_slice(&(origin + (1 << 31)).to_be_bytes());
        server.send_to(&reply, peer).unwrap();
        wall.0.set(origin + (1 << 32));
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match pool.poll(&wall, context).unwrap() {
                PoolEvent::Query {
                    source,
                    event: PollEvent::Sample(_),
                } if source == index => break,
                PoolEvent::Query {
                    source,
                    event: PollEvent::Pending,
                } if source == index => {
                    assert!(Instant::now() < deadline, "UDP pool response timed out");
                    std::thread::sleep(Duration::from_millis(1));
                }
                event => panic!("unexpected {event:?}"),
            }
        }
    }
    let PoolEvent::Complete(Ok(selected)) = pool.poll(&wall, context).unwrap() else {
        panic!("expected a quorum from the two good peers");
    };
    assert_eq!((selected.source, selected.agreeing), (0, 2));
    assert_eq!(selected.distance_q32, 3 << 29);
    assert_eq!(pool.observations()[2].unwrap().received_ms, 49);
}
fn receive(port: &mut StdUdpPort, buf: &mut [u8]) -> DatagramReceive {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let result = port.receive(buf).unwrap();
        if result != DatagramReceive::WouldBlock {
            return result;
        }
        assert!(Instant::now() < deadline, "UDP receive timed out");
        std::thread::sleep(Duration::from_millis(1));
    }
}
#[test]
fn numeric_peer_exchange_filters_other_sender_and_detects_unsupported_trailers() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut port =
        StdUdpPort::bind("127.0.0.1:0".parse().unwrap(), server.local_addr().unwrap()).unwrap();
    let address = port.local_addr().unwrap();
    let monotonic = SystemMonotonicClock::new();
    let context = OperationContext::new(2000, &monotonic, &NeverCancel);
    let wall = Wall(Cell::new(100 << 32));
    let mut client = BorrowedClient::new(ClientLimits::default(), NtpVersion::V4).unwrap();
    client.begin(context).unwrap();
    assert_eq!(
        client.poll(&mut port, &wall, context).unwrap(),
        PollEvent::Sent
    );
    let mut request = [0; 64];
    let (length, peer) = server.recv_from(&mut request).unwrap();
    assert_eq!(length, 48);
    assert_eq!(peer, address);
    assert_eq!(request[0], 0x23);
    // Server fixture writes fields directly; no library encoder is used for the response.
    let mut response = [0; 48];
    response[0] = 0x24;
    response[1] = 1;
    response[24..32].copy_from_slice(&request[40..48]);
    response[32..40].copy_from_slice(&((100_u64 << 32) + (1 << 30)).to_be_bytes());
    response[40..48].copy_from_slice(&((100_u64 << 32) + (1 << 31)).to_be_bytes());
    let rogue = UdpSocket::bind("127.0.0.1:0").unwrap();
    rogue.send_to(&response, address).unwrap();
    let mut invalid = response;
    invalid[1] = 15;
    rogue.send_to(&invalid, address).unwrap();
    server.send_to(&response, address).unwrap();
    wall.0.set(101 << 32);
    let sample = loop {
        match client.poll(&mut port, &wall, context).unwrap() {
            PollEvent::Sample(sample) => break sample,
            PollEvent::Pending => std::thread::sleep(Duration::from_millis(1)),
            event => panic!("unexpected {event:?}"),
        }
    };
    assert_eq!(sample.stratum, 1);
    assert_eq!(sample.delay_q32, 3 << 30);
    assert!(matches!(
        client.begin(context),
        Err(ClientError::RateLimited(_))
    ));
    let mut buffer = [0; 49];
    server.send_to(&[0; 48], address).unwrap();
    assert_eq!(
        receive(&mut port, &mut buffer),
        DatagramReceive::Data {
            length: 48,
            truncated: false
        }
    );
    server.send_to(&[0; 49], address).unwrap();
    assert_eq!(
        receive(&mut port, &mut buffer),
        DatagramReceive::Data {
            length: 49,
            truncated: true
        }
    );
    server.send_to(&[], address).unwrap();
    assert_eq!(
        receive(&mut port, &mut buffer),
        DatagramReceive::Data {
            length: 0,
            truncated: false
        }
    );
}
