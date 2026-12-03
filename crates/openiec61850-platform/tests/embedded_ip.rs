//! Caller-memory IP/TCP integration; the two peers share no socket or stream bytes.
#![cfg(feature = "embedded-ip")]
#![allow(
    clippy::too_many_lines,
    reason = "Retain complete fixed-buffer peer lifecycles across assertions"
)]
#[path = "support/embedded_ip.rs"]
mod support;
use openiec61850_platform::embedded_ip::*;
use openiec61850_platform::{ByteStream, ReceiveStatus, ShutdownStatus, TransmitStatus};
use smoltcp::{iface::SocketStorage, socket::tcp, wire::Ipv4Address};
use support::*;

#[test]
fn listener_keeps_concurrent_streams_distinct_and_reuses_only_the_released_socket() {
    use openiec61850_platform::{AcceptStatus, ByteListener};
    let (mut lr, mut lt, mut rr, mut rt) = ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut ls, mut rs) = (
        [const { SocketStorage::EMPTY }; 2],
        [const { SocketStorage::EMPTY }; 2],
    );
    let (mut left, mut right) = (
        Network::new(1, &mut lr, &mut lt, &mut ls),
        Network::new(2, &mut rr, &mut rt, &mut rs),
    );
    let mut client_bytes = [[[0; 96]; 2]; 2];
    let mut server_bytes = [[[0; 96]; 2]; 2];
    let clients = client_bytes.each_mut().map(|[rx, tx]| {
        left.sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(&mut rx[..]),
            tcp::SocketBuffer::new(&mut tx[..]),
        ))
    });
    let servers = server_bytes.each_mut().map(|[rx, tx]| {
        right.sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(&mut rx[..]),
            tcp::SocketBuffer::new(&mut tx[..]),
        ))
    });
    assert!(CallerTcpListener::bind(&mut right.sockets, [servers[0]; 2], 102.into()).is_err());
    assert!(
        servers
            .iter()
            .all(|h| right.sockets.get::<tcp::Socket>(*h).state() == tcp::State::Closed)
    );
    let listener = CallerTcpListener::bind(&mut right.sockets, servers, 102.into()).unwrap();
    let accept = || (&listener).accept().unwrap();
    assert!(matches!(accept(), AcceptStatus::WouldBlock));
    let mut poller = CallerIpPoller::default();
    let mut now = 0;
    let mut advance = |left: &mut Network<'_>| {
        for _ in 0..150 {
            now += 1;
            left.poll(now);
            transfer_devices(&mut left.device, &mut right.device);
            listener
                .poll(&mut poller, now, &mut right.interface, &mut right.device)
                .unwrap();
            transfer_devices(&mut right.device, &mut left.device);
        }
    };
    let connect = |left: &mut Network<'_>, handle, port| {
        left.sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(
                left.interface.context(),
                (Ipv4Address::new(192, 0, 2, 2), 102),
                port,
            )
            .unwrap();
    };
    connect(&mut left, clients[0], 49152u16);
    advance(&mut left);
    let AcceptStatus::Accepted(first) = accept() else {
        panic!("first connection")
    };
    connect(&mut left, clients[1], 49153u16);
    advance(&mut left);
    let AcceptStatus::Accepted(mut second) = accept() else {
        panic!("second connection")
    };
    assert_eq!(first.peer_metadata().remote_address.unwrap().port(), 49152);
    assert_eq!(second.peer_metadata().remote_address.unwrap().port(), 49153);
    assert!(matches!(accept(), AcceptStatus::WouldBlock));
    drop(first);
    advance(&mut left);
    connect(&mut left, clients[0], 49154u16);
    advance(&mut left);
    let AcceptStatus::Accepted(mut third) = accept() else {
        panic!("reused socket")
    };
    assert_eq!(third.peer_metadata().remote_address.unwrap().port(), 49154);
    assert_eq!(second.transmit(b"B").unwrap(), TransmitStatus::Data(1));
    assert_eq!(third.transmit(b"C").unwrap(), TransmitStatus::Data(1));
    advance(&mut left);
    for (handle, expected) in clients.into_iter().zip(*b"CB") {
        let mut byte = [0];
        assert_eq!(
            left.sockets
                .get_mut::<tcp::Socket>(handle)
                .recv_slice(&mut byte)
                .unwrap(),
            1
        );
        assert_eq!(byte, [expected]);
    }
    drop((second, third));
    advance(&mut left);
    drop(listener);
    assert!(
        servers
            .iter()
            .all(|handle| right.sockets.get::<tcp::Socket>(*handle).state() == tcp::State::Closed)
    );
}

#[test]
fn keepalive_preserves_idle_then_reclaims_silent_peer_and_reuses_original_socket() {
    let (mut lr, mut lt, mut rr, mut rt) = ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut ls, mut rs) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let (mut left, mut right) = (
        Network::new(1, &mut lr, &mut lt, &mut ls),
        Network::new(2, &mut rr, &mut rt, &mut rs),
    );
    let (mut lrx, mut ltx, mut rrx, mut rtx) = ([0; 128], [0; 128], [0; 128], [0; 128]);
    let client = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut lrx[..]),
        tcp::SocketBuffer::new(&mut ltx[..]),
    );
    let mut server = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut rrx[..]),
        tcp::SocketBuffer::new(&mut rtx[..]),
    );
    server.set_timeout(Some(smoltcp::time::Duration::from_secs(10)));
    server.set_keep_alive(Some(smoltcp::time::Duration::from_secs(2)));
    server.listen(102).unwrap();
    let lh = left.sockets.add(client);
    let rh = right.sockets.add(server);
    left.sockets
        .get_mut::<tcp::Socket>(lh)
        .connect(
            left.interface.context(),
            (Ipv4Address::new(192, 0, 2, 2), 102),
            49152,
        )
        .unwrap();
    for now in (0..100_000).step_by(10) {
        step(&mut left, &mut right, now);
    }
    assert_eq!(
        right.sockets.get::<tcp::Socket>(rh).state(),
        tcp::State::Established
    );
    // Drop all actual Ethernet frames rather than injecting EOF/RST or closing the peer.
    for now in (100_000..112_000).step_by(10) {
        right.poll(now);
        right.device.acknowledge_transmit();
    }
    assert_eq!(
        right.sockets.get::<tcp::Socket>(rh).state(),
        tcp::State::Closed
    );
    left.sockets.get_mut::<tcp::Socket>(lh).abort();
    left.device.acknowledge_transmit();
    right.device.acknowledge_transmit();
    right
        .sockets
        .get_mut::<tcp::Socket>(rh)
        .listen(102)
        .unwrap();
    left.sockets
        .get_mut::<tcp::Socket>(lh)
        .connect(
            left.interface.context(),
            (Ipv4Address::new(192, 0, 2, 2), 102),
            49153,
        )
        .unwrap();
    for now in (112_000..114_000).step_by(10) {
        step(&mut left, &mut right, now);
    }
    assert_eq!(
        right.sockets.get::<tcp::Socket>(rh).state(),
        tcp::State::Established
    );
    CallerTcpStream::new(left.sockets.get_mut(lh))
        .transmit(b"fresh")
        .unwrap();
    for now in (114_000..115_000).step_by(10) {
        step(&mut left, &mut right, now);
    }
    let mut output = [0; 5];
    assert_eq!(
        CallerTcpStream::new(right.sockets.get_mut(rh))
            .receive(&mut output)
            .unwrap(),
        ReceiveStatus::Data(5)
    );
    assert_eq!(&output, b"fresh");
}

struct Driver {
    attempts: usize,
}
impl openiec61850_platform::EthernetPort for Driver {
    type Error = CallerIpError;
    fn capabilities(&self) -> openiec61850_platform::EthernetCapabilities {
        openiec61850_platform::EthernetCapabilities::default()
    }
    fn receive<'b>(
        &mut self,
        _: &'b mut [u8],
    ) -> Result<Option<openiec61850_platform::CapturedFrame<'b>>, Self::Error> {
        unreachable!()
    }
    fn transmit(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        assert_eq!(bytes, &[0x5a; 60]);
        self.attempts += 1;
        if self.attempts == 1 {
            Err(CallerIpError::SocketState)
        } else {
            Ok(())
        }
    }
}

#[test]
fn actual_arp_tcp_partial_stream_half_close_and_reset_use_fixed_buffers() {
    let (mut lr, mut lt, mut rr, mut rt) = ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut ls, mut rs) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let (mut left, mut right) = (
        Network::new(1, &mut lr, &mut lt, &mut ls),
        Network::new(2, &mut rr, &mut rt, &mut rs),
    );
    let (mut lrx, mut ltx, mut rrx, mut rtx) = ([0; 32], [0; 8], [0; 32], [0; 8]);
    let mut client = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut lrx[..]),
        tcp::SocketBuffer::new(&mut ltx[..]),
    );
    let mut server = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut rrx[..]),
        tcp::SocketBuffer::new(&mut rtx[..]),
    );
    server.listen(102).unwrap();
    client
        .connect(
            left.interface.context(),
            (Ipv4Address::new(192, 0, 2, 2), 102),
            49152,
        )
        .unwrap();
    let lh = left.sockets.add(client);
    let rh = right.sockets.add(server);
    let mut sent = 0;
    let mut received = 0;
    let input = [0x5a; 130];
    let mut output = [0; 130];
    for now in 1..5000 {
        step(&mut left, &mut right, now);
        if left.sockets.get::<tcp::Socket>(lh).may_send() && sent < input.len() {
            let mut stream = CallerTcpStream::new(left.sockets.get_mut(lh));
            assert_eq!(stream.peer_metadata().remote_address.unwrap().port(), 102);
            if let TransmitStatus::Data(n) = stream.transmit(&input[sent..]).unwrap() {
                sent += n;
            }
        }
        if right.sockets.get::<tcp::Socket>(rh).may_recv() && received < output.len() {
            let end = (received + 7).min(output.len());
            if let ReceiveStatus::Data(n) = CallerTcpStream::new(right.sockets.get_mut(rh))
                .receive(&mut output[received..end])
                .unwrap()
            {
                received += n;
            }
        }
        if received == input.len() {
            break;
        }
    }
    assert_eq!((sent, received), (130, 130));
    assert_eq!(input, output);
    let mut saw_eof = false;
    let mut closed = false;
    for now in 5000..10000 {
        closed |= matches!(
            CallerTcpStream::new(left.sockets.get_mut(lh))
                .poll_shutdown_write()
                .unwrap(),
            ShutdownStatus::Complete
        );
        step(&mut left, &mut right, now);
        saw_eof |= matches!(
            CallerTcpStream::new(right.sockets.get_mut(rh))
                .receive(&mut [0; 1])
                .unwrap(),
            ReceiveStatus::EndOfStream
        );
        if saw_eof && closed {
            break;
        }
    }
    assert!(saw_eof && closed);
    assert_eq!(
        CallerTcpStream::new(right.sockets.get_mut(rh))
            .transmit(b"reply")
            .unwrap(),
        TransmitStatus::Data(5)
    );
    for now in 10000..12000 {
        step(&mut left, &mut right, now);
        if left.sockets.get::<tcp::Socket>(lh).can_recv() {
            break;
        }
    }
    let mut reply = [0; 5];
    assert_eq!(
        CallerTcpStream::new(left.sockets.get_mut(lh))
            .receive(&mut reply)
            .unwrap(),
        ReceiveStatus::Data(5)
    );
    assert_eq!(&reply, b"reply");

    for now in 12000..12500 {
        step(&mut left, &mut right, now);
        if right.sockets.get::<tcp::Socket>(rh).send_queue() == 0 {
            break;
        }
    }
    let mut server = CallerTcpStream::new(right.sockets.get_mut(rh));
    assert_eq!(server.transmit(b"queued"), Ok(TransmitStatus::Data(6)));
    assert_eq!(
        server.poll_shutdown_write(),
        Ok(ShutdownStatus::Pending { pending_octets: 6 })
    );
    // Deliver the data, but do not give its ACK back to the server.
    right.poll(12500);
    transfer(&mut right, &mut left);
    left.poll(12500);
    let mut unacknowledged = [0; 6];
    assert_eq!(
        CallerTcpStream::new(left.sockets.get_mut(lh)).receive(&mut unacknowledged),
        Ok(ReceiveStatus::Data(6))
    );
    assert_eq!(&unacknowledged, b"queued");
    assert_eq!(right.sockets.get::<tcp::Socket>(rh).send_queue(), 6);
    left.device.acknowledge_transmit();
    left.sockets.get_mut::<tcp::Socket>(lh).abort();
    for now in 12501..12600 {
        step(&mut left, &mut right, now);
        if right.sockets.get::<tcp::Socket>(rh).state() == tcp::State::Closed {
            break;
        }
    }
    let server = right.sockets.get_mut::<tcp::Socket>(rh);
    assert_eq!(server.state(), tcp::State::Closed);
    assert_eq!(
        CallerTcpStream::new(server).poll_shutdown_write(),
        Err(CallerIpError::SocketState)
    );

    // Reuse the same buffers and exercise an active, fully acknowledged server close.
    server.listen(102).unwrap();
    left.sockets
        .get_mut::<tcp::Socket>(lh)
        .connect(
            left.interface.context(),
            (Ipv4Address::new(192, 0, 2, 2), 102),
            49153,
        )
        .unwrap();
    for now in 13000..13500 {
        step(&mut left, &mut right, now);
    }
    let server = right.sockets.get_mut::<tcp::Socket>(rh);
    assert_eq!(server.state(), tcp::State::Established);
    CallerTcpStream::new(server).shutdown_write().unwrap();
    for now in 13500..14000 {
        step(&mut left, &mut right, now);
    }
    assert_eq!(
        right.sockets.get::<tcp::Socket>(rh).state(),
        tcp::State::FinWait2
    );
    let client = left.sockets.get_mut::<tcp::Socket>(lh);
    assert_eq!(
        CallerTcpStream::new(client).receive(&mut [0]),
        Ok(ReceiveStatus::EndOfStream)
    );
    CallerTcpStream::new(client).shutdown_write().unwrap();
    for now in 14000..14500 {
        step(&mut left, &mut right, now);
    }
    assert_eq!(
        left.sockets.get::<tcp::Socket>(lh).state(),
        tcp::State::Closed
    );
    let server = right.sockets.get_mut::<tcp::Socket>(rh);
    assert_eq!(server.state(), tcp::State::TimeWait);
    assert!(right.device.pending_transmit().is_none());
    server.listen(102).unwrap();
    assert_eq!(server.state(), tcp::State::Listen);
}

#[test]
fn frame_backpressure_and_clock_refusal_preserve_original_pending_bytes() {
    use smoltcp::{
        iface::SocketSet,
        phy::{Device, TxToken},
        time::Instant,
    };
    let (mut rx, mut tx) = ([0; 1514], [0; 1514]);
    let mut device = CallerIpDevice::new(&mut rx, &mut tx).unwrap();
    device
        .transmit(Instant::from_millis(0))
        .unwrap()
        .consume(60, |bytes| bytes.fill(0x5a));
    device.offer_frame(&[0x33; 60]).unwrap();
    assert_eq!(
        device.offer_frame(&[0x44; 60]),
        Err(CallerIpError::ReceivePending)
    );
    assert!(device.receive(Instant::from_millis(0)).is_none());
    let mut config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ethernet(
        smoltcp::wire::EthernetAddress([2, 0, 0, 0, 0, 1]),
    ));
    config.random_seed = 1;
    let mut interface =
        smoltcp::iface::Interface::new(config, &mut device, Instant::from_millis(0));
    let mut storage = [];
    let mut sockets = SocketSet::new(&mut storage[..]);
    let mut poller = CallerIpPoller::default();
    poller
        .poll(9, &mut interface, &mut sockets, &mut device)
        .unwrap();
    assert_eq!(
        poller.poll(8, &mut interface, &mut sockets, &mut device),
        Err(CallerIpError::ClockRegression)
    );
    for out_of_range in [i64::MAX as u64 / 1000 + 1, u64::MAX] {
        assert_eq!(
            poller.poll(out_of_range, &mut interface, &mut sockets, &mut device),
            Err(CallerIpError::ClockRange)
        );
    }
    assert_eq!(device.pending_transmit(), Some(&[0x5a; 60][..]));
    assert!(device.receive_pending());
    let mut driver = Driver { attempts: 0 };
    assert_eq!(device.flush(&mut driver), Err(CallerIpError::SocketState));
    assert_eq!(device.pending_transmit(), Some(&[0x5a; 60][..]));
    assert_eq!(device.flush(&mut driver), Ok(true));
    assert_eq!(device.flush(&mut driver), Ok(false));
    assert_eq!(driver.attempts, 2);
    poller
        .poll(9, &mut interface, &mut sockets, &mut device)
        .unwrap();
    assert!(!device.receive_pending());
}

#[test]
fn actual_udp_peer_filter_truncation_and_atomic_queue_pressure() {
    exercise_udp_peer(false);
    exercise_udp_peer(true);
}

#[allow(
    clippy::similar_names,
    reason = "Paired RX/TX names identify original buffers"
)]
fn exercise_udp_peer(multicast: bool) {
    use openiec61850_platform::{DatagramPort, DatagramReceive, DatagramTransmit};
    use smoltcp::{socket::udp, wire::IpEndpoint};
    let (mut lr, mut lt, mut rr, mut rt) = ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut ls, mut rs) = (
        [SocketStorage::EMPTY, SocketStorage::EMPTY],
        [SocketStorage::EMPTY],
    );
    let (mut left, mut right) = (
        Network::new(1, &mut lr, &mut lt, &mut ls),
        Network::new(2, &mut rr, &mut rt, &mut rs),
    );
    let (mut lr_meta, mut lt_meta, mut sr_meta, mut st_meta, mut rr_meta, mut rt_meta) = (
        [udp::PacketMetadata::EMPTY; 2],
        [udp::PacketMetadata::EMPTY; 2],
        [udp::PacketMetadata::EMPTY; 2],
        [udp::PacketMetadata::EMPTY; 2],
        [udp::PacketMetadata::EMPTY; 2],
        [udp::PacketMetadata::EMPTY; 1],
    );
    let (mut lr_data, mut lt_data, mut sr_data, mut st_data, mut rr_data, mut rt_data) =
        ([0; 64], [0; 64], [0; 64], [0; 64], [0; 64], [0; 64]);
    let mut good = udp::Socket::new(
        udp::PacketBuffer::new(&mut lr_meta[..], &mut lr_data[..]),
        udp::PacketBuffer::new(&mut lt_meta[..], &mut lt_data[..]),
    );
    let mut stray = udp::Socket::new(
        udp::PacketBuffer::new(&mut sr_meta[..], &mut sr_data[..]),
        udp::PacketBuffer::new(&mut st_meta[..], &mut st_data[..]),
    );
    let mut server = udp::Socket::new(
        udp::PacketBuffer::new(&mut rr_meta[..], &mut rr_data[..]),
        udp::PacketBuffer::new(&mut rt_meta[..], &mut rt_data[..]),
    );
    good.bind(12000).unwrap();
    stray.bind(12001).unwrap();
    server.bind(12002).unwrap();
    let lh = left.sockets.add(good);
    let sh = left.sockets.add(stray);
    let rh = right.sockets.add(server);
    let remote = IpEndpoint::new(Ipv4Address::new(192, 0, 2, 2).into(), 12002);
    let destination = if multicast {
        let address = Ipv4Address::new(239, 192, 0, 1);
        right.interface.join_multicast_group(address).unwrap();
        IpEndpoint::new(address.into(), 12002)
    } else {
        remote
    };
    let source = IpEndpoint::new(Ipv4Address::new(192, 0, 2, 1).into(), 12000);
    left.sockets
        .get_mut::<udp::Socket>(sh)
        .send_slice(b"stray", destination)
        .unwrap();
    for now in 1..1000 {
        step(&mut left, &mut right, now);
        if right.sockets.get::<udp::Socket>(rh).can_recv() {
            break;
        }
    }
    let mut output = [0xa5; 6];
    assert_eq!(
        CallerUdpPeer::new(right.sockets.get_mut(rh), source, 64)
            .unwrap()
            .receive(&mut output)
            .unwrap(),
        DatagramReceive::WouldBlock
    );
    assert_eq!(output, [0xa5; 6]);
    let socket = left.sockets.get_mut::<udp::Socket>(lh);
    let mut sender = if multicast {
        assert!(matches!(
            CallerUdpPeer::with_multicast_destination(socket, remote, remote, 64),
            Err(CallerIpError::SocketState)
        ));
        CallerUdpPeer::with_multicast_destination(socket, remote, destination, 64).unwrap()
    } else {
        CallerUdpPeer::new(socket, remote, 64).unwrap()
    };
    assert_eq!(
        sender.transmit(b"0123456789").unwrap(),
        DatagramTransmit::Sent
    );
    for now in 1000..2000 {
        step(&mut left, &mut right, now);
        if right.sockets.get::<udp::Socket>(rh).can_recv() {
            break;
        }
    }
    let mut receiver = CallerUdpPeer::new(right.sockets.get_mut(rh), source, 64).unwrap();
    assert_eq!(
        receiver.receive(&mut output).unwrap(),
        DatagramReceive::Data {
            length: 6,
            truncated: true
        }
    );
    assert_eq!(&output, b"012345");
    assert_eq!(
        receiver.receive(&mut output).unwrap(),
        DatagramReceive::WouldBlock
    );
    assert_eq!(
        receiver.transmit(&[0; 65]),
        Err(CallerIpError::DatagramCapacity)
    );
    assert_eq!(receiver.transmit(b"one").unwrap(), DatagramTransmit::Sent);
    assert_eq!(
        receiver.transmit(b"two").unwrap(),
        DatagramTransmit::WouldBlock
    );
}
