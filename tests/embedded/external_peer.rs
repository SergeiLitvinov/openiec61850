//! Host socket driver around the original allocator-free device services.
#![allow(
    dead_code,
    unused_imports,
    reason = "Reuse fixed caller protocol fixture for an independent native peer"
)]
include!("../../crates/openiec61850-mms/tests/support/caller_mms_stack.rs");
#[path = "../../crates/openiec61850-platform/tests/support/embedded_ip.rs"]
mod network;
use openiec61850_platform::{
    AcceptStatus, ByteListener,
    embedded_ip::{CallerIpPoller, CallerTcpListener, smoltcp},
};
use smoltcp::{iface::SocketStorage, socket::tcp, wire::Ipv4Address};
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    process::{Child, Command},
    time::{Duration, Instant},
};
struct Stream(TcpStream);
impl ByteStream for Stream {
    type Error = std::io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: self.0.local_addr().ok(),
            remote_address: self.0.peer_addr().ok(),
        }
    }
    fn receive(&mut self, out: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        match self.0.read(out) {
            Ok(0) => Ok(ReceiveStatus::EndOfStream),
            Ok(n) => Ok(ReceiveStatus::Data(n)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                Ok(ReceiveStatus::WouldBlock)
            }
            Err(e) => Err(e),
        }
    }
    fn transmit(&mut self, bytes: &[u8]) -> Result<TransmitStatus, Self::Error> {
        match self.0.write(bytes) {
            Ok(0) => Ok(TransmitStatus::WouldBlock),
            Ok(n) => Ok(TransmitStatus::Data(n)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                Ok(TransmitStatus::WouldBlock)
            }
            Err(e) => Err(e),
        }
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.0.shutdown(Shutdown::Write)
    }
}
struct Clock(Instant);
impl openiec61850_platform::MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap()
    }
}
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
pub enum Turn<'a, 'storage> {
    Connected(
        &'a mut BorrowedMmsRunner<'static, 'storage>,
        bool,
        &'a mut [u8],
    ),
    Disconnected,
    Offline,
}

pub fn run(mut dispatch: impl FnMut(u64, u64, Turn<'_, '_>) -> bool) {
    use openiec61850_platform::MonotonicClock;
    let clock = Clock(Instant::now());
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let executable = std::env::var_os("OPENIEC61850_STM32_SERVICES_PEER")
        .expect("explicit independent peer executable");
    let mut peer = Peer(
        Command::new(executable)
            .arg("127.0.0.1")
            .arg(listener.local_addr().unwrap().port().to_string())
            .spawn()
            .unwrap(),
    );
    for generation in 1..=3 {
        serve(&listener, &mut peer, &clock, generation, &mut dispatch);
    }
    let status = loop {
        if let Some(status) = peer.0.try_wait().unwrap() {
            break status;
        }
        assert!(clock.now_ms() < 20000, "peer did not exit");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(status.success(), "independent device peer failed: {status}");
    println!("PASS independent device services and orderly release");
}

fn serve(
    listener: &TcpListener,
    peer: &mut Peer,
    clock: &Clock,
    generation: u64,
    dispatch: &mut impl FnMut(u64, u64, Turn<'_, '_>) -> bool,
) {
    use openiec61850_platform::MonotonicClock;
    let mut host = loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(true).unwrap();
                break Stream(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if generation == 3 {
                    assert!(dispatch(generation, clock.now_ms(), Turn::Offline));
                }
            }
            Err(e) => panic!("accept: {e}"),
        }
        assert!(
            clock.now_ms() < 15000 && peer.0.try_wait().unwrap().is_none(),
            "peer failed before connect"
        );
        std::thread::sleep(Duration::from_millis(1));
    };
    // Relay the independent client's unmodified octets across a pair of in-memory Ethernet
    // interfaces. The responder can only read or write the stream accepted by embedded IP.
    let (mut lr, mut lt, mut rr, mut rt) = ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut ls, mut rs) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let mut left = network::Network::new(1, &mut lr, &mut lt, &mut ls);
    let mut right = network::Network::new(2, &mut rr, &mut rt, &mut rs);
    let (mut rx, mut tx, mut srx, mut stx) = ([0; 4096], [0; 4096], [0; 4096], [0; 4096]);
    let mut client = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut rx[..]),
        tcp::SocketBuffer::new(&mut tx[..]),
    );
    let mut responder = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut srx[..]),
        tcp::SocketBuffer::new(&mut stx[..]),
    );
    client.set_ack_delay(None);
    responder.set_ack_delay(None);
    client
        .connect(
            left.interface.context(),
            (Ipv4Address::new(192, 0, 2, 2), 102),
            49152,
        )
        .unwrap();
    let ch = left.sockets.add(client);
    let sh = right.sockets.add(responder);
    let bank = CallerTcpListener::bind(&mut right.sockets, [sh], 102.into()).unwrap();
    let mut poller = CallerIpPoller::default();
    let mut pump = || {
        let now = clock.now_ms();
        assert!(now < 15000, "embedded peer transport timeout");
        left.poll(now);
        network::transfer_devices(&mut left.device, &mut right.device);
        bank.poll(&mut poller, now, &mut right.interface, &mut right.device)
            .unwrap();
        network::transfer_devices(&mut right.device, &mut left.device);
        let socket = left.sockets.get_mut::<tcp::Socket>(ch);
        if socket.can_send() {
            let eof = socket
                .send(|space| match host.receive(space).unwrap() {
                    ReceiveStatus::Data(n) => (n, false),
                    ReceiveStatus::WouldBlock => (0, false),
                    ReceiveStatus::EndOfStream => (0, true),
                })
                .unwrap();
            if eof {
                socket.close();
            }
        }
        if socket.can_recv() {
            socket
                .recv(|bytes| match host.transmit(bytes).unwrap() {
                    TransmitStatus::Data(n) => (n, ()),
                    TransmitStatus::WouldBlock => (0, ()),
                })
                .unwrap();
        }
        !socket.may_recv()
            && matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::TimeWait
                    | tcp::State::Closed
            )
    };
    let mut stream = loop {
        pump();
        if let AcceptStatus::Accepted(stream) = (&bank).accept().unwrap() {
            break stream;
        }
    };
    let (mut storage, mut upper) = (Storage::new(), UpperStorage::<1536>::new());
    let mut policy = policy();
    policy.services_supported = BitString {
        unused_bits: 6,
        bytes: &[0xee, 0x08, 0, 0, 0, 0, 0, 0, 0x40],
    };
    let mut runner = server_with_session(
        &mut storage,
        &mut upper,
        1536,
        policy,
        SessionRunnerConfig {
            maximum_ssdu_len: 1536,
            maximum_segment_payload: 1536,
            give_tokens_prefix: true,
            ..Default::default()
        },
    );
    runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .set_extended_peer_size_offers::<std::io::Error>(true)
        .unwrap();
    let mut reply = [0; 1024];
    let (mut releasing, mut completed) = (false, false);
    let mut transport_closed = false;
    while clock.now_ms() < 15000 {
        pump();
        let now = clock.now_ms();
        let context = OperationContext::new(15000, clock, &NeverCancel);
        if releasing {
            if runner.drain_transmit(&mut stream, context).unwrap() == TpktTransmitStatus::Idle {
                stream.shutdown_write().unwrap();
                while !pump() {
                    std::thread::sleep(Duration::from_millis(1));
                }
                host.shutdown_write().unwrap();
                completed = true;
                break;
            }
        } else {
            let turn = runner.poll_next(&mut stream, context).unwrap();
            if turn.io.receive == Some(TpktReceiveStatus::EndOfStream) {
                transport_closed = true;
                break;
            }
            let data = match turn.event {
                Some(BorrowedMmsEvent::AssociationRequested { .. }) => {
                    runner
                        .respond::<std::io::Error>(
                            Some(&[3, 4]),
                            Some(&[2]),
                            BorrowedContextResults::from_slice(&results()),
                            &response(AssociateResult::Accepted),
                        )
                        .unwrap();
                    false
                }
                Some(BorrowedMmsEvent::Data(_)) => true,
                Some(BorrowedMmsEvent::ConcludeRequested) => {
                    runner.respond_conclude::<std::io::Error>().unwrap();
                    false
                }
                Some(BorrowedMmsEvent::ReleaseRequested(_)) => {
                    runner
                        .respond_release::<std::io::Error>(BorrowedReleaseResponse {
                            reason: Some(ReleaseResponseReason::Normal),
                            user_information: BorrowedExternals::from_slice(&[]),
                        })
                        .unwrap();
                    releasing = true;
                    false
                }
                Some(BorrowedMmsEvent::Aborted(_)) => break,
                _ => false,
            };
            if !releasing {
                assert!(
                    dispatch(
                        generation,
                        now,
                        Turn::Connected(&mut runner, data, &mut reply)
                    ),
                    "device dispatch refused native peer request"
                );
                if runner.prepared_response().is_some() {
                    let _ = runner.retry_prepared_response::<std::io::Error>();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(stream);
    if generation == 2 {
        assert!(
            transport_closed && !releasing,
            "expected transport close without MMS release"
        );
    } else {
        assert!(completed, "peer did not conclude/release");
    }
    assert!(dispatch(generation, clock.now_ms(), Turn::Disconnected));
}
