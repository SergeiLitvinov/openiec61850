//! GDOI runs out of process. Rust only installs traffic keys delivered to its member.
use super::{application_frame, poll_delivery};
use openiec61850_platform::{DatagramTransmit, StdUdpPort};
use openiec61850_r_session::{rustcrypto::RustCryptoKey, *};
use std::{
    io::{BufRead, BufReader, Write},
    net::UdpSocket,
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
};

fn helper() -> Command {
    Command::new(std::env::var_os("OPENIEC_GDOI_PEER").unwrap())
}

struct Authority {
    child: Child,
    reply: BufReader<ChildStdout>,
    addr: String,
}
impl Authority {
    fn start(action: &str, stream: &str, path: &Path, credentials: &[u8; 64]) -> Self {
        let mut child = helper()
            .args([action, stream])
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(credentials)
            .unwrap();
        let mut reply = BufReader::new(child.stdout.take().unwrap());
        let mut addr = String::new();
        reply.read_line(&mut addr).unwrap();
        assert!(addr.starts_with("127.0.0.1:"));
        Self {
            child,
            reply,
            addr: addr.trim().to_owned(),
        }
    }
    fn change(&mut self, action: &str) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{action}").unwrap();
        let mut ack = String::new();
        self.reply.read_line(&mut ack).unwrap();
        assert_eq!(ack.trim(), "COMMITTED");
    }
    fn pull(&self, stream: &str, credentials: &[u8; 64]) -> Option<Delivered> {
        let mut child = helper()
            .args(["pull", stream, &self.addr])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&credentials[..32])
            .unwrap();
        let response = child.wait_with_output().unwrap();
        assert!(response.status.success(), "GDOI registration failed");
        match response.stdout.as_slice() {
            [0] => None,
            [1, rest @ ..] if rest.len() == 36 => Some(Delivered {
                spi: u32::from_be_bytes(rest[..4].try_into().unwrap()),
                secret: rest[4..].try_into().unwrap(),
            }),
            _ => panic!("invalid GDOI member response"),
        }
    }
}
impl Drop for Authority {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
struct Delivered {
    spi: u32,
    secret: [u8; 32],
}
const PROFILE: SecurityProfile = SecurityProfile {
    encryption: Encryption::None,
    signature: Signature::HmacSha256_128,
};
impl Delivered {
    fn key(&self) -> RustCryptoKey<'_> {
        RustCryptoKey::new(self.spi, PROFILE, &self.secret).unwrap()
    }
}

struct Link {
    rx: StdUdpPort,
    relay: UdpSocket,
    tx: StdUdpPort,
}
impl Link {
    fn new() -> Self {
        let addr = "127.0.0.1:0".parse().unwrap();
        let relay = UdpSocket::bind(addr).unwrap();
        relay
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let tx = StdUdpPort::bind(addr, relay.local_addr().unwrap()).unwrap();
        let rx = StdUdpPort::bind(addr, relay.local_addr().unwrap()).unwrap();
        Self { rx, relay, tx }
    }
    fn admit(
        &mut self,
        packet: &[u8],
        receiver: &mut SessionReceiver,
        key: &Delivered,
        payload: Payload<'_>,
        seq: u32,
    ) -> Result<(), SessionError> {
        assert_eq!(
            self.relay
                .send_to(packet, self.rx.local_addr().unwrap())
                .unwrap(),
            packet.len()
        );
        poll_delivery(receiver, &mut self.rx, &key.key(), payload, seq)
    }
}

fn publish(
    link: &mut Link,
    sender: &mut SessionSender<'_>,
    key: &Delivered,
    payload: Payload<'_>,
) -> Vec<u8> {
    sender
        .prepare(
            &[payload],
            &key.key(),
            SessionLimits::default(),
            &mut [0; 1024],
        )
        .unwrap();
    assert_eq!(sender.flush(&mut link.tx).unwrap(), DatagramTransmit::Sent);
    let mut packet = [0; 1024];
    let (n, source) = link.relay.recv_from(&mut packet).unwrap();
    assert_eq!(source, link.tx.local_addr().unwrap());
    packet[..n].to_vec()
}

fn verify_sender_withdrawn(
    sender: &mut SessionSender<'_>,
    port: &mut StdUdpPort,
    key: &Delivered,
    payload: Payload<'_>,
) {
    assert!(sender.pending().is_none());
    assert!(matches!(
        sender.flush(port),
        Err(SessionSendError::Session(SessionError::NoPending))
    ));
    assert_eq!(
        sender.prepare(
            &[payload],
            &key.key(),
            SessionLimits::default(),
            &mut [0; 1024]
        ),
        Err(SessionError::Key)
    );
}

fn scenario(stream: &str, kind: SessionKind, credentials: &[u8; 64], path: &Path) {
    let mut center = Authority::start("create", stream, path, credentials);
    let tx1 = center.pull(stream, credentials).unwrap();
    let rx1 = center.pull(stream, credentials).unwrap();
    let header = SessionHeader {
        kind,
        sequence: 0,
        key_id: tx1.spi,
        time_of_next_key: 0,
        time_to_next_key: 0,
    };
    let wire = SessionWireProfile::PINNED_RECEIVER;
    let mut storage = [0; 1024];
    let mut sender = SessionSender::with_profile(header, [0; 8], wire, &mut storage);
    let scope = ReplayScope {
        source: 1,
        key_id: rx1.spi,
        generation: 1,
    };
    let new_receiver =
        |scope| SessionReceiver::new(kind, scope, PROFILE, wire, SessionLimits::default()).unwrap();
    let mut receiver = new_receiver(scope);
    let mut frame = [0; 256];
    let payload = application_frame(kind, 1, &mut frame);
    let mut link = Link::new();
    let old = publish(&mut link, &mut sender, &tx1, payload);
    link.admit(&old, &mut receiver, &rx1, payload, 0).unwrap();

    center.change("rotate");
    let tx2 = center.pull(stream, credentials).unwrap();
    let rx2 = center.pull(stream, credentials).unwrap();
    assert_ne!(tx1.spi, tx2.spi);
    assert!(!tx1.secret.eq(&tx2.secret));
    sender
        .rekey(
            SessionHeader {
                key_id: tx2.spi,
                ..header
            },
            [1; 8],
        )
        .unwrap();
    let scope = ReplayScope {
        key_id: rx2.spi,
        generation: 2,
        ..scope
    };
    receiver.rekey(scope, PROFILE).unwrap();
    assert_eq!(
        link.admit(&old, &mut receiver, &rx2, payload, 0),
        Err(SessionError::Key)
    );
    let current = publish(&mut link, &mut sender, &tx2, payload);
    link.admit(&current, &mut receiver, &rx2, payload, 0)
        .unwrap();
    let checkpoint = receiver.replay_snapshot();

    drop(center);
    let mut center = Authority::start("resume", stream, path, credentials);
    let restored_tx = center.pull(stream, credentials).unwrap();
    let restored_rx = center.pull(stream, credentials).unwrap();
    assert_eq!(restored_tx.spi, tx2.spi);
    assert!(restored_tx.secret.eq(&tx2.secret));
    receiver = new_receiver(scope);
    receiver.restore_replay(checkpoint).unwrap();
    assert_eq!(
        link.admit(&current, &mut receiver, &restored_rx, payload, 0),
        Err(SessionError::Replay)
    );
    assert_eq!(
        link.admit(&old, &mut receiver, &restored_rx, payload, 0),
        Err(SessionError::Key)
    );
    let fresh = publish(&mut link, &mut sender, &restored_tx, payload);
    link.admit(&fresh, &mut receiver, &restored_rx, payload, 1)
        .unwrap();

    sender
        .prepare(
            &[payload],
            &restored_tx.key(),
            SessionLimits::default(),
            &mut [0; 1024],
        )
        .unwrap();
    let delayed = sender.pending().unwrap().to_vec();
    center.change("withdraw");
    assert!(center.pull(stream, credentials).is_none());
    sender.revoke();
    verify_sender_withdrawn(&mut sender, &mut link.tx, &restored_tx, payload);
    assert!(center.pull(stream, credentials).is_none());
    receiver.revoke();
    assert!(matches!(
        receiver.prepare(scope, &delayed, &restored_rx.key(), &mut [0; 1024]),
        Err(SessionError::Key)
    ));
    drop(center);
    let center = Authority::start("resume", stream, path, credentials);
    for _ in 0..2 {
        assert!(center.pull(stream, credentials).is_none());
    }
    println!("GDOI PULL {stream} delivery rotation withdrawal restart PASS");
}

#[test]
#[ignore = "requires a pinned external GDOI authority and registered members"]
fn authority_lifecycle() {
    let mut credentials = [0; 64];
    getrandom::getrandom(&mut credentials).unwrap();
    let directory = std::path::PathBuf::from(std::env::var_os("OPENIEC_GDOI_STATE").unwrap());
    for (stream, kind) in [
        ("goose", SessionKind::Goose),
        ("sv", SessionKind::SampledValues),
    ] {
        scenario(stream, kind, &credentials, &directory.join(stream));
    }
}

#[path = "push.rs"]
mod push;

#[path = "missed_board.rs"]
mod missed_board;
