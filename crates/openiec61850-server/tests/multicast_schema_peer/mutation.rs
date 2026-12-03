//! Real live changes in a separate pinned MMS server; no response bytes are rewritten.
use super::{
    Event, IedClient, IedClientConfig, Limits, Mode, OperationContext, Profile, R, Stage, observe,
    source,
};
use openiec61850_platform::{ByteStream, PeerMetadata, ReceiveStatus, TransmitStatus};
use std::{
    cell::RefCell,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    rc::Rc,
    sync::mpsc::{self, Receiver},
    thread::{self, JoinHandle},
    time::Duration,
};

pub(super) struct Peer {
    child: Child,
    lines: Receiver<String>,
    reader: Option<JoinHandle<()>>,
    pub(super) address: SocketAddr,
}
impl Peer {
    pub(super) fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let path = std::env::var_os("OPENIEC61850_MULTICAST_MUTATION_SERVER_EXE")
            .expect("explicit mutation peer");
        let mut command = Command::new(path);
        command
            .arg(address.port().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, lines) = mpsc::channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if sender.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let peer = Self {
            child,
            lines,
            reader: Some(reader),
            address,
        };
        assert_eq!(
            peer.lines.recv_timeout(Duration::from_secs(10)).unwrap(),
            format!("LISTENING {}", address.port())
        );
        peer
    }
    pub(super) fn mutate(&mut self, mode: &str, family: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "MUTATE {mode} {family}").unwrap();
        stdin.flush().unwrap();
        assert_eq!(
            self.lines.recv_timeout(Duration::from_secs(5)).unwrap(),
            format!("MUTATED {mode} {family}")
        );
    }
    pub(super) fn checkpoint(&mut self) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "CHECKPOINT").unwrap();
        stdin.flush().unwrap();
        assert_eq!(
            self.lines.recv_timeout(Duration::from_secs(5)).unwrap(),
            "CHECKPOINT"
        );
    }
    pub(super) fn finish(self) {
        self.finish_as(
            "MULTICAST MUTATION PEER PASS connections=1 client_writes=0 mutations=1 reads=",
        );
    }
    pub(super) fn finish_checkpoint(self) {
        self.finish_as(
            "SCHEMA VERIFY STOP PEER PASS connections=1 client_writes=0 checkpoints=1 reads=",
        );
    }
    fn finish_as(mut self, prefix: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "QUIT").unwrap();
        stdin.flush().unwrap();
        let line = self.lines.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(line.starts_with(prefix), "{line}");
        assert!(self.child.wait().unwrap().success());
        self.reader.take().unwrap().join().unwrap();
        println!("{line}");
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
#[derive(Default)]
pub(super) struct Packets {
    pending: Vec<u8>,
    pub(super) count: usize,
    pub(super) io_turns: usize,
}
impl Packets {
    fn append(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        while self.pending.len() >= 4 {
            assert_eq!(&self.pending[..2], &[3, 0]);
            let n = usize::from(u16::from_be_bytes([self.pending[2], self.pending[3]]));
            assert!(n >= 7);
            if self.pending.len() < n {
                break;
            }
            if self.pending[5] == 0xf0 {
                assert_ne!(
                    self.pending[6] & 0x80,
                    0,
                    "fixture requires one complete COTP PDU per TPKT"
                );
                self.count += 1;
            }
            self.pending.drain(..n);
        }
    }
    pub(super) fn reset(&mut self) {
        assert_eq!(self.pending, [] as [u8; 0]);
        self.count = 0;
    }
}
pub(super) struct Tap {
    socket: TcpStream,
    packets: Rc<RefCell<Packets>>,
}
impl ByteStream for Tap {
    type Error = io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<ReceiveStatus> {
        self.packets.borrow_mut().io_turns += 1;
        match self.socket.read(out) {
            Ok(0) => Ok(ReceiveStatus::EndOfStream),
            Ok(n) => {
                self.packets.borrow_mut().append(&out[..n]);
                Ok(ReceiveStatus::Data(n))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(ReceiveStatus::WouldBlock),
            Err(e) => Err(e),
        }
    }
    fn transmit(&mut self, input: &[u8]) -> io::Result<TransmitStatus> {
        self.packets.borrow_mut().io_turns += 1;
        match self.socket.write(input) {
            Ok(n) => Ok(TransmitStatus::Data(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(TransmitStatus::WouldBlock),
            Err(e) => Err(e),
        }
    }
    fn shutdown_write(&mut self) -> io::Result<()> {
        self.socket.shutdown(Shutdown::Write)
    }
}
pub(super) fn client(
    address: SocketAddr,
    ctx: OperationContext<'_>,
) -> (IedClient<Tap>, Rc<RefCell<Packets>>) {
    let socket = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let packets = Rc::new(RefCell::new(Packets::default()));
    let mut client = IedClient::from_stream(
        Tap {
            socket,
            packets: packets.clone(),
        },
        IedClientConfig::default(),
        ctx,
    )
    .unwrap();
    client.blocking().associate(ctx).unwrap();
    packets.borrow_mut().reset();
    (client, packets)
}
fn case(profile: Profile, mode: &str, stage: Stage, reason: R, ctx: OperationContext<'_>) {
    let mut peer = Peer::new();
    let (mut client, packets) = client(peer.address, ctx);
    let owner = source(profile, Mode::Normal);
    let previous = observe(&owner, &mut client, ctx);
    assert_eq!(
        packets.borrow().count,
        10,
        "two metadata and two column-type passes"
    );
    packets.borrow_mut().reset();
    let mut pending = owner
        .begin(&mut client, Limits::default(), ctx.deadline_ms())
        .unwrap();
    let mut changed = false;
    loop {
        let result = pending.poll(&mut client, ctx, ctx.now_ms());
        if !changed && packets.borrow().count == 5 {
            // The first directory/two column replies are native and already received. Mutate
            // the actual server model under the fixture worker semaphore before sending the verification query.
            peer.mutate(
                mode,
                if profile == Profile::Goose {
                    "GO"
                } else {
                    "MS"
                },
            );
            changed = true;
        }
        match result {
            Err(_) => break,
            Ok(Event::Progress) => {}
            Ok(Event::WouldBlock) => thread::sleep(Duration::from_millis(1)),
            Ok(Event::Complete(_)) => panic!("partial/stale schema escaped: {mode}"),
            Ok(Event::InformationReport(_)) => panic!("unexpected report"),
        }
    }
    assert!(changed);
    let d = pending.diagnostic().unwrap();
    assert_eq!(
        (d.stage, d.reason),
        (stage, reason),
        "{profile:?} {mode}: {d:?}"
    );
    assert!(!owner.is_current());
    assert!(previous.matches_client(&client));
    assert_eq!(
        previous.check_application(&client).unwrap_err().reason,
        R::SourceRetired
    );
    assert_eq!(previous.projection().members(), 2);
    assert!(pending.poll(&mut client, ctx, ctx.now_ms()).is_err());
    client.blocking().close(ctx).unwrap();
    peer.finish();
}
pub(super) fn exercise(ctx: OperationContext<'_>) {
    for profile in [
        Profile::Goose,
        Profile::MulticastSampledValuesSignedRevision,
    ] {
        for (mode, stage, reason) in [
            ("revision", Stage::ControlValuesAfter, R::RevisionMismatch),
            (
                "identifier",
                Stage::ControlValuesAfter,
                R::ControlIdentityMismatch,
            ),
            ("dataset", Stage::ControlValuesAfter, R::DataSetMismatch),
            ("membership", Stage::MembersAfter, R::MemberMismatch),
            ("missing", Stage::MemberTypeAfter, R::PeerService),
            ("column", Stage::MemberTypeAfter, R::SchemaMismatch),
            ("array", Stage::MemberTypeAfter, R::ArrayCardinality),
            ("controltype", Stage::ControlTypeAfter, R::SchemaMismatch),
        ] {
            case(profile, mode, stage, reason, ctx);
        }
    }
    println!(
        "MULTICAST LIVE MUTATION PASS profiles=2 cases=16 baseline=16 same_association=16 revocation=16 no_partial=16"
    );
}
