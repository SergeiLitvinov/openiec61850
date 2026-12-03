use super::*;
use crate::stream::{TlsRequiredStream, TlsStreamError};
use openiec61850_platform::{
    ByteStream, MonotonicClock, PeerMetadata, ReceiveStatus, ShutdownStatus, TransmitStatus,
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
};
#[derive(Default)]
struct Direction {
    bytes: VecDeque<u8>,
    capture: Vec<u8>,
    eof: bool,
    blocked: bool,
}
struct Pipe {
    input: Rc<RefCell<Direction>>,
    output: Rc<RefCell<Direction>>,
    drops: Rc<Cell<usize>>,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
        self.output.borrow_mut().eof = true;
    }
}
impl ByteStream for Pipe {
    type Error = std::io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        let mut input = self.input.borrow_mut();
        let n = output.len().min(7).min(input.bytes.len());
        for byte in &mut output[..n] {
            *byte = input.bytes.pop_front().unwrap();
        }
        Ok(if n != 0 {
            ReceiveStatus::Data(n)
        } else if input.eof {
            ReceiveStatus::EndOfStream
        } else {
            ReceiveStatus::WouldBlock
        })
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let mut output = self.output.borrow_mut();
        if output.blocked {
            return Ok(TransmitStatus::WouldBlock);
        }
        let n = input.len().min(5);
        output.bytes.extend(&input[..n]);
        output.capture.extend(&input[..n]);
        Ok(TransmitStatus::Data(n))
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.output.borrow_mut().eof = true;
        Ok(())
    }
}
#[derive(Clone)]
struct Clock(Rc<Cell<u64>>);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
    fn try_now_ms(&self) -> Option<u64> {
        let now = self.now_ms();
        (now != u64::MAX).then_some(now)
    }
}
type Stream = TlsRequiredStream<Pipe, RustlsSession, Clock>;
struct Pair {
    client: Stream,
    server: Stream,
    server_fingerprint: [u8; 32],
    clock: Clock,
    c2s: Rc<RefCell<Direction>>,
    s2c: Rc<RefCell<Direction>>,
    drops: Rc<Cell<usize>>,
}
fn streams(wrong_name: bool) -> Pair {
    let certificate = generate_simple_self_signed(["ied.test".to_owned()]).unwrap();
    let server_fingerprint = Sha256::digest(certificate.cert.der().as_ref()).into();
    let mut provider = provider_with_certificate(&version::TLS13, certificate);
    streams_with_provider(wrong_name, &mut provider, server_fingerprint)
}
fn streams_with_provider(
    wrong_name: bool,
    provider: &mut RustlsProvider,
    server_fingerprint: [u8; 32],
) -> Pair {
    let c2s = Rc::new(RefCell::new(Direction::default()));
    let s2c = Rc::new(RefCell::new(Direction::default()));
    let drops = Rc::new(Cell::new(0));
    let clock = Clock(Rc::new(Cell::new(1)));
    let mut config = session_config(TlsRole::Client);
    if wrong_name {
        config.expected_peer_name = Some("wrong.test");
    }
    let client = Stream::start(
        Pipe {
            input: s2c.clone(),
            output: c2s.clone(),
            drops: drops.clone(),
        },
        provider,
        config,
        clock.clone(),
    )
    .unwrap();
    let server = Stream::start(
        Pipe {
            input: c2s.clone(),
            output: s2c.clone(),
            drops: Rc::new(Cell::new(0)),
        },
        provider,
        session_config(TlsRole::Server),
        clock.clone(),
    )
    .unwrap();
    Pair {
        client,
        server,
        server_fingerprint,
        clock,
        c2s,
        s2c,
        drops,
    }
}
fn establish(pair: &mut Pair) {
    for _ in 0..10000 {
        assert_eq!(
            pair.client.receive(&mut [0; 64]).unwrap(),
            ReceiveStatus::WouldBlock
        );
        assert_eq!(
            pair.server.receive(&mut [0; 64]).unwrap(),
            ReceiveStatus::WouldBlock
        );
        if pair.client.channel_info().is_some() && pair.server.channel_info().is_some() {
            return;
        }
    }
    panic!("TLS handshake");
}
#[test]
fn required_stream_fragments_and_drains_close_before_tcp_eof() {
    let mut pair = streams(false);
    // Protocol bytes cannot be accepted as plaintext during handshake.
    assert_eq!(
        pair.client.transmit(b"never plaintext").unwrap(),
        TransmitStatus::WouldBlock
    );
    establish(&mut pair);
    let info = pair.client.channel_info().unwrap().clone();
    assert_eq!(info.generation, handles().2);
    let message = b"owned-mms-payload-with-fragmentation";
    let mut sent = 0;
    let mut received = Vec::new();
    for _ in 0..10000 {
        if sent < message.len() {
            if let TransmitStatus::Data(n) = pair.client.transmit(&message[sent..]).unwrap() {
                sent += n;
            }
        } else {
            pair.client.receive(&mut [0; 8]).unwrap();
        }
        let mut buffer = [0; 3];
        if let ReceiveStatus::Data(n) = pair.server.receive(&mut buffer).unwrap() {
            received.extend_from_slice(&buffer[..n]);
        }
        if received.len() == message.len() {
            break;
        }
    }
    assert_eq!(received, message);
    assert!(
        !pair
            .c2s
            .borrow()
            .capture
            .windows(message.len())
            .any(|w| w == message)
    );
    pair.c2s.borrow_mut().blocked = true;
    assert!(matches!(
        pair.client.poll_shutdown_write().unwrap(),
        ShutdownStatus::Pending { .. }
    ));
    assert!(!pair.c2s.borrow().eof);
    pair.c2s.borrow_mut().blocked = false;
    let mut client_eof = false;
    let mut server_eof = false;
    for _ in 0..10000 {
        pair.client.poll_shutdown_write().unwrap();
        pair.server.poll_shutdown_write().unwrap();
        client_eof |= pair.client.receive(&mut [0; 3]).unwrap() == ReceiveStatus::EndOfStream;
        server_eof |= pair.server.receive(&mut [0; 3]).unwrap() == ReceiveStatus::EndOfStream;
        if client_eof && server_eof {
            break;
        }
    }
    assert!(client_eof && server_eof);
    assert_eq!(pair.client.channel_info(), Some(&info));
    assert_eq!(
        pair.client.poll_shutdown_write().unwrap(),
        ShutdownStatus::Complete
    );
}
#[test]
fn authentication_timeout_plaintext_and_truncation_never_fall_back() {
    for mode in 0..4 {
        let mut pair = streams(mode == 0);
        if mode == 1 {
            pair.clock.0.set(10000);
        }
        if mode == 2 {
            pair.s2c.borrow_mut().bytes.extend([3, 0, 0, 7, 2, 0xd0, 0]);
        }
        if mode == 3 {
            establish(&mut pair);
            pair.s2c.borrow_mut().eof = true;
        }
        let mut failed = false;
        for _ in 0..10000 {
            match pair.client.receive(&mut [0; 64]) {
                Err(_) => {
                    failed = true;
                    break;
                }
                Ok(ReceiveStatus::Data(_)) => panic!("unauthenticated plaintext"),
                _ => {}
            }
            if mode == 0 {
                let _ = pair.server.receive(&mut [0; 64]);
            }
        }
        assert!(failed, "mode {mode}");
        assert_eq!(pair.drops.get(), 1);
        let previous = pair.c2s.borrow().capture.clone();
        assert!(matches!(
            pair.client.transmit(b"TPKT plaintext forbidden"),
            Err(TlsStreamError::AlreadyFailed)
        ));
        assert_eq!(pair.c2s.borrow().capture, previous);
        if mode != 3 {
            assert!(pair.client.channel_info().is_none());
        }
    }
}

mod mms;

#[test]
fn truncated_application_record_fails_closed_without_releasing_plaintext() {
    let message = b"authenticated MMS payload";
    for cut in [1, 5, usize::MAX] {
        let mut pair = streams(false);
        establish(&mut pair);
        assert!(pair.s2c.borrow().bytes.is_empty());
        assert_eq!(
            pair.server.transmit(message).unwrap(),
            TransmitStatus::Data(message.len())
        );

        let mut record_length = None;
        for _ in 0..100 {
            assert_eq!(
                pair.server.receive(&mut [0; 8]).unwrap(),
                ReceiveStatus::WouldBlock
            );
            let incoming = pair.s2c.borrow();
            if incoming.bytes.len() >= 5 {
                let length =
                    5 + usize::from(u16::from_be_bytes([incoming.bytes[3], incoming.bytes[4]]));
                if incoming.bytes.len() == length {
                    assert_eq!(incoming.bytes[0], 23);
                    record_length = Some(length);
                    break;
                }
            }
        }
        let length = record_length.expect("complete encrypted application record");
        let mut incoming = pair.s2c.borrow_mut();
        incoming.bytes.truncate(cut.min(length - 1));
        incoming.eof = true;
        drop(incoming);

        let mut output = [0xa5; 64];
        let result = (0..100).find_map(|_| match pair.client.receive(&mut output) {
            Ok(ReceiveStatus::WouldBlock) => None,
            result => Some(result),
        });
        assert!(matches!(result, Some(Err(TlsStreamError::Truncated))));
        assert_eq!(output, [0xa5; 64]);
        assert!(matches!(
            pair.client.receive(&mut output),
            Err(TlsStreamError::AlreadyFailed)
        ));
        assert_eq!(pair.drops.get(), 1);
    }
}

#[test]
fn p0_tls_audit_emits_establishment_and_one_fail_closed_event() {
    use crate::event::SecurityEventCode;
    use std::sync::{Arc, Mutex};
    for wrong_name in [false, true] {
        let mut pair = streams(wrong_name);
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        pair.client.set_security_event_handler(move |event| {
            assert!(event.identity.is_none() && event.object_reference.is_none());
            let mut events = sink.lock().unwrap();
            assert!(events.len() < 4);
            events.push(event.code);
        });
        if wrong_name {
            let mut failed = false;
            for _ in 0..10000 {
                if pair.client.receive(&mut [0; 64]).is_err() {
                    failed = true;
                    break;
                }
                let _ = pair.server.receive(&mut [0; 64]);
            }
            assert!(failed);
            assert!(pair.client.receive(&mut [0; 64]).is_err());
            assert_eq!(
                *events.lock().unwrap(),
                [SecurityEventCode::DowngradeRejected]
            );
        } else {
            establish(&mut pair);
            assert_eq!(
                *events.lock().unwrap(),
                [SecurityEventCode::SessionEstablished]
            );
            pair.s2c.borrow_mut().eof = true;
            assert!(pair.client.receive(&mut [0; 64]).is_err());
            assert!(pair.client.receive(&mut [0; 64]).is_err());
            assert_eq!(
                *events.lock().unwrap(),
                [
                    SecurityEventCode::SessionEstablished,
                    SecurityEventCode::ProtectedStreamFailed
                ]
            );
        }
    }
}
