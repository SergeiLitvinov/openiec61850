// Project-authored fragmented caller-storage MMS association fixture, shared with server tests.
extern crate alloc;
use alloc::vec::Vec;
struct Clock;
impl openiec61850_platform::MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}
fn context() -> OperationContext<'static> {
    static CLOCK: Clock = Clock;
    static CANCEL: NeverCancel = NeverCancel;
    OperationContext::new(100, &CLOCK, &CANCEL)
}
#[derive(Default)]
struct Wire {
    bytes: Vec<u8>,
    offset: usize,
    chunk: usize,
}
impl ByteStream for Wire {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        let len = output
            .len()
            .min(self.chunk)
            .min(self.bytes.len() - self.offset);
        if len == 0 {
            return Ok(ReceiveStatus::WouldBlock);
        }
        output[..len].copy_from_slice(&self.bytes[self.offset..self.offset + len]);
        self.offset += len;
        Ok(ReceiveStatus::Data(len))
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let len = input.len().min(self.chunk);
        self.bytes.extend_from_slice(&input[..len]);
        Ok(TransmitStatus::Data(len))
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

include!("caller_mms_stack.rs");
fn drain(sender: &mut BorrowedMmsRunner<'_, '_>, chunk: usize) -> Wire {
    drain_acse(sender.acse_mut(), chunk)
}
fn drain_acse(
    sender: &mut openiec61850_acse::runner::BorrowedAcseRunner<'_>,
    chunk: usize,
) -> Wire {
    let mut wire = Wire {
        chunk,
        ..Default::default()
    };
    let framing = sender
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    while framing.pending_transmit_len() > 0 {
        framing.pump_transmit(&mut wire, context()).unwrap();
    }
    wire
}
fn pump(receiver: &mut BorrowedMmsRunner<'_, '_>, wire: &mut Wire) {
    loop {
        receiver
            .acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_receive(wire, context())
            .unwrap();
        if wire.offset == wire.bytes.len() {
            break;
        }
        assert!(receiver.process_next::<Infallible>(1).unwrap().is_none());
    }
}
fn event<'a>(receiver: &'a mut BorrowedMmsRunner<'_, '_>, wire: &mut Wire) -> BorrowedMmsEvent<'a> {
    pump(receiver, wire);
    receiver.process_next::<Infallible>(1).unwrap().unwrap()
}
fn connect(
    client: &mut BorrowedMmsRunner<'_, '_>,
    server: &mut BorrowedMmsRunner<'_, '_>,
    accepted: bool,
) {
    client
        .begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
        .unwrap();
    let mut cr = drain(client, 1);
    pump(server, &mut cr);
    assert!(server.process_next::<Infallible>(1).unwrap().is_none());
    let mut cc = drain(server, 1);
    pump(client, &mut cc);
    assert!(client.process_next::<Infallible>(1).unwrap().is_none());
    let mut cp = drain(client, 1);
    match event(server, &mut cp) {
        BorrowedMmsEvent::AssociationRequested {
            decoded,
            negotiated,
        } => {
            assert_eq!(decoded.implementation_information, Some(&b"caller"[..]));
            assert_eq!(negotiated.max_outstanding_calling, 4);
        }
        other => panic!("{other:?}"),
    }
    let result = if accepted {
        AssociateResult::Accepted
    } else {
        AssociateResult::RejectedPermanent
    };
    server
        .respond::<Infallible>(
            Some(&[3, 4]),
            Some(&[2]),
            BorrowedContextResults::from_slice(&results()),
            &response(result),
        )
        .unwrap();
    let mut cpa = drain(server, 1);
    if accepted {
        assert!(matches!(
            event(client, &mut cpa),
            BorrowedMmsEvent::Associated { .. }
        ));
    } else {
        assert!(matches!(
            event(client, &mut cpa),
            BorrowedMmsEvent::AssociationRejected(_)
        ));
    }
}
struct SubscriptionTransmit(Wire);
impl ByteStream for SubscriptionTransmit {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        self.0.peer_metadata()
    }
    fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Infallible> {
        Ok(ReceiveStatus::WouldBlock)
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Infallible> {
        self.0.transmit(input)
    }
    fn shutdown_write(&mut self) -> Result<(), Infallible> {
        Ok(())
    }
}
