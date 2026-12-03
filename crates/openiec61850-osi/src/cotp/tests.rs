use super::*;
use crate::{TpktReceiveStatus, TpktTransmitStatus};
use core::convert::Infallible;
use openiec61850_platform::{
    ByteStream, NeverCancel, OperationContext, PeerMetadata, ReceiveStatus, TransmitStatus,
};

struct Clock;

impl openiec61850_platform::MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}

#[derive(Default)]
struct Wire {
    bytes: Vec<u8>,
    read_offset: usize,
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
        if self.read_offset == self.bytes.len() {
            return Ok(ReceiveStatus::WouldBlock);
        }
        let length = output
            .len()
            .min(self.chunk)
            .min(self.bytes.len() - self.read_offset);
        output[..length].copy_from_slice(&self.bytes[self.read_offset..self.read_offset + length]);
        self.read_offset += length;
        Ok(ReceiveStatus::Data(length))
    }

    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let length = input.len().min(self.chunk);
        self.bytes.extend_from_slice(&input[..length]);
        Ok(TransmitStatus::Data(length))
    }

    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn context() -> OperationContext<'static> {
    static CLOCK: Clock = Clock;
    static CANCEL: NeverCancel = NeverCancel;
    OperationContext::new(100, &CLOCK, &CANCEL)
}

fn limits() -> TpktStreamLimits {
    TpktStreamLimits {
        maximum_packet_len: 512,
        maximum_pending_transmit: 1_024,
    }
}

fn drain(sender: &mut CotpRunner, chunk: usize) -> Wire {
    let mut wire = Wire {
        chunk,
        ..Wire::default()
    };
    loop {
        match sender
            .framing_mut()
            .pump_transmit(&mut wire, context())
            .expect("transmit pump")
        {
            TpktTransmitStatus::Progress => {}
            TpktTransmitStatus::Idle => break,
            TpktTransmitStatus::WouldBlock => panic!("test wire never blocks"),
        }
    }
    wire
}

fn next_event(receiver: &mut CotpRunner, wire: &mut Wire) -> CotpEvent {
    loop {
        if let Some(event) = receiver.process_next::<Infallible>().expect("process TPDU") {
            return event;
        }
        assert_ne!(
            receiver
                .framing_mut()
                .pump_receive(wire, context())
                .expect("receive pump"),
            TpktReceiveStatus::WouldBlock,
            "wire exhausted before an event completed"
        );
    }
}

#[test]
fn establishes_and_reassembles_segmented_data_over_fragmented_stream() {
    let mut client =
        CotpRunner::initiator::<Infallible>(0x1111, limits(), 512).expect("client limits");
    let mut server =
        CotpRunner::responder::<Infallible>(0x2222, limits(), 512).expect("server limits");
    client
        .begin::<Infallible>(Some(&[1, 0]), Some(&[1, 2]), Some(7))
        .expect("queue CR");

    let mut request = drain(&mut client, 2);
    let CotpEvent::Established(server_connection) = next_event(&mut server, &mut request) else {
        panic!("expected server establishment");
    };
    assert_eq!(server_connection.maximum_tpdu_size, 128);

    let mut confirmation = drain(&mut server, 3);
    let CotpEvent::Established(client_connection) = next_event(&mut client, &mut confirmation)
    else {
        panic!("expected client establishment");
    };
    assert_eq!(client_connection.maximum_tpdu_size, 128);
    assert_eq!(client.phase(), CotpPhase::Established);
    assert_eq!(server.phase(), CotpPhase::Established);

    let payload: Vec<u8> = (0_u16..300)
        .map(|value| u8::try_from(value % 251).expect("modulo fits u8"))
        .collect();
    client
        .queue_tsdu::<Infallible>(&payload)
        .expect("queue segmented TSDU");
    let mut data = drain(&mut client, usize::MAX);
    assert_eq!(next_event(&mut server, &mut data), CotpEvent::Data(payload));
}

#[test]
fn rejects_data_before_establishment_and_preserves_atomic_queue_limit() {
    let mut runner = CotpRunner::initiator::<Infallible>(1, limits(), 8).expect("runner");
    assert_eq!(
        runner.queue_tsdu::<Infallible>(b"data"),
        Err(CotpRunnerError::UnexpectedPhase {
            actual: CotpPhase::Idle
        })
    );
    assert!(matches!(
        CotpRunner::responder::<Infallible>(2, limits(), 0),
        Err(CotpRunnerError::ZeroMaximumTsdu)
    ));
}

#[test]
fn extended_peer_offer_is_opt_in_and_capped_by_framing() {
    // CR extracted from the upstream client; TPDU size exponent 13 (8192).
    let mut request = [
        0x11, 0xe0, 0, 0, 0, 1, 0, 0xc0, 1, 13, 0xc2, 2, 0, 1, 0xc1, 2, 0, 1,
    ];
    let limits = TpktStreamLimits {
        maximum_packet_len: 1024,
        maximum_pending_transmit: 8192,
    };
    let mut server = CotpRunner::responder::<Infallible>(2, limits, 4096).unwrap();
    assert!(server.accept_request::<Infallible>(&request).is_err());
    assert_eq!(server.phase(), CotpPhase::Idle);
    server
        .set_extended_peer_size_offers::<Infallible>(true)
        .unwrap();
    for exponent in [6, 14, 16, 255] {
        request[9] = exponent;
        assert!(server.accept_request::<Infallible>(&request).is_err());
        assert_eq!(server.phase(), CotpPhase::Idle);
    }
    request[9] = 13;
    let event = server.accept_request::<Infallible>(&request).unwrap();
    assert!(
        matches!(event, Some(Step::Established(connection)) if connection.maximum_tpdu_size == 512)
    );
    assert!(
        server
            .set_extended_peer_size_offers::<Infallible>(false)
            .is_err()
    );

    let mut oversized = vec![0; 513];
    oversized[..3].copy_from_slice(&[2, 0xf0, 0x80]);
    let mut bad_wire = Wire {
        chunk: usize::MAX,
        ..Wire::default()
    };
    crate::encode_tpkt(&oversized, &mut bad_wire.bytes).unwrap();
    while server
        .framing
        .peek_payload::<Infallible>()
        .unwrap()
        .is_none()
    {
        server
            .framing
            .pump_receive(&mut bad_wire, context())
            .unwrap();
    }
    assert!(matches!(
        server.process_next::<Infallible>(),
        Err(CotpRunnerError::TpduTooLarge {
            maximum: 512,
            actual: 513
        })
    ));
    assert_eq!(server.receive_tsdu, [] as [u8; 0]);
    assert!(server.framing.consume_payload::<Infallible>().unwrap());
    let mut good_wire = Wire {
        chunk: usize::MAX,
        bytes: vec![3, 0, 0, 8, 2, 0xf0, 0x80, 7],
        ..Wire::default()
    };
    assert_eq!(
        next_event(&mut server, &mut good_wire),
        CotpEvent::Data(vec![7])
    );
}
