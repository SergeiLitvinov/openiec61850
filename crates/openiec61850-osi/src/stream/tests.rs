use super::*;
use core::convert::Infallible;
use openiec61850_platform::{ByteStream, NeverCancel, PeerMetadata, ReceiveStatus, TransmitStatus};
use std::{collections::VecDeque, vec, vec::Vec};

struct Clock;

impl openiec61850_platform::MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        1
    }
}

#[derive(Default)]
struct ScriptedStream {
    receive: VecDeque<Vec<u8>>,
    current: Vec<u8>,
    transmit_limit: usize,
    transmitted: Vec<u8>,
    ended: bool,
}

impl ByteStream for ScriptedStream {
    type Error = Infallible;

    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }

    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        if self.current.is_empty() {
            self.current = self.receive.pop_front().unwrap_or_default();
        }
        if self.current.is_empty() {
            return Ok(if self.ended {
                ReceiveStatus::EndOfStream
            } else {
                ReceiveStatus::WouldBlock
            });
        }
        let length = output.len().min(self.current.len());
        output[..length].copy_from_slice(&self.current[..length]);
        self.current.drain(..length);
        Ok(ReceiveStatus::Data(length))
    }

    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        if self.transmit_limit == 0 {
            return Ok(TransmitStatus::WouldBlock);
        }
        let length = input.len().min(self.transmit_limit);
        self.transmitted.extend_from_slice(&input[..length]);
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
        maximum_packet_len: 16,
        maximum_pending_transmit: 20,
    }
}

#[cfg(feature = "alloc")]
#[test]
fn reassembles_fragmented_and_preserves_coalesced_packets() {
    let mut transport = ScriptedStream {
        receive: VecDeque::from([
            vec![3],
            vec![0, 0],
            vec![8, 2, 0xf0, 0x80, 0xaa, 3, 0, 0, 8, 2, 0xf0, 0x80, 0xbb],
        ]),
        ..ScriptedStream::default()
    };
    let mut framing = TpktStream::new(limits()).expect("limits");

    while framing
        .peek_payload::<Infallible>()
        .expect("header")
        .is_none()
    {
        assert_eq!(
            framing.pump_receive(&mut transport, context()),
            Ok(TpktReceiveStatus::Progress)
        );
    }
    assert_eq!(
        framing.peek_payload::<Infallible>().expect("first"),
        Some(&[2, 0xf0, 0x80, 0xaa][..])
    );
    assert_eq!(framing.consume_payload::<Infallible>(), Ok(true));

    while framing
        .peek_payload::<Infallible>()
        .expect("header")
        .is_none()
    {
        assert_eq!(
            framing.pump_receive(&mut transport, context()),
            Ok(TpktReceiveStatus::Progress)
        );
    }
    assert_eq!(
        framing.peek_payload::<Infallible>().expect("second"),
        Some(&[2, 0xf0, 0x80, 0xbb][..])
    );
}

#[cfg(feature = "alloc")]
#[test]
fn applies_transmit_backpressure_without_losing_bytes() {
    let mut framing = TpktStream::new(limits()).expect("limits");
    framing
        .queue_payload::<Infallible>(&[2, 0xf0, 0x80, 0xaa])
        .expect("first packet");
    framing
        .queue_payload::<Infallible>(&[2, 0xf0, 0x80, 0xbb])
        .expect("second packet");
    assert!(matches!(
        framing.queue_payload::<Infallible>(&[2, 0xf0, 0x80, 0xcc]),
        Err(TpktStreamError::TransmitQueueFull { .. })
    ));

    let mut transport = ScriptedStream {
        transmit_limit: 3,
        ..ScriptedStream::default()
    };
    while framing.pending_transmit_len() != 0 {
        assert_eq!(
            framing.pump_transmit(&mut transport, context()),
            Ok(TpktTransmitStatus::Progress)
        );
    }
    assert_eq!(
        transport.transmitted,
        [
            3, 0, 0, 8, 2, 0xf0, 0x80, 0xaa, 3, 0, 0, 8, 2, 0xf0, 0x80, 0xbb
        ]
    );
}

#[cfg(feature = "alloc")]
#[test]
fn reports_oversize_and_truncated_close_without_consuming_data() {
    let mut oversized = ScriptedStream {
        receive: VecDeque::from([vec![3, 0, 0, 17]]),
        ..ScriptedStream::default()
    };
    let mut framing = TpktStream::new(limits()).expect("limits");
    assert!(matches!(
        framing.pump_receive(&mut oversized, context()),
        Err(TpktStreamError::PacketTooLarge {
            maximum: 16,
            actual: 17
        })
    ));
    assert_eq!(framing.pending_receive_len(), 4);

    let mut truncated = ScriptedStream {
        receive: VecDeque::from([vec![3, 0, 0, 8, 2]]),
        ended: true,
        ..ScriptedStream::default()
    };
    let mut framing = TpktStream::new(limits()).expect("limits");
    assert_eq!(
        framing.pump_receive(&mut truncated, context()),
        Ok(TpktReceiveStatus::Progress)
    );
    assert_eq!(
        framing.pump_receive(&mut truncated, context()),
        Ok(TpktReceiveStatus::Progress)
    );
    assert!(matches!(
        framing.pump_receive(&mut truncated, context()),
        Err(TpktStreamError::TruncatedAtEndOfStream {
            available: 5,
            needed: 8
        })
    ));
}
#[test]
fn borrowed_reassembles_fragmented_and_preserves_coalesced_packets() {
    let mut transport = ScriptedStream {
        receive: VecDeque::from([
            vec![3],
            vec![0, 0],
            vec![8, 2, 0xf0, 0x80, 0xaa, 3, 0, 0, 8, 2, 0xf0, 0x80, 0xbb],
        ]),
        ..ScriptedStream::default()
    };
    let mut receive = [0; 16];
    let mut transmit = [0; 20];
    let mut framing =
        BorrowedTpktStream::new(limits(), &mut receive, &mut transmit).expect("storage");

    while framing
        .peek_payload::<Infallible>()
        .expect("header")
        .is_none()
    {
        assert_eq!(
            framing.pump_receive(&mut transport, context()),
            Ok(TpktReceiveStatus::Progress)
        );
    }
    assert_eq!(
        framing.peek_payload::<Infallible>().expect("first"),
        Some(&[2, 0xf0, 0x80, 0xaa][..])
    );
    assert_eq!(framing.consume_payload::<Infallible>(), Ok(true));

    while framing
        .peek_payload::<Infallible>()
        .expect("header")
        .is_none()
    {
        assert_eq!(
            framing.pump_receive(&mut transport, context()),
            Ok(TpktReceiveStatus::Progress)
        );
    }
    assert_eq!(
        framing.peek_payload::<Infallible>().expect("second"),
        Some(&[2, 0xf0, 0x80, 0xbb][..])
    );
}

#[test]
fn borrowed_applies_transmit_backpressure_without_losing_bytes() {
    let mut receive = [0; 16];
    let mut transmit = [0; 20];
    let mut framing =
        BorrowedTpktStream::new(limits(), &mut receive, &mut transmit).expect("storage");
    framing
        .queue_payload::<Infallible>(&[2, 0xf0, 0x80, 0xaa])
        .expect("first packet");
    framing
        .queue_payload::<Infallible>(&[2, 0xf0, 0x80, 0xbb])
        .expect("second packet");
    assert!(matches!(
        framing.queue_payload::<Infallible>(&[2, 0xf0, 0x80, 0xcc]),
        Err(TpktStreamError::TransmitQueueFull { .. })
    ));

    let mut transport = ScriptedStream {
        transmit_limit: 3,
        ..ScriptedStream::default()
    };
    while framing.pending_transmit_len() != 0 {
        assert_eq!(
            framing.pump_transmit(&mut transport, context()),
            Ok(TpktTransmitStatus::Progress)
        );
    }
    assert_eq!(
        transport.transmitted,
        [
            3, 0, 0, 8, 2, 0xf0, 0x80, 0xaa, 3, 0, 0, 8, 2, 0xf0, 0x80, 0xbb
        ]
    );
}

#[test]
fn borrowed_reports_oversize_and_truncated_close_without_consuming_data() {
    let mut oversized = ScriptedStream {
        receive: VecDeque::from([vec![3, 0, 0, 17]]),
        ..ScriptedStream::default()
    };
    let mut receive = [0; 16];
    let mut transmit = [0; 20];
    let mut framing =
        BorrowedTpktStream::new(limits(), &mut receive, &mut transmit).expect("storage");
    assert!(matches!(
        framing.pump_receive(&mut oversized, context()),
        Err(TpktStreamError::PacketTooLarge {
            maximum: 16,
            actual: 17
        })
    ));
    assert_eq!(framing.pending_receive_len(), 4);

    let mut truncated = ScriptedStream {
        receive: VecDeque::from([vec![3, 0, 0, 8, 2]]),
        ended: true,
        ..ScriptedStream::default()
    };
    let mut receive = [0; 16];
    let mut transmit = [0; 20];
    let mut framing =
        BorrowedTpktStream::new(limits(), &mut receive, &mut transmit).expect("storage");
    assert_eq!(
        framing.pump_receive(&mut truncated, context()),
        Ok(TpktReceiveStatus::Progress)
    );
    assert_eq!(
        framing.pump_receive(&mut truncated, context()),
        Ok(TpktReceiveStatus::Progress)
    );
    assert!(matches!(
        framing.pump_receive(&mut truncated, context()),
        Err(TpktStreamError::TruncatedAtEndOfStream {
            available: 5,
            needed: 8
        })
    ));
}
#[test]
fn borrowed_batch_rejection_is_atomic_and_partial_prefix_is_reusable() {
    let mut receive = [0xa5; 16];
    let mut transmit = [0xa5; 20];
    let mut framing = BorrowedTpktStream::new(limits(), &mut receive, &mut transmit).unwrap();
    let payload = [2, 0xf0, 0x80, 0xaa];
    framing
        .queue_payloads::<Infallible>(&[&payload, &payload])
        .unwrap();
    let mut transport = ScriptedStream {
        transmit_limit: 5,
        ..ScriptedStream::default()
    };
    framing.pump_transmit(&mut transport, context()).unwrap();
    // 5 sent, 11 retained: append 8 even though the old physical tail was at 16.
    assert_eq!(framing.pending_transmit_len(), 11);
    let before = framing.transmit.to_vec();
    assert!(matches!(
        framing.queue_payloads::<Infallible>(&[&payload, &payload]),
        Err(TpktStreamError::TransmitQueueFull {
            required: 27,
            maximum: 20
        })
    ));
    assert_eq!(&*framing.transmit, before.as_slice());
    assert_eq!(framing.transmit_offset, 5);
    assert!(matches!(
        framing.queue_payloads::<Infallible>(&[&payload, &[1]]),
        Err(TpktStreamError::InvalidPayloadLength(1))
    ));
    assert_eq!(&*framing.transmit, before.as_slice());
    framing.queue_payload::<Infallible>(&payload).unwrap();
    assert_eq!(framing.pending_transmit_len(), 19);
    while framing.pending_transmit_len() > 0 {
        framing.pump_transmit(&mut transport, context()).unwrap();
    }
    assert_eq!(
        transport.transmitted,
        [3, 0, 0, 8, 2, 0xf0, 0x80, 0xaa].repeat(3)
    );
    let (receive, transmit) = framing.into_buffers();
    assert_eq!(receive, &[0xa5; 16]);
    let again = BorrowedTpktStream::new(limits(), receive, transmit).unwrap();
    assert_eq!(again.pending_receive_len(), 0);
    assert_eq!(again.pending_transmit_len(), 0);
}
#[test]
fn borrowed_validates_storage_and_limits_before_touching_bytes() {
    let mut receive = [0xa5; 15];
    let mut transmit = [0xa5; 20];
    assert!(matches!(
        BorrowedTpktStream::new(limits(), &mut receive, &mut transmit),
        Err(TpktStreamLimitError::StorageTooSmall {
            receive_available: 15,
            receive_required: 16,
            ..
        })
    ));
    assert_eq!(receive, [0xa5; 15]);
    assert_eq!(transmit, [0xa5; 20]);
    let mut receive = [0xa5; 16];
    assert!(matches!(
        BorrowedTpktStream::new(limits(), &mut receive, &mut transmit[..19]),
        Err(TpktStreamLimitError::StorageTooSmall {
            transmit_available: 19,
            transmit_required: 20,
            ..
        })
    ));
    assert!(matches!(
        BorrowedTpktStream::new(
            TpktStreamLimits {
                maximum_packet_len: 6,
                ..limits()
            },
            &mut receive,
            &mut transmit
        ),
        Err(TpktStreamLimitError::InvalidPacketLimit(6))
    ));
    assert_eq!(receive, [0xa5; 16]);
    assert_eq!(transmit, [0xa5; 20]);
}
#[test]
fn borrowed_stop_and_invalid_transport_counts_preserve_logical_state() {
    struct Violating {
        count: usize,
        calls: usize,
    }
    impl ByteStream for Violating {
        type Error = Infallible;
        fn peer_metadata(&self) -> PeerMetadata {
            PeerMetadata {
                local_address: None,
                remote_address: None,
            }
        }
        fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
            self.calls += 1;
            Ok(ReceiveStatus::Data(self.count))
        }
        fn transmit(&mut self, _: &[u8]) -> Result<TransmitStatus, Self::Error> {
            self.calls += 1;
            Ok(TransmitStatus::Data(self.count))
        }
        fn shutdown_write(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }
    let mut receive = [0; 16];
    let mut transmit = [0; 20];
    let mut framing = BorrowedTpktStream::new(limits(), &mut receive, &mut transmit).unwrap();
    framing
        .queue_payload::<Infallible>(&[2, 0xf0, 0x80, 0xaa])
        .unwrap();
    let mut transport = Violating { count: 0, calls: 0 };
    let stop = OperationContext::new(1, &Clock, &NeverCancel);
    assert!(matches!(
        framing.pump_receive(&mut transport, stop),
        Err(TpktStreamError::Stopped(_))
    ));
    assert!(matches!(
        framing.pump_transmit(&mut transport, stop),
        Err(TpktStreamError::Stopped(_))
    ));
    assert_eq!(transport.calls, 0);
    for count in [0, usize::MAX] {
        transport.count = count;
        assert_eq!(
            framing.pump_receive(&mut transport, context()),
            Err(TpktStreamError::TransportContractViolation)
        );
        assert_eq!(framing.pending_receive_len(), 0);
        assert_eq!(
            framing.pump_transmit(&mut transport, context()),
            Err(TpktStreamError::TransportContractViolation)
        );
        assert_eq!(framing.pending_transmit_len(), 8);
    }
}
