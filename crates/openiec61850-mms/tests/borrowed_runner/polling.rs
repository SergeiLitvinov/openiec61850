//! Complete caller-stack polling over injected partial-I/O device endpoints.
use super::*;
use core::cell::{Cell, RefCell};
use openiec61850_mms::variable_access::VariableAccessLimits;
use openiec61850_osi::{TpktReceiveStatus, TpktStreamError};
use openiec61850_platform::MonotonicClock;
use std::{collections::VecDeque, rc::Rc};
#[path = "listener_group.rs"]
mod listener_group;
struct Device {
    incoming: Rc<RefCell<VecDeque<u8>>>,
    outgoing: Rc<RefCell<VecDeque<u8>>>,
    receives: usize,
    transmits: usize,
    chunk: usize,
    eof: bool,
    invalid_transmit: bool,
}
impl Device {
    fn pair(chunk: usize) -> (Self, Self) {
        let first = Rc::new(RefCell::new(VecDeque::new()));
        let second = Rc::new(RefCell::new(VecDeque::new()));
        (
            Self {
                incoming: first.clone(),
                outgoing: second.clone(),
                receives: 0,
                transmits: 0,
                chunk,
                eof: false,
                invalid_transmit: false,
            },
            Self {
                incoming: second,
                outgoing: first,
                receives: 0,
                transmits: 0,
                chunk,
                eof: false,
                invalid_transmit: false,
            },
        )
    }
}
impl ByteStream for Device {
    type Error = Infallible;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Infallible> {
        self.receives += 1;
        if self.receives.is_multiple_of(2) {
            return Ok(ReceiveStatus::WouldBlock);
        }
        let mut queue = self.incoming.borrow_mut();
        let count = output.len().min(self.chunk).min(queue.len());
        if count == 0 {
            return Ok(if self.eof {
                ReceiveStatus::EndOfStream
            } else {
                ReceiveStatus::WouldBlock
            });
        }
        for byte in &mut output[..count] {
            *byte = queue.pop_front().unwrap();
        }
        Ok(ReceiveStatus::Data(count))
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Infallible> {
        self.transmits += 1;
        if self.invalid_transmit {
            return Ok(TransmitStatus::Data(0));
        }
        if self.transmits.is_multiple_of(2) {
            return Ok(TransmitStatus::WouldBlock);
        }
        let count = input.len().min(self.chunk);
        self.outgoing.borrow_mut().extend(&input[..count]);
        Ok(TransmitStatus::Data(count))
    }
    fn shutdown_write(&mut self) -> Result<(), Infallible> {
        panic!("poll must not invent shutdown")
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one injected byte driver carries a full association, typed operation and release with observable per-turn I/O bounds"
)]
fn one_shared_turn_drives_fragmented_handshake_typed_response_and_release() {
    for mms in [false, true] {
        for chunk in [1, 64] {
            let (mut ls, mut rs, mut lu, mut ru) =
                (Storage::new(), Storage::new(), Upper::new(), Upper::new());
            let (mut left, mut right) =
                (client(&mut ls, &mut lu, mms), server(&mut rs, &mut ru, mms));
            let (mut first, mut second) = Device::pair(chunk);
            left.begin::<Infallible>(Some(&[1]), Some(&[2]), Some(7))
                .unwrap();
            let mut associated = false;
            for _ in 0..4000 {
                let before = (first.receives, first.transmits);
                let turn = left.poll_next(&mut first, context()).unwrap();
                if matches!(turn.event, Some(BorrowedMmsEvent::Associated { .. })) {
                    associated = true;
                }
                assert!(first.receives - before.0 <= 1 && first.transmits - before.1 <= 1);
                let before = (second.receives, second.transmits);
                if matches!(
                    right.poll_next(&mut second, context()).unwrap().event,
                    Some(BorrowedMmsEvent::AssociationRequested { .. })
                ) {
                    right
                        .respond::<Infallible>(
                            Some(&[3, 4]),
                            Some(&[2]),
                            BorrowedContextResults::from_slice(&results()),
                            &response(AssociateResult::Accepted),
                        )
                        .unwrap();
                }
                assert!(second.receives - before.0 <= 1 && second.transmits - before.1 <= 1);
                if associated {
                    break;
                }
            }
            assert!(associated);
            let mut slots = [MmsOperationSlot::EMPTY; 1];
            let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
            client
                .queue::<Infallible>(
                    7,
                    50,
                    BorrowedMmsRequest::Identify,
                    VariableAccessLimits::default(),
                )
                .unwrap();
            let mut completed = false;
            let calls = Cell::new(0);
            let mut handler = |input: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
                calls.set(calls.get() + 1);
                let id = decode_confirmed_request(input).unwrap().invoke_id;
                Ok(encode_identify_response_into(
                    id,
                    IdentifyResponse {
                        vendor_name: b"v",
                        model_name: b"m",
                        revision: b"r",
                    },
                    output,
                )
                .unwrap())
            };
            for _ in 0..4000 {
                let before = (first.receives, first.transmits);
                if matches!(
                    client.poll_next(&mut first, context()).unwrap().event,
                    Some(BorrowedMmsEvent::Data(_))
                ) {
                    let response = client
                        .accept_response::<Infallible>(1, MmsResponseLimits::default())
                        .unwrap();
                    assert_eq!(response.invoke_id, 7);
                    assert!(matches!(
                        response.value,
                        BorrowedMmsResponseValue::Identify(_)
                    ));
                    completed = true;
                }
                assert!(first.receives - before.0 <= 1 && first.transmits - before.1 <= 1);
                if matches!(
                    right.poll_next(&mut second, context()).unwrap().event,
                    Some(BorrowedMmsEvent::Data(_))
                ) {
                    right
                        .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
                        .unwrap();
                }
                if completed {
                    break;
                }
            }
            assert!(completed);
            assert_eq!(calls.get(), 1);
            assert_eq!(client.pending_count(), 0);
            client
                .begin_release::<Infallible>(release_request())
                .unwrap();
            let mut released = false;
            for _ in 0..4000 {
                if matches!(
                    client.poll_next(&mut first, context()).unwrap().event,
                    Some(BorrowedMmsEvent::Released(_))
                ) {
                    released = true;
                }
                if matches!(
                    right.poll_next(&mut second, context()).unwrap().event,
                    Some(BorrowedMmsEvent::ReleaseRequested(_))
                ) {
                    right
                        .respond_release::<Infallible>(release_response(
                            ReleaseResponseReason::Normal,
                        ))
                        .unwrap();
                }
                if released {
                    break;
                }
            }
            assert!(released);
            assert_eq!(client.phase(), MmsPhase::Closed);
        }
    }
}
struct Tick(Cell<u64>);
impl MonotonicClock for Tick {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}
struct Stop(Cell<bool>);
impl openiec61850_platform::Cancellation for Stop {
    fn is_cancelled(&self) -> bool {
        self.0.get()
    }
}
#[test]
fn checkpoints_and_invalid_backend_progress_preserve_pending_ownership() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let mut slots = [MmsOperationSlot::EMPTY; 1];
    let mut client = BorrowedMmsClient::new(left, &mut slots).unwrap();
    client
        .queue::<Infallible>(
            7,
            50,
            BorrowedMmsRequest::Identify,
            VariableAccessLimits::default(),
        )
        .unwrap();
    let (mut first, _) = Device::pair(1);
    let tick = Tick(Cell::new(1));
    let stop = Stop(Cell::new(true));
    assert!(matches!(
        client.poll_next(&mut first, OperationContext::new(100, &tick, &stop)),
        Err(CallerMmsPollError::Stream(TpktStreamError::Stopped(
            openiec61850_platform::OperationStop::Cancelled
        )))
    ));
    assert_eq!(first.receives, 0);
    assert_eq!(first.transmits, 0);
    assert_eq!(client.pending_count(), 1);
    stop.0.set(false);
    tick.0.set(100);
    assert!(matches!(
        client.poll_next(&mut first, OperationContext::new(100, &tick, &stop)),
        Err(CallerMmsPollError::Stream(TpktStreamError::Stopped(
            openiec61850_platform::OperationStop::DeadlineElapsed
        )))
    ));
    assert_eq!(first.receives, 0);
    assert_eq!(first.transmits, 0);
    assert_eq!(client.pending_count(), 1);
    tick.0.set(1);
    first.invalid_transmit = true;
    assert!(matches!(
        client.poll_next(&mut first, OperationContext::new(100, &tick, &stop)),
        Err(CallerMmsPollError::Stream(
            TpktStreamError::TransportContractViolation
        ))
    ));
    assert_eq!(client.pending_count(), 1);
    assert_eq!(first.receives, 0);
    assert!(client.expire_into::<Infallible>(50, &mut []).is_err());
    let mut expired = [0; 1];
    assert_eq!(
        client.expire_into::<Infallible>(50, &mut expired).unwrap(),
        1
    );
    assert_eq!(expired, [7]);
}
#[test]
fn eof_is_transport_evidence_without_invented_release_and_truncation_is_an_error() {
    for truncated in [false, true] {
        let (mut ls, mut rs, mut lu, mut ru) =
            (Storage::new(), Storage::new(), Upper::new(), Upper::new());
        let (mut left, mut right) = (
            client(&mut ls, &mut lu, true),
            server(&mut rs, &mut ru, true),
        );
        connect(&mut left, &mut right, true);
        let (mut first, _) = Device::pair(64);
        first.eof = true;
        if truncated {
            first.incoming.borrow_mut().extend([3, 0]);
        }
        let mut ended = false;
        for _ in 0..10 {
            match left.poll_next(&mut first, context()) {
                Ok(turn) => {
                    assert_eq!(turn.event, None);
                    ended |= turn.io.receive == Some(TpktReceiveStatus::EndOfStream);
                }
                Err(CallerMmsPollError::Stream(TpktStreamError::TruncatedAtEndOfStream {
                    ..
                })) if truncated => {
                    ended = true;
                    break;
                }
                other => panic!("{other:?}"),
            }
            if ended {
                let before = first.receives;
                left.poll_next(&mut first, context()).unwrap();
                assert_eq!(first.receives, before);
                break;
            }
        }
        assert!(ended);
        assert_eq!(left.phase(), MmsPhase::Associated);
    }
}

#[test]
fn saved_reply_drains_without_receiving_or_replaying_application_dispatch() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    left.queue_identify::<Infallible>(7, 50).unwrap();
    let mut wire = drain(&mut left, 1);
    assert!(matches!(
        event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    while right
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    let calls = Cell::new(0);
    let mut handler = |input: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
        calls.set(calls.get() + 1);
        Ok(encode_identify_response_into(
            decode_confirmed_request(input).unwrap().invoke_id,
            IdentifyResponse {
                vendor_name: b"v",
                model_name: b"m",
                revision: b"r",
            },
            output,
        )
        .unwrap())
    };
    assert!(
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 128], &mut handler)
            .is_err()
    );
    assert_eq!(calls.get(), 1);
    left.queue_identify::<Infallible>(8, 50).unwrap();
    let wire = drain(&mut left, 1);
    let (mut first, _) = Device::pair(64);
    first.incoming.borrow_mut().extend(wire.bytes);
    let pending = first.incoming.borrow().len();
    assert!(pending != 0);
    for _ in 0..200 {
        let turn = right.poll_next(&mut first, context()).unwrap();
        assert!(turn.io.saved_reply);
        assert_eq!(turn.io.receive, None);
        assert_eq!(turn.event, None);
        assert_eq!(first.receives, 0);
        assert_eq!(first.incoming.borrow().len(), pending);
    }
    assert_eq!(calls.get(), 1);
    right.retry_prepared_response::<Infallible>().unwrap();
    let mut observed = false;
    for _ in 0..1000 {
        let turn = right.poll_next(&mut first, context()).unwrap();
        assert!(!turn.io.saved_reply);
        if let Some(BorrowedMmsEvent::Data(bytes)) = turn.event {
            assert_eq!(decode_confirmed_request(bytes).unwrap().invoke_id, 8);
            observed = true;
            break;
        }
    }
    assert!(observed);
    assert_eq!(calls.get(), 1);
}
