//! Shared Rust polling-group allocation checks beside the original native MMS counter.
use super::*;
use std::cell::Cell;
#[path = "group/endpoints.rs"]
mod endpoints;
#[derive(Debug)]
struct Fault;
impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("test transport")
    }
}
impl core::error::Error for Fault {}
struct Port {
    input: [u8; 1024],
    length: usize,
    offset: usize,
    output: [u8; 1024],
    written: usize,
    reads: usize,
    writes: usize,
    blocked: bool,
    failed: bool,
    eof: bool,
}
impl Port {
    fn new(wire: &Wire) -> Self {
        let mut result = Self {
            input: [0; 1024],
            length: wire.bytes.len(),
            offset: 0,
            output: [0; 1024],
            written: 0,
            reads: 0,
            writes: 0,
            blocked: false,
            failed: false,
            eof: false,
        };
        result.input[..wire.bytes.len()].copy_from_slice(&wire.bytes);
        result
    }
}
impl ByteStream for Port {
    type Error = Fault;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Fault> {
        self.reads += 1;
        if self.failed {
            return Err(Fault);
        }
        if self.eof {
            return Ok(ReceiveStatus::EndOfStream);
        }
        if self.blocked || self.offset == self.length {
            return Ok(ReceiveStatus::WouldBlock);
        }
        let n = output.len().min(1).min(self.length - self.offset);
        output[..n].copy_from_slice(&self.input[self.offset..self.offset + n]);
        self.offset += n;
        Ok(ReceiveStatus::Data(n))
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Fault> {
        self.writes += 1;
        if self.failed {
            return Err(Fault);
        }
        if self.blocked {
            return Ok(TransmitStatus::WouldBlock);
        }
        let n = input.len().min(1);
        self.output[self.written..self.written + n].copy_from_slice(&input[..n]);
        self.written += n;
        Ok(TransmitStatus::Data(n))
    }
    fn shutdown_write(&mut self) -> Result<(), Fault> {
        Ok(())
    }
}
fn identify(row: &mut CallerMmsConnection<'_, '_, Port>, model: &[u8]) {
    let mut handler = |request: &[u8], output: &mut [u8]| -> Result<usize, Infallible> {
        let id = decode_confirmed_request(request).unwrap().invoke_id;
        Ok(encode_identify_response_into(
            id,
            IdentifyResponse {
                vendor_name: b"group",
                model_name: model,
                revision: b"1",
            },
            output,
        )
        .unwrap())
    };
    row.runner_mut()
        .dispatch_received_pdu::<Infallible, _>(&mut [0; 256], &mut handler)
        .unwrap();
    assert!(row.acknowledge_event());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Two original associations share invoke IDs while retaining independent pending decisions and replies"
)]
fn fragmented_fair_polling_retains_events_and_routes_same_id_replies_without_heap() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut ls2, mut rs2, mut lu2, mut ru2) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client(&mut ls, &mut lu, true);
    let mut right = server(&mut rs, &mut ru, true);
    let mut left2 = client(&mut ls2, &mut lu2, true);
    let mut right2 = server(&mut rs2, &mut ru2, true);
    connect(&mut left, &mut right, true);
    connect(&mut left2, &mut right2, true);
    left.queue_identify::<Infallible>(7, 90).unwrap();
    left2.queue_identify::<Infallible>(7, 90).unwrap();
    let request = drain(&mut left, 1);
    let request2 = drain(&mut left2, 1);
    let mut rows = [
        CallerMmsConnection::new(right, Port::new(&request), 100),
        CallerMmsConnection::new(right2, Port::new(&request2), 100),
    ];
    let mut group = CallerMmsPollGroup::new(&mut rows, 100);
    no_allocator(|| {
        for turn in 0..1000 {
            let selected = group.poll_next(context()).unwrap().unwrap();
            assert_eq!(selected.connection, turn % 2);
            selected.result.unwrap();
            if group
                .connections()
                .iter()
                .all(CallerMmsConnection::event_pending)
            {
                break;
            }
        }
        assert!(
            group
                .connections()
                .iter()
                .all(CallerMmsConnection::event_pending)
        );
        let reads = [
            group.connections()[0].stream().reads,
            group.connections()[1].stream().reads,
        ];
        for _ in 0..8 {
            group.poll_next(context()).unwrap().unwrap().result.unwrap();
        }
        assert_eq!(
            reads,
            [
                group.connections()[0].stream().reads,
                group.connections()[1].stream().reads
            ]
        );
        identify(group.connection_mut(0).unwrap(), b"first");
        for _ in 0..300 {
            group.poll_next(context()).unwrap().unwrap().result.unwrap();
        }
        // An unhandled second DATA must retain its original bytes while another row completes.
        assert_eq!(group.connections()[1].stream().reads, reads[1]);
        assert_eq!(group.connections()[1].stream().written, 0);
        assert!(group.connections()[1].runner().received_payload().is_some());
        identify(group.connection_mut(1).unwrap(), b"second");
        for _ in 0..300 {
            group.poll_next(context()).unwrap().unwrap().result.unwrap();
        }
    });
    for (index, client) in [&mut left, &mut left2].into_iter().enumerate() {
        let port = group.connections()[index].stream();
        let mut wire = Wire {
            bytes: port.output[..port.written].to_vec(),
            offset: 0,
            chunk: 1,
        };
        assert!(matches!(
            event(client, &mut wire),
            BorrowedMmsEvent::Data(_)
        ));
        let result = client
            .accept_received_identify_response::<Infallible>(1)
            .unwrap();
        assert_eq!(result.0, 7);
        assert_eq!(
            result.1.model_name,
            if index == 0 {
                b"first".as_slice()
            } else {
                b"second".as_slice()
            }
        );
    }
}

struct Cancel(Cell<bool>);
impl openiec61850_platform::Cancellation for Cancel {
    fn is_cancelled(&self) -> bool {
        self.0.get()
    }
}
struct ManualClock(Cell<u64>);
impl openiec61850_platform::MonotonicClock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep original owners across cancellation, isolated failure, explicit replacement and sticky clock stop"
)]
fn deadline_fault_eof_and_clock_stops_preserve_original_owners_and_other_rows() {
    let (mut ls3, mut rs3, mut lu3, mut ru3) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left3 = client(&mut ls3, &mut lu3, true);
    let mut right3 = server(&mut rs3, &mut ru3, true);
    connect(&mut left3, &mut right3, true);

    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut ls2, mut rs2, mut lu2, mut ru2) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut left = client(&mut ls, &mut lu, true);
    let mut right = server(&mut rs, &mut ru, true);
    let mut left2 = client(&mut ls2, &mut lu2, true);
    let mut right2 = server(&mut rs2, &mut ru2, true);
    connect(&mut left, &mut right, true);
    connect(&mut left2, &mut right2, true);
    let clock = ManualClock(Cell::new(10));
    let context = OperationContext::new(200, &clock, &NeverCancel);
    let empty = Wire::default();
    let mut rows = [
        CallerMmsConnection::new(right, Port::new(&empty), 5),
        CallerMmsConnection::new(right2, Port::new(&empty), 100),
    ];
    let cancel = Cancel(Cell::new(true));
    let cancelled_context = OperationContext::new(200, &clock, &cancel);
    let mut group = CallerMmsPollGroup::new(&mut rows, 150);
    no_allocator(|| {
        assert!(matches!(
            group.poll_next(cancelled_context),
            Err(CallerMmsGroupStop::Context(
                openiec61850_platform::OperationStop::Cancelled
            ))
        ));
        cancel.0.set(false);
        assert!(matches!(
            group.poll_next(context),
            Err(CallerMmsGroupStop::Context(
                openiec61850_platform::OperationStop::Cancelled
            ))
        ));
        assert!(
            group
                .connections()
                .iter()
                .all(|row| row.stream().reads == 0 && row.is_running())
        );
    });
    let mut group = CallerMmsPollGroup::new(group.into_connections(), 150);
    no_allocator(|| {
        let first = group.poll_next(context).unwrap().unwrap();
        assert_eq!(first.connection, 0);
        assert!(first.result.is_err());
        assert!(!group.connections()[0].is_running());
        assert_eq!(group.connections()[0].stream().reads, 0);
        assert_eq!(group.poll_next(context).unwrap().unwrap().connection, 1);
        // A stopped row never gains another I/O turn; later rows remain eligible.
        assert_eq!(group.poll_next(context).unwrap().unwrap().connection, 1);
        group.connection_mut(1).unwrap().stream_mut().failed = true;
        let next = group.poll_next(context).unwrap().unwrap();
        assert_eq!(next.connection, 1);
        assert!(next.result.is_err());
        assert!(group.poll_next(context).unwrap().is_none());
        // Explicit owner replacement retains the old stopped runner/transport for cleanup.
        let old = group.connection_mut(1).unwrap();
        old.stream_mut().failed = false;
        assert!(group.poll_next(context).unwrap().is_none());
        let mut port = Port::new(&empty);
        port.eof = true;
        let old = core::mem::replace(
            group.connection_mut(1).unwrap(),
            CallerMmsConnection::new(right3, port, 100),
        );
        assert!(!old.is_running());
        assert_eq!(old.stream().reads, 3);
        let (old_runner, old_stream) = old.into_parts();
        assert_eq!(old_runner.phase(), MmsPhase::Associated);
        assert!(!old_stream.failed);
        let turn = group.poll_next(context).unwrap().unwrap();
        assert_eq!(turn.connection, 1);
        assert_eq!(
            turn.result.unwrap().io.receive,
            Some(TpktReceiveStatus::EndOfStream)
        );
        assert!(!group.connections()[1].is_running());
        // EOF is observable, not a fabricated successful MMS release.
        assert_eq!(
            group.connections()[1].runner().phase(),
            MmsPhase::Associated
        );
        assert!(group.poll_next(context).unwrap().is_none());
    });
    let rows = group.into_connections();
    assert!(!rows[1].is_running());
    // Re-adopt exactly the recovered owners explicitly; the group itself never reconnects.
    let mut group = CallerMmsPollGroup::new(rows, 150);
    clock.0.set(9);
    assert!(group.poll_next(context).unwrap().is_none());
    clock.0.set(8);
    assert!(matches!(
        group.poll_next(context),
        Err(CallerMmsGroupStop::Clock)
    ));
    clock.0.set(10);
    assert!(matches!(
        group.poll_next(context),
        Err(CallerMmsGroupStop::Clock)
    ));
}

#[test]
fn nested_context_only_shortens_deadlines_and_stopped_empty_group_never_revives() {
    let clock = ManualClock(Cell::new(10));
    let context = OperationContext::new(20, &clock, &NeverCancel);
    assert_eq!(context.capped_at(30).deadline_ms(), 20);
    assert_eq!(context.capped_at(15).deadline_ms(), 15);
    let mut rows: [CallerMmsConnection<'_, '_, Port>; 0] = [];
    let mut group = CallerMmsPollGroup::new(&mut rows, 15);
    assert!(group.poll_next(context).unwrap().is_none());
    clock.0.set(15);
    assert!(matches!(
        group.poll_next(context),
        Err(CallerMmsGroupStop::Context(
            openiec61850_platform::OperationStop::DeadlineElapsed
        ))
    ));
    clock.0.set(10);
    assert!(group.poll_next(context).is_err());
}
