//! Existing no-alloc MMS runner over real ARP/IPv4/TCP and explicit frame/socket memory.
#![cfg(feature = "embedded-ip")]
#![allow(
    dead_code,
    unused_imports,
    reason = "Reuse the original complete caller-protocol fixture"
)]
#![allow(
    clippy::too_many_lines,
    reason = "Keep the original MMS association and TCP retransmission lifecycle together"
)]
include!("support/borrowed_mms.rs");
#[path = "../../openiec61850-platform/tests/support/embedded_ip.rs"]
mod network;
use network::*;
use openiec61850_mms::{data::*, server::*, variable_access::*};
use openiec61850_platform::embedded_ip::{
    CallerIpError, CallerIpPoller, CallerTcpListener, CallerTcpStream, smoltcp,
};
use openiec61850_platform::{AcceptStatus, ByteListener};
use smoltcp::{iface::SocketStorage, socket::tcp, wire::Ipv4Address};

struct Permit;
impl CallerMmsAccessPolicy for Permit {
    fn authorize_batch(&mut self, _: CallerMmsAccessBatch<'_>) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerMmsAccessRequest<'_>) -> bool {
        true
    }
}
impl CallerNamedListManagementPolicy for Permit {}

#[test]
fn original_mms_association_read_write_survive_small_tcp_queues_and_retransmission() {
    let (mut lr, mut lt, mut rr, mut rt) = ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut ls, mut rs) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let (mut left, mut right) = (
        Network::new(1, &mut lr, &mut lt, &mut ls),
        Network::new(2, &mut rr, &mut rt, &mut rs),
    );
    let (mut lrx, mut ltx, mut rrx, mut rtx) = ([0; 128], [0; 64], [0; 128], [0; 64]);
    let mut cs = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut lrx[..]),
        tcp::SocketBuffer::new(&mut ltx[..]),
    );
    let mut ss = tcp::Socket::new(
        tcp::SocketBuffer::new(&mut rrx[..]),
        tcp::SocketBuffer::new(&mut rtx[..]),
    );
    cs.set_ack_delay(None);
    ss.set_ack_delay(None);
    cs.connect(
        left.interface.context(),
        (Ipv4Address::new(192, 0, 2, 2), 102),
        49152,
    )
    .unwrap();
    let lh = left.sockets.add(cs);
    let rh = right.sockets.add(ss);
    let listener = CallerTcpListener::bind(&mut right.sockets, [rh], 102.into()).unwrap();
    let mut server_stream = None;
    let mut poller = CallerIpPoller::default();
    let (mut lstore, mut lu, mut ru) = (Storage::new(), Upper::new(), Upper::new());
    let mut c = client_with_deadline(&mut lstore, &mut lu, true, 30000);
    let layout = CallerMmsBufferLayout {
        frame_bytes: 4096,
        pdu_bytes: 2048,
        metadata_bytes: 128,
    };
    #[allow(
        clippy::large_stack_arrays,
        reason = "Explicit caller stack memory is the contract under test; heap allocation would change it"
    )]
    let mut region = [0; 28928];
    assert_eq!(layout.required_bytes().unwrap(), region.len());
    let mut s = BorrowedMmsRunner::responder::<CallerIpError>(
        2,
        framing(),
        512,
        session_config(true),
        DecodeLimits::default(),
        1,
        3,
        AcseLimits::default(),
        MmsLimits::default(),
        policy(),
        layout.partition(&mut region).unwrap(),
        BorrowedServerBuffers {
            parameter_cbb: &mut ru.cbb,
            incoming: &mut ru.incoming,
            outgoing: &mut ru.outgoing,
        },
    )
    .unwrap();
    let name = ObjectName::DomainSpecific {
        domain_id: b"IEDLD",
        item_id: b"GGIO1$SP$Set$setVal",
    };
    let seeds = [CallerMmsVariableSeed {
        name,
        encoded_value: &[0x83, 1, 0],
        encoded_type: &[0x83, 0],
        writable: true,
    }];
    let mut memory = [0; 16];
    let mut rows = initialize_caller_model(
        &seeds,
        [&mut memory[..]],
        CallerMmsInitializationLimits::default(),
    )
    .unwrap();
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    let mut list_slots = [];
    let mut lists =
        CallerNamedListRegistry::attach(&mut list_slots, CallerNamedListLimits::default()).unwrap();
    let mut staging = [0; 16];
    let mut candidates = [CallerMmsWriteBuffer::new(&mut staging)];
    let mut outcomes = [WriteResult::Failure(3)];
    let mut policy = Permit;
    let mut service = CallerMmsLocalDataServices::new(
        &mut model,
        &mut lists,
        1,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut candidates,
            write_results: &mut outcomes,
        },
        CallerMmsDataServiceLimits::default(),
    )
    .unwrap();
    let mut began = false;
    let mut associated = false;
    let mut read_queued = false;
    let mut written = false;
    let mut complete = false;
    let mut dropped = false;
    let clock = TestClock(core::cell::Cell::new(0));
    let cancel = NeverCancel;
    let mut reply = [0; 1024];
    for now in 1..30000 {
        clock.0.set(now);
        let ctx = OperationContext::new(30000, &clock, &cancel);
        left.poll(now);
        // Drop exactly one actual IPv4/TCP frame to require original TCP recovery.
        if !dropped
            && associated
            && left
                .device
                .pending_transmit()
                .is_some_and(|frame| frame.get(12..14) == Some(&[8, 0]))
        {
            left.device.acknowledge_transmit();
            dropped = true;
        }
        transfer_devices(&mut left.device, &mut right.device);
        listener
            .poll(&mut poller, now, &mut right.interface, &mut right.device)
            .unwrap();
        transfer_devices(&mut right.device, &mut left.device);
        if left.sockets.get::<tcp::Socket>(lh).may_send() {
            if !began {
                c.begin::<CallerIpError>(Some(&[1]), Some(&[2]), Some(7))
                    .unwrap();
                began = true;
            }
            match c
                .poll_next(&mut CallerTcpStream::new(left.sockets.get_mut(lh)), ctx)
                .unwrap()
                .event
            {
                Some(BorrowedMmsEvent::Associated { .. }) => {
                    associated = true;
                    c.queue_write::<CallerIpError>(
                        11,
                        29000,
                        BorrowedWriteRequest {
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_names(&[name]),
                            ),
                            values: BorrowedDataValues::from_slice(&[BorrowedData::Boolean(true)]),
                        },
                        VariableAccessLimits::default(),
                    )
                    .unwrap();
                }
                Some(BorrowedMmsEvent::Data(_)) if !written => {
                    let response = c
                        .accept_received_write_response::<CallerIpError>(
                            now,
                            Some(1),
                            VariableAccessLimits::default(),
                        )
                        .unwrap();
                    assert_eq!(response.1.iter().next(), Some(WriteResult::Success));
                    written = true;
                }
                Some(BorrowedMmsEvent::Data(_)) => {
                    let response = c
                        .accept_received_read_response::<CallerIpError>(
                            now,
                            Some(1),
                            VariableAccessLimits::default(),
                        )
                        .unwrap();
                    assert_eq!(
                        response.1.iter().next(),
                        Some(BorrowedAccessResult::Success(BorrowedData::Boolean(true)))
                    );
                    complete = true;
                }
                _ => {}
            }
            if written && !read_queued {
                c.queue_read::<CallerIpError>(
                    12,
                    29000,
                    BorrowedReadRequest {
                        specification_with_result: false,
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&[name]),
                        ),
                    },
                    VariableAccessLimits::default(),
                )
                .unwrap();
                read_queued = true;
            }
        }
        if server_stream.is_none()
            && let AcceptStatus::Accepted(stream) = (&listener).accept().unwrap()
        {
            server_stream = Some(stream);
        }
        if let Some(stream) = &mut server_stream {
            match s.poll_next(stream, ctx).unwrap().event {
                Some(BorrowedMmsEvent::AssociationRequested { .. }) => s
                    .respond::<CallerIpError>(
                        Some(&[3, 4]),
                        Some(&[2]),
                        BorrowedContextResults::from_slice(&results()),
                        &response(AssociateResult::Accepted),
                    )
                    .unwrap(),
                Some(BorrowedMmsEvent::Data(_)) => {
                    let mut adapter = service.adapter();
                    s.dispatch_received_pdu::<CallerIpError, _>(&mut reply, &mut adapter)
                        .unwrap();
                }
                _ => {}
            }
        }
        if complete {
            break;
        }
    }
    assert!(began && associated && written && read_queued && dropped && complete);
}
struct TestClock(core::cell::Cell<u64>);
impl openiec61850_platform::MonotonicClock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}
