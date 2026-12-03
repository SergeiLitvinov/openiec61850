//! Fixed-array MMS/TCP exercise called while the complete generated IED is alive.
#![allow(
    dead_code,
    unused_imports,
    reason = "Reuse original complete association fixture without allocator-backed Wire"
)]
include!("../../crates/openiec61850-mms/tests/support/caller_mms_stack.rs");
#[path = "../../crates/openiec61850-platform/tests/support/embedded_ip.rs"]
mod network;
use network::*;
use openiec61850_mms::variable_access::*;
use openiec61850_platform::embedded_ip::{CallerIpError, CallerTcpStream, smoltcp};
use smoltcp::{iface::SocketStorage, socket::tcp, wire::Ipv4Address};

struct TestClock(core::cell::Cell<u64>);
impl openiec61850_platform::MonotonicClock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
}

pub fn exercise<H: CallerConfirmedPduHandler>(
    handler: &mut H,
    names: &[ObjectName<'_>],
    expected: &[u8],
) where
    H::Error: core::fmt::Debug,
{
    let (mut lr, mut lt, mut rr, mut rt) = ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut ls, mut rs) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let mut left = Network::new(1, &mut lr, &mut lt, &mut ls);
    let mut right = Network::new(2, &mut rr, &mut rt, &mut rs);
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
    ss.listen(102).unwrap();
    cs.connect(
        left.interface.context(),
        (Ipv4Address::new(192, 0, 2, 2), 102),
        49152,
    )
    .unwrap();
    let lh = left.sockets.add(cs);
    let rh = right.sockets.add(ss);
    let (mut lc, mut rc, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let mut client = client_with_deadline(&mut lc, &mut lu, true, 30000);
    let mut server = server(&mut rc, &mut ru, true);
    let clock = TestClock(core::cell::Cell::new(0));
    let cancel = NeverCancel;
    let mut reply = [0; 1024];
    let (mut began, mut associated, mut dropped, mut complete) = (false, false, false, false);
    for now in 1..30000 {
        clock.0.set(now);
        let ctx = OperationContext::new(30000, &clock, &cancel);
        left.poll(now);
        if associated
            && !dropped
            && left
                .device
                .pending_transmit()
                .is_some_and(|p| p.get(12..14) == Some(&[8, 0]))
        {
            left.device.acknowledge_transmit();
            dropped = true;
        }
        transfer(&mut left, &mut right);
        right.poll(now);
        transfer(&mut right, &mut left);
        if left.sockets.get::<tcp::Socket>(lh).may_send() {
            if !began {
                client
                    .begin::<CallerIpError>(Some(&[1]), Some(&[2]), Some(7))
                    .unwrap();
                began = true;
            }
            match client
                .poll_next(&mut CallerTcpStream::new(left.sockets.get_mut(lh)), ctx)
                .unwrap()
                .event
            {
                Some(BorrowedMmsEvent::Associated { .. }) => {
                    associated = true;
                    client
                        .queue_read::<CallerIpError>(
                            1,
                            29000,
                            BorrowedReadRequest {
                                specification_with_result: true,
                                variables: BorrowedVariableAccess::ListOfVariables(
                                    BorrowedVariables::from_names(names),
                                ),
                            },
                            VariableAccessLimits::default(),
                        )
                        .unwrap();
                }
                Some(BorrowedMmsEvent::Data(_)) => {
                    assert_eq!(client.received_payload().unwrap(), expected);
                    client
                        .accept_received_read_response::<CallerIpError>(
                            now,
                            Some(names.len()),
                            VariableAccessLimits::default(),
                        )
                        .unwrap();
                    complete = true;
                }
                _ => {}
            }
        }
        if right.sockets.get::<tcp::Socket>(rh).may_send() {
            match server
                .poll_next(&mut CallerTcpStream::new(right.sockets.get_mut(rh)), ctx)
                .unwrap()
                .event
            {
                Some(BorrowedMmsEvent::AssociationRequested { .. }) => server
                    .respond::<CallerIpError>(
                        Some(&[3, 4]),
                        Some(&[2]),
                        BorrowedContextResults::from_slice(&results()),
                        &response(AssociateResult::Accepted),
                    )
                    .unwrap(),
                Some(BorrowedMmsEvent::Data(_)) => server
                    .dispatch_received_pdu::<CallerIpError, _>(&mut reply, handler)
                    .unwrap(),
                _ => {}
            }
        }
        if complete {
            break;
        }
    }
    assert!(began && associated && dropped && complete);
}

/// Drive the actual device dispatcher with serialized requests and retained unsolicited reports.
pub fn exercise_device(
    requests: &[openiec61850_mms::runner::BorrowedMmsRequest<'_>],
    minimum_reports: usize,
    mut dispatch: impl FnMut(&mut BorrowedMmsRunner<'static, '_>, bool, u64, &mut [u8]) -> bool,
    mut verify: impl FnMut(usize, &[u8]),
    mut report: impl FnMut(&[u8]),
) {
    let (mut lr, mut lt, mut rr, mut rt) = ([0; 1514], [0; 1514], [0; 1514], [0; 1514]);
    let (mut ls, mut rs) = ([SocketStorage::EMPTY], [SocketStorage::EMPTY]);
    let mut left = Network::new(1, &mut lr, &mut lt, &mut ls);
    let mut right = Network::new(2, &mut rr, &mut rt, &mut rs);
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
    ss.listen(102).unwrap();
    cs.connect(
        left.interface.context(),
        (Ipv4Address::new(192, 0, 2, 2), 102),
        49152,
    )
    .unwrap();
    let lh = left.sockets.add(cs);
    let rh = right.sockets.add(ss);
    let (mut lc, mut rc, mut lu, mut ru) = (
        Storage::new(),
        Storage::new(),
        UpperStorage::<1536>::new(),
        UpperStorage::<1536>::new(),
    );
    let mut client = client_with_tsdu_limit(&mut lc, &mut lu, true, 30000, 1536);
    let mut server = server_with_session(
        &mut rc,
        &mut ru,
        1536,
        policy(),
        SessionRunnerConfig {
            maximum_ssdu_len: 1536,
            maximum_segment_payload: 1536,
            ..session_config(true)
        },
    );

    let clock = TestClock(core::cell::Cell::new(0));
    let cancel = NeverCancel;
    let mut reply = [0; 1024];
    let (mut began, mut associated, mut dropped) = (false, false, false);
    let (mut next, mut pending, mut reports) = (0, false, 0);
    for now in 1..30000 {
        clock.0.set(now);
        let ctx = OperationContext::new(30000, &clock, &cancel);
        left.poll(now);
        if associated
            && !dropped
            && left
                .device
                .pending_transmit()
                .is_some_and(|p| p.get(12..14) == Some(&[8, 0]))
        {
            left.device.acknowledge_transmit();
            dropped = true;
        }
        transfer(&mut left, &mut right);
        right.poll(now);
        transfer(&mut right, &mut left);
        if left.sockets.get::<tcp::Socket>(lh).may_send() {
            if !began {
                client
                    .begin::<CallerIpError>(Some(&[1]), Some(&[2]), Some(7))
                    .unwrap();
                began = true;
            }
            match client
                .poll_next(&mut CallerTcpStream::new(left.sockets.get_mut(lh)), ctx)
                .unwrap()
                .event
            {
                Some(BorrowedMmsEvent::Associated { .. }) => {
                    associated = true;
                }
                Some(BorrowedMmsEvent::Data(_)) => {
                    let payload = client.received_payload().unwrap();
                    if payload.first() == Some(&0xa3) {
                        report(payload);
                        reports += 1;
                        client
                            .accept_received_information_report::<CallerIpError>(Default::default())
                            .unwrap();
                    } else {
                        assert!(pending && next < requests.len());
                        verify(next, payload);
                        client
                            .accept_received_confirmed_response::<CallerIpError>(now)
                            .unwrap();
                        pending = false;
                        next += 1;
                    }
                }
                _ => (),
            }
            if associated && !pending && next < requests.len() {
                let id = u32::try_from(next + 1).unwrap();
                match requests[next] {
                    openiec61850_mms::runner::BorrowedMmsRequest::GetNamedVariableListAttributes(name) => client
                        .queue_get_named_variable_list_attributes::<CallerIpError>(id, 29000, name, Default::default()).unwrap(),
                    openiec61850_mms::runner::BorrowedMmsRequest::GetNameList(query) => client
                        .queue_get_name_list::<CallerIpError>(id, 29000, query).unwrap(),
                    openiec61850_mms::runner::BorrowedMmsRequest::Read(r) => client
                        .queue_read::<CallerIpError>(id, 29000, r, Default::default())
                        .unwrap(),
                    openiec61850_mms::runner::BorrowedMmsRequest::Write(w) => client
                        .queue_write::<CallerIpError>(id, 29000, w, Default::default())
                        .unwrap(),
                    openiec61850_mms::runner::BorrowedMmsRequest::ReadJournal { query, limits } => {
                        client
                            .queue_read_journal::<CallerIpError>(id, 29000, query, limits)
                            .unwrap()
                    }
                    _ => panic!("device test request profile"),
                }
                pending = true;
            }
        }
        if right.sockets.get::<tcp::Socket>(rh).may_send() {
            let data = match server
                .poll_next(&mut CallerTcpStream::new(right.sockets.get_mut(rh)), ctx)
                .unwrap()
                .event
            {
                Some(BorrowedMmsEvent::AssociationRequested { .. }) => {
                    server
                        .respond::<CallerIpError>(
                            Some(&[3, 4]),
                            Some(&[2]),
                            BorrowedContextResults::from_slice(&results()),
                            &response(AssociateResult::Accepted),
                        )
                        .unwrap();
                    false
                }
                Some(BorrowedMmsEvent::Data(_)) => true,
                _ => false,
            };
            assert!(dispatch(&mut server, data, now, &mut reply));
        }
        if next == requests.len() && reports >= minimum_reports {
            break;
        }
    }
    assert!(began && associated && dropped);
    assert_eq!(next, requests.len());
    assert!(reports >= minimum_reports);
}
