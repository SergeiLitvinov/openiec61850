//! Fragmented in-memory callback stream and original MMS responder, without worker threads.
use super::*;
use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_mms::{BitString, runner::MmsRunner, server::ServerPolicy};
use openiec61850_platform::{ByteStream, PeerMetadata, ReceiveStatus, TransmitStatus};
use openiec61850_presentation::{ContextResult, ContextResultKind};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

#[derive(Default)]
struct Lane {
    data: VecDeque<u8>,
    eof: bool,
}
pub(in crate::application) struct Pipe {
    input: Rc<RefCell<Lane>>,
    output: Rc<RefCell<Lane>>,
    writes: Rc<Cell<usize>>,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.output.borrow_mut().eof = true;
    }
}
impl ByteStream for Pipe {
    type Error = io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, out: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        let mut input = self.input.borrow_mut();
        let count = out.len().min(3).min(input.data.len());
        for value in &mut out[..count] {
            *value = input.data.pop_front().unwrap();
        }
        Ok(if count != 0 {
            ReceiveStatus::Data(count)
        } else if input.eof {
            ReceiveStatus::EndOfStream
        } else {
            ReceiveStatus::WouldBlock
        })
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let count = input.len().min(5);
        self.output.borrow_mut().data.extend(&input[..count]);
        self.writes.set(self.writes.get() + 1);
        Ok(TransmitStatus::Data(count))
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.output.borrow_mut().eof = true;
        Ok(())
    }
}
unsafe extern "C" fn read(ctx: *mut c_void, out: *mut u8, len: usize) -> isize {
    let pipe = unsafe { &mut *ctx.cast::<Pipe>() };
    match pipe
        .receive(unsafe { std::slice::from_raw_parts_mut(out, len) })
        .unwrap()
    {
        ReceiveStatus::Data(n) => isize::try_from(n).unwrap(),
        ReceiveStatus::EndOfStream => 0,
        ReceiveStatus::WouldBlock => -1,
    }
}
unsafe extern "C" fn write(ctx: *mut c_void, input: *const u8, len: usize) -> isize {
    let pipe = unsafe { &mut *ctx.cast::<Pipe>() };
    match pipe
        .transmit(unsafe { std::slice::from_raw_parts(input, len) })
        .unwrap()
    {
        TransmitStatus::Data(n) => isize::try_from(n).unwrap(),
        TransmitStatus::WouldBlock => -1,
    }
}
unsafe extern "C" fn shutdown(_: *mut c_void) -> i32 {
    0
}
unsafe extern "C" fn destroy(ctx: *mut c_void) {
    unsafe {
        drop(Box::from_raw(ctx.cast::<Pipe>()));
    }
}
unsafe extern "C" fn now(ctx: *mut c_void) -> u64 {
    unsafe { &*ctx.cast::<Cell<u64>>() }.get()
}
pub(super) fn clock(value: &Cell<u64>) -> OpenIec61850Clock {
    OpenIec61850Clock {
        context: std::ptr::from_ref(value).cast_mut().cast(),
        now_ms: Some(now),
    }
}
fn responder() -> MmsRunner {
    let bits = BitString {
        unused_bits: 0,
        bytes: &[0x80],
    };
    openiec61850_mms::stack::MmsStackConfig::default()
        .responder::<io::Error>(
            1,
            ServerPolicy {
                max_confirmed_pdu_size: 1024,
                local_detail_called: None,
                max_outstanding_calling: 1,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: bits,
                services_supported: bits,
            },
        )
        .unwrap()
}
fn associate(peer: &mut MmsConnection<Pipe>) {
    let app = ObjectIdentifier::new(vec![1, 0, 9506, 2, 3]).unwrap();
    let results = [1, 3].map(|_| ContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(ObjectIdentifier::new(vec![2, 1, 1]).unwrap()),
        provider_reason: None,
    });
    peer.respond_association(
        None,
        None,
        &results,
        AssociateResponse {
            application_context: &app,
            result: AssociateResult::Accepted,
            diagnostic: AssociateDiagnostic::User(0),
            responding: None,
            authentication: None,
            application_context_names: &[],
            implementation_information: None,
            user_information: &[],
        },
    )
    .unwrap();
}
pub(in crate::application) struct Client {
    pub ptr: *mut OpenIec61850IedClient,
    pub peer: Option<MmsConnection<Pipe>>,
    pub writes: Rc<Cell<usize>>,
}
impl Drop for Client {
    fn drop(&mut self) {
        unsafe {
            openiec61850_ied_client_destroy(self.ptr);
        }
    }
}
impl Client {
    pub fn new(clock_source: &Cell<u64>) -> Self {
        let a = Rc::new(RefCell::new(Lane::default()));
        let b = Rc::new(RefCell::new(Lane::default()));
        let writes = Rc::new(Cell::new(0));
        let pipe = Pipe {
            input: a.clone(),
            output: b.clone(),
            writes: writes.clone(),
        };
        let peer = Pipe {
            input: b,
            output: a,
            writes: Rc::new(Cell::new(0)),
        };
        let mut client = Self {
            ptr: std::ptr::null_mut(),
            peer: Some(MmsConnection::new(peer, responder())),
            writes,
        };
        let transport = OpenIec61850Transport {
            context: Box::into_raw(Box::new(pipe)).cast(),
            receive: Some(read),
            transmit: Some(write),
            shutdown: Some(shutdown),
            destroy: Some(destroy),
        };
        assert_eq!(
            unsafe {
                openiec61850_ied_client_start_transport(
                    transport,
                    clock(clock_source),
                    100,
                    std::ptr::null(),
                    &raw mut client.ptr,
                )
            },
            0
        );
        for _ in 0..10000 {
            let event = client.poll();
            if event.kind == 2 {
                assert_eq!((event.operation, event.status), (1, 0));
                return client;
            }
            if matches!(
                client.peer.as_mut().unwrap().pump(context(), 1).unwrap(),
                MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. })
            ) {
                associate(client.peer.as_mut().unwrap());
            }
        }
        panic!("C association");
    }
    pub fn poll(&mut self) -> OpenIec61850ClientEvent {
        let mut event = OpenIec61850ClientEvent::default();
        assert_eq!(
            unsafe { openiec61850_ied_client_poll_event(self.ptr, &raw mut event) },
            0
        );
        event
    }
    pub fn pump(&mut self) -> Option<Vec<u8>> {
        match self.peer.as_mut().unwrap().pump(context(), 1).unwrap() {
            MmsPumpStatus::Event(MmsEvent::Data(bytes)) => Some(bytes),
            _ => None,
        }
    }
    pub fn info(&self) -> OpenIec61850LogRecovery {
        let mut info = OpenIec61850LogRecovery::default();
        assert_eq!(
            unsafe { openiec61850_ied_client_log_recovery(self.ptr, &raw mut info) },
            0
        );
        info
    }
    pub fn cursor(&self, kind: u32) -> OpenIec61850LogCursor {
        let mut out = OpenIec61850LogCursor {
            time: span(&[]),
            entry_id: span(&[]),
        };
        assert_eq!(
            unsafe { openiec61850_ied_client_log_cursor(self.ptr, kind, 1024, &raw mut out) },
            0
        );
        out
    }
    pub fn source(&self, mode: u32, kind: u32, position: u64, retained: u64) {
        let input = metadata(self.cursor(kind), position, retained);
        assert_eq!(
            unsafe { openiec61850_ied_client_log_history(self.ptr, mode, input) },
            0
        );
    }
}
pub(super) fn respond(
    client: &mut Client,
    request: &[u8],
    ids: &[u8],
    more: bool,
    after: Option<u8>,
) {
    let (id, query) = openiec61850_mms::journal::decode_read_journal_request(
        request,
        openiec61850_mms::journal::JournalLimits::default(),
    )
    .unwrap();
    assert_eq!(query.after.map(|c| c.entry_id[0]), after);
    let entries: Vec<_> = ids
        .iter()
        .map(|id| openiec61850_mms::journal::JournalDataEntry {
            entry_id: vec![*id],
            time: vec![0, 0, 0, 7, 0, 1],
            variables: vec![(b"v".to_vec(), vec![0x83, 1, 1])],
        })
        .collect();
    let mut encoded = Vec::new();
    openiec61850_mms::journal::encode_read_journal_response(
        id,
        &entries,
        more,
        openiec61850_mms::journal::JournalLimits::default(),
        &mut encoded,
    )
    .unwrap();
    client
        .peer
        .as_mut()
        .unwrap()
        .runner_mut()
        .queue_data::<io::Error>(&encoded)
        .unwrap();
}
