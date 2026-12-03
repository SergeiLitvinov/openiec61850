//! Original test transport injects a report only after independent native schema admission.
use super::super::{Duration, IedClient, IedClientConfig, OperationContext, SocketAddr};
use openiec61850_mms::{
    client::MmsClientEvent,
    data::Data,
    variable_access::{
        AccessResult, ObjectName, VariableAccess,
        information_report::{
            InformationReport, InformationReportLimits, encode_information_report,
        },
    },
};
use openiec61850_platform::{ByteStream, PeerMetadata, ReceiveStatus, TransmitStatus};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
#[derive(Default)]
pub(super) struct Control {
    pub incoming: Mutex<VecDeque<u8>>,
    pub reads: AtomicUsize,
}
pub(super) struct Tap {
    socket: TcpStream,
    control: Arc<Control>,
}
impl ByteStream for Tap {
    type Error = io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: self.socket.local_addr().ok(),
            remote_address: self.socket.peer_addr().ok(),
        }
    }
    fn receive(&mut self, buffer: &mut [u8]) -> io::Result<ReceiveStatus> {
        self.control.reads.fetch_add(1, Ordering::SeqCst);
        let mut injected = self.control.incoming.lock().unwrap();
        if !injected.is_empty() {
            let n = buffer.len().min(injected.len());
            for value in &mut buffer[..n] {
                *value = injected.pop_front().unwrap();
            }
            return Ok(ReceiveStatus::Data(n));
        }
        drop(injected);
        match self.socket.read(buffer) {
            Ok(0) => Ok(ReceiveStatus::EndOfStream),
            Ok(n) => Ok(ReceiveStatus::Data(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(ReceiveStatus::WouldBlock),
            Err(e) => Err(e),
        }
    }
    fn transmit(&mut self, bytes: &[u8]) -> io::Result<TransmitStatus> {
        match self.socket.write(bytes) {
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
) -> (IedClient<Tap>, Arc<Control>) {
    let socket = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let control = Arc::new(Control::default());
    let mut client = IedClient::from_stream(
        Tap {
            socket,
            control: control.clone(),
        },
        IedClientConfig::default(),
        ctx,
    )
    .unwrap();
    loop {
        match client.poll(ctx, ctx.now_ms()).unwrap() {
            MmsClientEvent::Associated => break,
            MmsClientEvent::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
            MmsClientEvent::Progress => {}
            event => panic!("{event:?}"),
        }
    }
    client
        .mms_mut()
        .enable_information_reports(InformationReportLimits::default())
        .unwrap();
    (client, control)
}
pub(super) fn report() -> (Vec<u8>, Vec<u8>) {
    let mut pdu = Vec::new();
    encode_information_report(
        &InformationReport {
            variables: VariableAccess::VariableListName(ObjectName::VmdSpecific(b"group-events")),
            results: vec![AccessResult::Success(Data::Boolean(true))],
        },
        InformationReportLimits::default(),
        &mut pdu,
    )
    .unwrap();
    let mut presentation = Vec::new();
    openiec61850_presentation::encode_presentation_data(
        openiec61850_presentation::PresentationData {
            context_identifier: 3,
            single_asn1_type: &pdu,
        },
        &mut presentation,
    )
    .unwrap();
    // Explicit MMS GiveTokens profile, followed by the public DATA TRANSFER encoder.
    let mut session = vec![1, 0];
    openiec61850_osi::encode_session_data(None, &presentation, &mut session).unwrap();
    let mut packet = Vec::new();
    openiec61850_osi::encode_data_packet(true, &session, &mut packet).unwrap();
    (packet, pdu)
}
