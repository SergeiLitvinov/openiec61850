//! Allocation-free smoltcp integration; fixed socket storage remains application-owned.
//!
//! IPv4/ARP/TCP/UDP are provided by smoltcp 0.12 (0BSD, MSRV 1.80). This adapter
//! bridges its token-based device to retained caller frame buffers and the existing
//! MMS `ByteStream`. No OS, allocator, driver, implicit connection or clock is installed.
//! Verification: local integration, not physical-device or complete TCP acceptance.
use crate::{
    ByteStream, DatagramPort, DatagramReceive, DatagramTransmit, EthernetPort, PeerMetadata,
    ReceiveStatus, ShutdownStatus, TransmitStatus,
};
use core::{fmt, net::SocketAddr};
mod listener;
pub use listener::{CallerTcpListener, CallerTcpListenerStream};
pub use smoltcp;
use smoltcp::{
    iface::{Interface, PollIngressSingleResult, PollResult, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::Instant,
};

/// Local adapter refusal; no hidden retry or truncation is performed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerIpError {
    /// Both frame buffers must fit at least an Ethernet header and minimum IPv4 MTU.
    FrameCapacity,
    /// The previous input has not yet been consumed by IP polling.
    ReceivePending,
    /// Input exceeds the configured frame capacity; no bytes were copied.
    FrameTooLong,
    /// The injected clock moved backwards.
    ClockRegression,
    /// Milliseconds cannot be represented by the underlying signed clock.
    ClockRange,
    /// The socket is closed or refuses this operation in its current state.
    SocketState,
    /// A datagram exceeds the original socket's total payload capacity.
    DatagramCapacity,
}
impl fmt::Display for CallerIpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FrameCapacity => "insufficient Ethernet/IP frame capacity",
            Self::ReceivePending => "previous IP input is still pending",
            Self::FrameTooLong => "Ethernet input exceeds frame capacity",
            Self::ClockRegression => "IP clock regressed",
            Self::ClockRange => "IP clock exceeds signed microseconds",
            Self::SocketState => "TCP socket refuses the operation",
            Self::DatagramCapacity => "UDP datagram exceeds socket payload capacity",
        })
    }
}

/// One fixed ingress source and transmit destination on a caller-buffer UDP socket.
/// Nonmatching senders are discarded one per receive attempt, without exposing bytes.
/// This is source filtering. Multicast destinations never serve as ingress identities.
pub struct CallerUdpPeer<'a, 'buffer> {
    socket: &'a mut smoltcp::socket::udp::Socket<'buffer>,
    peer: smoltcp::wire::IpEndpoint,
    destination: smoltcp::wire::IpEndpoint,
    maximum_payload: usize,
}
impl<'a, 'buffer> CallerUdpPeer<'a, 'buffer> {
    /// Borrow a bound socket and a fixed numeric peer. No packet is admitted here.
    /// # Errors
    /// Unbound socket, unspecified/multicast destination, zero port or invalid payload cap.
    /// The caller must keep this cap within the configured path MTU (fragmentation is disabled).
    pub fn new(
        socket: &'a mut smoltcp::socket::udp::Socket<'buffer>,
        peer: smoltcp::wire::IpEndpoint,
        maximum_payload: usize,
    ) -> Result<Self, CallerIpError> {
        if !socket.is_open()
            || peer.port == 0
            || peer.addr.is_unspecified()
            || peer.addr.is_multicast()
        {
            return Err(CallerIpError::SocketState);
        }
        if maximum_payload == 0 || maximum_payload > socket.payload_send_capacity() {
            return Err(CallerIpError::DatagramCapacity);
        }
        Ok(Self {
            socket,
            peer,
            destination: peer,
            maximum_payload,
        })
    }

    /// Borrow a bound socket with one admitted unicast source and a multicast
    /// transmit destination. Group membership and link-level filtering belong to
    /// the application and interface. No join or packet I/O is performed here.
    ///
    /// # Errors
    /// Invalid source/socket/capacity as in [Self::new], or a non-multicast/zero-port destination.
    pub fn with_multicast_destination(
        socket: &'a mut smoltcp::socket::udp::Socket<'buffer>,
        source: smoltcp::wire::IpEndpoint,
        group: smoltcp::wire::IpEndpoint,
        maximum_payload: usize,
    ) -> Result<Self, CallerIpError> {
        if !group.addr.is_multicast() || group.port == 0 {
            return Err(CallerIpError::SocketState);
        }
        let mut port = Self::new(socket, source, maximum_payload)?;
        port.destination = group;
        Ok(port)
    }
}
impl DatagramPort for CallerUdpPeer<'_, '_> {
    type Error = CallerIpError;
    fn transmit(&mut self, bytes: &[u8]) -> Result<DatagramTransmit, Self::Error> {
        use smoltcp::socket::udp::SendError;
        if bytes.len() > self.maximum_payload {
            return Err(CallerIpError::DatagramCapacity);
        }
        match self.socket.send_slice(bytes, self.destination) {
            Ok(()) => Ok(DatagramTransmit::Sent),
            Err(SendError::BufferFull) => Ok(DatagramTransmit::WouldBlock),
            Err(SendError::Unaddressable) => Err(CallerIpError::SocketState),
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
        if output.is_empty() {
            return Err(CallerIpError::DatagramCapacity);
        }
        match self.socket.recv() {
            Ok((_, metadata)) if metadata.endpoint != self.peer => Ok(DatagramReceive::WouldBlock),
            Ok((bytes, _)) => {
                let length = bytes.len().min(output.len());
                output[..length].copy_from_slice(&bytes[..length]);
                Ok(DatagramReceive::Data {
                    length,
                    truncated: bytes.len() > length,
                })
            }
            Err(_) => Ok(DatagramReceive::WouldBlock),
        }
    }
}
impl core::error::Error for CallerIpError {}

/// One retained RX frame and one retained TX frame, with independent caller storage.
/// Demultiplex raw GOOSE/SV and IP before `offer_frame`; all protocols can share one driver.
/// Never retire TX until hardware/driver admission succeeds. Driver errors preserve it.
pub struct CallerIpDevice<'a> {
    rx: &'a mut [u8],
    tx: &'a mut [u8],
    rx_len: usize,
    tx_len: usize,
    capacity: usize,
}
impl<'a> CallerIpDevice<'a> {
    /// Borrow explicit frame buffers. Capacity includes the Ethernet header, excludes FCS.
    /// # Errors
    /// A frame capacity below 82 bytes or above 65535 bytes.
    pub fn new(rx: &'a mut [u8], tx: &'a mut [u8]) -> Result<Self, CallerIpError> {
        let capacity = rx.len().min(tx.len());
        if !(82..=65535).contains(&capacity) {
            return Err(CallerIpError::FrameCapacity);
        }
        Ok(Self {
            rx,
            tx,
            rx_len: 0,
            tx_len: 0,
            capacity,
        })
    }
    /// Copy one complete input for a later bounded poll; errors preserve pending input.
    /// # Errors
    /// Pending RX, oversized or empty input. Ethernet/IP validity is checked by smoltcp.
    pub fn offer_frame(&mut self, frame: &[u8]) -> Result<(), CallerIpError> {
        if self.rx_len != 0 {
            return Err(CallerIpError::ReceivePending);
        }
        if frame.is_empty() || frame.len() > self.capacity {
            return Err(CallerIpError::FrameTooLong);
        }
        self.rx[..frame.len()].copy_from_slice(frame);
        self.rx_len = frame.len();
        Ok(())
    }
    /// Whether an input frame still awaits IP processing.
    pub const fn receive_pending(&self) -> bool {
        self.rx_len != 0
    }
    /// Maximum unfragmented IPv4 UDP payload for this raw Ethernet frame capacity,
    /// excluding Ethernet, base IPv4 and UDP headers. Routes may impose a smaller MTU.
    pub const fn ipv4_udp_payload_capacity(&self) -> usize {
        self.capacity - 42
    }
    /// Immutable complete frame retained until explicit driver admission.
    pub fn pending_transmit(&self) -> Option<&[u8]> {
        (self.tx_len != 0).then(|| &self.tx[..self.tx_len])
    }
    /// Retire an already admitted frame; does not perform I/O or touch pending RX.
    pub fn acknowledge_transmit(&mut self) {
        self.tx_len = 0;
    }
    /// Try one original Ethernet driver transmission. An error retains the exact frame.
    /// # Errors
    /// The driver's original error, including backpressure; retry is application-controlled.
    pub fn flush<P: EthernetPort>(&mut self, port: &mut P) -> Result<bool, P::Error> {
        if self.tx_len == 0 {
            return Ok(false);
        }
        port.transmit(&self.tx[..self.tx_len])?;
        self.tx_len = 0;
        Ok(true)
    }
}

/// Borrowed input token; construction reserves the one available reply slot.
pub struct CallerIpRx<'a> {
    bytes: &'a [u8],
}
impl RxToken for CallerIpRx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.bytes)
    }
}
/// Borrowed output token; smoltcp emits into the retained caller TX slot.
pub struct CallerIpTx<'a> {
    bytes: &'a mut [u8],
    length: &'a mut usize,
}
impl TxToken for CallerIpTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let result = f(&mut self.bytes[..len]);
        *self.length = len;
        result
    }
}
impl Device for CallerIpDevice<'_> {
    type RxToken<'a>
        = CallerIpRx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = CallerIpTx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx_len == 0 || self.tx_len != 0 {
            return None;
        }
        let len = core::mem::take(&mut self.rx_len);
        Some((
            CallerIpRx {
                bytes: &self.rx[..len],
            },
            CallerIpTx {
                bytes: self.tx,
                length: &mut self.tx_len,
            },
        ))
    }
    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        if self.tx_len != 0 {
            return None;
        }
        Some(CallerIpTx {
            bytes: self.tx,
            length: &mut self.tx_len,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = self.capacity;
        capabilities.max_burst_size = Some(1);
        capabilities
    }
}

/// Observable work from one bounded IP turn; socket state stays in original smoltcp storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerIpTurn {
    /// At most one pending frame was processed.
    pub received: bool,
    /// A socket may have changed state.
    pub socket_changed: bool,
    /// Complete output awaits driver admission.
    pub transmit_pending: bool,
}
/// Checked clock boundary around single-ingress and bounded-egress polling.
#[derive(Default)]
pub struct CallerIpPoller {
    last: Option<u64>,
}
impl CallerIpPoller {
    /// Process at most one RX frame and one retained output. No driver callback runs.
    /// `now` is a monotonic uptime in milliseconds.
    /// Application polling must also service retransmission and connection timers.
    /// # Errors
    /// Clock range/regression, before interface/device/socket mutation.
    pub fn poll(
        &mut self,
        now: u64,
        interface: &mut Interface,
        sockets: &mut SocketSet<'_>,
        device: &mut CallerIpDevice<'_>,
    ) -> Result<CallerIpTurn, CallerIpError> {
        let micros = now
            .checked_mul(1000)
            .and_then(|micros| i64::try_from(micros).ok())
            .ok_or(CallerIpError::ClockRange)?;
        if self.last.is_some_and(|last| now < last) {
            return Err(CallerIpError::ClockRegression);
        }
        let timestamp = Instant::from_micros(micros);
        let ingress = interface.poll_ingress_single(timestamp, device, sockets);
        let egress = interface.poll_egress(timestamp, device, sockets);
        self.last = Some(now);
        Ok(CallerIpTurn {
            received: ingress != PollIngressSingleResult::None,
            socket_changed: ingress == PollIngressSingleResult::SocketStateChanged
                || egress == PollResult::SocketStateChanged,
            transmit_pending: device.tx_len != 0,
        })
    }
}

/// Temporary borrow of the original TCP socket, usable by existing MMS `poll_next`.
/// Release the borrow before polling IP again; no socket/value queue is copied.
pub struct CallerTcpStream<'a, 'buffer> {
    socket: &'a mut tcp::Socket<'buffer>,
}
impl<'a, 'buffer> CallerTcpStream<'a, 'buffer> {
    /// Borrow an original caller-buffer socket. Connection/listener ownership stays external.
    pub fn new(socket: &'a mut tcp::Socket<'buffer>) -> Self {
        Self { socket }
    }
}
impl ByteStream for CallerTcpStream<'_, '_> {
    type Error = CallerIpError;
    fn peer_metadata(&self) -> PeerMetadata {
        let endpoint =
            |value: smoltcp::wire::IpEndpoint| SocketAddr::new(value.addr.into(), value.port);
        PeerMetadata {
            local_address: self.socket.local_endpoint().map(endpoint),
            remote_address: self.socket.remote_endpoint().map(endpoint),
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        if output.is_empty() {
            return Ok(ReceiveStatus::WouldBlock);
        }
        if self.socket.state() == tcp::State::Closed {
            return Err(CallerIpError::SocketState);
        }
        match self.socket.recv_slice(output) {
            Ok(0) => Ok(ReceiveStatus::WouldBlock),
            Ok(count) => Ok(ReceiveStatus::Data(count)),
            Err(tcp::RecvError::Finished) => Ok(ReceiveStatus::EndOfStream),
            Err(tcp::RecvError::InvalidState) => Err(CallerIpError::SocketState),
        }
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        match self.socket.send_slice(input) {
            Ok(0) => Ok(TransmitStatus::WouldBlock),
            Ok(count) => Ok(TransmitStatus::Data(count)),
            Err(_) => Err(CallerIpError::SocketState),
        }
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.socket.close();
        Ok(())
    }
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, Self::Error> {
        self.socket.close();
        let pending_octets = self.socket.send_queue();
        match self.socket.state() {
            tcp::State::Closed
                if pending_octets != 0 || self.socket.remote_endpoint().is_some() =>
            {
                Err(CallerIpError::SocketState)
            }
            tcp::State::FinWait2 | tcp::State::TimeWait | tcp::State::Closed
                if pending_octets == 0 =>
            {
                Ok(ShutdownStatus::Complete)
            }
            _ => Ok(ShutdownStatus::Pending { pending_octets }),
        }
    }
}
