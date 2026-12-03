//! Connected-peer, non-blocking datagram boundary.
use core::error::Error;

/// One atomic datagram send attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramTransmit {
    /// The complete datagram was sent; partial sends are adapter errors.
    Sent,
    /// Nothing was sent; retry belongs to the application.
    WouldBlock,
}
/// One datagram receive attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramReceive {
    /// One datagram copied into the supplied buffer.
    Data {
        /// Bytes copied, never exceeding the supplied capacity.
        length: usize,
        /// True if truncated or if completeness cannot be established.
        truncated: bool,
    },
    /// No packet is available.
    WouldBlock,
}
/// Non-blocking datagrams bound to one immutable ingress source and send destination.
///
/// Adapters MUST reject traffic from other addresses/ports, preserve packet boundaries,
/// report truncation, and send all bytes atomically. Neither this boundary nor UDP
/// authenticates the peer. Changing peers requires a new adapter and protocol client.
pub trait DatagramPort {
    /// Backend error.
    type Error: Error + Send + Sync + 'static;
    /// Attempts one atomic send without waiting.
    /// # Errors
    /// Returns a transport error; no successful send may be reported as WouldBlock.
    fn transmit(&mut self, bytes: &[u8]) -> Result<DatagramTransmit, Self::Error>;
    /// Receives at most one packet without waiting, discarding any truncated remainder.
    /// # Errors
    /// Returns transport errors, including OS message-too-large indications.
    fn receive(&mut self, buffer: &mut [u8]) -> Result<DatagramReceive, Self::Error>;
}

/// Standard UDP adapter connected to one caller-supplied numeric endpoint.
///
/// No DNS, background tasks, retry, or host-clock changes. A full receive buffer
/// is conservatively marked truncated: use one extra byte beyond the protocol limit.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct StdUdpPort(std::net::UdpSocket);
#[cfg(feature = "std")]
impl StdUdpPort {
    /// Binds locally, connects the fixed peer and enables non-blocking operations.
    /// # Errors
    /// Returns socket setup errors. No packets are sent during construction.
    pub fn bind(
        local: core::net::SocketAddr,
        peer: core::net::SocketAddr,
    ) -> std::io::Result<Self> {
        let socket = std::net::UdpSocket::bind(local)?;
        socket.connect(peer)?;
        socket.set_nonblocking(true)?;
        Ok(Self(socket))
    }
    /// Returns the bound local address (including an allocated ephemeral port).
    /// # Errors
    /// Returns an OS socket metadata error.
    pub fn local_addr(&self) -> std::io::Result<core::net::SocketAddr> {
        self.0.local_addr()
    }
}
#[cfg(feature = "std")]
impl DatagramPort for StdUdpPort {
    type Error = std::io::Error;
    fn transmit(&mut self, bytes: &[u8]) -> Result<DatagramTransmit, Self::Error> {
        match self.0.send(bytes) {
            Ok(length) if length == bytes.len() => Ok(DatagramTransmit::Sent),
            Ok(_) => Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "partial UDP send",
            )),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                Ok(DatagramTransmit::WouldBlock)
            }
            Err(error) => Err(error),
        }
    }
    fn receive(&mut self, buffer: &mut [u8]) -> Result<DatagramReceive, Self::Error> {
        if buffer.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "empty UDP buffer",
            ));
        }
        match self.0.recv(buffer) {
            Ok(length) => Ok(DatagramReceive::Data {
                length,
                truncated: length == buffer.len(),
            }),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                Ok(DatagramReceive::WouldBlock)
            }
            Err(error) => Err(error),
        }
    }
}
