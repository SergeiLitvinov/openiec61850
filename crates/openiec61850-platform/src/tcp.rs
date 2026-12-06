//! Safe standard-library TCP adapters for the byte-stream contracts.

mod connect;
pub use connect::StdTcpConnect;

use crate::{
    AcceptStatus, ByteListener, ByteStream, OperationContext, OperationStop, PeerMetadata,
    ReceiveStatus, TransmitStatus,
};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

/// Stable classification for standard TCP adapter failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpErrorKind {
    /// An input or adapter configuration was invalid.
    InvalidInput,
    /// The operation was interrupted and may be retried.
    Interrupted,
    /// The remote endpoint refused the connection.
    ConnectionRefused,
    /// An established connection was reset or aborted.
    ConnectionLost,
    /// A bounded connect attempt timed out.
    TimedOut,
    /// Cooperative cancellation was observed.
    Cancelled,
    /// The operating system exhausted a resource.
    ResourceExhausted,
    /// Another operating-system I/O failure occurred.
    Other,
}

/// Standard TCP adapter error with a stable public classification.
pub struct TcpError {
    kind: TcpErrorKind,
    source: io::Error,
}
impl fmt::Debug for TcpError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpError")
            .field("kind", &self.kind)
            .field("source", &"[REDACTED]")
            .finish()
    }
}

impl TcpError {
    fn from_io(source: io::Error) -> Self {
        let kind = match source.kind() {
            io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => TcpErrorKind::InvalidInput,
            io::ErrorKind::Interrupted => TcpErrorKind::Interrupted,
            io::ErrorKind::ConnectionRefused => TcpErrorKind::ConnectionRefused,
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof => TcpErrorKind::ConnectionLost,
            io::ErrorKind::TimedOut => TcpErrorKind::TimedOut,
            io::ErrorKind::OutOfMemory => TcpErrorKind::ResourceExhausted,
            _ => TcpErrorKind::Other,
        };
        Self { kind, source }
    }

    fn from_stop(stop: OperationStop) -> Self {
        match stop {
            OperationStop::Cancelled => Self {
                kind: TcpErrorKind::Cancelled,
                source: io::Error::new(io::ErrorKind::Interrupted, "TCP connect cancelled"),
            },
            OperationStop::DeadlineElapsed => Self {
                kind: TcpErrorKind::TimedOut,
                source: io::Error::new(io::ErrorKind::TimedOut, "TCP connect deadline elapsed"),
            },
        }
    }

    /// Returns the stable failure classification.
    #[must_use]
    pub const fn kind(&self) -> TcpErrorKind {
        self.kind
    }
}

impl Display for TcpError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "TCP adapter {:?}", self.kind)
    }
}

impl Error for TcpError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

/// Connected standard TCP stream switched to non-blocking mode.
#[derive(Debug)]
pub struct StdTcpStream {
    inner: TcpStream,
    metadata: PeerMetadata,
    write_shutdown: bool,
}

impl StdTcpStream {
    /// Requests a TCP send buffer in bytes for this connection and returns the
    /// OS-reported size, which may be rounded, doubled or limited by the kernel.
    ///
    /// # Errors
    ///
    /// Rejects zero or sizes outside the signed socket option range. Returns
    /// OS errors from setting or querying the option. A query failure does
    /// not undo a successful change.
    pub fn set_send_buffer_size(&self, bytes: usize) -> Result<usize, TcpError> {
        if bytes == 0 || i32::try_from(bytes).is_err() {
            return Err(TcpError::from_io(std::io::ErrorKind::InvalidInput.into()));
        }
        let socket = socket2::SockRef::from(&self.inner);
        socket
            .set_send_buffer_size(bytes)
            .map_err(TcpError::from_io)?;
        socket.send_buffer_size().map_err(TcpError::from_io)
    }

    /// Connects within an injected absolute deadline and observes cooperative cancellation before
    /// and after the portable bounded-blocking system call.
    ///
    /// # Errors
    ///
    /// Returns cancellation, deadline, connect, address, or non-blocking setup failures.
    pub fn connect(remote: SocketAddr, context: OperationContext<'_>) -> Result<Self, TcpError> {
        let timeout = Duration::from_millis(context.remaining_ms().map_err(TcpError::from_stop)?);
        let stream = TcpStream::connect_timeout(&remote, timeout).map_err(TcpError::from_io)?;
        context.checkpoint().map_err(TcpError::from_stop)?;
        Self::from_connected(stream)
    }

    /// Performs a bounded standard-library connect, then switches the stream to non-blocking mode.
    ///
    /// This bootstrap operation may block for at most `timeout`; all [`ByteStream`] operations are
    /// non-blocking. Applications requiring event-loop-native connect should inject another
    /// adapter implementing the same stream contract.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for a zero timeout or an operating-system connect/setup error.
    pub fn connect_bounded(remote: SocketAddr, timeout: Duration) -> Result<Self, TcpError> {
        if timeout.is_zero() {
            return Err(TcpError::from_io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP connect timeout must be non-zero",
            )));
        }
        let stream = TcpStream::connect_timeout(&remote, timeout).map_err(TcpError::from_io)?;
        Self::from_connected(stream)
    }

    /// Wraps a connected stream and switches it to non-blocking mode.
    ///
    /// # Errors
    ///
    /// Returns an operating-system address or non-blocking setup error.
    pub fn from_connected(inner: TcpStream) -> Result<Self, TcpError> {
        let metadata = PeerMetadata {
            local_address: Some(inner.local_addr().map_err(TcpError::from_io)?),
            remote_address: Some(inner.peer_addr().map_err(TcpError::from_io)?),
        };
        inner.set_nonblocking(true).map_err(TcpError::from_io)?;
        Ok(Self {
            inner,
            metadata,
            write_shutdown: false,
        })
    }
}

impl ByteStream for StdTcpStream {
    type Error = TcpError;

    fn peer_metadata(&self) -> PeerMetadata {
        self.metadata
    }

    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        if output.is_empty() {
            return Err(TcpError::from_io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP receive buffer must be non-empty",
            )));
        }
        match self.inner.read(output) {
            Ok(0) => Ok(ReceiveStatus::EndOfStream),
            Ok(length) => Ok(ReceiveStatus::Data(length)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Ok(ReceiveStatus::WouldBlock)
            }
            Err(error) => Err(TcpError::from_io(error)),
        }
    }

    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        if input.is_empty() {
            return Ok(TransmitStatus::Data(0));
        }
        match self.inner.write(input) {
            Ok(0) => Err(TcpError::from_io(io::Error::new(
                io::ErrorKind::WriteZero,
                "TCP stream accepted no bytes",
            ))),
            Ok(length) => Ok(TransmitStatus::Data(length)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Ok(TransmitStatus::WouldBlock)
            }
            Err(error) => Err(TcpError::from_io(error)),
        }
    }

    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        if !self.write_shutdown {
            self.inner
                .shutdown(Shutdown::Write)
                .map_err(TcpError::from_io)?;
            self.write_shutdown = true;
        }
        Ok(())
    }
}

/// Standard TCP listener switched to non-blocking mode.
#[derive(Debug)]
pub struct StdTcpListener {
    inner: TcpListener,
    local_address: SocketAddr,
}

impl StdTcpListener {
    /// Binds a listener and switches it to non-blocking mode.
    ///
    /// # Errors
    ///
    /// Returns an operating-system bind, address, or setup error.
    pub fn bind(local: SocketAddr) -> Result<Self, TcpError> {
        let inner = TcpListener::bind(local).map_err(TcpError::from_io)?;
        let local_address = inner.local_addr().map_err(TcpError::from_io)?;
        inner.set_nonblocking(true).map_err(TcpError::from_io)?;
        Ok(Self {
            inner,
            local_address,
        })
    }
}

impl ByteListener for StdTcpListener {
    type Stream = StdTcpStream;
    type Error = TcpError;

    fn local_address(&self) -> Option<SocketAddr> {
        Some(self.local_address)
    }

    fn accept(&self) -> Result<AcceptStatus<Self::Stream>, Self::Error> {
        match self.inner.accept() {
            Ok((stream, _)) => StdTcpStream::from_connected(stream).map(AcceptStatus::Accepted),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(AcceptStatus::WouldBlock),
            Err(error) => Err(TcpError::from_io(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CancellationToken, MonotonicClock, NeverCancel, SystemMonotonicClock};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    #[test]
    fn diagnostics_preserve_kind_and_typed_source_without_formatting_it() {
        let failure = TcpError::from_io(io::Error::other("private-driver-topology-marker"));
        assert_eq!(failure.kind(), TcpErrorKind::Other);
        for rendered in [
            format!("{failure}"),
            format!("{failure:?}"),
            format!("{failure:#?}"),
        ] {
            assert!(!rendered.contains("private-driver-topology-marker"));
            assert!(rendered.contains("Other"));
        }
        assert!(
            failure
                .source()
                .unwrap()
                .to_string()
                .contains("private-driver-topology-marker")
        );
    }

    fn assert_before(deadline: Instant) {
        assert!(Instant::now() < deadline, "loopback operation timed out");
    }

    #[test]
    fn loopback_adapter_handles_partial_nonblocking_io_and_orderly_close() {
        let listener = StdTcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("bind loopback");
        assert!(matches!(listener.accept(), Ok(AcceptStatus::WouldBlock)));
        let address = listener.local_address().expect("local address");
        let clock = SystemMonotonicClock::new();
        let context = OperationContext::new(clock.now_ms() + 1_000, &clock, &NeverCancel);
        let mut client = StdTcpStream::connect(address, context).expect("connect loopback");
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut server = loop {
            if let AcceptStatus::Accepted(stream) = listener.accept().expect("accept") {
                break stream;
            }
            assert_before(deadline);
            std::thread::yield_now();
        };

        assert_eq!(client.peer_metadata().remote_address, Some(address));
        assert_eq!(
            client.receive(&mut []).expect_err("empty receive").kind(),
            TcpErrorKind::InvalidInput
        );
        let payload = b"mms";
        let mut sent = 0;
        while sent < payload.len() {
            match client.transmit(&payload[sent..]).expect("transmit") {
                TransmitStatus::Data(length) => sent += length,
                TransmitStatus::WouldBlock => std::thread::yield_now(),
            }
            assert_before(deadline);
        }
        let mut received = [0; 3];
        loop {
            match server.receive(&mut received).expect("receive") {
                ReceiveStatus::Data(length) => {
                    assert_eq!(length, payload.len());
                    break;
                }
                ReceiveStatus::WouldBlock => std::thread::yield_now(),
                ReceiveStatus::EndOfStream => panic!("unexpected end of stream"),
            }
            assert_before(deadline);
        }
        assert_eq!(&received, payload);

        client.shutdown_write().expect("shutdown");
        client.shutdown_write().expect("idempotent shutdown");
        loop {
            match server.receive(&mut received).expect("receive close") {
                ReceiveStatus::EndOfStream => break,
                ReceiveStatus::WouldBlock => std::thread::yield_now(),
                ReceiveStatus::Data(_) => panic!("unexpected bytes after payload"),
            }
            assert_before(deadline);
        }
    }

    #[test]
    fn rejects_ambiguous_empty_receive_and_zero_connect_timeout() {
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
        assert_eq!(
            StdTcpStream::connect_bounded(address, Duration::ZERO)
                .expect_err("zero timeout")
                .kind(),
            TcpErrorKind::InvalidInput
        );
        let clock = SystemMonotonicClock::new();
        let token = CancellationToken::default();
        token.cancel();
        assert_eq!(
            StdTcpStream::connect(address, OperationContext::new(u64::MAX, &clock, &token))
                .expect_err("cancelled connect")
                .kind(),
            TcpErrorKind::Cancelled
        );
    }
}
