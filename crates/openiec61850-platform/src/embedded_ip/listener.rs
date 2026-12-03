//! Fixed TCP listener slots and exclusive accepted-stream leases.
use super::{CallerIpDevice, CallerIpError, CallerIpPoller, CallerIpTurn, CallerTcpStream};
use crate::{
    AcceptStatus, ByteListener, ByteStream, PeerMetadata, ReceiveStatus, ShutdownStatus,
    TransmitStatus,
};
use core::{
    cell::{Cell, RefCell},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use smoltcp::{
    iface::{Interface, SocketHandle, SocketSet},
    socket::{Socket, tcp},
    wire::IpListenEndpoint,
};

/// One passive TCP endpoint with a fixed maximum number of simultaneous streams.
/// The socket set stays exclusively borrowed while leases exist. Alternate bounded IP
/// polling, listener acceptance and MMS turns on the same thread.
pub struct CallerTcpListener<'set, 'buf, const N: usize> {
    sockets: RefCell<&'set mut SocketSet<'buf>>,
    handles: [SocketHandle; N],
    occupied: [Cell<bool>; N],
    endpoint: IpListenEndpoint,
    next: Cell<usize>,
}

impl<'set, 'buf, const N: usize> CallerTcpListener<'set, 'buf, N> {
    /// Bind distinct closed TCP sockets from the supplied set to the same local endpoint.
    /// The application supplies their RX/TX storage and schedules polling.
    /// # Errors
    /// Empty table, zero port, repeated, missing, busy or non-TCP slot. Validation precedes binding.
    pub fn bind(
        sockets: &'set mut SocketSet<'buf>,
        handles: [SocketHandle; N],
        endpoint: IpListenEndpoint,
    ) -> Result<Self, CallerIpError> {
        if N == 0 || endpoint.port == 0 {
            return Err(CallerIpError::SocketState);
        }
        for (i, handle) in handles.iter().enumerate() {
            if handles[..i].contains(handle) || !sockets.iter().any(|(h, s)| {
                h == *handle && matches!(s, Socket::Tcp(t) if t.state() == tcp::State::Closed && t.remote_endpoint().is_none())
            }) {
                return Err(CallerIpError::SocketState);
            }
        }
        for handle in handles {
            sockets
                .get_mut::<tcp::Socket>(handle)
                .listen(endpoint)
                .map_err(|_| CallerIpError::SocketState)?;
        }
        Ok(Self {
            sockets: RefCell::new(sockets),
            handles,
            occupied: core::array::from_fn(|_| Cell::new(false)),
            endpoint,
            next: Cell::new(0),
        })
    }

    /// Advance the original IP stack while accepted streams retain their socket identities.
    /// # Errors
    /// Clock refusal from the bounded IP poller.
    pub fn poll(
        &self,
        poller: &mut CallerIpPoller,
        now: u64,
        interface: &mut Interface,
        device: &mut CallerIpDevice<'_>,
    ) -> Result<CallerIpTurn, CallerIpError> {
        let mut sockets = self.sockets.borrow_mut();
        let turn = poller.poll(now, interface, &mut sockets, device)?;
        for (handle, occupied) in self.handles.iter().zip(&self.occupied) {
            let socket = sockets.get_mut::<tcp::Socket>(*handle);
            // A closed socket can still owe its previous peer a reset. Preserve it through egress.
            if !occupied.get()
                && socket.state() == tcp::State::Closed
                && socket.remote_endpoint().is_none()
            {
                socket
                    .listen(self.endpoint)
                    .map_err(|_| CallerIpError::SocketState)?;
            }
        }
        Ok(turn)
    }
}

impl<const N: usize> Drop for CallerTcpListener<'_, '_, N> {
    fn drop(&mut self) {
        let sockets = self.sockets.get_mut();
        for handle in self.handles {
            sockets.get_mut::<tcp::Socket>(handle).abort();
        }
    }
}

impl<'a, 'set, 'buf, const N: usize> ByteListener for &'a CallerTcpListener<'set, 'buf, N> {
    type Error = CallerIpError;
    type Stream = CallerTcpListenerStream<'a, 'set, 'buf>;
    fn local_address(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(
            self.endpoint
                .addr
                .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), Into::into),
            self.endpoint.port,
        ))
    }
    fn accept(&self) -> Result<AcceptStatus<Self::Stream>, Self::Error> {
        let mut sockets = self.sockets.borrow_mut();
        let mut index = self.next.get();
        for _ in 0..N {
            let handle = self.handles[index];
            let occupied = &self.occupied[index];
            index = (index + 1) % N;
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if !occupied.get()
                && matches!(
                    socket.state(),
                    tcp::State::Established | tcp::State::CloseWait
                )
            {
                occupied.set(true);
                self.next.set(index);
                return Ok(AcceptStatus::Accepted(CallerTcpListenerStream {
                    metadata: CallerTcpStream::new(socket).peer_metadata(),
                    sockets: &self.sockets,
                    handle,
                    occupied,
                }));
            }
        }
        Ok(AcceptStatus::WouldBlock)
    }
}

/// Exclusive accepted stream. Dropping it abandons outstanding I/O; finish orderly
/// shutdown first when required. The next IP turns flush a pending reset and rearm the slot.
pub struct CallerTcpListenerStream<'a, 'set, 'buf> {
    metadata: PeerMetadata,
    sockets: &'a RefCell<&'set mut SocketSet<'buf>>,
    handle: SocketHandle,
    occupied: &'a Cell<bool>,
}
impl CallerTcpListenerStream<'_, '_, '_> {
    fn with_stream<T>(&mut self, f: impl FnOnce(&mut CallerTcpStream<'_, '_>) -> T) -> T {
        f(&mut CallerTcpStream::new(
            self.sockets.borrow_mut().get_mut(self.handle),
        ))
    }
}
impl ByteStream for CallerTcpListenerStream<'_, '_, '_> {
    type Error = CallerIpError;
    fn peer_metadata(&self) -> PeerMetadata {
        self.metadata
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        self.with_stream(|stream| stream.receive(output))
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        self.with_stream(|stream| stream.transmit(input))
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.with_stream(|stream| stream.shutdown_write())
    }
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, Self::Error> {
        self.with_stream(|stream| stream.poll_shutdown_write())
    }
}
impl Drop for CallerTcpListenerStream<'_, '_, '_> {
    fn drop(&mut self) {
        self.sockets
            .borrow_mut()
            .get_mut::<tcp::Socket>(self.handle)
            .abort();
        self.occupied.set(false);
    }
}
