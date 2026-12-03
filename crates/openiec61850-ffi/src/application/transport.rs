//! Caller-supplied connected transport. TLS verification/credential policy belongs to the adapter.
use super::{
    IedClient, IedClientConfig, OPENIEC61850_STATUS_INVALID_ARGUMENT, OpenIec61850Cancellation,
    OpenIec61850IedClient, OperationContext, SystemMonotonicClock, boundary, cancellation,
    deadline, output, ptr,
};
use crate::{OpenIec61850ReadCallback, OpenIec61850WriteCallback};
use openiec61850_platform::{
    ByteStream, PeerMetadata, ReceiveStatus, ShutdownStatus, TransmitStatus,
};
use std::{ffi::c_void, io};
/// Orderly write shutdown: 0=complete,1=pending,other=fatal. Include TLS close-notify/drain here.
pub type OpenIec61850ShutdownCallback = Option<unsafe extern "C" fn(*mut c_void) -> i32>;
/// Release the owned transport context exactly once, including association failure.
pub type OpenIec61850DropCallback = Option<unsafe extern "C" fn(*mut c_void)>;
/// Connected nonblocking stream callbacks. All four callbacks are required.
/// For TLS, complete certificate/name/client-identity verification in the adapter, forbid plaintext
/// fallback, and preserve authenticated session state until drop. This API never treats TCP as TLS.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850Transport {
    /// Transferred callback context; owned by the handle after argument validation succeeds.
    pub context: *mut c_void,
    /// Receive plaintext through the selected transport.
    pub receive: OpenIec61850ReadCallback,
    /// Transmit plaintext through the selected transport.
    pub transmit: OpenIec61850WriteCallback,
    /// Poll orderly shutdown.
    pub shutdown: OpenIec61850ShutdownCallback,
    /// Release all adapter/socket resources.
    pub destroy: OpenIec61850DropCallback,
}
pub(super) struct CallbackTransport(pub(super) OpenIec61850Transport);
impl Drop for CallbackTransport {
    fn drop(&mut self) {
        if let Some(callback) = self.0.destroy {
            unsafe {
                callback(self.0.context);
            }
        }
    }
}
impl ByteStream for CallbackTransport {
    type Error = io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, io::Error> {
        let callback = self
            .0
            .receive
            .ok_or_else(|| io::Error::other("missing receive callback"))?;
        let count = unsafe { callback(self.0.context, output.as_mut_ptr(), output.len()) };
        match count {
            -1 => Ok(ReceiveStatus::WouldBlock),
            0 => Ok(ReceiveStatus::EndOfStream),
            n if n > 0 && usize::try_from(n).is_ok_and(|n| n <= output.len()) => Ok(
                ReceiveStatus::Data(usize::try_from(n).map_err(io::Error::other)?),
            ),
            _ => Err(io::Error::other("transport receive failure")),
        }
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, io::Error> {
        let callback = self
            .0
            .transmit
            .ok_or_else(|| io::Error::other("missing transmit callback"))?;
        let count = unsafe { callback(self.0.context, input.as_ptr(), input.len()) };
        match count {
            -1 | 0 => Ok(TransmitStatus::WouldBlock),
            n if n > 0 && usize::try_from(n).is_ok_and(|n| n <= input.len()) => Ok(
                TransmitStatus::Data(usize::try_from(n).map_err(io::Error::other)?),
            ),
            _ => Err(io::Error::other("transport transmit failure")),
        }
    }
    fn shutdown_write(&mut self) -> Result<(), io::Error> {
        match self.poll_shutdown_write()? {
            ShutdownStatus::Complete => Ok(()),
            ShutdownStatus::Pending { .. } => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, io::Error> {
        let callback = self
            .0
            .shutdown
            .ok_or_else(|| io::Error::other("missing shutdown callback"))?;
        match unsafe { callback(self.0.context) } {
            0 => Ok(ShutdownStatus::Complete),
            1 => Ok(ShutdownStatus::Pending { pending_octets: 0 }),
            _ => Err(io::Error::other("transport shutdown failure")),
        }
    }
}
struct Mapped<S>(S);
impl<S: ByteStream> ByteStream for Mapped<S> {
    type Error = io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        self.0.peer_metadata()
    }
    fn receive(&mut self, b: &mut [u8]) -> Result<ReceiveStatus, io::Error> {
        self.0.receive(b).map_err(io::Error::other)
    }
    fn transmit(&mut self, b: &[u8]) -> Result<TransmitStatus, io::Error> {
        self.0.transmit(b).map_err(io::Error::other)
    }
    fn shutdown_write(&mut self) -> Result<(), io::Error> {
        self.0.shutdown_write().map_err(io::Error::other)
    }
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, io::Error> {
        self.0.poll_shutdown_write().map_err(io::Error::other)
    }
}
pub(super) struct OwnedTransport(Box<dyn ByteStream<Error = io::Error>>);
impl OwnedTransport {
    pub(super) fn new<S: ByteStream + 'static>(stream: S) -> Self {
        Self(Box::new(Mapped(stream)))
    }
}
impl ByteStream for OwnedTransport {
    type Error = io::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        self.0.peer_metadata()
    }
    fn receive(&mut self, b: &mut [u8]) -> Result<ReceiveStatus, io::Error> {
        self.0.receive(b)
    }
    fn transmit(&mut self, b: &[u8]) -> Result<TransmitStatus, io::Error> {
        self.0.transmit(b)
    }
    fn shutdown_write(&mut self) -> Result<(), io::Error> {
        self.0.shutdown_write()
    }
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, io::Error> {
        self.0.poll_shutdown_write()
    }
}
/// Associate over an application-selected connected stream, including an authenticated mutual-TLS
/// adapter. No library socket is opened and no downgrade is attempted. Timeout is 1..60000 ms.
/// # Safety
/// All callbacks required, bounded, non-reentrant and alive through destroy; out valid and writable.
/// Invalid arguments do not consume context. Once valid, context is consumed even on association error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_connect_transport(
    transport: OpenIec61850Transport,
    timeout_ms: u32,
    out: *mut *mut OpenIec61850IedClient,
) -> i32 {
    unsafe {
        openiec61850_ied_client_connect_transport_cancellable(
            transport,
            timeout_ms,
            ptr::null(),
            out,
        )
    }
}
/// Associate over an already connected/authenticated callback transport with shared cancellation.
/// The token remains installed after success. Does not cancel an application's earlier TLS handshake.
/// Invalid arguments do not consume the transport; valid calls consume it even on cancellation.
/// CANCELLED/RESOURCE_LIMIT distinguish observed cancellation and association deadline;
/// other transport/protocol failures return OPERATION_FAILED. Failure leaves out untouched.
/// # Safety
/// Same contracts as connect_transport. Token is null or a live aligned handle, not concurrently
/// destroyed; another thread may request cancellation. Every I/O callback must return promptly.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_connect_transport_cancellable(
    transport: OpenIec61850Transport,
    timeout_ms: u32,
    token: *const OpenIec61850Cancellation,
    out: *mut *mut OpenIec61850IedClient,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || transport.receive.is_none()
            || transport.transmit.is_none()
            || transport.shutdown.is_none()
            || transport.destroy.is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let cancellation = unsafe { cancellation::shared(token)? };
        let clock = SystemMonotonicClock::new();
        let end = deadline(&clock, timeout_ms)?;
        let stream = OwnedTransport::new(CallbackTransport(transport));
        let context = OperationContext::new(end, &clock, cancellation.as_ref());
        let mut client = IedClient::from_stream(stream, IedClientConfig::default(), context)
            .map_err(|error| super::establishment::protocol(error.into()))?;
        client
            .blocking()
            .associate(context)
            .map_err(super::establishment::protocol)?;
        unsafe {
            output(
                out,
                OpenIec61850IedClient {
                    client,
                    clock: clock.into(),
                    pending: None,
                    download: None,
                    upload: None,
                    upload_recovery: None,
                    directory: None,
                    directory_result: None,
                    log_query: None,
                    log_recovery: None,
                    log_result: None,
                    discovery: None,
                    discovery_result: None,
                    discovery_maximum: 0,
                    brcb_snapshot: None,
                    brcb_snapshot_result: None,
                    brcb_report_resynchronized: false,
                    brcb_lifecycle: None,
                    brcb_session: None,
                    scl_report: None,
                    scl_urcb_session: None,
                    scl_multicast: None,
                    scl_multicast_result: None,
                    scl_projection: None,
                    scl_projection_result: None,
                    scl_projection_diagnostic: None,
                    data_set_result: None,
                    data_set_attributes: None,
                    data_set_delete_result: None,
                    data_set_directory: None,
                    data_set_name_scan: None,
                    result: Vec::new(),
                    report: None,
                    cancellation,
                    failure: super::errors::ClientFailure::default(),
                    control_step: None,
                    control_result: super::OpenIec61850ControlOutcome::default(),
                    control_result_ready: false,
                    control_open: None,
                    control: None,
                },
            )
        }
    })
}
