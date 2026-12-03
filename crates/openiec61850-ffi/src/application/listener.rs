//! Listener ownership boundary shared by host TCP and device callbacks.
use super::{
    OpenIec61850Transport,
    transport::{CallbackTransport, OwnedTransport},
};
use openiec61850_platform::{AcceptStatus, ByteListener, StdTcpListener};
use std::{ffi::c_void, io, net::SocketAddr};

/// Accept at most one already connected/verified nonblocking transport.
/// 0=would block (out untouched, no ownership transfer),1=accepted (fills all fields),
/// other=failure (no transfer). All four accepted transport callbacks are required.
/// Valid accepted transports are destroyed exactly once, including policy refusal/shutdown.
/// A malformed accepted table is rejected and its destroy callback is invoked if provided;
/// omitting destroy violates the contract and prevents automatic context cleanup.
/// Never block, retain out, reenter or unwind. TLS establishment/verification belongs to the app.
pub type OpenIec61850ListenerAcceptCallback =
    Option<unsafe extern "C" fn(*mut c_void, *mut OpenIec61850Transport) -> i32>;
/// Application-owned listener transferred to the server after construction validation.
/// destroy releases listener context only; accepted transports have independent lifetimes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850Listener {
    /// Listener context transferred on successful creation.
    pub context: *mut c_void,
    /// Required nonblocking accept function.
    pub accept: OpenIec61850ListenerAcceptCallback,
    /// Required listener release callback.
    pub destroy: super::OpenIec61850DropCallback,
}
struct CallbackListener(OpenIec61850Listener);
impl Drop for CallbackListener {
    fn drop(&mut self) {
        if let Some(callback) = self.0.destroy {
            // SAFETY: validated retained ownership callback, invoked only at final drop.
            unsafe {
                callback(self.0.context);
            }
        }
    }
}
enum ListenerBackend {
    System(StdTcpListener),
    External(CallbackListener),
}
pub(super) struct OwnedListener(ListenerBackend);
impl OwnedListener {
    pub(super) fn system(listener: StdTcpListener) -> Self {
        Self(ListenerBackend::System(listener))
    }
    pub(super) fn external(listener: OpenIec61850Listener) -> Self {
        Self(ListenerBackend::External(CallbackListener(listener)))
    }
}
impl ByteListener for OwnedListener {
    type Stream = OwnedTransport;
    type Error = io::Error;
    fn local_address(&self) -> Option<SocketAddr> {
        match &self.0 {
            ListenerBackend::System(listener) => listener.local_address(),
            ListenerBackend::External(_) => None,
        }
    }
    fn accept(&self) -> Result<AcceptStatus<Self::Stream>, Self::Error> {
        match &self.0 {
            ListenerBackend::System(listener) => {
                match listener.accept().map_err(io::Error::other)? {
                    AcceptStatus::WouldBlock => Ok(AcceptStatus::WouldBlock),
                    AcceptStatus::Accepted(stream) => {
                        Ok(AcceptStatus::Accepted(OwnedTransport::new(stream)))
                    }
                }
            }
            ListenerBackend::External(listener) => {
                let mut transport = OpenIec61850Transport {
                    context: std::ptr::null_mut(),
                    receive: None,
                    transmit: None,
                    shutdown: None,
                    destroy: None,
                };
                let callback = listener
                    .0
                    .accept
                    .ok_or_else(|| io::Error::other("missing accept"))?;
                // SAFETY: live retained callback; output is aligned, initialized and exclusively borrowed.
                match unsafe { callback(listener.0.context, &raw mut transport) } {
                    0 => Ok(AcceptStatus::WouldBlock),
                    1 => {
                        let owned = CallbackTransport(transport);
                        if transport.receive.is_none()
                            || transport.transmit.is_none()
                            || transport.shutdown.is_none()
                            || transport.destroy.is_none()
                        {
                            return Err(io::Error::other("invalid accepted transport"));
                        }
                        Ok(AcceptStatus::Accepted(OwnedTransport::new(owned)))
                    }
                    _ => Err(io::Error::other("listener accept failed")),
                }
            }
        }
    }
}
