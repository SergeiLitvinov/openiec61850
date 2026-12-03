//! Standard TCP bootstrap for the owned server.
use super::{FixedMmsServer, FixedServerApplication, FixedServerLimits};
use crate::fixed_model::FixedMmsModel;
use openiec61850_mms::connection::StdMmsListener;
use openiec61850_platform::{AdmissionError, StdTcpListener, StdTcpStream, TcpError};
use std::{error::Error, fmt, net::SocketAddr};

/// Owned fixed-model server using the standard non-blocking TCP listener.
pub type StdFixedMmsServer<A> = FixedMmsServer<StdTcpListener, A>;

/// Failure before the server becomes available.
#[derive(Debug)]
pub enum FixedServerBindError {
    /// Invalid quotas or durations, detected before socket binding.
    Limits(AdmissionError),
    /// Standard TCP bind/listener configuration failed.
    Transport(TcpError),
}
impl fmt::Display for FixedServerBindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limits(error) => write!(f, "server limits: {error}"),
            Self::Transport(error) => write!(f, "server bind: {error}"),
        }
    }
}
impl Error for FixedServerBindError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Limits(error) => Some(error),
            Self::Transport(error) => Some(error),
        }
    }
}
impl<A: FixedServerApplication<StdTcpStream>> StdFixedMmsServer<A> {
    /// Validates limits, binds TCP and takes ownership of the model and policy.
    ///
    /// # Errors
    /// Invalid limits are rejected before opening a socket. Otherwise returns TCP
    /// binding/configuration failures. No stream is accepted during construction.
    pub fn bind(
        address: SocketAddr,
        model: FixedMmsModel,
        application: A,
        limits: FixedServerLimits,
    ) -> Result<Self, FixedServerBindError> {
        if !limits.is_valid() {
            return Err(FixedServerBindError::Limits(AdmissionError::InvalidLimits));
        }
        let listener = StdMmsListener::bind(address).map_err(FixedServerBindError::Transport)?;
        Self::new(listener, model, application, limits).map_err(FixedServerBindError::Limits)
    }
}
