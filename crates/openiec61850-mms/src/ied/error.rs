//! Shared failures for polling, asynchronous and hosted IED operations.
use crate::{
    client::{MmsClientError, discovery::DiscoveryError},
    error_pdu::OwnedServiceError,
    runner::NegativeResponse,
};
use core::fmt;
/// Synchronous operation failure, preserving remote access and service errors.
pub enum IedError<E> {
    /// Connection, deadline, cancellation, encoding or queue failure.
    Client(MmsClientError<E>),
    /// Peer rejected the correlated request; association remains usable.
    Negative(NegativeResponse),
    /// Peer data-access failure.
    Access(i64),
    /// Online traversal failed without publishing a partial model.
    Discovery(DiscoveryError<E>),
    /// Whole-operation limit or local contract failure.
    Invalid(&'static str),
    /// Local file/sink failure.
    #[cfg(feature = "std")]
    Io(std::io::Error),
    /// Peer declined normal shutdown and remains associated.
    CloseRefused,
    /// Peer returned a structured MMS Conclude error and remains associated.
    ConcludeRefused(OwnedServiceError),
}
impl<E: fmt::Debug> fmt::Debug for IedError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => f.debug_tuple("Client").field(e).finish(),
            Self::Discovery(e) => f.debug_tuple("Discovery").field(e).finish(),
            Self::Negative(_) => f.debug_tuple("Negative").field(&"[REDACTED]").finish(),
            Self::Access(code) => f.debug_tuple("Access").field(code).finish(),
            Self::Invalid(reason) => f.debug_tuple("Invalid").field(reason).finish(),
            #[cfg(feature = "std")]
            Self::Io(_) => f.debug_tuple("Io").field(&"[REDACTED]").finish(),
            Self::CloseRefused => f.write_str("CloseRefused"),
            Self::ConcludeRefused(_) => f.write_str("ConcludeRefused([REDACTED])"),
        }
    }
}
impl<E: fmt::Display> fmt::Display for IedError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(e) => e.fmt(f),
            Self::Discovery(e) => e.fmt(f),
            Self::Negative(_) => f.write_str("IED service rejected"),
            Self::Access(code) => write!(f, "IED data access error {code}"),
            Self::Invalid(reason) => f.write_str(reason),
            #[cfg(feature = "std")]
            Self::Io(_) => f.write_str("IED local file/sink failure"),
            Self::CloseRefused => f.write_str("peer refused shutdown"),
            Self::ConcludeRefused(_) => f.write_str("peer refused MMS Conclude"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for IedError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Client(e) => Some(e),
            Self::Discovery(e) => Some(e),
            #[cfg(feature = "std")]
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}
impl<E> From<MmsClientError<E>> for IedError<E> {
    fn from(error: MmsClientError<E>) -> Self {
        Self::Client(error)
    }
}
