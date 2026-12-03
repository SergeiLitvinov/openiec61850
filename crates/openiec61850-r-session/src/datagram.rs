use crate::SessionError;

/// Protocol refusal or original datagram-driver error.
/// Implicit diagnostics redact the driver error; the typed cause remains available.
pub enum SessionDatagramError<E> {
    /// Local protocol or state refusal.
    Session(SessionError),
    /// Original driver failure.
    Transport(E),
}
impl<E> core::fmt::Debug for SessionDatagramError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Session(e) => f.debug_tuple("Session").field(e).finish(),
            Self::Transport(_) => f.write_str("Transport([REDACTED])"),
        }
    }
}
impl<E> core::fmt::Display for SessionDatagramError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Session(e) => e.fmt(f),
            Self::Transport(_) => f.write_str("R-Session datagram transport failed"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for SessionDatagramError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Session(e) => Some(e),
            Self::Transport(e) => Some(e),
        }
    }
}
