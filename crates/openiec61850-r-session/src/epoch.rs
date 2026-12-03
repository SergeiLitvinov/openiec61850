//! Explicit durable nonce-epoch admission; storage semantics belong to the supplied backend.
use crate::SessionError;
/// Trusted nonblocking reservation of a globally fresh eight-octet nonce prefix.
///
/// Report Some only after the allocation is durably committed. Every allocated prefix, even
/// an allocation whose result is lost or followed by an error/drop, must remain consumed after
/// crashes, rollback attempts and concurrent calls. Coordinate the namespace across every
/// sender/device that can use the same AES key, including different key IDs/session kinds.
/// Recreated backends must not reset the namespace; exhaustion must refuse, never wrap. Epochs used by one sender must advance in
/// big-endian order. These are backend obligations; the library cannot certify physical storage,
/// rollback resistance or a distributed allocator from a callback's successful return.
///
/// None means WouldBlock; the library performs no retry, entropy generation, key provisioning,
/// filesystem write or storage flush. A committed but unreported allocation must still be burned.
/// Prefix reservation does not establish receiver replay generation or authorize sequence reset.
pub trait NonceEpochSource {
    /// Original backend refusal, retained without a synthesized success.
    type Error;
    /// Try one durable allocation. No nonce may be used before Some is returned.
    /// # Errors
    /// Original persistence/coordination refusal. Previously consumed epochs remain consumed.
    fn reserve_epoch(&mut self) -> Result<Option<[u8; 8]>, Self::Error>;
}
/// Whole-operation local or original durable-source refusal.
/// Display/Debug redact backend diagnostics; inspect Source or Error::source explicitly.
#[derive(Clone, Copy)]
pub enum SessionEpochError<E> {
    /// Sender policy/state refusal, without a successful epoch installation.
    Session(SessionError),
    /// Original durable-source error. The source may have burned an allocation.
    Source(E),
}
impl<E> core::fmt::Debug for SessionEpochError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Session(e) => f.debug_tuple("Session").field(e).finish(),
            Self::Source(_) => f.write_str("Source([REDACTED])"),
        }
    }
}
impl<E> core::fmt::Display for SessionEpochError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Session(e) => e.fmt(f),
            Self::Source(_) => f.write_str("R-Session epoch source refused"),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for SessionEpochError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Session(e) => Some(e),
            Self::Source(e) => Some(e),
        }
    }
}
