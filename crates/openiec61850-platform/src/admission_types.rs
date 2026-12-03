//! Shared bounded admission values, available without alloc or an OS.
use core::{error::Error, fmt};
/// System-wide network admission limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionLimits {
    /// Maximum accepted connections, including incomplete handshakes.
    pub max_connections: usize,
    /// Maximum connections still performing transport/security/protocol handshakes.
    pub max_handshakes: usize,
    /// Maximum bytes reserved for receive/send buffers across admitted connections.
    pub max_buffered_octets: usize,
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_handshakes: 128,
            max_buffered_octets: 64 * 1024 * 1024,
        }
    }
}

impl AdmissionLimits {
    /// Check a coherent caller-owned snapshot, without reservation or side effects.
    /// Concurrent hosted-controller metrics are not a coherent admission snapshot.
    /// # Errors
    /// Invalid limits or an exceeded connection, handshake or retained-byte budget.
    pub const fn check_usage(self, usage: AdmissionSnapshot) -> Result<(), AdmissionError> {
        if usage.handshakes > usage.connections {
            return Err(AdmissionError::InvalidLimits);
        }
        if !self.is_valid() {
            return Err(AdmissionError::InvalidLimits);
        }
        if usage.connections > self.max_connections {
            return Err(AdmissionError::ConnectionLimit);
        }
        if usage.handshakes > self.max_handshakes {
            return Err(AdmissionError::HandshakeLimit);
        }
        if usage.buffered_octets > self.max_buffered_octets {
            return Err(AdmissionError::BufferedOctetLimit);
        }
        Ok(())
    }
    /// Returns whether all quotas are non-zero and internally consistent.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.max_connections != 0
            && self.max_handshakes != 0
            && self.max_handshakes <= self.max_connections
            && self.max_buffered_octets != 0
    }
}

/// Network admission rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    /// Configured quotas are zero or inconsistent.
    InvalidLimits,
    /// The active-connection quota is exhausted.
    ConnectionLimit,
    /// The incomplete-handshake quota is exhausted.
    HandshakeLimit,
    /// Reserving caller-declared buffers would exceed the aggregate byte quota.
    BufferedOctetLimit,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid network admission limits"),
            Self::ConnectionLimit => formatter.write_str("active connection limit reached"),
            Self::HandshakeLimit => formatter.write_str("incomplete handshake limit reached"),
            Self::BufferedOctetLimit => formatter.write_str("network buffer byte limit reached"),
        }
    }
}

impl Error for AdmissionError {}

/// Observable admission usage.
///
/// Hosted controller snapshots on pointer-atomic targets contain independent atomic
/// observations for metrics rather than accounting decisions. Caller-memory groups derive
/// coherent local usage from their exclusively borrowed original owners and declared charges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionSnapshot {
    /// Currently admitted connections.
    pub connections: usize,
    /// Currently admitted incomplete handshakes.
    pub handshakes: usize,
    /// Currently reserved buffer bytes.
    pub buffered_octets: usize,
}
