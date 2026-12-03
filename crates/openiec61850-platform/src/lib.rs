//! Runtime-independent platform boundaries for open-libiec61850.
//!
//! Raw Ethernet behavior is based on IEEE 802.3-2022 and IEEE 802.1Q-2022.
//! Verification: `PROVISIONAL`.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(test)]
extern crate std;

use core::error::Error;

#[cfg(feature = "alloc")]
mod admission;
mod admission_types;
pub use admission_types::{AdmissionError, AdmissionLimits, AdmissionSnapshot};
mod connection_watchdog;
#[cfg(feature = "std")]
mod continuity_clock;
#[cfg(feature = "std")]
pub use continuity_clock::{ClockReading, ContinuityClock};
mod datagram;
mod periodic;
pub use connection_watchdog::{ConnectionClockError, ConnectionExpiry, ConnectionWatchdog};
pub use periodic::{PeriodicDeadline, PeriodicError, PeriodicTick};
/// Explicit-memory Ethernet/IP queues and polling TCP adapters for freestanding consumers.
#[cfg(feature = "embedded-ip")]
pub mod embedded_ip;
mod stream;
mod transmit_observation;
#[cfg(feature = "std")]
pub use datagram::StdUdpPort;
pub use datagram::{DatagramPort, DatagramReceive, DatagramTransmit};
pub use transmit_observation::TransmitObservation;
#[cfg(feature = "std")]
mod tcp;

#[cfg(feature = "alloc")]
pub use admission::{AdmissionController, ConnectionPermit};
#[cfg(target_has_atomic = "8")]
pub use stream::CancellationToken;
#[cfg(feature = "std")]
pub use stream::SystemMonotonicClock;
pub use stream::{
    AcceptStatus, ByteListener, ByteStream, Cancellation, MonotonicClock, NeverCancel,
    OperationContext, OperationStop, PeerMetadata, ReceiveStatus, ShutdownStatus, TransmitStatus,
};
#[cfg(feature = "std")]
pub use tcp::{StdTcpConnect, StdTcpListener, StdTcpStream, TcpError, TcpErrorKind};

#[cfg(all(
    feature = "pcap-backend",
    any(target_os = "linux", target_os = "windows")
))]
mod pcap_backend;

#[cfg(all(
    feature = "pcap-backend",
    any(target_os = "linux", target_os = "windows")
))]
pub use pcap_backend::{PcapConfig, PcapError, PcapEthernetPort};

/// Linux libpcap adapter backed by the kernel AF_PACKET capture path.
#[cfg(all(feature = "pcap-backend", target_os = "linux"))]
pub type AfPacketEthernetPort = PcapEthernetPort;

/// Windows Npcap capture/injection adapter.
#[cfg(all(feature = "pcap-backend", target_os = "windows"))]
pub type NpcapEthernetPort = PcapEthernetPort;

/// Validated capture timestamp.
///
/// Validation checks the fractional range, not clock quality or packet ordering.
/// Host capture clocks may repeat or regress across received frames; consumers
/// measuring intervals must qualify the backend and reject unsuitable evidence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CaptureTimestamp {
    seconds: u64,
    nanoseconds: u32,
}

impl CaptureTimestamp {
    /// Creates a timestamp when the fractional part is below one second.
    #[must_use]
    pub const fn new(seconds: u64, nanoseconds: u32) -> Option<Self> {
        if nanoseconds < 1_000_000_000 {
            Some(Self {
                seconds,
                nanoseconds,
            })
        } else {
            None
        }
    }

    /// Whole seconds in the adapter-defined clock domain.
    #[must_use]
    pub const fn seconds(self) -> u64 {
        self.seconds
    }

    /// Fractional nanoseconds.
    #[must_use]
    pub const fn nanoseconds(self) -> u32 {
        self.nanoseconds
    }
}

impl core::fmt::Debug for CapturedFrame<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CapturedFrame")
            .field("captured_len", &self.bytes.len())
            .field("timestamp_present", &self.timestamp.is_some())
            .field("interface_known", &self.interface_index.is_some())
            .finish_non_exhaustive()
    }
}

/// One captured link-layer frame borrowed from the caller's receive buffer.
/// Debug output summarizes packet metadata and omits sensitive fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CapturedFrame<'a> {
    /// Complete Ethernet frame without capture-library metadata.
    pub bytes: &'a [u8],
    /// Capture timestamp, when supplied by the backend.
    pub timestamp: Option<CaptureTimestamp>,
    /// Operating-system interface index, when available.
    pub interface_index: Option<u32>,
}

/// Observable raw-Ethernet adapter capabilities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EthernetCapabilities {
    /// Backend can supply capture timestamps.
    pub capture_timestamps: bool,
    /// Backend may capture frames transmitted by this host.
    pub captures_outgoing: bool,
    /// Backend can preserve IEEE 802.1Q tags in received bytes.
    pub preserves_vlan_tags: bool,
}

/// Non-blocking raw Ethernet capture and injection boundary.
///
/// Implementations copy at most one received frame into `buffer`. `Ok(None)` means that no frame
/// is currently available; readiness waiting belongs to a runtime-specific adapter.
pub trait EthernetPort {
    /// Backend-specific I/O error.
    type Error: Error + Send + Sync + 'static;

    /// Returns backend capabilities.
    fn capabilities(&self) -> EthernetCapabilities;

    /// Receives at most one complete frame into caller-owned storage.
    ///
    /// # Errors
    ///
    /// Returns a backend error, including an explicit buffer-too-small error where applicable.
    fn receive<'buffer>(
        &mut self,
        buffer: &'buffer mut [u8],
    ) -> Result<Option<CapturedFrame<'buffer>>, Self::Error>;

    /// Transmits one complete Ethernet frame.
    ///
    /// # Errors
    ///
    /// Returns a backend-specific injection error.
    fn transmit(&mut self, frame: &[u8]) -> Result<(), Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_fractional_timestamp() {
        assert_eq!(
            CaptureTimestamp::new(2, 3).map(CaptureTimestamp::nanoseconds),
            Some(3)
        );
        assert!(CaptureTimestamp::new(0, 1_000_000_000).is_none());
    }
}
