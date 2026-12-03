//! Safe libpcap/Npcap adapter. Foreign-function safety is contained by the `pcap` dependency.

use std::error::Error;
use std::fmt;

use pcap::{Active, Capture, Error as PcapLibraryError, Linktype};

use crate::{CaptureTimestamp, CapturedFrame, EthernetCapabilities, EthernetPort};

/// Capture activation policy for AF_PACKET/libpcap or Npcap.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PcapConfig<'a> {
    /// Capture full-frame snapshot size.
    pub snapshot_octets: i32,
    /// Kernel capture-buffer size.
    pub capture_buffer_octets: i32,
    /// Read timeout used during activation; non-blocking mode is enabled afterwards.
    pub read_timeout_ms: i32,
    /// Whether the interface enters promiscuous mode.
    pub promiscuous: bool,
    /// Optional libpcap BPF expression, for example `ether proto 0x88b8`.
    pub filter: Option<&'a str>,
}

impl fmt::Debug for PcapConfig<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapConfig")
            .field("snapshot_octets", &self.snapshot_octets)
            .field("capture_buffer_octets", &self.capture_buffer_octets)
            .field("read_timeout_ms", &self.read_timeout_ms)
            .field("promiscuous", &self.promiscuous)
            .field("has_filter", &self.filter.is_some())
            .finish()
    }
}

impl Default for PcapConfig<'_> {
    fn default() -> Self {
        Self {
            snapshot_octets: 2048,
            capture_buffer_octets: 4 * 1024 * 1024,
            read_timeout_ms: 1,
            promiscuous: true,
            filter: None,
        }
    }
}

/// AF_PACKET/libpcap or Npcap adapter failure.
pub enum PcapError {
    /// Activation policy contains a non-positive numeric limit.
    InvalidConfiguration,
    /// Selected capture device is not an Ethernet data-link.
    NotEthernet(Linktype),
    /// Caller-owned receive buffer is smaller than the captured frame.
    ReceiveBufferTooSmall {
        /// Required captured octets.
        required: usize,
    },
    /// Snapshot length truncated the captured frame.
    TruncatedCapture {
        /// Captured octets.
        captured: u32,
        /// Original wire octets reported by the backend.
        original: u32,
    },
    /// Capture timestamp cannot be represented by [`CaptureTimestamp`].
    InvalidTimestamp,
    /// libpcap or Npcap operation failed.
    Library(PcapLibraryError),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl core::fmt::Debug for PcapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidConfiguration => f.write_str("InvalidConfiguration"),
            Self::NotEthernet(value_0) => f.debug_tuple("NotEthernet").field(value_0).finish(),
            Self::ReceiveBufferTooSmall { required } => f
                .debug_struct("ReceiveBufferTooSmall")
                .field("required", required)
                .finish(),
            Self::TruncatedCapture { captured, original } => f
                .debug_struct("TruncatedCapture")
                .field("captured", captured)
                .field("original", original)
                .finish(),
            Self::InvalidTimestamp => f.write_str("InvalidTimestamp"),
            Self::Library(_) => f.debug_tuple("Library").field(&"[REDACTED]").finish(),
        }
    }
}

impl fmt::Display for PcapError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => formatter.write_str("invalid pcap configuration"),
            Self::NotEthernet(linktype) => {
                write!(formatter, "pcap link type is not Ethernet: {linktype:?}")
            }
            Self::ReceiveBufferTooSmall { required } => {
                write!(formatter, "pcap receive buffer needs {required} octets")
            }
            Self::TruncatedCapture { captured, original } => write!(
                formatter,
                "pcap snapshot truncated frame from {original} to {captured} octets"
            ),
            Self::InvalidTimestamp => formatter.write_str("invalid pcap capture timestamp"),
            Self::Library(_) => formatter.write_str("pcap backend failure"),
        }
    }
}

impl Error for PcapError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Library(error) => Some(error),
            _ => None,
        }
    }
}

impl From<PcapLibraryError> for PcapError {
    fn from(error: PcapLibraryError) -> Self {
        Self::Library(error)
    }
}

/// Active non-blocking AF_PACKET/libpcap or Npcap Ethernet port.
pub struct PcapEthernetPort {
    capture: Capture<Active>,
}

impl PcapEthernetPort {
    /// Opens and activates a named capture device.
    ///
    /// # Errors
    ///
    /// Returns configuration, activation, filter, non-blocking, or data-link errors.
    pub fn open(device: &str, config: PcapConfig<'_>) -> Result<Self, PcapError> {
        if config.snapshot_octets <= 0
            || config.capture_buffer_octets <= 0
            || config.read_timeout_ms <= 0
        {
            return Err(PcapError::InvalidConfiguration);
        }
        let mut capture = Capture::from_device(device)?
            .promisc(config.promiscuous)
            .immediate_mode(true)
            .snaplen(config.snapshot_octets)
            .buffer_size(config.capture_buffer_octets)
            .timeout(config.read_timeout_ms)
            .open()?
            .setnonblock()?;
        let linktype = capture.get_datalink();
        if linktype != Linktype::ETHERNET {
            return Err(PcapError::NotEthernet(linktype));
        }
        if let Some(filter) = config.filter {
            capture.filter(filter, true)?;
        }
        Ok(Self { capture })
    }
}

impl EthernetPort for PcapEthernetPort {
    type Error = PcapError;

    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities {
            capture_timestamps: true,
            captures_outgoing: true,
            preserves_vlan_tags: false,
        }
    }

    fn receive<'buffer>(
        &mut self,
        buffer: &'buffer mut [u8],
    ) -> Result<Option<CapturedFrame<'buffer>>, Self::Error> {
        let packet = match self.capture.next_packet() {
            Ok(packet) => packet,
            Err(PcapLibraryError::NoMorePackets | PcapLibraryError::TimeoutExpired) => {
                return Ok(None);
            }
            Err(error) => return Err(PcapError::Library(error)),
        };
        if packet.header.caplen < packet.header.len {
            return Err(PcapError::TruncatedCapture {
                captured: packet.header.caplen,
                original: packet.header.len,
            });
        }
        if packet.data.len() > buffer.len() {
            return Err(PcapError::ReceiveBufferTooSmall {
                required: packet.data.len(),
            });
        }
        let seconds =
            u64::try_from(packet.header.ts.tv_sec).map_err(|_| PcapError::InvalidTimestamp)?;
        let microseconds =
            u32::try_from(packet.header.ts.tv_usec).map_err(|_| PcapError::InvalidTimestamp)?;
        let nanoseconds = microseconds
            .checked_mul(1_000)
            .ok_or(PcapError::InvalidTimestamp)?;
        let timestamp =
            CaptureTimestamp::new(seconds, nanoseconds).ok_or(PcapError::InvalidTimestamp)?;
        let length = packet.data.len();
        buffer[..length].copy_from_slice(packet.data);
        Ok(Some(CapturedFrame {
            bytes: &buffer[..length],
            timestamp: Some(timestamp),
            interface_index: None,
        }))
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), Self::Error> {
        self.capture.sendpacket(frame).map_err(PcapError::Library)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_activation_policy_before_opening_device() {
        let error = PcapEthernetPort::open(
            "unused",
            PcapConfig {
                snapshot_octets: 0,
                ..PcapConfig::default()
            },
        )
        .err()
        .expect("invalid configuration");
        assert!(matches!(error, PcapError::InvalidConfiguration));
    }
}
