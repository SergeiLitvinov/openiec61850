//! Allocation-free Ethernet framing for GOOSE and Sampled Values.
//!
//! Standard baseline: IEC 61850-8-1:2011+A1:2020 CSV and IEC 61850-9-2:2011+A1:2020 CSV,
//! Edition 2.1; IEEE 802.1Q-2022. Verification: `PROVISIONAL`.

#![cfg_attr(not(feature = "std"), no_std)]
#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(test)]
extern crate std;

use core::error::Error;
use core::fmt;

pub mod apdu;
pub mod goose;
mod publication;
pub mod replay;
pub mod runtime;
pub mod sample_layout;
pub mod sampled_values;
pub use publication::PreparedPublisherPoll;

/// IEC 61850 GOOSE EtherType.
pub const GOOSE_ETHERTYPE: u16 = 0x88b8;
/// GSE management EtherType.
pub const GSE_MANAGEMENT_ETHERTYPE: u16 = 0x88b9;
/// IEC 61850 Sampled Values EtherType.
pub const SAMPLED_VALUES_ETHERTYPE: u16 = 0x88ba;
/// IEEE 802.1Q customer VLAN tag protocol identifier.
pub const VLAN_ETHERTYPE: u16 = 0x8100;

const HEADER_OCTETS: usize = 14;
const VLAN_HEADER_OCTETS: usize = 18;
const APPLICATION_HEADER_OCTETS: usize = 8;

/// Six-octet Ethernet MAC address.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Creates a MAC address from its wire octets.
    #[must_use]
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Returns wire octets.
    #[must_use]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    /// Returns whether the group/multicast bit is set.
    #[must_use]
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 1 != 0
    }
}

/// Validated IEEE 802.1Q priority code point.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct VlanPriority(u8);

impl VlanPriority {
    /// Creates a three-bit priority.
    #[must_use]
    pub const fn new(value: u8) -> Option<Self> {
        if value <= 7 { Some(Self(value)) } else { None }
    }

    /// Returns the integer priority.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Validated IEEE 802.1Q VLAN identifier.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct VlanId(u16);

impl VlanId {
    /// Creates a twelve-bit VID. VID 0 is the priority-tagged form; VID 4095 is reserved.
    #[must_use]
    pub const fn new(value: u16) -> Option<Self> {
        if value < 4095 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Returns the integer VID.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// IEEE 802.1Q tag control information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlanTag {
    /// Priority code point.
    pub priority: VlanPriority,
    /// Drop eligible indicator.
    pub drop_eligible: bool,
    /// VLAN identifier.
    pub vlan_id: VlanId,
}

impl VlanTag {
    const fn tci(self) -> u16 {
        (self.priority.0 as u16) << 13 | (self.drop_eligible as u16) << 12 | self.vlan_id.0
    }

    const fn from_tci(tci: u16) -> Option<Self> {
        let vlan_id = tci & 0x0fff;
        if vlan_id == 0x0fff {
            return None;
        }
        Some(Self {
            priority: VlanPriority(((tci >> 13) & 7) as u8),
            drop_eligible: tci & 0x1000 != 0,
            vlan_id: VlanId(vlan_id),
        })
    }
}

impl fmt::Debug for EthernetFrame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EthernetFrame")
            .field("ether_type", &self.ether_type)
            .field("vlan_tagged", &self.vlan.is_some())
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// Borrowed decoded Ethernet frame. Frame check sequence bytes are not included.
/// Debug output summarizes packet metadata and omits sensitive fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct EthernetFrame<'a> {
    /// Destination MAC.
    pub destination: MacAddress,
    /// Source MAC.
    pub source: MacAddress,
    /// Optional single IEEE 802.1Q tag.
    pub vlan: Option<VlanTag>,
    /// Payload EtherType.
    pub ether_type: u16,
    /// Bytes following EtherType.
    pub payload: &'a [u8],
}

/// Ethernet framing resource policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthernetLimits {
    /// Largest accepted frame, excluding FCS.
    pub max_frame_octets: usize,
    /// Largest accepted payload.
    pub max_payload_octets: usize,
}

impl Default for EthernetLimits {
    fn default() -> Self {
        Self {
            max_frame_octets: 1522,
            max_payload_octets: 1500,
        }
    }
}

/// Ethernet decode or encode failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EthernetError {
    /// Configured limits cannot contain a minimum header.
    InvalidLimits,
    /// Frame ends inside its header.
    Truncated,
    /// Frame or payload exceeds a configured limit.
    ResourceLimit(usize),
    /// VLAN identifier 4095 is reserved.
    ReservedVlanId,
    /// Output buffer cannot contain the encoded frame.
    OutputTooSmall(usize),
}

impl fmt::Display for EthernetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid Ethernet limits"),
            Self::Truncated => formatter.write_str("truncated Ethernet frame"),
            Self::ResourceLimit(limit) => write!(formatter, "Ethernet frame exceeds limit {limit}"),
            Self::ReservedVlanId => formatter.write_str("reserved VLAN identifier 4095"),
            Self::OutputTooSmall(required) => {
                write!(formatter, "Ethernet output needs {required} octets")
            }
        }
    }
}

impl Error for EthernetError {}

impl fmt::Debug for ApplicationPdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplicationPdu")
            .field("apdu_len", &self.apdu.len())
            .finish_non_exhaustive()
    }
}

/// Borrowed IEC 61850 Ethernet application payload shared by GOOSE and SV.
/// Debug output summarizes packet metadata and omits sensitive fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ApplicationPdu<'a> {
    /// Application identifier used by receiver filtering.
    pub app_id: u16,
    /// First reserved/security field, preserved verbatim.
    pub reserved_1: u16,
    /// Second reserved/security field, preserved verbatim.
    pub reserved_2: u16,
    /// GOOSE or SV APDU bytes after the common header.
    pub apdu: &'a [u8],
}

/// Common GOOSE/SV application-header failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplicationError {
    /// Input ends inside the eight-octet common header.
    Truncated,
    /// Declared length is smaller than the header or differs from the captured payload.
    InvalidLength(u16),
    /// APDU exceeds the caller's resource bound.
    ResourceLimit(usize),
    /// Total encoded length does not fit the two-octet wire field.
    LengthOverflow,
    /// Output buffer cannot contain the common header and APDU.
    OutputTooSmall(usize),
}

impl fmt::Display for ApplicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("truncated IEC 61850 application header"),
            Self::InvalidLength(length) => {
                write!(formatter, "invalid IEC 61850 application length {length}")
            }
            Self::ResourceLimit(limit) => {
                write!(formatter, "application APDU exceeds limit {limit}")
            }
            Self::LengthOverflow => formatter.write_str("application PDU length overflow"),
            Self::OutputTooSmall(required) => {
                write!(formatter, "application output needs {required} octets")
            }
        }
    }
}

impl Error for ApplicationError {}

/// Decodes the common IEC 61850 GOOSE/SV application header without allocation.
///
/// # Errors
///
/// Returns [`ApplicationError`] for truncation, inconsistent length, or resource excess.
pub fn decode_application_pdu(
    input: &[u8],
    max_apdu_octets: usize,
) -> Result<ApplicationPdu<'_>, ApplicationError> {
    if input.len() < APPLICATION_HEADER_OCTETS {
        return Err(ApplicationError::Truncated);
    }
    let declared = u16::from_be_bytes([input[2], input[3]]);
    if usize::from(declared) != input.len() || usize::from(declared) < APPLICATION_HEADER_OCTETS {
        return Err(ApplicationError::InvalidLength(declared));
    }
    let apdu = &input[APPLICATION_HEADER_OCTETS..];
    if apdu.len() > max_apdu_octets {
        return Err(ApplicationError::ResourceLimit(max_apdu_octets));
    }
    Ok(ApplicationPdu {
        app_id: u16::from_be_bytes([input[0], input[1]]),
        reserved_1: u16::from_be_bytes([input[4], input[5]]),
        reserved_2: u16::from_be_bytes([input[6], input[7]]),
        apdu,
    })
}

fn captured_application(
    input: &[u8],
    limit: usize,
) -> Result<ApplicationPdu<'_>, ApplicationError> {
    let header = input.get(..4).ok_or(ApplicationError::Truncated)?;
    let length = u16::from_be_bytes([header[2], header[3]]);
    let (pdu, padding) = input
        .split_at_checked(usize::from(length))
        .ok_or(ApplicationError::InvalidLength(length))?;
    if padding.iter().any(|&byte| byte != 0) {
        return Err(ApplicationError::InvalidLength(length));
    }
    decode_application_pdu(pdu, limit)
}

/// Encodes the common IEC 61850 GOOSE/SV application header into caller-owned storage.
///
/// # Errors
///
/// Returns [`ApplicationError`] for APDU/resource, wire-length, or output-capacity excess.
pub fn encode_application_pdu(
    pdu: ApplicationPdu<'_>,
    output: &mut [u8],
    max_apdu_octets: usize,
) -> Result<usize, ApplicationError> {
    if pdu.apdu.len() > max_apdu_octets {
        return Err(ApplicationError::ResourceLimit(max_apdu_octets));
    }
    let required = APPLICATION_HEADER_OCTETS
        .checked_add(pdu.apdu.len())
        .ok_or(ApplicationError::LengthOverflow)?;
    let wire_length = u16::try_from(required).map_err(|_| ApplicationError::LengthOverflow)?;
    if output.len() < required {
        return Err(ApplicationError::OutputTooSmall(required));
    }
    output[0..2].copy_from_slice(&pdu.app_id.to_be_bytes());
    output[2..4].copy_from_slice(&wire_length.to_be_bytes());
    output[4..6].copy_from_slice(&pdu.reserved_1.to_be_bytes());
    output[6..8].copy_from_slice(&pdu.reserved_2.to_be_bytes());
    output[8..required].copy_from_slice(pdu.apdu);
    Ok(required)
}

/// Decodes one complete captured Ethernet frame without allocation.
///
/// # Errors
///
/// Returns [`EthernetError`] for truncation, invalid policy, resource excess, or reserved VID.
pub fn decode_ethernet_frame(
    input: &[u8],
    limits: EthernetLimits,
) -> Result<EthernetFrame<'_>, EthernetError> {
    if limits.max_frame_octets < HEADER_OCTETS || limits.max_payload_octets == 0 {
        return Err(EthernetError::InvalidLimits);
    }
    if input.len() > limits.max_frame_octets {
        return Err(EthernetError::ResourceLimit(limits.max_frame_octets));
    }
    if input.len() < HEADER_OCTETS {
        return Err(EthernetError::Truncated);
    }
    let destination = MacAddress(
        input[0..6]
            .try_into()
            .map_err(|_| EthernetError::Truncated)?,
    );
    let source = MacAddress(
        input[6..12]
            .try_into()
            .map_err(|_| EthernetError::Truncated)?,
    );
    let outer = u16::from_be_bytes([input[12], input[13]]);
    let (vlan, ether_type, payload) = if outer == VLAN_ETHERTYPE {
        if input.len() < VLAN_HEADER_OCTETS {
            return Err(EthernetError::Truncated);
        }
        let tci = u16::from_be_bytes([input[14], input[15]]);
        let vlan = VlanTag::from_tci(tci).ok_or(EthernetError::ReservedVlanId)?;
        (
            Some(vlan),
            u16::from_be_bytes([input[16], input[17]]),
            &input[18..],
        )
    } else {
        (None, outer, &input[14..])
    };
    if payload.len() > limits.max_payload_octets {
        return Err(EthernetError::ResourceLimit(limits.max_payload_octets));
    }
    Ok(EthernetFrame {
        destination,
        source,
        vlan,
        ether_type,
        payload,
    })
}

/// Encodes one Ethernet frame into caller-owned storage and returns its length.
///
/// # Errors
///
/// Returns [`EthernetError`] when limits or output capacity are insufficient.
pub fn encode_ethernet_frame(
    frame: EthernetFrame<'_>,
    output: &mut [u8],
    limits: EthernetLimits,
) -> Result<usize, EthernetError> {
    if limits.max_frame_octets < HEADER_OCTETS || limits.max_payload_octets == 0 {
        return Err(EthernetError::InvalidLimits);
    }
    if frame.payload.len() > limits.max_payload_octets {
        return Err(EthernetError::ResourceLimit(limits.max_payload_octets));
    }
    let header = if frame.vlan.is_some() {
        VLAN_HEADER_OCTETS
    } else {
        HEADER_OCTETS
    };
    let required = header
        .checked_add(frame.payload.len())
        .ok_or(EthernetError::ResourceLimit(limits.max_frame_octets))?;
    if required > limits.max_frame_octets {
        return Err(EthernetError::ResourceLimit(limits.max_frame_octets));
    }
    if output.len() < required {
        return Err(EthernetError::OutputTooSmall(required));
    }
    output[0..6].copy_from_slice(&frame.destination.0);
    output[6..12].copy_from_slice(&frame.source.0);
    if let Some(vlan) = frame.vlan {
        output[12..14].copy_from_slice(&VLAN_ETHERTYPE.to_be_bytes());
        output[14..16].copy_from_slice(&vlan.tci().to_be_bytes());
        output[16..18].copy_from_slice(&frame.ether_type.to_be_bytes());
    } else {
        output[12..14].copy_from_slice(&frame.ether_type.to_be_bytes());
    }
    output[header..required].copy_from_slice(frame.payload);
    Ok(required)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAGGED_GOOSE: [u8; 30] = [
        0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x81, 0x00, 0x80,
        0x64, 0x88, 0xb8, 0x00, 0x01, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x61, 0x02, 0x80, 0x00,
    ];

    #[test]
    fn decodes_and_encodes_tagged_goose_vector() {
        let frame =
            decode_ethernet_frame(&TAGGED_GOOSE, EthernetLimits::default()).expect("decode");
        assert_eq!(frame.ether_type, GOOSE_ETHERTYPE);
        let vlan = frame.vlan.expect("VLAN");
        assert_eq!(vlan.priority.get(), 4);
        assert_eq!(vlan.vlan_id.get(), 100);
        assert!(frame.destination.is_multicast());
        let application = decode_application_pdu(frame.payload, 1492).expect("application header");
        assert_eq!(application.app_id, 1);
        assert_eq!(application.apdu, [0x61, 0x02, 0x80, 0x00]);
        let captured = openiec61850_platform::CapturedFrame {
            bytes: &TAGGED_GOOSE,
            timestamp: None,
            interface_index: Some(7_654_321),
        };
        let debug = std::format!("{captured:?} {frame:#?} {application:?}");
        assert!(debug.contains("captured_len: 30"));
        assert!(debug.contains("apdu_len: 4"));
        for field in [
            "7654321",
            "source:",
            "destination:",
            "vlan_id:",
            "app_id:",
            "97, 2, 128",
        ] {
            assert!(!debug.contains(field), "{debug}");
        }
        let mut output = [0u8; TAGGED_GOOSE.len()];
        let length =
            encode_ethernet_frame(frame, &mut output, EthernetLimits::default()).expect("encode");
        assert_eq!(&output[..length], TAGGED_GOOSE);
    }

    #[test]
    fn application_header_round_trips_and_rejects_length_mismatch() {
        let mut output = [0u8; 12];
        let length = encode_application_pdu(
            ApplicationPdu {
                app_id: 0x4000,
                reserved_1: 1,
                reserved_2: 2,
                apdu: &[1, 2, 3, 4],
            },
            &mut output,
            4,
        )
        .expect("encode");
        let decoded = decode_application_pdu(&output[..length], 4).expect("decode");
        assert_eq!(decoded.app_id, 0x4000);
        assert_eq!(decoded.apdu, [1, 2, 3, 4]);
        output[3] = 11;
        assert_eq!(
            decode_application_pdu(&output, 4),
            Err(ApplicationError::InvalidLength(11))
        );
    }

    #[test]
    fn rejects_truncation_reserved_vid_and_small_output() {
        assert_eq!(
            decode_ethernet_frame(&TAGGED_GOOSE[..17], EthernetLimits::default()),
            Err(EthernetError::Truncated)
        );
        let mut reserved = TAGGED_GOOSE;
        reserved[14] = 0x8f;
        reserved[15] = 0xff;
        assert_eq!(
            decode_ethernet_frame(&reserved, EthernetLimits::default()),
            Err(EthernetError::ReservedVlanId)
        );
        let frame =
            decode_ethernet_frame(&TAGGED_GOOSE, EthernetLimits::default()).expect("decode");
        assert_eq!(
            encode_ethernet_frame(frame, &mut [0u8; 10], EthernetLimits::default()),
            Err(EthernetError::OutputTooSmall(TAGGED_GOOSE.len()))
        );
    }
}
