//! Shared negotiation policy ABI and pure validation; no owned server or OS dependency.
/// Immutable policy copied into one MMS server handle.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850ServerConfig {
    /// Maximum accepted Initiate PDU and emitted response size.
    pub max_pdu_octets: usize,
    /// Optional implementation-specific maximum received PDU detail.
    pub local_detail_called: u32,
    /// Maximum simultaneous confirmed requests accepted from a client.
    pub max_outstanding_calling: u16,
    /// Maximum simultaneous confirmed requests initiated by the server.
    pub max_outstanding_called: u16,
    /// Optional maximum supported data nesting level.
    pub max_nesting_level: u16,
    /// Supported MMS version, normally one.
    pub version: u16,
    /// One when `local_detail_called` is present.
    pub has_local_detail_called: u8,
    /// One when `max_nesting_level` is present.
    pub has_max_nesting_level: u8,
    /// Number of unused low bits in the final parameter-CBB octet.
    pub parameter_cbb_unused_bits: u8,
    /// Number of unused low bits in the final services-supported octet.
    pub services_supported_unused_bits: u8,
    /// Reserved for ABI-compatible extension; initialize to zero.
    pub reserved_0: [u8; 4],
}

pub(crate) fn valid_config(
    config: OpenIec61850ServerConfig,
    parameter_cbb_octets: usize,
    services_supported_octets: usize,
) -> bool {
    config.max_pdu_octets > 0
        && config.max_outstanding_calling > 0
        && config.max_outstanding_called > 0
        && config.has_local_detail_called <= 1
        && config.has_max_nesting_level <= 1
        && config.reserved_0 == [0; 4]
        && parameter_cbb_octets <= config.max_pdu_octets
        && services_supported_octets <= config.max_pdu_octets
}

pub(crate) fn valid_bit_string(unused_bits: u8, bytes: &[u8]) -> bool {
    unused_bits <= 7
        && (!bytes.is_empty() || unused_bits == 0)
        && (unused_bits == 0
            || bytes
                .last()
                .is_some_and(|last| last & ((1_u8 << unused_bits) - 1) == 0))
}
