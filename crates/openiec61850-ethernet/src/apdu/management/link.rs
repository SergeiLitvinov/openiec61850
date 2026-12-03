use crate::{
    APPLICATION_HEADER_OCTETS, ApplicationPdu, EthernetFrame, EthernetLimits,
    GSE_MANAGEMENT_ETHERTYPE, MacAddress, VLAN_HEADER_OCTETS, VlanTag, captured_application,
    decode_ethernet_frame, encode_application_pdu, encode_ethernet_frame,
};

/// Exact one-way route for unprotected GSE directory requests or replies.
/// Configure the receive and transmit routes independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagementLink {
    /// Sender MAC on this route.
    pub source: MacAddress,
    /// Receiver MAC on this route.
    pub destination: MacAddress,
    /// Exact optional customer VLAN tag.
    pub vlan: Option<VlanTag>,
    /// Configured application identifier.
    pub app_id: u16,
}

impl ManagementLink {
    /// Wrap one encoded management APDU, excluding FCS and link padding.
    /// Returns None before modifying output on a size or policy refusal.
    pub fn encode(&self, apdu: &[u8], limits: EthernetLimits, output: &mut [u8]) -> Option<usize> {
        let frame = EthernetFrame {
            source: self.source,
            destination: self.destination,
            vlan: self.vlan,
            ether_type: GSE_MANAGEMENT_ETHERTYPE,
            payload: &[],
        };
        let mut header = [0; VLAN_HEADER_OCTETS];
        let head = encode_ethernet_frame(frame, &mut header, limits).ok()?;
        let payload = APPLICATION_HEADER_OCTETS.checked_add(apdu.len())?;
        let total = head.checked_add(payload)?;
        if total > limits.max_frame_octets || payload > limits.max_payload_octets {
            return None;
        }
        let (prefix, body) = output.get_mut(..total)?.split_at_mut(head);
        encode_application_pdu(
            ApplicationPdu {
                app_id: self.app_id,
                reserved_1: 0,
                reserved_2: 0,
                apdu,
            },
            body,
            limits.max_payload_octets,
        )
        .ok()?;
        prefix.copy_from_slice(&header[..head]);
        Some(total)
    }

    /// Borrow the APDU on this route. Accept zero link padding and require clear
    /// reserved fields. Pass the APDU to the directory responder or pending request.
    pub fn receive<'a>(&self, bytes: &'a [u8], limits: EthernetLimits) -> Option<&'a [u8]> {
        let frame = decode_ethernet_frame(bytes, limits).ok()?;
        if frame.ether_type != GSE_MANAGEMENT_ETHERTYPE
            || frame.source != self.source
            || frame.destination != self.destination
            || frame.vlan != self.vlan
        {
            return None;
        }
        let pdu = captured_application(frame.payload, limits.max_payload_octets).ok()?;
        (pdu.app_id == self.app_id && pdu.reserved_1 == 0 && pdu.reserved_2 == 0)
            .then_some(pdu.apdu)
    }
}
