//! Unsecured V2 management and tunnel elements exchanged with cB-Sigma.
//! This explicitly selected profile provides neither authentication nor replay checks.
use crate::{SessionError as E, SessionHeader, SessionKind, SessionLimits};

/// Ethernet metadata preceding the inner EtherType in a tunneled element.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TunnelAddress {
    /// Destination MAC address.
    pub destination: [u8; 6],
    /// Packed TPID/TCI in network order, or zero when absent.
    pub vlan: u32,
}

/// Borrowed management APDU, or Ethernet PDU starting at the inner EtherType.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Element<'a> {
    /// Present for a tunneled Ethernet PDU.
    pub tunnel: Option<TunnelAddress>,
    /// Element simulation flag.
    pub simulation: bool,
    /// Application identifier of the outer element.
    pub app_id: u16,
    /// Opaque management data or inner Ethernet PDU.
    pub data: &'a [u8],
}

pub(super) fn tag(kind: SessionKind) -> Result<u8, E> {
    match kind {
        SessionKind::Management => Ok(0x84),
        SessionKind::Tunneled => Ok(0x83),
        _ => Err(E::Kind),
    }
}

fn check_data(data: &[u8], tunnel: bool, limits: SessionLimits) -> Result<(), E> {
    if data.is_empty() || data.len() > limits.max_apdu_bytes {
        return Err(E::Limit);
    }
    if tunnel && data.len() < 2 {
        return Err(E::Format);
    }
    Ok(())
}

const HEADER: usize = 31;
const MAX_PAYLOAD: usize = 64370;

/// Encode an unprotected V2 datagram into caller storage. All checks precede publication.
/// # Errors
/// Wrong kind or key, empty or oversized content, or insufficient output capacity.
#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
pub fn encode(
    header: SessionHeader,
    elements: &[Element<'_>],
    limits: SessionLimits,
    out: &mut [u8],
) -> Result<usize, E> {
    if header.key_id != 0 {
        return Err(E::Key);
    }
    let size = element_size(header.kind, elements, limits)?;
    if HEADER + size > limits.max_datagram_bytes {
        return Err(E::Limit);
    }
    let n = HEADER + size;
    let frame = out.get_mut(..n).ok_or(E::Capacity)?;
    frame[..6].copy_from_slice(&[1, 0x40, header.kind.session_byte(), 23, 0x80, 21]);
    frame[6..10].copy_from_slice(&((n - 10) as u32).to_be_bytes());
    frame[10..14].copy_from_slice(&header.sequence.to_be_bytes());
    frame[14..16].copy_from_slice(&2u16.to_be_bytes());
    frame[16..20].copy_from_slice(&header.time_of_next_key.to_be_bytes());
    frame[20..22].copy_from_slice(&header.time_to_next_key.to_be_bytes());
    frame[22..27].fill(0);
    frame[27..31].copy_from_slice(&(size as u32).to_be_bytes());
    write_elements(tag(header.kind)?, elements, &mut frame[HEADER..]);
    Ok(n)
}

pub(super) fn element_size(
    kind: SessionKind,
    elements: &[Element<'_>],
    limits: SessionLimits,
) -> Result<usize, E> {
    tag(kind)?;
    if elements.is_empty() || elements.len() > limits.max_payloads {
        return Err(E::Limit);
    }
    let tunnel = kind == SessionKind::Tunneled;
    let mut size = 0usize;
    for element in elements {
        if element.tunnel.is_some() != tunnel {
            return Err(E::Kind);
        }
        check_data(element.data, tunnel, limits)?;
        size = size
            .checked_add(if tunnel { 16 } else { 6 })
            .and_then(|n| n.checked_add(element.data.len()))
            .ok_or(E::Limit)?;
    }
    if size > MAX_PAYLOAD {
        return Err(E::Limit);
    }
    Ok(size)
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
pub(super) fn write_elements(element_tag: u8, elements: &[Element<'_>], frame: &mut [u8]) {
    let mut pos = 0;
    for e in elements {
        frame[pos] = element_tag;
        frame[pos + 1] = u8::from(e.simulation);
        frame[pos + 2..pos + 4].copy_from_slice(&e.app_id.to_be_bytes());
        pos += 4;
        if let Some(address) = e.tunnel {
            frame[pos..pos + 6].copy_from_slice(&address.destination);
            frame[pos + 6..pos + 10].copy_from_slice(&address.vlan.to_be_bytes());
            pos += 10;
        }
        frame[pos..pos + 2].copy_from_slice(&(e.data.len() as u16).to_be_bytes());
        pos += 2;
        frame[pos..pos + e.data.len()].copy_from_slice(e.data);
        pos += e.data.len();
    }
}

fn split_element(bytes: &[u8], kind: SessionKind) -> Result<(Element<'_>, &[u8]), E> {
    let tunnel = kind == SessionKind::Tunneled;
    let fixed = if tunnel { 16 } else { 6 };
    let h = bytes.get(..fixed).ok_or(E::Format)?;
    if h[0] != tag(kind)? {
        return Err(E::Kind);
    }
    if h[1] > 1 {
        return Err(E::Format);
    }
    let size = usize::from(u16::from_be_bytes([h[fixed - 2], h[fixed - 1]]));
    let (data, rest) = bytes[fixed..].split_at_checked(size).ok_or(E::Format)?;
    let address = if tunnel {
        Some(TunnelAddress {
            destination: h[4..10].try_into().map_err(|_| E::Format)?,
            vlan: u32::from_be_bytes(h[10..14].try_into().map_err(|_| E::Format)?),
        })
    } else {
        None
    };
    Ok((
        Element {
            tunnel: address,
            simulation: h[1] != 0,
            app_id: u16::from_be_bytes([h[2], h[3]]),
            data,
        },
        rest,
    ))
}

/// Inspect every element before returning any payload to the caller.
/// # Errors
/// Unsupported profile, invalid lengths or payloads, or exceeded quotas.
pub fn decode(
    packet: &[u8],
    limits: SessionLimits,
) -> Result<(SessionHeader, impl Iterator<Item = Element<'_>>), E> {
    use super::{kind, u16_at, u32_at};
    if packet.len() > limits.max_datagram_bytes.min(HEADER + MAX_PAYLOAD) {
        return Err(E::Limit);
    }
    if packet.len() < HEADER || packet[..2] != [1, 0x40] || packet[3..6] != [23, 0x80, 21] {
        return Err(E::Format);
    }
    if u16_at(packet, 14)? != 2 {
        return Err(E::Version);
    }
    if u32_at(packet, 22)? != 0 {
        return Err(E::Key);
    }
    if packet[26] != 0 {
        return Err(E::Nonce);
    }
    let body = &packet[HEADER..];
    if u32_at(packet, 6)? as usize != packet.len() - 10
        || u32_at(packet, 27)? as usize != body.len()
    {
        return Err(E::Format);
    }
    let kind = kind(packet[2], false)?;
    tag(kind)?;
    let header = SessionHeader {
        kind,
        sequence: u32_at(packet, 10)?,
        key_id: 0,
        time_of_next_key: u32_at(packet, 16)?,
        time_to_next_key: u16_at(packet, 20)?,
    };
    Ok((header, read_elements(kind, body, limits)?))
}

pub(super) fn read_elements(
    kind: SessionKind,
    mut body: &[u8],
    limits: SessionLimits,
) -> Result<impl Iterator<Item = Element<'_>>, E> {
    tag(kind)?;
    if body.len() > MAX_PAYLOAD {
        return Err(E::Limit);
    }
    let mut remaining = body;
    let mut count = 0;
    while !remaining.is_empty() {
        count += 1;
        if count > limits.max_payloads {
            return Err(E::Limit);
        }
        let (element, rest) = split_element(remaining, kind)?;
        check_data(element.data, element.tunnel.is_some(), limits)?;
        remaining = rest;
    }
    if count == 0 {
        return Err(E::Limit);
    }
    Ok((0..count).map(move |_| {
        let (element, rest) = split_element(body, kind).expect("validated immutable element");
        body = rest;
        element
    }))
}
