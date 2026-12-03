//! Isolated SRAM benchmark. A physically trusted debugger bridges one grant
//! to the authority; no credential is compiled into the image.
#[cfg(not(feature = "grant-lab"))]
use crate::{metrics, milliseconds, protocol};
#[cfg(not(feature = "grant-lab"))]
use openiec61850_r_session::{gmac64, iv16, *};
#[cfg(not(feature = "grant-lab"))]
use rtt_target::rprintln;
#[cfg(not(feature = "cold-grant"))]
use rtt_target::{ChannelMode::NoBlockSkip, DownChannel};

#[cfg(not(feature = "cold-grant"))]
pub fn channel() -> DownChannel {
    const PROVISION_BYTES: usize = if cfg!(feature = "native-pull") {
        2048
    } else if cfg!(feature = "signed-push") {
        512
    } else {
        128
    };
    let channels = rtt_target::rtt_init! {
        up: { 0: { size: 2048, mode: NoBlockSkip, name: "Terminal" } }
        down: { 0: { size: PROVISION_BYTES, name: "Provision" } }
    };
    rtt_target::set_print_channel(channels.up.0);
    channels.down.0
}

#[cfg(not(feature = "cold-grant"))]
pub(crate) fn read(channel: &mut DownChannel, mut bytes: &mut [u8]) {
    while !bytes.is_empty() {
        let count = channel.read(bytes);
        bytes = &mut bytes[count..];
    }
}

#[cfg(not(feature = "grant-lab"))]
pub fn measure(
    channel: &mut DownChannel,
    hz: u32,
    port: &mut impl openiec61850_platform::EthernetPort,
) {
    rprintln!("GMAC WAIT");
    let mut group = [0; 16];
    let mut secret = [0; 32];
    let mut generation = [0; 4];
    read(channel, &mut group);
    read(channel, &mut generation);
    read(channel, &mut secret);
    let id = u32::from_be_bytes(generation);
    let receiver = gmac64::reserve_receiver(group, id, &secret, milliseconds, |request| {
        rprintln!("GRANT {:02x?}", request);
        let mut reply = [1];
        read(channel, &mut reply);
        if reply == [0] {
            Ok(())
        } else {
            Err(SessionError::Key)
        }
    })
    .unwrap();
    rprintln!("GMAC READY");
    let scope = ReplayScope {
        source: 1,
        key_id: id,
        generation: u64::from(id),
    };
    let mut replay = ReplayWindow::new(scope);
    let start = milliseconds();
    let mut maximum = 0;
    let mut sum = 0u64;
    let mut missed = 0;
    let mut first = None;
    let mut buffer = [0u8; 1522];
    for sample in 0..100u16 {
        let packet = loop {
            assert!(
                milliseconds() - start < 2000,
                "UDP input timed out at {}",
                sample
            );
            if let Ok(Some(frame)) = port.receive(&mut buffer) {
                if let Some(packet) = multicast_payload(frame.bytes) {
                    break packet;
                }
            }
        };
        let arrived = milliseconds();
        first.get_or_insert(arrived);
        let before = metrics::now();
        let decoded = iv16::decode(packet, &receiver, SessionLimits::default()).unwrap();
        assert_eq!(decoded.header.sequence, u32::from(sample));
        assert_eq!(decoded.header.kind, SessionKind::SampledValues);
        replay.prepare(scope, decoded.header).unwrap().commit();
        let p = decoded.payloads.into_iter().next().unwrap();
        assert_eq!(p.app_id, protocol::SV_ID);
        use openiec61850_ethernet::apdu::{
            ApduLimits, SvNumericEncoding, decode_sampled_values_apdu_with_encoding,
        };
        let sv = decode_sampled_values_apdu_with_encoding(
            p.apdu,
            ApduLimits::default(),
            SvNumericEncoding::FixedWidth,
        )
        .unwrap();
        assert_eq!(sv.asdus().next().unwrap().unwrap().sample_count, sample);
        let ticks = metrics::now().wrapping_sub(before);
        maximum = maximum.max(ticks);
        sum += u64::from(ticks);
        if milliseconds() >= arrived + 10 {
            missed += 1;
        }
    }
    rprintln!(
        "GMAC DONE n=100 hz={} mean_cycles={} max_cycles={} missed={} elapsed_ms={}",
        hz,
        sum / 100,
        maximum,
        missed,
        milliseconds() - first.unwrap()
    );
    // Keep the debug endpoint available without starting an Ethernet application.
    loop {
        cortex_m::asm::wfi();
    }
}

pub(crate) fn multicast_payload(frame: &[u8]) -> Option<&[u8]> {
    use openiec61850_platform::embedded_ip::smoltcp::wire::{
        IpProtocol, Ipv4Address, Ipv4Packet, UdpPacket,
    };
    if frame.get(12..14)? != [8, 0] {
        return None;
    }
    let ip = Ipv4Packet::new_checked(frame.get(14..)?).ok()?;
    if ip.src_addr() != Ipv4Address::new(192, 168, 77, 1)
        || ip.dst_addr() != Ipv4Address::new(239, 192, 77, 2)
        || ip.next_header() != IpProtocol::Udp
        || ip.more_frags()
        || ip.frag_offset() != 0
        || !ip.verify_checksum()
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    if udp.src_port() != 12101
        || udp.dst_port() != 12001
        || !udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into())
    {
        return None;
    }
    Some(udp.payload())
}

#[cfg(all(
    feature = "grant-lab",
    not(any(
        feature = "cold-grant",
        feature = "missed-revoke",
        feature = "native-pull"
    ))
))]
pub fn commission(channel: &mut DownChannel) -> crate::ied::grant::Lab {
    let (mut group, mut generation, mut secret, mut session) = ([0; 16], [0; 4], [0; 32], [0; 32]);
    read(channel, &mut group);
    read(channel, &mut generation);
    read(channel, &mut secret);
    read(channel, &mut session);
    crate::ied::grant::Lab::new(session, group, u32::from_be_bytes(generation), secret)
}
