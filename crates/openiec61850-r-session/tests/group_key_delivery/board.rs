//! Isolated Ethernet sender for the optional STM32 RTT test.
#[allow(
    dead_code,
    reason = "Shared peer fixtures include other test scenarios"
)]
#[path = "../../../openiec61850-ethernet/examples/support/stm32_profile.rs"]
mod protocol;
use openiec61850_r_session::{Payload, SessionHeader, SessionKind, SessionLimits, gmac64, iv16};
use std::{
    net::{Ipv4Addr, UdpSocket},
    time::{Duration, Instant},
};

pub struct Publisher {
    udp: UdpSocket,
    packets: Vec<Vec<u8>>,
}
impl Publisher {
    pub fn new(id: u32, secret: &[u8; 32]) -> Self {
        Self::series(id, secret, 100)
    }
    pub fn series(id: u32, secret: &[u8; 32], count: u16) -> Self {
        let host = Ipv4Addr::new(192, 168, 77, 1);
        let udp = UdpSocket::bind((host, 12101)).unwrap();
        socket2::SockRef::from(&udp)
            .set_multicast_if_v4(&host)
            .unwrap();
        udp.set_multicast_ttl_v4(1).unwrap();
        let key = gmac64::Gmac64Key::new(id, secret, |_| Ok(())).unwrap();
        let packets = (0..count)
            .map(|sample| numbered_frame(u32::from(sample), &key))
            .collect();
        Self { udp, packets }
    }
    pub fn send(&self) {
        let start = Instant::now();
        for (index, packet) in self.packets.iter().enumerate() {
            let due = start + Duration::from_millis(index as u64 * 10);
            while Instant::now() < due {
                std::hint::spin_loop();
            }
            assert_eq!(
                self.udp.send_to(packet, ("239.192.77.2", 12001)).unwrap(),
                packet.len()
            );
        }
    }
}

pub(super) fn numbered_frame(
    sample: u32,
    key: &gmac64::Gmac64Key<
        impl Fn(gmac64::KeyUse) -> Result<(), openiec61850_r_session::SessionError>,
    >,
) -> Vec<u8> {
    use openiec61850_r_session::Protection;
    let mut frame = [0; 256];
    let n = protocol::sv(protocol::HOST, (sample % 100) as u16, &mut frame);
    let header = SessionHeader {
        kind: SessionKind::SampledValues,
        sequence: sample,
        key_id: key.key_id(),
        time_of_next_key: 0,
        time_to_next_key: 0,
    };
    let p = Payload {
        kind: header.kind,
        app_id: protocol::SV_ID,
        simulation: false,
        apdu: &frame[22..n],
    };
    // Separate IV domain from other test traffic using this one-time test key.
    let mut iv = [0xff; 16];
    iv[12..].copy_from_slice(&sample.to_be_bytes());
    let mut packet = [0; 256];
    let length = iv16::encode(
        header,
        &[p],
        &iv,
        key,
        SessionLimits::default(),
        &mut [0; 256],
        &mut packet,
    )
    .unwrap();
    packet[..length].to_vec()
}
