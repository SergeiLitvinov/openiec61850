//! Authored bounded two-interface Ethernet fixture, shared by IP and MMS tests.
use openiec61850_platform::embedded_ip::smoltcp::{
    iface::{Config, Interface, SocketSet, SocketStorage},
    time::Instant,
    wire::{EthernetAddress, HardwareAddress, IpCidr, Ipv4Address},
};
use openiec61850_platform::embedded_ip::{CallerIpDevice, CallerIpPoller};

pub struct Network<'a> {
    pub device: CallerIpDevice<'a>,
    pub interface: Interface,
    pub sockets: SocketSet<'a>,
    poller: CallerIpPoller,
}
impl<'a> Network<'a> {
    pub fn new(
        number: u8,
        rx: &'a mut [u8],
        tx: &'a mut [u8],
        slots: &'a mut [SocketStorage<'a>],
    ) -> Self {
        let mut device = CallerIpDevice::new(rx, tx).unwrap();
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress([
            2, 0, 0, 0, 0, number,
        ])));
        config.random_seed = u64::from(number);
        let mut interface = Interface::new(config, &mut device, Instant::from_millis(0));
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(Ipv4Address::new(192, 0, 2, number).into(), 24))
                .unwrap();
        });
        Self {
            device,
            interface,
            sockets: SocketSet::new(slots),
            poller: CallerIpPoller::default(),
        }
    }
    pub fn poll(&mut self, now: u64) {
        self.poller
            .poll(
                now,
                &mut self.interface,
                &mut self.sockets,
                &mut self.device,
            )
            .unwrap();
    }
}
pub fn transfer(source: &mut Network<'_>, destination: &mut Network<'_>) {
    transfer_devices(&mut source.device, &mut destination.device);
}
pub fn transfer_devices(source: &mut CallerIpDevice<'_>, destination: &mut CallerIpDevice<'_>) {
    if !destination.receive_pending()
        && let Some(frame) = source.pending_transmit()
    {
        destination.offer_frame(frame).unwrap();
        source.acknowledge_transmit();
    }
}
pub fn step(left: &mut Network<'_>, right: &mut Network<'_>, now: u64) {
    left.poll(now);
    transfer(left, right);
    right.poll(now);
    transfer(right, left);
}
