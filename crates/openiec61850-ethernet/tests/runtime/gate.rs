//! Sequential receive-gate test adapters, no capture backend.
use super::{
    CapturedFrame, Delivery, EthernetCapabilities, EthernetPort, EthernetRuntimeHandler, Infallible,
};
use std::cell::Cell;
pub(super) struct CountPort<'a>(pub(super) &'a Cell<usize>);
impl EthernetPort for CountPort<'_> {
    type Error = Infallible;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }
    fn receive<'a>(&mut self, _: &'a mut [u8]) -> Result<Option<CapturedFrame<'a>>, Infallible> {
        self.0.set(self.0.get() + 1);
        Ok(None)
    }
    fn transmit(&mut self, _: &[u8]) -> Result<(), Infallible> {
        panic!("receive only")
    }
}
pub(super) struct Gate {
    pub(super) allowed: bool,
    pub(super) expired: usize,
}
impl EthernetRuntimeHandler for Gate {
    fn deliver(&mut self, _: usize, delivery: Delivery<'_>) -> bool {
        assert!(matches!(delivery, Delivery::Expired));
        self.expired += 1;
        self.allowed = false;
        true
    }
    fn permit_receive(&mut self) -> bool {
        self.allowed
    }
}
