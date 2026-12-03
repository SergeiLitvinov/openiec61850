//! Small board adapter for the library's existing polling EthernetPort contract.
use core::cell::RefCell;
#[cfg(feature = "phy-recovery")]
use core::sync::atomic::{AtomicBool, Ordering};
use cortex_m::interrupt::{self, Mutex};
use openiec61850_platform::{CapturedFrame, EthernetCapabilities, EthernetPort};
use stm32_eth::dma::{EthernetDMA, RxError};
static DMA: Mutex<RefCell<Option<EthernetDMA<'static, 'static>>>> = Mutex::new(RefCell::new(None));
#[cfg(feature = "phy-recovery")]
static LINK_READY: AtomicBool = AtomicBool::new(true);
#[derive(Debug)]
pub enum Error {
    Receive,
    Transmit,
    WouldBlock,
    ShortBuffer,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl core::error::Error for Error {}
pub struct Port;
impl Port {
    #[cfg(feature = "phy-recovery")]
    pub fn set_link_ready(ready: bool) {
        LINK_READY.store(ready, Ordering::Relaxed);
    }
    /// One board DMA owner, shared only through short interrupt-masked frame copies.
    /// Protocol parsing, model work and application callbacks never run under this lock.
    pub fn attach(dma: EthernetDMA<'static, 'static>) -> Self {
        interrupt::free(|cs| {
            let mut owner = DMA.borrow(cs).borrow_mut();
            assert!(owner.is_none(), "Ethernet DMA already attached");
            *owner = Some(dma);
        });
        Self
    }
}
#[cfg(feature = "goose-driver-stress")]
impl Port {
    /// Fill the real TX ring with private lab unicast frames, then try the original frame.
    pub fn transmit_under_pressure(&mut self, frame: &[u8]) -> Result<(), Error> {
        #[cfg(feature = "phy-recovery")]
        if !LINK_READY.load(Ordering::Relaxed) {
            return Err(Error::WouldBlock);
        }
        if frame.len() > 1522 {
            return Err(Error::ShortBuffer);
        }
        interrupt::free(|cs| {
            let mut owner = DMA.borrow(cs).borrow_mut();
            let dma = owner.as_mut().ok_or(Error::Transmit)?;
            // Four descriptors, bounded to eight attempts even if the wire drains concurrently.
            for _ in 0..8 {
                if dma
                    .send(1514, None, |out| {
                        out.fill(0);
                        out[..6].copy_from_slice(&crate::protocol::HOST.octets());
                        out[6..12].copy_from_slice(&crate::protocol::BOARD.octets());
                        out[12..14].copy_from_slice(&[0x88, 0xb5]);
                    })
                    .is_err()
                {
                    break;
                }
            }
            dma.send(frame.len(), None, |out| out.copy_from_slice(frame))
                .map_err(|_| Error::WouldBlock)
        })
    }
}
impl EthernetPort for Port {
    type Error = Error;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities {
            capture_timestamps: cfg!(any(feature = "goose-rx-capture", feature = "cold-native")),
            captures_outgoing: false,
            preserves_vlan_tags: true,
        }
    }
    fn receive<'b>(&mut self, buffer: &'b mut [u8]) -> Result<Option<CapturedFrame<'b>>, Error> {
        #[cfg(feature = "goose-rx-hardware")]
        let mut dequeue_delay_ns = None;
        let result = interrupt::free(|cs| {
            let mut owner = DMA.borrow(cs).borrow_mut();
            let dma = owner.as_mut().ok_or(Error::Receive)?;
            let packet = match dma.recv_next(None) {
                Ok(p) => p,
                Err(RxError::WouldBlock) => return Ok(None),
                Err(_) => return Err(Error::Receive),
            };
            if packet.len() > buffer.len() {
                return Err(Error::ShortBuffer);
            }
            let n = packet.len();
            #[cfg(all(feature = "goose-rx-capture", not(feature = "goose-rx-hardware")))]
            let timestamp = crate::rx_capture::timestamp(crate::milliseconds());
            #[cfg(feature = "goose-rx-hardware")]
            let timestamp = {
                let dequeue = stm32_eth::ptp::EthernetPTP::get_time();
                packet
                    .timestamp()
                    .filter(|time| !time.is_negative())
                    .and_then(|time| {
                        dequeue_delay_ns = dequeue
                            .total_nanos()
                            .checked_sub(time.total_nanos())
                            .and_then(|delta| u32::try_from(delta).ok())
                            .filter(|&delta| delta != u32::MAX);
                        openiec61850_platform::CaptureTimestamp::new(
                            u64::from(time.seconds()),
                            time.nanos(),
                        )
                    })
            };
            #[cfg(all(feature = "cold-native", not(feature = "goose-rx-capture")))]
            let timestamp = packet
                .timestamp()
                .filter(|ts| !ts.is_negative())
                .and_then(|ts| {
                    openiec61850_platform::CaptureTimestamp::new(ts.seconds() as u64, ts.nanos())
                });
            #[cfg(not(any(feature = "goose-rx-capture", feature = "cold-native")))]
            let timestamp = None;
            buffer[..n].copy_from_slice(&packet);
            Ok(Some(CapturedFrame {
                bytes: &buffer[..n],
                timestamp,
                interface_index: None,
            }))
        });
        #[cfg(feature = "goose-rx-capture")]
        crate::rx_capture::observe(
            &result,
            crate::milliseconds(),
            #[cfg(feature = "goose-rx-hardware")]
            dequeue_delay_ns,
        );
        result
    }
    fn transmit(&mut self, frame: &[u8]) -> Result<(), Error> {
        #[cfg(feature = "phy-recovery")]
        if !LINK_READY.load(Ordering::Relaxed) {
            return Err(Error::WouldBlock);
        }
        if frame.len() > 1522 {
            return Err(Error::ShortBuffer);
        }
        interrupt::free(|cs| {
            let mut owner = DMA.borrow(cs).borrow_mut();
            owner
                .as_mut()
                .ok_or(Error::Transmit)?
                .send(frame.len(), None, |out| out.copy_from_slice(frame))
                .map_err(|_| Error::WouldBlock)
        })
    }
}
