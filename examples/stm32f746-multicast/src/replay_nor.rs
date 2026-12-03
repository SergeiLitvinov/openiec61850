//! Indirect SPI access to the two commissioned 64 KiB journal sectors on the Discovery.
use stm32_eth::{
    hal::rcc::{Enable, Reset},
    stm32::QUADSPI,
};
pub(super) const FIRST: usize = 0xfe0000;
pub(super) const SIZE: usize = 65536;

pub(crate) struct Nor {
    q: QUADSPI,
    erasing: Option<(usize, u32)>,
    pub completed: u32,
    pub longest: u32,
}
impl Nor {
    pub(crate) fn new(q: QUADSPI) -> Self {
        unsafe {
            QUADSPI::enable_unchecked();
            QUADSPI::reset_unchecked();
            q.dcr.write(|w| w.bits((23 << 16) | (3 << 8)));
            q.cr.write(|w| w.bits((7 << 24) | 1));
        }
        let mut chip = Self {
            q,
            erasing: None,
            completed: 0,
            longest: 0,
        };
        let mut id = [0; 3];
        chip.transfer(0x9f, None, &[], &mut id).expect("QSPI ID");
        assert_eq!(id, [0x20, 0xba, 0x18]);
        chip
    }
    fn transfer(&mut self, op: u8, addr: Option<usize>, tx: &[u8], rx: &mut [u8]) -> Option<()> {
        let q = &self.q;
        let start = crate::metrics::now();
        let expired = || crate::metrics::now().wrapping_sub(start) > 216_000;
        while q.sr.read().busy().bit() {
            if expired() {
                return None;
            }
        }
        let n = tx.len() + rx.len();
        let dr = q.dr.as_ptr() as *mut u8;
        unsafe {
            q.fcr.write(|w| w.bits(0x1b));
            if n != 0 {
                q.dlr.write(|w| w.bits(n as u32 - 1));
            }
            let address_mode = if addr.is_some() {
                (1 << 10) | (2 << 12)
            } else {
                0
            };
            q.ccr.write(|w| {
                w.bits(
                    u32::from(op)
                        | (1 << 8)
                        | address_mode
                        | (u32::from(n != 0) << 24)
                        | (u32::from(!rx.is_empty()) << 26),
                )
            });
            if let Some(a) = addr {
                q.ar.write(|w| w.bits(a as u32));
            }
            for &v in tx {
                while q.sr.read().flevel().bits() >= 32 {
                    if expired() {
                        return None;
                    }
                }
                dr.write_volatile(v);
            }
            for v in rx {
                while q.sr.read().flevel().bits() == 0 {
                    if expired() {
                        return None;
                    }
                }
                *v = dr.read_volatile();
            }
        }
        while !q.sr.read().tcf().bit() {
            if expired() {
                return None;
            }
        }
        (!q.sr.read().tef().bit()).then_some(())
    }
    fn flags(&mut self) -> Option<u8> {
        let mut f = [0];
        self.transfer(0x70, None, &[], &mut f)?;
        (f[0] & 0x3a == 0).then_some(f[0])
    }
    fn ready(&mut self, limit: u32) -> Option<u8> {
        let start = crate::metrics::now();
        loop {
            let f = self.flags()?;
            if f & 0x80 != 0 {
                return Some(f);
            }
            if crate::metrics::now().wrapping_sub(start) > limit {
                return None;
            }
        }
    }
    fn range(a: usize, n: usize) -> Option<()> {
        (a >= FIRST && a.checked_add(n)? <= FIRST + 2 * SIZE).then_some(())
    }
    pub(super) fn read<const N: usize>(&mut self, a: usize) -> Option<[u8; N]> {
        Self::range(a, N)?;
        let mut out = [0; N];
        self.transfer(0x03, Some(a), &[], &mut out)?;
        Some(out)
    }
    pub(super) fn write(&mut self, mut a: usize, mut data: &[u8]) -> Option<()> {
        Self::range(a, data.len())?;
        while !data.is_empty() {
            let n = data.len().min(256 - a % 256);
            self.transfer(6, None, &[], &mut [])?;
            self.transfer(2, Some(a), &data[..n], &mut [])?;
            self.ready(216_000 * 5)?;
            let mut actual = [0; 256];
            self.transfer(3, Some(a), &[], &mut actual[..n])?;
            if actual[..n] != data[..n] {
                return None;
            }
            data = &data[n..];
            a += n;
        }
        Some(())
    }
    pub(super) fn erase(&mut self, a: usize) -> Option<()> {
        if ![FIRST, FIRST + SIZE].contains(&a) || self.erasing.is_some() {
            return None;
        }
        self.transfer(6, None, &[], &mut [])?;
        self.transfer(0xd8, Some(a), &[], &mut [])?;
        self.erasing = Some((a, crate::metrics::now()));
        Some(())
    }
    fn done(&mut self, start: u32) {
        self.erasing = None;
        self.completed = self.completed.saturating_add(1);
        self.longest = self.longest.max(crate::metrics::now().wrapping_sub(start));
    }
    pub(super) fn pause(&mut self, active: usize) -> Option<bool> {
        let Some((target, start)) = self.erasing else {
            return Some(false);
        };
        if target == active {
            return None;
        }
        if self.flags()? & 0x80 != 0 {
            self.done(start);
            return Some(false);
        }
        self.transfer(0x75, None, &[], &mut [])?;
        let f = self.ready(216_000)?;
        if f & 0x40 != 0 {
            Some(true)
        } else {
            self.done(start);
            Some(false)
        }
    }
    pub(super) fn resume(&mut self) -> Option<()> {
        self.transfer(0x7a, None, &[], &mut [])
    }
    pub(super) fn settle_boot(&mut self) -> Option<()> {
        if self.flags()? & 0x40 != 0 {
            self.resume()?;
        }
        self.ready(216_000 * 3000)?;
        Some(())
    }
}
